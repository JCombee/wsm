// Package doctor checks a wsm host and its projects without changing
// anything (ADR 0032). Every check reads files, runs a fixed read-only
// command or asks the running manager's API, through the System and API
// interfaces, so tests run each check against fakes.
//
// Doctor never reads secrets: not the secret key, not the database, not
// tokens. From wsm.env it uses only WSM_SERVE_FLAGS.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/JCombee/wsm/internal/api"
)

// Status is the outcome of one check.
type Status string

// The four outcomes. Only FAIL makes doctor exit with code 1.
const (
	OK   Status = "OK"
	Warn Status = "WARN"
	Fail Status = "FAIL"
	Skip Status = "SKIP"
)

// Result is one line of the report. Fix is set for WARN and FAIL: the
// command to run or the document to read.
type Result struct {
	ID      string `json:"id"`
	Status  Status `json:"status"`
	Finding string `json:"finding"`
	Fix     string `json:"fix,omitempty"`
}

// FileInfo is what doctor reads of a file: its mode and owner.
type FileInfo struct {
	Mode     fs.FileMode
	UID, GID int
}

// System is the host as doctor sees it. Every method only reads.
type System interface {
	// ReadFile returns a file's content, at most 1 MiB.
	ReadFile(path string) ([]byte, error)
	// Stat follows symlinks.
	Stat(path string) (FileInfo, error)
	// Static reports whether path is an ELF binary without an interpreter.
	Static(path string) (bool, error)
	// LookPath finds a command in PATH or in the sbin and libexec
	// directories a non-root PATH may miss.
	LookPath(name string) (string, error)
	// Run runs a fixed read-only command and returns its output.
	Run(ctx context.Context, name string, args ...string) (string, error)
	// Getuid and Groups describe the caller; Groups are the process's
	// group IDs, primary group included.
	Getuid() int
	Groups() ([]int, error)
	// FreeBytes returns the space available to unprivileged users on the
	// file system that holds path.
	FreeBytes(path string) (uint64, error)
	// LookupHost resolves a name with the host's resolver.
	LookupHost(ctx context.Context, host string) ([]string, error)
	// HostAddrs returns the addresses of the host's interfaces.
	HostAddrs() ([]netip.Addr, error)
	// Dial opens a TCP connection to a local address and closes it.
	Dial(ctx context.Context, addr string) error
}

// API is the part of the manager's API doctor uses: read-only routes.
type API interface {
	Status(ctx context.Context) (api.Status, error)
	Projects(ctx context.Context) ([]api.Project, error)
	ControlRooms(ctx context.Context) ([]api.ControlRoom, error)
	ProjectStatus(ctx context.Context, project string) (api.ProjectStatus, error)
	Custody(ctx context.Context, project string) (api.Custody, error)
	ControlRoom(ctx context.Context, project string) (api.ControlRoom, error)
	ControlRoomBoard(ctx context.Context, project string) (api.BoardStatus, error)
}

// Listener is one loopback HTTP listener of "wsm serve".
type Listener struct {
	Name, Domain, Addr string
}

// ServeConfig is what doctor needs of the serve flags.
type ServeConfig struct {
	DashboardHost, PreviewDomain, BoardDomain, HookDomain string
	// AdminMCPHost is the admin MCP's host; empty when it is off.
	AdminMCPHost string
	Listeners    []Listener
}

// Config is one doctor run.
type Config struct {
	Sys System
	// API is used only once wsm.service is active; nil means no API.
	API API
	// ParseServeFlags is "wsm serve"'s own parser and validator.
	ParseServeFlags func(args []string) (ServeConfig, error)
	// Version is the version of this wsm binary.
	Version string
	// Project adds the checks of that project when set.
	Project string
	// Frontend is the dashboard frontend embedded in this binary; nil
	// counts as not built.
	Frontend fs.FS
}

// Fixed paths and names of an installation (deploy/install.sh).
const (
	EnvFile        = "/etc/wsm/wsm.env"
	APISocket      = api.DefaultSocket
	HelperSocket   = "/run/wsm/helper.sock"
	StateDir       = "/var/lib/wsm"
	DelegateConf   = "/etc/systemd/system/user@.service.d/wsm-delegate.conf"
	DNSProbeName   = "archive.ubuntu.com"
	MinFreeBytes   = 6 << 30
	installFix     = "sudo deploy/install.sh (see docs/guide/install.md)"
	troubleshooter = "docs/guide/troubleshooting.md"
)

// Run runs every check and returns the results in order.
func Run(ctx context.Context, cfg Config) []Result {
	r := &runner{cfg: cfg, sys: cfg.Sys}
	for _, check := range []func(context.Context) []Result{
		r.checkOS, r.checkCgroups, r.checkPackages, r.checkUserns, r.checkHidepid,
		r.checkAccounts, r.checkFiles, r.checkEnv, r.checkFrontend, r.checkSystemd, r.checkNftables,
		r.checkSubIDs, r.checkDisk, r.checkDNS, r.checkDomains, r.checkProxy,
		r.checkAPI, r.checkPasskey, r.checkAdminMCP, r.checkControlRoomImages,
	} {
		r.results = append(r.results, check(ctx)...)
	}
	if cfg.Project != "" {
		r.results = append(r.results, r.checkProject(ctx)...)
	}
	return r.results
}

// runner holds what one check finds for the later ones.
type runner struct {
	cfg     Config
	sys     System
	results []Result

	serve     *ServeConfig // nil when wsm.env has no valid flags
	wsmActive bool
	// notInstalled is set when systemd does not know wsm.service.
	notInstalled bool
	api          API    // set once the API answered
	apiSkip      string // why the API checks are skipped
	passwd       map[string]int
	groups       map[string]group
}

type group struct {
	gid     int
	members []string
}

func ok(id, format string, args ...any) Result {
	return Result{ID: id, Status: OK, Finding: fmt.Sprintf(format, args...)}
}

func warn(id, fix, format string, args ...any) Result {
	return Result{ID: id, Status: Warn, Finding: fmt.Sprintf(format, args...), Fix: fix}
}

func fail(id, fix, format string, args ...any) Result {
	return Result{ID: id, Status: Fail, Finding: fmt.Sprintf(format, args...), Fix: fix}
}

func skip(id, format string, args ...any) Result {
	return Result{ID: id, Status: Skip, Finding: fmt.Sprintf(format, args...)}
}

// one wraps a single result for the check list.
func one(r Result) []Result { return []Result{r} }

// Counts returns how many results have each status.
func Counts(rs []Result) map[Status]int {
	c := map[Status]int{OK: 0, Warn: 0, Fail: 0, Skip: 0}
	for _, r := range rs {
		c[r.Status]++
	}
	return c
}

// Failed reports whether any result is a FAIL.
func Failed(rs []Result) bool { return Counts(rs)[Fail] > 0 }

// Summary is the one-line count of a report.
func Summary(rs []Result) string {
	c := Counts(rs)
	return fmt.Sprintf("%d OK, %d WARN, %d FAIL, %d SKIP", c[OK], c[Warn], c[Fail], c[Skip])
}

// WriteText prints the report for people.
func WriteText(w io.Writer, version string, rs []Result) error {
	width := 0
	for _, r := range rs {
		width = max(width, len(r.ID))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "wsm doctor (wsm %s)\n", version)
	for _, r := range rs {
		fmt.Fprintf(&b, "%-4s  %-*s  %s\n", r.Status, width, r.ID, r.Finding)
		if r.Fix != "" {
			fmt.Fprintf(&b, "%-4s  %-*s  fix: %s\n", "", width, "", r.Fix)
		}
	}
	fmt.Fprintf(&b, "summary: %s\n", Summary(rs))
	_, err := io.WriteString(w, b.String())
	return err
}

// Report is the JSON form of a run.
type Report struct {
	Version string         `json:"version"`
	Results []Result       `json:"results"`
	Summary map[Status]int `json:"summary"`
}

// WriteJSON prints the report for machines.
func WriteJSON(w io.Writer, version string, rs []Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Report{Version: version, Results: rs, Summary: Counts(rs)})
}

// permissionDenied reports whether err is EACCES or EPERM.
func permissionDenied(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// apiTimeout bounds every API call of a check.
const apiTimeout = 15 * time.Second
