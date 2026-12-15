package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/JCombee/wsm/internal/api"
	"github.com/JCombee/wsm/internal/helper"
)

// fakeSys is a host in memory. healthy() returns one that passes every
// check; tests break one thing at a time.
type fakeSys struct {
	files  map[string]string
	errs   map[string]error // ReadFile errors
	stats  map[string]FileInfo
	static map[string]bool
	paths  map[string]bool
	cmds   map[string]string // "name args" -> stdout; missing: error
	uid    int
	groups []int
	free   map[string]uint64
	dns    map[string][]string
	addrs  []netip.Addr
	listen map[string]bool
}

func (f *fakeSys) ReadFile(path string) ([]byte, error) {
	if err := f.errs[path]; err != nil {
		return nil, err
	}
	s, found := f.files[path]
	if !found {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

func (f *fakeSys) Stat(path string) (FileInfo, error) {
	if st, found := f.stats[path]; found {
		return st, nil
	}
	if _, found := f.files[path]; found {
		return FileInfo{Mode: 0o644}, nil
	}
	return FileInfo{}, fs.ErrNotExist
}

func (f *fakeSys) Static(path string) (bool, error) {
	s, found := f.static[path]
	if !found {
		return false, errors.New("not an ELF file")
	}
	return s, nil
}

func (f *fakeSys) LookPath(name string) (string, error) {
	if f.paths[name] {
		return "/usr/bin/" + name, nil
	}
	return "", fs.ErrNotExist
}

func (f *fakeSys) Run(_ context.Context, name string, args ...string) (string, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	out, found := f.cmds[key]
	if !found {
		return "", fmt.Errorf("%s: exit status 1", key)
	}
	// systemctl prints the state and exits non-zero unless it is the
	// good one.
	if strings.HasPrefix(key, "systemctl") && out != "active\n" && out != "enabled\n" {
		return out, fmt.Errorf("%s: exit status 3", key)
	}
	return out, nil
}

func (f *fakeSys) Getuid() int            { return f.uid }
func (f *fakeSys) Groups() ([]int, error) { return f.groups, nil }

func (f *fakeSys) FreeBytes(path string) (uint64, error) {
	n, found := f.free[path]
	if !found {
		return 0, fs.ErrNotExist
	}
	return n, nil
}

func (f *fakeSys) LookupHost(_ context.Context, host string) ([]string, error) {
	a, found := f.dns[host]
	if !found {
		return nil, errors.New("no such host")
	}
	return a, nil
}

func (f *fakeSys) HostAddrs() ([]netip.Addr, error) { return f.addrs, nil }

func (f *fakeSys) Dial(_ context.Context, addr string) error {
	if f.listen[addr] {
		return nil
	}
	return syscall.ECONNREFUSED
}

const (
	procGID = 990
	crUID   = 60000
	pUID    = 50000
)

func healthy() *fakeSys {
	first, last := helper.SubIDRange(pUID)
	pRange := fmt.Sprintf("%d:%d", first, last-first+1)
	first, last = helper.SubIDRange(crUID)
	crRange := fmt.Sprintf("%d:%d", first, last-first+1)
	subids := "wsm-svc:1879048192:65536\nwsm-build:1879113728:65536\nwsm-p-50000:" + pRange + "\nwsm-cr-60000:" + crRange + "\n"
	return &fakeSys{
		files: map[string]string{
			"/etc/os-release":                                        "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nID=ubuntu\nVERSION_ID=\"26.04\"\n",
			"/sys/fs/cgroup/cgroup.controllers":                      "cpuset cpu io memory hugetlb pids rdma misc\n",
			DelegateConf:                                             "[Service]\nDelegate=cpu cpuset io memory pids\n",
			"/proc/sys/user/max_user_namespaces":                     "63493\n",
			"/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1\n",
			"/etc/apparmor.d/podman":                                 "profile podman",
			"/etc/apparmor.d/crun":                                   "profile crun",
			"/proc/self/mountinfo": "22 1 0:5 / /dev rw - devtmpfs udev rw\n" +
				"24 1 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw,hidepid=invisible,gid=990\n",
			"/etc/fstab": "LABEL=root / ext4 defaults 0 1\nproc /proc proc nosuid,nodev,noexec,hidepid=invisible,gid=990 0 0\n",
			"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwsm:x:998:998::/var/lib/wsm:/usr/sbin/nologin\n" +
				"wsm-svc:x:997:997::/var/lib/wsm-svc:/usr/sbin/nologin\nwsm-build:x:996:996::/var/lib/wsm-build:/usr/sbin/nologin\n" +
				"owner:x:1000:1000::/home/owner:/bin/bash\nwsm-p-50000:x:50000:50000::/x:/usr/sbin/nologin\nwsm-cr-60000:x:60000:60000::/x:/usr/sbin/nologin\n",
			"/etc/group":  "root:x:0:\nwsm:x:998:\nwsm-admin:x:995:owner\nwsm-proc:x:990:\nowner:x:1000:\n",
			"/etc/subuid": subids,
			"/etc/subgid": subids,
			EnvFile:       "# comment\nWSM_SERVE_FLAGS=\"--dashboard-host dash.example.com --preview-domain example-preview.net --board-domain example-board.net --hook-domain example-hooks.net --admin-mcp-host mcp.example.com\"\n",
		},
		stats: map[string]FileInfo{
			"/usr/local/bin/wsm":            {Mode: 0o755},
			"/usr/local/bin/wsm-helper":     {Mode: 0o755},
			"/usr/local/lib/wsm/bin/wsm-fs": {Mode: 0o755},
			StateDir:                        {Mode: fs.ModeDir | 0o700, UID: 998, GID: 998},
			APISocket:                       {Mode: fs.ModeSocket | 0o660},
			HelperSocket:                    {Mode: fs.ModeSocket | 0o660},
		},
		static: map[string]bool{"/usr/local/bin/wsm": true, "/usr/local/bin/wsm-helper": true, "/usr/local/lib/wsm/bin/wsm-fs": true},
		paths: map[string]bool{"podman": true, "pasta": true, "passt": true, "newuidmap": true, "newgidmap": true,
			"catatonit": true, "nft": true, "git": true, "ssh": true},
		cmds: map[string]string{
			"podman --version":                       "podman version 5.7.0\n",
			"systemctl is-enabled wsm-helper.socket": "enabled\n",
			"systemctl is-active wsm-helper.socket":  "active\n",
			"systemctl is-enabled wsm.socket":        "enabled\n",
			"systemctl is-active wsm.socket":         "active\n",
			"systemctl is-enabled wsm.service":       "enabled\n",
			"systemctl is-active wsm.service":        "active\n",
			"nft list table inet wsm":                "table inet wsm {}\n",
		},
		uid:    0,
		groups: []int{0},
		free:   map[string]uint64{"/": 20 << 30, "/var/tmp": 20 << 30},
		dns: map[string][]string{
			DNSProbeName:                       {"91.189.91.82"},
			"dash.example.com":                 {"203.0.113.5"},
			"doctor-check.example-preview.net": {"203.0.113.5"},
			"doctor-check.example-board.net":   {"203.0.113.5"},
			"doctor-check.example-hooks.net":   {"203.0.113.5"},
			"mcp.example.com":                  {"203.0.113.5"},
		},
		addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.5")},
		listen: map[string]bool{"127.0.0.1:443": true, "127.0.0.1:8080": true, "127.0.0.1:8081": true,
			"127.0.0.1:8082": true, "127.0.0.1:8083": true, "127.0.0.1:8084": true},
	}
}

// fakeAPI is a healthy manager with project "app" and its control room.
type fakeAPI struct {
	err      error
	status   api.Status
	projects []api.Project
	pstatus  api.ProjectStatus
	custody  api.Custody
	crs      []api.ControlRoom
	board    api.BoardStatus
}

func healthyAPI() *fakeAPI {
	cr := api.ControlRoom{Project: "app", LinuxUser: "wsm-cr-60000", Image: "sha256:a", S3Image: "sha256:b",
		PodEnabled: true, Open: true, BoardURL: "https://app.example-board.net", HookURL: "https://app.example-hooks.net"}
	return &fakeAPI{
		status: api.Status{Version: "v1", Passkeys: 1, AdminTokens: 1,
			HostInfo: api.HostInfo{DashboardHost: "dash.example.com", AdminMCPHost: "mcp.example.com"}},
		projects: []api.Project{{Slug: "app", LinuxUser: "wsm-p-50000", RepoURL: "git@example.com:o/app.git", BaseBranch: "main",
			MaxSandboxes: 5}},
		pstatus: api.ProjectStatus{Image: "localhost/app:1", ImagePresent: true, Sandboxes: 1, MaxSandboxes: 5, Repo: true, DeployKey: true},
		custody: api.Custody{CommitterName: "Owner", CommitterEmail: "owner@example.com", SigningKey: "ssh-ed25519 AAAA"},
		crs:     []api.ControlRoom{cr},
		board:   api.BoardStatus{Port: 40000, Status: "ok"},
	}
}

func (a *fakeAPI) Status(context.Context) (api.Status, error)              { return a.status, a.err }
func (a *fakeAPI) Projects(context.Context) ([]api.Project, error)         { return a.projects, a.err }
func (a *fakeAPI) ControlRooms(context.Context) ([]api.ControlRoom, error) { return a.crs, a.err }
func (a *fakeAPI) ProjectStatus(context.Context, string) (api.ProjectStatus, error) {
	return a.pstatus, a.err
}
func (a *fakeAPI) Custody(context.Context, string) (api.Custody, error) { return a.custody, a.err }
func (a *fakeAPI) ControlRoom(_ context.Context, slug string) (api.ControlRoom, error) {
	for _, cr := range a.crs {
		if cr.Project == slug {
			return cr, a.err
		}
	}
	return api.ControlRoom{}, errors.New("not found")
}
func (a *fakeAPI) ControlRoomBoard(context.Context, string) (api.BoardStatus, error) {
	return a.board, a.err
}

// fakeServeFlags stands in for cmd/wsm's parseServeFlags.
func fakeServeFlags(args []string) (ServeConfig, error) {
	var c ServeConfig
	for i := 0; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--dashboard-host":
			c.DashboardHost = args[i+1]
			c.Listeners = append(c.Listeners, Listener{"dashboard", args[i+1], "127.0.0.1:8080"})
		case "--preview-domain":
			c.PreviewDomain = args[i+1]
			c.Listeners = append(c.Listeners, Listener{"preview", args[i+1], "127.0.0.1:8081"})
		case "--board-domain":
			c.BoardDomain = args[i+1]
			c.Listeners = append(c.Listeners, Listener{"board", args[i+1], "127.0.0.1:8082"})
		case "--admin-mcp-host":
			c.AdminMCPHost = args[i+1]
			c.Listeners = append(c.Listeners, Listener{"admin MCP", args[i+1], "127.0.0.1:8084"})
		case "--hook-domain":
			c.HookDomain = args[i+1]
			c.Listeners = append(c.Listeners, Listener{"webhook", args[i+1], "127.0.0.1:8083"})
		default:
			return c, fmt.Errorf("flag provided but not defined: %s", args[i])
		}
	}
	if len(args)%2 != 0 {
		return c, errors.New("flag needs an argument")
	}
	return c, nil
}

// builtFrontend is a dashboard frontend as make web leaves it.
var builtFrontend = fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}}

func run(sys *fakeSys, a *fakeAPI, project string) []Result {
	return runWith(sys, a, project, builtFrontend)
}

func runWith(sys *fakeSys, a *fakeAPI, project string, frontend fs.FS) []Result {
	cfg := Config{Sys: sys, ParseServeFlags: fakeServeFlags, Version: "v1", Project: project, Frontend: frontend}
	if a != nil {
		cfg.API = a
	}
	return Run(context.Background(), cfg)
}

func TestHealthyHostHasNoWarnings(t *testing.T) {
	rs := run(healthy(), healthyAPI(), "app")
	for _, r := range rs {
		// The forge and Paperclip reminders are WARN by design.
		if r.Status != OK && r.ID != "forge" && r.ID != "paperclip" {
			t.Errorf("%s: %s %s (fix: %s)", r.ID, r.Status, r.Finding, r.Fix)
		}
		if (r.Status == Warn || r.Status == Fail) && r.Fix == "" {
			t.Errorf("%s: %s without a fix", r.ID, r.Status)
		}
	}
	if Failed(rs) {
		t.Error("Failed() on a healthy host")
	}
}

func TestChecks(t *testing.T) {
	tests := []struct {
		name    string
		sys     func(*fakeSys)
		api     func(*fakeAPI) // nil API when noAPI
		noAPI   bool
		id      string
		want    Status
		fixHas  string
		findHas string
	}{
		{name: "debian", sys: func(f *fakeSys) { f.files["/etc/os-release"] = "ID=debian\nVERSION_ID=13\n" }, id: "os", want: Warn, fixHas: "0019"},
		{name: "cgroups v1", sys: func(f *fakeSys) { delete(f.files, "/sys/fs/cgroup/cgroup.controllers") }, id: "cgroups", want: Fail},
		{name: "no pids controller", sys: func(f *fakeSys) { f.files["/sys/fs/cgroup/cgroup.controllers"] = "cpu memory\n" }, id: "cgroups", want: Fail, findHas: "pids"},
		{name: "no delegation", sys: func(f *fakeSys) { delete(f.files, DelegateConf) }, id: "cgroups", want: Fail, fixHas: "install.sh"},
		{name: "delegation lacks pids", sys: func(f *fakeSys) { f.files[DelegateConf] = "[Service]\nDelegate=cpu memory\n" }, id: "cgroups", want: Fail},
		{name: "no podman", sys: func(f *fakeSys) { delete(f.paths, "podman") }, id: "podman", want: Fail, fixHas: "universe"},
		{name: "podman 4", sys: func(f *fakeSys) { f.cmds["podman --version"] = "podman version 4.9.3\n" }, id: "podman", want: Fail, findHas: "4.9.3"},
		{name: "no catatonit", sys: func(f *fakeSys) { delete(f.paths, "catatonit") }, id: "packages", want: Fail, findHas: "catatonit", fixHas: "apt-get install"},
		{name: "userns off", sys: func(f *fakeSys) { f.files["/proc/sys/user/max_user_namespaces"] = "0\n" }, id: "userns", want: Fail},
		{name: "apparmor without profiles", sys: func(f *fakeSys) { delete(f.files, "/etc/apparmor.d/crun") }, id: "userns", want: Fail, fixHas: "do not set the sysctl to 0"},
		{name: "apparmor unrestricted", sys: func(f *fakeSys) {
			f.files["/proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = "0\n"
			delete(f.files, "/etc/apparmor.d/podman")
		}, id: "userns", want: OK},
		{name: "no hidepid", sys: func(f *fakeSys) {
			f.files["/proc/self/mountinfo"] = "24 1 0:22 / /proc rw,nosuid shared:12 - proc proc rw\n"
		}, id: "hidepid", want: Fail, fixHas: "systemctl restart systemd-logind"},
		{name: "hidepid wrong gid", sys: func(f *fakeSys) {
			f.files["/proc/self/mountinfo"] = "24 1 0:22 / /proc rw - proc proc rw,hidepid=invisible\n"
		}, id: "hidepid", want: Fail, findHas: "gid=none"},
		{name: "hidepid not in fstab", sys: func(f *fakeSys) { f.files["/etc/fstab"] = "LABEL=root / ext4 defaults 0 1\n" }, id: "hidepid", want: Warn, findHas: "reboot"},
		{name: "no wsm-build", sys: func(f *fakeSys) {
			f.files["/etc/passwd"] = strings.Replace(f.files["/etc/passwd"], "wsm-build:", "other:", 1)
		}, id: "accounts", want: Fail, findHas: "user wsm-build"},
		{name: "caller not admin", sys: func(f *fakeSys) {
			f.uid, f.groups = 1001, []int{1001}
		}, id: "cli-access", want: Warn, fixHas: "usermod -aG wsm-admin"},
		{name: "caller added, not logged in again", sys: func(f *fakeSys) {
			f.uid, f.groups = 1000, []int{1000}
		}, id: "cli-access", want: Warn, fixHas: "log out"},
		{name: "caller admin", sys: func(f *fakeSys) { f.uid, f.groups = 1000, []int{1000, 995} }, id: "cli-access", want: OK},
		{name: "wsm missing", sys: func(f *fakeSys) { delete(f.stats, "/usr/local/bin/wsm") }, id: "wsm", want: Fail, fixHas: "install.sh"},
		{name: "wsm-fs dynamic", sys: func(f *fakeSys) { f.static["/usr/local/lib/wsm/bin/wsm-fs"] = false }, id: "wsm-fs", want: Fail, fixHas: "CGO_ENABLED=0"},
		{name: "wsm-helper group-writable", sys: func(f *fakeSys) { f.stats["/usr/local/bin/wsm-helper"] = FileInfo{Mode: 0o775} }, id: "wsm-helper", want: Fail},
		{name: "state dir readable", sys: func(f *fakeSys) { f.stats[StateDir] = FileInfo{Mode: fs.ModeDir | 0o755, UID: 998} }, id: "state-dir", want: Fail, fixHas: "chmod 0700"},
		{name: "state dir wrong owner", sys: func(f *fakeSys) { f.stats[StateDir] = FileInfo{Mode: fs.ModeDir | 0o700} }, id: "state-dir", want: Fail, fixHas: "chown"},
		{name: "no wsm.env", sys: func(f *fakeSys) { delete(f.files, EnvFile) }, id: "wsm.env", want: Fail},
		{name: "wsm.env unreadable", sys: func(f *fakeSys) { f.errs = map[string]error{EnvFile: fs.ErrPermission} }, id: "serve-flags", want: Skip, findHas: "run as root"},
		{name: "cli only", sys: func(f *fakeSys) { f.files[EnvFile] = "WSM_SERVE_FLAGS=\n" }, id: "serve-flags", want: Warn, findHas: "CLI only"},
		{name: "bad flags", sys: func(f *fakeSys) { f.files[EnvFile] = "WSM_SERVE_FLAGS=--nope x\n" }, id: "serve-flags", want: Fail, findHas: "--nope"},
		{name: "no board domain", sys: func(f *fakeSys) {
			f.files[EnvFile] = "WSM_SERVE_FLAGS='--dashboard-host dash.example.com --hook-domain example-hooks.net'\n"
		}, id: "front-door", want: Warn, findHas: "ADR 0028"},
		{name: "shared registrable", sys: func(f *fakeSys) {
			f.files[EnvFile] = "WSM_SERVE_FLAGS=--dashboard-host dash.example.com --board-domain board.example.com\n"
		}, id: "registrable", want: Warn, findHas: "example.com"},
		{name: "wsm.service inactive", sys: func(f *fakeSys) { f.cmds["systemctl is-active wsm.service"] = "inactive\n" }, id: "wsm.service", want: Fail, fixHas: "journalctl"},
		{name: "socket disabled", sys: func(f *fakeSys) { f.cmds["systemctl is-enabled wsm.socket"] = "disabled\n" }, id: "wsm.socket", want: Warn, findHas: "boot"},
		{name: "unit not installed", sys: func(f *fakeSys) {
			f.cmds["systemctl is-active wsm-helper.socket"] = "inactive\n"
			delete(f.cmds, "systemctl is-enabled wsm-helper.socket")
		}, id: "wsm-helper.socket", want: Fail, fixHas: "install.sh"},
		{name: "not installed: socket fix", sys: func(f *fakeSys) {
			f.cmds["systemctl is-active wsm.service"] = "inactive\n"
			delete(f.cmds, "systemctl is-enabled wsm.service")
			delete(f.stats, APISocket)
		}, id: "socket", want: Fail, fixHas: "install.sh"},
		{name: "not installed: nft fix", sys: func(f *fakeSys) {
			f.cmds["systemctl is-active wsm.service"] = "inactive\n"
			delete(f.cmds, "systemctl is-enabled wsm.service")
			delete(f.cmds, "nft list table inet wsm")
		}, id: "nftables", want: Fail, fixHas: "install.sh"},
		{name: "no systemd", sys: func(f *fakeSys) { delete(f.cmds, "systemctl is-active wsm.socket") }, id: "wsm.socket", want: Fail, findHas: "cannot ask systemd"},
		{name: "no nft table", sys: func(f *fakeSys) { delete(f.cmds, "nft list table inet wsm") }, id: "nftables", want: Fail, fixHas: "restart wsm"},
		{name: "nft as user", sys: func(f *fakeSys) { f.uid = 1000 }, id: "nftables", want: Skip, findHas: "run as root"},
		{name: "no subuid for wsm-svc", sys: func(f *fakeSys) {
			f.files["/etc/subuid"] = strings.Replace(f.files["/etc/subuid"], "wsm-svc:", "x:", 1)
		}, id: "subids", want: Fail, findHas: "wsm-svc"},
		{name: "useradd's own range is fine", sys: func(f *fakeSys) {
			f.files["/etc/subgid"] = strings.Replace(f.files["/etc/subgid"], "wsm-p-50000:", "wsm-p-50000:100000:65536\nignored:", 1)
		}, id: "subids", want: OK},
		{name: "control room user has no range", sys: func(f *fakeSys) {
			f.files["/etc/subuid"] = strings.Replace(f.files["/etc/subuid"], "wsm-cr-60000:", "gone:", 1)
		}, id: "subids", want: Fail, findHas: "wsm-cr-60000 has no range in /etc/subuid"},
		{name: "range too small", sys: func(f *fakeSys) {
			f.files["/etc/subuid"] = strings.Replace(f.files["/etc/subuid"], "wsm-svc:1879048192:65536", "wsm-svc:1879048192:1000", 1)
		}, id: "subids", want: Fail, findHas: "fewer than"},
		{name: "low disk", sys: func(f *fakeSys) { f.free["/var/tmp"] = 2 << 30 }, id: "disk /var/tmp", want: Warn, findHas: "2.0 GiB"},
		{name: "no dns", sys: func(f *fakeSys) { delete(f.dns, DNSProbeName) }, id: "dns", want: Fail, fixHas: "resolv.conf"},
		{name: "dashboard not resolving", sys: func(f *fakeSys) { delete(f.dns, "dash.example.com") }, id: "dns dash.example.com", want: Warn, fixHas: "Caddyfile"},
		{name: "board elsewhere", sys: func(f *fakeSys) { f.dns["doctor-check.example-board.net"] = []string{"198.51.100.9"} }, id: "dns doctor-check.example-board.net", want: Warn, fixHas: "NAT"},
		{name: "no proxy", sys: func(f *fakeSys) { delete(f.listen, "127.0.0.1:443") }, id: "proxy :443", want: Warn, fixHas: "Caddyfile.example"},
		{name: "proxy on ipv6", sys: func(f *fakeSys) { delete(f.listen, "127.0.0.1:443"); f.listen["[::1]:443"] = true }, id: "proxy :443", want: OK},
		{name: "board listener down", sys: func(f *fakeSys) { delete(f.listen, "127.0.0.1:8082") }, id: "listener board", want: Fail},
		{name: "listener while wsm stopped", sys: func(f *fakeSys) {
			f.cmds["systemctl is-active wsm.service"] = "inactive\n"
		}, id: "listener board", want: Skip},
		{name: "api skipped while wsm stopped", sys: func(f *fakeSys) {
			f.cmds["systemctl is-active wsm.service"] = "inactive\n"
		}, id: "api", want: Skip, findHas: "not active"},
		{name: "api permission", api: func(a *fakeAPI) { a.err = fmt.Errorf("connect to wsm: %w", syscall.EACCES) }, id: "api", want: Skip, findHas: "wsm-admin"},
		{name: "api down", api: func(a *fakeAPI) { a.err = errors.New("timeout") }, id: "api", want: Fail},
		{name: "old server", api: func(a *fakeAPI) { a.status.Version = "v0" }, id: "api", want: Warn, findHas: "v0"},
		{name: "no api client", noAPI: true, id: "passkey", want: Skip},
		{name: "no passkey", api: func(a *fakeAPI) { a.status.Passkeys = 0 }, id: "passkey", want: Warn, fixHas: "wsm auth enroll"},
		{name: "server without dashboard", api: func(a *fakeAPI) { a.status.DashboardHost = "" }, id: "passkey", want: Skip},
		{name: "admin mcp ok", id: "admin-mcp", want: OK, findHas: "1 active tokens"},
		{name: "admin mcp without token", api: func(a *fakeAPI) { a.status.AdminTokens = 0 }, id: "admin-mcp", want: Warn, fixHas: "wsm admin-token create --name"},
		{name: "admin mcp not served yet", api: func(a *fakeAPI) { a.status.AdminMCPHost = "" }, id: "admin-mcp", want: Warn, fixHas: "systemctl restart wsm"},
		{name: "admin mcp api down", api: func(a *fakeAPI) { a.err = errors.New("timeout") }, id: "admin-mcp", want: Skip, findHas: "did not answer"},
		{name: "admin mcp off", sys: func(f *fakeSys) {
			f.files[EnvFile] = "WSM_SERVE_FLAGS='--dashboard-host dash.example.com'\n"
		}, id: "admin-mcp", want: Skip, findHas: "off"},
		{name: "admin mcp listener down", sys: func(f *fakeSys) { delete(f.listen, "127.0.0.1:8084") }, id: "listener admin MCP", want: Fail},
		{name: "admin mcp host not resolving", sys: func(f *fakeSys) { delete(f.dns, "mcp.example.com") }, id: "dns mcp.example.com", want: Warn, fixHas: "Caddyfile"},
		{name: "admin mcp only, no dashboard", sys: func(f *fakeSys) {
			f.files[EnvFile] = "WSM_SERVE_FLAGS='--admin-mcp-host mcp.example.com'\n"
		}, id: "listener admin MCP", want: OK},
		{name: "no control rooms", api: func(a *fakeAPI) { a.crs = nil }, id: "controlroom-images", want: Skip},
		{name: "unapproved images", api: func(a *fakeAPI) { a.crs[0].S3Image = "" }, id: "controlroom-images", want: Warn, fixHas: "wsm controlroom build"},
		{name: "missing project", api: func(a *fakeAPI) { a.projects = nil }, id: "project", want: Fail, fixHas: "wsm project create"},
		{name: "image not built", api: func(a *fakeAPI) { a.pstatus.ImagePresent = false }, id: "image", want: Warn, fixHas: "wsm project image app"},
		{name: "sandbox ceiling reached", api: func(a *fakeAPI) { a.pstatus.Sandboxes = 5 }, id: "sandboxes", want: Warn, fixHas: "--max-sandboxes"},
		{name: "no repo", api: func(a *fakeAPI) { a.pstatus.Repo = false }, id: "repo", want: Warn, findHas: "no repository"},
		{name: "no deploy key", api: func(a *fakeAPI) { a.pstatus.DeployKey = false }, id: "deploy-key", want: Fail},
		{name: "no custody", api: func(a *fakeAPI) { a.custody = api.Custody{} }, id: "custody", want: Warn, fixHas: "wsm project custody app"},
		{name: "forge reminder", id: "forge", want: Warn, findHas: "cannot check"},
		{name: "no control room", api: func(a *fakeAPI) { a.crs = nil }, id: "controlroom", want: Warn, fixHas: "wsm controlroom create app"},
		{name: "control room stopped", api: func(a *fakeAPI) { a.crs[0].PodEnabled = false }, id: "controlroom-pod", want: Warn, fixHas: "wsm controlroom start app"},
		{name: "tenant socket closed", api: func(a *fakeAPI) { a.crs[0].Open = false }, id: "tenant-socket", want: Fail},
		{name: "board starting", api: func(a *fakeAPI) { a.board.Status = "starting" }, id: "board", want: Warn},
		{name: "board down", api: func(a *fakeAPI) { a.board = api.BoardStatus{Status: "down", Detail: "refused"} }, id: "board", want: Fail, findHas: "refused"},
		{name: "no board url", api: func(a *fakeAPI) { a.crs[0].BoardURL = "" }, id: "front-door", want: Warn, fixHas: "next start"},
		{name: "paperclip reminder", id: "paperclip", want: Warn, fixHas: "file:///paperclip/wsm/origin.git"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys, a := healthy(), healthyAPI()
			if tt.sys != nil {
				tt.sys(sys)
			}
			if tt.api != nil {
				tt.api(a)
			}
			if tt.noAPI {
				a = nil
			}
			rs := run(sys, a, "app")
			// The last result with the ID wins: the project's front-door
			// and image checks reuse host IDs.
			var r Result
			found := false
			for _, x := range rs {
				if x.ID == tt.id {
					r, found = x, true
					if x.Status == tt.want {
						break
					}
				}
			}
			if !found {
				t.Fatalf("no result %q in %+v", tt.id, rs)
			}
			if r.Status != tt.want {
				t.Fatalf("%s = %s %q (fix %q), want %s", tt.id, r.Status, r.Finding, r.Fix, tt.want)
			}
			if !strings.Contains(r.Fix, tt.fixHas) {
				t.Errorf("fix %q lacks %q", r.Fix, tt.fixHas)
			}
			if !strings.Contains(r.Finding, tt.findHas) {
				t.Errorf("finding %q lacks %q", r.Finding, tt.findHas)
			}
			if (r.Status == Warn || r.Status == Fail) && r.Fix == "" {
				t.Errorf("%s without a fix", r.Status)
			}
		})
	}
}

func TestFrontend(t *testing.T) {
	gitkeep := fstest.MapFS{".gitkeep": {}}
	tests := []struct {
		name     string
		sys      func(*fakeSys)
		frontend fs.FS
		want     Status
		fixHas   string
	}{
		{name: "built", frontend: builtFrontend, want: OK},
		{name: "not built, dashboard on", frontend: gitkeep, want: Fail, fixHas: "make web"},
		{name: "nil", frontend: nil, want: Fail, fixHas: "make web"},
		{name: "no npm", sys: func(f *fakeSys) { f.paths["npm"] = false }, frontend: gitkeep, want: Fail, fixHas: "apt-get install -y nodejs npm"},
		{name: "not built, CLI only", sys: func(f *fakeSys) { f.files[EnvFile] = "WSM_SERVE_FLAGS=\n" }, frontend: gitkeep, want: Warn, fixHas: "make web"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := healthy()
			sys.paths["npm"] = true
			if tt.sys != nil {
				tt.sys(sys)
			}
			var r Result
			for _, x := range runWith(sys, healthyAPI(), "", tt.frontend) {
				if x.ID == "frontend" {
					r = x
				}
			}
			if r.Status != tt.want || !strings.Contains(r.Fix, tt.fixHas) {
				t.Errorf("frontend = %+v, want %s with fix containing %q", r, tt.want, tt.fixHas)
			}
			if tt.name == "built" || tt.name == "no npm" {
				return
			}
			if strings.Contains(r.Fix, "apt-get") {
				t.Errorf("fix %q asks to install npm, which is there", r.Fix)
			}
		})
	}
}

func TestParseEnvFile(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"WSM_SERVE_FLAGS=--a b\n", "--a b"},
		{"WSM_SERVE_FLAGS=\"--a b\"\n", "--a b"},
		{"WSM_SERVE_FLAGS='--a \"b\"'\n", "--a \"b\""},
		{"  WSM_SERVE_FLAGS = --a\n", "--a"},
		{"#WSM_SERVE_FLAGS=--x\nWSM_SERVE_FLAGS=--a\n", "--a"},
		{"; c\nWSM_SERVE_FLAGS=--a \\\n--b\n", "--a --b"},
		{"WSM_SERVE_FLAGS=\"--a \\\"b\\\"\"\n", "--a \"b\""},
		{"OTHER=1\n", ""},
	}
	for _, tt := range tests {
		if got := parseEnvFile([]byte(tt.in))["WSM_SERVE_FLAGS"]; got != tt.want {
			t.Errorf("parseEnvFile(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{"dash.example.com": "example.com", "example.com": "example.com",
		"a.b.example.net": "example.net", "localhost": "localhost"} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPodmanMajor(t *testing.T) {
	for in, want := range map[string]int{"podman version 5.7.0\n": 5, "podman version 4.9.3": 4, "": 0, "garbage x.y": 0} {
		if got, _ := podmanMajor(in); got != want {
			t.Errorf("podmanMajor(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestProcMountOptions(t *testing.T) {
	// The last /proc mount is the one in effect.
	mi := "24 1 0:22 / /proc rw - proc proc rw\n30 24 0:22 / /proc rw - proc proc rw,hidepid=invisible,gid=5\n" +
		"40 1 0:30 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw\n"
	opts, found := procMountOptions([]byte(mi))
	if !found || opts["hidepid"] != "invisible" || opts["gid"] != "5" {
		t.Errorf("procMountOptions = %v, %v", opts, found)
	}
	if _, found := procMountOptions([]byte("1 0 0:1 / / rw - ext4 /dev/sda rw\n")); found {
		t.Error("found /proc in a mountinfo without it")
	}
}

func TestOutput(t *testing.T) {
	rs := []Result{ok("os", "Ubuntu"), fail("hidepid", "do this", "broken"), skip("api", "not active")}
	var b bytes.Buffer
	if err := WriteText(&b, "v1", rs); err != nil {
		t.Fatal(err)
	}
	want := "wsm doctor (wsm v1)\nOK    os       Ubuntu\nFAIL  hidepid  broken\n               fix: do this\nSKIP  api      not active\n" +
		"summary: 1 OK, 0 WARN, 1 FAIL, 1 SKIP\n"
	if b.String() != want {
		t.Errorf("WriteText:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	if err := WriteJSON(&b, "v1", rs); err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(b.Bytes(), &rep); err != nil || len(rep.Results) != 3 || rep.Summary[Fail] != 1 || rep.Results[1].Fix != "do this" {
		t.Errorf("WriteJSON = %s, %v", b.String(), err)
	}
	if !Failed(rs) || Failed(rs[:1]) {
		t.Error("Failed")
	}
}

// TestNoSecrets checks that nothing doctor prints comes from a secret:
// it never reads the key file or the database, and prints only the
// serve flags from wsm.env.
func TestNoSecrets(t *testing.T) {
	sys := healthy()
	sys.files[EnvFile] += "SOME_TOKEN=supersecret\n"
	reads := map[string]bool{}
	rec := &recordingSys{fakeSys: sys, reads: reads}
	rs := Run(context.Background(), Config{Sys: rec, API: healthyAPI(), ParseServeFlags: fakeServeFlags, Version: "v1", Project: "app",
		Frontend: builtFrontend})
	var b bytes.Buffer
	if err := WriteJSON(&b, "v1", rs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "supersecret") {
		t.Error("output contains a value from wsm.env besides WSM_SERVE_FLAGS")
	}
	for path := range reads {
		if strings.HasPrefix(path, StateDir+"/") {
			t.Errorf("doctor read %s", path)
		}
	}
}

type recordingSys struct {
	*fakeSys
	reads map[string]bool
}

func (r *recordingSys) ReadFile(path string) ([]byte, error) {
	r.reads[path] = true
	return r.fakeSys.ReadFile(path)
}
