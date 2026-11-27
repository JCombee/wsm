// Package frontdoor is the S4 spike's prototype of wsm's front door for
// Paperclip control rooms (plan-paperclip §6.3, §6.10, §13.2).
//
// One listener serves three kinds of host:
//   - the dashboard host: everything goes to wsm's dashboard, except
//     /board-auth, which hands a one-time token to a board host (in P4 this
//     becomes a wsm route, like /preview-auth in ADR 0017);
//   - a board host per project, <project>.<board domain>: only with a
//     __Host-wsm_board cookie, only same-origin for anything that is not a
//     safe method or that upgrades, and with the owner's trusted Paperclip
//     Cloud headers injected;
//   - a webhook host per project, <project>.<hook domain>: only Paperclip's
//     webhook routes, with no identity, no cookies and limits on size and
//     rate.
package frontdoor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

// Header is one trusted header the front door injects for a project.
type Header struct {
	Name  string
	Value string
}

// Project is one control room behind the front door.
type Project struct {
	// Upstream is Paperclip's loopback address, host:port.
	Upstream string `json:"upstream"`
	// HeadersFile holds the trusted headers, one "Name: value" per line.
	// Only x-paperclip-cloud-* names are allowed. It is read once at start.
	HeadersFile string `json:"headers_file"`

	headers []Header
}

// Config is the front door's configuration file.
type Config struct {
	DashboardHost     string              `json:"dashboard_host"`
	DashboardUpstream string              `json:"dashboard_upstream"`
	BoardDomain       string              `json:"board_domain"`
	HookDomain        string              `json:"hook_domain"`
	Projects          map[string]*Project `json:"projects"`
	AuditPath         string              `json:"audit_path"`
	HookBodyLimit     int64               `json:"hook_body_limit"`
	HookRatePerMinute int                 `json:"hook_rate_per_minute"`
	HookBurst         int                 `json:"hook_burst"`
}

// Defaults for the webhook limits (brief, decisions).
const (
	DefaultHookBodyLimit     = 1 << 20
	DefaultHookRatePerMinute = 60
	DefaultHookBurst         = 20
)

var (
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	slugRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	hdrNameRE = regexp.MustCompile(`^x-paperclip-cloud-[a-z0-9-]+$`)
)

// LoadConfig reads and checks a configuration file and the projects'
// header files.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	for slug, p := range c.Projects {
		if p == nil {
			return nil, fmt.Errorf("project %q: empty", slug)
		}
		f, err := os.Open(p.HeadersFile)
		if err != nil {
			return nil, fmt.Errorf("project %q: %w", slug, err)
		}
		p.headers, err = ParseHeaders(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("project %q: %s: %w", slug, p.HeadersFile, err)
		}
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	return &c, nil
}

// SetHeaders sets a project's trusted headers directly (tests).
func (p *Project) SetHeaders(h []Header) { p.headers = h }

// ParseHeaders reads "Name: value" lines. Names must be x-paperclip-cloud-*,
// the tenant token must be there, and no name may repeat.
func ParseHeaders(f io.Reader) ([]Header, error) {
	var out []Header
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if !ok || !hdrNameRE.MatchString(name) {
			// Never echo the line: it may hold a secret.
			return nil, errors.New("a line is not an x-paperclip-cloud-* header")
		}
		if value == "" || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("header %s: empty or invalid value", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("header %s: repeated", name)
		}
		seen[name] = true
		out = append(out, Header{Name: name, Value: value})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !seen["x-paperclip-cloud-tenant-token"] {
		return nil, errors.New("x-paperclip-cloud-tenant-token is missing")
	}
	return out, nil
}

// Check validates the configuration and fills in defaults.
func (c *Config) Check() error {
	for _, h := range []struct{ name, v string }{
		{"dashboard_host", c.DashboardHost}, {"board_domain", c.BoardDomain}, {"hook_domain", c.HookDomain},
	} {
		if !hostRE.MatchString(h.v) {
			return fmt.Errorf("%s %q is not a lowercase host name", h.name, h.v)
		}
	}
	// No host may sit under another's domain: each is its own namespace.
	names := []string{c.DashboardHost, c.BoardDomain, c.HookDomain}
	for i, a := range names {
		for j, b := range names {
			if i != j && (a == b || strings.HasSuffix(a, "."+b)) {
				return fmt.Errorf("%q and %q overlap", a, b)
			}
		}
	}
	if err := loopback(c.DashboardUpstream); err != nil {
		return fmt.Errorf("dashboard_upstream: %w", err)
	}
	if len(c.Projects) == 0 {
		return errors.New("no projects")
	}
	for slug, p := range c.Projects {
		if !slugRE.MatchString(slug) || strings.Contains(slug, "--") {
			return fmt.Errorf("project slug %q is invalid", slug)
		}
		if err := loopback(p.Upstream); err != nil {
			return fmt.Errorf("project %q upstream: %w", slug, err)
		}
		if len(p.headers) == 0 {
			return fmt.Errorf("project %q: no trusted headers", slug)
		}
	}
	if c.HookBodyLimit <= 0 {
		c.HookBodyLimit = DefaultHookBodyLimit
	}
	if c.HookRatePerMinute <= 0 {
		c.HookRatePerMinute = DefaultHookRatePerMinute
	}
	if c.HookBurst <= 0 {
		c.HookBurst = DefaultHookBurst
	}
	return nil
}

// loopback accepts only host:port on 127.0.0.1 or ::1.
func loopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() || port == "" {
		return fmt.Errorf("%q is not a loopback address with a port", addr)
	}
	return nil
}
