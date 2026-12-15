package doctor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	caddyFix   = "see deploy/Caddyfile.example and docs/guide/domains-and-tls.md"
	envFix     = "edit WSM_SERVE_FLAGS in " + EnvFile + ", then sudo systemctl restart wsm; see docs/guide/domains-and-tls.md"
	serveFlags = "WSM_SERVE_FLAGS"
)

// parseEnvFile reads KEY=VALUE lines the way systemd's EnvironmentFile=
// does for the values wsm uses: comments, quotes and line continuations.
func parseEnvFile(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var pending string
	for sc.Scan() {
		line := pending + sc.Text()
		pending = ""
		if strings.HasSuffix(line, `\`) {
			pending = strings.TrimSuffix(line, `\`)
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		out[strings.TrimSpace(k)] = unquote(strings.TrimSpace(v))
	}
	return out
}

// unquote removes one pair of matching quotes; inside double quotes a
// backslash escapes the next character.
func unquote(v string) string {
	if len(v) < 2 || (v[0] != '"' && v[0] != '\'') || v[len(v)-1] != v[0] {
		return v
	}
	q, v := v[0], v[1:len(v)-1]
	if q == '\'' {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// checkEnv: WSM_SERVE_FLAGS passes the same checks as "wsm serve", and
// each front-door domain has its own registrable domain.
func (r *runner) checkEnv(context.Context) []Result {
	data, err := r.sys.ReadFile(EnvFile)
	if err != nil {
		if permissionDenied(err) {
			return one(skip("serve-flags", "cannot read %s: run as root", EnvFile))
		}
		return one(skip("serve-flags", "no %s to check", EnvFile))
	}
	// systemd splits an unquoted $WSM_SERVE_FLAGS at whitespace.
	args := strings.Fields(parseEnvFile(data)[serveFlags])
	cfg, err := r.cfg.ParseServeFlags(args)
	if err != nil {
		return one(fail("serve-flags", envFix, "wsm serve refuses %s: %v", serveFlags, err))
	}
	r.serve = &cfg
	if cfg.DashboardHost == "" {
		return one(warn("serve-flags", envFix,
			"no --dashboard-host: wsm runs without dashboard, previews, boards and webhooks (CLI only)"))
	}
	out := []Result{ok("serve-flags", "%s is valid: %s", serveFlags, strings.Join(args, " "))}
	if cfg.BoardDomain == "" || cfg.HookDomain == "" {
		out = append(out, warn("front-door", envFix,
			"no --board-domain or --hook-domain: control-room boards or webhooks are not reachable (ADR 0028)"))
	}
	return append(out, checkRegistrable(cfg)...)
}

// checkFrontend: this wsm binary embeds the dashboard frontend, which
// "make web" builds and "make build" embeds. Without it the dashboard only
// asks for make web, so nobody can enroll a passkey or open a board.
func (r *runner) checkFrontend(context.Context) []Result {
	if r.cfg.Frontend != nil {
		if _, err := fs.Stat(r.cfg.Frontend, "index.html"); err == nil {
			return one(ok("frontend", "this wsm binary embeds the dashboard frontend"))
		}
	}
	fix := "make web && make build && sudo deploy/install.sh --bin bin"
	if _, err := r.sys.LookPath("npm"); err != nil {
		fix = "sudo apt-get install -y nodejs npm, then " + fix + " (npm is not installed)"
	}
	if r.serve != nil && r.serve.DashboardHost != "" {
		return one(fail("frontend", fix, "this wsm binary has no dashboard frontend: the dashboard cannot enroll passkeys or open boards"))
	}
	return one(warn("frontend", fix, "this wsm binary has no dashboard frontend; you need it once you turn on the dashboard"))
}

// registrable approximates a name's registrable domain by its last two
// labels; the public suffix list would be a new dependency (ADR 0032).
func registrable(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// checkRegistrable warns when two front-door names share a registrable
// domain: cookies and passkeys of one could then reach the other (ADR
// 0017, 0028).
func checkRegistrable(cfg ServeConfig) []Result {
	type named struct{ name, host string }
	all := []named{{"dashboard host", cfg.DashboardHost}}
	for _, d := range []named{{"preview domain", cfg.PreviewDomain}, {"board domain", cfg.BoardDomain}, {"hook domain", cfg.HookDomain}} {
		if d.host != "" {
			all = append(all, d)
		}
	}
	var shared []string
	for i, a := range all {
		for _, b := range all[i+1:] {
			if registrable(a.host) == registrable(b.host) {
				shared = append(shared, fmt.Sprintf("the %s and the %s share %s", a.name, b.name, registrable(a.host)))
			}
		}
	}
	if len(shared) > 0 {
		return one(warn("registrable", "give the preview, board and hook domains each their own registrable domain (ADR 0017, 0028); "+envFix,
			"%s (checked by the last two labels)", strings.Join(shared, "; ")))
	}
	return one(ok("registrable", "the dashboard and each domain have their own registrable domain (by the last two labels)"))
}

// checkDomains: the dashboard host and a name under each wildcard domain
// resolve to this host. NAT and hairpin setups differ, so only WARN.
func (r *runner) checkDomains(ctx context.Context) []Result {
	if r.serve == nil || (r.serve.DashboardHost == "" && r.serve.AdminMCPHost == "") {
		return one(skip("domains", "no dashboard configured"))
	}
	addrs, _ := r.sys.HostAddrs()
	var names []string
	if r.serve.DashboardHost != "" {
		names = append(names, r.serve.DashboardHost)
	}
	if r.serve.AdminMCPHost != "" {
		names = append(names, r.serve.AdminMCPHost)
	}
	for _, d := range []string{r.serve.PreviewDomain, r.serve.BoardDomain, r.serve.HookDomain} {
		if d != "" {
			names = append(names, "doctor-check."+d)
		}
	}
	var out []Result
	for _, name := range names {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := r.sys.LookupHost(lctx, name)
		cancel()
		id := "dns " + name
		fix := "add an A/AAAA record for " + name + " (a wildcard record for the domain) and the matching Caddyfile block; " + caddyFix
		if err != nil {
			out = append(out, warn(id, fix, "%s does not resolve: %v", name, err))
			continue
		}
		local := slices.ContainsFunc(got, func(s string) bool {
			a, err := netip.ParseAddr(s)
			return err == nil && slices.Contains(addrs, a.Unmap())
		})
		if !local {
			out = append(out, warn(id, fix+" (behind NAT this is expected)",
				"%s resolves to %s, not to an address of this host", name, strings.Join(got, ", ")))
			continue
		}
		out = append(out, ok(id, "%s resolves to this host", name))
	}
	return out
}

// checkProxy: something serves HTTPS on port 443, and wsm's loopback
// listeners answer for the flags that are on.
func (r *runner) checkProxy(ctx context.Context) []Result {
	if r.serve == nil || len(r.serve.Listeners) == 0 {
		return one(skip("proxy", "no dashboard configured"))
	}
	var out []Result
	if r.dial(ctx, "127.0.0.1:443") != nil && r.dial(ctx, "[::1]:443") != nil {
		out = append(out, warn("proxy :443", "install Caddy (or another TLS proxy) for the four hosts; "+caddyFix,
			"nothing listens on port 443 on this host"))
	} else {
		out = append(out, ok("proxy :443", "something listens on port 443"))
	}
	for _, l := range r.serve.Listeners {
		id := "listener " + l.Name
		switch {
		case !r.wsmActive:
			out = append(out, skip(id, "wsm.service is not active"))
		case r.dial(ctx, l.Addr) != nil:
			out = append(out, fail(id, "sudo systemctl restart wsm; see journalctl -u wsm",
				"wsm's %s listener does not answer on %s", l.Name, l.Addr))
		default:
			out = append(out, ok(id, "wsm's %s listener answers on %s", l.Name, l.Addr))
		}
	}
	return out
}

func (r *runner) dial(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return r.sys.Dial(ctx, addr)
}

// checkAPI: the running manager answers on its socket. A connection to the
// socket activates wsm.service, so doctor asks only when it already runs.
func (r *runner) checkAPI(ctx context.Context) []Result {
	switch {
	case r.cfg.API == nil:
		r.apiSkip = "no API client"
	case !r.wsmActive:
		r.apiSkip = "wsm.service is not active"
	}
	if r.apiSkip != "" {
		return one(skip("api", "%s", r.apiSkip))
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	st, err := r.cfg.API.Status(ctx)
	if err != nil {
		if permissionDenied(err) {
			r.apiSkip = "cannot open " + APISocket + ": add yourself to wsm-admin, or run as root"
			return one(skip("api", "%s", r.apiSkip))
		}
		r.apiSkip = "the API did not answer"
		return one(fail("api", "see journalctl -u wsm; an older wsm without GET /v1/status needs "+installFix,
			"the API did not answer: %v", err))
	}
	ps, err := r.cfg.API.Projects(ctx)
	if err != nil {
		r.apiSkip = "the API did not answer"
		return one(fail("api", "see journalctl -u wsm", "listing projects failed: %v", err))
	}
	r.api = r.cfg.API
	res := ok("api", "wsm %s answers; %d projects", st.Version, len(ps))
	if st.Version != r.cfg.Version {
		res = warn("api", "make build && "+installFix+" (it restarts wsm)",
			"the running wsm is %s, this binary is %s", st.Version, r.cfg.Version)
	}
	return one(res)
}

// checkPasskey: with a dashboard, at least one passkey is enrolled.
func (r *runner) checkPasskey(ctx context.Context) []Result {
	if r.api == nil {
		return one(skip("passkey", "%s", firstNonEmpty(r.apiSkip, "no API")))
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	st, err := r.api.Status(ctx)
	if err != nil {
		return one(fail("passkey", "see journalctl -u wsm", "status: %v", err))
	}
	if st.DashboardHost == "" {
		return one(skip("passkey", "the running wsm has no dashboard"))
	}
	if st.Passkeys == 0 {
		return one(warn("passkey", "wsm auth enroll, then open the link in a browser on https://"+st.DashboardHost,
			"no passkey is enrolled: nobody can log in to the dashboard or a board"))
	}
	return one(ok("passkey", "%d passkeys enrolled", st.Passkeys))
}

// checkAdminMCP: when the admin MCP is on, the running wsm serves it and an
// admin token exists. It sees only a count, never a token (ADR 0033).
func (r *runner) checkAdminMCP(ctx context.Context) []Result {
	if r.serve == nil || r.serve.AdminMCPHost == "" {
		return one(skip("admin-mcp", "the admin MCP is off (no --admin-mcp-host)"))
	}
	if r.api == nil {
		return one(skip("admin-mcp", "%s", firstNonEmpty(r.apiSkip, "no API")))
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	st, err := r.api.Status(ctx)
	if err != nil {
		return one(fail("admin-mcp", "see journalctl -u wsm", "status: %v", err))
	}
	switch {
	case st.AdminMCPHost == "":
		return one(warn("admin-mcp", "sudo systemctl restart wsm", "the running wsm does not serve the admin MCP on %s yet", r.serve.AdminMCPHost))
	case st.AdminTokens == 0:
		return one(warn("admin-mcp", "wsm admin-token create --name NAME, then see "+troubleshooter,
			"the admin MCP on https://%s/mcp has no active token: nobody can use it", st.AdminMCPHost))
	}
	return one(ok("admin-mcp", "the admin MCP on https://%s/mcp has %d active tokens", st.AdminMCPHost, st.AdminTokens))
}

// checkControlRoomImages: every control room has approved images.
func (r *runner) checkControlRoomImages(ctx context.Context) []Result {
	if r.api == nil {
		return one(skip("controlroom-images", "%s", firstNonEmpty(r.apiSkip, "no API")))
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	crs, err := r.api.ControlRooms(ctx)
	if err != nil {
		return one(fail("controlroom-images", "see journalctl -u wsm", "listing control rooms failed: %v", err))
	}
	if len(crs) == 0 {
		return one(skip("controlroom-images", "no control room yet; see docs/guide/paperclip.md"))
	}
	var missing []string
	for _, cr := range crs {
		if cr.Image == "" || cr.S3Image == "" {
			missing = append(missing, cr.Project)
		}
	}
	if len(missing) > 0 {
		return one(warn("controlroom-images", "wsm controlroom build, then wsm controlroom images PROJECT IMAGE_ID S3_IMAGE_ID",
			"no approved images for the control room of %s", strings.Join(missing, ", ")))
	}
	return one(ok("controlroom-images", "%d control rooms have approved images", len(crs)))
}
