package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Paths, cookies and limits.
const (
	// BoardAuthPath on the dashboard host hands a one-time token to a board
	// host. In P4 it becomes a route of wsm's dashboard.
	BoardAuthPath = "/board-auth"
	// AuthPath on a board host exchanges the token for the board cookie.
	AuthPath = "/__wsm/auth"
	// ReservedPath on board hosts belongs to the front door.
	ReservedPath = "/__wsm/"
	// BoardCookie is the front door's own cookie on a board host.
	BoardCookie = "__Host-wsm_board"
	// SessionCookie is wsm's dashboard session cookie (ADR 0016).
	SessionCookie = "__Host-wsm_session"
	// MaxHeaderBytes bounds request and upstream response headers.
	MaxHeaderBytes = 64 << 10

	wsmCookiePrefix   = "__host-wsm_"
	cloudHeaderPrefix = "x-paperclip-cloud-"
)

// SessionChecker reports whether a dashboard session cookie is live.
type SessionChecker interface {
	LoggedIn(ctx context.Context, sessionCookie string) (bool, error)
}

// Door is the front door: an http.Handler for every host it serves.
type Door struct {
	cfg     *Config
	store   *Store
	audit   *Audit
	checker SessionChecker
	limit   *limiter
	logf    func(string, ...any)

	dash, board, hook *httputil.ReverseProxy
}

// New returns a Door. now and logf may be nil.
func New(cfg *Config, store *Store, audit *Audit, checker SessionChecker, now func() time.Time, logf func(string, ...any)) *Door {
	if now == nil {
		now = time.Now
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	d := &Door{cfg: cfg, store: store, audit: audit, checker: checker, logf: logf,
		limit: newLimiter(cfg.HookRatePerMinute, cfg.HookBurst, now)}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout:  120 * time.Second,
		MaxResponseHeaderBytes: MaxHeaderBytes,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        90 * time.Second,
	}
	mk := func(rewrite func(*httputil.ProxyRequest), modify func(*http.Response) error) *httputil.ReverseProxy {
		return &httputil.ReverseProxy{Rewrite: rewrite, ModifyResponse: modify, Transport: transport,
			FlushInterval: 100 * time.Millisecond, ErrorHandler: d.proxyError}
	}
	d.dash = mk(d.rewriteDashboard, d.modifyDashboard)
	d.board = mk(d.rewriteBoard, d.modifyBoard)
	d.hook = mk(d.rewriteHook, d.modifyHook)
	return d
}

type kind int

const (
	kindUnknown kind = iota
	kindDashboard
	kindBoard
	kindHook
)

func (k kind) String() string {
	return [...]string{"unknown", "dashboard", "board", "hook"}[k]
}

// NormalizeHost lowercases a Host header and drops its port.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return h
}

// classify maps a normalized host to its kind and project.
func (c *Config) classify(host string) (kind, string) {
	if host == c.DashboardHost {
		return kindDashboard, ""
	}
	if label, ok := strings.CutSuffix(host, "."+c.BoardDomain); ok && c.known(label) {
		return kindBoard, label
	}
	if label, ok := strings.CutSuffix(host, "."+c.HookDomain); ok && c.known(label) {
		return kindHook, label
	}
	return kindUnknown, ""
}

func (c *Config) known(label string) bool {
	_, ok := c.Projects[label]
	return ok && !strings.Contains(label, ".")
}

func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := NormalizeHost(r.Host)
	k, proj := d.cfg.classify(host)
	ev := Event{Kind: k.String(), Host: cut(host, 200), Project: proj, Method: r.Method, Path: r.URL.Path, Upgrade: IsUpgrade(r)}
	switch k {
	case kindDashboard:
		d.serveDashboard(w, r, ev)
	case kindBoard:
		d.serveBoard(w, r, host, proj, ev)
	case kindHook:
		d.serveHook(w, r, host, proj, ev)
	default:
		d.respond(w, ev, http.StatusNotFound, "deny", "unknown host")
	}
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (d *Door) respond(w http.ResponseWriter, ev Event, status int, decision, msg string) {
	ev.Decision, ev.Status = decision, status
	d.audit.Log(ev)
	plain(w, status, msg)
}

func plain(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

func (d *Door) redirect(w http.ResponseWriter, r *http.Request, ev Event, decision, location string) {
	ev.Decision, ev.Status = decision, http.StatusSeeOther
	d.audit.Log(ev)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// ---- dashboard host ----------------------------------------------------------

func (d *Door) serveDashboard(w http.ResponseWriter, r *http.Request, ev Event) {
	if r.URL.Path == BoardAuthPath {
		d.boardAuth(w, r, ev)
		return
	}
	d.forward(d.dash, w, r, "", ev)
}

// boardAuth hands access to one board host: with a live dashboard session it
// mints a one-time token bound to that host and redirects there.
func (d *Door) boardAuth(w http.ResponseWriter, r *http.Request, ev Event) {
	if r.Method != http.MethodGet {
		d.respond(w, ev, http.StatusMethodNotAllowed, "deny", "method not allowed")
		return
	}
	q := r.URL.Query()
	target := NormalizeHost(q.Get("host"))
	k, proj := d.cfg.classify(target)
	if k != kindBoard || target != q.Get("host") {
		d.respond(w, ev, http.StatusBadRequest, "deny", "unknown board host")
		return
	}
	ev.Project = proj
	ok, err := d.loggedIn(r)
	if err != nil {
		d.logf("board-auth: session check: %v", err)
		d.respond(w, ev, http.StatusBadGateway, "error", "the dashboard does not answer")
		return
	}
	if !ok {
		d.redirect(w, r, ev, "login-required", "/")
		return
	}
	tok, err := d.store.NewToken(target)
	if err != nil {
		d.respond(w, ev, http.StatusInternalServerError, "error", "internal error")
		return
	}
	v := url.Values{"token": {tok}, "next": {SafeNext(q.Get("next"))}}
	d.redirect(w, r, ev, "token", "https://"+target+AuthPath+"?"+v.Encode())
}

func (d *Door) loggedIn(r *http.Request) (bool, error) {
	var firstErr error
	for _, c := range r.CookiesNamed(SessionCookie) {
		ok, err := d.checker.LoggedIn(r.Context(), c.Value)
		if ok {
			return true, nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return false, firstErr
}

// ---- board hosts -------------------------------------------------------------

func (d *Door) serveBoard(w http.ResponseWriter, r *http.Request, host, proj string, ev Event) {
	switch {
	case r.URL.Path == AuthPath:
		d.boardAuthorize(w, r, host, ev)
		return
	case strings.HasPrefix(r.URL.Path, ReservedPath):
		d.respond(w, ev, http.StatusNotFound, "deny", "not found")
		return
	}
	if !d.hasBoardSession(r, host) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !ev.Upgrade {
			v := url.Values{"host": {host}, "next": {SafeNext(r.URL.RequestURI())}}
			d.redirect(w, r, ev, "login-redirect", "https://"+d.cfg.DashboardHost+BoardAuthPath+"?"+v.Encode())
			return
		}
		d.respond(w, ev, http.StatusUnauthorized, "no-session", "log in through the dashboard first")
		return
	}
	// Paperclip skips its own CSRF check for trusted Cloud identities
	// (board-mutation-guard.ts) and checks no Origin on WebSocket upgrades
	// (live-events-ws.ts). The injected identity is ambient, so the front
	// door demands the board's own origin for both.
	if (ev.Upgrade || !safeMethod(r.Method)) && !sameOrigin(r, "https://"+host) {
		d.respond(w, ev, http.StatusForbidden, "origin-deny", "cross-origin request refused")
		return
	}
	d.forward(d.board, w, r, proj, ev)
}

// boardAuthorize exchanges a one-time token for the board cookie.
func (d *Door) boardAuthorize(w http.ResponseWriter, r *http.Request, host string, ev Event) {
	if r.Method != http.MethodGet {
		d.respond(w, ev, http.StatusMethodNotAllowed, "deny", "method not allowed")
		return
	}
	q := r.URL.Query()
	value, err := d.store.ConsumeToken(q.Get("token"), host)
	if err != nil {
		d.respond(w, ev, http.StatusForbidden, "token-invalid", "this board link is invalid or expired; open the board from the dashboard again")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: BoardCookie, Value: value, Path: "/",
		MaxAge: int(SessionTTL.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	d.redirect(w, r, ev, "session", SafeNext(q.Get("next")))
}

func (d *Door) hasBoardSession(r *http.Request, host string) bool {
	for _, c := range r.CookiesNamed(BoardCookie) {
		if d.store.SessionValid(c.Value, host) {
			return true
		}
	}
	return false
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin requires exactly one Origin header, equal to want.
func sameOrigin(r *http.Request, want string) bool {
	v := r.Header.Values("Origin")
	return len(v) == 1 && v[0] == want
}

// ---- webhook hosts -----------------------------------------------------------

// seg is one path segment of a webhook route: no escapes, and it cannot be
// "." or "..".
const seg = `[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}`

// HookRoutes are Paperclip's webhook routes (v2026.1117.0): chat and e-mail,
// voice, plugin webhooks and routine triggers. Only POST.
var HookRoutes = []*regexp.Regexp{
	regexp.MustCompile(`^/api/chat-webhooks/` + seg + `/` + seg + `$`),
	regexp.MustCompile(`^/api/voice-webhooks/` + seg + `/(events|tools)$`),
	regexp.MustCompile(`^/api/plugins/` + seg + `/webhooks/` + seg + `$`),
	regexp.MustCompile(`^/api/routine-triggers/public/` + seg + `/fire$`),
}

// HookAllowed reports whether a request may pass the webhook host.
func HookAllowed(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.RawPath != "" || IsUpgrade(r) {
		return false
	}
	for _, re := range HookRoutes {
		if re.MatchString(r.URL.Path) {
			return true
		}
	}
	return false
}

func (d *Door) serveHook(w http.ResponseWriter, r *http.Request, host, proj string, ev Event) {
	if !HookAllowed(r) {
		d.respond(w, ev, http.StatusNotFound, "deny", "not found")
		return
	}
	if !d.limit.allow(host) {
		d.respond(w, ev, http.StatusTooManyRequests, "rate-limit", "too many requests")
		return
	}
	limit := d.cfg.HookBodyLimit
	if r.ContentLength > limit {
		d.respond(w, ev, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		d.respond(w, ev, http.StatusBadRequest, "deny", "unreadable request body")
		return
	}
	if int64(len(body)) > limit {
		d.respond(w, ev, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	d.forward(d.hook, w, r, proj, ev)
}

// ---- forwarding --------------------------------------------------------------

type ctxKey struct{}

type fwd struct {
	project string
	status  int
	note    string
}

func fwdOf(ctx context.Context) *fwd {
	f, _ := ctx.Value(ctxKey{}).(*fwd)
	if f == nil {
		f = &fwd{}
	}
	return f
}

func (d *Door) forward(rp *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request, proj string, ev Event) {
	f := &fwd{project: proj}
	rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, f)))
	ev.Decision, ev.Status, ev.Note = "forward", f.status, f.note
	d.audit.Log(ev)
}

func (d *Door) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	f := fwdOf(r.Context())
	f.status, f.note = http.StatusBadGateway, "upstream error"
	d.logf("front door %s %s: %v", NormalizeHost(r.Host), r.URL.Path, err)
	plain(w, http.StatusBadGateway, "the upstream does not answer")
}

func (d *Door) upstream(pr *httputil.ProxyRequest, addr string) {
	pr.SetURL(&url.URL{Scheme: "http", Host: addr})
	// Paperclip and wsm build links from the Host header.
	pr.Out.Host = pr.In.Host
	// ReverseProxy has already removed the client's X-Forwarded-* headers.
	pr.Out.Header.Del("Forwarded")
	DropHeaders(pr.Out.Header, cloudHeaderPrefix)
	pr.SetXForwarded()
	pr.Out.Header.Set("X-Forwarded-Proto", "https")
}

func (d *Door) rewriteDashboard(pr *httputil.ProxyRequest) {
	d.upstream(pr, d.cfg.DashboardUpstream)
}

func (d *Door) rewriteBoard(pr *httputil.ProxyRequest) {
	p := d.cfg.Projects[fwdOf(pr.In.Context()).project]
	d.upstream(pr, p.Upstream)
	pr.Out.Header.Del("Authorization")
	StripCookies(pr.Out.Header, IsWsmCookie)
	for _, h := range p.headers {
		pr.Out.Header.Set(h.Name, h.Value)
	}
}

func (d *Door) rewriteHook(pr *httputil.ProxyRequest) {
	p := d.cfg.Projects[fwdOf(pr.In.Context()).project]
	d.upstream(pr, p.Upstream)
	pr.Out.Header.Del("Authorization")
	pr.Out.Header.Del("Cookie")
}

func (d *Door) modifyDashboard(resp *http.Response) error {
	fwdOf(resp.Request.Context()).status = resp.StatusCode
	return nil
}

func (d *Door) modifyBoard(resp *http.Response) error {
	f := fwdOf(resp.Request.Context())
	f.status = resp.StatusCode
	DropSetCookies(resp.Header, IsWsmCookie)
	if DropHeaders(resp.Header, "access-control-") {
		f.note = "cors-dropped"
	}
	return nil
}

func (d *Door) modifyHook(resp *http.Response) error {
	f := fwdOf(resp.Request.Context())
	f.status = resp.StatusCode
	DropSetCookies(resp.Header, func(string) bool { return true })
	DropHeaders(resp.Header, "access-control-")
	return nil
}

// ---- helpers -----------------------------------------------------------------

// IsUpgrade reports whether r asks for a protocol upgrade.
func IsUpgrade(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				return true
			}
		}
	}
	return false
}

// IsWsmCookie matches every __Host-wsm_* name, in any case.
func IsWsmCookie(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), wsmCookiePrefix)
}

// DropHeaders removes every header whose lowercase name starts with prefix,
// and reports whether it removed any.
func DropHeaders(h http.Header, prefix string) bool {
	dropped := false
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), prefix) {
			h.Del(k)
			dropped = true
		}
	}
	return dropped
}

// StripCookies removes the cookies that drop matches from the Cookie headers.
func StripCookies(h http.Header, drop func(string) bool) {
	var keep []string
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, _, _ := strings.Cut(part, "=")
			if drop(n) {
				continue
			}
			keep = append(keep, part)
		}
	}
	h.Del("Cookie")
	if len(keep) > 0 {
		h.Set("Cookie", strings.Join(keep, "; "))
	}
}

// DropSetCookies removes the Set-Cookie lines whose name drop matches.
func DropSetCookies(h http.Header, drop func(string) bool) {
	lines := h.Values("Set-Cookie")
	if len(lines) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, line := range lines {
		n, _, _ := strings.Cut(line, "=")
		if drop(n) {
			continue
		}
		h.Add("Set-Cookie", line)
	}
}

// SafeNext keeps a local path and turns anything else into "/" (wsm's
// auth.SafeNext).
func SafeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || len(next) > 2048 {
		return "/"
	}
	for _, c := range next {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return "/"
		}
	}
	return next
}

// ---- the dashboard session check ---------------------------------------------

// DashboardChecker asks wsm's dashboard whether a session cookie is live,
// with GET /auth/status (ADR 0016).
type DashboardChecker struct {
	Upstream string // loopback host:port of the dashboard
	Host     string // the dashboard host name
	Client   *http.Client
}

// LoggedIn implements SessionChecker.
func (c *DashboardChecker) LoggedIn(ctx context.Context, value string) (bool, error) {
	if value == "" || len(value) > 512 {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.Upstream+"/auth/status", nil)
	if err != nil {
		return false, err
	}
	req.Host = c.Host
	req.Header.Set("Cookie", SessionCookie+"="+value)
	resp, err := c.Client.Do(req)
	if err != nil {
		return false, fmt.Errorf("auth status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("auth status: HTTP %d", resp.StatusCode)
	}
	var st struct {
		LoggedIn bool `json:"logged_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
		return false, errors.New("auth status: invalid JSON")
	}
	return st.LoggedIn, nil
}
