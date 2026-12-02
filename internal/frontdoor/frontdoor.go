// Package frontdoor puts each project's control-room board and webhooks on
// the internet behind wsm (ADR 0028, spike 08).
//
// A board host (<project>.<board domain>) works like a preview host (ADR
// 0017): without a valid __Host-wsm_board cookie the browser goes to the
// dashboard's /board-auth, which hands over a one-time token. With the
// cookie, the request goes to the control room's Paperclip with the owner's
// trusted Cloud headers, so the owner never sees a second login. Paperclip
// then skips its own CSRF check and checks no Origin on its WebSocket, so
// the board proxy demands the board's own origin on every unsafe method and
// every upgrade.
//
// A webhook host (<project>.<hook domain>) passes only POST requests on
// Paperclip's webhook routes, without any identity, within size and rate
// limits. Paperclip checks each provider's signature.
//
// Both send to the board port on 127.0.0.1 only after checking that the
// control room's UID owns the socket that listens there.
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JCombee/wsm/internal/auth"
	"github.com/JCombee/wsm/internal/db"
)

// Paths and limits.
const (
	// AuthPath on a board host exchanges a token for the board cookie.
	AuthPath = "/__wsm/auth"
	// ReservedPath on board hosts belongs to wsm and is never forwarded.
	ReservedPath = "/__wsm/"
	// MaxHeaderBytes bounds request and upstream response headers.
	MaxHeaderBytes = 64 << 10
	// HookBodyLimit caps a webhook's body.
	HookBodyLimit = 1 << 20
	// HookRatePerMinute and HookBurst limit webhooks per host.
	HookRatePerMinute = 60
	HookBurst         = 20

	wsmCookiePrefix   = "__host-wsm_"
	cloudHeaderPrefix = "x-paperclip-cloud-"
	dialTimeout       = 5 * time.Second
	headerTimeout     = 120 * time.Second
)

// Errors a Resolver returns.
var (
	// ErrNoControlRoom: the project does not exist or has no control
	// room. The front door answers 404.
	ErrNoControlRoom = errors.New("no such control room")
	// ErrNotRunning: the control room is not enabled, or has no secrets
	// yet. The front door answers 503.
	ErrNotRunning = errors.New("the control room is not running")
)

// Upstream is where a project's board listens, and who must own that
// socket.
type Upstream struct {
	// UID is the control room's UID; its pasta process owns the listener.
	UID  int
	Port int
	// Headers are the trusted Cloud headers for the board; nil for
	// webhooks. They carry the tenant token.
	Headers http.Header
}

// Resolver finds the upstream of a project by slug. identity asks for the
// trusted headers; without it, Headers stays nil. It returns
// ErrNoControlRoom or ErrNotRunning (possibly wrapped) when it cannot.
type Resolver func(ctx context.Context, slug string, identity bool) (Upstream, error)

// Event is one decision of the front door, logged as one JSON line. It
// never holds a query string, a header value, a cookie or a token.
type Event struct {
	Kind     string `json:"kind"` // board or hook
	Host     string `json:"host"`
	Project  string `json:"project,omitempty"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Upgrade  bool   `json:"upgrade,omitempty"`
	Decision string `json:"decision"`
	Status   int    `json:"status"`
	Note     string `json:"note,omitempty"`
}

// door is what Board and Hooks share.
type door struct {
	kind    string
	domain  string
	resolve Resolver
	logf    func(format string, args ...any)
	rp      *httputil.ReverseProxy
	// checkOwner checks the listener's owner on each new connection;
	// tests replace it.
	checkOwner func(uid, port int) error
}

type ctxKey struct{}

// fwd travels in the request's context from ServeHTTP to the proxy's
// hooks and back.
type fwd struct {
	up     Upstream
	status int
	note   string
}

func fwdOf(ctx context.Context) *fwd {
	f, _ := ctx.Value(ctxKey{}).(*fwd)
	if f == nil {
		f = &fwd{}
	}
	return f
}

func newDoor(kind, domain string, resolve Resolver, checkOwner func(uid, port int) error, logf func(string, ...any),
	rewrite func(*httputil.ProxyRequest), modify func(*http.Response) error) *door {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	d := &door{kind: kind, domain: domain, resolve: resolve, logf: logf, checkOwner: checkOwner}
	dialer := &net.Dialer{Timeout: dialTimeout}
	transport := &http.Transport{
		Proxy: nil,
		// A connection is checked once, when it is made. The pool keys
		// connections by address, and a board port belongs to one UID, so
		// a pooled connection stays tied to the socket that was checked.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			up := fwdOf(ctx).up
			if addr != "127.0.0.1:"+strconv.Itoa(up.Port) {
				return nil, fmt.Errorf("frontdoor: dial %s: not the board port", addr)
			}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if err := d.checkOwner(up.UID, up.Port); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		},
		ResponseHeaderTimeout:  headerTimeout,
		MaxResponseHeaderBytes: MaxHeaderBytes,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        90 * time.Second,
	}
	d.rp = &httputil.ReverseProxy{
		Rewrite:        rewrite,
		ModifyResponse: modify,
		Transport:      transport,
		FlushInterval:  100 * time.Millisecond,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			f := fwdOf(r.Context())
			f.status, f.note = http.StatusBadGateway, "upstream error"
			d.logf("frontdoor %s %s: %v", normalizeHost(r.Host), cut(r.URL.Path, 200), err)
			plain(w, http.StatusBadGateway, "the board does not answer")
		},
	}
	return d
}

func (d *door) audit(ev Event) {
	ev.Path = cut(ev.Path, 200)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	d.logf("frontdoor: %s", line)
}

func (d *door) event(r *http.Request, host, slug string) Event {
	return Event{Kind: d.kind, Host: cut(host, 200), Project: slug, Method: cut(r.Method, 16), Path: r.URL.Path, Upgrade: isUpgrade(r)}
}

func (d *door) respond(w http.ResponseWriter, ev Event, status int, decision, msg string) {
	ev.Decision, ev.Status = decision, status
	d.audit(ev)
	plain(w, status, msg)
}

func (d *door) redirect(w http.ResponseWriter, r *http.Request, ev Event, decision, location string) {
	ev.Decision, ev.Status = decision, http.StatusSeeOther
	d.audit(ev)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// forward resolves the project's upstream and proxies r there.
func (d *door) forward(w http.ResponseWriter, r *http.Request, ev Event, identity bool) {
	up, err := d.resolve(r.Context(), ev.Project, identity)
	switch {
	case errors.Is(err, ErrNoControlRoom), errors.Is(err, db.ErrNotFound):
		d.respond(w, ev, http.StatusNotFound, "deny", "unknown host")
		return
	case errors.Is(err, ErrNotRunning):
		d.respond(w, ev, http.StatusServiceUnavailable, "not-running", "the control room is not running")
		return
	case err != nil:
		d.logf("frontdoor %s: %v", ev.Host, err)
		d.respond(w, ev, http.StatusInternalServerError, "error", "internal error")
		return
	case identity && len(up.Headers) == 0:
		// Never forward to a board without the owner's identity.
		d.respond(w, ev, http.StatusServiceUnavailable, "not-running", "the control room is not running")
		return
	}
	f := &fwd{up: up}
	d.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, f)))
	ev.Decision, ev.Status, ev.Note = "forward", f.status, f.note
	d.audit(ev)
}

// upstream points the outgoing request at the board port and replaces
// every identity and forwarding header the client sent.
func upstream(pr *httputil.ProxyRequest) {
	up := fwdOf(pr.In.Context()).up
	pr.SetURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(up.Port)})
	// Paperclip builds links from the Host header.
	pr.Out.Host = pr.In.Host
	// ReverseProxy with Rewrite has already removed the client's
	// X-Forwarded-* headers.
	pr.Out.Header.Del("Forwarded")
	pr.Out.Header.Del("Authorization")
	dropHeaders(pr.Out.Header, cloudHeaderPrefix)
	pr.SetXForwarded()
	pr.Out.Header.Set("X-Forwarded-Proto", "https")
}

// ---- boards -------------------------------------------------------------------

// Board serves every <project>.<board domain> host.
type Board struct {
	auth *auth.Service
	*door
}

// NewBoard returns the board proxy for a's board domain. checkOwner checks
// that uid owns the listener on 127.0.0.1:port; nil means
// controlroom.CheckBoardListener.
func NewBoard(a *auth.Service, resolve Resolver, checkOwner func(uid, port int) error, logf func(string, ...any)) *Board {
	b := &Board{auth: a}
	b.door = newDoor("board", a.BoardDomain(), resolve, ownerCheck(checkOwner), logf, rewriteBoard, modifyBoard)
	return b
}

func (b *Board) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	slug, ok := auth.ParseProjectHost(host, b.domain)
	ev := b.event(r, host, slug)
	if !ok {
		b.respond(w, ev, http.StatusNotFound, "deny", "unknown host")
		return
	}
	switch {
	case r.URL.Path == AuthPath:
		b.authorize(w, r, host, ev)
		return
	case strings.HasPrefix(r.URL.Path, ReservedPath):
		b.respond(w, ev, http.StatusNotFound, "deny", "not found")
		return
	}
	if !b.hasSession(r, host) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !ev.Upgrade {
			q := url.Values{"host": {host}, "next": {auth.SafeNext(r.URL.RequestURI())}}
			b.redirect(w, r, ev, "login-redirect", b.auth.Origin()+"/board-auth?"+q.Encode())
			return
		}
		b.respond(w, ev, http.StatusUnauthorized, "no-session", "log in through the dashboard first")
		return
	}
	// Paperclip skips its CSRF check for trusted Cloud identities and
	// checks no Origin on WebSocket upgrades (spike 08). The identity the
	// proxy injects is ambient, so the board's own origin is required.
	if (ev.Upgrade || !safeMethod(r.Method)) && !sameOrigin(r, "https://"+host) {
		b.respond(w, ev, http.StatusForbidden, "origin-deny", "cross-origin request refused")
		return
	}
	b.forward(w, r, ev, true)
}

// authorize exchanges a one-time token for the board cookie.
func (b *Board) authorize(w http.ResponseWriter, r *http.Request, host string, ev Event) {
	if r.Method != http.MethodGet {
		b.respond(w, ev, http.StatusMethodNotAllowed, "deny", "method not allowed")
		return
	}
	q := r.URL.Query()
	value, err := b.auth.ConsumeBoardToken(r.Context(), q.Get("token"), host)
	if err != nil {
		b.respond(w, ev, http.StatusForbidden, "token-invalid", "this board link is invalid or expired; open the board from the dashboard again")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: auth.BoardCookie, Value: value, Path: "/",
		MaxAge: int(auth.BoardTTL.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	b.redirect(w, r, ev, "session", auth.SafeNext(q.Get("next")))
}

func (b *Board) hasSession(r *http.Request, host string) bool {
	for _, c := range r.CookiesNamed(auth.BoardCookie) {
		if b.auth.BoardSessionValid(r.Context(), c.Value, host) {
			return true
		}
	}
	return false
}

func rewriteBoard(pr *httputil.ProxyRequest) {
	upstream(pr)
	stripCookies(pr.Out.Header, isWsmCookie)
	for k, vs := range fwdOf(pr.In.Context()).up.Headers {
		pr.Out.Header[k] = append([]string(nil), vs...)
	}
}

func modifyBoard(resp *http.Response) error {
	f := fwdOf(resp.Request.Context())
	f.status = resp.StatusCode
	dropSetCookies(resp.Header, isWsmCookie)
	if dropHeaders(resp.Header, "access-control-") {
		f.note = "cors-dropped"
	}
	return nil
}

// ---- webhooks -----------------------------------------------------------------

// Hooks serves every <project>.<hook domain> host.
type Hooks struct {
	*door
	limit *limiter
}

// NewHooks returns the webhook proxy for domain. now may be nil.
func NewHooks(domain string, resolve Resolver, checkOwner func(uid, port int) error, now func() time.Time, logf func(string, ...any)) *Hooks {
	if now == nil {
		now = time.Now
	}
	return &Hooks{
		door:  newDoor("hook", domain, resolve, ownerCheck(checkOwner), logf, rewriteHook, modifyHook),
		limit: newLimiter(HookRatePerMinute, HookBurst, now),
	}
}

func (h *Hooks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	slug, ok := auth.ParseProjectHost(host, h.domain)
	ev := h.event(r, host, slug)
	if !ok {
		h.respond(w, ev, http.StatusNotFound, "deny", "unknown host")
		return
	}
	if !HookAllowed(r) {
		h.respond(w, ev, http.StatusNotFound, "deny", "not found")
		return
	}
	// Only a project with a control room gets a rate bucket, so junk
	// host names under the wildcard cannot crowd out a real one.
	if _, err := h.resolve(r.Context(), slug, false); errors.Is(err, ErrNoControlRoom) || errors.Is(err, db.ErrNotFound) {
		h.respond(w, ev, http.StatusNotFound, "deny", "unknown host")
		return
	}
	if !h.limit.allow(host) {
		h.respond(w, ev, http.StatusTooManyRequests, "rate-limit", "too many requests")
		return
	}
	if r.ContentLength > HookBodyLimit {
		h.respond(w, ev, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, HookBodyLimit+1))
	if err != nil {
		h.respond(w, ev, http.StatusBadRequest, "deny", "unreadable request body")
		return
	}
	if len(body) > HookBodyLimit {
		h.respond(w, ev, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	h.forward(w, r, ev, false)
}

func rewriteHook(pr *httputil.ProxyRequest) {
	upstream(pr)
	pr.Out.Header.Del("Cookie")
}

func modifyHook(resp *http.Response) error {
	fwdOf(resp.Request.Context()).status = resp.StatusCode
	dropSetCookies(resp.Header, func(string) bool { return true })
	dropHeaders(resp.Header, "access-control-")
	return nil
}

// ---- helpers ------------------------------------------------------------------

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return h
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func plain(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin requires exactly one Origin header, equal to want.
func sameOrigin(r *http.Request, want string) bool {
	v := r.Header.Values("Origin")
	return len(v) == 1 && v[0] == want
}

// isUpgrade reports whether r asks for a protocol upgrade.
func isUpgrade(r *http.Request) bool {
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

// isWsmCookie matches every __Host-wsm_* name, in any case.
func isWsmCookie(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), wsmCookiePrefix)
}

// dropHeaders removes every header whose lowercase name starts with
// prefix, and reports whether it removed any.
func dropHeaders(h http.Header, prefix string) bool {
	dropped := false
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), prefix) {
			delete(h, k)
			dropped = true
		}
	}
	return dropped
}

// stripCookies removes the cookies that drop matches from the Cookie
// headers.
func stripCookies(h http.Header, drop func(string) bool) {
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

// dropSetCookies removes the Set-Cookie lines whose name drop matches.
func dropSetCookies(h http.Header, drop func(string) bool) {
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

// limiter is a token bucket per host.
type limiter struct {
	mu      sync.Mutex
	now     func() time.Time
	perSec  float64
	burst   float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// maxBuckets bounds the limiter's memory. Buckets exist only for projects
// with a control room; at the bound, one other bucket makes room.
const maxBuckets = 4096

func newLimiter(perMinute, burst int, now func() time.Time) *limiter {
	return &limiter{now: now, perSec: float64(perMinute) / 60, burst: float64(burst), buckets: map[string]*bucket{}}
}

// allow takes one token for key, if there is one.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.perSec
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
