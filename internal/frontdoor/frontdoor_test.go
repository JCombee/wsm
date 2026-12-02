package frontdoor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/auth"
	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/db"
)

const (
	dash        = "dash.wsm.test"
	boardDomain = "wsm-board.test"
	hookDomain  = "wsm-hooks.test"
	shop        = "shop." + boardDomain
	other       = "other." + boardDomain
	shopHook    = "shop." + hookDomain
	tenantToken = "tenant-secret-shop"
	crUID       = 60600
)

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r)
}

func (s *seen) last(t *testing.T) *http.Request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		t.Fatal("the upstream saw no request")
	}
	return s.reqs[len(s.reqs)-1]
}

func (s *seen) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logs) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type env struct {
	auth     *auth.Service
	store    *db.Store
	board    *Board
	hooks    *Hooks
	up       *seen
	clock    *clock
	log      *logs
	state    error // what the resolver returns
	noHeads  bool
	ownerErr error
}

func setup(t *testing.T) *env {
	t.Helper()
	sqlDB, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "wsm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	store := db.NewStore(sqlDB)
	a, err := auth.New(store, auth.Config{DashboardHost: dash, PreviewDomain: "wsm-preview.test",
		BoardDomain: boardDomain, HookDomain: hookDomain}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{auth: a, store: store, up: &seen{}, clock: &clock{t: time.Unix(1_800_000_000, 0)}, log: &logs{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c := r.Clone(context.Background())
		c.Body = io.NopCloser(strings.NewReader(string(body)))
		e.up.add(c)
		http.SetCookie(w, &http.Cookie{Name: auth.BoardCookie, Value: "set-by-paperclip"})
		http.SetCookie(w, &http.Cookie{Name: "__host-WSM_session", Value: "x"})
		http.SetCookie(w, &http.Cookie{Name: "pc", Value: "1"})
		w.Header().Set("Access-Control-Allow-Origin", "*")
		io.WriteString(w, "paperclip")
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	resolve := func(_ context.Context, slug string, identity bool) (Upstream, error) {
		if slug != "shop" && slug != "other" {
			return Upstream{}, ErrNoControlRoom
		}
		if e.state != nil {
			return Upstream{}, e.state
		}
		up := Upstream{UID: crUID, Port: port}
		if identity && !e.noHeads {
			up.Headers = http.Header{
				"X-Paperclip-Cloud-Tenant-Token": {tenantToken + "-" + slug},
				"X-Paperclip-Cloud-User-Id":      {"wsm-owner"},
			}
		}
		return up, nil
	}
	check := func(uid, p int) error {
		if uid != crUID || p != port {
			return fmt.Errorf("wrong listener %d:%d", uid, p)
		}
		return e.ownerErr
	}
	e.board = NewBoard(a, resolve, check, e.log.logf)
	e.hooks = NewHooks(hookDomain, resolve, check, e.clock.now, e.log.logf)
	return e
}

// serve sends r to the handler for its host, as wsm's listeners would.
func (e *env) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	if strings.HasSuffix(normalizeHost(r.Host), "."+hookDomain) {
		e.hooks.ServeHTTP(w, r)
	} else {
		e.board.ServeHTTP(w, r)
	}
	return w
}

// grant mints a board token in the store, as /board-auth does, and
// exchanges it on host for the board cookie.
func (e *env) grant(t *testing.T, host string) *http.Cookie {
	t.Helper()
	ctx := context.Background()
	u, err := e.store.EnsureUser(ctx, "owner", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token := "tok-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := e.store.CreatePreviewToken(ctx, auth.HashToken(token), u.ID, host, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://"+host+AuthPath+"?"+url.Values{"token": {token}, "next": {"/issues?x=1"}}.Encode(), nil)
	w := e.serve(r)
	if w.Code != 303 || w.Header().Get("Location") != "/issues?x=1" {
		t.Fatalf("auth: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if w := e.serve(r); w.Code != 403 {
		t.Errorf("token replay: %d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.BoardCookie {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" ||
				c.MaxAge != int(auth.BoardTTL.Seconds()) {
				t.Errorf("board cookie %+v", c)
			}
			return c
		}
	}
	t.Fatal("no board cookie")
	return nil
}

func TestBoardWithoutSession(t *testing.T) {
	e := setup(t)
	for _, tt := range []struct {
		name, method string
		upgrade      bool
		cookie       string
		want         int
	}{
		{"get", "GET", false, "", 303},
		{"head", "HEAD", false, "", 303},
		{"forged cookie", "GET", false, "forged", 303},
		{"post", "POST", false, "", 401},
		{"upgrade", "GET", true, "", 401},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, "https://"+shop+"/api/companies?x=1", nil)
			r.Header.Set("Origin", "https://"+shop)
			if tt.upgrade {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}
			if tt.cookie != "" {
				r.AddCookie(&http.Cookie{Name: auth.BoardCookie, Value: tt.cookie})
			}
			w := e.serve(r)
			if w.Code != tt.want {
				t.Fatalf("status %d, want %d", w.Code, tt.want)
			}
			if tt.want == 303 {
				loc, _ := url.Parse(w.Header().Get("Location"))
				if loc == nil || loc.Host != dash || loc.Path != "/board-auth" || loc.Query().Get("host") != shop ||
					loc.Query().Get("next") != "/api/companies?x=1" {
					t.Errorf("Location %q", w.Header().Get("Location"))
				}
			}
		})
	}
	if e.up.count() != 0 {
		t.Errorf("the upstream saw %d requests", e.up.count())
	}
}

func TestBoardTokens(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	u, err := e.store.EnsureUser(ctx, "owner", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	// A token for one board does not open another, and the try uses it up.
	if err := e.store.CreatePreviewToken(ctx, auth.HashToken("tok-a"), u.ID, shop, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{other, shop} {
		w := e.serve(httptest.NewRequest("GET", "https://"+host+AuthPath+"?token=tok-a", nil))
		if w.Code != 403 {
			t.Errorf("%s: %d", host, w.Code)
		}
	}
	// A preview token for a preview host is no board token.
	if _, err := e.auth.ConsumeBoardToken(ctx, "tok-a", "main--shop.wsm-preview.test"); err == nil {
		t.Error("board token accepted for a preview host")
	}
	// POST on the auth path.
	if w := e.serve(httptest.NewRequest("POST", "https://"+shop+AuthPath+"?token=x", nil)); w.Code != 405 {
		t.Errorf("POST auth: %d", w.Code)
	}
	// /__wsm/ is never forwarded, with or without a session.
	c := e.grant(t, shop)
	r := httptest.NewRequest("GET", "https://"+shop+"/__wsm/other", nil)
	r.AddCookie(c)
	if w := e.serve(r); w.Code != 404 {
		t.Errorf("/__wsm/other: %d", w.Code)
	}
	// The cookie is bound to its board.
	r = httptest.NewRequest("GET", "https://"+other+"/", nil)
	r.AddCookie(c)
	if w := e.serve(r); w.Code != 303 {
		t.Errorf("shop's cookie on other: %d", w.Code)
	}
	if e.up.count() != 0 {
		t.Errorf("the upstream saw %d requests", e.up.count())
	}
}

func TestBoardForwardsWithIdentity(t *testing.T) {
	e := setup(t)
	c := e.grant(t, shop)
	r := httptest.NewRequest("GET", "https://"+shop+"/api/companies", nil)
	r.Header.Add("Cookie", "theirs=1; "+c.Name+"="+c.Value+"; __Host-wsm_session=dash; __HOST-WSM_preview=p")
	r.Header.Set("Authorization", "Bearer client")
	r.Header.Set("Forwarded", "for=1.2.3.4")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-Host", "evil.test")
	r.Header.Set("X-Paperclip-Cloud-Tenant-Token", "client-token")
	r.Header.Set("x-paperclip-cloud-stack-role", "owner")
	r.Header.Set("X-Paperclip-Cloud-Company-Id", "x")
	w := e.serve(r)
	if w.Code != 200 || w.Body.String() != "paperclip" {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	got := e.up.last(t)
	if v := got.Header.Values("X-Paperclip-Cloud-Tenant-Token"); len(v) != 1 || v[0] != tenantToken+"-shop" {
		t.Errorf("tenant token %q", v)
	}
	for _, h := range []string{"X-Paperclip-Cloud-Stack-Role", "X-Paperclip-Cloud-Company-Id", "Authorization", "Forwarded"} {
		if v := got.Header.Get(h); v != "" {
			t.Errorf("%s reached Paperclip: %q", h, v)
		}
	}
	if ck := got.Header.Get("Cookie"); ck != "theirs=1" {
		t.Errorf("Cookie %q", ck)
	}
	if got.Host != shop || got.Header.Get("X-Forwarded-Proto") != "https" || got.Header.Get("X-Forwarded-Host") != shop ||
		strings.Contains(got.Header.Get("X-Forwarded-For"), "1.2.3.4") {
		t.Errorf("host %q, forwarded %q", got.Host, got.Header)
	}
	// Paperclip cannot set or clear wsm's cookies, and boards get no CORS.
	for _, sc := range w.Header().Values("Set-Cookie") {
		if isWsmCookie(strings.SplitN(sc, "=", 2)[0]) {
			t.Errorf("Set-Cookie %q passed", sc)
		}
	}
	if len(w.Header().Values("Set-Cookie")) != 1 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("response headers %q", w.Header())
	}
	// No token, cookie or tenant token in the log.
	for _, secret := range []string{c.Value, tenantToken, "client-token", "Bearer"} {
		if strings.Contains(e.log.all(), secret) {
			t.Errorf("log holds %q", secret)
		}
	}
	if !strings.Contains(e.log.all(), `"decision":"forward"`) {
		t.Errorf("log: %s", e.log.all())
	}
}

func TestBoardOrigin(t *testing.T) {
	e := setup(t)
	c := e.grant(t, shop)
	for _, tt := range []struct {
		name    string
		method  string
		upgrade bool
		origins []string
		want    int
	}{
		{"own post", "POST", false, []string{"https://" + shop}, 200},
		{"own upgrade", "GET", true, []string{"https://" + shop}, 200},
		{"get without origin", "GET", false, nil, 200},
		{"options foreign", "OPTIONS", false, []string{"https://evil.test"}, 200},
		{"other board", "POST", false, []string{"https://" + other}, 403},
		{"preview", "POST", false, []string{"https://main--shop.wsm-preview.test"}, 403},
		{"dashboard", "PATCH", false, []string{"https://" + dash}, 403},
		{"null", "DELETE", false, []string{"null"}, 403},
		{"http", "POST", false, []string{"http://" + shop}, 403},
		{"with port", "POST", false, []string{"https://" + shop + ":443"}, 403},
		{"none", "PUT", false, nil, 403},
		{"twice", "POST", false, []string{"https://" + shop, "https://" + shop}, 403},
		{"upgrade other board", "GET", true, []string{"https://" + other}, 403},
		{"upgrade none", "GET", true, nil, 403},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := e.up.count()
			r := httptest.NewRequest(tt.method, "https://"+shop+"/api/companies/1/events/ws", strings.NewReader("{}"))
			r.AddCookie(c)
			for _, o := range tt.origins {
				r.Header.Add("Origin", o)
			}
			if tt.upgrade {
				r.Header.Set("Connection", "keep-alive, Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}
			w := e.serve(r)
			// The test upstream does not upgrade; what counts is whether
			// the request reached it.
			reached := e.up.count() > before
			if tt.want == 403 && (w.Code != 403 || reached) {
				t.Errorf("status %d, reached %v", w.Code, reached)
			}
			if tt.want == 200 && !reached {
				t.Errorf("status %d, not forwarded", w.Code)
			}
		})
	}
}

func TestBoardUpstreamStates(t *testing.T) {
	e := setup(t)
	c := e.grant(t, shop)
	get := func() int {
		r := httptest.NewRequest("GET", "https://"+shop+"/", nil)
		r.AddCookie(c)
		return e.serve(r).Code
	}
	e.state = ErrNotRunning
	if got := get(); got != 503 {
		t.Errorf("not running: %d", got)
	}
	e.state = fmt.Errorf("wrapped: %w", ErrNoControlRoom)
	if got := get(); got != 404 {
		t.Errorf("no control room: %d", got)
	}
	e.state = errors.New("db down")
	if got := get(); got != 500 {
		t.Errorf("error: %d", got)
	}
	e.state = nil
	e.noHeads = true
	if got := get(); got != 503 {
		t.Errorf("no identity: %d", got)
	}
	e.noHeads = false
	// Someone else owns the listener: nothing reaches it.
	e.ownerErr = errors.New("port 21000 belongs to uid 1001")
	if got := get(); got != 502 {
		t.Errorf("foreign listener: %d", got)
	}
	if e.up.count() != 0 {
		t.Errorf("the upstream saw %d requests", e.up.count())
	}
	e.ownerErr = nil
	if got := get(); got != 200 {
		t.Errorf("owner back: %d", got)
	}
	// Unknown hosts.
	for _, host := range []string{"a.b." + boardDomain, boardDomain, "evil.test", "nope." + boardDomain} {
		if w := e.serve(httptest.NewRequest("GET", "https://"+host+"/", nil)); w.Code != 404 && host != "nope."+boardDomain {
			t.Errorf("%s: %d", host, w.Code)
		}
	}
}

func TestHookAllowed(t *testing.T) {
	for _, tt := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/api/chat-webhooks/pub1/slack", true},
		{"POST", "/api/chat-webhooks/pub1/agentmail", true},
		{"POST", "/api/voice-webhooks/pub1/events", true},
		{"POST", "/api/voice-webhooks/pub1/tools", true},
		{"POST", "/api/plugins/wsm.plugin/webhooks/push", true},
		{"POST", "/api/routine-triggers/public/pub1/fire", true},
		{"GET", "/api/chat-webhooks/pub1/slack", false},
		{"PUT", "/api/routine-triggers/public/pub1/fire", false},
		{"POST", "/api/companies", false},
		{"POST", "/api/chat-webhooks/pub1", false},
		{"POST", "/api/chat-webhooks/../slack", false},
		{"POST", "/api/chat-webhooks/./slack", false},
		{"POST", "/api/chat-webhooks/pub1/slack/extra", false},
		{"POST", "/api/voice-webhooks/pub1/other", false},
		{"POST", "/api/plugins/x/webhooks/../../companies", false},
		{"POST", "/api/chat-slack/oauth/callback", false},
		{"POST", "/api/chat-webhooks/pub%2F1/slack", false},
		{"POST", "/api/chat-webhooks/p%61b/slack", false},
		{"POST", "/", false},
	} {
		r := httptest.NewRequest(tt.method, "https://"+shopHook+tt.path, nil)
		if got := HookAllowed(r); got != tt.want {
			t.Errorf("%s %s = %v", tt.method, tt.path, got)
		}
	}
	up := httptest.NewRequest("POST", "https://"+shopHook+"/api/chat-webhooks/p/slack", nil)
	up.Header.Set("Connection", "upgrade")
	up.Header.Set("Upgrade", "websocket")
	if HookAllowed(up) {
		t.Error("upgrade allowed")
	}
}

func TestHookRoutesPinned(t *testing.T) {
	if HookRoutesVersion != controlroom.PaperclipVersion {
		t.Fatalf("Paperclip moved to %s; read the webhook routes again and update HookRoutes and HookRoutesVersion (%s)",
			controlroom.PaperclipVersion, HookRoutesVersion)
	}
}

func TestHooks(t *testing.T) {
	e := setup(t)
	post := func(path, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://"+shopHook+path, strings.NewReader(body))
		if mod != nil {
			mod(r)
		}
		return e.serve(r)
	}
	// Forwarded without any identity, and nothing comes back that sets a
	// cookie.
	c := e.grant(t, shop)
	w := post("/api/chat-webhooks/pub1/slack", `{"ok":1}`, func(r *http.Request) {
		r.AddCookie(c)
		r.Header.Add("Cookie", "theirs=1")
		r.Header.Set("Authorization", "Bearer x")
		r.Header.Set("X-Paperclip-Cloud-Tenant-Token", "client-token")
		r.Header.Set("X-Slack-Signature", "v0=abc")
	})
	if w.Code != 200 {
		t.Fatalf("webhook: %d %s", w.Code, w.Body)
	}
	got := e.up.last(t)
	if got.Header.Get("Cookie") != "" || got.Header.Get("Authorization") != "" || got.Header.Get("X-Paperclip-Cloud-Tenant-Token") != "" {
		t.Errorf("identity reached Paperclip: %q", got.Header)
	}
	if got.Header.Get("X-Slack-Signature") != "v0=abc" || got.Host != shopHook {
		t.Errorf("signature or host lost: %q %q", got.Header, got.Host)
	}
	if b, _ := io.ReadAll(got.Body); string(b) != `{"ok":1}` {
		t.Errorf("body %q", b)
	}
	if len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("response headers %q", w.Header())
	}

	// No board through the webhook host, not even with a board cookie.
	r := httptest.NewRequest("GET", "https://"+shopHook+"/api/companies", nil)
	r.AddCookie(c)
	if w := e.serve(r); w.Code != 404 {
		t.Errorf("board via hook host: %d", w.Code)
	}
	if w := post("/api/companies", "{}", nil); w.Code != 404 {
		t.Errorf("POST /api/companies: %d", w.Code)
	}
	// Unknown project and unknown host.
	r = httptest.NewRequest("POST", "https://nope."+hookDomain+"/api/chat-webhooks/p/slack", nil)
	if w := e.serve(r); w.Code != 404 {
		t.Errorf("unknown project: %d", w.Code)
	}

	// Size limit, declared and streamed.
	big := strings.Repeat("x", HookBodyLimit+1)
	if w := post("/api/chat-webhooks/p/slack", big, nil); w.Code != 413 {
		t.Errorf("big body: %d", w.Code)
	}
	if w := post("/api/chat-webhooks/p/slack", big, func(r *http.Request) { r.ContentLength = -1 }); w.Code != 413 {
		t.Errorf("big streamed body: %d", w.Code)
	}

	// Rate: the burst, then refusals, then one more after a second.
	e.clock.add(time.Hour)
	ok, limited := 0, 0
	for range HookBurst + 10 {
		switch post("/api/routine-triggers/public/p/fire", "{}", nil).Code {
		case 200:
			ok++
		case 429:
			limited++
		}
	}
	if ok != HookBurst || limited != 10 {
		t.Errorf("ok %d, limited %d", ok, limited)
	}
	e.clock.add(time.Second)
	if w := post("/api/routine-triggers/public/p/fire", "{}", nil); w.Code != 200 {
		t.Errorf("after a second: %d", w.Code)
	}
}

func TestHookLimiterIgnoresUnknownHosts(t *testing.T) {
	e := setup(t)
	post := func(host string) int {
		r := httptest.NewRequest("POST", "https://"+host+"/api/chat-webhooks/p/slack", strings.NewReader("{}"))
		return e.serve(r).Code
	}
	for range HookBurst {
		if got := post(shopHook); got != 200 {
			t.Fatalf("within the burst: %d", got)
		}
	}
	// Junk hosts get 404 and no bucket, so they cannot reset shop's.
	for i := range 50 {
		if got := post(fmt.Sprintf("junk%d.%s", i, hookDomain)); got != 404 {
			t.Fatalf("junk host: %d", got)
		}
	}
	e.hooks.limit.mu.Lock()
	n := len(e.hooks.limit.buckets)
	e.hooks.limit.mu.Unlock()
	if n != 1 {
		t.Errorf("%d buckets, want 1", n)
	}
	if got := post(shopHook); got != 429 {
		t.Errorf("after the burst: %d", got)
	}
}
