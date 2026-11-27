package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	board07 = "s07.board.wsm.test"
	board09 = "s09.board.wsm.test"
	hook07  = "s07.hooks.wsm.test"
	dash    = "dash.wsm.test"
	tenant7 = "tenant-secret-07"
	tenant9 = "tenant-secret-09"
	goodSes = "good-session-value"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fakeChecker struct{}

func (fakeChecker) LoggedIn(_ context.Context, v string) (bool, error) { return v == goodSes, nil }

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	t     *testing.T
	front *httptest.Server
	clock *fakeClock
	audit *syncBuffer
	cfg   *Config
}

func hostOf(u string) string { p, _ := url.Parse(u); return p.Host }

func newEnv(t *testing.T) *env {
	t.Helper()
	up := httptest.NewServer(Echo())
	t.Cleanup(up.Close)
	cfg := &Config{DashboardHost: dash, DashboardUpstream: hostOf(up.URL), BoardDomain: "board.wsm.test",
		HookDomain: "hooks.wsm.test", HookBodyLimit: 1024, HookRatePerMinute: 60, HookBurst: 3,
		Projects: map[string]*Project{"s07": {Upstream: hostOf(up.URL)}, "s09": {Upstream: hostOf(up.URL)}}}
	cfg.Projects["s07"].SetHeaders([]Header{{"x-paperclip-cloud-tenant-token", tenant7}, {"x-paperclip-cloud-user-id", "owner"}})
	cfg.Projects["s09"].SetHeaders([]Header{{"x-paperclip-cloud-tenant-token", tenant9}})
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, clock: &fakeClock{t: time.Unix(1_800_000_000, 0)}, audit: &syncBuffer{}, cfg: cfg}
	d := New(cfg, NewStore(e.clock.Now), NewAudit(e.audit, e.clock.Now), fakeChecker{}, e.clock.Now, t.Logf)
	e.front = httptest.NewServer(d)
	t.Cleanup(e.front.Close)
	return e
}

var client = &http.Client{Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type req struct {
	method, host, path, body string
	hdr                      http.Header
	cookies                  []*http.Cookie
	chunked                  bool
}

func (e *env) do(r req) (*http.Response, string) {
	e.t.Helper()
	if r.method == "" {
		r.method = http.MethodGet
	}
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(r.body)
		if r.chunked {
			body = io.MultiReader(strings.NewReader(r.body)) // unknown length: chunked
		}
	}
	hr, err := http.NewRequest(r.method, e.front.URL+r.path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	hr.Host = r.host
	for k, vs := range r.hdr {
		for _, v := range vs {
			hr.Header.Add(k, v)
		}
	}
	for _, c := range r.cookies {
		hr.AddCookie(c)
	}
	resp, err := client.Do(hr)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

func cookieNamed(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var session = &http.Cookie{Name: SessionCookie, Value: goodSes}

// token runs /board-auth for host and returns the token from the redirect.
func (e *env) token(host string) string {
	e.t.Helper()
	resp, _ := e.do(req{host: dash, path: BoardAuthPath + "?host=" + host + "&next=%2Fissues", cookies: []*http.Cookie{session}})
	if resp.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("board-auth: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Host != host || loc.Path != AuthPath || loc.Query().Get("next") != "/issues" {
		e.t.Fatalf("board-auth location %q", resp.Header.Get("Location"))
	}
	return loc.Query().Get("token")
}

// login returns a board cookie for host.
func (e *env) login(host string) *http.Cookie {
	e.t.Helper()
	resp, _ := e.do(req{host: host, path: AuthPath + "?token=" + url.QueryEscape(e.token(host)) + "&next=%2Fissues"})
	c := cookieNamed(resp, BoardCookie)
	if resp.StatusCode != http.StatusSeeOther || c == nil || resp.Header.Get("Location") != "/issues" {
		e.t.Fatalf("auth: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return c
}

func report(t *testing.T, body string) EchoReport {
	t.Helper()
	var r EchoReport
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("not an echo report: %q", body)
	}
	return r
}

func TestClassify(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		host    string
		kind    kind
		project string
	}{
		{dash, kindDashboard, ""},
		{board07, kindBoard, "s07"},
		{hook07, kindHook, "s07"},
		{"s08.board.wsm.test", kindUnknown, ""},
		{"x.s07.board.wsm.test", kindUnknown, ""},
		{"s07.board.wsm.test.evil", kindUnknown, ""},
		{"board.wsm.test", kindUnknown, ""},
		{"s07board.wsm.test", kindUnknown, ""},
		{"evil.test", kindUnknown, ""},
	} {
		k, p := e.cfg.classify(tc.host)
		if k != tc.kind || p != tc.project {
			t.Errorf("%s: %v %q, want %v %q", tc.host, k, p, tc.kind, tc.project)
		}
	}
	if NormalizeHost("S07.Board.WSM.test:443") != board07 {
		t.Error("NormalizeHost")
	}
}

func TestConfigCheck(t *testing.T) {
	ok := func() *Config {
		c := &Config{DashboardHost: dash, DashboardUpstream: "127.0.0.1:8080", BoardDomain: "board.wsm.test",
			HookDomain: "hooks.wsm.test", Projects: map[string]*Project{"s07": {Upstream: "127.0.0.1:3100"}}}
		c.Projects["s07"].SetHeaders([]Header{{"x-paperclip-cloud-tenant-token", "t"}})
		return c
	}
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		ok   bool
	}{
		{"valid", func(*Config) {}, true},
		{"board under dashboard", func(c *Config) { c.BoardDomain = "b." + dash }, false},
		{"same domains", func(c *Config) { c.HookDomain = c.BoardDomain }, false},
		{"uppercase", func(c *Config) { c.BoardDomain = "Board.wsm.test" }, false},
		{"remote upstream", func(c *Config) { c.Projects["s07"].Upstream = "10.0.0.1:3100" }, false},
		{"remote dashboard", func(c *Config) { c.DashboardUpstream = "0.0.0.0:8080" }, false},
		{"bad slug", func(c *Config) { c.Projects["a--b"] = c.Projects["s07"] }, false},
		{"no headers", func(c *Config) { c.Projects["s07"].SetHeaders(nil) }, false},
	} {
		c := ok()
		tc.mod(c)
		if err := c.Check(); (err == nil) != tc.ok {
			t.Errorf("%s: err %v", tc.name, err)
		}
	}
}

func TestParseHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		n        int
	}{
		{"valid", "x-paperclip-cloud-tenant-token: SECRETVALUE\nX-Paperclip-Cloud-User-Id: owner\n\n", 2},
		{"other name", "x-paperclip-cloud-tenant-token: SECRETVALUE\nauthorization: SECRETVALUE\n", -1},
		{"no token", "x-paperclip-cloud-user-id: owner\n", -1},
		{"repeated", "x-paperclip-cloud-tenant-token: SECRETVALUE\nx-paperclip-cloud-tenant-token: b\n", -1},
		{"empty value", "x-paperclip-cloud-tenant-token:\n", -1},
		{"no colon", "SECRETVALUE\n", -1},
	} {
		h, err := ParseHeaders(strings.NewReader(tc.in))
		switch {
		case tc.n < 0 && err == nil:
			t.Errorf("%s: no error", tc.name)
		case tc.n < 0 && strings.Contains(err.Error(), "SECRETVALUE"):
			t.Errorf("%s: error leaks a value: %v", tc.name, err)
		case tc.n >= 0 && (err != nil || len(h) != tc.n):
			t.Errorf("%s: %v %v", tc.name, h, err)
		}
	}
}

func TestBoardWithoutSession(t *testing.T) {
	e := newEnv(t)
	other := e.login(board09)
	forged := http.Header{"X-Paperclip-Cloud-Tenant-Token": {tenant7}, "X-Paperclip-Cloud-User-Id": {"owner"}}
	ws := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Origin": {"https://" + board07}}
	for _, tc := range []struct {
		name    string
		r       req
		status  int
		locPref string
	}{
		{"ui", req{path: "/issues?x=1"}, 303, "https://" + dash + BoardAuthPath + "?"},
		{"api post", req{method: "POST", path: "/api/issues", body: "{}"}, 401, ""},
		{"api get", req{path: "/api/companies"}, 303, "https://" + dash},
		{"upgrade", req{path: "/api/companies/c/events/ws", hdr: ws}, 401, ""},
		{"forged headers", req{path: "/api/companies", hdr: forged}, 303, "https://" + dash},
		{"forged headers post", req{method: "POST", path: "/api/issues", body: "{}", hdr: forged}, 401, ""},
		{"other board's cookie", req{path: "/", cookies: []*http.Cookie{other}}, 303, "https://" + dash},
		{"reserved", req{path: "/__wsm/other"}, 404, ""},
		{"bad cookie", req{path: "/", cookies: []*http.Cookie{{Name: BoardCookie, Value: "nope"}}}, 303, "https://" + dash},
	} {
		tc.r.host = board07
		resp, body := e.do(tc.r)
		if resp.StatusCode != tc.status || !strings.HasPrefix(resp.Header.Get("Location"), tc.locPref) {
			t.Errorf("%s: %d %q", tc.name, resp.StatusCode, resp.Header.Get("Location"))
		}
		if strings.Contains(body, "cloud_hashes") {
			t.Errorf("%s: reached the upstream", tc.name)
		}
	}
	// The redirect carries the board host and a safe next.
	resp, _ := e.do(req{host: board07, path: "/issues?x=1"})
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("host") != board07 || loc.Query().Get("next") != "/issues?x=1" {
		t.Errorf("redirect %q", loc)
	}
}

func TestBoardAuth(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		name    string
		r       req
		status  int
		locPref string
	}{
		{"no session", req{path: BoardAuthPath + "?host=" + board07}, 303, "/"},
		{"bad session", req{path: BoardAuthPath + "?host=" + board07, cookies: []*http.Cookie{{Name: SessionCookie, Value: "x"}}}, 303, "/"},
		{"post", req{method: "POST", path: BoardAuthPath + "?host=" + board07, cookies: []*http.Cookie{session}}, 405, ""},
		{"unknown host", req{path: BoardAuthPath + "?host=s08.board.wsm.test", cookies: []*http.Cookie{session}}, 400, ""},
		{"hook host", req{path: BoardAuthPath + "?host=" + hook07, cookies: []*http.Cookie{session}}, 400, ""},
		{"host with port", req{path: BoardAuthPath + "?host=" + board07 + ":443", cookies: []*http.Cookie{session}}, 400, ""},
		{"uppercase host", req{path: BoardAuthPath + "?host=S07.board.wsm.test", cookies: []*http.Cookie{session}}, 400, ""},
		{"ok", req{path: BoardAuthPath + "?host=" + board07 + "&next=//evil.example", cookies: []*http.Cookie{session}}, 303, "https://" + board07 + AuthPath + "?"},
	} {
		tc.r.host = dash
		resp, _ := e.do(tc.r)
		if resp.StatusCode != tc.status || !strings.HasPrefix(resp.Header.Get("Location"), tc.locPref) {
			t.Errorf("%s: %d %q", tc.name, resp.StatusCode, resp.Header.Get("Location"))
		}
		if tc.name == "ok" {
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if loc.Query().Get("next") != "/" || resp.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("ok: next %q", loc.Query().Get("next"))
			}
		}
	}
}

func TestTokenRules(t *testing.T) {
	e := newEnv(t)
	use := func(host, tok string) *http.Response {
		resp, _ := e.do(req{host: host, path: AuthPath + "?token=" + url.QueryEscape(tok)})
		return resp
	}
	// One use only.
	tok := e.token(board07)
	if r := use(board07, tok); r.StatusCode != 303 {
		t.Fatalf("first use: %d", r.StatusCode)
	}
	if r := use(board07, tok); r.StatusCode != 403 || cookieNamed(r, BoardCookie) != nil {
		t.Errorf("second use: %d", r.StatusCode)
	}
	// Bound to its host, and spent by a wrong try.
	tok = e.token(board07)
	if r := use(board09, tok); r.StatusCode != 403 {
		t.Errorf("other host: %d", r.StatusCode)
	}
	if r := use(board07, tok); r.StatusCode != 403 {
		t.Errorf("after a wrong try: %d", r.StatusCode)
	}
	// Valid for 60 s.
	tok = e.token(board07)
	e.clock.Add(61 * time.Second)
	if r := use(board07, tok); r.StatusCode != 403 {
		t.Errorf("expired: %d", r.StatusCode)
	}
	// GET only.
	tok = e.token(board07)
	if r, _ := e.do(req{method: "POST", host: board07, path: AuthPath + "?token=" + url.QueryEscape(tok)}); r.StatusCode != 405 {
		t.Errorf("post: %d", r.StatusCode)
	}
	// The cookie: host-only, Secure, HttpOnly, Lax, 12 hours; then it ends.
	resp, _ := e.do(req{host: board07, path: AuthPath + "?token=" + url.QueryEscape(e.token(board07))})
	c := cookieNamed(resp, BoardCookie)
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 43200 {
		t.Fatalf("cookie %+v", c)
	}
	if r, _ := e.do(req{host: board07, path: "/x", cookies: []*http.Cookie{c}}); r.StatusCode != 200 {
		t.Errorf("with cookie: %d", r.StatusCode)
	}
	e.clock.Add(12*time.Hour + time.Second)
	if r, _ := e.do(req{host: board07, path: "/x", cookies: []*http.Cookie{c}}); r.StatusCode != 303 {
		t.Errorf("after 12h: %d", r.StatusCode)
	}
}

func TestBoardForwarding(t *testing.T) {
	e := newEnv(t)
	c := e.login(board07)
	hdr := http.Header{
		"X-Paperclip-Cloud-Tenant-Token": {"forged"}, "X-Paperclip-Cloud-Stack-Role": {"owner"},
		"Authorization": {"Bearer forged"}, "X-Forwarded-Host": {"evil.example"}, "Forwarded": {"for=1.2.3.4"},
		"Cookie": {"pc_session=1; __host-WSM_session=zzz"},
	}
	resp, body := e.do(req{host: board07, path: "/api/companies", hdr: hdr, cookies: []*http.Cookie{c}})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	r := report(t, body)
	want := map[string]string{
		"x-paperclip-cloud-tenant-token": HashValue(tenant7),
		"x-paperclip-cloud-user-id":      HashValue("owner"),
	}
	if len(r.CloudHashes) != len(want) {
		t.Errorf("cloud headers %v", r.CloudHashes)
	}
	for k, v := range want {
		if r.CloudHashes[k] != v {
			t.Errorf("%s: %s, want %s", k, r.CloudHashes[k], v)
		}
	}
	if !slices.Equal(r.Cookies, []string{"pc_session"}) {
		t.Errorf("cookies %v", r.Cookies)
	}
	for _, h := range []string{"authorization", "forwarded"} {
		if _, ok := r.Headers[h]; ok {
			t.Errorf("%s reached the upstream", h)
		}
	}
	if r.Host != board07 || r.Headers["x-forwarded-host"][0] != board07 || r.Headers["x-forwarded-proto"][0] != "https" {
		t.Errorf("host %q forwarded %v %v", r.Host, r.Headers["x-forwarded-host"], r.Headers["x-forwarded-proto"])
	}
	if strings.Contains(body, tenant7) {
		t.Error("the tenant token came back")
	}
	// Another project's board gets its own headers.
	resp, body = e.do(req{host: board09, path: "/", cookies: []*http.Cookie{e.login(board09)}})
	if r := report(t, body); resp.StatusCode != 200 || r.CloudHashes["x-paperclip-cloud-tenant-token"] != HashValue(tenant9) {
		t.Errorf("s09: %d %v", resp.StatusCode, r.CloudHashes)
	}
}

func TestBoardOrigin(t *testing.T) {
	e := newEnv(t)
	c := e.login(board07)
	own := "https://" + board07
	for _, tc := range []struct {
		name    string
		method  string
		origins []string
		status  int
	}{
		{"post own", "POST", []string{own}, 200},
		{"patch own", "PATCH", []string{own}, 200},
		{"delete own", "DELETE", []string{own}, 200},
		{"post other board", "POST", []string{"https://" + board09}, 403},
		{"post preview", "POST", []string{"https://web--s07.wsm-preview.test"}, 403},
		{"post dashboard", "POST", []string{"https://" + dash}, 403},
		{"post http scheme", "POST", []string{"http://" + board07}, 403},
		{"post null", "POST", []string{"null"}, 403},
		{"post none", "POST", nil, 403},
		{"post two", "POST", []string{own, own}, 403},
		{"get foreign", "GET", []string{"https://evil.example"}, 200},
		{"options foreign", "OPTIONS", []string{"https://evil.example"}, 200},
	} {
		resp, _ := e.do(req{method: tc.method, host: board07, path: "/api/issues", body: "{}",
			hdr: http.Header{"Origin": tc.origins}, cookies: []*http.Cookie{c}})
		if resp.StatusCode != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.status)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: ACAO %q", tc.name, resp.Header.Get("Access-Control-Allow-Origin"))
		}
	}
}

func TestBoardWebSocket(t *testing.T) {
	e := newEnv(t)
	c := e.login(board07)
	addr := hostOf(e.front.URL)
	for _, tc := range []struct {
		name   string
		origin string
		cookie bool
		status int
	}{
		{"own origin", "https://" + board07, true, 101},
		{"other board", "https://" + board09, true, 403},
		{"no origin", "", true, 403},
		{"no cookie", "https://" + board07, false, 401},
	} {
		hdr := http.Header{}
		if tc.origin != "" {
			hdr.Set("Origin", tc.origin)
		}
		if tc.cookie {
			hdr.Set("Cookie", c.Name+"="+c.Value+"; pc_session=1")
		}
		hdr.Set("X-Paperclip-Cloud-Tenant-Token", "forged")
		conn, resp, err := WSDial(addr, board07, "/api/companies/c/events/ws", hdr, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if resp.StatusCode != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.status)
		}
		if conn == nil {
			continue
		}
		msg, err := conn.ReadText(5 * time.Second)
		conn.Close()
		if err != nil {
			t.Fatalf("%s: read: %v", tc.name, err)
		}
		r := report(t, msg)
		if r.CloudHashes["x-paperclip-cloud-tenant-token"] != HashValue(tenant7) || !slices.Equal(r.Cookies, []string{"pc_session"}) {
			t.Errorf("%s: upstream saw %v %v", tc.name, r.CloudHashes, r.Cookies)
		}
	}
}

func TestBoardResponseCookies(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.do(req{host: board07, path: "/__echo/cookies", cookies: []*http.Cookie{e.login(board07)}})
	var names []string
	for _, c := range resp.Cookies() {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"pc_session"}) {
		t.Errorf("Set-Cookie names %v", names)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Error("CORS headers passed")
	}
}

func TestHooks(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		name, method, path string
		hdr                http.Header
		status             int
	}{
		{"chat", "POST", "/api/chat-webhooks/pub_123/slack", nil, 200},
		{"email", "POST", "/api/chat-webhooks/agentmail/pub_123", nil, 200},
		{"voice events", "POST", "/api/voice-webhooks/pub_123/events", nil, 200},
		{"voice tools", "POST", "/api/voice-webhooks/pub_123/tools", nil, 200},
		{"plugin", "POST", "/api/plugins/wsm.s07-provider/webhooks/push", nil, 200},
		{"routine", "POST", "/api/routine-triggers/public/pub_123/fire", nil, 200},
		{"get on a route", "GET", "/api/chat-webhooks/pub_123/slack", nil, 404},
		{"board api", "GET", "/api/companies", nil, 404},
		{"board api post", "POST", "/api/issues", nil, 404},
		{"root", "GET", "/", nil, 404},
		{"voice other", "POST", "/api/voice-webhooks/pub_123/admin", nil, 404},
		{"trailing slash", "POST", "/api/chat-webhooks/pub_123/slack/", nil, 404},
		{"extra segment", "POST", "/api/chat-webhooks/a/b/c", nil, 404},
		{"dot segment", "POST", "/api/chat-webhooks/../slack", nil, 404},
		{"escaped slash", "POST", "/api/chat-webhooks/a%2Fb/slack", nil, 404},
		{"escaped letter", "POST", "/api/chat-webhooks/%61/slack", nil, 404},
		{"upper case", "POST", "/API/chat-webhooks/a/slack", nil, 404},
		{"reserved", "POST", "/__wsm/auth", nil, 404},
		{"upgrade", "POST", "/api/chat-webhooks/a/slack", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, 404},
	} {
		e2 := e
		if tc.status == 200 {
			e2 = newEnv(t) // a fresh rate limit
		}
		hdr := http.Header{"X-Paperclip-Cloud-Tenant-Token": {"forged"}, "Authorization": {"Bearer forged"},
			"Cookie": {BoardCookie + "=x; pc_session=1"}, "Content-Type": {"application/json"}}
		for k, v := range tc.hdr {
			hdr[k] = v
		}
		resp, body := e2.do(req{method: tc.method, host: hook07, path: tc.path, body: `{"a":1}`, hdr: hdr})
		if resp.StatusCode != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.status)
			continue
		}
		if tc.status != 200 {
			if strings.Contains(body, "cloud_hashes") {
				t.Errorf("%s: reached the upstream", tc.name)
			}
			continue
		}
		r := report(t, body)
		if len(r.CloudHashes) != 0 || len(r.Cookies) != 0 || r.Headers["authorization"] != nil || r.BodyBytes != 7 || r.Path != tc.path {
			t.Errorf("%s: upstream saw %+v", tc.name, r)
		}
		if len(resp.Cookies()) != 0 {
			t.Errorf("%s: Set-Cookie passed", tc.name)
		}
	}
}

func TestHookLimits(t *testing.T) {
	e := newEnv(t)
	path := "/api/routine-triggers/public/pub_1/fire"
	big := strings.Repeat("x", 1025)
	if r, _ := e.do(req{method: "POST", host: hook07, path: path, body: big}); r.StatusCode != 413 {
		t.Errorf("content-length over the limit: %d", r.StatusCode)
	}
	e = newEnv(t)
	if r, _ := e.do(req{method: "POST", host: hook07, path: path, body: big, chunked: true}); r.StatusCode != 413 {
		t.Errorf("chunked over the limit: %d", r.StatusCode)
	}
	e = newEnv(t)
	for i := range 3 {
		if r, _ := e.do(req{method: "POST", host: hook07, path: path, body: "{}"}); r.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, r.StatusCode)
		}
	}
	if r, _ := e.do(req{method: "POST", host: hook07, path: path, body: "{}"}); r.StatusCode != 429 {
		t.Errorf("over the burst: %d", r.StatusCode)
	}
	e.clock.Add(time.Second) // 60 per minute: one token per second
	if r, _ := e.do(req{method: "POST", host: hook07, path: path, body: "{}"}); r.StatusCode != 200 {
		t.Errorf("after a second: %d", r.StatusCode)
	}
}

func TestDashboardPassthrough(t *testing.T) {
	e := newEnv(t)
	resp, body := e.do(req{host: dash, path: "/api/projects", cookies: []*http.Cookie{session},
		hdr: http.Header{"X-Paperclip-Cloud-Tenant-Token": {"forged"}}})
	r := report(t, body)
	if resp.StatusCode != 200 || r.Host != dash || !slices.Equal(r.Cookies, []string{SessionCookie}) || len(r.CloudHashes) != 0 {
		t.Errorf("dashboard: %d %+v", resp.StatusCode, r)
	}
}

func TestUnknownHost(t *testing.T) {
	e := newEnv(t)
	for _, h := range []string{"evil.test", "s07.board.wsm.test.evil", "x.s07.board.wsm.test", "s08.hooks.wsm.test"} {
		if r, body := e.do(req{host: h, path: "/"}); r.StatusCode != 404 || strings.Contains(body, "cloud_hashes") {
			t.Errorf("%s: %d", h, r.StatusCode)
		}
	}
}

func TestAuditHasNoSecrets(t *testing.T) {
	e := newEnv(t)
	tok := e.token(board07)
	resp, _ := e.do(req{host: board07, path: AuthPath + "?token=" + url.QueryEscape(tok)})
	c := cookieNamed(resp, BoardCookie)
	e.do(req{host: board07, path: "/api/companies?secret=querysecret", cookies: []*http.Cookie{c}})
	e.do(req{method: "POST", host: board07, path: "/api/issues", body: "{}", cookies: []*http.Cookie{c}})
	e.do(req{method: "POST", host: hook07, path: "/api/chat-webhooks/a/slack", body: "{}"})
	e.do(req{host: hook07, path: "/api/companies"})
	e.front.Close() // waits for the handlers, so every event is written
	log := e.audit.String()
	for _, secret := range []string{tok, c.Value, tenant7, goodSes, "querysecret"} {
		if strings.Contains(log, secret) {
			t.Errorf("the audit holds a secret value (%d bytes)", len(secret))
		}
	}
	decisions := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.Decision == "" {
			t.Fatalf("bad audit line %q", line)
		}
		decisions[ev.Decision]++
	}
	for _, d := range []string{"token", "session", "forward", "origin-deny", "deny"} {
		if decisions[d] == 0 {
			t.Errorf("no %q event in %v", d, decisions)
		}
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/issues?x=1": "/issues?x=1", "//evil.example": "/", "https://evil.example": "/",
		`/\evil`: "/", "": "/", "/a\nb": "/",
	} {
		if got := SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
