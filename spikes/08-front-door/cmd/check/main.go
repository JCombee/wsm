// Command check runs the S4 spike's checks on the VM, as root, against the
// front door on 127.0.0.1:8090: project s07 is the S2 control room
// (Paperclip), project s09 is the echo upstream. It prints one line per
// criterion, "ID<TAB>PASS|FAIL<TAB>detail", and "INFO<TAB>key<TAB>text"
// lines. It never prints a secret.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"spike/frontdoor/frontdoor"
)

const (
	front     = "127.0.0.1:8090"
	dashHost  = "dash.wsm.test"
	dashOrig  = "https://" + dashHost
	board07   = "s07.board.wsm.test"
	board09   = "s09.board.wsm.test"
	hook07    = "s07.hooks.wsm.test"
	hook09    = "s09.hooks.wsm.test"
	previewOr = "https://web--s07.wsm-preview.test"
	refused   = "cross-origin request refused"
)

var (
	headers07  = flag.String("headers07", "/etc/s08/board-headers-s07", "trusted headers of project s07")
	headers09  = flag.String("headers09", "/etc/s08/board-headers-s09", "trusted headers of project s09")
	auditPath  = flag.String("audit", "/var/lib/s08/audit.jsonl", "the front door's audit")
	wsmBin     = flag.String("wsm", "/usr/local/bin/wsm", "the wsm CLI")
	skipExpiry = flag.Bool("skip-expiry", false, "skip the 61 s token expiry wait")
)

type run struct {
	w, jw    *web
	jar      *cookiejar.Jar
	key      *softKey
	secrets  map[string]string // label -> value, for the final scan
	failures int
	session  *http.Cookie
	cookie07 *http.Cookie
	cookie09 *http.Cookie
	cid      string
	h07, h09 []frontdoor.Header
	pcSet    []string // Set-Cookie lines from the board of s07 (Paperclip)
}

func main() {
	flag.Parse()
	jar, _ := cookiejar.New(nil)
	r := &run{w: newWeb(front, nil), jw: newWeb(front, jar), jar: jar, secrets: map[string]string{}}
	var err error
	if r.h07, err = readHeaders(*headers07); err != nil {
		fmt.Printf("SETUP\tFAIL\theaders s07: %v\n", err)
		os.Exit(1)
	}
	if r.h09, err = readHeaders(*headers09); err != nil {
		fmt.Printf("SETUP\tFAIL\theaders s09: %v\n", err)
		os.Exit(1)
	}
	for _, h := range append(append([]frontdoor.Header{}, r.h07...), r.h09...) {
		if h.Name == "x-paperclip-cloud-tenant-token" {
			r.secrets["tenant token"+fmt.Sprint(len(r.secrets))] = h.Value
		}
	}
	steps := []func(){r.noSession, r.boardLogin, r.tokens, r.strip, r.headers, r.origin, r.ws, r.cors,
		r.cookies, r.hooksAllow, r.hooksDeny, r.hooksNoBoard, r.directPort, r.audit}
	for _, s := range steps {
		s()
	}
	r.info("check-fails", "%d", r.failures)
}

func readHeaders(path string) ([]frontdoor.Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return frontdoor.ParseHeaders(f)
}

func clean(s string) string {
	s = strings.Map(func(c rune) rune {
		if c == '\t' || c == '\n' || c == '\r' {
			return ' '
		}
		return c
	}, s)
	if len(s) > 600 {
		s = s[:600]
	}
	return s
}

func (r *run) res(id string, ok bool, format string, args ...any) {
	st := "PASS"
	if !ok {
		st = "FAIL"
		r.failures++
	}
	fmt.Printf("%s\t%s\t%s\n", id, st, clean(fmt.Sprintf(format, args...)))
}

func (r *run) info(key, format string, args ...any) {
	fmt.Printf("INFO\t%s\t%s\n", key, clean(fmt.Sprintf(format, args...)))
}

func (r *run) secret(label, v string) {
	if v != "" {
		r.secrets[label] = v
	}
}

// fails collects the failed sub-checks of one criterion.
type fails []string

func (f *fails) want(ok bool, format string, args ...any) {
	if !ok {
		*f = append(*f, fmt.Sprintf(format, args...))
	}
}

func (f fails) String() string { return strings.Join(f, "; ") }

func sameOrigin(origin string) http.Header {
	return http.Header{"Origin": {origin}, "Sec-Fetch-Site": {"same-origin"}}
}

func merge(hs ...http.Header) http.Header {
	out := http.Header{}
	for _, h := range hs {
		for k, vs := range h {
			out[k] = append(out[k], vs...)
		}
	}
	return out
}

func asHeader(hs []frontdoor.Header) http.Header {
	out := http.Header{}
	for _, h := range hs {
		out.Set(h.Name, h.Value)
	}
	return out
}

// ---- the passkey login, through the front door's dashboard host ------------

func (r *run) loginDashboard(w *web) (*http.Cookie, error) {
	if r.key == nil {
		out, err := exec.Command(*wsmBin, "auth", "enroll").CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("wsm auth enroll: %v", err)
		}
		m := regexp.MustCompile(`https://` + regexp.QuoteMeta(dashHost) + `/enroll\?token=(\S+)`).FindSubmatch(out)
		if m == nil {
			return nil, errors.New("no enroll link")
		}
		tok, _ := url.QueryUnescape(string(m[1]))
		r.secret("enroll token", tok)
		if r.key, err = newSoftKey(); err != nil {
			return nil, err
		}
		a := w.do(call{method: "POST", url: dashOrig + "/auth/enroll/begin", hdr: sameOrigin(dashOrig),
			body: map[string]string{"token": tok, "name": "s08"}})
		if a.status != 200 {
			return nil, fmt.Errorf("enroll begin: %d %v", a.status, a.err)
		}
		var opts creationOptions
		json.Unmarshal([]byte(a.body), &opts)
		reg, err := r.key.register(opts, dashOrig)
		if err != nil {
			return nil, err
		}
		a = w.do(call{method: "POST", url: dashOrig + "/auth/enroll/finish", hdr: sameOrigin(dashOrig), body: reg,
			cookies: []*http.Cookie{a.cookie("__Host-wsm_ceremony")}})
		if a.status != 204 || a.cookie(frontdoor.SessionCookie) == nil {
			return nil, fmt.Errorf("enroll finish: %d", a.status)
		}
		r.secret("enroll session", a.cookie(frontdoor.SessionCookie).Value)
	}
	// A discoverable login, as after a browser restart.
	a := w.do(call{method: "POST", url: dashOrig + "/auth/login/begin", hdr: sameOrigin(dashOrig), body: "{}"})
	if a.status != 200 {
		return nil, fmt.Errorf("login begin: %d %v", a.status, a.err)
	}
	var opts requestOptions
	json.Unmarshal([]byte(a.body), &opts)
	as, err := r.key.assert(opts, dashOrig)
	if err != nil {
		return nil, err
	}
	var cer []*http.Cookie
	if c := a.cookie("__Host-wsm_ceremony"); c != nil && w.c.Jar == nil {
		cer = append(cer, c)
	}
	a = w.do(call{method: "POST", url: dashOrig + "/auth/login/finish", hdr: sameOrigin(dashOrig), body: as, cookies: cer})
	c := a.cookie(frontdoor.SessionCookie)
	if a.status/100 != 2 || c == nil {
		return nil, fmt.Errorf("login finish: %d", a.status)
	}
	r.secret("session "+fmt.Sprint(len(r.secrets)), c.Value)
	return c, nil
}

// mint runs /board-auth for host and returns the token.
func (r *run) mint(host string) (string, error) {
	a := r.w.do(call{url: dashOrig + frontdoor.BoardAuthPath + "?host=" + host + "&next=%2F", cookies: []*http.Cookie{r.session}})
	loc, _ := url.Parse(a.header.Get("Location"))
	if a.status != 303 || loc == nil || loc.Host != host || loc.Path != frontdoor.AuthPath {
		return "", fmt.Errorf("board-auth: %d", a.status)
	}
	tok := loc.Query().Get("token")
	r.secret("token "+fmt.Sprint(len(r.secrets)), tok)
	return tok, nil
}

func (r *run) use(host, tok string) answer {
	return r.w.do(call{url: "https://" + host + frontdoor.AuthPath + "?token=" + url.QueryEscape(tok) + "&next=%2F"})
}

// ---- board criteria ----------------------------------------------------------

func (r *run) noSession() {
	var f fails
	for _, c := range []struct {
		name   string
		c      call
		status int
	}{
		{"ui", call{url: "https://" + board07 + "/"}, 303},
		{"api get", call{url: "https://" + board07 + "/api/companies"}, 303},
		{"api post", call{method: "POST", url: "https://" + board07 + "/api/companies", body: "{}", hdr: sameOrigin("https://" + board07)}, 401},
		{"real tenant headers get", call{url: "https://" + board07 + "/api/companies", hdr: asHeader(r.h07)}, 303},
		{"real tenant headers post", call{method: "POST", url: "https://" + board07 + "/api/companies", body: "{}",
			hdr: merge(asHeader(r.h07), sameOrigin("https://"+board07))}, 401},
	} {
		a := r.w.do(c.c)
		f.want(a.status == c.status, "%s: %d", c.name, a.status)
		if c.status == 303 {
			f.want(strings.HasPrefix(a.header.Get("Location"), dashOrig+frontdoor.BoardAuthPath+"?"), "%s: location", c.name)
		}
	}
	conn, resp, err := frontdoor.WSDial(front, board07, "/api/companies/x/events/ws",
		http.Header{"Origin": {"https://" + board07}}, 10*time.Second)
	if conn != nil {
		conn.Close()
	}
	f.want(err == nil && resp != nil && resp.StatusCode == 401, "upgrade: %v %v", status(resp), err)
	r.res("BOARD-NO-SESSION", len(f) == 0, "ui and api get 303 to board-auth, post 401, upgrade 401, real tenant headers change nothing%s", detail(f))
}

func status(resp *http.Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}

func detail(f fails) string {
	if len(f) == 0 {
		return ""
	}
	return " | " + f.String()
}

func (r *run) boardLogin() {
	var f fails
	c, err := r.loginDashboard(r.w)
	if err != nil {
		r.res("BOARD-LOGIN", false, "passkey login: %v", err)
		return
	}
	r.session = c
	login := func(host string) (*http.Cookie, string) {
		tok, err := r.mint(host)
		if err != nil {
			return nil, err.Error()
		}
		a := r.use(host, tok)
		bc := a.cookie(frontdoor.BoardCookie)
		if a.status != 303 || bc == nil {
			return nil, fmt.Sprintf("auth: %d", a.status)
		}
		r.secret("board cookie "+host, bc.Value)
		line := ""
		for _, l := range a.header.Values("Set-Cookie") {
			if strings.HasPrefix(l, frontdoor.BoardCookie+"=") {
				line = l
			}
		}
		attrs := strings.ToLower(line[strings.Index(line, ";")+1:])
		for _, want := range []string{"secure", "httponly", "samesite=lax", "path=/", "max-age=43200"} {
			if !strings.Contains(attrs, want) {
				return nil, "cookie lacks " + want
			}
		}
		if strings.Contains(attrs, "domain=") {
			return nil, "cookie has a domain"
		}
		return bc, ""
	}
	var msg string
	r.cookie07, msg = login(board07)
	f.want(r.cookie07 != nil, "s07: %s", msg)
	r.cookie09, msg = login(board09)
	f.want(r.cookie09 != nil, "s09: %s", msg)
	if r.cookie07 == nil {
		r.res("BOARD-LOGIN", false, "%s", f)
		return
	}
	a := r.w.do(call{url: "https://" + board07 + "/", cookies: []*http.Cookie{r.cookie07}})
	r.pcSet = append(r.pcSet, a.header.Values("Set-Cookie")...)
	f.want(a.status == 200 && strings.Contains(a.header.Get("Content-Type"), "text/html") && strings.Contains(a.body, "<script"),
		"ui: %d %s", a.status, a.header.Get("Content-Type"))
	a = r.w.do(call{url: "https://" + board07 + "/api/companies", cookies: []*http.Cookie{r.cookie07}})
	r.pcSet = append(r.pcSet, a.header.Values("Set-Cookie")...)
	var companies []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	json.Unmarshal([]byte(a.body), &companies)
	f.want(a.status == 200 && len(companies) > 0, "api companies: %d (%d)", a.status, len(companies))
	if len(companies) > 0 {
		r.cid = companies[0].ID
		r.info("board-company", "%s %q", companies[0].ID, companies[0].Name)
	}
	r.res("BOARD-LOGIN", len(f) == 0, "passkey login, board-auth, __Host-wsm_board (Secure, HttpOnly, Lax, Path=/, no Domain, 12 h); board UI 200 and /api/companies 200 without a Paperclip password%s", detail(f))
}

func (r *run) tokens() {
	if r.session == nil {
		r.res("BOARD-TOKEN", false, "no dashboard session")
		return
	}
	var f fails
	tok, err := r.mint(board07)
	f.want(err == nil && r.use(board07, tok).status == 303, "first use")
	f.want(r.use(board07, tok).status == 403, "second use not refused")
	tok, _ = r.mint(board09)
	f.want(r.use(board07, tok).status == 403, "token of s09 accepted on s07")
	f.want(r.use(board09, tok).status == 403, "token still usable after a wrong try")
	expiry := "expiry skipped"
	if !*skipExpiry {
		tok, _ = r.mint(board07)
		time.Sleep(61 * time.Second)
		f.want(r.use(board07, tok).status == 403, "token valid after 61 s")
		expiry = "403 after 61 s"
	}
	r.res("BOARD-TOKEN", len(f) == 0, "one use only; bound to its host and spent by a wrong try; %s%s", expiry, detail(f))
}

func (r *run) expect09() map[string]string {
	want := map[string]string{}
	for _, h := range r.h09 {
		want[h.Name] = frontdoor.HashValue(h.Value)
	}
	return want
}

func (r *run) strip() {
	if r.cookie09 == nil || r.session == nil {
		r.res("BOARD-STRIP", false, "no board session for s09")
		return
	}
	var f fails
	hdr := http.Header{
		"X-Paperclip-Cloud-Tenant-Token": {"forged"}, "X-Paperclip-Cloud-Stack-Role": {"admin"},
		"Authorization": {"Bearer forged"}, "X-Forwarded-Host": {"evil.example"}, "Forwarded": {"for=1.2.3.4"},
		"Cookie": {"pc_session=1; " + frontdoor.SessionCookie + "=" + r.session.Value + "; __HOST-wsm_other=x"},
	}
	a := r.w.do(call{url: "https://" + board09 + "/probe", hdr: hdr, cookies: []*http.Cookie{r.cookie09}})
	var rep frontdoor.EchoReport
	json.Unmarshal([]byte(a.body), &rep)
	want := r.expect09()
	f.want(a.status == 200, "status %d", a.status)
	f.want(mapsEqual(rep.CloudHashes, want), "cloud headers %d, want %d (injected values)", len(rep.CloudHashes), len(want))
	f.want(slices.Equal(rep.Cookies, []string{"pc_session"}), "cookies %v", rep.Cookies)
	_, auth := rep.Headers["authorization"]
	_, fwd := rep.Headers["forwarded"]
	f.want(!auth && !fwd, "authorization %v forwarded %v", auth, fwd)
	f.want(rep.Host == board09 && first(rep.Headers["x-forwarded-host"]) == board09 && first(rep.Headers["x-forwarded-proto"]) == "https",
		"host %q xfh %v", rep.Host, rep.Headers["x-forwarded-host"])
	a = r.w.do(call{url: "https://" + board09 + "/__echo/cookies", cookies: []*http.Cookie{r.cookie09}})
	var names []string
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		names = append(names, c.Name)
	}
	f.want(slices.Equal(names, []string{"pc_session"}), "Set-Cookie names %v", names)
	f.want(a.header.Get("Access-Control-Allow-Origin") == "", "ACAO passed")
	conn, resp, err := frontdoor.WSDial(front, board09, "/ws-probe", http.Header{"Origin": {"https://" + board09},
		"Cookie": {frontdoor.BoardCookie + "=" + r.cookie09.Value + "; pc_session=1"}, "X-Paperclip-Cloud-Tenant-Token": {"forged"}}, 10*time.Second)
	if conn != nil {
		msg, err := conn.ReadText(10 * time.Second)
		conn.Close()
		var wrep frontdoor.EchoReport
		json.Unmarshal([]byte(msg), &wrep)
		f.want(err == nil && mapsEqual(wrep.CloudHashes, want) && slices.Equal(wrep.Cookies, []string{"pc_session"}),
			"websocket: upstream saw %d cloud headers, cookies %v (%v)", len(wrep.CloudHashes), wrep.Cookies, err)
	} else {
		f.want(false, "websocket: %d %v", status(resp), err)
	}
	r.res("BOARD-STRIP", len(f) == 0, "echo upstream: only the injected x-paperclip-cloud-* (hash match), no wsm cookie, no Authorization or Forwarded, own X-Forwarded-*; no wsm Set-Cookie or CORS back; same on the WebSocket%s", detail(f))
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func (r *run) headers() {
	var f fails
	// Without a board cookie, even the real tenant headers get nowhere
	// (BOARD-NO-SESSION already covers that); with one, a forged tenant
	// token is replaced, not added.
	if r.cookie07 == nil {
		r.res("BOARD-HEADERS", false, "no board session for s07")
		return
	}
	a := r.w.do(call{url: "https://" + board07 + "/api/companies", cookies: []*http.Cookie{r.cookie07},
		hdr: http.Header{"X-Paperclip-Cloud-Tenant-Token": {"forged"}, "X-Paperclip-Cloud-User-Id": {"intruder"}}})
	f.want(a.status == 200, "forged headers with a board cookie: %d", a.status)
	r.res("BOARD-HEADERS", len(f) == 0, "client x-paperclip-cloud-* are replaced by the injected ones (Paperclip 200); without a cookie the real tenant headers get 303/401 (BOARD-NO-SESSION); the token scan is in AUDIT%s", detail(f))
}

func (r *run) issue(title, origin string) answer {
	body := map[string]string{"title": title, "description": "S4 spike probe.", "status": "backlog"}
	return r.w.do(call{method: "POST", url: "https://" + board07 + "/api/companies/" + r.cid + "/issues", body: body,
		hdr: http.Header{"Origin": nonEmpty(origin)}, cookies: []*http.Cookie{r.cookie07}})
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func (r *run) origin() {
	if r.cookie07 == nil || r.cid == "" {
		r.res("BOARD-ORIGIN", false, "no board session or company for s07")
		return
	}
	var f fails
	for _, o := range []string{"https://" + board09, previewOr, dashOrig, "null", "http://" + board07, ""} {
		a := r.issue("s08 origin probe (must not exist) "+o, o)
		f.want(a.status == 403 && strings.Contains(a.body, refused), "origin %q: %d", o, a.status)
	}
	a := r.issue(fmt.Sprintf("s08 origin probe %d", time.Now().Unix()), "https://"+board07)
	r.pcSet = append(r.pcSet, a.header.Values("Set-Cookie")...)
	f.want(a.status/100 == 2, "own origin: %d %s", a.status, cut(a.body, 120))
	for _, o := range []string{"https://" + board09, ""} {
		hdr := http.Header{"Cookie": {frontdoor.BoardCookie + "=" + r.cookie07.Value}}
		if o != "" {
			hdr.Set("Origin", o)
		}
		conn, resp, err := frontdoor.WSDial(front, board07, "/api/companies/"+r.cid+"/events/ws", hdr, 10*time.Second)
		if conn != nil {
			conn.Close()
		}
		f.want(err == nil && status(resp) == 403, "websocket origin %q: %d %v", o, status(resp), err)
	}
	r.res("BOARD-ORIGIN", len(f) == 0, "POST with another board, a preview, the dashboard, null, http or no Origin: 403 from the front door; own origin reaches Paperclip (%d); WebSocket the same%s", a.status, detail(f))
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (r *run) ws() {
	if r.cookie07 == nil || r.cid == "" {
		r.res("BOARD-WS", false, "no board session or company for s07")
		return
	}
	hdr := http.Header{"Origin": {"https://" + board07}, "Cookie": {frontdoor.BoardCookie + "=" + r.cookie07.Value}}
	conn, resp, err := frontdoor.WSDial(front, board07, "/api/companies/"+r.cid+"/events/ws", hdr, 10*time.Second)
	if conn == nil {
		r.res("BOARD-WS", false, "handshake: %d %v", status(resp), err)
		return
	}
	defer conn.Close()
	a := r.issue(fmt.Sprintf("s08 websocket probe %d", time.Now().Unix()), "https://"+board07)
	start := time.Now()
	msg, err := conn.ReadText(30 * time.Second)
	r.jw.keep(msg)
	var ev struct {
		Type string `json:"type"`
	}
	json.Unmarshal([]byte(msg), &ev)
	r.info("ws-event", "first event %q after %.1fs (issue POST %d)", ev.Type, time.Since(start).Seconds(), a.status)
	r.res("BOARD-WS", err == nil && msg != "", "101 through the front door; an event arrived after creating an issue (%q)%s", ev.Type, errText(err))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return " | " + err.Error()
}

func (r *run) cors() {
	if r.cookie07 == nil {
		r.res("BOARD-CORS", false, "no board session for s07")
		return
	}
	var f fails
	for _, m := range []string{"OPTIONS", "GET"} {
		a := r.w.do(call{method: m, url: "https://" + board07 + "/api/companies", cookies: []*http.Cookie{r.cookie07},
			hdr: http.Header{"Origin": {"https://evil.example"}, "Access-Control-Request-Method": {"POST"}}})
		acao := a.header.Get("Access-Control-Allow-Origin")
		f.want(acao == "", "%s: ACAO %q (%d)", m, acao, a.status)
	}
	r.res("BOARD-CORS", len(f) == 0, "a preflight and a GET from a foreign origin get no Access-Control-Allow-Origin%s", detail(f))
}

func (r *run) cookies() {
	var f fails
	// The browser model: a cookie jar logs in on the dashboard and opens the
	// s09 board; host-only cookies stay with their host.
	_, err := r.loginDashboard(r.jw)
	f.want(err == nil, "jar login: %v", err)
	a := r.jw.do(call{url: dashOrig + frontdoor.BoardAuthPath + "?host=" + board09 + "&next=%2Fprobe"})
	f.want(a.status == 303, "jar board-auth: %d", a.status)
	if loc := a.header.Get("Location"); loc != "" {
		if u, _ := url.Parse(loc); u != nil {
			r.secret("token jar", u.Query().Get("token"))
		}
		a = r.jw.do(call{url: loc})
		f.want(a.status == 303, "jar auth: %d", a.status)
	}
	a = r.jw.do(call{url: "https://" + board09 + "/probe"})
	var rep frontdoor.EchoReport
	json.Unmarshal([]byte(a.body), &rep)
	f.want(a.status == 200 && len(rep.Cookies) == 0, "the board's upstream saw cookies %v (%d)", rep.Cookies, a.status)
	names := func(u string) []string {
		pu, _ := url.Parse(u)
		var out []string
		for _, c := range r.jar.Cookies(pu) {
			out = append(out, c.Name)
		}
		sort.Strings(out)
		return out
	}
	dashNames, boardNames := names(dashOrig+"/"), names("https://"+board09+"/")
	f.want(slices.Contains(dashNames, frontdoor.SessionCookie) && !slices.Contains(dashNames, frontdoor.BoardCookie), "dashboard jar %v", dashNames)
	f.want(slices.Contains(boardNames, frontdoor.BoardCookie) && !slices.Contains(boardNames, frontdoor.SessionCookie), "board jar %v", boardNames)
	// Paperclip's own cookies, as seen through the board of s07.
	var pc []string
	for _, line := range r.pcSet {
		name, rest, _ := strings.Cut(line, "=")
		attrs := strings.ToLower(rest)
		pc = append(pc, name)
		f.want(!frontdoor.IsWsmCookie(name), "Paperclip set %s", name)
		f.want(!strings.Contains(attrs, "domain="), "Paperclip cookie %s has a Domain", name)
	}
	r.info("paperclip-cookies", "%v", pc)
	r.res("COOKIES", len(f) == 0, "the dashboard cookie stays on the dashboard host and the board cookie on its board host (cookie jar); Paperclip set %d cookie(s), none __Host-wsm_* and none with a Domain%s", len(pc), detail(f))
}

// ---- webhook criteria --------------------------------------------------------

var hookRoutes = []string{
	"/api/chat-webhooks/s08-unknown/slack",
	"/api/chat-webhooks/agentmail/s08-unknown",
	"/api/voice-webhooks/s08-unknown/events",
	"/api/voice-webhooks/s08-unknown/tools",
	"/api/plugins/s08-unknown/webhooks/s08",
	"/api/routine-triggers/public/s08-unknown/fire",
}

func (r *run) hooksAllow() {
	var got []string
	statuses := map[string]int{}
	for _, p := range hookRoutes {
		a := r.w.do(call{method: "POST", url: "https://" + hook07 + p, body: "{}"})
		statuses[p] = a.status
		got = append(got, fmt.Sprintf("%s=%d", p, a.status))
	}
	time.Sleep(time.Second)
	events := readAudit()
	var f fails
	for _, p := range hookRoutes {
		ok := false
		for _, e := range events {
			if e.Kind == "hook" && e.Host == hook07 && e.Path == p && e.Decision == "forward" && e.Status == statuses[p] {
				ok = true
			}
		}
		f.want(ok, "%s not forwarded", p)
	}
	r.res("HOOKS-ALLOW", len(f) == 0, "every webhook route reached Paperclip (audit: forward): %s%s", strings.Join(got, " "), detail(f))
}

func (r *run) hooksDeny() {
	var f fails
	type probe struct {
		method, path string
	}
	probes := []probe{{"GET", "/"}, {"GET", "/api/companies"}, {"POST", "/api/companies/x/issues"},
		{"POST", "/api/chat-webhooks/a/b/"}, {"POST", "/api/chat-webhooks/a%2Fb/slack"}, {"GET", "/api/chat-webhooks/a/slack"},
		{"POST", "/__wsm/auth"}, {"POST", "/api/voice-webhooks/a/admin"}}
	for _, p := range probes {
		a := r.w.do(call{method: p.method, url: "https://" + hook07 + p.path, body: "{}"})
		f.want(a.status == 404 && strings.HasPrefix(a.header.Get("Content-Type"), "text/plain"), "%s %s: %d", p.method, p.path, a.status)
	}
	// What a webhook carries in: no cookie, no Authorization, no identity.
	ck := "pc_session=1"
	if r.cookie09 != nil {
		ck += "; " + frontdoor.BoardCookie + "=" + r.cookie09.Value
	}
	a := r.w.do(call{method: "POST", url: "https://" + hook09 + "/api/chat-webhooks/a/slack", body: `{"a":1}`,
		hdr: merge(asHeader(r.h09), http.Header{"Cookie": {ck}, "Authorization": {"Bearer forged"}})})
	var rep frontdoor.EchoReport
	json.Unmarshal([]byte(a.body), &rep)
	f.want(a.status == 200 && len(rep.CloudHashes) == 0 && len(rep.Cookies) == 0 && rep.Headers["authorization"] == nil,
		"echo saw %d cloud headers, cookies %v, authorization %v (%d)", len(rep.CloudHashes), rep.Cookies, rep.Headers["authorization"] != nil, a.status)
	big := strings.Repeat("x", 1<<20+1)
	a = r.w.do(call{method: "POST", url: "https://" + hook09 + "/api/chat-webhooks/a/slack", body: big})
	f.want(a.status == 413, "1 MiB + 1: %d", a.status)
	limited := 0
	for range 30 {
		if r.w.do(call{method: "POST", url: "https://" + hook09 + "/api/chat-webhooks/a/slack", body: "{}"}).status == 429 {
			limited++
		}
	}
	f.want(limited > 0, "no 429 in 30 quick requests")
	r.res("HOOKS-DENY", len(f) == 0, "other routes and methods 404 from the front door; no cookie, Authorization or x-paperclip-cloud-* reaches the upstream; 413 over 1 MiB; %d of 30 quick requests got 429%s", limited, detail(f))
}

func (r *run) hooksNoBoard() {
	var f fails
	a := r.w.do(call{url: "https://" + hook07 + "/"})
	f.want(a.status == 404, "/: %d", a.status)
	hdr := http.Header{}
	if r.cookie07 != nil {
		hdr.Set("Cookie", frontdoor.BoardCookie+"="+r.cookie07.Value)
	}
	a = r.w.do(call{url: "https://" + hook07 + "/api/companies", hdr: hdr})
	f.want(a.status == 404, "/api/companies with a board cookie: %d", a.status)
	conn, resp, err := frontdoor.WSDial(front, hook07, "/api/companies/"+r.cid+"/events/ws",
		merge(hdr, http.Header{"Origin": {"https://" + hook07}}), 10*time.Second)
	if conn != nil {
		conn.Close()
	}
	f.want(err == nil && status(resp) == 404, "websocket: %d %v", status(resp), err)
	r.res("HOOKS-NO-BOARD", len(f) == 0, "the webhook host serves no board: /, /api/companies (even with a board cookie) and the WebSocket give 404%s", detail(f))
}

// ---- the rest ----------------------------------------------------------------

func (r *run) directPort() {
	out, _ := exec.Command("runuser", "-u", "nobody", "--", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"-m", "5", "http://127.0.0.1:3100/api/companies").Output()
	r.info("direct-port", "another host user on Paperclip's loopback port, without headers: GET /api/companies -> %s", strings.TrimSpace(string(out)))
}

func readAudit() []frontdoor.Event {
	data, _ := os.ReadFile(*auditPath)
	var out []frontdoor.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e frontdoor.Event
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func (r *run) audit() {
	var f fails
	data, err := os.ReadFile(*auditPath)
	f.want(err == nil, "read audit: %v", err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	decisions := map[string]int{}
	for _, line := range lines {
		var e frontdoor.Event
		if json.Unmarshal([]byte(line), &e) != nil || e.Decision == "" {
			f.want(false, "bad audit line")
			continue
		}
		decisions[e.Decision]++
		if e.Note != "" {
			decisions["note:"+e.Note]++
		}
	}
	r.info("audit-decisions", "%d lines %v", len(lines), decisions)
	journal, _ := exec.Command("journalctl", "-u", "s08-frontdoor", "-u", "s08-echo", "--no-pager").CombinedOutput()
	received := r.w.received() + r.jw.received()
	for label, v := range r.secrets {
		if len(v) < 8 {
			continue
		}
		f.want(!strings.Contains(string(data), v), "the audit holds a %s", label)
		f.want(!strings.Contains(string(journal), v), "the journal holds a %s", label)
		if strings.HasPrefix(label, "tenant token") {
			f.want(!strings.Contains(received, v), "a response held a %s", label)
		}
	}
	r.res("AUDIT", len(f) == 0, "%d JSON lines, each with a decision; no token, cookie, session or tenant-token value in the audit or the journal; no tenant token in any response (%d secrets checked)%s", len(lines), len(r.secrets), detail(f))
}
