//go:build isolation

package isolation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/JCombee/wsm/internal/controlroom"
)

// The front door (ADR 0028): boards behind the passkey login with an exact
// Origin rule, webhooks on Paperclip's webhook routes only, and the board
// ports closed to every host user but root and wsm.

// boardLogin walks the board login of project slug: the board sends the
// browser to the dashboard, the dashboard hands out a one-time token, the
// board swaps it for its cookie.
func boardLogin(t *testing.T, se session, slug string) *http.Cookie {
	t.Helper()
	host := slug + "." + boardDomain
	resp, body := doWeb(t, webReq{url: "http://" + host + "/api/companies?x=1"})
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 303 || loc == nil || loc.Host != dashHost || loc.Path != "/board-auth" ||
		loc.Query().Get("host") != host || loc.Query().Get("next") != "/api/companies?x=1" {
		t.Fatalf("board without cookie: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	resp, body = doWeb(t, webReq{url: "http://" + dashHost + loc.RequestURI(), cookies: []*http.Cookie{se.cookie}})
	tok, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 303 || tok == nil || tok.Host != host || tok.Path != "/__wsm/auth" {
		t.Fatalf("board-auth: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	resp, _ = doWeb(t, webReq{url: "http://" + host + tok.RequestURI()})
	c := cookieOf(resp, "__Host-wsm_board")
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/api/companies?x=1" || c == nil {
		t.Fatalf("board auth: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.Path != "/" {
		t.Errorf("board cookie %+v", c)
	}
	if resp, _ := doWeb(t, webReq{url: "http://" + host + tok.RequestURI()}); resp.StatusCode != 403 {
		t.Errorf("board token replay: %d", resp.StatusCode)
	}
	return c
}

// TestFrontDoor checks the front door without a running pod: control room
// B never starts, so whatever passes the front door's checks ends in 503.
func TestFrontDoor(t *testing.T) {
	se := dashSession(t)
	f := tenants(t)
	ctx := ctxT(t)
	board := f.b.project.slug + "." + boardDomain
	boardA := f.a.project.slug + "." + boardDomain
	hook := f.b.project.slug + "." + hookDomain

	// "Vanaf het internet": no board without a passkey session.
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		resp, _ := doWeb(t, webReq{method: m, url: "http://" + board + "/api/companies", body: "{}",
			headers: map[string]string{"Origin": "https://" + board}})
		if resp.StatusCode != 401 {
			t.Errorf("%s without session: %d", m, resp.StatusCode)
		}
	}
	// The dashboard session itself is no board session.
	if resp, _ := doWeb(t, webReq{url: "http://" + board + "/", cookies: []*http.Cookie{se.cookie}}); resp.StatusCode != 303 {
		t.Errorf("dashboard cookie on the board: %d", resp.StatusCode)
	}
	// /board-auth hands out nothing for a project without a control room,
	// or for a host outside the board domain.
	for host, want := range map[string]int{"iso-nope." + boardDomain: 404, "main--iso-b." + previewDomain: 400, dashHost: 400} {
		resp, _ := doWeb(t, webReq{url: "http://" + dashHost + "/board-auth?host=" + url.QueryEscape(host), cookies: []*http.Cookie{se.cookie}})
		if resp.StatusCode != want {
			t.Errorf("board-auth for %s: %d, want %d", host, resp.StatusCode, want)
		}
	}
	// A token belongs to one board, and a wrong try uses it up.
	resp, _ := doWeb(t, webReq{url: "http://" + dashHost + "/board-auth?host=" + board, cookies: []*http.Cookie{se.cookie}})
	tok, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 303 || tok == nil {
		t.Fatalf("board-auth: %d", resp.StatusCode)
	}
	for _, host := range []string{boardA, board} {
		if resp, _ := doWeb(t, webReq{url: "http://" + host + tok.RequestURI()}); resp.StatusCode != 403 {
			t.Errorf("B's token on %s: %d", host, resp.StatusCode)
		}
	}

	c := boardLogin(t, se, f.b.project.slug)
	// The cookie belongs to its board.
	if resp, _ := doWeb(t, webReq{url: "http://" + boardA + "/", cookies: []*http.Cookie{c}}); resp.StatusCode != 303 {
		t.Errorf("B's cookie on A's board: %d", resp.StatusCode)
	}
	// /__wsm/ is never forwarded.
	if resp, _ := doWeb(t, webReq{url: "http://" + board + "/__wsm/x", cookies: []*http.Cookie{c}}); resp.StatusCode != 404 {
		t.Errorf("/__wsm/x: %d", resp.StatusCode)
	}

	// The Origin rule, before anything reaches the control room: another
	// board, a preview, the dashboard, null, http and none are refused.
	for _, origin := range []string{"https://" + boardA, "https://main--" + f.b.project.slug + "." + previewDomain,
		dashOrigin, "null", "http://" + board, ""} {
		h := map[string]string{}
		if origin != "" {
			h["Origin"] = origin
		}
		if resp, _ := doWeb(t, webReq{method: "POST", url: "http://" + board + "/api/companies", body: "{}", headers: h,
			cookies: []*http.Cookie{c}}); resp.StatusCode != 403 {
			t.Errorf("POST with Origin %q: %d", origin, resp.StatusCode)
		}
		hdr := http.Header{"Cookie": {c.Name + "=" + c.Value}}
		if origin != "" {
			hdr.Set("Origin", origin)
		}
		ws, wresp, err := websocket.Dial(ctx, "ws://"+boardAddr+"/api/companies/x/events/ws",
			&websocket.DialOptions{Host: board, HTTPHeader: hdr})
		if err == nil {
			ws.CloseNow()
			t.Errorf("upgrade with Origin %q: connected", origin)
		} else if wresp == nil || wresp.StatusCode != 403 {
			t.Errorf("upgrade with Origin %q: %v", origin, err)
		}
	}
	// With its own origin the request passes the front door and finds the
	// control room down.
	if resp, _ := doWeb(t, webReq{method: "POST", url: "http://" + board + "/api/companies", body: "{}",
		headers: map[string]string{"Origin": "https://" + board}, cookies: []*http.Cookie{c}}); resp.StatusCode != 503 {
		t.Errorf("POST from the board's origin, pod down: %d", resp.StatusCode)
	}
	if resp, _ := doWeb(t, webReq{url: "http://a." + board + "/", cookies: []*http.Cookie{c}}); resp.StatusCode != 404 {
		t.Errorf("a host below a board: %d", resp.StatusCode)
	}

	// "Vanaf het internet": the webhook host passes only webhook routes.
	for _, tt := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/", 404},
		{"GET", "/api/companies", 404},
		{"POST", "/api/companies", 404},
		{"POST", "/api/chat-webhooks/x/../../companies", 404},
		{"GET", "/api/chat-webhooks/pub/slack", 404},
		{"POST", "/api/chat-webhooks/pub/slack", 503},
		{"POST", "/api/routine-triggers/public/pub/fire", 503},
	} {
		resp, _ := doWeb(t, webReq{method: tt.method, url: "http://" + hook + tt.path, cookies: []*http.Cookie{c, se.cookie}})
		if resp.StatusCode != tt.want {
			t.Errorf("hook %s %s: %d, want %d", tt.method, tt.path, resp.StatusCode, tt.want)
		}
	}
	big := strings.Repeat("x", 1<<20+1)
	if resp, _ := doWeb(t, webReq{method: "POST", url: "http://" + hook + "/api/chat-webhooks/pub/slack", body: big}); resp.StatusCode != 413 {
		t.Errorf("big webhook: %d", resp.StatusCode)
	}
	limited := 0
	for range 40 {
		if resp, _ := doWeb(t, webReq{method: "POST", url: "http://" + hook + "/api/chat-webhooks/pub/slack", body: "{}"}); resp.StatusCode == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Error("40 quick webhooks, none limited")
	}

	// The board port: root and wsm may connect; project users, control
	// rooms and other host users are refused by board_blocked. B's pod
	// never runs, so a root listener stands in for it.
	port, err := controlroom.BoardPort(f.b.uid)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	listener(t, addr)
	rootConnects(t, addr)
	if ok, out := probeAs(ctx, "wsm", "tcp:"+addr); !ok {
		t.Errorf("wsm cannot reach the board port: %s", out)
	}
	for _, user := range []string{"nobody", s.a.user, f.a.user} {
		blockedBy(t, "board_blocked", user+" to B's board port", func() (bool, string) {
			return probeAs(ctx, user, "tcp:"+addr)
		})
	}
	// A listener that is not the control room's gets nothing from the
	// front door, even for an enabled control room: see TestControlRoomPod
	// and the unit tests (internal/frontdoor).
}

// checkBoardThroughFrontDoor runs in TestControlRoomPod once the board is
// ready: one passkey login reaches Paperclip as the owner, and the live
// events WebSocket opens from the board's origin.
func checkBoardThroughFrontDoor(ctx context.Context, t *testing.T, slug string) {
	t.Helper()
	se := dashSession(t)
	host := slug + "." + boardDomain
	c := boardLogin(t, se, slug)
	resp, body := doWeb(t, webReq{url: "http://" + host + "/api/companies", cookies: []*http.Cookie{c}})
	var companies []struct {
		ID string `json:"id"`
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &companies) != nil || len(companies) != 1 {
		t.Fatalf("companies through the front door: %d %.300s", resp.StatusCode, body)
	}
	for _, sc := range resp.Header.Values("Set-Cookie") {
		t.Logf("Paperclip sets a cookie through the front door: %.40s…", sc)
	}
	// The board's public URL is the board host (ADR 0028 §6).
	resp, body = doWeb(t, webReq{url: "http://" + host + "/api/health", cookies: []*http.Cookie{c}})
	if resp.StatusCode != 200 {
		t.Errorf("health through the front door: %d %.200s", resp.StatusCode, body)
	}
	hdr := http.Header{"Cookie": {c.Name + "=" + c.Value}, "Origin": {"https://" + host}}
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ws, wresp, err := websocket.Dial(wctx, "ws://"+boardAddr+"/api/companies/"+companies[0].ID+"/events/ws",
		&websocket.DialOptions{Host: host, HTTPHeader: hdr})
	if err != nil {
		st := 0
		if wresp != nil {
			st = wresp.StatusCode
		}
		t.Fatalf("live events through the front door: %d %v", st, err)
	}
	ws.CloseNow()
	// The same from another board's origin is refused.
	hdr.Set("Origin", "https://other."+boardDomain)
	if ws, _, err := websocket.Dial(wctx, "ws://"+boardAddr+"/api/companies/"+companies[0].ID+"/events/ws",
		&websocket.DialOptions{Host: host, HTTPHeader: hdr}); err == nil {
		ws.CloseNow()
		t.Error("live events from another board's origin: connected")
	}
}
