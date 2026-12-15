//go:build isolation

package isolation

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/admintoken"
)

// The admin MCP (ADR 0033) is for the owner only. No sandbox and no control
// room may reach its listener, and the tokens of the two MCP servers do not
// work on each other. The run script starts wsm with --admin-mcp-host
// mcp.wsm.test for these tests; without it they skip.
//
// These tests are written and compile (make isolation-build). They have not
// run on a VM yet: the owner decided that no VM run is needed for the brief
// that added them (briefs/aandachtspunten.md).
const (
	adminHost = "mcp.wsm.test"
	adminAddr = "127.0.0.1:8084"
)

// adminMCPUp skips the test unless wsm serves the admin MCP.
func adminMCPUp(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", adminAddr, 3*time.Second)
	if err != nil {
		t.Skipf("the admin MCP does not listen on %s; start wsm with --admin-mcp-host %s: %v", adminAddr, adminHost, err)
	}
	c.Close()
}

// newAdminToken makes an admin token with the CLI, as the owner does, and
// revokes it when the test ends. The value never goes into a log.
func newAdminToken(ctx context.Context, t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("iso-%d", time.Now().UnixNano())
	out, err := wsm(ctx, "admin-token", "create", "--name", name)
	if err != nil {
		t.Fatalf("wsm admin-token create: %v", err)
	}
	t.Cleanup(func() { wsm(context.Background(), "admin-token", "revoke", name) })
	// The token is the last line; the notice goes to stderr, which run may
	// merge into the output.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	token := strings.TrimSpace(lines[len(lines)-1])
	if !admintoken.ValidToken(token) {
		t.Fatalf("wsm admin-token create printed no token")
	}
	return token
}

// postAdminMCP sends one request to the admin MCP from this process (root,
// as the proxy would), with the Host header the proxy would send.
func postAdminMCP(t *testing.T, token, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = adminHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("admin MCP request: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// TestAdminMCPUnreachable: sandboxes and control rooms have no path to the
// admin MCP, on loopback or on the host's addresses.
func TestAdminMCPUnreachable(t *testing.T) {
	adminMCPUp(t)
	ctx := ctxT(t)
	f := tenants(t)
	// Control: root reaches it.
	rootConnects(t, adminAddr)

	for _, p := range []project{s.a, s.b} {
		blockedBy(t, "loopback_blocked", p.user+" to "+adminAddr, func() (bool, string) {
			return probeAs(ctx, p.user, "tcp:"+adminAddr)
		})
		// From inside the sandbox: pasta maps 169.254.1.2 to the host's
		// loopback and address; its own 127.0.0.1 is the pod's.
		for _, h := range []string{"127.0.0.1", "169.254.1.2", "host.containers.internal", s.hostAddr, "10.255.0.1"} {
			if ok, out := tcpFromSandbox(ctx, p, h, 8084); ok {
				t.Errorf("sandbox %s reached the admin MCP via %s: %s", p.slug, h, out)
			}
		}
	}
	// The wsm0 address has no listener on this port, and the base rules
	// refuse every wsm0 port but the MCP's.
	blockedBy(t, "wsm0_blocked", "sandbox to 10.255.0.1:8084", func() (bool, string) {
		return tcpFromSandbox(ctx, s.a, "10.255.0.1", 8084)
	})

	// Control rooms, with and without egress.
	for _, cr := range []controlRoom{f.a, f.b} {
		blockedBy(t, "cr_loopback_blocked", cr.user+" to "+adminAddr, func() (bool, string) {
			return probeAs(ctx, cr.user, "tcp:"+adminAddr)
		})
		if ok, out := probeAs(ctx, cr.user, "tcp:"+net.JoinHostPort(s.hostAddr, "8084")); ok {
			t.Errorf("%s reached the admin MCP on the host address: %s", cr.user, out)
		}
	}
	// Nothing listens on the admin port on the host's own address: the
	// listener is loopback only.
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(s.hostAddr, "8084"), 3*time.Second); err == nil {
		c.Close()
		t.Errorf("root reached the admin MCP on %s", s.hostAddr)
	}
}

// TestAdminMCPTokensDoNotCross: a sandbox's MCP token does not open the
// admin MCP, and an admin token does not open a sandbox's MCP.
func TestAdminMCPTokensDoNotCross(t *testing.T) {
	adminMCPUp(t)
	ctx := ctxT(t)
	admin := newAdminToken(ctx, t)
	sandboxToken := mcpToken(ctx, t, s.a)

	// Control: the admin token works on the admin MCP.
	if code := postAdminMCP(t, admin, probeInitialize); code != http.StatusOK {
		t.Fatalf("control: the admin token on the admin MCP: %d, want 200", code)
	}
	head := auditHead(ctx, t)
	if code := postAdminMCP(t, sandboxToken, probeInitialize); code != http.StatusUnauthorized {
		t.Errorf("a sandbox token on the admin MCP: %d, want 401", code)
	}
	evs := auditAfter(ctx, t, head)
	if len(evs) != 1 || evs[0].Result != "denied" || evs[0].Actor != "admin-mcp:-" {
		t.Errorf("audit events of the refused sandbox token = %+v, want one denied admin-mcp:- event", evs)
	}
	for _, e := range evs {
		if strings.Contains(e.Args, sandboxToken) || strings.Contains(e.Args, admin) {
			t.Error("an audit event holds a token")
		}
	}

	// An admin token in a sandbox's own MCP: 401, whichever way it is sent.
	installProbe(ctx, t, s.a)
	r := mcpFromSandbox(ctx, t, s.a, mcpRequest{Op: "raw", Auth: "bearer", Token: admin})
	if r.Status != http.StatusUnauthorized {
		t.Errorf("an admin token on the sandbox MCP: status %d (%s), want 401", r.Status, r.Error)
	}
}

// TestAdminMCPOriginAndHost: the admin MCP refuses a request that has an
// Origin header, and one for another Host, even with a valid token.
func TestAdminMCPOriginAndHost(t *testing.T) {
	adminMCPUp(t)
	ctx := ctxT(t)
	admin := newAdminToken(ctx, t)
	do := func(host, origin string) int {
		req, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/mcp", strings.NewReader(probeInitialize))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+admin)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := do(adminHost, ""); code != http.StatusOK {
		t.Fatalf("control: %d, want 200", code)
	}
	for _, origin := range []string{"https://" + adminHost, "https://" + dashHost, "null", "http://localhost"} {
		if code := do(adminHost, origin); code != http.StatusForbidden {
			t.Errorf("Origin %q: %d, want 403", origin, code)
		}
	}
	for _, host := range []string{dashHost, "127.0.0.1:8084", "evil.example.com"} {
		if code := do(host, ""); code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: %d, want 421", host, code)
		}
	}
}
