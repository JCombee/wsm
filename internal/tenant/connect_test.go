package tenant

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/sandbox"
)

// dialConnect sends a connect request and returns the connection, its reader
// and the response. extra headers replace the upgrade headers when upgrade is
// false.
func dialConnect(t *testing.T, addr, id string, upgrade bool, query string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	req, _ := http.NewRequest("POST", "http://tenant/v1/tenant/sandboxes/"+id+"/connect"+query, nil)
	if upgrade {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", ConnectProtocol)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

func connectEnd(t *testing.T, au *memAudit) (audit.Event, connectAudit) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, ev := range au.list() {
			if ev.Tool == "tenant.connect.end" {
				a := argsOf(ev)
				if a.Connect == nil {
					t.Fatalf("end line without connect args: %s", ev.Args)
				}
				return ev, *a.Connect
			}
		}
	}
	t.Fatal("no connect end line")
	return audit.Event{}, connectAudit{}
}

func TestConnectRouteBytesBothWays(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	conn, br, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != ConnectProtocol {
		t.Fatalf("status %d upgrade %q", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	fs := waitStream(t, e.b.ex)
	// Binary-safe, larger than one read: every byte value, repeated.
	up := bytes.Repeat([]byte{0, 1, 2, 0xfe, 0xff, '\r', '\n', 'x'}, 20000)
	down := bytes.Repeat([]byte{0xff, 0, 7, '\n', 'y'}, 30000)
	go func() {
		if _, err := conn.Write(up); err != nil {
			t.Errorf("client write: %v", err)
		}
		conn.(*net.TCPConn).CloseWrite()
	}()
	go func() {
		for off := 0; off < len(down); off += 9000 {
			end := min(off+9000, len(down))
			fs.emit(1, string(down[off:end]))
		}
		fs.emit(2, "wsm-fs: note\n")
		// The process ends once its stdin closed and the data is out.
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			fs.mu.Lock()
			closed := fs.closedWrite
			fs.mu.Unlock()
			if closed {
				break
			}
		}
		fs.end(0)
	}()
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(got, down) {
		t.Errorf("down differs: %d bytes, want %d", len(got), len(down))
	}
	fs.mu.Lock()
	gotUp, closedWrite := fs.stdin.String(), fs.closedWrite
	fs.mu.Unlock()
	if gotUp != string(up) || !closedWrite {
		t.Errorf("up differs (%d of %d bytes) or stdin not closed (%v)", len(gotUp), len(up), closedWrite)
	}

	cfg := e.b.ex.lastCfg()
	want := fsproto.ExecArgv(cfg.Cmd[2], int(DefaultConnectMax/time.Second), fsproto.ConnectArgv())
	if cfg.User != execUser || !cfg.AttachStdin || !cfg.AttachStdout || !slices.Equal(cfg.Cmd, want) || len(cfg.Env) != 0 ||
		e.b.ex.container != sandbox.WorkContainer(sb.ID) {
		t.Errorf("exec config %+v want cmd %q in %q", cfg, want, e.b.ex.container)
	}
	// The audit: one decision, one end line; counts only.
	ev, end := connectEnd(t, e.au)
	evs := e.au.list()
	if evs[0].Tool != "tenant.connect" || evs[0].Result != audit.ResultOK || argsOf(evs[0]).Sandbox != sb.Slug {
		t.Errorf("decision %+v args %s", evs[0], evs[0].Args)
	}
	if ev.Result != audit.ResultOK || end.Reason != ReasonExit || end.ExitCode == nil || *end.ExitCode != 0 ||
		end.BytesIn != int64(len(up)) || end.BytesOut != int64(len(down)) || end.BytesErr != 13 {
		t.Errorf("end line %+v", end)
	}
	for _, ev := range evs {
		if bytes.Contains(ev.Args, []byte("xxxx")) || bytes.Contains(ev.Args, []byte("yyyy")) || len(ev.Args) > 2048 {
			t.Errorf("the audit holds stream content or too much: %s", ev.Args)
		}
	}
	if e.b.ex.stopRuns() != 0 {
		t.Error("a finished stream was stopped")
	}
}

func TestConnectRouteRefuses(t *testing.T) {
	e := newTestEnv(t)
	mine := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	stopped := e.b.add(db.Sandbox{Slug: "tstopped001", Origin: db.OriginTenant, Status: db.StatusStopped})
	other := e.b.add(db.Sandbox{Slug: "totherproj1", Origin: db.OriginTenant, ProjectID: "otherprojecx"})
	owner := e.b.add(db.Sandbox{Slug: "townerbox01", Origin: db.OriginDashboard})
	addr := execServer(t, e, crUID)
	tests := []struct {
		name, id string
		upgrade  bool
		query    string
		status   int
	}{
		{"wrong sandbox", "tnosuchbox1", true, "", http.StatusNotFound},
		{"other project", other.Slug, true, "", http.StatusNotFound},
		{"made by the owner", owner.Slug, true, "", http.StatusNotFound},
		{"bad id", "../etc", true, "", http.StatusNotFound},
		{"stopped", stopped.Slug, true, "", http.StatusConflict},
		{"no upgrade", mine.Slug, false, "", http.StatusBadRequest},
		{"a port in the query", mine.Slug, true, "?port=22", http.StatusBadRequest},
		{"a host in the query", mine.Slug, true, "?host=10.0.0.1", http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, resp := dialConnect(t, addr, tc.id, tc.upgrade, tc.query)
			if resp.StatusCode != tc.status {
				t.Errorf("status %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
	if e.b.ex.next != 0 {
		t.Errorf("%d execs started for refused requests", e.b.ex.next)
	}
}

func TestConnectRouteRefusesABody(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /v1/tenant/sandboxes/%s/connect HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: %s\r\nContent-Length: 14\r\n\r\n{\"port\": 22}\r\n", sb.Slug, ConnectProtocol)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest || e.b.ex.next != 0 {
		t.Errorf("status %d, execs %d", resp.StatusCode, e.b.ex.next)
	}
}

func TestConnectRoutePeerOnly(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID+1)
	_, _, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusForbidden || e.b.ex.next != 0 {
		t.Errorf("status %d, execs %d", resp.StatusCode, e.b.ex.next)
	}
}

func TestConnectRouteLimitPerSandbox(t *testing.T) {
	e := newTestEnv(t)
	e.s.MaxConnects = 2
	a := e.b.add(db.Sandbox{Slug: "tsandboxaaa", Origin: db.OriginTenant})
	b := e.b.add(db.Sandbox{Slug: "tsandboxbbb", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	for i := 0; i < 2; i++ {
		if _, _, resp := dialConnect(t, addr, a.Slug, true, ""); resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("connection %d: status %d", i, resp.StatusCode)
		}
	}
	// The third to the same sandbox is refused, one to another sandbox is not.
	if _, _, resp := dialConnect(t, addr, a.Slug, true, ""); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("third connection: status %d", resp.StatusCode)
	}
	if _, _, resp := dialConnect(t, addr, b.Slug, true, ""); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("other sandbox: status %d", resp.StatusCode)
	}
	last := e.au.list()
	var denied int
	for _, ev := range last {
		if ev.Tool == "tenant.connect" && ev.Result == audit.ResultDenied {
			denied++
		}
	}
	if denied != 1 {
		t.Errorf("%d denied decisions in the audit", denied)
	}
}

func TestConnectRouteIdleTimeout(t *testing.T) {
	e := newTestEnv(t)
	e.s.ConnectIdle = 150 * time.Millisecond
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	stopped := make(chan struct{})
	e.b.ex.onStop = func() { close(stopped) }
	conn, br, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fs := waitStream(t, e.b.ex)
	// Traffic keeps the stream alive past the idle time...
	for i := 0; i < 4; i++ {
		time.Sleep(60 * time.Millisecond)
		if _, err := conn.Write([]byte("k")); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-stopped:
		t.Fatal("stopped while bytes were moving")
	default:
	}
	// ...silence ends it.
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("an idle stream was not stopped")
	}
	fs.end(143)
	_, _ = io.Copy(io.Discard, br)
	ev, end := connectEnd(t, e.au)
	if end.Reason != ReasonIdle || ev.Result != audit.ResultError {
		t.Errorf("end %+v result %s", end, ev.Result)
	}
	if e.b.ex.stopRuns() != 1 {
		t.Errorf("%d stops", e.b.ex.stopRuns())
	}
}

func TestConnectRouteClientGone(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	stopped := make(chan struct{})
	e.b.ex.onStop = func() { close(stopped) }
	conn, _, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fs := waitStream(t, e.b.ex)
	// A client that vanishes (reset) without a half-close ends the process.
	conn.(*net.TCPConn).SetLinger(0)
	conn.Close()
	// Bytes from the sandbox now fail to reach it, or the read fails first.
	go func() {
		for i := 0; i < 50; i++ {
			fs.emit(1, strings.Repeat("z", 1000))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the process was not stopped after the client went away")
	}
	fs.end(143)
	_, end := connectEnd(t, e.au)
	if end.Reason != ReasonCancel {
		t.Errorf("reason %q", end.Reason)
	}
}

func TestConnectRouteConnectFailed(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	addr := execServer(t, e, crUID)
	conn, br, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fs := waitStream(t, e.b.ex)
	// The Runner does not listen: wsm-fs connect says so and exits 2.
	fs.emit(2, "wsm-fs: connect: refused\n")
	fs.end(fsproto.ExitConnectFailed)
	if b, _ := io.ReadAll(br); len(b) != 0 {
		t.Errorf("bytes %q from a failed connect", b)
	}
	conn.Close()
	_, end := connectEnd(t, e.au)
	if end.ExitCode == nil || *end.ExitCode != fsproto.ExitConnectFailed || end.Reason != ReasonExit {
		t.Errorf("end %+v", end)
	}
}

func TestConnectStartFailureIsPlainHTTP(t *testing.T) {
	e := newTestEnv(t)
	sb := e.b.add(db.Sandbox{Slug: "tmine000001", Origin: db.OriginTenant})
	e.b.ex.startErr = fmt.Errorf("podman is gone")
	addr := execServer(t, e, crUID)
	_, _, resp := dialConnect(t, addr, sb.Slug, true, "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d", resp.StatusCode)
	}
	// A slot of a failed start is released.
	e.b.ex.startErr = nil
	if _, _, resp := dialConnect(t, addr, sb.Slug, true, ""); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("after the failure: status %d", resp.StatusCode)
	}
}
