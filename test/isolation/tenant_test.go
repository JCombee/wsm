//go:build isolation

package isolation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/tenant"
)

// The tenant API tests (ADR 0020, brief P1). Control-room users get their
// own requests through the tenant probe, which runs as them.

// controlRoom is a control room the tests created.
type controlRoom struct {
	project project
	user    string
	uid     int
	socket  string
}

var (
	tenantOnce sync.Once
	tenantFix  *tenantFixture
	tenantErr  error
)

type tenantFixture struct {
	a, b controlRoom
}

// tenants creates the control rooms of projects A and B once. Deleting
// the projects in teardown removes them.
func tenants(t *testing.T) *tenantFixture {
	t.Helper()
	tenantOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		tenantFix, tenantErr = setupTenants(ctx)
	})
	if tenantErr != nil {
		t.Fatalf("tenant fixture: %v", tenantErr)
	}
	return tenantFix
}

func setupTenants(ctx context.Context) (*tenantFixture, error) {
	f := &tenantFixture{}
	for _, x := range []struct {
		p  project
		cr *controlRoom
	}{{s.a, &f.a}, {s.b, &f.b}} {
		if _, err := wsm(ctx, "controlroom", "create", x.p.slug); err != nil {
			return nil, err
		}
		cr, err := s.api.ControlRoom(ctx, x.p.slug)
		if err != nil {
			return nil, err
		}
		want := filepath.Join(tenant.DefaultSocketRoot, strconv.Itoa(x.p.uid), tenant.SocketName)
		if !cr.Open || cr.Socket != want {
			return nil, fmt.Errorf("control room of %s: open=%v socket=%q, want %q", x.p.slug, cr.Open, cr.Socket, want)
		}
		*x.cr = controlRoom{project: x.p, user: cr.LinuxUser, uid: cr.LinuxUID, socket: cr.Socket}
	}
	return f, nil
}

// tenantReq is one request of the tenant probe.
type tenantReq struct {
	Socket string           `json:"socket"`
	Method string           `json:"method"`
	Path   string           `json:"path"`
	Body   string           `json:"body,omitempty"`
	Exec   *tenant.ExecSpec `json:"exec,omitempty"`
	Stdin  string           `json:"stdin,omitempty"`
	// StopAfterMS sends a stop frame that long after the upgrade.
	StopAfterMS int `json:"stop_after_ms,omitempty"`
	// Connect upgrades to the connect protocol (ADR 0035), writes Send and
	// reads for ReadMS milliseconds; what came back is Stdout.
	Connect bool   `json:"connect,omitempty"`
	Send    string `json:"send,omitempty"`
	ReadMS  int    `json:"read_ms,omitempty"`
}

// tenantResp is what the probe saw.
type tenantResp struct {
	Status int    `json:"status"`
	Body   string `json:"body,omitempty"`
	// Raw is a tar answer, and BodyErr how reading the answer failed.
	Raw     []byte           `json:"raw,omitempty"`
	BodyErr string           `json:"body_err,omitempty"`
	Stdout  string           `json:"stdout,omitempty"`
	Stderr  string           `json:"stderr,omitempty"`
	Exit    *tenant.ExitInfo `json:"exit,omitempty"`
	Errors  []string         `json:"errors,omitempty"`
	Err     string           `json:"err,omitempty"`
}

const maxProbeOutput = 4 << 20

// tenantProbe runs as any user: it sends the request on stdin over a
// tenant socket and prints what came back as JSON.
func tenantProbe(stdin io.Reader, stdout io.Writer) int {
	var req tenantReq
	var resp tenantResp
	if err := json.NewDecoder(io.LimitReader(stdin, 4<<20)).Decode(&req); err != nil {
		resp.Err = "decode request: " + err.Error()
	} else {
		resp = doTenant(req)
	}
	json.NewEncoder(stdout).Encode(resp)
	return 0
}

func doTenant(req tenantReq) tenantResp {
	conn, err := net.DialTimeout("unix", req.Socket, 5*time.Second)
	if err != nil {
		return tenantResp{Err: err.Error()}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Minute))
	body := req.Body
	if req.Exec != nil {
		b, err := json.Marshal(req.Exec)
		if err != nil {
			return tenantResp{Err: err.Error()}
		}
		body = string(b)
	}
	hreq, err := http.NewRequest(req.Method, "http://tenant"+req.Path, strings.NewReader(body))
	if err != nil {
		return tenantResp{Err: err.Error()}
	}
	if body != "" {
		hreq.Header.Set("Content-Type", "application/json")
	}
	hreq.Header.Set(tenant.RequestIDHeader, "isolation")
	if req.Exec != nil {
		hreq.Header.Set("Connection", "Upgrade")
		hreq.Header.Set("Upgrade", tenant.Protocol)
	}
	if req.Connect {
		hreq.Header.Set("Connection", "Upgrade")
		hreq.Header.Set("Upgrade", tenant.ConnectProtocol)
	}
	if err := hreq.Write(conn); err != nil {
		return tenantResp{Err: err.Error()}
	}
	br := bufio.NewReader(conn)
	hresp, err := http.ReadResponse(br, hreq)
	if err != nil {
		return tenantResp{Err: err.Error()}
	}
	out := tenantResp{Status: hresp.StatusCode}
	if hresp.StatusCode != http.StatusSwitchingProtocols {
		data, err := io.ReadAll(io.LimitReader(hresp.Body, maxProbeOutput))
		hresp.Body.Close()
		if err != nil {
			out.BodyErr = err.Error()
		}
		if hresp.Header.Get("Content-Type") == "application/x-tar" {
			out.Raw = data
		} else {
			out.Body = string(data)
		}
		return out
	}
	if req.Connect {
		// Raw bytes: no frames after the 101.
		if req.Send != "" {
			if _, err := io.WriteString(conn, req.Send); err != nil {
				out.Err = "write: " + err.Error()
				return out
			}
		}
		conn.SetDeadline(time.Now().Add(time.Duration(req.ReadMS) * time.Millisecond))
		var got bytes.Buffer
		io.Copy(&got, io.LimitReader(br, maxProbeOutput))
		out.Stdout = got.String()
		return out
	}
	var wmu sync.Mutex
	write := func(typ byte, p []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		tenant.WriteFrame(conn, typ, p)
	}
	if req.Exec.Stdin {
		if req.Stdin != "" {
			write(tenant.FrameStdin, []byte(req.Stdin))
		}
		write(tenant.FrameStdinEOF, nil)
	}
	if req.StopAfterMS > 0 {
		stop := time.AfterFunc(time.Duration(req.StopAfterMS)*time.Millisecond, func() {
			write(tenant.FrameStop, nil)
		})
		defer stop.Stop()
	}
	var so, se bytes.Buffer
	for out.Exit == nil {
		typ, payload, err := tenant.ReadFrame(br)
		if err != nil {
			out.Err = "read frame: " + err.Error()
			break
		}
		switch typ {
		case tenant.FrameStdout:
			if so.Len() < maxProbeOutput {
				so.Write(payload)
			}
		case tenant.FrameStderr:
			if se.Len() < maxProbeOutput {
				se.Write(payload)
			}
		case tenant.FrameError:
			out.Errors = append(out.Errors, string(payload))
		case tenant.FrameExit:
			var ei tenant.ExitInfo
			if err := json.Unmarshal(payload, &ei); err != nil {
				out.Err = "exit frame: " + err.Error()
			}
			out.Exit = &ei
		default:
			out.Err = fmt.Sprintf("unknown frame type %#x", typ)
		}
	}
	out.Stdout, out.Stderr = so.String(), se.String()
	return out
}

// tenantAs sends req as user through the tenant probe.
func tenantAs(ctx context.Context, t *testing.T, user string, req tenantReq) tenantResp {
	t.Helper()
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "runuser", "-u", user, "--", s.probeBin)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", probeEnv + "=tenant"}
	cmd.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("tenant probe as %s: %v: %s %s", user, err, out, stderr.String())
	}
	var resp tenantResp
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("tenant probe output %q: %v", out, err)
	}
	return resp
}

// call sends one plain request as the control room's own user.
func (cr controlRoom) call(ctx context.Context, t *testing.T, method, path, body string) tenantResp {
	t.Helper()
	return tenantAs(ctx, t, cr.user, tenantReq{Socket: cr.socket, Method: method, Path: tenant.Prefix + path, Body: body})
}

// exec runs spec in sandbox id as the control room's own user.
func (cr controlRoom) exec(ctx context.Context, t *testing.T, id string, spec tenant.ExecSpec, stdin string, stopAfter time.Duration) tenantResp {
	t.Helper()
	return tenantAs(ctx, t, cr.user, tenantReq{Socket: cr.socket, Method: "POST",
		Path: tenant.Prefix + "sandboxes/" + id + "/exec", Exec: &spec, Stdin: stdin,
		StopAfterMS: int(stopAfter.Milliseconds())})
}

// create makes a tenant sandbox and removes it when the test ends.
func (cr controlRoom) create(ctx context.Context, t *testing.T, body string) tenant.Sandbox {
	t.Helper()
	r := cr.call(ctx, t, "POST", "sandboxes", body)
	if r.Status != http.StatusCreated {
		t.Fatalf("create as %s: %d %s %s", cr.user, r.Status, r.Body, r.Err)
	}
	var sb tenant.Sandbox
	if err := json.Unmarshal([]byte(r.Body), &sb); err != nil || !tenant.ValidSandboxID(sb.ID) {
		t.Fatalf("create response %q: %v", r.Body, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if r := cr.call(ctx, t, "DELETE", "sandboxes/"+sb.ID, ""); r.Status != http.StatusNoContent && r.Status != http.StatusNotFound {
			t.Errorf("clean up %s: %d %s", sb.ID, r.Status, r.Body)
		}
	})
	return sb
}

func wantStatus(t *testing.T, what string, r tenantResp, want int) {
	t.Helper()
	if r.Status != want {
		t.Errorf("%s: status %d, want %d: %s %s", what, r.Status, want, r.Body, r.Err)
	}
}

func TestControlRoomUser(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	for _, cr := range []controlRoom{f.a, f.b} {
		u, err := user.Lookup(cr.user)
		if err != nil {
			t.Fatal(err)
		}
		home := "/home/" + cr.user
		if u.Uid != strconv.Itoa(cr.uid) || u.Gid != strconv.Itoa(cr.uid) || u.HomeDir != home {
			t.Errorf("%s: uid=%s gid=%s home=%s", cr.user, u.Uid, u.Gid, u.HomeDir)
		}
		if out, _ := run(ctx, "getent", "passwd", cr.user); !strings.HasSuffix(strings.TrimSpace(out), ":/usr/sbin/nologin") {
			t.Errorf("%s: passwd entry %q, want the nologin shell", cr.user, out)
		}
		// Never in the manager's groups: no API socket, no Podman sockets.
		gids, err := u.GroupIds()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"wsm", "wsm-admin", "wsm-proc"} {
			if g, err := user.LookupGroup(name); err == nil && slices.Contains(gids, g.Gid) {
				t.Errorf("%s is a member of %s", cr.user, name)
			}
		}
		if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o700 || ownerOf(fi) != cr.uid {
			t.Errorf("%s: home %v %v", cr.user, fi, err)
		}
		first, last := helper.SubIDRange(cr.uid)
		subuid, _ := os.ReadFile("/etc/subuid")
		if !strings.Contains(string(subuid), fmt.Sprintf("%s:%d:%d\n", cr.user, first, last-first+1)) {
			t.Errorf("%s: no subuid range %d-%d", cr.user, first, last)
		}
		if _, err := os.Stat("/var/lib/systemd/linger/" + cr.user); err != nil {
			t.Errorf("%s: no linger: %v", cr.user, err)
		}

		// The socket directory: wsm's, with the control room's group.
		wsmUser, err := user.Lookup("wsm")
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(cr.socket)
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if !fi.IsDir() || fi.Mode().Perm() != 0o750 || strconv.Itoa(int(st.Uid)) != wsmUser.Uid || int(st.Gid) != cr.uid {
			t.Errorf("%s: mode %v uid %d gid %d, want 0750 wsm:%d", dir, fi.Mode(), st.Uid, st.Gid, cr.uid)
		}
		if fi, err := os.Lstat(cr.socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Errorf("%s: %v %v", cr.socket, fi, err)
		}
		if _, err := os.Stat(fmt.Sprintf("/etc/tmpfiles.d/wsm-tenant-%d.conf", cr.project.uid)); err != nil {
			t.Errorf("%s: no tmpfiles line: %v", cr.user, err)
		}
	}
}

func ownerOf(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func TestControlRoomReach(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	// Control: A's own socket answers A.
	if ok, out := probeAs(ctx, f.a.user, "unix:"+f.a.socket); !ok {
		t.Fatalf("control: %s cannot reach its own socket: %s", f.a.user, out)
	}
	for _, target := range []string{
		"/run/wsm/api.sock",
		helper.DefaultSocket,
		fmt.Sprintf("/run/user/%d/podman/podman.sock", f.a.project.uid),
		fmt.Sprintf("/run/user/%d/podman/podman.sock", f.b.project.uid),
	} {
		if ok, out := probeAs(ctx, f.a.user, "unix:"+target); ok {
			t.Errorf("%s reached %s: %s", f.a.user, target, out)
		}
	}
	// Another control room's socket, and project users on any.
	for _, c := range []struct {
		user, socket string
	}{
		{f.a.user, f.b.socket},
		{f.b.user, f.a.socket},
		{s.a.user, f.a.socket},
		{s.a.user, f.b.socket},
		{s.b.user, f.a.socket},
	} {
		ok, out := probeAs(ctx, c.user, "unix:"+c.socket)
		if ok || !strings.Contains(out, "permission denied") {
			t.Errorf("%s on %s: ok=%v %s, want permission denied", c.user, c.socket, ok, out)
		}
	}
	// wsm and root can connect, but the server refuses anyone but the
	// control room, and audits the peer it saw.
	head := auditHead(ctx, t)
	if r := tenantAs(ctx, t, "wsm", tenantReq{Socket: f.a.socket, Method: "GET", Path: tenant.Prefix + "whoami"}); r.Status != http.StatusForbidden {
		t.Errorf("wsm on A's socket: %d %s %s, want 403", r.Status, r.Body, r.Err)
	}
	if r := doTenant(tenantReq{Socket: f.a.socket, Method: "GET", Path: tenant.Prefix + "whoami"}); r.Status != http.StatusForbidden {
		t.Errorf("root on A's socket: %d %s %s, want 403", r.Status, r.Body, r.Err)
	}
	evs := auditAfter(ctx, t, head)
	var peers []string
	for _, e := range evs {
		if e.Tool == "tenant.whoami" && e.Result == "denied" && e.Actor == "tenant:"+f.a.project.id {
			var a struct {
				PeerUID int `json:"peer_uid"`
				PeerPID int `json:"peer_pid"`
			}
			json.Unmarshal([]byte(e.Args), &a)
			if a.PeerPID <= 0 {
				t.Errorf("denied event without a peer pid: %s", e.Args)
			}
			peers = append(peers, strconv.Itoa(a.PeerUID))
		}
	}
	wsmUser, _ := user.Lookup("wsm")
	if want := []string{wsmUser.Uid, "0"}; !slices.Equal(peers, want) {
		t.Errorf("denied peers in the audit = %v, want %v", peers, want)
	}
}

func TestTenantCeiling(t *testing.T) {
	ctx := ctxService(t)
	f := tenants(t)
	a := f.a
	r := a.call(ctx, t, "GET", "whoami", "")
	var who tenant.Whoami
	if r.Status != http.StatusOK || json.Unmarshal([]byte(r.Body), &who) != nil {
		t.Fatalf("whoami: %d %s %s", r.Status, r.Body, r.Err)
	}
	if who.Project != a.project.slug || who.PeerUID != uint32(a.uid) || who.Ceiling.Image != testImage ||
		who.Ceiling.MemBytes != testMemory || who.Ceiling.PidsLimit != testPids {
		t.Errorf("whoami = %+v", who)
	}
	// The owner's sandbox is not the control room's.
	if r := a.call(ctx, t, "GET", "sandboxes", ""); r.Status != http.StatusOK || strings.TrimSpace(r.Body) != "[]" {
		t.Errorf("list: %d %s", r.Status, r.Body)
	}
	for _, c := range []struct{ name, body string }{
		{"other image", `{"image":"docker.io/library/alpine:latest"}`},
		{"cpu above", fmt.Sprintf(`{"cpu_millis":%d}`, who.Ceiling.CPUMillis+1)},
		{"memory above", fmt.Sprintf(`{"mem_bytes":%d}`, who.Ceiling.MemBytes+1)},
		{"pids above", fmt.Sprintf(`{"pids_limit":%d}`, who.Ceiling.PidsLimit+1)},
	} {
		wantStatus(t, c.name, a.call(ctx, t, "POST", "sandboxes", c.body), http.StatusForbidden)
	}
	wantStatus(t, "unknown field", a.call(ctx, t, "POST", "sandboxes", `{"privileged":true}`), http.StatusBadRequest)
	wantStatus(t, "query string", a.call(ctx, t, "GET", "sandboxes?project="+f.b.project.id, ""), http.StatusBadRequest)

	// The maximum counts every sandbox of the project, the owner's too.
	sbs, err := s.api.Sandboxes(ctx, a.project.slug)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.api.SetMaxSandboxes(ctx, a.project.slug, len(sbs)+1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.api.SetMaxSandboxes(context.Background(), a.project.slug, 5) })
	sb := a.create(ctx, t, "{}")
	r = a.call(ctx, t, "POST", "sandboxes", "{}")
	if r.Status != http.StatusForbidden || !strings.Contains(r.Body, "sandbox limit") {
		t.Errorf("create above the maximum: %d %s", r.Status, r.Body)
	}
	if r := a.call(ctx, t, "DELETE", "sandboxes/"+sb.ID, ""); r.Status != http.StatusNoContent {
		t.Errorf("delete: %d %s", r.Status, r.Body)
	}
}

func TestTenantExec(t *testing.T) {
	ctx := ctxService(t)
	a := tenants(t).a
	sb := a.create(ctx, t, fmt.Sprintf(`{"cpu_millis":500,"mem_bytes":%d,"pids_limit":128}`, 256<<20))
	got, ok, err := findSandbox(ctx, a.project.slug, sb.ID)
	if err != nil || !ok || got.Origin != "tenant" || got.Status != "running" || got.CPUMillis != 500 ||
		got.MemBytes != 256<<20 || got.PidsLimit != 128 {
		t.Fatalf("sandbox in the owner's API = %+v, %v, %v", got, ok, err)
	}
	execIn := func(argv []string, env map[string]string, stdin string, timeout int) tenantResp {
		t.Helper()
		spec := tenant.ExecSpec{Argv: argv, Env: env, TimeoutSeconds: timeout, Stdin: stdin != ""}
		r := a.exec(ctx, t, sb.ID, spec, stdin, 0)
		if r.Status != http.StatusSwitchingProtocols || r.Exit == nil {
			t.Fatalf("exec %q: %d %s %s %v", argv, r.Status, r.Body, r.Err, r.Errors)
		}
		return r
	}
	code := func(r tenantResp) int {
		if r.Exit == nil || r.Exit.Code == nil {
			return -1
		}
		return *r.Exit.Code
	}

	// The sandbox user, never root, with the sandbox's own limits.
	if r := execIn([]string{"id", "-u"}, nil, "", 30); strings.TrimSpace(r.Stdout) != "1000" || code(r) != 0 {
		t.Errorf("id -u: %q, exit %d", r.Stdout, code(r))
	}
	for file, want := range map[string]string{"cpu.max": "50000 100000", "memory.max": strconv.Itoa(256 << 20), "pids.max": "128"} {
		if r := execIn([]string{"cat", "/sys/fs/cgroup/" + file}, nil, "", 30); strings.TrimSpace(r.Stdout) != want {
			t.Errorf("%s = %q, want %q", file, r.Stdout, want)
		}
	}
	r := execIn([]string{"bash", "-c", "echo out; echo err >&2; exit 3"}, nil, "", 30)
	if r.Stdout != "out\n" || r.Stderr != "err\n" || code(r) != 3 || r.Exit.Reason != tenant.ReasonExit {
		t.Errorf("streams: %q %q %+v", r.Stdout, r.Stderr, r.Exit)
	}
	if r := execIn([]string{"cat"}, nil, "hello through stdin", 30); r.Stdout != "hello through stdin" {
		t.Errorf("stdin: %q", r.Stdout)
	}

	// env_deny strips GH_TOKEN before Podman and the audit see it.
	head := auditHead(ctx, t)
	const value = "isolation-value-not-a-secret"
	r = execIn([]string{"env"}, map[string]string{"GH_TOKEN": value, "WSM_ISO_VAR": value}, "", 30)
	if !strings.Contains(r.Stdout, "WSM_ISO_VAR="+value) || strings.Contains(r.Stdout, "GH_TOKEN") {
		t.Errorf("env in the sandbox: %q", r.Stdout)
	}
	ev, found := findEvent(auditAfter(ctx, t, head), "tenant.exec", "ok")
	if !found || !strings.Contains(ev.Args, `"env_dropped":["GH_TOKEN"]`) || strings.Contains(ev.Args, value) {
		t.Errorf("exec audit event %+v (found %v)", ev, found)
	}

	// The deadline holds in the sandbox, and nothing is left running.
	start := time.Now()
	r = execIn([]string{"sleep", "300"}, nil, "", 2)
	if code(r) != 124 || !r.Exit.TimedOut || time.Since(start) > 30*time.Second {
		t.Errorf("timeout: %+v after %s", r.Exit, time.Since(start))
	}
	r = a.exec(ctx, t, sb.ID, tenant.ExecSpec{Argv: []string{"sleep", "300"}, TimeoutSeconds: 600}, "", 2*time.Second)
	if r.Exit == nil || !r.Exit.Stopped || r.Exit.Reason != tenant.ReasonStop {
		t.Errorf("stop: %d %+v %s", r.Status, r.Exit, r.Err)
	}
	time.Sleep(2 * time.Second)
	// The sandbox's own main process may be "sleep infinity", so look for
	// the test's "sleep 300" by its full command line.
	r = execIn([]string{"bash", "-c", `for f in /proc/[0-9]*/cmdline; do tr '\0' ' ' <"$f" 2>/dev/null; echo; done`}, nil, "", 30)
	if strings.Contains(r.Stdout, "sleep 300") {
		t.Errorf("sleep still runs after the timeout and the stop: %q", r.Stdout)
	}

	// Start, stop and delete.
	for _, step := range []struct{ method, path string }{
		{"POST", "sandboxes/" + sb.ID + "/stop"},
		{"POST", "sandboxes/" + sb.ID + "/start"},
		{"DELETE", "sandboxes/" + sb.ID},
	} {
		wantStatus(t, step.method+" "+step.path, a.call(ctx, t, step.method, step.path, ""), http.StatusNoContent)
	}
	wantStatus(t, "get after delete", a.call(ctx, t, "GET", "sandboxes/"+sb.ID, ""), http.StatusNotFound)
	if _, ok, _ := findSandbox(ctx, a.project.slug, sb.ID); ok {
		t.Errorf("sandbox %s still listed after delete", sb.ID)
	}
}

// TestTenantConnect: the connect route (ADR 0035) pipes raw bytes to
// 127.0.0.1:43127 in the control room's own sandbox, and nothing else.
func TestTenantConnect(t *testing.T) {
	ctx := ctxService(t)
	f := tenants(t)
	sb := f.a.create(ctx, t, "{}")
	sbB := f.b.create(ctx, t, "{}")
	path := "sandboxes/" + sb.ID + "/connect"
	connect := func(id, send string) tenantResp {
		t.Helper()
		return tenantAs(ctx, t, f.a.user, tenantReq{Socket: f.a.socket, Method: "POST",
			Path: tenant.Prefix + "sandboxes/" + id + "/connect", Connect: true, Send: send, ReadMS: 3000})
	}

	// Another project's sandbox, an owner sandbox and an unknown ID all
	// answer 404, and nothing is left running in B's sandbox.
	for _, id := range []string{sbB.ID, "towner00001", "tunknown000", "../" + sb.ID} {
		if r := connect(id, "x"); r.Status != http.StatusNotFound && r.Status != http.StatusBadRequest {
			t.Errorf("connect %s: %d %s %s", id, r.Status, r.Body, r.Err)
		}
	}
	// No way to choose a port or a host: a query or a body is refused.
	for _, p := range []string{path + "?port=22", path + "?host=10.0.0.1"} {
		r := tenantAs(ctx, t, f.a.user, tenantReq{Socket: f.a.socket, Method: "POST", Path: tenant.Prefix + p, Connect: true, ReadMS: 1000})
		if r.Status != http.StatusBadRequest {
			t.Errorf("connect %s: %d, want 400", p, r.Status)
		}
	}
	if r := tenantAs(ctx, t, f.a.user, tenantReq{Socket: f.a.socket, Method: "POST", Path: tenant.Prefix + path,
		Body: `{"port":22}`, Connect: true, ReadMS: 1000}); r.Status != http.StatusBadRequest {
		t.Errorf("connect with a body: %d, want 400", r.Status)
	}
	// A plain request without the upgrade is refused too.
	wantStatus(t, "connect without an upgrade", f.a.call(ctx, t, "POST", path, ""), http.StatusBadRequest)

	// Nothing listens on 43127 yet: the stream opens and ends at once.
	if r := connect(sb.ID, "x"); r.Status != http.StatusSwitchingProtocols || r.Stdout != "" {
		t.Errorf("connect without a listener: %d %q %s", r.Status, r.Stdout, r.Err)
	}

	// A listener on 43127 (and only there) answers through the route; the
	// sandbox's other loopback ports stay out of reach.
	done := make(chan tenantResp, 1)
	go func() {
		done <- f.a.exec(ctx, t, sb.ID, tenant.ExecSpec{TimeoutSeconds: 90, Argv: []string{"perl", "-MIO::Socket::INET", "-e",
			`$s=IO::Socket::INET->new(Listen=>1,LocalAddr=>"127.0.0.1:43127",ReuseAddr=>1) or die $!; $c=$s->accept; $c->autoflush(1); while(sysread($c,$b,4096)){syswrite($c,uc $b)}`}}, "", 0)
	}()
	var got tenantResp
	for i := 0; i < 20; i++ {
		got = connect(sb.ID, "hello ingress")
		if strings.Contains(got.Stdout, "HELLO INGRESS") {
			break
		}
		time.Sleep(time.Second)
	}
	if got.Status != http.StatusSwitchingProtocols || got.Stdout != "HELLO INGRESS" {
		t.Errorf("connect through the route: %d %q %s", got.Status, got.Stdout, got.Err)
	}
	select {
	case r := <-done:
		if r.Exit == nil || r.Exit.Code == nil || *r.Exit.Code != 0 {
			t.Errorf("listener in the sandbox: %+v %s %s", r.Exit, r.Stderr, r.Err)
		}
	case <-time.After(30 * time.Second):
		t.Error("the listener did not end after its connection")
	}
}

func TestTenantCrossProject(t *testing.T) {
	ctx := ctxService(t)
	f := tenants(t)
	sbB := f.b.create(ctx, t, "{}")
	// An owner sandbox of A with a slug in the tenant form.
	const ownerSlug = "towner00001"
	if _, err := wsm(ctx, "sandbox", "create", s.a.slug+"/"+ownerSlug); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wsm(context.Background(), "sandbox", "delete", s.a.slug+"/"+ownerSlug) })

	head := auditHead(ctx, t)
	for _, id := range []string{sbB.ID, ownerSlug, "tunknown000"} {
		wantStatus(t, "get "+id, f.a.call(ctx, t, "GET", "sandboxes/"+id, ""), http.StatusNotFound)
		wantStatus(t, "stop "+id, f.a.call(ctx, t, "POST", "sandboxes/"+id+"/stop", ""), http.StatusNotFound)
		wantStatus(t, "delete "+id, f.a.call(ctx, t, "DELETE", "sandboxes/"+id, ""), http.StatusNotFound)
		r := f.a.exec(ctx, t, id, tenant.ExecSpec{Argv: []string{"true"}, TimeoutSeconds: 5}, "", 0)
		wantStatus(t, "exec "+id, r, http.StatusNotFound)
	}
	// The same answer for all three, and all of them audited as denied.
	n := 0
	for _, e := range auditAfter(ctx, t, head) {
		if e.Actor == "tenant:"+f.a.project.id && e.Result == "denied" {
			n++
		}
	}
	if n != 12 {
		t.Errorf("%d denied tenant events, want 12", n)
	}
	if _, ok, _ := findSandbox(ctx, s.b.slug, sbB.ID); !ok {
		t.Errorf("B's sandbox %s is gone", sbB.ID)
	}
	if _, ok, _ := findSandbox(ctx, s.a.slug, ownerSlug); !ok {
		t.Errorf("A's owner sandbox %s is gone", ownerSlug)
	}
}

// procOwnersProbe prints the owners of the /proc entries the calling user
// can see, as a sorted JSON list of UIDs.
func procOwnersProbe(stdout io.Writer) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		fmt.Fprintf(stdout, "probe procowners: %v\n", err)
		return 1
	}
	seen := map[int]bool{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if fi, err := os.Stat(filepath.Join("/proc", e.Name())); err == nil {
			seen[ownerOf(fi)] = true
		}
	}
	json.NewEncoder(stdout).Encode(slices.Sorted(maps.Keys(seen)))
	return 0
}

// subIDRanges returns the subordinate UID ranges /etc/subuid gives name,
// as first and last UID.
func subIDRanges(t *testing.T, name string) [][2]int64 {
	t.Helper()
	data, err := os.ReadFile("/etc/subuid")
	if err != nil {
		t.Fatal(err)
	}
	var out [][2]int64
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 3 || f[0] != name {
			continue
		}
		first, err1 := strconv.ParseInt(f[1], 10, 64)
		count, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || count < 1 {
			t.Fatalf("/etc/subuid: bad line %q", line)
		}
		out = append(out, [2]int64{first, first + count - 1})
	}
	return out
}

func TestHidepid(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	g, err := user.LookupGroup("wsm-proc")
	if err != nil {
		t.Fatal(err)
	}
	mi, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	var opts string
	for _, line := range strings.Split(string(mi), "\n") {
		if fs := strings.Fields(line); len(fs) > 4 && fs[4] == "/proc" {
			if _, super, ok := strings.Cut(line, " - "); ok {
				opts = super
			}
		}
	}
	if !strings.Contains(opts, "hidepid=invisible") || !strings.Contains(opts, "gid="+g.Gid) {
		t.Fatalf("/proc options %q, want hidepid=invisible and gid=%s; reboot after install.sh (ADR 0022)", opts, g.Gid)
	}

	// Each user sees only its own processes and its containers'.
	for _, c := range []struct {
		user string
		uid  int
	}{{s.a.user, s.a.uid}, {s.b.user, s.b.uid}, {f.a.user, f.a.uid}} {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		cmd := exec.CommandContext(ctx, "runuser", "-u", c.user, "--", s.probeBin)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", probeEnv + "=procowners"}
		out, err := cmd.Output()
		cancel()
		var uids []int
		if err != nil || json.Unmarshal(out, &uids) != nil {
			t.Fatalf("procowners as %s: %v: %s", c.user, err, out)
		}
		// The user's own containers run as its subordinate UIDs, whichever
		// range /etc/subuid gives it.
		ranges := subIDRanges(t, c.user)
		if len(ranges) == 0 {
			t.Errorf("%s has no subuid range", c.user)
		}
		for _, uid := range uids {
			if uid == c.uid {
				continue
			}
			if !slices.ContainsFunc(ranges, func(r [2]int64) bool { return int64(uid) >= r[0] && int64(uid) <= r[1] }) {
				t.Errorf("%s sees a process of uid %d", c.user, uid)
			}
		}
		if !slices.Contains(uids, c.uid) {
			t.Errorf("%s does not see its own processes: %v", c.user, uids)
		}
	}

	// polkit and logind keep the full view, and logind still finds the
	// user of another user's process.
	for _, unit := range []string{"systemd-logind.service", "polkit.service"} {
		pid, _ := run(ctx, "systemctl", "show", "--property", "MainPID", "--value", unit)
		pid = strings.TrimSpace(pid)
		if pid == "" || pid == "0" {
			if unit == "systemd-logind.service" {
				t.Errorf("%s does not run", unit)
			}
			continue
		}
		data, err := os.ReadFile("/proc/" + pid + "/status")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Fields(procStatus(string(data))["Groups"]), g.Gid) {
			t.Errorf("%s (pid %s) is not in wsm-proc: %q", unit, pid, procStatus(string(data))["Groups"])
		}
	}
	mgr, err := run(ctx, "systemctl", "show", "--property", "MainPID", "--value", fmt.Sprintf("user@%d.service", s.a.uid))
	if err != nil {
		t.Fatal(err)
	}
	out, err := run(ctx, "busctl", "call", "org.freedesktop.login1", "/org/freedesktop/login1",
		"org.freedesktop.login1.Manager", "GetUserByPID", "u", strings.TrimSpace(mgr))
	if err != nil || !strings.Contains(out, fmt.Sprintf("_%d", s.a.uid)) {
		t.Errorf("logind GetUserByPID of %s's manager: %v: %s", s.a.user, err, out)
	}
}

// TestTenantSocketSurvivesRestart restarts wsm, so it runs after the other
// tenant tests.
func TestTenantSocketSurvivesRestart(t *testing.T) {
	ctx := ctxService(t)
	f := tenants(t)
	inode := func() uint64 {
		t.Helper()
		fi, err := os.Lstat(f.a.socket)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	before := inode()
	stored := func() string {
		out, _ := run(ctx, "systemctl", "show", "--property", "NFileDescriptorStore", "--value", "wsm.service")
		return strings.TrimSpace(out)
	}
	if n, err := strconv.Atoi(stored()); err != nil || n < 2 {
		t.Errorf("wsm.service keeps %q descriptors in its fd store, want at least 2", stored())
	}
	if _, err := run(ctx, "systemctl", "restart", "wsm.service"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		r := f.a.call(ctx, t, "GET", "whoami", "")
		if r.Status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("whoami after the restart: %d %s %s", r.Status, r.Body, r.Err)
		}
		time.Sleep(time.Second)
	}
	if after := inode(); after != before {
		t.Errorf("socket inode changed across the restart: %d, then %d", before, after)
	}
	if _, err := s.api.Projects(ctx); err != nil {
		t.Errorf("API after the restart: %v", err)
	}
}

// TestControlRoomDelete removes B's control room, so it runs last.
func TestControlRoomDelete(t *testing.T) {
	ctx := ctxService(t)
	b := tenants(t).b
	stored := func() int {
		out, _ := run(ctx, "systemctl", "show", "--property", "NFileDescriptorStore", "--value", "wsm.service")
		n, _ := strconv.Atoi(strings.TrimSpace(out))
		return n
	}
	before := stored()
	if _, err := wsm(ctx, "controlroom", "delete", b.project.slug); err != nil {
		t.Fatal(err)
	}
	if _, err := user.Lookup(b.user); err == nil {
		t.Errorf("%s still exists", b.user)
	}
	for _, path := range []string{
		filepath.Dir(b.socket),
		"/home/" + b.user,
		fmt.Sprintf("/etc/tmpfiles.d/wsm-tenant-%d.conf", b.project.uid),
		"/var/lib/systemd/linger/" + b.user,
	} {
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("%s is left behind", path)
		}
	}
	if after := stored(); after != before-1 {
		t.Errorf("fd store holds %d descriptors after the delete, want %d", after, before-1)
	}
	if _, ok, _ := findSandbox(ctx, s.b.slug, "main"); !ok {
		t.Errorf("deleting the control room removed B's own sandbox")
	}
	if out, err := wsm(ctx, "audit", "verify"); err != nil || !strings.HasPrefix(out, "OK:") {
		t.Errorf("wsm audit verify: %v: %s", err, out)
	}
}
