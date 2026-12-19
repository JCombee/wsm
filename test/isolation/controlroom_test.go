//go:build isolation

package isolation

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/helper"
)

// The control room pod tests (ADR 0023-0026, brief P2). The egress tests
// need no pod: the rules match the control room's UID, and a probe as that
// user on the host meets them the way pasta's traffic for the pod does.
// TestControlRoomPod builds the real image and starts the pod; it runs
// only with WSM_ISOLATION_CR_POD=1, because the build takes minutes and
// about 7 GB of disk.

// crBlockCounters are the counters of every refusal in chain controlroom.
var crBlockCounters = []string{"cr_loopback_blocked", "cr_wsm0_blocked", "cr_linklocal_blocked", "cr_host_blocked", "cr_blocked"}

// crBlocked returns the sum of the refusal counters of chain controlroom.
func crBlocked(t *testing.T) int64 {
	t.Helper()
	var n int64
	for _, c := range crBlockCounters {
		n += counter(t, c)
	}
	return n
}

// hostResolver returns an IPv4 host resolver from wsm's set dns4.
func hostResolver(t *testing.T) string {
	t.Helper()
	out, err := run(context.Background(), "nft", "list", "set", "inet", "wsm", "dns4")
	if err != nil {
		t.Fatalf("list dns4: %v", err)
	}
	m := regexp.MustCompile(`elements = \{ ([0-9.]+)`).FindStringSubmatch(out)
	if m == nil {
		t.Skipf("no IPv4 host resolver in dns4: %s", out)
	}
	return m[1]
}

func TestControlRoomEgress(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	if s.hostAddr == "" {
		t.Fatal("no host address")
	}
	const port = 18083
	listener(t, fmt.Sprintf("0.0.0.0:%d", port))
	rootConnects(t, fmt.Sprintf("127.0.0.1:%d", port))
	rootConnects(t, "1.1.1.1:443")
	slug := f.a.project.slug
	t.Cleanup(func() { wsm(context.Background(), "controlroom", "egress", slug, "--none") })

	// A new control room is closed, its DNS included.
	for _, tc := range []struct{ target, counter string }{
		{fmt.Sprintf("127.0.0.1:%d", port), "cr_loopback_blocked"},
		{fmt.Sprintf("10.255.0.1:%d", port), "cr_wsm0_blocked"},
		{net.JoinHostPort(s.hostAddr, strconv.Itoa(port)), "cr_host_blocked"},
		{"169.254.169.254:80", "cr_linklocal_blocked"},
		{"1.1.1.1:443", "cr_blocked"},
	} {
		blockedBy(t, tc.counter, f.a.user+" to "+tc.target, func() (bool, string) {
			return probeAs(ctx, f.a.user, "tcp:"+tc.target)
		})
	}
	resolver := net.JoinHostPort(hostResolver(t), "53")
	before := crBlocked(t)
	if ok, out := probeAs(ctx, f.a.user, "tcp:"+resolver); ok {
		t.Errorf("%s reached the resolver %s without --dns: %s", f.a.user, resolver, out)
	}
	if crBlocked(t) <= before {
		t.Errorf("DNS without --dns: no refusal counter moved")
	}

	// An allowlist opens exactly its entries, for that control room alone.
	if out, err := wsm(ctx, "controlroom", "egress", slug, "--dns", "1.1.1.1:443"); err != nil {
		t.Fatalf("egress: %v: %s", err, out)
	}
	before = counter(t, "cr_allowed")
	if ok, out := probeAs(ctx, f.a.user, "tcp:1.1.1.1:443"); !ok {
		t.Errorf("%s to an allowed destination: %s", f.a.user, out)
	}
	if counter(t, "cr_allowed") <= before {
		t.Error("cr_allowed did not move")
	}
	before = counter(t, "cr_dns_allowed")
	probeAs(ctx, f.a.user, "tcp:"+resolver) // the resolver may refuse TCP; the counter counts
	if counter(t, "cr_dns_allowed") <= before {
		t.Error("cr_dns_allowed did not move with --dns")
	}
	blockedBy(t, "cr_blocked", f.a.user+" to another port", func() (bool, string) {
		return probeAs(ctx, f.a.user, "tcp:1.1.1.1:80")
	})
	blockedBy(t, "cr_blocked", f.b.user+" to A's allowed destination", func() (bool, string) {
		return probeAs(ctx, f.b.user, "tcp:1.1.1.1:443")
	})
	// The floor holds whatever the allowlist says.
	blockedBy(t, "cr_loopback_blocked", f.a.user+" to loopback with an allowlist", func() (bool, string) {
		return probeAs(ctx, f.a.user, fmt.Sprintf("tcp:127.0.0.1:%d", port))
	})
	for _, bad := range []string{"127.0.0.1:443", "10.255.0.1/32:8787", "169.254.169.254:80", "0.0.0.0/0:443/x"} {
		if out, err := wsm(ctx, "controlroom", "egress", slug, bad); err == nil {
			t.Errorf("egress %s accepted: %s", bad, out)
		}
	}

	// --none closes it again.
	if out, err := wsm(ctx, "controlroom", "egress", slug, "--none"); err != nil {
		t.Fatalf("egress --none: %v: %s", err, out)
	}
	blockedBy(t, "cr_blocked", f.a.user+" after --none", func() (bool, string) {
		return probeAs(ctx, f.a.user, "tcp:1.1.1.1:443")
	})
}

// TestControlRoomBuildSetup checks what install.sh prepares for builds,
// and that a pod cannot start on images the build user does not have.
func TestControlRoomBuildSetup(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	u, err := user.Lookup(helper.BuildUser)
	if err != nil {
		t.Fatalf("build user: %v", err)
	}
	if u.HomeDir != helper.BuildHome {
		t.Errorf("home of %s = %q", helper.BuildUser, u.HomeDir)
	}
	if fi, err := os.Stat(helper.BuildHome); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("home of %s: %v %v, want 0700", helper.BuildUser, fi.Mode(), err)
	}
	gids, _ := u.GroupIds()
	for _, g := range []string{"wsm", "wsm-admin", "wsm-proc"} {
		if gr, err := user.LookupGroup(g); err == nil && contains(gids, gr.Gid) {
			t.Errorf("%s is in group %s", helper.BuildUser, g)
		}
	}
	if _, err := os.Stat("/var/lib/systemd/linger/" + helper.BuildUser); err != nil {
		t.Errorf("no linger for %s: %v", helper.BuildUser, err)
	}
	// Every entry of the build context belongs to root, and only root
	// writes it.
	n := 0
	err = filepath.WalkDir(helper.BuildContextDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n++
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 || (!fi.IsDir() && !fi.Mode().IsRegular()) {
			t.Errorf("build context: %s is %v, uid %d", path, fi.Mode(), st.Uid)
		}
		return nil
	})
	if err != nil || n < 10 {
		t.Errorf("build context %s: %d entries, %v", helper.BuildContextDir, n, err)
	}
	for _, f := range []string{"deploy/controlroom/Containerfile", "deploy/controlroom/paperclip-patches.mjs", "integrations/paperclip-provider/package-lock.json"} {
		if _, err := os.Stat(filepath.Join(helper.BuildContextDir, f)); err != nil {
			t.Errorf("build context lacks %s: %v", f, err)
		}
	}

	// Approved images that were never built: no pod, and a clear 409.
	slug := f.b.project.slug
	fake := strings.Repeat("a", 64)
	if out, err := wsm(ctx, "controlroom", "images", slug, fake, strings.Repeat("b", 64)); err != nil {
		t.Fatalf("approve: %v: %s", err, out)
	}
	out, err := wsm(ctx, "controlroom", "start", slug)
	if err == nil || !strings.Contains(out+err.Error(), "build them first") {
		t.Errorf("start on unbuilt images: %v: %s", err, out)
	}
	if entries, _ := os.ReadDir(helper.ServiceUnitDir(f.b.uid)); len(entries) != 0 {
		t.Errorf("units written for unbuilt images: %v", entries)
	}
	cr, err := s.api.ControlRoom(ctx, slug)
	if err != nil || cr.PodEnabled {
		t.Errorf("pod enabled after a failed start: %+v, %v", cr, err)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// asCR runs a command as a control room's user, with its user manager's
// environment.
func asCR(ctx context.Context, cr controlRoom, args ...string) (string, error) {
	full := append([]string{"-u", cr.user, "--", "env",
		"HOME=" + helper.ControlRoomHome(cr.uid),
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", cr.uid),
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", cr.uid),
	}, args...)
	return run(ctx, "runuser", full...)
}

var crImageLine = regexp.MustCompile(`(?m)^(control room|object store) image +([0-9a-f]{64})$`)

// TestControlRoomPod builds the images, starts control room A's pod, and
// checks it from the outside and the inside.
func TestControlRoomPod(t *testing.T) {
	if os.Getenv("WSM_ISOLATION_CR_POD") != "1" {
		t.Skip("set WSM_ISOLATION_CR_POD=1 to build the control room image and start a pod")
	}
	f := tenants(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	defer cancel()
	slug := f.a.project.slug

	out, err := wsm(ctx, "controlroom", "build")
	if err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	ids := map[string]string{}
	for _, m := range crImageLine.FindAllStringSubmatch(out, -1) {
		ids[m[1]] = m[2]
	}
	if len(ids) != 2 {
		t.Fatalf("build output without two image IDs: %s", out)
	}
	if out, err := wsm(ctx, "controlroom", "images", slug, ids["control room"], ids["object store"]); err != nil {
		t.Fatalf("approve: %v: %s", err, out)
	}
	if out, err := wsm(ctx, "controlroom", "start", slug); err != nil {
		t.Fatalf("start: %v: %s", err, out)
	}
	t.Cleanup(func() { wsm(context.Background(), "controlroom", "stop", slug) })

	// The units belong to root; the control room's user cannot change them.
	dir := helper.ServiceUnitDir(f.a.uid)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 8 {
		t.Fatalf("units in %s: %d, %v", dir, len(entries), err)
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		fi, _ := os.Lstat(p)
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || fi.Mode().Perm() != 0o644 {
			t.Errorf("unit %s: %v uid %d", e.Name(), fi.Mode(), st.Uid)
		}
		if _, err := asCR(ctx, f.a, "test", "-w", p); err == nil {
			t.Errorf("%s can write %s", f.a.user, p)
		}
	}

	// The board comes up; the first start copies the image (spike 07: 7 min).
	deadline := time.Now().Add(25 * time.Minute)
	for {
		out, _ := wsm(ctx, "controlroom", "board", slug)
		if strings.Contains(out, ": ok") {
			break
		}
		if time.Now().After(deadline) {
			st, _ := asCR(ctx, f.a, "systemctl", "--user", "--no-pager", "status", "wsm-cr-pod.service", "wsm-cr-init.service", "wsm-cr-paperclip.service")
			t.Fatalf("board not ready after 25 minutes: %s\n%s", out, st)
		}
		time.Sleep(10 * time.Second)
	}
	out, err = wsm(ctx, "controlroom", "provision", slug, "--wait", "2m")
	if err != nil || !strings.Contains(out, "company ") {
		t.Fatalf("provision: %v: %s", err, out)
	}
	// The front door (ADR 0028): one passkey login reaches the board.
	checkBoardThroughFrontDoor(ctx, t, slug)

	// Inside: Paperclip runs as 1000 without capabilities, and finds no
	// Podman socket and no host path but its tenant socket.
	pc := func(args ...string) (string, error) {
		return asCR(ctx, f.a, append([]string{"podman", "exec", "wsm-cr-paperclip"}, args...)...)
	}
	if out, err := pc("sh", "-c", "id -u; grep CapEff /proc/self/status"); err != nil || !strings.Contains(out, "1000") || !strings.Contains(out, "0000000000000000") {
		t.Errorf("Paperclip's identity: %v: %s", err, out)
	}
	for _, p := range []string{"/run/podman/podman.sock", "/var/run/docker.sock", fmt.Sprintf("/run/user/%d/podman/podman.sock", f.a.uid), "/run/wsm/api.sock", helper.DefaultSocket} {
		if out, err := pc("test", "-e", p); err == nil {
			t.Errorf("Paperclip finds %s: %s", p, out)
		}
	}
	mounts, err := pc("cat", "/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		switch target := fields[4]; {
		case target == "/run/wsm/tenant.sock", target == "/paperclip",
			strings.HasPrefix(target, "/proc"), strings.HasPrefix(target, "/sys"), strings.HasPrefix(target, "/dev"),
			target == "/", target == "/tmp", target == "/run", target == "/run/.containerenv", strings.HasPrefix(target, "/run/secrets"),
			strings.HasPrefix(target, "/etc/"), target == "/var/tmp",
			// The runner ingress's TLS material (ADR 0035), as Podman secrets.
			target == "/opt/wsm-ingress/ca.pem", target == "/opt/wsm-ingress/cert.pem", target == "/opt/wsm-ingress/key.pem":
		default:
			t.Errorf("unexpected mount in Paperclip: %s", line)
		}
	}

	// Runner ingress (ADR 0035): the CA, certificate and key arrive as
	// Podman secrets owned by 1000 and the key is private; Node trusts the CA.
	if out, err := pc("sh", "-c", `stat -c '%n %u %a' /opt/wsm-ingress/ca.pem /opt/wsm-ingress/cert.pem /opt/wsm-ingress/key.pem; echo "$NODE_EXTRA_CA_CERTS"; grep -c 'PRIVATE KEY' /opt/wsm-ingress/ca.pem /opt/wsm-ingress/cert.pem; grep -c 'BEGIN EC PRIVATE KEY\|BEGIN PRIVATE KEY' /opt/wsm-ingress/key.pem`); err != nil && !strings.Contains(out, "ca.pem:0") {
		t.Errorf("runner ingress files: %v: %s", err, out)
	} else {
		for _, want := range []string{"/opt/wsm-ingress/ca.pem 1000 400", "/opt/wsm-ingress/cert.pem 1000 400", "/opt/wsm-ingress/key.pem 1000 400", "/opt/wsm-ingress/ca.pem\n", "ca.pem:0", "cert.pem:0", "1\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("runner ingress files: %q missing in %s", want, out)
			}
		}
	}

	// NO-CREDS (invariant 15): no SSH key, git credential or forge token
	// in the control room. A key file has the PEM line on its own; code
	// that merely names the format (tsx's compile cache) does not count.
	if out, err := pc("sh", "-c", `grep -rnsE '^-----BEGIN (OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----' /paperclip /home /root /tmp /etc/ssh 2>/dev/null | grep -v '^/etc/ssh/ssh_host_';
		env | grep -iE '^(GH_TOKEN|GITHUB_TOKEN|GITLAB_TOKEN|GIT_ASKPASS|SSH_ASKPASS|SSH_AUTH_SOCK)=' | cut -d= -f1;
		git config --system --get-regexp '^credential' 2>/dev/null; git config --global --get-regexp '^credential' 2>/dev/null; true`); err != nil || strings.TrimSpace(out) != "" {
		t.Errorf("credentials in the control room: %v: %s", err, out)
	}

	// Egress from the pod is the control room's: closed.
	before := crBlocked(t)
	if out, err := pc("node", "-e", `const s=require("net").connect(443,"1.1.1.1");s.setTimeout(5000,()=>process.exit(3));s.on("connect",()=>process.exit(0));s.on("error",()=>process.exit(4))`); err == nil {
		t.Errorf("Paperclip reached 1.1.1.1:443: %s", out)
	}
	if crBlocked(t) <= before {
		t.Error("no refusal counter moved for the pod's connection")
	}

	// Gap 1 (ADR 0026): workspace commands answer 422, also for the owner.
	token, err := asCR(ctx, f.a, "podman", "secret", "inspect", "--showsecret", "--format", "{{.SecretData}}", "wsm-cr-tenant-token")
	if err != nil {
		t.Fatalf("tenant token: %v", err)
	}
	port, err := controlroom.BoardPort(f.a.uid)
	if err != nil {
		t.Fatal(err)
	}
	op := controlroom.OwnerOperator(f.a.project.id, f.a.project.slug, f.a.project.slug)
	for _, path := range []string{
		"/api/execution-workspaces/00000000-0000-4000-8000-000000000000/runtime-services/start",
		"/api/execution-workspaces/00000000-0000-4000-8000-000000000000/runtime-commands/repair",
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range map[string]string{
			"X-Paperclip-Cloud-Tenant-Token": strings.TrimSpace(token),
			"X-Paperclip-Cloud-User-Id":      op.UserID, "X-Paperclip-Cloud-User-Email": op.Email,
			"X-Paperclip-Cloud-Stack-Id": op.StackID, "X-Paperclip-Cloud-Stack-Role": "owner",
		} {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var body strings.Builder
		fmt.Fprint(&body, resp.Status)
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(buf[:n]), "wsm_workspace_commands_disabled") {
			t.Errorf("%s: %s %s, want 422 wsm_workspace_commands_disabled", path, body.String(), buf[:n])
		}
	}
	if out, err := pc("cat", "/opt/paperclip/.wsm-patches.txt"); err != nil || strings.Count(out, "hunk") != 3 {
		t.Errorf("patch record: %v: %s", err, out)
	}

	// Stop: the board goes down and stays down.
	if out, err := wsm(ctx, "controlroom", "stop", slug); err != nil {
		t.Fatalf("stop: %v: %s", err, out)
	}
	if out, _ := wsm(ctx, "controlroom", "board", slug); !strings.Contains(out, ": down") {
		t.Errorf("board after stop: %s", out)
	}
}
