//go:build isolation

package isolation

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/projectuid"
	"github.com/JCombee/wsm/internal/sandbox"
)

// TestControlRoomStatusHelper checks the read-only helper call that the
// overview uses (ADR 0034): only the manager can make it, it answers with
// the fixed units, and it takes nothing but a control-room UID.
func TestControlRoomStatusHelper(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)

	// The user manager of the control room must be up: the call does not
	// wait for it, as StartControlRoom does.
	bus := fmt.Sprintf("/run/user/%d/bus", f.a.uid)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := os.Stat(bus); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s does not appear", bus)
		}
		time.Sleep(time.Second)
	}

	// As wsm: the fixed units, in order, with valid states.
	r := helperAsWsm(ctx, t, fmt.Sprintf(`{"type":"control_room_status","cr_uid":%d}`, f.a.uid))
	if !r.OK {
		t.Fatalf("control_room_status as wsm: %s", r.Error)
	}
	want := controlroom.StatusUnits()
	if len(r.Units) != len(want) {
		t.Fatalf("units %+v, want %v", r.Units, want)
	}
	for i, u := range r.Units {
		if u.Name != want[i] || u.ActiveState == "" || u.SubState == "" {
			t.Errorf("unit %d: %+v, want %s", i, u, want[i])
		}
	}

	// Other users cannot even open the socket: project users, control-room
	// users and nobody.
	for _, name := range []string{s.a.user, s.b.user, f.a.user, f.b.user, "nobody"} {
		if ok, out := probeAs(ctx, name, "unix:"+helper.DefaultSocket); ok {
			t.Errorf("%s reached the helper socket: %s", name, out)
		}
	}

	// A UID outside the control-room range, one that is no control room,
	// and a request with an extra field are all refused.
	for name, req := range map[string]string{
		"project uid":      fmt.Sprintf(`{"type":"control_room_status","cr_uid":%d}`, projectuid.Min),
		"root":             `{"type":"control_room_status","cr_uid":0}`,
		"no control room":  fmt.Sprintf(`{"type":"control_room_status","cr_uid":%d}`, cruid.Max),
		"with a unit":      fmt.Sprintf(`{"type":"control_room_status","cr_uid":%d,"unit":"ssh.service"}`, f.a.uid),
		"with a path":      fmt.Sprintf(`{"type":"control_room_status","cr_uid":%d,"path":"/etc"}`, f.a.uid),
		"with a user name": `{"type":"control_room_status","cr_uid":"wsm-cr-60600"}`,
		"without cr_uid":   `{"type":"control_room_status"}`,
	} {
		if r := helperAsWsm(ctx, t, req); r.OK || len(r.Units) != 0 {
			t.Errorf("helper accepted %s: %s", name, req)
		}
	}
}

// TestRecreateSandbox recreates a sandbox on the real installation: the
// code stays, the old MCP token stops working at once, the new one works,
// and the pod runs again (ADR 0034). It uses a sandbox of its own, because a
// recreate empties the container's own filesystem, such as the copied probe.
func TestRecreateSandbox(t *testing.T) {
	ctx := ctxT(t)
	const slug = "rcr"
	if out, err := wsm(ctx, "sandbox", "create", s.a.slug+"/"+slug); err != nil {
		t.Fatalf("create: %v: %s", err, out)
	}
	t.Cleanup(func() { wsm(context.Background(), "sandbox", "delete", s.a.slug+"/"+slug) })
	if out, err := wsm(ctx, "sandbox", "start", s.a.slug+"/"+slug); err != nil {
		t.Fatalf("start: %v: %s", err, out)
	}
	sbs, err := s.api.Sandboxes(ctx, s.a.slug)
	if err != nil {
		t.Fatal(err)
	}
	p := s.a
	for _, sb := range sbs {
		if sb.Slug == slug {
			p.sandboxID, p.container = sb.ID, sandbox.WorkContainer(sb.ID)
			if sb.Drift {
				t.Errorf("a new sandbox shows drift: %v", sb.DriftReasons)
			}
		}
	}
	if p.sandboxID == s.a.sandboxID || p.sandboxID == "" {
		t.Fatal("sandbox rcr not found")
	}

	oldToken := mcpToken(ctx, t, p)
	if _, err := inSandbox(ctx, p, "sh", "-c", "echo kept > /workspace/keep.txt"); err != nil {
		t.Fatalf("write a file: %v", err)
	}
	if r := mcpFromSandbox(ctx, t, p, mcpRequest{Op: "call", Tool: "sandbox_info"}); r.Error != "" || r.IsError {
		t.Fatalf("the old token before recreate: %s %s", r.Error, r.Text)
	}

	if out, err := wsm(ctx, "sandbox", "recreate", s.a.slug+"/"+slug); err != nil {
		t.Fatalf("recreate: %v: %s", err, out)
	}
	// The container is new, so the probe is copied again.
	probeCopied.Delete(p.container)

	newToken := mcpToken(ctx, t, p)
	if newToken == oldToken {
		t.Fatal("the MCP token did not change")
	}
	installProbe(ctx, t, p)
	if r := mcpFromSandbox(ctx, t, p, mcpRequest{Op: "raw", Token: oldToken}); r.Status != http.StatusUnauthorized {
		t.Errorf("the old token: status %d (%s), want 401", r.Status, r.Error)
	}
	if r := mcpFromSandbox(ctx, t, p, mcpRequest{Op: "call", Tool: "sandbox_info"}); r.Error != "" || r.IsError {
		t.Errorf("the new token: %s %s", r.Error, r.Text)
	}
	if out, err := inSandbox(ctx, p, "cat", "/workspace/keep.txt"); err != nil || strings.TrimSpace(out) != "kept" {
		t.Errorf("the file in /workspace after recreate: %q %v", out, err)
	}
	out, err := asUser(ctx, p, "podman", "pod", "inspect", "--format", "{{.State}}", sandbox.PodName(p.sandboxID))
	if err != nil || strings.TrimSpace(out) != "Running" {
		t.Errorf("pod state after recreate: %q %v", out, err)
	}
	sbs, _ = s.api.Sandboxes(ctx, s.a.slug)
	for _, sb := range sbs {
		if sb.Slug == slug && (sb.Drift || sb.Status != "running") {
			t.Errorf("after recreate: %+v", sb)
		}
	}
}
