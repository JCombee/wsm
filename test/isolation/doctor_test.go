//go:build isolation

package isolation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"os/user"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/doctor"
)

// runDoctor runs the installed "wsm doctor --json" and returns its report
// and exit code.
func runDoctor(ctx context.Context, t *testing.T, args ...string) (doctor.Report, int) {
	t.Helper()
	cmd := exec.CommandContext(ctx, wsmBin, append([]string{"doctor", "--json"}, args...)...)
	cmd.Dir = "/"
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("wsm doctor: %v: %s", err, errOut.String())
		}
		code = ee.ExitCode()
	}
	var rep doctor.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("wsm doctor --json: %v: %s %s", err, out.String(), errOut.String())
	}
	return rep, code
}

func doctorResult(rep doctor.Report, id string) (doctor.Result, bool) {
	for _, r := range rep.Results {
		if r.ID == id {
			return r, true
		}
	}
	return doctor.Result{}, false
}

// TestDoctor checks wsm doctor on the installed host (ADR 0032): no FAIL,
// and a FAIL with the right fix once /proc loses hidepid. The remount
// touches the whole host, so it is undone in a cleanup even when the test
// fails, and the test does not run in parallel with others.
func TestDoctor(t *testing.T) {
	ctx := ctxT(t)
	rep, code := runDoctor(ctx, t)
	for _, r := range rep.Results {
		t.Logf("%-4s %s: %s", r.Status, r.ID, r.Finding)
		if r.Status == doctor.Fail {
			t.Errorf("FAIL %s: %s (fix: %s)", r.ID, r.Finding, r.Fix)
		}
		if (r.Status == doctor.Warn || r.Status == doctor.Fail) && r.Fix == "" {
			t.Errorf("%s %s has no fix line", r.Status, r.ID)
		}
	}
	if code != 0 && rep.Summary[doctor.Fail] == 0 {
		t.Errorf("exit code %d without a FAIL", code)
	}
	for _, id := range []string{"hidepid", "nftables", "wsm.service", "api", "subids"} {
		if r, found := doctorResult(rep, id); !found || r.Status != doctor.OK {
			t.Errorf("%s = %+v, want OK", id, r)
		}
	}

	g, err := user.LookupGroup("wsm-proc")
	if err != nil {
		t.Fatal(err)
	}
	restore := "remount,hidepid=invisible,gid=" + g.Gid
	t.Cleanup(func() {
		if out, err := run(context.WithoutCancel(ctx), "mount", "-o", restore, "/proc"); err != nil {
			t.Errorf("restore hidepid: %v: %s", err, out)
		}
	})
	if out, err := run(ctx, "mount", "-o", "remount,hidepid=off", "/proc"); err != nil {
		t.Fatalf("remount /proc without hidepid: %v: %s", err, out)
	}
	rep, code = runDoctor(ctx, t)
	r, found := doctorResult(rep, "hidepid")
	if !found || r.Status != doctor.Fail || !strings.Contains(r.Fix, "systemctl restart systemd-logind") ||
		!strings.Contains(r.Fix, "install.sh") {
		t.Errorf("hidepid without hidepid = %+v", r)
	}
	if code != 1 {
		t.Errorf("exit code %d with a FAIL, want 1", code)
	}

	if out, err := run(ctx, "mount", "-o", restore, "/proc"); err != nil {
		t.Fatalf("restore hidepid: %v: %s", err, out)
	}
	rep, _ = runDoctor(ctx, t)
	if r, _ := doctorResult(rep, "hidepid"); r.Status != doctor.OK {
		t.Errorf("hidepid after restore = %+v", r)
	}
}
