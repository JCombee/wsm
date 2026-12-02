//go:build isolation

package isolation

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/tenant"
)

// TestTenantEvents checks the audit summary (ADR 0031): a control room's
// Paperclip events land in wsm's audit as IDs and tokens, under its own
// project, and nothing else gets in.
func TestTenantEvents(t *testing.T) {
	ctx := ctxT(t)
	f := tenants(t)
	runID := fmt.Sprintf("run-%d", time.Now().UnixNano())
	ev := func(id, typ string) string {
		return fmt.Sprintf(`{"id":%q,"type":%q,"at":%q,"actor_type":"agent","actor":"agent-1","entity_type":"heartbeat_run","entity":%q,"run":%q,"status":"succeeded"}`,
			id, typ, time.Now().UTC().Format(time.RFC3339Nano), runID, runID)
	}
	body := `{"events":[` + ev(runID+"-a", "agent.run.started") + "," + ev(runID+"-b", "agent.run.finished") + `]}`

	head := auditHead(ctx, t)
	wantStatus(t, "events as A", f.a.call(ctx, t, "POST", "events", body), http.StatusOK)
	// A retry writes nothing new.
	wantStatus(t, "retry as A", f.a.call(ctx, t, "POST", "events", body), http.StatusOK)
	// wsm and root may connect to A's socket, but are not A's control room.
	if r := tenantAs(ctx, t, "wsm", tenantReq{Socket: f.a.socket, Method: "POST", Path: tenant.Prefix + "events", Body: body}); r.Status != http.StatusForbidden {
		t.Errorf("wsm on A's socket: %d %s %s, want 403", r.Status, r.Body, r.Err)
	}
	if r := doTenant(tenantReq{Socket: f.a.socket, Method: "POST", Path: tenant.Prefix + "events", Body: body}); r.Status != http.StatusForbidden {
		t.Errorf("root on A's socket: %d %s %s, want 403", r.Status, r.Body, r.Err)
	}
	// Text, unknown types and unknown fields stay out.
	for name, bad := range map[string]string{
		"text in run":   strings.Replace(body, `"run":"`+runID+`"`, `"run":"see /etc/passwd"`, 1),
		"activity type": strings.Replace(body, "agent.run.started", "activity.logged", 1),
		"extra field":   strings.Replace(body, `"status":"succeeded"`, `"status":"succeeded","comment":"hello"`, 1),
	} {
		wantStatus(t, name, f.a.call(ctx, t, "POST", "events", bad), http.StatusBadRequest)
	}

	var got []string
	for _, e := range auditAfter(ctx, t, head) {
		if !strings.HasPrefix(e.Tool, "paperclip.") {
			continue
		}
		if e.Actor != "tenant:"+f.a.project.id || e.Result != "ok" {
			t.Errorf("event %s: actor %s result %s", e.Tool, e.Actor, e.Result)
		}
		var a tenant.PaperclipEvent
		if err := json.Unmarshal([]byte(e.Args), &a); err != nil || a.Run != runID {
			t.Errorf("event %s args %s: %v", e.Tool, e.Args, err)
		}
		got = append(got, e.Tool)
	}
	if want := "paperclip.agent.run.started,paperclip.agent.run.finished"; strings.Join(got, ",") != want {
		t.Errorf("paperclip events in the audit = %v, want %s", got, want)
	}
}
