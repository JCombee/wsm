package tenant

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/audit"
)

func eventJSON(id, typ string) string {
	return fmt.Sprintf(`{"id":%q,"type":%q,"at":"2026-12-03T10:00:00.123Z","actor_type":"agent","actor":"a-1","entity_type":"heartbeat_run","entity":"r-1","run":"r-1","agent":"a-1","issue":"i-1","status":"succeeded"}`, id, typ)
}

func eventsBody(events ...string) string { return `{"events":[` + strings.Join(events, ",") + `]}` }

func paperclipEvents(e *testEnv) []audit.Event {
	var out []audit.Event
	for _, ev := range e.au.list() {
		if strings.HasPrefix(ev.Tool, "paperclip.") {
			out = append(out, ev)
		}
	}
	return out
}

func TestEventsRoute(t *testing.T) {
	e := newTestEnv(t)
	w := e.call(crUID, "POST", "/v1/tenant/events", eventsBody(eventJSON("e1", "agent.run.started"), eventJSON("e2", "agent.run.finished")))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var resp EventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Accepted != 2 || resp.Duplicates != 0 {
		t.Fatalf("response %s (%v)", w.Body, err)
	}
	evs := paperclipEvents(e)
	if len(evs) != 2 || evs[0].Tool != "paperclip.agent.run.started" || evs[1].Tool != "paperclip.agent.run.finished" {
		t.Fatalf("audit %+v", evs)
	}
	var got PaperclipEvent
	if err := json.Unmarshal(evs[1].Args, &got); err != nil || got.Run != "r-1" || got.Status != "succeeded" ||
		got.At != "2026-12-03T10:00:00.123Z" || evs[1].Actor != "tenant:"+e.b.project.ID || evs[1].Result != audit.ResultOK {
		t.Fatalf("event %+v args %s", evs[1], evs[1].Args)
	}
	// The request's own decision precedes the events.
	all := e.au.list()
	if all[0].Tool != "tenant.events" || all[0].Result != audit.ResultOK {
		t.Fatalf("first audit event %+v", all[0])
	}

	// A retried batch is not written twice.
	w = e.call(crUID, "POST", "/v1/tenant/events", eventsBody(eventJSON("e2", "agent.run.finished"), eventJSON("e3", "approval.created")))
	if err := json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusOK || err != nil || resp.Accepted != 1 || resp.Duplicates != 1 {
		t.Fatalf("retry: status %d %s", w.Code, w.Body)
	}
	if n := len(paperclipEvents(e)); n != 3 {
		t.Fatalf("after retry: %d paperclip events, want 3", n)
	}
}

func TestEventsRouteRefuses(t *testing.T) {
	long := strings.Repeat("x", 65)
	many := make([]string, MaxEventsPerRequest+1)
	for i := range many {
		many[i] = eventJSON(fmt.Sprintf("m%d", i), "issue.created")
	}
	cases := []struct {
		name, body string
	}{
		{"empty", `{"events":[]}`},
		{"too many", eventsBody(many...)},
		{"unknown type", eventsBody(eventJSON("e1", "activity.logged"))},
		{"unknown field", `{"events":[{"id":"e1","type":"issue.created","at":"2026-12-03T10:00:00Z","title":"hello"}]}`},
		{"text in id", eventsBody(eventJSON("hello world", "issue.created"))},
		{"long id", eventsBody(eventJSON(long, "issue.created"))},
		{"bad time", `{"events":[{"id":"e1","type":"issue.created","at":"yesterday"}]}`},
		{"bad status", `{"events":[{"id":"e1","type":"issue.created","at":"2026-12-03T10:00:00Z","status":"Done; rm -rf"}]}`},
		{"bad actor type", `{"events":[{"id":"e1","type":"issue.created","at":"2026-12-03T10:00:00Z","actor_type":"root"}]}`},
		{"bad run", `{"events":[{"id":"e1","type":"issue.created","at":"2026-12-03T10:00:00Z","run":"../x"}]}`},
		{"trailing", eventsBody(eventJSON("e1", "issue.created")) + `{}`},
		{"too large", `{"events":[{"id":"e1","type":"issue.created","at":"2026-12-03T10:00:00Z","status":"` + strings.Repeat("a", MaxEventsBody) + `"}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			w := e.call(crUID, "POST", "/v1/tenant/events", c.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", w.Code, w.Body)
			}
			if ev := e.lastEvent(t); ev.Tool != "tenant.events" || ev.Result != audit.ResultDenied {
				t.Fatalf("audit %+v", ev)
			}
			if n := len(paperclipEvents(e)); n != 0 {
				t.Fatalf("%d paperclip events written", n)
			}
		})
	}
}

func TestEventsRoutePeerAndMethod(t *testing.T) {
	e := newTestEnv(t)
	if w := e.call(crUID+1, "POST", "/v1/tenant/events", eventsBody(eventJSON("e1", "issue.created"))); w.Code != http.StatusForbidden {
		t.Fatalf("other peer: status %d", w.Code)
	}
	if w := e.call(crUID, "GET", "/v1/tenant/events", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: status %d", w.Code)
	}
	if w := e.call(crUID, "POST", "/v1/tenant/events?x=1", eventsBody(eventJSON("e1", "issue.created"))); w.Code != http.StatusBadRequest {
		t.Fatalf("query: status %d", w.Code)
	}
	if n := len(paperclipEvents(e)); n != 0 {
		t.Fatalf("%d paperclip events written", n)
	}
}

func TestEventsRouteRateLimit(t *testing.T) {
	e := newTestEnv(t)
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	e.s.Now = func() time.Time { return now }
	id := 0
	batch := func(n int) string {
		evs := make([]string, n)
		for i := range evs {
			id++
			evs[i] = eventJSON(fmt.Sprintf("r%d", id), "issue.created")
		}
		return eventsBody(evs...)
	}
	for i := 0; i < MaxEventsPerMinute/MaxEventsPerRequest; i++ {
		if w := e.call(crUID, "POST", "/v1/tenant/events", batch(MaxEventsPerRequest)); w.Code != http.StatusOK {
			t.Fatalf("batch %d: status %d", i, w.Code)
		}
	}
	w := e.call(crUID, "POST", "/v1/tenant/events", batch(1))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: status %d", w.Code)
	}
	if ev := e.lastEvent(t); ev.Tool != "tenant.events" || ev.Result != audit.ResultDenied {
		t.Fatalf("audit %+v", ev)
	}
	now = now.Add(time.Minute)
	if w := e.call(crUID, "POST", "/v1/tenant/events", batch(1)); w.Code != http.StatusOK {
		t.Fatalf("next minute: status %d", w.Code)
	}
	if n := len(paperclipEvents(e)); n != MaxEventsPerMinute+1 {
		t.Fatalf("%d paperclip events, want %d", n, MaxEventsPerMinute+1)
	}
}

func TestEventSeenWindow(t *testing.T) {
	var l eventLog
	for i := 0; i < eventSeenWindow+10; i++ {
		l.remember(fmt.Sprintf("id%d", i))
	}
	if l.seen["id0"] || l.seen["id9"] || !l.seen["id10"] || !l.seen[fmt.Sprintf("id%d", eventSeenWindow+9)] || len(l.seen) != eventSeenWindow {
		t.Fatalf("window holds %d ids", len(l.seen))
	}
}
