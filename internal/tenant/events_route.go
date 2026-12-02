package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/JCombee/wsm/internal/audit"
)

// The events route (ADR 0031) takes a summary of Paperclip's domain events
// from the control room's plugin and writes one audit event per Paperclip
// event (plan §6.8, decision B8). It keeps IDs, types, times and status
// tokens only: no text from Paperclip, which may carry injected content or
// secrets.

// EventTypes are the Paperclip event types the route accepts.
var EventTypes = map[string]bool{
	"agent.run.started":        true,
	"agent.run.finished":       true,
	"agent.run.failed":         true,
	"agent.run.cancelled":      true,
	"approval.created":         true,
	"approval.decided":         true,
	"issue.created":            true,
	"agent.created":            true,
	"agent.status_changed":     true,
	"budget.incident.opened":   true,
	"budget.incident.resolved": true,
}

const (
	// MaxEventsBody caps the body of one events request.
	MaxEventsBody = 64 << 10
	// MaxEventsPerRequest caps the events in one request.
	MaxEventsPerRequest = 50
	// MaxEventsPerMinute caps the events one control room may write to
	// the audit per minute; above it the route answers 429.
	MaxEventsPerMinute = 600
	// eventSeenWindow is how many recent event IDs a control room's
	// handler remembers, so a retried batch is not written twice.
	eventSeenWindow = 2048
)

var (
	// eventIDPattern matches Paperclip's IDs (UUIDs and prefixed IDs).
	eventIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	// eventTokenPattern matches an entity type or a status.
	eventTokenPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	eventActorTypes   = map[string]bool{"user": true, "agent": true, "system": true, "plugin": true}
)

// PaperclipEvent is one event as the control room reports it. Every field
// but ID, Type and At is optional.
type PaperclipEvent struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	At         string `json:"at"`
	ActorType  string `json:"actor_type,omitempty"`
	Actor      string `json:"actor,omitempty"`
	EntityType string `json:"entity_type,omitempty"`
	Entity     string `json:"entity,omitempty"`
	Company    string `json:"company,omitempty"`
	Run        string `json:"run,omitempty"`
	Issue      string `json:"issue,omitempty"`
	Agent      string `json:"agent,omitempty"`
	Status     string `json:"status,omitempty"`
}

// EventsRequest is the body of POST /v1/tenant/events.
type EventsRequest struct {
	Events []PaperclipEvent `json:"events"`
}

// EventsResponse is the answer: how many events were written, and how many
// were already in the audit.
type EventsResponse struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
}

// eventsAudit is what the request's own audit event keeps.
type eventsAudit struct {
	Count      int `json:"count"`
	Duplicates int `json:"duplicates"`
}

// validate checks e and normalizes its time to UTC.
func (e *PaperclipEvent) validate() error {
	if !eventIDPattern.MatchString(e.ID) {
		return fmt.Errorf("invalid id")
	}
	if !EventTypes[e.Type] {
		return fmt.Errorf("type is not accepted")
	}
	at, err := time.Parse(time.RFC3339Nano, e.At)
	if err != nil || at.Year() < 2000 || at.Year() > 2999 {
		return fmt.Errorf("invalid at")
	}
	e.At = at.UTC().Format(time.RFC3339Nano)
	if e.ActorType != "" && !eventActorTypes[e.ActorType] {
		return fmt.Errorf("invalid actor_type")
	}
	for _, f := range []struct{ name, v string }{
		{"actor", e.Actor}, {"entity", e.Entity}, {"company", e.Company},
		{"run", e.Run}, {"issue", e.Issue}, {"agent", e.Agent},
	} {
		if f.v != "" && !eventIDPattern.MatchString(f.v) {
			return fmt.Errorf("invalid %s", f.name)
		}
	}
	if e.EntityType != "" && !eventTokenPattern.MatchString(e.EntityType) {
		return fmt.Errorf("invalid entity_type")
	}
	if e.Status != "" && !eventTokenPattern.MatchString(e.Status) {
		return fmt.Errorf("invalid status")
	}
	return nil
}

// eventLog is a control room's rate window and its recent event IDs.
type eventLog struct {
	window time.Time
	count  int
	seen   map[string]bool
	ring   []string
	next   int
}

func (l *eventLog) reserve(now time.Time, n int) bool {
	if now.Sub(l.window) >= time.Minute || now.Before(l.window) {
		l.window, l.count = now, 0
	}
	if l.count+n > MaxEventsPerMinute {
		return false
	}
	l.count += n
	return true
}

func (l *eventLog) remember(id string) {
	if l.seen == nil {
		l.seen = make(map[string]bool, eventSeenWindow)
		l.ring = make([]string, eventSeenWindow)
	}
	if old := l.ring[l.next]; old != "" {
		delete(l.seen, old)
	}
	l.ring[l.next] = id
	l.next = (l.next + 1) % eventSeenWindow
	l.seen[id] = true
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// events serves POST /v1/tenant/events.
func (h *handler) events(rc *reqCtx) {
	var req EventsRequest
	if err := decodeStrict(rc.r.Body, MaxEventsBody, &req); err != nil {
		rc.deny(http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if n := len(req.Events); n == 0 || n > MaxEventsPerRequest {
		rc.deny(http.StatusBadRequest, fmt.Sprintf("a request holds 1 to %d events", MaxEventsPerRequest))
		return
	}
	for i := range req.Events {
		if err := req.Events[i].validate(); err != nil {
			rc.deny(http.StatusBadRequest, fmt.Sprintf("event %d: %v", i, err))
			return
		}
	}
	// One request at a time per control room: the window and the seen IDs
	// stay consistent with what reached the audit.
	h.evMu.Lock()
	defer h.evMu.Unlock()
	var fresh []PaperclipEvent
	dup := 0
	batch := map[string]bool{}
	for _, e := range req.Events {
		if h.evLog.seen[e.ID] || batch[e.ID] {
			dup++
			continue
		}
		batch[e.ID] = true
		fresh = append(fresh, e)
	}
	rc.args.Events = &eventsAudit{Count: len(req.Events), Duplicates: dup}
	if !h.evLog.reserve(h.s.now(), len(fresh)) {
		rc.deny(http.StatusTooManyRequests, fmt.Sprintf("more than %d events per minute", MaxEventsPerMinute))
		return
	}
	if !rc.allow() {
		return
	}
	accepted := 0
	for _, e := range fresh {
		if err := h.appendEvent(rc, e); err != nil {
			h.s.logf("tenant %s: audit paperclip event: %v", h.projectID, err)
			writeJSON(rc.w, http.StatusServiceUnavailable, Error{"audit unavailable"})
			return
		}
		h.evLog.remember(e.ID)
		accepted++
	}
	writeJSON(rc.w, http.StatusOK, EventsResponse{Accepted: accepted, Duplicates: dup})
}

// appendEvent writes one Paperclip event to the audit.
func (h *handler) appendEvent(rc *reqCtx, e PaperclipEvent) error {
	args, err := json.Marshal(e)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(rc.r.Context()), 10*time.Second)
	defer cancel()
	_, err = h.s.Audit.Append(ctx, audit.Event{Actor: rc.actor(), Tool: "paperclip." + e.Type, Args: args,
		Result: audit.ResultOK, Detail: "control room event"})
	return err
}
