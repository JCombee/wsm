package tenant

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/sandbox"
)

// Prefix is the path prefix of every tenant route.
const Prefix = "/v1/tenant/"

// Route names, as the audit records them (tool "tenant.<route>").
const (
	routeWhoami  = "whoami"
	routeList    = "list"
	routeCreate  = "create"
	routeGet     = "get"
	routeDelete  = "delete"
	routeStart   = "start"
	routeStop    = "stop"
	routeExec    = "exec"
	routeArchive = "archive"
	routeConnect = "connect"
	routeCode    = "code"
	routeEvents  = "events"
	routeUnknown = "unknown"
)

// RequestIDHeader carries the caller's request ID into the audit.
const RequestIDHeader = "X-Request-Id"

const (
	maxCreateBody = 16 << 10
	noSuchSandbox = "no such sandbox"
	// maxReason caps the reason in a response and an audit detail; a
	// parse error can quote the caller's input.
	maxReason = 512
)

var (
	// sandboxIDPattern matches the IDs the tenant API hands out: "t" and
	// ten lowercase letters and digits. They are sandbox slugs.
	sandboxIDPattern = regexp.MustCompile(`^t[a-z0-9]{10}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// ValidSandboxID reports whether id has the form of a tenant sandbox ID.
func ValidSandboxID(id string) bool { return sandboxIDPattern.MatchString(id) }

// Error is an error response.
type Error struct {
	Error string `json:"error"`
}

// Sandbox is a sandbox as the tenant API shows it. ID is the sandbox's
// slug; the limits are the ones it runs with.
type Sandbox struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	CPUMillis int64     `json:"cpu_millis"`
	MemBytes  int64     `json:"mem_bytes"`
	PidsLimit int64     `json:"pids_limit"`
}

// CreateRequest is the body of POST /v1/tenant/sandboxes. Every field is
// optional: the image defaults to the project's, the limits to the
// project's.
type CreateRequest struct {
	Image     string `json:"image,omitempty"`
	CPUMillis int64  `json:"cpu_millis,omitempty"`
	MemBytes  int64  `json:"mem_bytes,omitempty"`
	PidsLimit int64  `json:"pids_limit,omitempty"`
}

// Ceiling is the part of the project's ceiling a control room may know.
type Ceiling struct {
	Image        string `json:"image"`
	CPUMillis    int64  `json:"cpu_millis"`
	MemBytes     int64  `json:"mem_bytes"`
	PidsLimit    int64  `json:"pids_limit"`
	MaxSandboxes int    `json:"max_sandboxes"`
}

// Whoami is the response of GET /v1/tenant/whoami.
type Whoami struct {
	Project string  `json:"project"`
	PeerUID uint32  `json:"peer_uid"`
	PeerGID uint32  `json:"peer_gid"`
	PeerPID int32   `json:"peer_pid"`
	Ceiling Ceiling `json:"ceiling"`
	// BaseBranch is the project's base branch, which the code route
	// serves; empty when the project has no repository (plan §6.4).
	BaseBranch string `json:"base_branch,omitempty"`
}

// handler serves one control room's socket. The project comes from the
// socket, never from the request.
type handler struct {
	s         *Server
	projectID string
	crUID     uint32
	execs     atomic.Int32
	codes     atomic.Int32
	// connMu guards conns, the open connect streams per sandbox.
	connMu sync.Mutex
	conns  map[string]int
	// evMu guards evLog, the events route's rate window and seen IDs.
	evMu  sync.Mutex
	evLog eventLog
}

// auditArgs is what an audit event keeps of a request. Its keys avoid the
// words the audit redacts.
type auditArgs struct {
	Method  string         `json:"method"`
	PeerUID uint32         `json:"peer_uid"`
	PeerPID int32          `json:"peer_pid"`
	ReqID   string         `json:"request_id,omitempty"`
	Sandbox string         `json:"sandbox,omitempty"`
	Create  *CreateRequest `json:"create,omitempty"`
	Exec    *execAudit     `json:"exec,omitempty"`
	Archive *archiveAudit  `json:"archive,omitempty"`
	Branch  string         `json:"branch,omitempty"`
	Events  *eventsAudit   `json:"events,omitempty"`
	Connect *connectAudit  `json:"connect,omitempty"`
}

// reqCtx carries one request and makes sure its decision is audited
// exactly once, before the response.
type reqCtx struct {
	w         http.ResponseWriter
	r         *http.Request
	h         *handler
	route     string
	sandboxID string // the internal ID, once known
	args      auditArgs
	audited   bool
}

func (rc *reqCtx) actor() string { return "tenant:" + rc.h.projectID }

// event returns the audit event of the request with result and detail.
func (rc *reqCtx) event(tool, result, detail string) (audit.Event, error) {
	args, err := json.Marshal(rc.args)
	if err != nil {
		return audit.Event{}, err
	}
	return audit.Event{Actor: rc.actor(), SandboxID: rc.sandboxID, Tool: tool, Args: args,
		Result: result, Detail: detail}, nil
}

// clipReason cuts s to at most maxReason bytes, on a character boundary.
func clipReason(s string) string {
	if len(s) <= maxReason {
		return s
	}
	cut := maxReason - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// record appends one event. The caller must not act or answer when it
// fails.
func (rc *reqCtx) record(tool, result, detail string) error {
	e, err := rc.event(tool, result, clipReason(detail))
	if err == nil {
		// The audit outlives a client that went away.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(rc.r.Context()), 10*time.Second)
		_, err = rc.h.s.Audit.Append(ctx, e)
		cancel()
	}
	if err != nil {
		rc.h.s.logf("tenant %s: audit %s: %v", rc.h.projectID, tool, err)
	}
	return err
}

// decide writes the request's decision once.
func (rc *reqCtx) decide(result, detail string) error {
	if rc.audited {
		return nil
	}
	if err := rc.record("tenant."+rc.route, result, detail); err != nil {
		return err
	}
	rc.audited = true
	return nil
}

// deny audits a refusal and answers it.
func (rc *reqCtx) deny(status int, reason string) { rc.finish(audit.ResultDenied, status, reason) }

// fail audits an error before any action and answers it.
func (rc *reqCtx) fail(status int, reason string) { rc.finish(audit.ResultError, status, reason) }

func (rc *reqCtx) finish(result string, status int, reason string) {
	reason = clipReason(reason)
	if err := rc.decide(result, reason); err != nil {
		writeJSON(rc.w, http.StatusServiceUnavailable, Error{"audit unavailable"})
		return
	}
	writeJSON(rc.w, status, Error{reason})
}

// allow audits the decision to act. It answers 503 and returns false when
// the event cannot be written: then the call is not carried out.
func (rc *reqCtx) allow() bool {
	if err := rc.decide(audit.ResultOK, "allowed"); err != nil {
		writeJSON(rc.w, http.StatusServiceUnavailable, Error{"audit unavailable"})
		return false
	}
	return true
}

// failed audits and answers an action that failed after it was allowed.
func (rc *reqCtx) failed(err error, action string) {
	status, reason := http.StatusBadGateway, action+" failed"
	switch {
	case errors.Is(err, sandbox.ErrCeiling):
		status, reason = http.StatusForbidden, "sandbox limit reached"
	case errors.Is(err, db.ErrNotFound):
		status, reason = http.StatusNotFound, noSuchSandbox
	case errors.Is(err, sandbox.ErrState):
		status, reason = http.StatusConflict, action+" is not allowed in this state"
	case errors.Is(err, sandbox.ErrInvalid):
		status, reason = http.StatusBadRequest, action+": invalid request"
	}
	rc.h.s.logf("tenant %s: %s %s: %v", rc.h.projectID, action, rc.args.Sandbox, err)
	// The decision is in the audit already; the outcome follows it.
	_ = rc.record("tenant."+rc.route+".result", audit.ResultError, reason)
	writeJSON(rc.w, status, Error{reason})
}

// parseRoute maps a request to a route and a sandbox ID without side
// effects. status is 0, 404 for an unknown path or 405 for a wrong method.
func parseRoute(method, path string) (route, id string, status int) {
	if !strings.HasPrefix(path, Prefix) {
		return routeUnknown, "", http.StatusNotFound
	}
	parts := strings.Split(strings.TrimPrefix(path, Prefix), "/")
	want := func(name, m string) (string, string, int) {
		if method != m {
			return name, id, http.StatusMethodNotAllowed
		}
		return name, id, 0
	}
	switch {
	case len(parts) == 1 && parts[0] == "whoami":
		return want(routeWhoami, http.MethodGet)
	case len(parts) == 2 && parts[0] == "code" && parts[1] == "bundle":
		return want(routeCode, http.MethodGet)
	case len(parts) == 1 && parts[0] == "events":
		return want(routeEvents, http.MethodPost)
	case len(parts) == 1 && parts[0] == "sandboxes":
		switch method {
		case http.MethodGet:
			return routeList, "", 0
		case http.MethodPost:
			return routeCreate, "", 0
		}
		return "sandboxes", "", http.StatusMethodNotAllowed
	case len(parts) == 2 && parts[0] == "sandboxes":
		id = parts[1]
		switch method {
		case http.MethodGet:
			return routeGet, id, 0
		case http.MethodDelete:
			return routeDelete, id, 0
		}
		return "sandbox", id, http.StatusMethodNotAllowed
	case len(parts) == 3 && parts[0] == "sandboxes":
		id = parts[1]
		switch parts[2] {
		case routeStart, routeStop, routeExec, routeArchive, routeConnect:
			return want(parts[2], http.MethodPost)
		}
	}
	return routeUnknown, "", http.StatusNotFound
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, id, status := parseRoute(r.Method, r.URL.Path)
	rc := &reqCtx{w: w, r: r, h: h, route: route, args: auditArgs{Method: r.Method}}
	if v := r.Header.Get(RequestIDHeader); requestIDPattern.MatchString(v) {
		rc.args.ReqID = v
	}
	// A sandbox ID goes into the audit only in the form the server hands
	// out; anything else is the caller's text and stays out.
	if ValidSandboxID(id) {
		rc.args.Sandbox = id
	}
	var branch string
	if route == routeCode && status == 0 {
		// The code route takes exactly one parameter, branch.
		var ok bool
		if branch, ok = codeBranch(r.URL.RawQuery); ok {
			rc.args.Branch = branch
		} else {
			status = http.StatusBadRequest
		}
	} else if len(r.URL.RawQuery) > 0 {
		// No other route takes a query; refusing it keeps parameters out.
		status = http.StatusBadRequest
	}
	p, err := peerFrom(r.Context())
	if err != nil {
		rc.deny(http.StatusForbidden, "peer credentials unavailable")
		return
	}
	rc.args.PeerUID, rc.args.PeerPID = p.UID, p.PID
	if p.UID != h.crUID {
		h.s.logf("tenant %s: refused peer uid=%d pid=%d", h.projectID, p.UID, p.PID)
		rc.deny(http.StatusForbidden, fmt.Sprintf("peer uid %d is not this project's control room", p.UID))
		return
	}
	if status != 0 {
		rc.deny(status, http.StatusText(status))
		return
	}
	switch route {
	case routeWhoami:
		h.whoami(rc, p)
	case routeList:
		h.list(rc)
	case routeCreate:
		h.create(rc)
	case routeGet:
		h.get(rc, id)
	case routeDelete:
		h.remove(rc, id)
	case routeStart, routeStop:
		h.action(rc, id, route)
	case routeExec:
		h.exec(rc, id)
	case routeArchive:
		h.archive(rc, id)
	case routeConnect:
		h.connect(rc, id)
	case routeCode:
		h.code(rc, branch)
	case routeEvents:
		h.events(rc)
	}
}

func (h *handler) whoami(rc *reqCtx, peer Peer) {
	p, err := h.s.Backend.Project(rc.r.Context(), h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "project unavailable")
		return
	}
	if !rc.allow() {
		return
	}
	writeJSON(rc.w, http.StatusOK, Whoami{
		Project: p.Slug, PeerUID: peer.UID, PeerGID: peer.GID, PeerPID: peer.PID,
		Ceiling: Ceiling{Image: sandbox.ProjectImage(p), CPUMillis: p.CPUMillis, MemBytes: p.MemBytes,
			PidsLimit: p.PidsLimit, MaxSandboxes: p.MaxSandboxes},
		BaseBranch: baseBranch(p),
	})
}

func baseBranch(p db.Project) string {
	if !p.HasRepo() {
		return ""
	}
	return p.BaseBranch
}

func toView(p db.Project, sb db.Sandbox) Sandbox {
	cpu, mem, pids := sandbox.Limits(p, sb)
	return Sandbox{ID: sb.Slug, Status: sb.Status, CreatedAt: sb.CreatedAt, CPUMillis: cpu, MemBytes: mem, PidsLimit: pids}
}

// own returns the project and its sandboxes that the tenant API made.
func (h *handler) own(ctx context.Context) (db.Project, []db.Sandbox, error) {
	p, err := h.s.Backend.Project(ctx, h.projectID)
	if err != nil {
		return p, nil, err
	}
	all, err := h.s.Backend.Sandboxes(ctx, h.projectID)
	if err != nil {
		return p, nil, err
	}
	var out []db.Sandbox
	for _, sb := range all {
		if sb.ProjectID == h.projectID && sb.Origin == db.OriginTenant && ValidSandboxID(sb.Slug) {
			out = append(out, sb)
		}
	}
	return p, out, nil
}

// lookup finds one of the tenant's sandboxes. Another project's sandbox,
// or one the owner made, is never looked at, so it is indistinguishable
// from one that does not exist.
func (h *handler) lookup(ctx context.Context, id string) (db.Project, db.Sandbox, bool, error) {
	if !ValidSandboxID(id) {
		return db.Project{}, db.Sandbox{}, false, nil
	}
	p, own, err := h.own(ctx)
	if err != nil {
		return p, db.Sandbox{}, false, err
	}
	for _, sb := range own {
		if sb.Slug == id {
			return p, sb, true, nil
		}
	}
	return p, db.Sandbox{}, false, nil
}

func (h *handler) list(rc *reqCtx) {
	p, own, err := h.own(rc.r.Context())
	if err != nil {
		rc.fail(http.StatusBadGateway, "sandboxes unavailable")
		return
	}
	if !rc.allow() {
		return
	}
	out := make([]Sandbox, 0, len(own))
	for _, sb := range own {
		out = append(out, toView(p, sb))
	}
	writeJSON(rc.w, http.StatusOK, out)
}

func (h *handler) get(rc *reqCtx, id string) {
	p, sb, ok, err := h.lookup(rc.r.Context(), id)
	switch {
	case err != nil:
		rc.fail(http.StatusBadGateway, "sandboxes unavailable")
	case !ok:
		rc.deny(http.StatusNotFound, noSuchSandbox)
	default:
		rc.sandboxID = sb.ID
		if rc.allow() {
			writeJSON(rc.w, http.StatusOK, toView(p, sb))
		}
	}
}

func (h *handler) action(rc *reqCtx, id, action string) {
	ctx := rc.r.Context()
	p, sb, ok, err := h.lookup(ctx, id)
	switch {
	case err != nil:
		rc.fail(http.StatusBadGateway, "sandboxes unavailable")
		return
	case !ok:
		rc.deny(http.StatusNotFound, noSuchSandbox)
		return
	}
	rc.sandboxID = sb.ID
	if !rc.allow() {
		return
	}
	run := h.s.Backend.Start
	if action == routeStop {
		run = h.s.Backend.Stop
	}
	if err := run(ctx, p, sb); err != nil {
		rc.failed(err, action)
		return
	}
	rc.w.WriteHeader(http.StatusNoContent)
}

func (h *handler) remove(rc *reqCtx, id string) {
	ctx := rc.r.Context()
	p, sb, ok, err := h.lookup(ctx, id)
	switch {
	case err != nil:
		rc.fail(http.StatusBadGateway, "sandboxes unavailable")
		return
	case !ok:
		rc.deny(http.StatusNotFound, noSuchSandbox)
		return
	}
	rc.sandboxID = sb.ID
	if !rc.allow() {
		return
	}
	// A delete finishes even when the caller goes away.
	if err := h.s.Backend.Delete(context.WithoutCancel(ctx), p, sb); err != nil {
		rc.failed(err, "delete")
		return
	}
	rc.w.WriteHeader(http.StatusNoContent)
}

// newSandboxID returns "t" and ten random lowercase letters and digits.
func newSandboxID() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	out := []byte{'t'}
	for _, c := range b {
		out = append(out, alphabet[int(c)%len(alphabet)])
	}
	return string(out), nil
}

// checkCeiling compares a create request with the project's ceiling. The
// manager checks the limits again; this check gives the audit a reason.
func checkCeiling(req CreateRequest, p db.Project) (int, string) {
	switch {
	case req.CPUMillis < 0 || req.MemBytes < 0 || req.PidsLimit < 0:
		return http.StatusBadRequest, "limits must not be negative"
	case req.Image != "" && req.Image != sandbox.ProjectImage(p):
		return http.StatusForbidden, "image is not allowed for this project"
	case req.CPUMillis > p.CPUMillis:
		return http.StatusForbidden, "cpu_millis is above the ceiling"
	case req.MemBytes > p.MemBytes:
		return http.StatusForbidden, "mem_bytes is above the ceiling"
	case req.PidsLimit > p.PidsLimit:
		return http.StatusForbidden, "pids_limit is above the ceiling"
	case req.CPUMillis != 0 && req.CPUMillis < sandbox.MinCPUMillis:
		return http.StatusBadRequest, fmt.Sprintf("cpu_millis is below %d", sandbox.MinCPUMillis)
	case req.MemBytes != 0 && req.MemBytes < sandbox.MinMemBytes:
		return http.StatusBadRequest, fmt.Sprintf("mem_bytes is below %d", sandbox.MinMemBytes)
	case req.PidsLimit != 0 && req.PidsLimit < sandbox.MinPids:
		return http.StatusBadRequest, fmt.Sprintf("pids_limit is below %d", sandbox.MinPids)
	}
	return 0, ""
}

func (h *handler) create(rc *reqCtx) {
	var req CreateRequest
	if err := decodeStrict(rc.r.Body, maxCreateBody, &req); err != nil {
		rc.deny(http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if len(req.Image) > 512 {
		req.Image = req.Image[:512]
	}
	rc.args.Create = &req
	ctx := rc.r.Context()
	p, err := h.s.Backend.Project(ctx, h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "project unavailable")
		return
	}
	if status, reason := checkCeiling(req, p); status != 0 {
		rc.deny(status, reason)
		return
	}
	// The ceiling counts every sandbox of the project, the owner's too.
	all, err := h.s.Backend.Sandboxes(ctx, h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "sandboxes unavailable")
		return
	}
	if len(all) >= p.MaxSandboxes {
		rc.deny(http.StatusForbidden, "sandbox limit reached")
		return
	}
	id, err := newSandboxID()
	if err != nil {
		rc.fail(http.StatusInternalServerError, "no randomness")
		return
	}
	rc.args.Sandbox = id
	if !rc.allow() {
		return
	}
	t0 := time.Now()
	sb, err := h.s.Backend.Create(ctx, p, sandbox.SandboxSpec{Slug: id, Origin: db.OriginTenant,
		CPUMillis: req.CPUMillis, MemBytes: req.MemBytes, PidsLimit: req.PidsLimit})
	if err != nil {
		rc.failed(err, "create")
		return
	}
	rc.sandboxID = sb.ID
	// wsm creates a sandbox without starting it; the tenant API hands out
	// a running one that accepts execs.
	if err := h.s.Backend.Start(ctx, p, sb); err != nil {
		h.discard(ctx, p, sb)
		rc.failed(err, "start")
		return
	}
	if err := h.ready(ctx, p, sb); err != nil {
		h.discard(ctx, p, sb)
		h.s.logf("tenant %s: sandbox %s not ready: %v", h.projectID, id, err)
		_ = rc.record("tenant.create.result", audit.ResultError, "sandbox did not become ready")
		writeJSON(rc.w, http.StatusGatewayTimeout, Error{"sandbox did not become ready"})
		return
	}
	if _, fresh, ok, err := h.lookup(ctx, id); err == nil && ok {
		sb = fresh
	}
	h.s.logf("tenant %s: sandbox %s created in %d ms", h.projectID, id, time.Since(t0).Milliseconds())
	writeJSON(rc.w, http.StatusCreated, toView(p, sb))
}

// ready waits until wsm-fs runs in the new sandbox.
func (h *handler) ready(ctx context.Context, p db.Project, sb db.Sandbox) error {
	ex, err := h.s.Backend.Execer(p)
	if err != nil {
		return err
	}
	defer ex.Close()
	ctx, cancel := context.WithTimeout(ctx, h.s.readyTimeout())
	defer cancel()
	container := sandbox.WorkContainer(sb.ID)
	var last error
	for {
		actx, acancel := context.WithTimeout(ctx, 10*time.Second)
		code, _, err := ex.Run(actx, container, fsproto.ReadyArgv())
		acancel()
		if err == nil && code == 0 {
			return nil
		}
		last = err
		if last == nil {
			last = fmt.Errorf("exit %d", code)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last: %v)", ctx.Err(), last)
		case <-time.After(time.Second):
		}
	}
}

// discard deletes a sandbox that did not come up, also when the caller has
// gone away.
func (h *handler) discard(ctx context.Context, p db.Project, sb db.Sandbox) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := h.s.Backend.Delete(dctx, p, sb); err != nil {
		h.s.logf("tenant %s: clean up sandbox %s: %v", h.projectID, sb.Slug, err)
	}
}

// decodeStrict parses exactly one JSON object of at most limit bytes into
// out, refusing unknown fields and trailing data.
func decodeStrict(r io.Reader, limit int64, out any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("body larger than %d bytes", limit)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
