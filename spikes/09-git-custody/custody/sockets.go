package custody

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
)

// Peer is the process on the other end of a Unix connection, from
// SO_PEERCRED.
type Peer struct {
	UID uint32
	PID int32
}

func peerCred(c net.Conn) (Peer, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Peer{}, errors.New("peer credentials: not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if credErr != nil {
		return Peer{}, credErr
	}
	return Peer{UID: cred.Uid, PID: cred.Pid}, nil
}

type peerKey struct{}

type peerResult struct {
	peer Peer
	err  error
}

// WithPeer is an http.Server ConnContext hook that reads the peer's
// credentials once per connection.
func WithPeer(ctx context.Context, c net.Conn) context.Context {
	p, err := peerCred(c)
	return context.WithValue(ctx, peerKey{}, peerResult{p, err})
}

// PeerFrom returns the credentials WithPeer stored.
func PeerFrom(ctx context.Context) (Peer, error) {
	v, ok := ctx.Value(peerKey{}).(peerResult)
	if !ok {
		return Peer{}, errors.New("peer credentials: missing")
	}
	return v.peer, v.err
}

// CodeHandler serves GET /code/bundle?project=<slug>&branch=<branch> to the
// tenant API only: the caller's UID must be in Allowed. The tenant API takes
// the project from its own peer check, never from the control room.
type CodeHandler struct {
	Service *Service
	Audit   *Audit
	Allowed map[uint32]bool
}

func (h *CodeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := Event{Kind: "code", Actor: "code:unknown"}
	deny := func(status int, msg string) {
		ev.Decision, ev.Status, ev.Detail = "denied", status, msg
		if status >= 500 {
			ev.Decision = "error"
		}
		if err := h.Audit.Log(ev); err != nil {
			status, msg = http.StatusInternalServerError, "audit unavailable"
		}
		http.Error(w, msg, status)
	}
	p, err := PeerFrom(r.Context())
	if err != nil {
		deny(http.StatusForbidden, "peer credentials unavailable")
		return
	}
	ev.Actor = "code:uid=" + strconv.FormatUint(uint64(p.UID), 10)
	if !h.Allowed[p.UID] {
		deny(http.StatusForbidden, "peer is not the tenant API")
		return
	}
	if r.URL.Path != "/code/bundle" || r.Method != http.MethodGet {
		deny(http.StatusNotFound, "not found")
		return
	}
	q := r.URL.Query()
	project, branch := q.Get("project"), q.Get("branch")
	if len(q) != 2 || len(q["project"]) != 1 || len(q["branch"]) != 1 || !slugPattern.MatchString(project) || ValidBranch(branch) != nil {
		deny(http.StatusBadRequest, "want exactly project=<slug>&branch=<branch>")
		return
	}
	ev.Project, ev.Args = project, map[string]string{"branch": branch}
	if h.Service.Project(project) == nil {
		deny(http.StatusNotFound, ErrNoProject.Error())
		return
	}
	ev.Decision = "allow"
	if err := h.Audit.Log(ev); err != nil {
		http.Error(w, "audit unavailable", http.StatusInternalServerError)
		return
	}
	// The bundle streams once the mirror is up to date. Errors before the
	// first byte still get a status; later ones cut the stream short.
	sw := &startWriter{w: w}
	err = h.Service.CodeBundle(r.Context(), project, branch, sw)
	res := Event{Kind: "code", Actor: ev.Actor, Project: project, Args: map[string]string{"branch": branch, "bytes": strconv.FormatInt(sw.n, 10)}, Decision: "ok"}
	if err != nil {
		res.Decision, res.Detail = "error", clip(err.Error(), 300)
		if !sw.started {
			status := http.StatusBadGateway
			if errors.Is(err, ErrNoBranch) {
				status = http.StatusNotFound
			}
			http.Error(w, clip(err.Error(), 300), status)
		}
	}
	if aerr := h.Audit.Log(res); aerr != nil && h.Service.log != nil {
		h.Service.log.Printf("audit: %v", aerr)
	}
}

// startWriter sets the bundle headers on the first write.
type startWriter struct {
	w       http.ResponseWriter
	started bool
	n       int64
}

func (s *startWriter) Write(p []byte) (int, error) {
	if !s.started {
		s.started = true
		s.w.Header().Set("Content-Type", "application/x-git-bundle")
		s.w.WriteHeader(http.StatusOK)
	}
	n, err := s.w.Write(p)
	s.n += int64(n)
	return n, err
}

// AdminHandler is the owner's stand-in for review in the dashboard (with
// step-up in P5): only root may call it.
//
//	GET  /requests
//	POST /requests/<id>/approve
//	POST /requests/<id>/changes   {"comment": "..."}
//	GET  /keys?project=<slug>
//	POST /update?project=<slug>
type AdminHandler struct {
	Service *Service
}

func (h *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, err := PeerFrom(r.Context())
	if err != nil || p.UID != 0 {
		http.Error(w, "root only", http.StatusForbidden)
		return
	}
	actor := "admin:uid=0"
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "requests":
		writeJSON(http.StatusOK, h.Service.Requests())
	case r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "keys":
		pr := h.Service.Project(r.URL.Query().Get("project"))
		if pr == nil {
			writeJSON(http.StatusNotFound, map[string]string{"error": ErrNoProject.Error()})
			return
		}
		deploy, signing := pr.Keys()
		fp, err := pr.WriteFingerprints()
		if err != nil {
			writeJSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(http.StatusOK, map[string]string{"deploy": deploy, "signing": signing, "allowed_signers": pr.AllowedSigners(), "fingerprints": fp})
	case r.Method == http.MethodPost && len(parts) == 1 && parts[0] == "update":
		refs, err := h.Service.UpdateMirror(r.Context(), r.URL.Query().Get("project"))
		if err != nil {
			writeJSON(http.StatusBadGateway, map[string]string{"error": clip(err.Error(), 600)})
			return
		}
		writeJSON(http.StatusOK, map[string]any{"refs": refs})
	case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "requests" && requestPattern.MatchString(parts[1]):
		var req *Request
		switch parts[2] {
		case "approve":
			req, err = h.Service.Approve(r.Context(), parts[1], actor)
		case "changes":
			var body struct {
				Comment string `json:"comment"`
			}
			if derr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); derr != nil {
				writeJSON(http.StatusBadRequest, map[string]string{"error": "want {\"comment\": ...}"})
				return
			}
			req, err = h.Service.RequestChanges(parts[1], body.Comment, actor)
		default:
			writeJSON(http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		if err != nil {
			status := http.StatusConflict
			if errors.Is(err, ErrNotFound) {
				status = http.StatusNotFound
			}
			writeJSON(status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(http.StatusOK, req)
	default:
		writeJSON(http.StatusNotFound, map[string]string{"error": fmt.Sprintf("no route %s %s", r.Method, Sanitize(clip(r.URL.Path, 80)))})
	}
}
