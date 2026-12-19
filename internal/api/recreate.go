package api

import (
	"fmt"
	"net/http"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/sandbox"
)

// RecreateScope is the step-up scope of recreating one sandbox.
func RecreateScope(sandboxID string) string { return "recreate:" + sandboxID }

// recreateSandbox makes a sandbox's pod and container again from the
// project as it is now (ADR 0034). The dashboard needs step-up: running
// processes in the sandbox stop, and its MCP token is replaced.
func (s *Server) recreateSandbox(w http.ResponseWriter, r *http.Request, origin string) {
	_, sb, err := s.Manager.Lookup(r.Context(), r.PathValue("project"), r.PathValue("sandbox"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if !s.stepUp(r, origin, RecreateScope(sb.ID)) {
		s.writeError(w, r, fmt.Errorf("%w: %v", sandbox.ErrCeiling, errStepUp))
		return
	}
	err = s.Manager.RecreateSandbox(r.Context(), r.PathValue("project"), r.PathValue("sandbox"))
	if s.Audit != nil {
		ev := audit.Event{Actor: origin, SandboxID: sb.ID, Tool: "sandbox.recreate", Result: audit.ResultOK}
		if err != nil {
			ev.Result, ev.Detail = audit.ResultError, "recreate failed"
		}
		if _, aerr := s.Audit.Append(r.Context(), ev); aerr != nil {
			s.logf("audit sandbox.recreate: %v", aerr)
		}
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
