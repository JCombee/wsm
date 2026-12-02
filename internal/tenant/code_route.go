package tenant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/gitmgr"
)

// CodeSource hands out a project's code as a git bundle from its mirror
// (ADR 0029); custody.Service is one.
type CodeSource interface {
	CodeBundleForProject(ctx context.Context, projectID, branch string, w io.Writer) (int64, error)
}

// codeBranch parses the query of the code route: exactly "branch=<name>",
// once, with a valid branch name.
func codeBranch(rawQuery string) (string, bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil || len(q) != 1 || len(q["branch"]) != 1 {
		return "", false
	}
	b := q["branch"][0]
	return b, gitmgr.ValidBranch(b) == nil
}

// MaxCodeBundles caps the concurrent code bundles of one control room.
// Each holds a temporary file of up to 512 MiB on the host until its
// client has read it; each also counts as an exec.
const MaxCodeBundles = 2

// countingWriter counts what reaches the client.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// code serves GET /v1/tenant/code/bundle?branch=: a bundle of one branch
// of the project's repository, the control room's code (plan §6.4). The
// project comes from the socket.
func (h *handler) code(rc *reqCtx, branch string) {
	if h.s.Code == nil {
		rc.deny(http.StatusNotFound, "code bundles are not available")
		return
	}
	if n := h.codes.Add(1); n > MaxCodeBundles {
		h.codes.Add(-1)
		rc.deny(http.StatusTooManyRequests, "too many concurrent code bundles")
		return
	}
	defer h.codes.Add(-1)
	if n := h.execs.Add(1); int(n) > h.s.maxExecs() {
		h.execs.Add(-1)
		rc.deny(http.StatusTooManyRequests, "too many concurrent execs")
		return
	}
	defer h.execs.Add(-1)
	if !rc.allow() {
		return
	}
	rc.w.Header().Set("Content-Type", "application/x-git-bundle")
	cw := &countingWriter{w: rc.w}
	_, err := h.s.Code.CodeBundleForProject(rc.r.Context(), h.projectID, branch, cw)
	result, detail := audit.ResultOK, "bytes="+strconv.FormatInt(cw.n, 10)
	if err != nil {
		result, detail = audit.ResultError, detail+" "+err.Error()
		h.s.logf("tenant %s: code bundle of %s: %v", h.projectID, branch, err)
	}
	if recErr := rc.record("tenant.code.end", result, detail); recErr != nil && err == nil {
		err = recErr
	}
	if err == nil {
		return
	}
	if cw.n > 0 {
		// The client must not take a cut-off bundle for a whole one.
		panic(http.ErrAbortHandler)
	}
	status, reason := http.StatusBadGateway, "code bundle failed"
	switch {
	case errors.Is(err, custody.ErrNoRepo):
		status, reason = http.StatusNotFound, custody.ErrNoRepo.Error()
	case errors.Is(err, custody.ErrNoBranch):
		status, reason = http.StatusNotFound, custody.ErrNoBranch.Error()
	}
	writeJSON(rc.w, status, Error{reason})
}
