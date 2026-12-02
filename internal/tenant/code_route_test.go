package tenant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/custody"
)

// fakeCode serves canned bundles and records the projects it was asked
// for.
type fakeCode struct {
	projects []string
	branches []string
	body     string
	err      error
}

func (f *fakeCode) CodeBundleForProject(ctx context.Context, projectID, branch string, w io.Writer) (int64, error) {
	f.projects = append(f.projects, projectID)
	f.branches = append(f.branches, branch)
	if f.err != nil && f.body == "" {
		return 0, f.err
	}
	n, err := io.WriteString(w, f.body)
	if err == nil {
		err = f.err
	}
	return int64(n), err
}

func TestCodeRoute(t *testing.T) {
	e := newTestEnv(t)
	w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("without a code source: %d", w.Code)
	}
	fc := &fakeCode{body: "# v2 git bundle\n"}
	e.s.Code = fc
	w = e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", "")
	if w.Code != http.StatusOK || w.Body.String() != fc.body || w.Header().Get("Content-Type") != "application/x-git-bundle" {
		t.Fatalf("bundle: %d %q", w.Code, w.Body.String())
	}
	if len(fc.projects) != 1 || fc.projects[0] != e.b.project.ID || fc.branches[0] != "main" {
		t.Fatalf("calls %v %v", fc.projects, fc.branches)
	}
	evs := e.au.list()
	if len(evs) < 2 || evs[len(evs)-2].Tool != "tenant.code" || evs[len(evs)-2].Result != audit.ResultOK ||
		argsOf(evs[len(evs)-2]).Branch != "main" || evs[len(evs)-1].Tool != "tenant.code.end" ||
		!strings.Contains(evs[len(evs)-1].Detail, "bytes=16") {
		t.Fatalf("audit %+v", evs)
	}

	// Bad queries, another peer and another method never reach the source.
	for _, c := range []struct {
		uid    uint32
		method string
		path   string
		status int
	}{
		{crUID, "GET", "/v1/tenant/code/bundle", 400},
		{crUID, "GET", "/v1/tenant/code/bundle?branch=main&project=x", 400},
		{crUID, "GET", "/v1/tenant/code/bundle?branch=main&branch=dev", 400},
		{crUID, "GET", "/v1/tenant/code/bundle?branch=../x", 400},
		{crUID, "GET", "/v1/tenant/code/bundle?branch=-x", 400},
		{crUID, "GET", "/v1/tenant/code/bundle?branch=%00", 400},
		{crUID, "POST", "/v1/tenant/code/bundle?branch=main", 400},
		{crUID + 1, "GET", "/v1/tenant/code/bundle?branch=main", 403},
		{crUID, "GET", "/v1/tenant/whoami?branch=main", 400},
	} {
		w := e.call(c.uid, c.method, c.path, "")
		if w.Code != c.status {
			t.Errorf("%d %s %s: %d, want %d", c.uid, c.method, c.path, w.Code, c.status)
		}
		if ev := e.lastEvent(t); ev.Result != audit.ResultDenied {
			t.Errorf("%s: audit %+v", c.path, ev)
		}
	}
	if len(fc.projects) != 1 {
		t.Fatalf("refused requests reached the source: %v", fc.projects)
	}

	// The concurrency caps: code bundles per control room, and execs.
	e.h.codes.Store(MaxCodeBundles)
	if w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", ""); w.Code != http.StatusTooManyRequests {
		t.Errorf("code cap: %d", w.Code)
	}
	e.h.codes.Store(0)
	e.h.execs.Store(int32(e.s.maxExecs()))
	if w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", ""); w.Code != http.StatusTooManyRequests {
		t.Errorf("exec cap: %d", w.Code)
	}
	e.h.execs.Store(0)
	if len(fc.projects) != 1 {
		t.Fatalf("capped requests reached the source: %v", fc.projects)
	}
	if w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", ""); w.Code != http.StatusOK || e.h.codes.Load() != 0 || e.h.execs.Load() != 0 {
		t.Errorf("after the caps: %d codes=%d execs=%d", w.Code, e.h.codes.Load(), e.h.execs.Load())
	}

	// Errors before the first byte get a status; a missing branch is 404.
	fc.body, fc.err = "", custody.ErrNoBranch
	if w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=nope", ""); w.Code != http.StatusNotFound {
		t.Errorf("no branch: %d", w.Code)
	}
	if ev := e.lastEvent(t); ev.Tool != "tenant.code.end" || ev.Result != audit.ResultError {
		t.Errorf("end audit %+v", ev)
	}
	fc.err = errors.New("mirror broke")
	if w := e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", ""); w.Code != http.StatusBadGateway {
		t.Errorf("failure: %d", w.Code)
	}
	// An error after bytes went out breaks the connection.
	fc.body = "partial"
	func() {
		defer func() {
			if r := recover(); r != http.ErrAbortHandler {
				t.Errorf("recover = %v, want ErrAbortHandler", r)
			}
		}()
		e.call(crUID, "GET", "/v1/tenant/code/bundle?branch=main", "")
	}()
}
