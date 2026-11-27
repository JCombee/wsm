package main

import (
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodeRoute(t *testing.T) {
	e := newTestEnv(t)
	// Off by default: 404, audited as a refusal.
	if rr := e.call(e.a, uidA, http.MethodGet, "/v1/tenant/code/bundle?branch=main", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("without code_socket: %d", rr.Code)
	}
	sock := filepath.Join(t.TempDir(), "code.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("unix sockets are not allowed here: %v", err)
		}
		t.Fatal(err)
	}
	var queries []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Query().Get("branch") == "gone" {
			http.Error(w, "no such branch", http.StatusNotFound)
			return
		}
		w.Write([]byte("# v2 git bundle\n"))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	e.s.cfg.CodeSocket = sock

	rr := e.call(e.a, uidA, http.MethodGet, "/v1/tenant/code/bundle?branch=main", "")
	if rr.Code != http.StatusOK || rr.Body.String() != "# v2 git bundle\n" {
		t.Fatalf("bundle: %d %q", rr.Code, rr.Body.String())
	}
	// The project comes from the tenant, never from the query.
	if len(queries) != 1 || queries[0] != "/code/bundle?project=s06a&branch=main" {
		t.Fatalf("forwarded %v", queries)
	}
	for _, q := range []string{"", "?branch=..", "?branch=main&project=s06b", "?branch=main&branch=x", "?branch=-x", "?branch=a/.b"} {
		if rr := e.call(e.a, uidA, http.MethodGet, "/v1/tenant/code/bundle"+q, ""); rr.Code != http.StatusBadRequest {
			t.Fatalf("query %q: %d", q, rr.Code)
		}
	}
	if rr := e.call(e.a, uidB, http.MethodGet, "/v1/tenant/code/bundle?branch=main", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("other peer: %d", rr.Code)
	}
	if rr := e.call(e.a, uidA, http.MethodPost, "/v1/tenant/code/bundle?branch=main", ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rr.Code)
	}
	if rr := e.call(e.a, uidA, http.MethodGet, "/v1/tenant/code/bundle?branch=gone", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("missing branch: %d", rr.Code)
	}
	if len(queries) != 2 {
		t.Fatalf("refused queries reached custody: %v", queries)
	}
	var allow, end, deny int
	for _, rec := range e.auditLines(t) {
		if rec.Route != "code-bundle" {
			continue
		}
		switch rec.Decision {
		case "allow":
			allow++
		case "end":
			end++
		case "deny":
			deny++
		}
	}
	if allow != 2 || end != 2 || deny != 9 {
		t.Fatalf("audit: allow %d end %d deny %d", allow, end, deny)
	}
}
