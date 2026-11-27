package controlroom

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const crUID = 60600

// boardPort is the board port of crUID.
func boardPort(t *testing.T) int {
	t.Helper()
	p, err := BoardPort(crUID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// procTCP writes a /proc/net/tcp with a listener on the board port of
// crUID, owned by owner, and returns its path.
func procTCP(t *testing.T, owner int, extra ...string) string {
	t.Helper()
	lines := []string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0",
		fmt.Sprintf("   1: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 2222 1 0000000000000000 100 0 0 10 0", boardPort(t), owner),
		// An established connection to the port is no listener.
		fmt.Sprintf("   2: 0100007F:%04X 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 3333 1 0000000000000000 20 4 30 10 -1", boardPort(t)),
	}
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(strings.Join(append(lines, extra...), "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestListenerUID(t *testing.T) {
	f, err := os.Open(procTCP(t, crUID))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if uid, err := listenerUID(f, boardPort(t)); err != nil || uid != crUID {
		t.Errorf("listenerUID = %d, %v", uid, err)
	}
	for _, tt := range []struct {
		name, data string
	}{
		{"nothing listens", "  sl  local_address\n"},
		{"two listeners", "h\n 1: 0100007F:5208 00000000:0000 0A 0:0 0:0 0 60600\n 2: 0100007F:5208 00000000:0000 0A 0:0 0:0 0 1000\n"},
		{"bad uid", "h\n 1: 0100007F:5208 00000000:0000 0A 0:0 0:0 0 x\n"},
	} {
		if _, err := listenerUID(strings.NewReader(tt.data), 21000); err == nil {
			t.Errorf("%s: no error", tt.name)
		}
	}
}

// fakeBoard is Paperclip's health and companies routes.
type fakeBoard struct {
	mu        sync.Mutex
	health    string
	companies string
	headers   []http.Header // of each /api/companies request
}

func (f *fakeBoard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/health":
		if r.Header.Get("X-Paperclip-Cloud-Tenant-Token") != "" {
			http.Error(w, "token on health", http.StatusTeapot)
			return
		}
		fmt.Fprint(w, f.health)
	case "/api/companies":
		f.headers = append(f.headers, r.Header.Clone())
		if f.companies == "redirect" {
			http.Redirect(w, r, "http://192.0.2.1/steal", http.StatusFound)
			return
		}
		fmt.Fprint(w, f.companies)
	default:
		http.NotFound(w, r)
	}
}

func TestBoard(t *testing.T) {
	secrets, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	op := OwnerOperator("01HPROJECT", "Acme", "acme")
	ctx := context.Background()
	newBoard := func(t *testing.T, f *fakeBoard, owner int) Board {
		srv := httptest.NewServer(f)
		t.Cleanup(srv.Close)
		return Board{UID: crUID, base: srv.URL, procNetTCP: procTCP(t, owner)}
	}

	t.Run("health", func(t *testing.T) {
		for _, tt := range []struct {
			body, want string
			ok         bool
		}{
			{`{"status":"ok","version":"2026.1117.0"}`, "ok", true},
			{`{"status":"starting"}`, "starting", true},
			{`{"status":"melting"}`, "", false},
			{`{"status":"ok"} {"status":"ok"}`, "", false},
			{`[`, "", false},
			{`{"status":"ok","pad":"` + strings.Repeat("x", maxBoardBody) + `"}`, "", false},
		} {
			b := newBoard(t, &fakeBoard{health: tt.body}, crUID)
			got, err := b.Health(ctx)
			if (err == nil) != tt.ok || got != tt.want {
				t.Errorf("health of %.40q = %q, %v", tt.body, got, err)
			}
		}
	})

	t.Run("provision", func(t *testing.T) {
		f := &fakeBoard{health: `{"status":"ok"}`, companies: `[{"id":"c0ffee-1","name":"Acme"}]`}
		id, err := newBoard(t, f, crUID).Provision(ctx, op, secrets)
		if err != nil || id != "c0ffee-1" {
			t.Fatalf("provision = %q, %v", id, err)
		}
		h := f.headers[0]
		for k, want := range map[string]string{
			"X-Paperclip-Cloud-Tenant-Token":           secrets.TenantToken,
			"X-Paperclip-Cloud-User-Id":                OwnerUserID,
			"X-Paperclip-Cloud-User-Email":             OwnerEmail,
			"X-Paperclip-Cloud-Stack-Id":               "01HPROJECT",
			"X-Paperclip-Cloud-Stack-Role":             "owner",
			"X-Paperclip-Cloud-Paperclip-Company-Name": "Acme",
		} {
			if got := h.Get(k); got != want {
				t.Errorf("header %s = %q, want %q", k, got, want)
			}
		}
	})

	// Without a ready board or with a stranger on the port, the token
	// never leaves wsm.
	for _, tt := range []struct {
		name   string
		health string
		owner  int
		isNot  bool
	}{
		{"starting", `{"status":"starting"}`, crUID, true},
		{"down", `nope`, crUID, true},
		{"another user's listener", `{"status":"ok"}`, 1000, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeBoard{health: tt.health, companies: `[{"id":"c1"}]`}
			_, err := newBoard(t, f, tt.owner).Provision(ctx, op, secrets)
			if err == nil {
				t.Fatal("provision succeeded")
			}
			if errors.Is(err, ErrBoardNotReady) != tt.isNot {
				t.Errorf("err %v: ErrBoardNotReady %v, want %v", err, errors.Is(err, ErrBoardNotReady), tt.isNot)
			}
			if len(f.headers) != 0 {
				t.Error("the tenant token went out")
			}
			if strings.Contains(err.Error(), secrets.TenantToken) {
				t.Error("the error holds the token")
			}
		})
	}

	for _, tt := range []struct{ name, companies string }{
		{"no company", `[]`},
		{"two companies", `[{"id":"a"},{"id":"b"}]`},
		{"a bad ID", `[{"id":"../x"}]`},
		{"not a list", `{"id":"a"}`},
		{"a redirect", "redirect"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeBoard{health: `{"status":"ok"}`, companies: tt.companies}
			if id, err := newBoard(t, f, crUID).Provision(ctx, op, secrets); err == nil {
				t.Errorf("provision = %q, want an error", id)
			}
			if len(f.headers) != 1 {
				t.Errorf("%d company requests, want 1 (no redirect followed)", len(f.headers))
			}
		})
	}
}

func TestOwnerOperator(t *testing.T) {
	if op := OwnerOperator("p1", "Café", "cafe"); op.CompanyName != "cafe" || op.StackID != "p1" {
		t.Errorf("operator %+v", op)
	}
	s, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OwnerOperator("p1", "Acme", "acme").Headers(s); err != nil {
		t.Errorf("owner headers: %v", err)
	}
}
