package tenant

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
)

// fakeFDStore keeps duplicates of the stored files, like systemd does.
type fakeFDStore struct {
	mu    sync.Mutex
	files map[string]*os.File
	calls []string
}

// dupFile duplicates f without f.Fd(), which would put the shared open
// file description, and so the listener, into blocking mode.
func dupFile(f *os.File) (*os.File, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int
	var dupErr error
	if err := rc.Control(func(raw uintptr) { fd, dupErr = syscall.Dup(int(raw)) }); err != nil {
		return nil, err
	}
	if dupErr != nil {
		return nil, dupErr
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

func (s *fakeFDStore) Store(name string, f *os.File) error {
	dup, err := dupFile(f)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string]*os.File{}
	}
	s.files[name] = dup
	s.calls = append(s.calls, "store "+name)
	return nil
}

func (s *fakeFDStore) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.files[name]; ok {
		f.Close()
		delete(s.files, name)
	}
	s.calls = append(s.calls, "remove "+name)
	return nil
}

// passed returns duplicates of the stored files, as a restart would pass
// them.
func (s *fakeFDStore) passed(t *testing.T) map[string]*os.File {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]*os.File{}
	for name, f := range s.files {
		dup, err := dupFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = dup
	}
	return out
}

// skipWithoutSockets skips when the environment forbids Unix sockets (the
// local Bash sandbox does).
func skipWithoutSockets(t *testing.T, err error) {
	t.Helper()
	if err != nil && errors.Is(err, syscall.EPERM) || err != nil && strings.Contains(err.Error(), "operation not permitted") {
		t.Skipf("unix sockets not permitted here: %v", err)
	}
}

// socketRoot makes a socket root with one control-room directory for
// project uid 50000. The test's own UID plays the control room, so its GID
// must match.
func socketRoot(t *testing.T) (root string, crUID int) {
	t.Helper()
	if os.Getuid() != os.Getgid() {
		t.Skip("needs a user whose UID equals its GID")
	}
	root = filepath.Join(t.TempDir(), "tenant")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := SocketDir(root, 50000)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	return root, os.Getuid()
}

func TestCheckSocketDir(t *testing.T) {
	root, uid := socketRoot(t)
	dir := SocketDir(root, 50000)
	if err := checkSocketDir(dir, uid); err != nil {
		t.Fatalf("good dir: %v", err)
	}
	if err := checkSocketDir(dir, uid+1); err == nil || !strings.Contains(err.Error(), "group") {
		t.Errorf("other control room's group: %v", err)
	}
	os.Chmod(dir, 0o755)
	if err := checkSocketDir(dir, uid); err == nil {
		t.Error("mode 0755 accepted")
	}
	os.Chmod(dir, 0o750)
	link := SocketDir(root, 50001)
	os.Symlink(dir, link)
	if err := checkSocketDir(link, uid); err == nil {
		t.Error("symlink accepted")
	}
	if err := checkSocketDir(SocketDir(root, 50002), uid); err == nil {
		t.Error("missing dir accepted")
	}
	os.Chmod(root, 0o777)
	defer os.Chmod(root, 0o755)
	if err := checkSocketDir(dir, uid); err == nil {
		t.Error("world-writable root accepted")
	}
}

func unixClient(path string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}}
}

func whoami(t *testing.T, path string) int {
	t.Helper()
	resp, err := unixClient(path).Get("http://tenant/v1/tenant/whoami")
	if err != nil {
		t.Fatalf("whoami over %s: %v", path, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestOpenServeCloseAndRestart(t *testing.T) {
	root, uid := socketRoot(t)
	b := newFakeBackend()
	b.cr.LinuxUID = uid
	store := &fakeFDStore{}
	s := &Server{Backend: b, Audit: &memAudit{}, Logf: t.Logf, SocketRoot: root, FDStore: store}
	ctx := context.Background()
	err := s.Open(ctx, b.project, b.cr)
	skipWithoutSockets(t, err)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(SocketDir(root, b.project.LinuxUID), SocketName)
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket file %v, %v", fi, err)
	}
	if code := whoami(t, path); code != http.StatusOK {
		t.Fatalf("whoami: %d", code)
	}
	if err := s.Open(ctx, b.project, b.cr); err == nil {
		t.Error("second Open of the same project succeeded")
	}
	name := FDName(b.project.ID)
	if !slices.Equal(store.calls, []string{"store " + name}) {
		t.Errorf("fd store calls %q", store.calls)
	}
	before := inode(t, path)

	// A restart: the old process stops serving, the file stays, and the
	// fd store passes the socket to the new process.
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("Shutdown removed the socket: %v", err)
	}
	s2 := &Server{Backend: b, Audit: &memAudit{}, Logf: t.Logf, SocketRoot: root, FDStore: store}
	s2.Adopt(store.passed(t))
	if err := s2.Open(ctx, b.project, b.cr); err != nil {
		t.Fatal(err)
	}
	if got := inode(t, path); got != before {
		t.Errorf("socket inode changed across the restart: %d, then %d", before, got)
	}
	if code := whoami(t, path); code != http.StatusOK {
		t.Fatalf("whoami after restart: %d", code)
	}
	if len(store.calls) != 1 {
		t.Errorf("the restart stored the socket again: %q", store.calls)
	}

	if err := s2.Close(b.project.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("Close left the socket: %v", err)
	}
	if store.calls[len(store.calls)-1] != "remove "+name {
		t.Errorf("fd store calls %q", store.calls)
	}
	if _, ok := s2.Status(b.project.ID); ok {
		t.Error("Status reports a closed socket open")
	}
}

func TestDiscardStaleSockets(t *testing.T) {
	root, uid := socketRoot(t)
	b := newFakeBackend()
	b.cr.LinuxUID = uid
	store := &fakeFDStore{}
	s := &Server{Backend: b, Audit: &memAudit{}, Logf: t.Logf, SocketRoot: root, FDStore: store}
	err := s.Open(context.Background(), b.project, b.cr)
	skipWithoutSockets(t, err)
	if err != nil {
		t.Fatal(err)
	}
	s.Shutdown(context.Background())
	// After the restart the project has no control room any more.
	s2 := &Server{Backend: b, Audit: &memAudit{}, Logf: t.Logf, SocketRoot: root, FDStore: store}
	s2.Adopt(store.passed(t))
	s2.Discard()
	if last := store.calls[len(store.calls)-1]; last != "remove "+FDName(b.project.ID) {
		t.Errorf("fd store calls %q", store.calls)
	}
}

func TestOpenRefusesABadDirectory(t *testing.T) {
	root, uid := socketRoot(t)
	b := newFakeBackend()
	b.cr.LinuxUID = uid + 1 // another group than the directory's
	s := &Server{Backend: b, Audit: &memAudit{}, Logf: t.Logf, SocketRoot: root}
	if err := s.Open(context.Background(), b.project, b.cr); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatalf("Open = %v, want a group error", err)
	}
	other := db.ControlRoom{ProjectID: "otherprojecx", LinuxUID: uid}
	if err := s.Open(context.Background(), b.project, other); err == nil {
		t.Error("Open with another project's control room succeeded")
	}
}

// TestSocketPathMatchesHelper keeps the tenant socket's place equal to the
// one wsm-helper prepares and mounts into the control room's pod.
func TestSocketPathMatchesHelper(t *testing.T) {
	if SocketName != helper.TenantSocketName || DefaultSocketRoot != helper.TenantSocketRoot {
		t.Errorf("tenant socket %s/%s, helper %s/%s", DefaultSocketRoot, SocketName, helper.TenantSocketRoot, helper.TenantSocketName)
	}
}
