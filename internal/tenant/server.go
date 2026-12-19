// Package tenant is the tenant API (ADR 0020): one Unix socket per control
// room, through which Paperclip drives its own project's sandboxes. The
// project comes from the socket and the peer from SO_PEERCRED, never from
// a request (CLAUDE.md invariant 14). Every call is audited before its
// response, refusals included (invariant 6).
package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
)

// DefaultSocketRoot holds one directory per control room, named after its
// project's UID, with the tenant socket in it (ADR 0021).
const DefaultSocketRoot = "/run/wsm/tenant"

// SocketName is the file name of a tenant socket in its directory.
const SocketName = "tenant.sock"

// SocketDir returns the directory of the tenant socket of the project with
// projectUID.
func SocketDir(root string, projectUID int) string {
	return filepath.Join(root, strconv.Itoa(projectUID))
}

// FDName returns the fd store name of a project's tenant socket.
func FDName(projectID string) string { return "tenant-" + projectID }

// FDStore keeps listening sockets in the service manager, so they outlive
// a restart of wsm (ADR 0021); sdsocket.FDStore is one.
type FDStore interface {
	Store(name string, f *os.File) error
	Remove(name string) error
}

// Auditor stores audit events; *audit.Log is one. Append must not return
// before the event is stored.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) (audit.Record, error)
}

// Defaults of the Server's timing.
const (
	DefaultReadyTimeout = 90 * time.Second
	DefaultMaxExecs     = 32
	// The connect route (ADR 0035): a stream with no byte for this long is
	// closed, no stream lives longer than the maximum, and one sandbox has
	// at most DefaultMaxConnects at a time.
	DefaultConnectIdle = 5 * time.Minute
	DefaultConnectMax  = time.Duration(fsproto.MaxConnectDuration) * time.Second
	DefaultMaxConnects = 8
)

// Server serves the tenant sockets of all control rooms.
type Server struct {
	Backend Backend
	Audit   Auditor
	Logf    func(format string, args ...any)
	// SocketRoot is DefaultSocketRoot when empty.
	SocketRoot string
	// FDStore keeps the sockets across restarts; nil means they are
	// created anew at every start.
	FDStore FDStore
	// ReadyTimeout bounds the wait for a new sandbox to accept execs.
	ReadyTimeout time.Duration
	// MaxExecs caps the concurrent execs per control room; an archive and
	// a code bundle count as one.
	MaxExecs int
	// ArchiveLimits bound an archive from a sandbox; DefaultArchiveLimits
	// when zero.
	ArchiveLimits ArchiveLimits
	// Code serves the code route; nil means it answers 404 (ADR 0029).
	Code CodeSource
	// ConnectIdle, ConnectMax and MaxConnects bound the connect route; the
	// defaults apply when they are zero.
	ConnectIdle time.Duration
	ConnectMax  time.Duration
	MaxConnects int
	// Now is the clock of the events route's rate limit; time.Now when nil.
	Now func() time.Time

	mu      sync.Mutex
	tenants map[string]*tenantSocket // by project ID
	adopted map[string]*os.File      // passed-back sockets by fd store name
}

type tenantSocket struct {
	ln   *net.UnixListener
	hs   *http.Server
	path string
	done chan struct{}
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) socketRoot() string {
	if s.SocketRoot == "" {
		return DefaultSocketRoot
	}
	return s.SocketRoot
}

func (s *Server) readyTimeout() time.Duration {
	if s.ReadyTimeout <= 0 {
		return DefaultReadyTimeout
	}
	return s.ReadyTimeout
}

func (s *Server) connectIdle() time.Duration {
	if s.ConnectIdle <= 0 {
		return DefaultConnectIdle
	}
	return s.ConnectIdle
}

func (s *Server) connectMax() time.Duration {
	if s.ConnectMax <= 0 {
		return DefaultConnectMax
	}
	return s.ConnectMax
}

func (s *Server) maxConnects() int {
	if s.MaxConnects <= 0 {
		return DefaultMaxConnects
	}
	return s.MaxConnects
}

func (s *Server) maxExecs() int {
	if s.MaxExecs <= 0 {
		return DefaultMaxExecs
	}
	return s.MaxExecs
}

// Adopt takes the tenant sockets the service manager passed back from its
// fd store, keyed by name. Open claims them; Discard closes and forgets
// the ones no control room claimed.
func (s *Server) Adopt(files map[string]*os.File) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adopted == nil {
		s.adopted = map[string]*os.File{}
	}
	for name, f := range files {
		s.adopted[name] = f
	}
}

// Discard closes the adopted sockets that no Open claimed and removes them
// from the fd store: their control room is gone.
func (s *Server) Discard() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, f := range s.adopted {
		f.Close()
		if s.FDStore != nil {
			if err := s.FDStore.Remove(name); err != nil {
				s.logf("tenant: remove %s from the fd store: %v", name, err)
			}
		}
		s.logf("tenant: dropped stale socket %s", name)
	}
	s.adopted = nil
}

// Open serves the tenant socket of a control room. It reuses the socket
// the fd store kept, so a control room that bind-mounted it keeps working
// across restarts; otherwise it creates the socket in the directory
// wsm-helper made. Open implements sandbox.TenantSockets.
func (s *Server) Open(ctx context.Context, p db.Project, cr db.ControlRoom) error {
	if cr.ProjectID != p.ID {
		return fmt.Errorf("tenant %s: control room belongs to project %s", p.Slug, cr.ProjectID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tenants == nil {
		s.tenants = map[string]*tenantSocket{}
	}
	if _, ok := s.tenants[p.ID]; ok {
		return fmt.Errorf("tenant %s: socket already open", p.Slug)
	}
	dir := SocketDir(s.socketRoot(), p.LinuxUID)
	path := filepath.Join(dir, SocketName)
	ln, reused, err := s.listener(p, cr, dir, path)
	if err != nil {
		return fmt.Errorf("tenant %s: %w", p.Slug, err)
	}
	h := &handler{s: s, projectID: p.ID, crUID: uint32(cr.LinuxUID)}
	hs := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ConnContext:       withPeer,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	ts := &tenantSocket{ln: ln, hs: hs, path: path, done: make(chan struct{})}
	s.tenants[p.ID] = ts
	go func() {
		defer close(ts.done)
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logf("tenant %s: serve: %v", p.Slug, err)
		}
	}()
	how := "created"
	if reused {
		how = "kept from the fd store"
	}
	s.logf("tenant %s: socket %s %s for control room uid %d", p.Slug, path, how, cr.LinuxUID)
	return nil
}

// listener returns the adopted socket for p, or a new one. The caller
// holds s.mu.
func (s *Server) listener(p db.Project, cr db.ControlRoom, dir, path string) (*net.UnixListener, bool, error) {
	name := FDName(p.ID)
	if f, ok := s.adopted[name]; ok {
		delete(s.adopted, name)
		ln, err := adoptListener(f, path)
		f.Close()
		if err == nil {
			return ln, true, nil
		}
		s.logf("tenant %s: kept socket unusable (%v); creating a new one", p.Slug, err)
		if s.FDStore != nil {
			if err := s.FDStore.Remove(name); err != nil {
				s.logf("tenant %s: remove %s from the fd store: %v", p.Slug, name, err)
			}
		}
	}
	if err := checkSocketDir(dir, cr.LinuxUID); err != nil {
		return nil, false, err
	}
	ln, err := listenSocket(path)
	if err != nil {
		return nil, false, err
	}
	if s.FDStore != nil {
		f, err := ln.File()
		if err == nil {
			err = s.FDStore.Store(name, f)
			f.Close()
		}
		if err != nil {
			// The socket works; it just will not survive a restart.
			s.logf("tenant %s: keep socket in the fd store: %v", p.Slug, err)
		}
	}
	return ln, false, nil
}

// adoptListener turns a passed-back file into a listener and checks that it
// is still bound to path and that path still exists.
func adoptListener(f *os.File, path string) (*net.UnixListener, error) {
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	ln, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, errors.New("not a unix socket")
	}
	ln.SetUnlinkOnClose(false)
	if got := ln.Addr().String(); got != path {
		ln.Close()
		return nil, fmt.Errorf("bound to %q, want %q", got, path)
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		ln.Close()
		return nil, fmt.Errorf("%s is gone", path)
	}
	return ln, nil
}

// checkSocketDir checks the directory wsm-helper made: a real directory,
// owned by this process's user, with the control room's private group
// (GID = its UID) and mode 0750, in a parent nobody else can write to.
func checkSocketDir(dir string, crUID int) error {
	parent := filepath.Dir(dir)
	pfi, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("socket root: %w", err)
	}
	pst, ok := pfi.Sys().(*syscall.Stat_t)
	if !ok || !pfi.IsDir() || pfi.Mode().Perm()&0o022 != 0 || (pst.Uid != 0 && int(pst.Uid) != os.Getuid()) {
		return fmt.Errorf("socket root %s must be a directory of root or this user that only its owner can write", parent)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("socket dir: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return fmt.Errorf("socket dir %s is not a directory", dir)
	}
	if int(st.Uid) != os.Getuid() || fi.Mode().Perm() != 0o750 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("socket dir %s must be owned by uid %d with mode 0750", dir, os.Getuid())
	}
	if int(st.Gid) != crUID {
		return fmt.Errorf("socket dir %s must have group %d, the control room's", dir, crUID)
	}
	return nil
}

// listenSocket removes a stale socket at path and listens there. The file
// is 0666: the directory keeps others out, and the server checks the peer.
func listenSocket(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// The file must outlive this process: the fd store keeps the socket.
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	return ln, nil
}

// Close stops serving a project's tenant socket, removes it from the fd
// store and deletes the file. A project without an open socket is not an
// error. Close implements sandbox.TenantSockets.
func (s *Server) Close(projectID string) error {
	s.mu.Lock()
	ts, ok := s.tenants[projectID]
	delete(s.tenants, projectID)
	if f, ok := s.adopted[FDName(projectID)]; ok {
		f.Close()
		delete(s.adopted, FDName(projectID))
	}
	s.mu.Unlock()
	var errs []error
	if s.FDStore != nil {
		if err := s.FDStore.Remove(FDName(projectID)); err != nil {
			errs = append(errs, fmt.Errorf("fd store: %w", err))
		}
	}
	if !ok {
		return errors.Join(errs...)
	}
	if err := ts.hs.Close(); err != nil {
		errs = append(errs, err)
	}
	<-ts.done
	if err := os.Remove(ts.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	s.logf("tenant: socket %s closed", ts.path)
	return errors.Join(errs...)
}

// Shutdown stops serving every socket but leaves the files and the fd
// store alone, so the sockets survive a restart.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	tenants := s.tenants
	s.tenants = nil
	s.mu.Unlock()
	var errs []error
	for _, ts := range tenants {
		if err := ts.hs.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Status reports whether a project's tenant socket is open, and its path.
func (s *Server) Status(projectID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.tenants[projectID]
	if !ok {
		return "", false
	}
	return ts.path, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
