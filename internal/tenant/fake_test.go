package tenant

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/sandbox"
)

// fakeStream plays a Podman exec session: the test writes multiplexed
// output and ends the process; the session writes stdin.
type fakeStream struct {
	out  *io.PipeReader
	outW *io.PipeWriter

	mu          sync.Mutex
	stdin       strings.Builder
	closedWrite bool
	code        int
}

func newFakeStream() *fakeStream {
	r, w := io.Pipe()
	return &fakeStream{out: r, outW: w}
}

func (s *fakeStream) Demux(fn func(stream int, p []byte) error) error {
	return podman.DemuxFunc(s.out, fn)
}

func (s *fakeStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stdin.Write(p)
}

func (s *fakeStream) CloseWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closedWrite = true
	return nil
}

func (s *fakeStream) Close() error { return s.out.Close() }

func (s *fakeStream) Wait(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code, nil
}

func (s *fakeStream) emit(stream byte, data string) {
	var hdr [8]byte
	hdr[0] = stream
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(data)))
	_, _ = s.outW.Write(append(hdr[:], data...))
}

func (s *fakeStream) end(code int) {
	s.mu.Lock()
	s.code = code
	s.mu.Unlock()
	_ = s.outW.Close()
}

// fakeExecer starts fakeStreams and answers wsm-fs ready and stop.
type fakeExecer struct {
	mu        sync.Mutex
	streams   []*fakeStream // handed out in order; nil entries start a fresh one
	next      int
	cfgs      []podman.ExecConfig
	runs      [][]string
	onStop    func()
	notReady  bool
	startErr  error
	closed    int
	container string
}

func (f *fakeExecer) Start(_ context.Context, container string, cfg podman.ExecConfig) (Stream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return nil, f.startErr
	}
	f.cfgs = append(f.cfgs, cfg)
	f.container = container
	var s *fakeStream
	if f.next < len(f.streams) && f.streams[f.next] != nil {
		s = f.streams[f.next]
	} else {
		s = newFakeStream()
		f.streams = append(f.streams[:f.next], s)
	}
	f.next++
	return s, nil
}

func (f *fakeExecer) Run(_ context.Context, _ string, cmd []string) (int, string, error) {
	f.mu.Lock()
	f.runs = append(f.runs, cmd)
	stop, notReady := f.onStop, f.notReady
	f.mu.Unlock()
	if len(cmd) > 1 && cmd[1] == fsproto.OpReady {
		if notReady {
			return 1, "", nil
		}
		return 0, "ok\n", nil
	}
	if stop != nil {
		stop()
	}
	return 0, "term\n", nil
}

func (f *fakeExecer) Close() {
	f.mu.Lock()
	f.closed++
	f.mu.Unlock()
}

func (f *fakeExecer) stopRuns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.runs {
		if len(c) > 1 && c[1] == fsproto.OpStop {
			n++
		}
	}
	return n
}

func (f *fakeExecer) lastCfg() podman.ExecConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cfgs) == 0 {
		return podman.ExecConfig{}
	}
	return f.cfgs[len(f.cfgs)-1]
}

// fakeBackend keeps one project's sandboxes in memory.
type fakeBackend struct {
	mu         sync.Mutex
	project    db.Project
	cr         db.ControlRoom
	secrets    []string
	secretsErr error
	sandboxes  []db.Sandbox
	ex         *fakeExecer
	noHelper   bool
	createErr  error
	startErr   error
	calls      []string
	nextID     int
}

func newFakeBackend() *fakeBackend {
	p := db.Project{ID: "projectaaaaa", Slug: "app", LinuxUID: 50000, LinuxUser: "wsm-p-50000",
		ImageSource: db.ImageSourceRegistry, ImageRef: "localhost/app:1",
		CPUMillis: 2000, MemBytes: 1 << 30, PidsLimit: 512, MaxSandboxes: 3}
	return &fakeBackend{
		project: p,
		cr:      db.ControlRoom{ProjectID: p.ID, LinuxUID: 60600, LinuxUser: "wsm-cr-60600", EnvDeny: []string{"GH_TOKEN"}},
		ex:      &fakeExecer{},
	}
}

func (b *fakeBackend) Project(_ context.Context, id string) (db.Project, error) {
	if id != b.project.ID {
		return db.Project{}, db.ErrNotFound
	}
	return b.project, nil
}

func (b *fakeBackend) ControlRoom(_ context.Context, id string) (db.ControlRoom, error) {
	if id != b.cr.ProjectID {
		return db.ControlRoom{}, db.ErrNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cr, nil
}

func (b *fakeBackend) SecretValues(_ context.Context, id string) ([]string, error) {
	if id != b.cr.ProjectID {
		return nil, db.ErrNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.secrets, b.secretsErr
}

func (b *fakeBackend) Sandboxes(_ context.Context, projectID string) ([]db.Sandbox, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []db.Sandbox
	for _, sb := range b.sandboxes {
		if sb.ProjectID == projectID {
			out = append(out, sb)
		}
	}
	return out, nil
}

// add stores a sandbox as some other component made it.
func (b *fakeBackend) add(sb db.Sandbox) db.Sandbox {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	if sb.ID == "" {
		sb.ID = fmt.Sprintf("sbid%08d", b.nextID)
	}
	if sb.ProjectID == "" {
		sb.ProjectID = b.project.ID
	}
	if sb.Status == "" {
		sb.Status = db.StatusRunning
	}
	sb.CreatedAt = time.Date(2026, 11, 27, 0, 0, b.nextID, 0, time.UTC)
	b.sandboxes = append(b.sandboxes, sb)
	return sb
}

func (b *fakeBackend) Create(_ context.Context, p db.Project, spec sandbox.SandboxSpec) (db.Sandbox, error) {
	b.mu.Lock()
	b.calls = append(b.calls, "create "+spec.Slug)
	err := b.createErr
	b.mu.Unlock()
	if err != nil {
		return db.Sandbox{}, err
	}
	return b.add(db.Sandbox{ProjectID: p.ID, Slug: spec.Slug, Status: db.StatusCreated, Origin: spec.Origin,
		CPUMillis: spec.CPUMillis, MemBytes: spec.MemBytes, PidsLimit: spec.PidsLimit}), nil
}

func (b *fakeBackend) setStatus(id, status string) error {
	for i := range b.sandboxes {
		if b.sandboxes[i].ID == id {
			b.sandboxes[i].Status = status
			return nil
		}
	}
	return db.ErrNotFound
}

func (b *fakeBackend) Start(_ context.Context, _ db.Project, sb db.Sandbox) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "start "+sb.Slug)
	if b.startErr != nil {
		return b.startErr
	}
	return b.setStatus(sb.ID, db.StatusRunning)
}

func (b *fakeBackend) Stop(_ context.Context, _ db.Project, sb db.Sandbox) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "stop "+sb.Slug)
	return b.setStatus(sb.ID, db.StatusStopped)
}

func (b *fakeBackend) Delete(_ context.Context, _ db.Project, sb db.Sandbox) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "delete "+sb.Slug)
	i := slices.IndexFunc(b.sandboxes, func(s db.Sandbox) bool { return s.ID == sb.ID })
	if i < 0 {
		return db.ErrNotFound
	}
	b.sandboxes = slices.Delete(b.sandboxes, i, i+1)
	return nil
}

func (b *fakeBackend) Execer(db.Project) (Execer, error) {
	if b.noHelper {
		return nil, ErrNoHelper
	}
	return b.ex, nil
}

func (b *fakeBackend) callList() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.calls)
}

// memAudit keeps events in memory and can fail on demand.
type memAudit struct {
	mu     sync.Mutex
	events []audit.Event
	fail   bool
}

func (a *memAudit) Append(_ context.Context, e audit.Event) (audit.Record, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return audit.Record{}, errors.New("disk full")
	}
	a.events = append(a.events, e)
	return audit.Record{Seq: int64(len(a.events))}, nil
}

func (a *memAudit) list() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.events)
}

// argsOf decodes an event's args.
func argsOf(e audit.Event) auditArgs {
	var a auditArgs
	_ = json.Unmarshal(e.Args, &a)
	return a
}
