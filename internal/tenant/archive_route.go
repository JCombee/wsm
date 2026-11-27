package tenant

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/sandbox"
)

// The archive route hands a control room a directory of one of its
// sandboxes as a tar stream that wsm checked and wrote out again (ADR 0027,
// CLAUDE.md invariant 8). wsm runs tar in the sandbox under wsm-fs exec,
// as the sandbox user, and pipes its output through CopyArchive into the
// response. The last 1024 bytes, the end marker of the canonical archive,
// leave only once the archive passed, tar exited with 0 and the end line
// is in the audit. A failure after the first bytes breaks the connection,
// so a client never takes a refused or failed archive for a whole one.

// ArchiveSpec is the body of POST /v1/tenant/sandboxes/{id}/archive.
type ArchiveSpec struct {
	// Path is the directory to archive: absolute and clean.
	Path string `json:"path"`
	// Exclude holds tar exclude patterns, matched anywhere in the tree;
	// with ExcludeExact, exact paths relative to Path instead.
	Exclude      []string `json:"exclude,omitempty"`
	ExcludeExact bool     `json:"exclude_exact,omitempty"`
	// FollowSymlinks archives what symlinks point to instead of the links.
	FollowSymlinks bool `json:"follow_symlinks,omitempty"`
	TimeoutSeconds int  `json:"timeout_seconds"`
}

// Limits of an archive spec.
const (
	MaxExcludes        = 64
	MaxExcludeBytes    = 64 << 10
	maxExclude         = 4096
	maxArchiveSpecBody = 1 << 20
	// holdBack is what the response keeps back until the end: the end
	// marker of the canonical archive.
	holdBack = 1024
	// holdStart is what the response gathers before it begins, so a
	// smaller archive that fails still gets a plain HTTP error.
	holdStart = 64 << 10
)

// ReasonRefused is the end reason of an archive that broke the rules.
const ReasonRefused = "refused"

// errReaderGone stops the pipe from tar once CopyArchive gave up.
var errReaderGone = errors.New("archive reader stopped")

// Validate checks the spec.
func (s *ArchiveSpec) Validate() error {
	if s.Path == "" || len(s.Path) > maxWorkdir || !path.IsAbs(s.Path) || path.Clean(s.Path) != s.Path ||
		strings.IndexByte(s.Path, 0) >= 0 {
		return errors.New("path must be a clean absolute path")
	}
	if len(s.Exclude) > MaxExcludes {
		return fmt.Errorf("exclude has more than %d entries", MaxExcludes)
	}
	total := 0
	for _, e := range s.Exclude {
		if e == "" || len(e) > maxExclude || strings.ContainsAny(e, "\x00\n") {
			return fmt.Errorf("an exclude entry must be 1 to %d bytes, without NUL or newline", maxExclude)
		}
		if s.ExcludeExact && (path.IsAbs(e) || path.Clean(e) != e || e == "." || e == ".." || strings.HasPrefix(e, "../")) {
			return errors.New("an exact exclude must be a clean relative path")
		}
		total += len(e)
	}
	if total > MaxExcludeBytes {
		return fmt.Errorf("exclude is larger than %d bytes", MaxExcludeBytes)
	}
	if s.TimeoutSeconds < 1 || s.TimeoutSeconds > fsproto.MaxExecTimeout {
		return fmt.Errorf("timeout_seconds must be 1 to %d", fsproto.MaxExecTimeout)
	}
	return nil
}

// carriesSecret reports whether the path or an exclude holds one of the
// control room's own secrets (ADR 0024).
func (s *ArchiveSpec) carriesSecret(secrets []string) bool {
	if holdsSecret(s.Path, secrets) {
		return true
	}
	for _, e := range s.Exclude {
		if holdsSecret(e, secrets) {
			return true
		}
	}
	return false
}

// tarArgv is the command wsm-fs runs in the sandbox. Every exclude is one
// argument after "--exclude=", so it never becomes an option of its own.
// Hard links are archived as files: CopyArchive takes no hard links.
func (s *ArchiveSpec) tarArgv() []string {
	argv := []string{"tar", "-c", "--format=pax", "--hard-dereference", "-f", "-", "-C", s.Path}
	if s.ExcludeExact {
		argv = append(argv, "--anchored", "--no-wildcards")
	}
	for _, e := range s.Exclude {
		if s.ExcludeExact {
			e = "./" + e
		}
		argv = append(argv, "--exclude="+e)
	}
	if s.FollowSymlinks {
		argv = append(argv, "-h")
	}
	return append(argv, ".")
}

// archiveAudit is what the audit keeps of an archive request: the path and
// counts, never an exclude or a byte of the archive.
type archiveAudit struct {
	Path           string `json:"path,omitempty"`
	Excludes       int    `json:"excludes"`
	ExcludeExact   bool   `json:"exclude_exact,omitempty"`
	FollowSymlinks bool   `json:"follow_symlinks,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`

	// The end line adds how it went.
	ExitCode   *int   `json:"exit_code,omitempty"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Files      int    `json:"files,omitempty"`
	Dirs       int    `json:"dirs,omitempty"`
	Symlinks   int    `json:"symlinks,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`      // file content
	BytesOut   int64  `json:"bytes_out,omitempty"`  // tar's output
	BytesErr   int64  `json:"bytes_err,omitempty"`  // tar's stderr
	BytesSent  int64  `json:"bytes_sent,omitempty"` // the canonical archive sent
	DurationMS int64  `json:"duration_ms,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

func (s *ArchiveSpec) auditInfo() *archiveAudit {
	return &archiveAudit{Path: s.Path, Excludes: len(s.Exclude), ExcludeExact: s.ExcludeExact,
		FollowSymlinks: s.FollowSymlinks, TimeoutSeconds: s.TimeoutSeconds}
}

func (s *Server) archiveLimits() ArchiveLimits {
	if s.ArchiveLimits.MaxBytes <= 0 || s.ArchiveLimits.MaxEntries <= 0 {
		return DefaultArchiveLimits
	}
	return s.ArchiveLimits
}

// archive checks an archive request, audits it and streams the archive.
// Every refusal before the stream is a plain HTTP error.
func (h *handler) archive(rc *reqCtx, id string) {
	r := rc.r
	var spec ArchiveSpec
	if err := decodeStrict(r.Body, maxArchiveSpecBody, &spec); err != nil {
		rc.deny(http.StatusBadRequest, "invalid archive spec: "+err.Error())
		return
	}
	if err := spec.Validate(); err != nil {
		rc.deny(http.StatusBadRequest, "invalid archive spec: "+err.Error())
		return
	}
	ctx := r.Context()
	secrets, err := h.s.Backend.SecretValues(ctx, h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "control room unavailable")
		return
	}
	// A refused spec leaves only counts in the audit: its path or an
	// exclude may be the secret.
	if spec.carriesSecret(secrets) {
		rc.args.Archive = &archiveAudit{Excludes: len(spec.Exclude), TimeoutSeconds: spec.TimeoutSeconds}
		rc.deny(http.StatusForbidden, "the archive request carries a secret of the control room")
		return
	}
	rc.args.Archive = spec.auditInfo()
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
	if sb.Status != db.StatusRunning {
		rc.deny(http.StatusConflict, "sandbox is not running")
		return
	}
	ex, err := h.s.Backend.Execer(p)
	if err != nil {
		if errors.Is(err, ErrNoHelper) {
			rc.fail(http.StatusServiceUnavailable, "archive unavailable: sandboxes have no wsm-fs")
		} else {
			rc.fail(http.StatusBadGateway, "archive unavailable")
		}
		return
	}
	defer ex.Close()
	token, err := randomHex(8)
	if err != nil {
		rc.fail(http.StatusInternalServerError, "no randomness")
		return
	}
	// An archive is an exec, and counts against the same limit.
	if n := h.execs.Add(1); int(n) > h.s.maxExecs() {
		h.execs.Add(-1)
		rc.deny(http.StatusTooManyRequests, "too many concurrent execs")
		return
	}
	defer h.execs.Add(-1)
	if !rc.allow() {
		return
	}

	rc.w.Header().Set("Content-Type", "application/x-tar")
	rc.w.Header().Set("X-Content-Type-Options", "nosniff")
	hb := &holdback{w: rc.w}
	res := h.runArchive(rc, ex, sandbox.WorkContainer(sb.ID), spec, fsproto.PIDFile(token), hb)

	end := *rc.args.Archive
	end.ExitCode, end.TimedOut = res.exitCode, res.timedOut
	end.Files, end.Dirs, end.Symlinks, end.Bytes = res.stats.Files, res.stats.Dirs, res.stats.Symlinks, res.stats.Bytes
	end.BytesOut, end.BytesErr = res.bytesOut, res.bytesErr
	end.DurationMS = res.duration.Milliseconds()
	end.Reason = res.reason
	result := audit.ResultError
	switch {
	case res.ok:
		result = audit.ResultOK
		end.BytesSent = hb.sent + int64(len(hb.buf))
	case res.reason == ReasonRefused:
		result = audit.ResultDenied
		end.BytesSent = hb.sent
	default:
		end.BytesSent = hb.sent
	}
	rc.args.Archive = &end
	recErr := rc.record("tenant.archive.end", result, res.reason)
	if res.ok && recErr == nil {
		if err := hb.release(); err != nil {
			h.s.logf("tenant %s: sandbox %s: archive: send the end: %v", h.projectID, id, err)
		}
		return
	}
	if res.ok {
		// The archive is whole only once its end line is in the audit.
		res.status, res.message = http.StatusServiceUnavailable, "audit unavailable"
	}
	if hb.wrote || res.status == 0 {
		// Part of the archive is out, or the client is gone: break the
		// stream, so it ends without an end marker.
		panic(http.ErrAbortHandler)
	}
	writeJSON(rc.w, res.status, Error{clipReason(res.message)})
}

// archiveResult is how one archive went. status and message are the
// answer to a client that has not received a byte yet; status 0 means the
// client is gone.
type archiveResult struct {
	ok                 bool
	reason             string
	status             int
	message            string
	exitCode           *int
	timedOut           bool
	stats              ArchiveStats
	bytesOut, bytesErr int64
	duration           time.Duration
}

// runArchive runs tar in the sandbox and copies its checked output into
// hb. It kills tar through wsm-fs stop when the archive is refused, the
// client goes away or the deadline passes without wsm-fs ending it.
func (h *handler) runArchive(rc *reqCtx, ex Execer, container string, spec ArchiveSpec, pidFile string, hb *holdback) archiveResult {
	start := time.Now()
	logf := func(format string, a ...any) {
		h.s.logf("tenant %s: sandbox %s: archive: "+format, append([]any{h.projectID, rc.args.Sandbox}, a...)...)
	}
	cfg := podman.ExecConfig{
		AttachStdout: true, AttachStderr: true,
		Cmd:        fsproto.ExecArgv(pidFile, spec.TimeoutSeconds, spec.tarArgv()),
		WorkingDir: "/",
		User:       execUser,
	}
	sctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	stream, err := ex.Start(sctx, container, cfg)
	cancel()
	if err != nil {
		logf("start: %v", err)
		return archiveResult{reason: ReasonError, status: http.StatusBadGateway, message: "archive failed to start",
			duration: time.Since(start)}
	}
	defer stream.Close()

	var (
		killOnce sync.Once
		killMu   sync.Mutex
		killedBy string
		killDone = make(chan struct{})
	)
	kill := func(why string) {
		killOnce.Do(func() {
			killMu.Lock()
			killedBy = why
			killMu.Unlock()
			go func() {
				defer close(killDone)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				code, out, err := ex.Run(ctx, container, fsproto.StopArgv(pidFile, stopGrace))
				out = strings.TrimSpace(out)
				if len(out) > 16 {
					out = out[:16]
				}
				logf("stop reason=%s result=%q code=%d err=%v", why, out, code, err)
			}()
			// Close the stream if the process outlives the stop.
			time.AfterFunc(killWait, func() { stream.Close() })
		})
	}
	guard := time.AfterFunc(time.Duration(spec.TimeoutSeconds)*time.Second+guardSlack, func() { kill(ReasonGuard) })
	defer guard.Stop()
	stopWatch := context.AfterFunc(rc.r.Context(), func() { kill(ReasonCancel) })
	defer stopWatch()

	pr, pw := io.Pipe()
	errTail := &lastBytes{max: maxReason}
	var bytesOut, bytesErr int64
	var ended atomic.Bool
	demuxed := make(chan error, 1)
	go func() {
		derr := stream.Demux(func(which int, p []byte) error {
			if which == podman.StreamStderr {
				bytesErr += int64(len(p))
				errTail.write(p)
				return nil
			}
			bytesOut += int64(len(p))
			// Once the reader gave up this fails at once; drain until the
			// process is gone.
			_, _ = pw.Write(p)
			return nil
		})
		ended.Store(true)
		pw.CloseWithError(derr)
		demuxed <- derr
	}()

	st, cerr := CopyArchive(hb, pr, h.s.archiveLimits())
	if cerr != nil {
		pr.CloseWithError(errReaderGone)
		if !ended.Load() {
			if hb.err != nil {
				kill(ReasonCancel)
			} else {
				kill(ReasonRefused)
			}
		}
	}
	derr := <-demuxed
	wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
	code, werr := stream.Wait(wctx)
	wcancel()
	// From here on nothing else stops tar.
	guard.Stop()
	stopWatch()

	res := archiveResult{stats: st, bytesOut: bytesOut, bytesErr: bytesErr, duration: time.Since(start)}
	if werr == nil {
		res.exitCode = &code
	}
	res.timedOut = werr == nil && code == fsproto.ExitTimeout &&
		res.duration >= time.Duration(spec.TimeoutSeconds)*time.Second
	killMu.Lock()
	res.reason = killedBy
	killMu.Unlock()
	if res.reason == "" {
		switch {
		case res.timedOut:
			res.reason = ReasonTimeout
		case derr != nil || werr != nil:
			res.reason = ReasonError
			logf("stream: demux=%v wait=%v", derr, werr)
		case cerr != nil && hb.err != nil:
			res.reason = ReasonCancel
		case code != 0:
			res.reason = ReasonExit
		case cerr != nil:
			res.reason = ReasonRefused
		default:
			res.reason, res.ok = ReasonExit, true
		}
	}
	switch {
	case res.ok:
	case res.reason == ReasonCancel:
		// Nobody to answer.
	case res.reason == ReasonRefused:
		logf("refused: %q", cerr.Error())
		res.status, res.message = http.StatusUnprocessableEntity, cerr.Error()
	case res.reason == ReasonTimeout || res.reason == ReasonGuard:
		res.status, res.message = http.StatusGatewayTimeout, "archive timed out"
	case res.reason == ReasonExit && code == fsproto.ExitNotFound:
		res.status, res.message = http.StatusBadGateway, "tar is not installed in the sandbox"
	case res.reason == ReasonExit:
		tail := strings.TrimSpace(string(errTail.b))
		logf("tar exited with code %d, stderr %d bytes: %q", code, bytesErr, tail)
		res.status, res.message = http.StatusBadGateway, fmt.Sprintf("tar exited with code %d: %s", code, tail)
	default:
		res.status, res.message = http.StatusBadGateway, "archive failed"
	}
	killMu.Lock()
	killed := killedBy != ""
	killMu.Unlock()
	if killed {
		select {
		case <-killDone:
		case <-time.After(35 * time.Second):
		}
	}
	return res
}

// holdback passes writes on to w but keeps the last holdBack bytes back
// until release, and writes nothing before it holds holdStart bytes.
type holdback struct {
	w     io.Writer
	buf   []byte
	sent  int64
	wrote bool  // whether w got a write: the response has begun
	err   error // the first error from w: the client is gone
}

func (h *holdback) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	h.buf = append(h.buf, p...)
	if !h.wrote && len(h.buf) <= holdStart {
		return len(p), nil
	}
	if over := len(h.buf) - holdBack; over > 0 {
		h.wrote = true
		n, err := h.w.Write(h.buf[:over])
		h.sent += int64(n)
		if err != nil {
			h.err = err
			return 0, err
		}
		h.buf = h.buf[:copy(h.buf, h.buf[over:])]
	}
	return len(p), nil
}

// release writes what was held back.
func (h *holdback) release() error {
	if h.err != nil {
		return h.err
	}
	h.wrote = true
	n, err := h.w.Write(h.buf)
	h.sent += int64(n)
	h.buf = nil
	return err
}

// lastBytes keeps the last max bytes written to it.
type lastBytes struct {
	max int
	b   []byte
}

func (l *lastBytes) write(p []byte) {
	l.b = append(l.b, p...)
	if over := len(l.b) - l.max; over > 0 {
		l.b = l.b[:copy(l.b, l.b[over:])]
	}
}
