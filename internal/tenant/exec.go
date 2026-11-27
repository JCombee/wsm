package tenant

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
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

// Timing of an exec session.
const (
	// stopGrace is how long a stopped exec gets between TERM and KILL.
	stopGrace = 5
	// guardSlack is how long after its own deadline the server stops an
	// exec whose wsm-fs did not end it.
	guardSlack = 20 * time.Second
	// killWait is how long the stream may stay open after a stop.
	killWait = 15 * time.Second
	// startTimeout bounds creating and starting the exec in Podman.
	startTimeout = 30 * time.Second
)

// execUser is the user every tenant exec runs as: the sandbox user, never
// root and never privileged (CLAUDE.md invariant 9).
var execUser = strconv.Itoa(sandbox.ContainerUID) + ":" + strconv.Itoa(sandbox.ContainerGID)

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// exec checks an exec request, audits it and then serves the stream on the
// hijacked connection. Every refusal comes before the upgrade, as a plain
// HTTP error.
func (h *handler) exec(rc *reqCtx, id string) {
	r := rc.r
	if !headerHasToken(r.Header, "Connection", "upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), Protocol) {
		rc.deny(http.StatusBadRequest, "exec needs Connection: Upgrade and Upgrade: "+Protocol)
		return
	}
	var spec ExecSpec
	if err := decodeStrict(r.Body, maxSpecBody, &spec); err != nil {
		rc.deny(http.StatusBadRequest, "invalid exec spec: "+err.Error())
		return
	}
	if err := spec.Validate(); err != nil {
		rc.deny(http.StatusBadRequest, "invalid exec spec: "+err.Error())
		return
	}
	ctx := r.Context()
	cr, err := h.s.Backend.ControlRoom(ctx, h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "control room unavailable")
		return
	}
	secrets, err := h.s.Backend.SecretValues(ctx, h.projectID)
	if err != nil {
		rc.fail(http.StatusBadGateway, "control room unavailable")
		return
	}
	// The ceiling's env_deny and the control room's own secrets apply
	// before anything else sees the spec, the audit included (ADR 0024).
	// A refused spec leaves only counts in the audit: its argv[0] or an
	// environment name may be the secret.
	if spec.secretOutsideEnv(secrets) {
		rc.args.Exec = &execAudit{Argc: len(spec.Argv), TimeoutSeconds: spec.TimeoutSeconds, Stdin: spec.Stdin}
		rc.deny(http.StatusForbidden, "the exec carries a secret of the control room outside an environment value")
		return
	}
	dropped := spec.dropEnv(cr.EnvDeny)
	dropped = append(dropped, spec.dropSecretEnv(secrets)...)
	slices.Sort(dropped)
	rc.args.Exec = spec.auditInfo()
	rc.args.Exec.EnvDropped = dropped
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
			rc.fail(http.StatusServiceUnavailable, "exec unavailable: sandboxes have no wsm-fs")
		} else {
			rc.fail(http.StatusBadGateway, "exec unavailable")
		}
		return
	}
	defer ex.Close()
	token, err := randomHex(8)
	if err != nil {
		rc.fail(http.StatusInternalServerError, "no randomness")
		return
	}
	if n := h.execs.Add(1); int(n) > h.s.maxExecs() {
		h.execs.Add(-1)
		rc.deny(http.StatusTooManyRequests, "too many concurrent execs")
		return
	}
	defer h.execs.Add(-1)
	hj, ok := rc.w.(http.Hijacker)
	if !ok {
		rc.fail(http.StatusInternalServerError, "connection cannot be upgraded")
		return
	}
	if !rc.allow() {
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		h.s.logf("tenant %s: sandbox %s: hijack: %v", h.projectID, id, err)
		return
	}
	conn.SetDeadline(time.Time{})
	var res sessionResult
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " +
		Protocol + "\r\n\r\n"); err != nil || brw.Flush() != nil {
		conn.Close()
		res.Reason = ReasonError
	} else {
		ss := &session{
			logf: func(format string, a ...any) {
				h.s.logf("tenant %s: sandbox %s: "+format, append([]any{h.projectID, id}, a...)...)
			},
			conn: conn, br: brw.Reader, fw: &frameWriter{w: conn},
			ex: ex, container: sandbox.WorkContainer(sb.ID), spec: spec,
			pidFile: fsproto.PIDFile(token), killDone: make(chan struct{}),
		}
		res = ss.run()
	}

	// The end line: how the exec ended, still without argv[1:] or values.
	end := *rc.args.Exec
	end.ExitCode, end.TimedOut, end.Stopped = res.ExitCode, res.TimedOut, res.Stopped
	end.DurationMS = res.Duration.Milliseconds()
	end.BytesIn, end.BytesOut, end.BytesErr = res.BytesIn, res.BytesOut, res.BytesErr
	end.Reason = res.Reason
	rc.args.Exec = &end
	result := audit.ResultOK
	if res.Reason == ReasonError {
		result = audit.ResultError
	}
	_ = rc.record("tenant.exec.end", result, res.Reason)
}

type sessionResult struct {
	ExitCode                    *int
	TimedOut, Stopped           bool
	Reason                      string
	Duration                    time.Duration
	BytesIn, BytesOut, BytesErr int64
}

// session is one exec stream between a client and a sandbox process.
type session struct {
	logf      func(format string, args ...any)
	conn      net.Conn
	br        *bufio.Reader
	fw        *frameWriter
	ex        Execer
	container string
	spec      ExecSpec
	pidFile   string

	killOnce sync.Once
	killed   atomic.Bool
	killDone chan struct{}
	mu       sync.Mutex
	reason   string
	done     atomic.Bool

	bytesIn, bytesOut, bytesErr atomic.Int64
}

func (ss *session) getReason() string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.reason
}

// kill stops the exec's process group in the sandbox through a second
// exec of wsm-fs stop. The first cause wins.
func (ss *session) kill(reason string) {
	ss.killOnce.Do(func() {
		ss.mu.Lock()
		ss.reason = reason
		ss.mu.Unlock()
		ss.killed.Store(true)
		go func() {
			defer close(ss.killDone)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			code, out, err := ss.ex.Run(ctx, ss.container, fsproto.StopArgv(ss.pidFile, stopGrace))
			out = strings.TrimSpace(out)
			if len(out) > 16 {
				out = out[:16]
			}
			ss.logf("stop reason=%s result=%q code=%d err=%v", reason, out, code, err)
		}()
	})
}

// closeLater closes the Podman stream if the process outlives a stop.
func (ss *session) closeLater(stream Stream) {
	time.AfterFunc(killWait, func() { stream.Close() })
}

// pumpIn copies the client's frames to the process.
func (ss *session) pumpIn(stream Stream) {
	eof := false
	for {
		typ, payload, err := ReadFrame(ss.br)
		if err != nil {
			if !ss.done.Load() {
				ss.kill(ReasonCancel)
				ss.closeLater(stream)
			}
			return
		}
		switch typ {
		case FrameStdin:
			if !ss.spec.Stdin || eof {
				ss.protocolError(stream, "stdin data without stdin or after its end")
				return
			}
			if _, err := stream.Write(payload); err == nil {
				ss.bytesIn.Add(int64(len(payload)))
			}
		case FrameStdinEOF:
			if !eof {
				eof = true
				_ = stream.CloseWrite()
			}
		case FrameStop:
			ss.kill(ReasonStop)
			ss.closeLater(stream)
		default:
			ss.protocolError(stream, "unknown frame type")
			return
		}
	}
}

func (ss *session) protocolError(stream Stream, msg string) {
	_ = ss.fw.write(FrameError, []byte(msg))
	ss.kill(ReasonProtocol)
	ss.closeLater(stream)
}

// run starts the process under wsm-fs exec and serves the stream until the
// process ends.
func (ss *session) run() sessionResult {
	start := time.Now()
	cfg := podman.ExecConfig{
		AttachStdin: ss.spec.Stdin, AttachStdout: true, AttachStderr: true,
		Cmd:        fsproto.ExecArgv(ss.pidFile, ss.spec.TimeoutSeconds, ss.spec.Argv),
		Env:        ss.spec.envList(),
		WorkingDir: ss.spec.Workdir,
		User:       execUser,
	}
	sctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	stream, err := ss.ex.Start(sctx, ss.container, cfg)
	cancel()
	if err != nil {
		ss.logf("exec start: %v", err)
		_ = ss.fw.write(FrameError, []byte("exec failed to start"))
		_ = ss.conn.Close()
		return sessionResult{Reason: ReasonError, Duration: time.Since(start)}
	}
	defer stream.Close()
	guard := time.AfterFunc(time.Duration(ss.spec.TimeoutSeconds)*time.Second+guardSlack, func() {
		ss.kill(ReasonGuard)
		ss.closeLater(stream)
	})
	defer guard.Stop()
	go ss.pumpIn(stream)

	clientGone, overLimit := false, false
	derr := stream.Demux(func(which int, p []byte) error {
		typ, counter, limit, name := FrameStdout, &ss.bytesOut, ss.spec.StdoutLimit, "stdout"
		if which == podman.StreamStderr {
			typ, counter, limit, name = FrameStderr, &ss.bytesErr, ss.spec.StderrLimit, "stderr"
		}
		if counter.Add(int64(len(p))) > limit && !overLimit {
			overLimit = true
			_ = ss.fw.write(FrameError, fmt.Appendf(nil, "%s exceeds the limit of %d bytes", name, limit))
			ss.kill(ReasonLimit)
			ss.closeLater(stream)
		}
		// After a limit or a lost client, drain until the process is gone.
		if overLimit || clientGone {
			return nil
		}
		if err := ss.fw.write(typ, p); err != nil {
			clientGone = true
			ss.kill(ReasonCancel)
			ss.closeLater(stream)
		}
		return nil
	})
	ss.done.Store(true)
	wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
	code, werr := stream.Wait(wctx)
	wcancel()

	res := sessionResult{Duration: time.Since(start), BytesIn: ss.bytesIn.Load(),
		BytesOut: ss.bytesOut.Load(), BytesErr: ss.bytesErr.Load()}
	if werr == nil {
		res.ExitCode = &code
	}
	res.Reason = ss.getReason()
	res.Stopped = res.Reason != ""
	res.TimedOut = werr == nil && code == fsproto.ExitTimeout &&
		res.Duration >= time.Duration(ss.spec.TimeoutSeconds)*time.Second
	if res.Reason == "" {
		switch {
		case res.TimedOut:
			res.Reason = ReasonTimeout
		case derr != nil || werr != nil:
			res.Reason = ReasonError
			ss.logf("exec stream: demux=%v wait=%v", derr, werr)
		default:
			res.Reason = ReasonExit
		}
	}
	info, _ := json.Marshal(ExitInfo{Code: res.ExitCode, TimedOut: res.TimedOut, Stopped: res.Stopped, Reason: res.Reason})
	_ = ss.fw.write(FrameExit, info)
	_ = ss.conn.Close()
	if ss.killed.Load() {
		select {
		case <-ss.killDone:
		case <-time.After(35 * time.Second):
		}
	}
	return res
}
