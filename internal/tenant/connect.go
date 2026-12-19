package tenant

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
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

// ConnectProtocol is the upgrade token of a connect stream (ADR 0035). After
// the 101 the connection carries raw bytes in both directions: no frames. The
// bytes go to, and come from, wsm-fs connect in the sandbox, which reaches
// only 127.0.0.1:43127 there. The route takes no argument that chooses a
// host, a port or a path.
const ConnectProtocol = "wsm-connect.v1"

// connectAudit is what the audit keeps of a connect stream: counts and a
// reason, never a byte of the stream.
type connectAudit struct {
	Reason     string `json:"reason,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	BytesIn    int64  `json:"bytes_in,omitempty"`  // client to sandbox
	BytesOut   int64  `json:"bytes_out,omitempty"` // sandbox to client
	BytesErr   int64  `json:"bytes_err,omitempty"`
}

// takeConn reserves one connect slot of a sandbox; it reports false at the
// limit.
func (h *handler) takeConn(sandboxID string) bool {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	if h.conns == nil {
		h.conns = make(map[string]int)
	}
	if h.conns[sandboxID] >= h.s.maxConnects() {
		return false
	}
	h.conns[sandboxID]++
	return true
}

func (h *handler) dropConn(sandboxID string) {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	if h.conns[sandboxID] <= 1 {
		delete(h.conns, sandboxID)
		return
	}
	h.conns[sandboxID]--
}

// connect checks a connect request, audits it and then pipes the hijacked
// connection to wsm-fs connect in the sandbox. Every refusal comes before
// the upgrade, as a plain HTTP error.
func (h *handler) connect(rc *reqCtx, id string) {
	r := rc.r
	if !headerHasToken(r.Header, "Connection", "upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), ConnectProtocol) {
		rc.deny(http.StatusBadRequest, "connect needs Connection: Upgrade and Upgrade: "+ConnectProtocol)
		return
	}
	// Nothing in the request chooses where the stream goes.
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		rc.deny(http.StatusBadRequest, "connect takes no body")
		return
	}
	ctx := r.Context()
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
			rc.fail(http.StatusServiceUnavailable, "connect unavailable: sandboxes have no wsm-fs")
		} else {
			rc.fail(http.StatusBadGateway, "connect unavailable")
		}
		return
	}
	defer ex.Close()
	token, err := randomHex(8)
	if err != nil {
		rc.fail(http.StatusInternalServerError, "no randomness")
		return
	}
	if !h.takeConn(sb.ID) {
		rc.deny(http.StatusTooManyRequests, "too many open connections to this sandbox")
		return
	}
	defer h.dropConn(sb.ID)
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

	cs := &connSession{
		logf: func(format string, a ...any) {
			h.s.logf("tenant %s: sandbox %s: "+format, append([]any{h.projectID, id}, a...)...)
		},
		ex: ex, container: sandbox.WorkContainer(sb.ID), pidFile: fsproto.PIDFile(token),
		idle: h.s.connectIdle(), maxAge: h.s.connectMax(), killDone: make(chan struct{}),
	}
	// The exec starts before the 101, so a sandbox that cannot run it gives
	// a plain HTTP error.
	stream, err := cs.start()
	if err != nil {
		h.s.logf("tenant %s: sandbox %s: connect start: %v", h.projectID, id, err)
		rc.failed(err, "connect")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		h.s.logf("tenant %s: sandbox %s: hijack: %v", h.projectID, id, err)
		cs.abort(stream)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	var res connResult
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " +
		ConnectProtocol + "\r\n\r\n"); err != nil || brw.Flush() != nil {
		conn.Close()
		cs.abort(stream)
		res.Reason = ReasonError
	} else {
		cs.conn, cs.br = conn, brw.Reader
		res = cs.run(stream)
	}

	rc.args.Connect = &connectAudit{Reason: res.Reason, ExitCode: res.ExitCode, DurationMS: res.Duration.Milliseconds(),
		BytesIn: res.BytesIn, BytesOut: res.BytesOut, BytesErr: res.BytesErr}
	result := audit.ResultOK
	switch res.Reason {
	case ReasonError, ReasonIdle, ReasonTimeout, ReasonGuard:
		result = audit.ResultError
	}
	_ = rc.record("tenant.connect.end", result, res.Reason)
}

type connResult struct {
	ExitCode                    *int
	Reason                      string
	Duration                    time.Duration
	BytesIn, BytesOut, BytesErr int64
}

// connSession is one raw byte stream between a client and wsm-fs connect.
type connSession struct {
	logf      func(format string, args ...any)
	conn      net.Conn
	br        *bufio.Reader
	ex        Execer
	container string
	pidFile   string
	idle      time.Duration
	maxAge    time.Duration

	killOnce sync.Once
	killed   atomic.Bool
	killDone chan struct{}
	mu       sync.Mutex
	reason   string
	done     atomic.Bool

	lastByte                    atomic.Int64 // unix nanoseconds of the last byte either way
	bytesIn, bytesOut, bytesErr atomic.Int64
}

func (cs *connSession) timeoutSeconds() int {
	n := int(cs.maxAge / time.Second)
	if n < 1 {
		n = 1
	}
	return n
}

func (cs *connSession) start() (Stream, error) {
	cfg := podman.ExecConfig{
		AttachStdin: true, AttachStdout: true, AttachStderr: true,
		Cmd:        fsproto.ExecArgv(cs.pidFile, cs.timeoutSeconds(), fsproto.ConnectArgv()),
		WorkingDir: "/",
		User:       execUser,
	}
	sctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	return cs.ex.Start(sctx, cs.container, cfg)
}

// abort stops a started exec that never got its stream.
func (cs *connSession) abort(stream Stream) {
	cs.kill(ReasonError)
	_ = stream.Close()
}

func (cs *connSession) getReason() string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.reason
}

// kill stops the process group in the sandbox through wsm-fs stop. The first
// cause wins.
func (cs *connSession) kill(reason string) {
	cs.killOnce.Do(func() {
		cs.mu.Lock()
		cs.reason = reason
		cs.mu.Unlock()
		cs.killed.Store(true)
		go func() {
			defer close(cs.killDone)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			code, out, err := cs.ex.Run(ctx, cs.container, fsproto.StopArgv(cs.pidFile, stopGrace))
			out = strings.TrimSpace(out)
			if len(out) > 16 {
				out = out[:16]
			}
			cs.logf("connect stop reason=%s result=%q code=%d err=%v", reason, out, code, err)
		}()
	})
}

func (cs *connSession) touch() { cs.lastByte.Store(time.Now().UnixNano()) }

// pumpIn copies the client's bytes to the process. The client ending its
// side closes the process's stdin; the stream then lasts until the sandbox
// side ends, a limit hits, or the connection breaks.
func (cs *connSession) pumpIn(stream Stream) {
	buf := make([]byte, 32<<10)
	for {
		n, err := cs.br.Read(buf)
		if n > 0 {
			cs.touch()
			if _, werr := stream.Write(buf[:n]); werr == nil {
				cs.bytesIn.Add(int64(n))
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = stream.CloseWrite()
			} else if !cs.done.Load() {
				cs.kill(ReasonCancel)
				time.AfterFunc(killWait, func() { stream.Close() })
			}
			return
		}
	}
}

// watch ends the stream when no byte moved for the idle time.
func (cs *connSession) watch(stream Stream, stop <-chan struct{}) {
	tick := cs.idle / 4
	if tick < 5*time.Millisecond {
		tick = 5 * time.Millisecond
	}
	if tick > time.Second {
		tick = time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if time.Since(time.Unix(0, cs.lastByte.Load())) > cs.idle {
				cs.kill(ReasonIdle)
				time.AfterFunc(killWait, func() { stream.Close() })
				return
			}
		}
	}
}

// run serves the stream until the process ends.
func (cs *connSession) run(stream Stream) connResult {
	start := time.Now()
	cs.touch()
	defer stream.Close()
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	guard := time.AfterFunc(cs.maxAge+guardSlack, func() {
		cs.kill(ReasonGuard)
		time.AfterFunc(killWait, func() { stream.Close() })
	})
	defer guard.Stop()
	go cs.pumpIn(stream)
	go cs.watch(stream, stopWatch)

	clientGone := false
	derr := stream.Demux(func(which int, p []byte) error {
		if which == podman.StreamStderr {
			// wsm-fs's own messages; counted, never forwarded or logged.
			cs.bytesErr.Add(int64(len(p)))
			return nil
		}
		cs.bytesOut.Add(int64(len(p)))
		if clientGone {
			return nil
		}
		cs.touch()
		if _, err := cs.conn.Write(p); err != nil {
			clientGone = true
			cs.kill(ReasonCancel)
			time.AfterFunc(killWait, func() { stream.Close() })
		}
		return nil
	})
	cs.done.Store(true)
	wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
	code, werr := stream.Wait(wctx)
	wcancel()

	res := connResult{Duration: time.Since(start), BytesIn: cs.bytesIn.Load(),
		BytesOut: cs.bytesOut.Load(), BytesErr: cs.bytesErr.Load()}
	if werr == nil {
		res.ExitCode = &code
	}
	res.Reason = cs.getReason()
	if res.Reason == "" {
		switch {
		case werr == nil && code == fsproto.ExitTimeout && res.Duration >= cs.maxAge:
			res.Reason = ReasonTimeout
		case derr != nil || werr != nil:
			res.Reason = ReasonError
			cs.logf("connect stream: demux=%v wait=%v", derr, werr)
		default:
			res.Reason = ReasonExit
		}
	}
	_ = cs.conn.Close()
	if cs.killed.Load() {
		select {
		case <-cs.killDone:
		case <-time.After(35 * time.Second):
		}
	}
	return res
}
