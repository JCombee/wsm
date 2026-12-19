package tenant

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Protocol is the upgrade token of an exec stream (ADR 0020). After the
// upgrade the stream is a sequence of frames: one type byte, a big-endian
// uint32 length and at most MaxFramePayload bytes of payload.
const Protocol = "wsm-exec.v1"

// Frame types. The client sends the first three; the server the others.
const (
	FrameStdin    byte = 0x00 // client: data for the process's stdin
	FrameStdinEOF byte = 0x01 // client: end of stdin
	FrameStop     byte = 0x02 // client: stop the process (TERM, KILL after the grace period)
	FrameStdout   byte = 0x10 // server: stdout data
	FrameStderr   byte = 0x11 // server: stderr data
	FrameExit     byte = 0x12 // server: ExitInfo as JSON, the last frame
	FrameError    byte = 0x13 // server: a protocol or limit error as text
)

// MaxFramePayload caps the payload of one frame.
const MaxFramePayload = 1 << 20

// ExitInfo is the payload of the exit frame. Code is nil when the exit code
// is unknown.
type ExitInfo struct {
	Code     *int   `json:"code"`
	TimedOut bool   `json:"timed_out"`
	Stopped  bool   `json:"stopped"`
	Reason   string `json:"reason,omitempty"`
}

// Exit reasons.
const (
	ReasonExit     = "exit"     // the process exited
	ReasonTimeout  = "timeout"  // the deadline passed
	ReasonStop     = "stop"     // the client sent a stop frame
	ReasonCancel   = "cancel"   // the client went away
	ReasonLimit    = "limit"    // an output limit was exceeded
	ReasonProtocol = "protocol" // the client broke the protocol
	ReasonGuard    = "guard"    // the server's guard ended an exec that outlived its deadline
	ReasonError    = "error"    // the exec failed
	ReasonIdle     = "idle"     // a connect stream saw no bytes for too long
)

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("frame payload of %d bytes is too large", len(payload))
	}
	buf := make([]byte, 5, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:], uint32(len(payload)))
	_, err := w.Write(append(buf, payload...))
	return err
}

// ReadFrame reads one frame. It refuses a payload above MaxFramePayload
// before reading it.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > MaxFramePayload {
		return 0, nil, fmt.Errorf("frame payload of %d bytes is too large", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

// frameWriter serializes frames from several goroutines and splits large
// payloads. After the first write error it refuses every later write.
type frameWriter struct {
	mu     sync.Mutex
	w      io.Writer
	broken error
}

func (fw *frameWriter) write(typ byte, payload []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.broken != nil {
		return fw.broken
	}
	for {
		chunk := payload[:min(len(payload), MaxFramePayload)]
		if err := WriteFrame(fw.w, typ, chunk); err != nil {
			fw.broken = err
			return err
		}
		payload = payload[len(chunk):]
		if len(payload) == 0 {
			return nil
		}
	}
}
