package frontdoor

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event is one decision of the front door. It never holds a query string,
// a header value, a cookie or a token: only the path, which the decision
// is about.
type Event struct {
	Time     string `json:"time"`
	Kind     string `json:"kind"` // dashboard, board, hook, unknown
	Host     string `json:"host"`
	Project  string `json:"project,omitempty"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Upgrade  bool   `json:"upgrade,omitempty"`
	Decision string `json:"decision"`
	Status   int    `json:"status"`
	Note     string `json:"note,omitempty"`
}

// Audit writes one JSON line per event.
type Audit struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewAudit returns an Audit that writes to w; w may be nil.
func NewAudit(w io.Writer, now func() time.Time) *Audit {
	if w == nil {
		w = io.Discard
	}
	if now == nil {
		now = time.Now
	}
	return &Audit{w: w, now: now}
}

// Log records e. The path is cut at 200 bytes.
func (a *Audit) Log(e Event) {
	e.Time = a.now().UTC().Format(time.RFC3339Nano)
	if len(e.Path) > 200 {
		e.Path = e.Path[:200]
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.w.Write(append(line, '\n'))
}
