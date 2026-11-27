package custody

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Event is one audit line. It never holds a token, a key or a header; tool
// arguments appear only as validated values (CLAUDE.md invariant 6).
type Event struct {
	Time     string            `json:"time"`
	Actor    string            `json:"actor"`
	Kind     string            `json:"kind"`
	Sandbox  string            `json:"sandbox,omitempty"`
	Project  string            `json:"project,omitempty"`
	Tool     string            `json:"tool,omitempty"`
	Request  string            `json:"request,omitempty"`
	Decision string            `json:"decision"`
	Status   int               `json:"status,omitempty"`
	Detail   string            `json:"detail,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

// Audit is an append-only JSON-lines file with a hash chain: each line's
// hash covers the previous hash and the line itself.
type Audit struct {
	mu   sync.Mutex
	f    *os.File
	last string
	now  func() time.Time
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// OpenAudit opens or creates the audit file with mode 0600 and checks the
// chain that is already there.
func OpenAudit(path string) (*Audit, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	last, _, err := VerifyAudit(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	return &Audit{f: f, last: last, now: time.Now}, nil
}

func eventHash(prev string, e Event) (string, error) {
	e.Prev, e.Hash = prev, ""
	data, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{'\n'})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Log appends one event and syncs the file. Callers answer only after Log
// returned nil.
func (a *Audit) Log(e Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e.Time == "" {
		e.Time = a.now().UTC().Format(time.RFC3339Nano)
	}
	h, err := eventHash(a.last, e)
	if err != nil {
		return err
	}
	e.Prev, e.Hash = a.last, h
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := a.f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := a.f.Sync(); err != nil {
		return err
	}
	a.last = h
	return nil
}

// Close closes the file.
func (a *Audit) Close() error { return a.f.Close() }

// VerifyAudit checks a chain from its start and returns the last hash and
// the number of lines.
func VerifyAudit(r io.Reader) (string, int, error) {
	last, n := genesis, 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		n++
		var e Event
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return "", n, fmt.Errorf("line %d: %w", n, err)
		}
		if e.Prev != last {
			return "", n, fmt.Errorf("line %d: chain broken", n)
		}
		h, err := eventHash(last, e)
		if err != nil {
			return "", n, err
		}
		if h != e.Hash {
			return "", n, fmt.Errorf("line %d: hash mismatch", n)
		}
		last = h
	}
	if err := sc.Err(); err != nil {
		return "", n, err
	}
	if n == 0 {
		return genesis, 0, nil
	}
	if last == "" {
		return "", n, errors.New("empty hash")
	}
	return last, n, nil
}
