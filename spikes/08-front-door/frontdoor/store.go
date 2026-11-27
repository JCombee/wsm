package frontdoor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// TTLs of the hand-over token and the board cookie (ADR 0017's values).
const (
	TokenTTL   = 60 * time.Second
	SessionTTL = 12 * time.Hour
)

type entry struct {
	host    string
	expires time.Time
}

// Store holds hand-over tokens and board sessions. It keeps only hashes, so
// a dump of it holds no usable value.
type Store struct {
	mu       sync.Mutex
	now      func() time.Time
	tokens   map[[32]byte]entry
	sessions map[[32]byte]entry
}

// NewStore returns an empty store; now may be nil.
func NewStore(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now, tokens: map[[32]byte]entry{}, sessions: map[[32]byte]entry{}}
}

// ErrInvalid is returned for any unusable token.
var ErrInvalid = errors.New("invalid or expired token")

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NewToken mints a one-time token bound to host.
func (s *Store) NewToken(host string) (string, error) {
	tok, err := random()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune()
	s.tokens[sha256.Sum256([]byte(tok))] = entry{host: host, expires: s.now().Add(TokenTTL)}
	return tok, nil
}

// ConsumeToken spends a token, also when the check fails, and on success
// returns a new session value bound to host.
func (s *Store) ConsumeToken(tok, host string) (string, error) {
	if tok == "" || len(tok) > 128 {
		return "", ErrInvalid
	}
	key := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	e, ok := s.tokens[key]
	delete(s.tokens, key)
	s.mu.Unlock()
	if !ok || e.host != host || !s.now().Before(e.expires) {
		return "", ErrInvalid
	}
	val, err := random()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.sessions[sha256.Sum256([]byte(val))] = entry{host: host, expires: s.now().Add(SessionTTL)}
	s.mu.Unlock()
	return val, nil
}

// SessionValid reports whether value is a live session for host.
func (s *Store) SessionValid(value, host string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.sessions[sha256.Sum256([]byte(value))]
	return ok && e.host == host && s.now().Before(e.expires)
}

// prune drops expired entries; the caller holds the lock.
func (s *Store) prune() {
	now := s.now()
	for k, e := range s.tokens {
		if !now.Before(e.expires) {
			delete(s.tokens, k)
		}
	}
	for k, e := range s.sessions {
		if !now.Before(e.expires) {
			delete(s.sessions, k)
		}
	}
}
