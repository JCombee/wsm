package auth

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Step-up (ADR 0030): a fresh passkey assertion inside a logged-in session
// yields a short-lived, one-time token for exactly one action, named by a
// scope string such as "push_approve:<project>:<request>:<signed tip>".
// The API computes the scope of the action itself and consumes the token;
// a token never works for another session, another scope or twice.

const (
	// StepUpHeader carries a step-up token on the API request it covers.
	StepUpHeader = "X-WSM-Step-Up"
	// StepUpTTL is how long a step-up token stays valid.
	StepUpTTL = 2 * time.Minute
	// maxScope caps a scope string.
	maxScope = 512
)

// stepUp is an issued, unused step-up token.
type stepUp struct {
	sessionHash string
	scope       string
	expires     time.Time
}

// validScope reports whether a scope is printable ASCII of sane length.
func validScope(scope string) bool {
	if scope == "" || len(scope) > maxScope {
		return false
	}
	for i := 0; i < len(scope); i++ {
		if c := scope[i]; c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

type stepUpRequest struct {
	Scope string `json:"scope"`
}

// StepUpToken is the response of POST /auth/stepup/finish.
type StepUpToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// requireSession checks a state-changing request of a logged-in browser:
// a session, the dashboard origin and the session's CSRF token.
func (s *Service) requireSession(w http.ResponseWriter, r *http.Request) (sessionHash, userID string, ok bool) {
	se, found := s.session(r)
	if !found {
		writeError(w, http.StatusUnauthorized, "not logged in")
		return "", "", false
	}
	if !s.sameOrigin(r) || !validCSRF(r, se) {
		writeError(w, http.StatusForbidden, "cross-origin request or missing CSRF token")
		return "", "", false
	}
	return se.IDHash, se.UserID, true
}

// stepUpBegin starts an assertion with the session user's own passkeys,
// bound to the session and the scope.
func (s *Service) stepUpBegin(w http.ResponseWriter, r *http.Request) {
	sessionHash, userID, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req stepUpRequest
	if err := decodeSmall(r, &req); err != nil || !validScope(req.Scope) {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	ctx := r.Context()
	u, err := s.store.UserByID(ctx, userID)
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	wu, err := s.loadUser(ctx, u)
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(wu.creds) == 0 {
		writeError(w, http.StatusForbidden, "no passkey")
		return
	}
	opts, data, err := s.wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.startCeremony(w, ceremony{kind: "stepup", data: *data, sessionHash: sessionHash, scope: req.Scope}); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// stepUpFinish checks the assertion and issues the step-up token.
func (s *Service) stepUpFinish(w http.ResponseWriter, r *http.Request) {
	sessionHash, userID, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	c, ok := s.takeCeremony(w, r, "stepup")
	if !ok || subtle.ConstantTimeCompare([]byte(c.sessionHash), []byte(sessionHash)) != 1 {
		writeError(w, http.StatusForbidden, "no step-up in progress")
		return
	}
	ctx := r.Context()
	u, err := s.store.UserByID(ctx, userID)
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	wu, err := s.loadUser(ctx, u)
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCeremonyBody)
	// FinishLogin accepts only credentials of wu, with the challenge of
	// this ceremony and user verification.
	cred, err := s.wa.FinishLogin(wu, c.data, r)
	if err != nil {
		s.logf("step-up failed: %v", describe(err))
		writeError(w, http.StatusForbidden, "step-up failed")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.logf("step-up refused: the sign counter of a passkey went backwards")
		writeError(w, http.StatusForbidden, "step-up failed")
		return
	}
	raw, err := json.Marshal(cred)
	if err == nil {
		err = s.store.UpdatePasskeyUse(ctx, cred.ID, string(raw))
	}
	if err != nil {
		s.logf("step-up: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	token, hash, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	now := s.now()
	expires := now.Add(StepUpTTL)
	s.mu.Lock()
	if len(s.stepUps) >= maxCeremonies {
		for k, v := range s.stepUps {
			if now.After(v.expires) {
				delete(s.stepUps, k)
			}
		}
	}
	full := len(s.stepUps) >= maxCeremonies
	if !full {
		s.stepUps[hash] = stepUp{sessionHash: sessionHash, scope: c.scope, expires: expires}
	}
	s.mu.Unlock()
	if full {
		writeError(w, http.StatusServiceUnavailable, errBusy.Error())
		return
	}
	s.logf("step-up granted for %s", c.scope)
	writeJSON(w, http.StatusOK, StepUpToken{Token: token, ExpiresAt: expires.UTC()})
}

// ConsumeStepUp reports whether r carries a valid step-up token for scope,
// issued to r's session. The token is used up whatever the outcome.
func (s *Service) ConsumeStepUp(r *http.Request, scope string) bool {
	token := r.Header.Get(StepUpHeader)
	if token == "" || len(token) > 128 {
		return false
	}
	hash := HashToken(token)
	s.mu.Lock()
	su, ok := s.stepUps[hash]
	delete(s.stepUps, hash)
	s.mu.Unlock()
	if !ok || s.now().After(su.expires) || su.scope != scope {
		return false
	}
	se, ok := s.session(r)
	return ok && subtle.ConstantTimeCompare([]byte(se.IDHash), []byte(su.sessionHash)) == 1
}
