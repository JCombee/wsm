package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// softKey is a software passkey, as in the isolation tests.
type softKey struct {
	priv       *ecdsa.PrivateKey
	credID     []byte
	userHandle string
	count      uint32
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: priv, credID: id}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func authData(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, count)
	return append(out, attested...)
}

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
		UserVerification string `json:"userVerification"`
	} `json:"publicKey"`
}

func (k *softKey) register(t *testing.T, o options) string {
	t.Helper()
	pub, err := k.priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, _ := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	attested := make([]byte, 16)
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(k.credID)))
	attested = append(attested, k.credID...)
	attested = append(attested, cose...)
	att, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{},
		"authData": authData(o.PublicKey.RP.ID, 0x45, 0, attested)})
	k.userHandle = o.PublicKey.User.ID
	b, _ := json.Marshal(map[string]any{"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(clientData("webauthn.create", o.PublicKey.Challenge, origin)),
			"attestationObject": b64(att)}})
	return string(b)
}

func (k *softKey) assert(t *testing.T, o options, flags byte) string {
	t.Helper()
	k.count++
	cd := clientData("webauthn.get", o.PublicKey.Challenge, origin)
	ad := authData(o.PublicKey.RPID, flags, k.count, nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig),
			"userHandle": k.userHandle}})
	return string(b)
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return c
		}
	}
	return nil
}

type browserSession struct {
	cookie *http.Cookie
	csrf   string
}

func (b browserSession) headers() map[string]string {
	h := map[string]string{"X-WSM-CSRF": b.csrf}
	for k, v := range sameOriginHeaders {
		h[k] = v
	}
	return h
}

// enrolled registers k through the real ceremony and returns its session.
func enrolled(t *testing.T, s *Service, k *softKey) browserSession {
	t.Helper()
	h := s.Handler()
	link, _, err := s.NewEnrollToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(link)
	w := post(t, h, "/auth/enroll/begin", `{"token":"`+u.Query().Get("token")+`"}`, sameOriginHeaders)
	if w.Code != 200 {
		t.Fatalf("enroll begin: %d %s", w.Code, w.Body)
	}
	var o options
	json.Unmarshal(w.Body.Bytes(), &o)
	w = post(t, h, "/auth/enroll/finish", k.register(t, o), sameOriginHeaders, cookieNamed(w, CeremonyCookie))
	c := cookieNamed(w, SessionCookie)
	if w.Code != 204 || c == nil {
		t.Fatalf("enroll finish: %d %s", w.Code, w.Body)
	}
	se, ok := s.session(requestWith(c, ""))
	if !ok {
		t.Fatal("no session after enrolment")
	}
	return browserSession{cookie: c, csrf: se.CSRFToken}
}

func requestWith(c *http.Cookie, token string) *http.Request {
	r := httptest.NewRequest("POST", "https://"+dash+"/api/x", nil)
	if c != nil {
		r.AddCookie(c)
	}
	if token != "" {
		r.Header.Set(StepUpHeader, token)
	}
	return r
}

// doStepUp runs the step-up ceremony for scope and returns the HTTP status
// of finish and the token.
func doStepUp(t *testing.T, s *Service, k *softKey, b browserSession, scope string, flags byte) (int, string) {
	t.Helper()
	h := s.Handler()
	body, _ := json.Marshal(map[string]string{"scope": scope})
	w := post(t, h, "/auth/stepup/begin", string(body), b.headers(), b.cookie)
	if w.Code != 200 {
		return w.Code, ""
	}
	var o options
	json.Unmarshal(w.Body.Bytes(), &o)
	own := false
	for _, c := range o.PublicKey.AllowCredentials {
		own = own || c.ID == b64(k.credID)
	}
	if !own {
		t.Fatalf("step-up must ask for the user's own passkeys: %+v", o.PublicKey.AllowCredentials)
	}
	if o.PublicKey.UserVerification != "required" {
		t.Fatalf("user verification %q", o.PublicKey.UserVerification)
	}
	w = post(t, h, "/auth/stepup/finish", k.assert(t, o, flags), b.headers(), b.cookie, cookieNamed(w, CeremonyCookie))
	var tok StepUpToken
	json.Unmarshal(w.Body.Bytes(), &tok)
	return w.Code, tok.Token
}

func TestStepUp(t *testing.T) {
	s, _ := newService(t)
	k := newSoftKey(t)
	b := enrolled(t, s, k)
	const scope = "push_approve:p1:pr-000000000001:abc"

	code, tok := doStepUp(t, s, k, b, scope, 0x05)
	if code != 200 || tok == "" {
		t.Fatalf("step-up: %d", code)
	}
	if s.ConsumeStepUp(requestWith(b.cookie, tok), "push_approve:p1:pr-000000000001:abd") {
		t.Fatal("token accepted for another scope")
	}
	if s.ConsumeStepUp(requestWith(b.cookie, tok), scope) {
		t.Fatal("token still valid after a failed use")
	}

	_, tok = doStepUp(t, s, k, b, scope, 0x05)
	if !s.ConsumeStepUp(requestWith(b.cookie, tok), scope) {
		t.Fatal("valid token refused")
	}
	if s.ConsumeStepUp(requestWith(b.cookie, tok), scope) {
		t.Fatal("token replayed")
	}

	// Another session of the same owner cannot use the token.
	other := enrolled(t, s, newSoftKey(t))
	_, tok = doStepUp(t, s, k, b, scope, 0x05)
	if s.ConsumeStepUp(requestWith(other.cookie, tok), scope) {
		t.Fatal("token used from another session")
	}
	_, tok = doStepUp(t, s, k, b, scope, 0x05)
	if s.ConsumeStepUp(requestWith(nil, tok), scope) {
		t.Fatal("token used without a session")
	}

	// Expired.
	_, tok = doStepUp(t, s, k, b, scope, 0x05)
	s.now = func() time.Time { return time.Now().Add(StepUpTTL + time.Second) }
	if s.ConsumeStepUp(requestWith(b.cookie, tok), scope) {
		t.Fatal("expired token accepted")
	}
	s.now = time.Now

	// Without user verification the assertion fails.
	if code, _ := doStepUp(t, s, k, b, scope, 0x01); code != http.StatusForbidden {
		t.Fatalf("step-up without UV: %d", code)
	}
}

func TestStepUpChecks(t *testing.T) {
	s, _ := newService(t)
	k := newSoftKey(t)
	b := enrolled(t, s, k)
	h := s.Handler()
	ok := `{"scope":"custody:p1:aa"}`
	cases := []struct {
		name    string
		body    string
		headers map[string]string
		cookie  *http.Cookie
		want    int
	}{
		{"no session", ok, sameOriginHeaders, nil, http.StatusUnauthorized},
		{"no csrf", ok, sameOriginHeaders, b.cookie, http.StatusForbidden},
		{"other origin", ok, map[string]string{"Origin": "https://evil.test", "X-WSM-CSRF": b.csrf}, b.cookie, http.StatusForbidden},
		{"empty scope", `{"scope":""}`, b.headers(), b.cookie, http.StatusBadRequest},
		{"space in scope", `{"scope":"a b"}`, b.headers(), b.cookie, http.StatusBadRequest},
		{"long scope", `{"scope":"` + strings.Repeat("a", 513) + `"}`, b.headers(), b.cookie, http.StatusBadRequest},
		{"unknown field", `{"scope":"a","x":1}`, b.headers(), b.cookie, http.StatusBadRequest},
		{"fine", ok, b.headers(), b.cookie, http.StatusOK},
	}
	for _, tc := range cases {
		var cookies []*http.Cookie
		if tc.cookie != nil {
			cookies = append(cookies, tc.cookie)
		}
		if w := post(t, h, "/auth/stepup/begin", tc.body, tc.headers, cookies...); w.Code != tc.want {
			t.Errorf("%s: %d, want %d (%s)", tc.name, w.Code, tc.want, w.Body)
		}
	}

	// A login ceremony cannot finish a step-up, and a step-up ceremony of
	// one session cannot finish in another.
	w := post(t, h, "/auth/login/begin", "{}", sameOriginHeaders)
	var o options
	json.Unmarshal(w.Body.Bytes(), &o)
	if w2 := post(t, h, "/auth/stepup/finish", k.assert(t, o, 0x05), b.headers(), b.cookie, cookieNamed(w, CeremonyCookie)); w2.Code != http.StatusForbidden {
		t.Fatalf("login ceremony finished a step-up: %d", w2.Code)
	}
	other := enrolled(t, s, newSoftKey(t))
	w = post(t, h, "/auth/stepup/begin", ok, b.headers(), b.cookie)
	json.Unmarshal(w.Body.Bytes(), &o)
	if w2 := post(t, h, "/auth/stepup/finish", k.assert(t, o, 0x05), other.headers(), other.cookie, cookieNamed(w, CeremonyCookie)); w2.Code != http.StatusForbidden {
		t.Fatalf("step-up finished in another session: %d", w2.Code)
	}
	if s.ConsumeStepUp(requestWith(b.cookie, ""), "custody:p1:aa") {
		t.Fatal("no token accepted")
	}
}
