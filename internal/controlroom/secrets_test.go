package controlroom

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/secret"
)

func testBox(t *testing.T, fill byte) *secret.Box {
	t.Helper()
	box, err := secret.New(bytes.Repeat([]byte{fill}, secret.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestNewSecrets(t *testing.T) {
	a, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two sets of secrets are equal")
	}
	minLen := map[string]int{"db_password": 32, "master_key": 44, "s3_key_id": 21, "s3_secret": 40, "tenant_token": 64, "auth_secret": 64, "ingress_ca": 200, "ingress_cert": 200, "ingress_key": 150}
	var m map[string]string
	raw, _ := json.Marshal(a)
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != len(minLen) {
		t.Errorf("secrets have %d fields, want %d", len(m), len(minLen))
	}
	for k, n := range minLen {
		if len(m[k]) < n {
			t.Errorf("%s is %d bytes, want at least %d", k, len(m[k]), n)
		}
	}
	for i, v := range a.Values() {
		for _, w := range b.Values() {
			if strings.Contains(w, v) {
				t.Errorf("value %d of one set appears in the other", i)
			}
		}
	}
	if !strings.Contains(a.DatabaseURL(), a.DBPassword) || !strings.HasPrefix(a.DatabaseURL(), "postgres://paperclip:") {
		t.Errorf("database URL has the wrong form")
	}
}

func TestValidate(t *testing.T) {
	good, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(*Secrets)
	}{
		{"short password", func(s *Secrets) { s.DBPassword = s.DBPassword[:31] }},
		{"upper-case password", func(s *Secrets) { s.DBPassword = "ABCDEF0123456789ABCDEF0123456789" }},
		{"master key of 31 bytes", func(s *Secrets) { s.MasterKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" }},
		{"master key unpadded", func(s *Secrets) { s.MasterKey = strings.TrimRight(s.MasterKey, "=") }},
		{"key ID without prefix", func(s *Secrets) { s.S3KeyID = "AKI" + s.S3KeyID[3:] }},
		{"key ID lower case", func(s *Secrets) { s.S3KeyID = "WSM" + strings.ToLower(s.S3KeyID[3:]) }},
		{"empty S3 secret", func(s *Secrets) { s.S3Secret = "" }},
		{"tenant token with newline", func(s *Secrets) { s.TenantToken = s.TenantToken[:63] + "\n" }},
		{"auth secret equals the token", func(s *Secrets) { s.AuthSecret = s.TenantToken }},
	}
	for _, tt := range tests {
		s := good
		tt.change(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: Validate passed", tt.name)
		}
	}
}

func TestSealOpen(t *testing.T) {
	s, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	box := testBox(t, 1)
	sealed, err := s.Seal(box, "aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range s.Values() {
		if bytes.Contains(sealed, []byte(v)) {
			t.Fatal("a secret appears in the sealed value")
		}
	}
	got, err := OpenSecrets(box, "aaaaaaaaaaaa", sealed)
	if err != nil || got != s {
		t.Fatalf("OpenSecrets = %v; want the sealed secrets", err)
	}
	// Bound to the project and to the control room: neither another
	// project's ID nor the bare ID (what deploy keys use) opens it.
	for _, ad := range []string{"bbbbbbbbbbbb", ""} {
		if _, err := OpenSecrets(box, ad, sealed); !errors.Is(err, secret.ErrOpen) {
			t.Errorf("open for %q: err = %v, want ErrOpen", ad, err)
		}
	}
	if _, err := box.Open(sealed, []byte("aaaaaaaaaaaa")); err == nil {
		t.Error("the sealed secrets open with the bare project ID")
	}
	if _, err := OpenSecrets(testBox(t, 2), "aaaaaaaaaaaa", sealed); !errors.Is(err, secret.ErrOpen) {
		t.Errorf("open with another key: err = %v, want ErrOpen", err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := OpenSecrets(box, "aaaaaaaaaaaa", sealed); !errors.Is(err, secret.ErrOpen) {
		t.Errorf("open after a change: err = %v, want ErrOpen", err)
	}
	bad := s
	bad.DBPassword = "x"
	if _, err := bad.Seal(box, "aaaaaaaaaaaa"); err == nil {
		t.Error("Seal accepted an invalid set")
	}
	// What opens must still be a valid set with no unknown fields.
	for _, plain := range []string{`{"db_password":"x"}`, `{"extra":1}`, `not json`} {
		sealed, err := box.Seal([]byte(plain), []byte("controlroom:aaaaaaaaaaaa"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSecrets(box, "aaaaaaaaaaaa", sealed); err == nil {
			t.Errorf("OpenSecrets accepted %s", plain)
		}
	}
}

func TestPodmanSecrets(t *testing.T) {
	s, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	ps := s.PodmanSecrets()
	seen := map[string]bool{}
	for _, p := range ps {
		if !strings.HasPrefix(p.Name, "wsm-cr-") || seen[p.Name] {
			t.Errorf("secret name %q is not unique or lacks the prefix", p.Name)
		}
		seen[p.Name] = true
		// The ingress files are PEM, so they span lines.
		multi := strings.HasPrefix(p.Name, "wsm-cr-ingress-")
		if p.Value == "" || strings.ContainsAny(p.Value, "\r\x00") || (!multi && strings.Contains(p.Value, "\n")) {
			t.Errorf("secret %s has an unusable value", p.Name)
		}
	}
	// Every secret value reaches the pod, the database URL included.
	values := map[string]bool{}
	for _, p := range ps {
		values[p.Value] = true
	}
	for i, v := range s.Values() {
		if !values[v] {
			t.Errorf("value %d is not among the Podman secrets", i)
		}
	}
	if !values[s.DatabaseURL()] {
		t.Error("the database URL is not among the Podman secrets")
	}
}

// Secrets sealed before the runner ingress have none: they still open and
// validate, send no ingress Podman secrets, and RequireIngress says so.
func TestSecretsWithoutIngress(t *testing.T) {
	s, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	old := s.WithIngress(Ingress{})
	if err := old.Validate(); err != nil {
		t.Fatalf("old secrets do not validate: %v", err)
	}
	if err := old.RequireIngress(); err == nil {
		t.Error("RequireIngress accepted secrets without ingress")
	}
	for _, p := range old.PodmanSecrets() {
		if strings.Contains(p.Name, "ingress") {
			t.Errorf("podman secret %s for secrets without ingress", p.Name)
		}
	}
	if len(old.Values()) != len(s.Values())-1 {
		t.Errorf("values %d vs %d: only the ingress key is a secret value", len(old.Values()), len(s.Values()))
	}
	if err := s.RequireIngress(); err != nil {
		t.Error(err)
	}
	// A partial set is refused.
	part := old
	part.IngressCA = s.IngressCA
	if err := part.Validate(); err == nil {
		t.Error("a partial ingress validated")
	}
	// Only the private key is a secret value; the CA and the certificate are public.
	for _, v := range s.Values() {
		if v == s.IngressCA || v == s.IngressCert {
			t.Error("a public certificate is among the secret values")
		}
	}
}
