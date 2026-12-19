// Package controlroom describes a project's control room as a managed pod
// (ADR 0023): its own secrets (ADR 0024) and the Quadlet units that run
// Paperclip, its PostgreSQL and its object store under the control room's
// user. Everything here is pure; wsm-helper writes the units and creates
// the Podman secrets.
package controlroom

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/JCombee/wsm/internal/secret"
)

// Secrets are a control room's own secrets. wsm makes them when it creates
// the control room, seals them with the manager's key, and hands them to
// the pod only as Podman secrets. Because wsm knows every value, the tenant
// API can strip them from every exec (ADR 0024).
type Secrets struct {
	// DBPassword is the password of the pod's PostgreSQL user paperclip.
	DBPassword string `json:"db_password"`
	// MasterKey encrypts the secrets Paperclip keeps in its database
	// (PAPERCLIP_SECRETS_MASTER_KEY).
	MasterKey string `json:"master_key"`
	// S3KeyID and S3Secret are the object store's root key, which
	// Paperclip uses: the store serves this one control room.
	S3KeyID  string `json:"s3_key_id"`
	S3Secret string `json:"s3_secret"`
	// TenantToken lets wsm act as the operator of the Cloud stack: it goes
	// with every trusted-header request (PAPERCLIP_CLOUD_TENANT_SERVER_TOKEN).
	TenantToken string `json:"tenant_token"`
	// AuthSecret signs Paperclip's sessions (BETTER_AUTH_SECRET).
	AuthSecret string `json:"auth_secret"`
	// IngressCA, IngressCert and IngressKey are the TLS material of the
	// runner ingress (ADR 0035). Secrets sealed before it have none; a start
	// makes it (see Ingress).
	IngressCA   string `json:"ingress_ca,omitempty"`
	IngressCert string `json:"ingress_cert,omitempty"`
	IngressKey  string `json:"ingress_key,omitempty"`
}

// Ingress returns the runner ingress material.
func (s Secrets) Ingress() Ingress {
	return Ingress{CAPEM: s.IngressCA, CertPEM: s.IngressCert, KeyPEM: s.IngressKey}
}

// WithIngress returns s with the runner ingress material set.
func (s Secrets) WithIngress(in Ingress) Secrets {
	s.IngressCA, s.IngressCert, s.IngressKey = in.CAPEM, in.CertPEM, in.KeyPEM
	return s
}

var (
	hex32   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex40   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	s3KeyID = regexp.MustCompile(`^WSM[0-9A-F]{18}$`)
)

// randomBytes returns n bytes from crypto/rand, whose Read never fails
// (since Go 1.24 the program stops instead).
func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// NewSecrets makes a fresh set of secrets, in the formats spike 07 ran
// with.
func NewSecrets() (Secrets, error) {
	s := Secrets{
		DBPassword:  hex.EncodeToString(randomBytes(16)),
		MasterKey:   base64.StdEncoding.EncodeToString(randomBytes(32)),
		S3KeyID:     "WSM" + strings.ToUpper(hex.EncodeToString(randomBytes(9))),
		S3Secret:    hex.EncodeToString(randomBytes(20)),
		TenantToken: hex.EncodeToString(randomBytes(32)),
		AuthSecret:  hex.EncodeToString(randomBytes(32)),
	}
	in, err := NewIngress(time.Now())
	if err != nil {
		return Secrets{}, err
	}
	s = s.WithIngress(in)
	return s, s.Validate()
}

// Validate checks that every secret has its format and that no two are
// the same.
func (s Secrets) Validate() error {
	checks := []struct {
		name string
		ok   bool
	}{
		{"db_password", hex32.MatchString(s.DBPassword)},
		{"master_key", validMasterKey(s.MasterKey)},
		{"s3_key_id", s3KeyID.MatchString(s.S3KeyID)},
		{"s3_secret", hex40.MatchString(s.S3Secret)},
		{"tenant_token", hex64.MatchString(s.TenantToken)},
		{"auth_secret", hex64.MatchString(s.AuthSecret)},
	}
	for _, c := range checks {
		if !c.ok {
			return fmt.Errorf("controlroom: secret %s has the wrong format", c.name)
		}
	}
	// Secrets from before the ingress have none; a partial set is wrong.
	if in := s.Ingress(); !in.Empty() {
		if err := in.Validate(); err != nil {
			return err
		}
	}
	seen := make(map[string]bool, len(checks))
	for _, v := range s.Values() {
		if seen[v] {
			return errors.New("controlroom: two secrets are the same")
		}
		seen[v] = true
	}
	return nil
}

// validMasterKey reports whether k is the padded base64 of 32 bytes.
func validMasterKey(k string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(k)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == k
}

// Values returns every secret value, for the tenant API's value filter.
// DATABASE_URL holds DBPassword, so a filter that looks for substrings
// catches the URL too.
func (s Secrets) Values() []string {
	v := []string{s.DBPassword, s.MasterKey, s.S3KeyID, s.S3Secret, s.TenantToken, s.AuthSecret}
	if s.IngressKey != "" {
		// The private key only: the CA and the certificate are public.
		v = append(v, s.IngressKey)
	}
	return v
}

// RequireIngress fails when the secrets have no ingress material: the pod's
// units mount it.
func (s Secrets) RequireIngress() error {
	if s.Ingress().Empty() {
		return errors.New("controlroom: the secrets have no runner ingress material yet")
	}
	return nil
}

// DatabaseURL is the URL Paperclip connects to: the pod's PostgreSQL on
// the pod's loopback. DBPassword is hex, so it needs no escaping.
func (s Secrets) DatabaseURL() string {
	return "postgres://paperclip:" + s.DBPassword + "@127.0.0.1:5432/postgres"
}

// Names of the Podman secrets of a control room's user. The units refer to
// them; the values live only in the user's Podman secret store.
const (
	SecretDBPassword  = "wsm-cr-db-password"
	SecretDatabaseURL = "wsm-cr-database-url"
	SecretMasterKey   = "wsm-cr-master-key"
	SecretS3KeyID     = "wsm-cr-s3-key-id"
	SecretS3Secret    = "wsm-cr-s3-secret"
	SecretTenantToken = "wsm-cr-tenant-token"
	SecretAuthSecret  = "wsm-cr-auth-secret"
	// The runner ingress files (ADR 0035), mounted as files, not env.
	SecretIngressCA   = "wsm-cr-ingress-ca"
	SecretIngressCert = "wsm-cr-ingress-cert"
	SecretIngressKey  = "wsm-cr-ingress-key"
)

// PodmanSecret is one Podman secret of the control room's user. wsm-helper
// creates it from stdin, never from argv, before it starts the pod.
type PodmanSecret struct {
	Name  string
	Value string
}

// PodmanSecrets returns the Podman secrets the units use, in a fixed order.
func (s Secrets) PodmanSecrets() []PodmanSecret {
	out := []PodmanSecret{
		{SecretDBPassword, s.DBPassword},
		{SecretDatabaseURL, s.DatabaseURL()},
		{SecretMasterKey, s.MasterKey},
		{SecretS3KeyID, s.S3KeyID},
		{SecretS3Secret, s.S3Secret},
		{SecretTenantToken, s.TenantToken},
		{SecretAuthSecret, s.AuthSecret},
	}
	if !s.Ingress().Empty() {
		out = append(out, PodmanSecret{SecretIngressCA, s.IngressCA},
			PodmanSecret{SecretIngressCert, s.IngressCert}, PodmanSecret{SecretIngressKey, s.IngressKey})
	}
	return out
}

// sealAD binds sealed secrets to one control room. The prefix keeps them
// apart from other values the manager seals for the project, such as its
// deploy key, which use the bare project ID.
func sealAD(projectID string) []byte { return []byte("controlroom:" + projectID) }

// Seal encrypts the secrets for the control room of projectID.
func (s Secrets) Seal(box *secret.Box, projectID string) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("controlroom: %w", err)
	}
	return box.Seal(plain, sealAD(projectID))
}

// OpenSecrets decrypts what Seal made for the control room of projectID.
// Secrets sealed for another control room, or changed, do not open.
func OpenSecrets(box *secret.Box, projectID string, sealed []byte) (Secrets, error) {
	plain, err := box.Open(sealed, sealAD(projectID))
	if err != nil {
		return Secrets{}, fmt.Errorf("controlroom: secrets of project %s: %w", projectID, err)
	}
	var s Secrets
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Secrets{}, fmt.Errorf("controlroom: secrets of project %s: %w", projectID, err)
	}
	if err := s.Validate(); err != nil {
		return Secrets{}, err
	}
	return s, nil
}
