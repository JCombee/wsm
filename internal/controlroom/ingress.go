package controlroom

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// The runner ingress (ADR 0035): the plugin listens with TLS on the pod's
// loopback, because Paperclip dials only wss: URLs. Paperclip's server trusts
// the control room's own CA through NODE_EXTRA_CA_CERTS; the plugin worker
// reads the leaf certificate and key from fixed paths, because a plugin
// worker gets only a bare environment.
const (
	// IngressDir holds the three files in the Paperclip container.
	IngressDir      = "/opt/wsm-ingress"
	IngressCAFile   = IngressDir + "/ca.pem"
	IngressCertFile = IngressDir + "/cert.pem"
	IngressKeyFile  = IngressDir + "/key.pem"

	// IngressCAValidity and IngressCertValidity are how long a fresh CA and
	// leaf last; a start renews a leaf with less than IngressRenewBefore left.
	IngressCAValidity   = 10 * 365 * 24 * time.Hour
	IngressCertValidity = 365 * 24 * time.Hour
	IngressRenewBefore  = 30 * 24 * time.Hour

	maxPEM = 8 << 10
)

// Ingress is the TLS material of one control room's runner ingress. The CA's
// private key is not kept: it signs one leaf and is dropped, so a renewed
// leaf comes with a new CA.
type Ingress struct {
	CAPEM   string
	CertPEM string
	KeyPEM  string
}

// NewIngress makes a CA and a leaf for 127.0.0.1, both ECDSA P-256.
func NewIngress(now time.Time) (Ingress, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Ingress{}, fmt.Errorf("controlroom: ingress CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "wsm control room ingress CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(IngressCAValidity),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return Ingress{}, fmt.Errorf("controlroom: ingress CA: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return Ingress{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Ingress{}, fmt.Errorf("controlroom: ingress key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(IngressCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return Ingress{}, fmt.Errorf("controlroom: ingress certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return Ingress{}, err
	}
	in := Ingress{
		CAPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
	return in, in.Validate()
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n.Add(n, big.NewInt(1))
}

// Empty reports whether the control room has no ingress material yet.
func (in Ingress) Empty() bool { return in.CAPEM == "" && in.CertPEM == "" && in.KeyPEM == "" }

func parseCert(name, p string) (*x509.Certificate, error) {
	if len(p) == 0 || len(p) > maxPEM {
		return nil, fmt.Errorf("controlroom: ingress %s has %d bytes", name, len(p))
	}
	block, rest := pem.Decode([]byte(p))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, fmt.Errorf("controlroom: ingress %s is not one PEM certificate", name)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Validate checks the material: the leaf is not a CA, names exactly the IP
// 127.0.0.1, verifies against the CA for server authentication, and its key
// is the one in KeyPEM. Expiry is not checked here (NeedsRenewal does).
func (in Ingress) Validate() error {
	ca, err := parseCert("CA", in.CAPEM)
	if err != nil {
		return err
	}
	if !ca.IsCA {
		return errors.New("controlroom: the ingress CA is not a CA")
	}
	leaf, err := parseCert("certificate", in.CertPEM)
	if err != nil {
		return err
	}
	if leaf.IsCA {
		return errors.New("controlroom: the ingress certificate is a CA")
	}
	if len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 ||
		len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
		return errors.New("controlroom: the ingress certificate must name only the IP 127.0.0.1")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime: leaf.NotBefore.Add(time.Minute),
	}); err != nil {
		return fmt.Errorf("controlroom: the ingress certificate does not verify against its CA: %w", err)
	}
	if len(in.KeyPEM) == 0 || len(in.KeyPEM) > maxPEM {
		return errors.New("controlroom: the ingress key has the wrong size")
	}
	if _, err := tls.X509KeyPair([]byte(in.CertPEM), []byte(in.KeyPEM)); err != nil {
		return fmt.Errorf("controlroom: the ingress key does not match its certificate: %w", err)
	}
	return nil
}

// NeedsRenewal reports whether a start must make new material: none yet,
// unusable, or a leaf with less than IngressRenewBefore left.
func (in Ingress) NeedsRenewal(now time.Time) bool {
	if in.Empty() || in.Validate() != nil {
		return true
	}
	leaf, err := parseCert("certificate", in.CertPEM)
	return err != nil || now.Add(IngressRenewBefore).After(leaf.NotAfter)
}
