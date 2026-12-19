package controlroom

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"
	"testing"
	"time"
)

func leafOf(t *testing.T, in Ingress) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(in.CertPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRunnerIngressCertificate(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	in, err := NewIngress(now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := leafOf(t, in)
	if leaf.IsCA {
		t.Error("the leaf is a CA")
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) ||
		len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 {
		t.Errorf("SANs: ips %v dns %v", leaf.IPAddresses, leaf.DNSNames)
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Error(err)
	}
	if leaf.VerifyHostname("localhost") == nil || leaf.VerifyHostname("10.0.0.1") == nil {
		t.Error("the leaf is valid for another name")
	}
	// Verifies against the CA, for server authentication, at a time inside
	// its validity.
	cb, _ := pem.Decode([]byte(in.CAPEM))
	ca, _ := x509.ParseCertificate(cb.Bytes)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Errorf("does not verify against its CA: %v", err)
	}
	if !ca.IsCA || ca.NotAfter.Sub(now) < 9*365*24*time.Hour || leaf.NotAfter.Sub(now) < 364*24*time.Hour || leaf.NotAfter.Sub(now) > 366*24*time.Hour {
		t.Errorf("validity: CA until %v, leaf until %v", ca.NotAfter, leaf.NotAfter)
	}
	if !strings.Contains(in.KeyPEM, "PRIVATE KEY") || strings.Contains(in.CAPEM, "PRIVATE") || strings.Contains(in.CertPEM, "PRIVATE") {
		t.Error("PEM types")
	}
	if err := in.Validate(); err != nil {
		t.Error(err)
	}
}

func TestRunnerIngressRenewal(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	in, err := NewIngress(now)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"fresh", now, false},
		{"six months on", now.Add(180 * 24 * time.Hour), false},
		{"31 days left", now.Add(IngressCertValidity - 31*24*time.Hour), false},
		{"29 days left", now.Add(IngressCertValidity - 29*24*time.Hour), true},
		{"expired", now.Add(IngressCertValidity + time.Hour), true},
	}
	for _, tt := range tests {
		if got := in.NeedsRenewal(tt.at); got != tt.want {
			t.Errorf("%s: NeedsRenewal = %v, want %v", tt.name, got, tt.want)
		}
	}
	if !(Ingress{}).NeedsRenewal(now) {
		t.Error("empty material does not need renewal")
	}
	broken := in
	broken.KeyPEM = "not a key"
	if !broken.NeedsRenewal(now) {
		t.Error("broken material does not need renewal")
	}
	// A renewed leaf has a new CA: the old CA's key is gone.
	in2, _ := NewIngress(now)
	if in2.CAPEM == in.CAPEM || in2.CertPEM == in.CertPEM || in2.KeyPEM == in.KeyPEM {
		t.Error("two ingress sets share material")
	}
}

func TestRunnerIngressValidateRefuses(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	a, _ := NewIngress(now)
	b, _ := NewIngress(now)
	tests := []struct {
		name string
		in   Ingress
	}{
		{"empty", Ingress{}},
		{"other CA", Ingress{b.CAPEM, a.CertPEM, a.KeyPEM}},
		{"other key", Ingress{a.CAPEM, a.CertPEM, b.KeyPEM}},
		{"CA as the leaf", Ingress{a.CAPEM, a.CAPEM, a.KeyPEM}},
		{"leaf as the CA", Ingress{a.CertPEM, a.CertPEM, a.KeyPEM}},
		{"two certificates", Ingress{a.CAPEM, a.CertPEM + a.CertPEM, a.KeyPEM}},
		{"too large", Ingress{a.CAPEM, a.CertPEM, strings.Repeat("x", maxPEM+1)}},
	}
	for _, tt := range tests {
		if err := tt.in.Validate(); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
}
