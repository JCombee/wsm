package custody

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

// Key is a project's ed25519 signing key. Its seed lives only sealed in the
// manager's database and, for one request at a time, in the manager's
// memory (CLAUDE.md invariant 15).
type Key struct {
	priv ed25519.PrivateKey
}

const keyType = "ssh-ed25519"

// NewKey returns a fresh key and its 32-byte seed, for sealing.
func NewKey() (*Key, []byte, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, fmt.Errorf("signing key: %w", err)
	}
	k, err := NewKeyFromSeed(seed)
	return k, seed, err
}

// NewKeyFromSeed returns the key for a 32-byte seed.
func NewKeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key seed must be %d bytes", ed25519.SeedSize)
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Clear overwrites the private key in memory.
func (k *Key) Clear() { clear(k.priv) }

// sshString appends an SSH wire-format string: a uint32 length and bytes.
func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// PublicBlob is the public key in SSH wire format.
func (k *Key) PublicBlob() []byte {
	pub := k.priv.Public().(ed25519.PublicKey)
	return sshString(sshString(nil, []byte(keyType)), pub)
}

// AuthorizedKey is the public key as an authorized_keys or allowed_signers
// key: "ssh-ed25519 <base64>".
func (k *Key) AuthorizedKey() string {
	return keyType + " " + base64.StdEncoding.EncodeToString(k.PublicBlob())
}

// sigNamespace is the SSHSIG namespace git uses for commits.
const sigNamespace = "git"

// SignSSHSIG returns an armored SSH signature over msg (PROTOCOL.sshsig),
// the format git verifies with gpg.format=ssh. ed25519 is deterministic, so
// the same key and message always give the same signature.
func (k *Key) SignSSHSIG(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	signed = sshString(signed, []byte(namespace))
	signed = sshString(signed, nil) // reserved
	signed = sshString(signed, []byte("sha512"))
	signed = sshString(signed, h[:])
	sig := ed25519.Sign(k.priv, signed)
	sigBlob := sshString(sshString(nil, []byte(keyType)), sig)

	blob := []byte("SSHSIG")
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = sshString(blob, k.PublicBlob())
	blob = sshString(blob, []byte(namespace))
	blob = sshString(blob, nil)
	blob = sshString(blob, []byte("sha512"))
	blob = sshString(blob, sigBlob)

	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70])
		b.WriteByte('\n')
		enc = enc[70:]
	}
	b.WriteString(enc)
	b.WriteString("\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}
