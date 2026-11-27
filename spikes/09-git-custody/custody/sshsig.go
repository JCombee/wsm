package custody

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// Key is an ed25519 key that lives only in custodyd's memory and in a 0600
// seed file in its state directory (CLAUDE.md invariant 15). In P5 the seed
// is sealed at rest, as the deploy key is (ADR 0009).
type Key struct {
	priv ed25519.PrivateKey
}

const keyType = "ssh-ed25519"

// NewKeyFromSeed returns the key for a 32-byte seed.
func NewKeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("key seed must be %d bytes", ed25519.SeedSize)
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// LoadOrCreateKey reads a seed file, or creates one with mode 0600 when it
// does not exist. An existing file must be 0600 or stricter.
func LoadOrCreateKey(path string) (*Key, error) {
	seed, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, fmt.Errorf("key %s: %w", path, err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", path, err)
		}
		_, werr := f.Write(seed)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			return nil, fmt.Errorf("key %s: %w", path, errors.Join(werr, cerr))
		}
		return NewKeyFromSeed(seed)
	}
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key %s: mode %v is too open", path, st.Mode().Perm())
	}
	return NewKeyFromSeed(seed)
}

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

// OpenSSHPrivate is the private key in OpenSSH's own format, for ssh -i.
// It is written to disk only for the duration of one git command.
func (k *Key) OpenSSHPrivate(comment string) []byte {
	pub := k.priv.Public().(ed25519.PublicKey)
	var check [4]byte
	_, _ = rand.Read(check[:])
	sec := append(check[:], check[:]...)
	sec = sshString(sec, []byte(keyType))
	sec = sshString(sec, pub)
	sec = sshString(sec, k.priv) // seed followed by the public key
	sec = sshString(sec, []byte(comment))
	for i := byte(1); len(sec)%8 != 0; i++ {
		sec = append(sec, i)
	}
	blob := []byte("openssh-key-v1\x00")
	blob = sshString(blob, []byte("none"))
	blob = sshString(blob, []byte("none"))
	blob = sshString(blob, nil)
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = sshString(blob, k.PublicBlob())
	blob = sshString(blob, sec)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: blob})
}

// Fingerprints returns distinctive pieces of the private key's encodings,
// for scans that must find the key without moving it anywhere. Only their
// hashes should leave custodyd.
func (k *Key) Fingerprints() []string {
	seed := k.priv.Seed()
	out := []string{
		base64.StdEncoding.EncodeToString(seed),
		base64.RawURLEncoding.EncodeToString(seed),
		fmt.Sprintf("%x", seed),
	}
	pemKey := string(k.OpenSSHPrivate(""))
	for _, line := range strings.Split(pemKey, "\n") {
		// The base64 lines of the PEM shift with the random check bytes,
		// but the key part does not: take the lines after the first two.
		if len(line) == 70 {
			out = append(out, line)
		}
	}
	return out
}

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
