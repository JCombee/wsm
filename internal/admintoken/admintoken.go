// Package admintoken creates and hashes the bearer tokens of the admin MCP
// (ADR 0033). A token is the prefix "wsma_" followed by 32 random bytes as
// unpadded base64url. The manager stores only its hash: the SHA-256 of the
// whole token as lowercase hex.
package admintoken

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
)

// Prefix starts every admin token, so a leaked one is easy to recognise.
const Prefix = "wsma_"

// tokenBytes is the number of random bytes in a token.
const tokenBytes = 32

var (
	tokenPattern = regexp.MustCompile(`^wsma_[A-Za-z0-9_-]{43}$`)
	hashPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	namePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// New returns a fresh token and its hash.
func New() (token, hash string, err error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate admin token: %w", err)
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(b)
	clear(b)
	return token, Hash(token), nil
}

// Hash returns the stored form of a token.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidToken reports whether s has the form New produces.
func ValidToken(s string) bool { return tokenPattern.MatchString(s) }

// ValidHash reports whether s has the form Hash produces.
func ValidHash(s string) bool { return hashPattern.MatchString(s) }

// ValidName reports whether s can name a token: 1 to 40 lowercase letters,
// digits and dashes, not starting with a dash.
func ValidName(s string) bool { return namePattern.MatchString(s) }
