package admintoken

import (
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	tok, hash, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, Prefix) || !ValidToken(tok) {
		t.Errorf("token %q has the wrong form", tok)
	}
	if hash != Hash(tok) || !ValidHash(hash) {
		t.Errorf("hash %q does not belong to the token", hash)
	}
	if strings.Contains(hash, tok) {
		t.Error("the hash contains the token")
	}
	tok2, _, _ := New()
	if tok == tok2 {
		t.Error("two tokens are equal")
	}
}

func TestValid(t *testing.T) {
	good := "wsma_" + strings.Repeat("A", 43)
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{good, true},
		{good + "x", false},
		{good[:len(good)-1], false},
		{strings.Repeat("A", 43), false}, // a sandbox-MCP token
		{"wsmb_" + strings.Repeat("A", 43), false},
		{"wsma_" + strings.Repeat("A", 42) + "=", false},
		{"", false},
	} {
		if got := ValidToken(tc.in); got != tc.want {
			t.Errorf("ValidToken(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"laptop", true}, {"claude-code-2", true}, {"a", true},
		{"", false}, {"-a", false}, {"A", false}, {"a b", false}, {strings.Repeat("a", 41), false},
	} {
		if got := ValidName(tc.in); got != tc.want {
			t.Errorf("ValidName(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
