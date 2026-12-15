package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/admintoken"
)

func TestAdminTokens(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	_, hash, err := admintoken.New()
	if err != nil {
		t.Fatal(err)
	}
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	cases := []struct {
		name    string
		expires *time.Time
		revoke  bool
		want    bool // found by hash
	}{
		{"plain", nil, false, true},
		{"future", &future, false, true},
		{"expired", &past, false, false},
		{"revoked", nil, true, false},
	}
	hashes := map[string]string{}
	for _, tc := range cases {
		_, h, _ := admintoken.New()
		hashes[tc.name] = h
		if _, err := s.CreateAdminToken(ctx, tc.name, h, tc.expires); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.revoke {
			if err := s.RevokeAdminToken(ctx, tc.name); err != nil {
				t.Fatalf("%s: revoke: %v", tc.name, err)
			}
		}
	}
	for _, tc := range cases {
		got, err := s.AdminTokenByHash(ctx, hashes[tc.name])
		switch {
		case tc.want && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want && got.TokenHash != hashes[tc.name]:
			t.Errorf("%s: TokenHash = %q", tc.name, got.TokenHash)
		case tc.want && got.Name != tc.name:
			t.Errorf("%s: found %q", tc.name, got.Name)
		case !tc.want && !errors.Is(err, ErrNotFound):
			t.Errorf("%s: err = %v, want ErrNotFound", tc.name, err)
		}
	}
	if _, err := s.AdminTokenByHash(ctx, hash); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown hash: err = %v, want ErrNotFound", err)
	}
	if n, err := s.ActiveAdminTokens(ctx); err != nil || n != 2 {
		t.Errorf("ActiveAdminTokens = %d, %v; want 2", n, err)
	}

	// A taken name is a conflict, also when the token is revoked.
	if _, err := s.CreateAdminToken(ctx, "revoked", hash, nil); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: err = %v, want ErrConflict", err)
	}
	if _, err := s.CreateAdminToken(ctx, "Bad Name", hash, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad name: err = %v, want ErrInvalid", err)
	}
	if _, err := s.CreateAdminToken(ctx, "ok", "nothex", nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad hash: err = %v, want ErrInvalid", err)
	}

	// Revoking twice keeps the first time; an unknown name is not found.
	first := s.Now()
	now = now.Add(time.Minute)
	if err := s.RevokeAdminToken(ctx, "revoked"); err != nil {
		t.Fatal(err)
	}
	ts, err := s.AdminTokens(ctx)
	if err != nil || len(ts) != 4 {
		t.Fatalf("AdminTokens = %d, %v", len(ts), err)
	}
	for _, x := range ts {
		if x.Name == "revoked" && (x.RevokedAt == nil || !x.RevokedAt.Equal(first)) {
			t.Errorf("revoked_at = %v, want %v", x.RevokedAt, first)
		}
	}
	if err := s.RevokeAdminToken(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke unknown: err = %v", err)
	}

	// Touch sets last_used_at; the hash is stored only as a hash.
	id := ts[0].ID
	if err := s.TouchAdminToken(ctx, id); err != nil {
		t.Fatal(err)
	}
	ts, _ = s.AdminTokens(ctx)
	if ts[0].LastUsedAt == nil {
		t.Error("last_used_at not set")
	}
	var stored string
	if err := s.DB.QueryRowContext(ctx, `SELECT token_hash FROM admin_tokens WHERE name = 'plain'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !admintoken.ValidHash(stored) || strings.HasPrefix(stored, admintoken.Prefix) {
		t.Errorf("stored value %q is not a hash", stored)
	}
}
