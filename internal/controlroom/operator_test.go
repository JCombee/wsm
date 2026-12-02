package controlroom

import (
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestOperatorHeaders(t *testing.T) {
	s, err := NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	op := Operator{StackID: "app", CompanyName: "App", UserID: "wsm-owner", Email: "owner@wsm.invalid", Name: "wsm owner"}
	h, err := op.Headers(s)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"x-paperclip-cloud-tenant-token":           s.TenantToken,
		"x-paperclip-cloud-user-id":                "wsm-owner",
		"x-paperclip-cloud-user-email":             "owner@wsm.invalid",
		"x-paperclip-cloud-user-name":              "wsm owner",
		"x-paperclip-cloud-stack-id":               "app",
		"x-paperclip-cloud-stack-role":             "owner",
		"x-paperclip-cloud-paperclip-company-name": "App",
	}
	if len(h) != len(want) {
		t.Errorf("%d headers, want %d", len(h), len(want))
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	for _, bad := range []Operator{
		{StackID: "", CompanyName: "App", UserID: "u", Email: "e", Name: "n"},
		{StackID: "app", CompanyName: "App\r\nX-Evil: 1", UserID: "u", Email: "e", Name: "n"},
		{StackID: "app", CompanyName: "App", UserID: "u", Email: "e", Name: strings.Repeat("n", 129)},
		{StackID: "app", CompanyName: "Äpp", UserID: "u", Email: "e", Name: "n"},
	} {
		if _, err := bad.Headers(s); err == nil {
			t.Errorf("Headers accepted %+v", bad)
		}
	}
	if _, err := op.Headers(Secrets{}); err == nil {
		t.Error("Headers accepted empty secrets")
	}
}

// TestPinsMatchContainerfile keeps the pins in Go equal to the defaults in
// deploy/controlroom/Containerfile.
func TestPinsMatchContainerfile(t *testing.T) {
	data, err := os.ReadFile("../../deploy/controlroom/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	cf := string(data)
	for _, line := range []string{"ARG BASE=" + BaseImage, "ARG PAPERCLIP_VERSION=" + PaperclipVersion} {
		if !strings.Contains(cf, "\n"+line+"\n") {
			t.Errorf("Containerfile lacks %q", line)
		}
	}
	if !strings.Contains(S3ImageRef, "@sha256:") || !strings.Contains(BaseImage, "@sha256:") {
		t.Error("an image is not pinned by digest")
	}
}

// TestContainerfilePatchesPaperclip checks that the image patches
// Paperclip's server (ADR 0026) right after installing it, and that the
// patches were checked against the pinned Paperclip version.
func TestContainerfilePatchesPaperclip(t *testing.T) {
	data, err := os.ReadFile("../../deploy/controlroom/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	cf := string(data)
	install := strings.Index(cf, `"paperclipai@${PAPERCLIP_VERSION}"`)
	patch := strings.Index(cf, "RUN node /opt/wsm-build/paperclip-patches.mjs /opt/paperclip/lib/node_modules/paperclipai/node_modules/@paperclipai/server")
	lock := strings.Index(cf, "# The lock must parse")
	if install < 0 || patch < 0 || lock < 0 || !(install < patch && patch < lock) {
		t.Errorf("Containerfile must patch the server between the install (%d) and the lock check (%d); patch at %d", install, lock, patch)
	}
	script, err := os.ReadFile("../../deploy/controlroom/paperclip-patches.mjs")
	if err != nil {
		t.Fatal(err)
	}
	if want := `const VERSION = "` + PaperclipVersion + `";`; !strings.Contains(string(script), want) {
		t.Errorf("paperclip-patches.mjs lacks %q", want)
	}
}

// TestContainerfileManagedConfig parses the managed config the way the
// image's environment holds it: valid JSON, the pinned catalog version, the
// wsm plugin and environment, and the managed features (duplex and
// isolated workspaces on).
func TestContainerfileManagedConfig(t *testing.T) {
	data, err := os.ReadFile("../../deploy/controlroom/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ENV PAPERCLIP_MANAGED_CONFIG="((?:[^"\\]|\\.)*)"`).FindSubmatch(data)
	if m == nil {
		t.Fatal("no PAPERCLIP_MANAGED_CONFIG in the Containerfile")
	}
	raw := strings.ReplaceAll(strings.ReplaceAll(string(m[1]), `\"`, `"`), "${PAPERCLIP_VERSION}", PaperclipVersion)
	var c struct {
		V              int             `json:"v"`
		Mode           string          `json:"mode"`
		CatalogVersion string          `json:"catalogVersion"`
		Features       map[string]bool `json:"features"`
		Plugins        struct {
			AutoInstall []string `json:"autoInstall"`
		} `json:"plugins"`
		Environments []struct {
			Name     string         `json:"name"`
			Provider string         `json:"provider"`
			Config   map[string]any `json:"config"`
		} `json:"environments"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("managed config %s: %v", raw, err)
	}
	want := map[string]bool{"enableManagedSandboxOnly": true, "enableOwnerInstanceAdmin": true, "enableSandboxDuplexBridge": true,
		"enableIsolatedWorkspaces": true}
	if c.V != 1 || c.Mode != "cloud" || c.CatalogVersion != PaperclipVersion || !maps.Equal(c.Features, want) ||
		!slices.Equal(c.Plugins.AutoInstall, []string{"wsm"}) || len(c.Environments) != 1 ||
		c.Environments[0].Name != "wsm" || c.Environments[0].Provider != "wsm" || len(c.Environments[0].Config) != 0 {
		t.Errorf("managed config %+v", c)
	}
}
