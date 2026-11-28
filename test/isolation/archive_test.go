//go:build isolation

package isolation

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/sandbox"
	"github.com/JCombee/wsm/internal/tenant"
)

// TestTenantArchive checks the archive route (ADR 0027): a control room
// gets only what wsm checked out of a sandbox. A symlink out of the tree
// is refused before a byte goes out; a member named with ".." from a tar
// the sandbox controls breaks the stream; both land in the audit.
func TestTenantArchive(t *testing.T) {
	ctx := ctxService(t)
	a := tenants(t).a
	sb := a.create(ctx, t, "{}")
	got, ok, err := findSandbox(ctx, a.project.slug, sb.ID)
	if err != nil || !ok {
		t.Fatalf("sandbox %s in the owner's API: %v %v", sb.ID, ok, err)
	}
	container := sandbox.WorkContainer(got.ID)
	archive := func(spec tenant.ArchiveSpec) tenantResp {
		t.Helper()
		b, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		return a.call(ctx, t, "POST", "sandboxes/"+sb.ID+"/archive", string(b))
	}
	execIn := func(script string) {
		t.Helper()
		r := a.exec(ctx, t, sb.ID, tenant.ExecSpec{Argv: []string{"bash", "-c", script}, TimeoutSeconds: 60}, "", 0)
		if r.Exit == nil || r.Exit.Code == nil || *r.Exit.Code != 0 {
			t.Fatalf("exec %q: %d %s %s %+v", script, r.Status, r.Body, r.Stderr, r.Exit)
		}
	}

	// A plain tree comes out whole: a hard link as a file of its own.
	execIn("mkdir -p /workspace/arch/src && echo hi > /workspace/arch/src/a.txt && " +
		"ln -s src/a.txt /workspace/arch/link && ln /workspace/arch/src/a.txt /workspace/arch/hard")
	r := archive(tenant.ArchiveSpec{Path: "/workspace/arch", TimeoutSeconds: 60})
	if r.Status != http.StatusOK || r.BodyErr != "" || len(r.Raw) < 1024 {
		t.Fatalf("plain tree: %d %q %s", r.Status, r.BodyErr, r.Body)
	}
	if !bytes.Equal(r.Raw[len(r.Raw)-1024:], make([]byte, 1024)) {
		t.Error("plain tree: no end marker")
	}
	var names []string
	tr := tar.NewReader(bytes.NewReader(r.Raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("plain tree: %v", err)
		}
		names = append(names, h.Name)
		if h.Name == "hard" {
			body, _ := io.ReadAll(tr)
			if h.Typeflag != tar.TypeReg || string(body) != "hi\n" || h.Uid != 0 || h.Uname != "" {
				t.Errorf("hard link came out as %+v with %q", h, body)
			}
		}
	}
	slices.Sort(names)
	if want := []string{"hard", "link", "src/", "src/a.txt"}; !slices.Equal(names, want) {
		t.Errorf("plain tree: %q, want %q", names, want)
	}

	// A symlink out of the tree: refused, and nothing of the tree went out.
	execIn("mkdir -p /workspace/evil && echo x > /workspace/evil/f && ln -s /etc /workspace/evil/etc")
	head := auditHead(ctx, t)
	r = archive(tenant.ArchiveSpec{Path: "/workspace/evil", TimeoutSeconds: 60})
	if r.Status != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "absolute path") || len(r.Raw) != 0 {
		t.Errorf("symlink to /etc: %d %s (%d tar bytes)", r.Status, r.Body, len(r.Raw))
	}
	ev, found := findEvent(auditAfter(ctx, t, head), "tenant.archive.end", "denied")
	if !found || !strings.Contains(ev.Args, `"reason":"refused"`) || !strings.Contains(ev.Args, `"path":"/workspace/evil"`) {
		t.Errorf("symlink to /etc: audit end line %+v (found %v)", ev, found)
	}

	// The sandbox's own tar: here the test puts one in place that sends a
	// crafted archive, a stand-in for a tar the agent controls. Its member
	// with ".." comes after 100 KiB, so the answer has begun: wsm breaks it.
	dir, err := os.MkdirTemp(s.tmp, "archive-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var crafted bytes.Buffer
	tw := tar.NewWriter(&crafted)
	big := bytes.Repeat([]byte("a"), 100<<10)
	tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(big))})
	tw.Write(big)
	tw.WriteHeader(&tar.Header{Name: "../escaped", Typeflag: tar.TypeReg, Mode: 0o644, Size: 8})
	tw.Write([]byte("escaped\n"))
	tw.Close()
	files := map[string]struct {
		data []byte
		mode os.FileMode
		dest string
	}{
		"crafted.tar": {crafted.Bytes(), 0o644, "/opt/crafted.tar"},
		"tar":         {[]byte("#!/bin/sh\nexec cat /opt/crafted.tar\n"), 0o755, "/usr/local/bin/tar"},
	}
	for name, f := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, f.data, f.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, f.mode); err != nil {
			t.Fatal(err)
		}
		if out, err := asUser(ctx, a.project, "podman", "cp", p, container+":"+f.dest); err != nil {
			t.Fatalf("podman cp %s: %v: %s", name, err, out)
		}
	}
	t.Cleanup(func() {
		asUser(context.Background(), a.project, "podman", "exec", "--user", "0", container, "rm", "-f", "/usr/local/bin/tar", "/opt/crafted.tar")
	})
	head = auditHead(ctx, t)
	r = archive(tenant.ArchiveSpec{Path: "/workspace", TimeoutSeconds: 60})
	if r.Status != http.StatusOK || r.BodyErr == "" {
		t.Errorf("crafted archive: status %d, read error %q: the stream was not broken", r.Status, r.BodyErr)
	}
	if bytes.Contains(r.Raw, []byte("escaped")) {
		t.Error("crafted archive: the member with .. came out")
	}
	if len(r.Raw) >= 1024 && bytes.Equal(r.Raw[len(r.Raw)-1024:], make([]byte, 1024)) {
		t.Error("crafted archive: the broken stream ends with an end marker")
	}
	ev, found = findEvent(auditAfter(ctx, t, head), "tenant.archive.end", "denied")
	if !found || !strings.Contains(ev.Args, `"reason":"refused"`) || !strings.Contains(ev.Args, `"bytes_sent":`) {
		t.Errorf("crafted archive: audit end line %+v (found %v)", ev, found)
	}
	if strings.Contains(ev.Args, "escaped") {
		t.Errorf("the audit holds a member name: %s", ev.Args)
	}
}
