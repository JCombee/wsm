package custody

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidBranchAndRepo(t *testing.T) {
	branches := []struct {
		in string
		ok bool
	}{
		{"main", true}, {"feature/x-1", true}, {"paperclip/iss_12", true},
		{"", false}, {"-x", false}, {"a..b", false}, {"../x", false}, {"x.", false}, {"HEAD", false},
		{"a//b", false}, {".hidden", false}, {"x.lock", false}, {"a b", false}, {"a\nb", false}, {strings.Repeat("a", 201), false},
	}
	for _, c := range branches {
		if got := ValidBranch(c.in) == nil; got != c.ok {
			t.Errorf("ValidBranch(%q) = %v, want %v", c.in, got, c.ok)
		}
	}
	repos := []struct {
		in string
		ok bool
	}{
		{"", true}, {"paperclip", true}, {"a/b_c/d-e.f", true},
		{"..", false}, {"../etc", false}, {"/etc", false}, {"a/../b", false}, {"./a", false}, {"a//b", false}, {"-a", false}, {"a b", false},
	}
	for _, c := range repos {
		if got := ValidRepoDir(c.in) == nil; got != c.ok {
			t.Errorf("ValidRepoDir(%q) = %v, want %v", c.in, got, c.ok)
		}
	}
}

const oidA = "1111111111111111111111111111111111111111"
const oidB = "2222222222222222222222222222222222222222"

func TestParseBundleHeader(t *testing.T) {
	cases := []struct {
		name, in, err string
		refs, pre     int
	}{
		{"one ref", "# v2 git bundle\n" + oidA + " refs/heads/main\n\nPACK", "", 1, 0},
		{"prerequisite", "# v2 git bundle\n-" + oidB + " some subject\n" + oidA + " refs/heads/work\n\nPACK", "", 1, 1},
		{"v3", "# v3 git bundle\n@object-format=sha256\n" + oidA + " refs/heads/main\n\nPACK", "not a v2", 0, 0},
		{"two refs", "# v2 git bundle\n" + oidA + " refs/heads/main\n" + oidB + " refs/heads/x\n\nPACK", "more than one ref", 0, 0},
		{"tag ref", "# v2 git bundle\n" + oidA + " refs/tags/v1\n\nPACK", "only refs/heads", 0, 0},
		{"HEAD ref", "# v2 git bundle\n" + oidA + " HEAD\n\nPACK", "only refs/heads", 0, 0},
		{"bad branch", "# v2 git bundle\n" + oidA + " refs/heads/a..b\n\nPACK", "only refs/heads", 0, 0},
		{"no ref", "# v2 git bundle\n\nPACK", "no ref", 0, 0},
		{"short oid", "# v2 git bundle\n1234 refs/heads/main\n\nPACK", "invalid ref line", 0, 0},
		{"bad prerequisite", "# v2 git bundle\n-xyz\n" + oidA + " refs/heads/main\n\nPACK", "invalid prerequisite", 0, 0},
		{"NUL", "# v2 git bundle\n" + oidA + " refs/heads/ma\x00in\n\nPACK", "NUL", 0, 0},
		{"CR", "# v2 git bundle\r\n" + oidA + " refs/heads/main\n\nPACK", "NUL or CR", 0, 0},
		{"no pack", "# v2 git bundle\n" + oidA + " refs/heads/main\n\nKCAP", "no pack", 0, 0},
		{"ends early", "# v2 git bundle\n" + oidA + " refs/heads/main\n", "ends early", 0, 0},
		{"long line", "# v2 git bundle\n" + oidA + " refs/heads/" + strings.Repeat("a", 5000) + "\n\nPACK", "too long", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := ParseBundleHeader(bufio.NewReaderSize(strings.NewReader(c.in), maxHeaderLine+16))
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(h.Refs) != c.refs || len(h.Prereqs) != c.pre {
				t.Fatalf("refs %d prereqs %d", len(h.Refs), len(h.Prereqs))
			}
			if want := int64(strings.Index(c.in, "PACK")); h.Size != want {
				t.Fatalf("size %d, want %d", h.Size, want)
			}
		})
	}
}

const author = "agent <agent@example.invalid> 1764150000 +0100"

func TestParseCommit(t *testing.T) {
	base := "tree " + oidA + "\nparent " + oidB + "\nauthor " + author + "\ncommitter agent <agent@example.invalid> 1764150001 +0100\n"
	sig := "gpgsig -----BEGIN SSH SIGNATURE-----\n abc\n -----END SSH SIGNATURE-----\n"
	cases := []struct {
		name, in, err string
	}{
		{"plain", base + "\nmsg\n", ""},
		{"no parent", "tree " + oidA + "\nauthor " + author + "\ncommitter " + author + "\n\nroot\n", ""},
		{"merge", "tree " + oidA + "\nparent " + oidA + "\nparent " + oidB + "\nauthor " + author + "\ncommitter " + author + "\n\nm\n", ""},
		{"encoding", base + "encoding ISO-8859-1\n\nmsg\n", ""},
		{"signed", base + sig + "\nmsg\n", ""},
		{"signed sha256", base + strings.Replace(sig, "gpgsig", "gpgsig-sha256", 1) + "\nmsg\n", ""},
		{"empty message", base + "\n", ""},
		{"mergetag", base + "mergetag object " + oidA + "\n type commit\n\nmsg\n", "mergetag"},
		{"unknown header", base + "x-evil yes\n\nmsg\n", "unknown or misplaced"},
		{"continuation", base + " stray\n\nmsg\n", "continuation"},
		{"encoding after sig", base + sig + "encoding UTF-8\n\nmsg\n", "unknown or misplaced"},
		{"NUL", base + "\nm\x00sg\n", "NUL"},
		{"no blank line", base, "no blank line"},
		{"bad tree", "tree xyz\nauthor " + author + "\ncommitter " + author + "\n\nm\n", "tree line"},
		{"no author", "tree " + oidA + "\ncommitter " + author + "\n\nm\n", "author"},
		{"bad ident", "tree " + oidA + "\nauthor a <b> c\ncommitter " + author + "\n\nm\n", "author"},
		{"angle in name", "tree " + oidA + "\nauthor a<x <b> 1 +0000\ncommitter " + author + "\n\nm\n", "author"},
		{"tree twice", "tree " + oidA + "\ntree " + oidA + "\nauthor " + author + "\ncommitter " + author + "\n\nm\n", "author"},
		{"parent after author", "tree " + oidA + "\nauthor " + author + "\nparent " + oidB + "\ncommitter " + author + "\n\nm\n", "committer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseCommit([]byte(c.in))
			if c.err == "" && err != nil {
				t.Fatal(err)
			}
			if c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
				t.Fatalf("err = %v, want %q", err, c.err)
			}
		})
	}
}

func TestRewriteKeepsAuthorAndDate(t *testing.T) {
	raw := "tree " + oidA + "\nparent " + oidB + "\nauthor " + author + "\ncommitter mallory <m@x> 1764150001 +0100\n" +
		"gpgsig -----BEGIN SSH SIGNATURE-----\n old\n -----END SSH SIGNATURE-----\n\nsubject\n\nbody\n"
	c, err := ParseCommit([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := string(c.Rewrite([]string{oidA}, Owner{Name: "Owner", Email: "owner@example.invalid"}))
	want := "tree " + oidA + "\nparent " + oidA + "\nauthor " + author + "\ncommitter Owner <owner@example.invalid> 1764150001 +0100\n\nsubject\n\nbody\n"
	if got != want {
		t.Fatalf("rewrite:\n%s\nwant:\n%s", got, want)
	}
	signed, err := AddSignature([]byte(got), []byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"))
	if err != nil {
		t.Fatal(err)
	}
	wantSigned := strings.Replace(want, "\n\nsubject", "\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nsubject", 1)
	if string(signed) != wantSigned {
		t.Fatalf("signed:\n%s\nwant:\n%s", signed, wantSigned)
	}
	if (Owner{Name: "a<b", Email: "x"}).Check() == nil || (Owner{Name: "a", Email: "x y"}).Check() == nil {
		t.Fatal("bad owner accepted")
	}
}

func TestPolicy(t *testing.T) {
	p := Policy{Patterns: DefaultSensitive}
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want bool
	}{
		{".github/workflows/ci.yml", true}, {".github/workflows/sub/x.yaml", true}, {".github/CODEOWNERS", false},
		{".gitlab-ci.yml", true}, {"sub/.gitlab-ci.yml", true}, {"Dockerfile", true}, {"svc/Dockerfile", true},
		{"svc/Dockerfile.prod", true}, {"Makefile", true}, {"src/Makefile", true}, {".husky/pre-commit", true},
		{"app/etc/config.php", true}, {"x/app/etc/config.php", false}, {".env.example", true}, {"api/.env.example", true},
		{".gitmodules", true}, {"src/main.go", false}, {"README.md", false}, {"docs/Makefile.md", false}, {"compose.yaml", true},
	}
	for _, c := range cases {
		if got := p.Sensitive(c.path); got != c.want {
			t.Errorf("Sensitive(%q) = %v, want %v", c.path, got, c.want)
		}
	}
	for _, bad := range []string{"/abs", "a/**/b", "../x", "[", ""} {
		if (Policy{Patterns: []string{bad}}).Check() == nil {
			t.Errorf("pattern %q accepted", bad)
		}
	}
	v := p.Classify([]Change{
		{OldMode: "000000", NewMode: "100644", Status: "A", Path: "src/a.go"},
		{OldMode: "000000", NewMode: "160000", Status: "A", Path: "vendor/lib"},
		{OldMode: "000000", NewMode: "120000", Status: "A", Path: "link"},
		{OldMode: "100644", NewMode: "100644", Status: "M", Path: "Makefile"},
		{OldMode: "100644", NewMode: "100644", Status: "M", Path: "Makefile"},
	})
	if strings.Join(v.Sensitive, ",") != "Makefile,vendor/lib" || v.Paths != 4 || v.Symlinks != 1 {
		t.Fatalf("verdict %+v", v)
	}
}

func TestParseRawDiff(t *testing.T) {
	in := ":000000 100644 " + strings.Repeat("0", 40) + " " + oidA + " A\x00a b.txt\x00:100644 160000 " + oidA + " " + oidB + " T\x00sub\x00"
	got, err := ParseRawDiff([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Path != "a b.txt" || got[1].NewMode != "160000" || got[1].Status != "T" {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{"x\x00", ":1 2 3\x00p\x00", ":000000 100644 a b A\x00"} {
		if _, err := ParseRawDiff([]byte(bad)); err == nil {
			t.Errorf("ParseRawDiff(%q) accepted", bad)
		}
	}
}

func TestSSHSIGVerifiesWithSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	k, err := LoadOrCreateKey(filepath.Join(dir, "seed"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(filepath.Join(dir, "seed"))
	if err != nil || k2.AuthorizedKey() != k.AuthorizedKey() {
		t.Fatal("reloading the seed gave another key")
	}
	msg := []byte("tree x\n\nhello\n")
	sig := k.SignSSHSIG("git", msg)
	if !bytes.Equal(sig, k.SignSSHSIG("git", msg)) {
		t.Fatal("signature is not deterministic")
	}
	os.WriteFile(filepath.Join(dir, "sig"), sig, 0o600)
	os.WriteFile(filepath.Join(dir, "allowed"), []byte(`owner@example.invalid namespaces="git" `+k.AuthorizedKey()+"\n"), 0o600)
	verify := func(ns string, m []byte) error {
		cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", filepath.Join(dir, "allowed"), "-I", "owner@example.invalid", "-n", ns, "-s", filepath.Join(dir, "sig"))
		cmd.Stdin = bytes.NewReader(m)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return &exec.ExitError{Stderr: out}
		}
		return nil
	}
	if err := verify("git", msg); err != nil {
		t.Fatalf("ssh-keygen refused a good signature: %v", err)
	}
	if verify("git", []byte("tree x\n\nhellO\n")) == nil {
		t.Fatal("ssh-keygen accepted a changed message")
	}
	if verify("file", msg) == nil {
		t.Fatal("ssh-keygen accepted another namespace")
	}
	// The OpenSSH private key must load in ssh-keygen and give our public key.
	os.WriteFile(filepath.Join(dir, "id"), k.OpenSSHPrivate("c"), 0o600)
	out, err := exec.Command("ssh-keygen", "-y", "-f", filepath.Join(dir, "id")).Output()
	if err != nil || !strings.HasPrefix(string(out), k.AuthorizedKey()) {
		t.Fatalf("ssh-keygen -y: %v %q", err, out)
	}
	os.Chmod(filepath.Join(dir, "seed"), 0o644)
	if _, err := LoadOrCreateKey(filepath.Join(dir, "seed")); err == nil {
		t.Fatal("a world-readable seed was accepted")
	}
}

func TestAuditChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := a.Log(Event{Actor: "t", Kind: "test", Decision: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	a.Close()
	a, err = OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	a.Log(Event{Actor: "t", Kind: "test", Decision: "ok"})
	a.Close()
	f, _ := os.Open(path)
	_, n, err := VerifyAudit(f)
	f.Close()
	if err != nil || n != 4 {
		t.Fatalf("verify: %d %v", n, err)
	}
	data, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(data, []byte(`"decision":"ok"`), []byte(`"decision":"no"`), 1), 0o600)
	f, _ = os.Open(path)
	_, _, err = VerifyAudit(f)
	f.Close()
	if err == nil {
		t.Fatal("a changed line passed")
	}
}
