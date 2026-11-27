// Package custody is spike 09 (S5 in docs/plan/plan-paperclip.md): a
// prototype of wsm's git custody under Paperclip. It keeps a project's
// mirror, hands the control room the code as a bundle, takes a bundle out of
// a sandbox on the agent's push request, re-signs the agent's commits with
// the owner's key and pushes them to agent/<sandbox>.
//
// git runs only on repositories this package owns, never in a directory an
// agent controls (CLAUDE.md invariant 3). Everything that comes out of a
// sandbox is untrusted input (invariant 8).
//
// This is throwaway spike code with its own module. See FINDINGS.md.
package custody

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// gitConfig disables hooks, fsmonitor and automatic maintenance for every
// git command, so nothing in a repository makes git run a program.
var gitConfig = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "credential.helper=",
}

// safePath matches the paths that may appear in GIT_SSH_COMMAND, which git
// runs through sh. Only paths this package derives itself pass.
var safePath = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)

// maxErrorTail caps the git output quoted in an error. It may come from a
// remote or from a sandbox's bundle and is untrusted.
const maxErrorTail = 4 << 10

// Git runs git with a fixed configuration and a complete environment:
// nothing is inherited, and git reads no system or user configuration.
type Git struct {
	// Bin is the git binary.
	Bin string
	// Home is HOME for git and ssh.
	Home string
	// Protocols is GIT_ALLOW_PROTOCOL for remotes. Only tests allow file.
	Protocols string
	// Timeout bounds every command.
	Timeout time.Duration
}

// Cmd describes one git command.
type Cmd struct {
	// GitDir is passed as --git-dir.
	GitDir string
	Args   []string
	// Env holds extra variables, such as GIT_OBJECT_DIRECTORY.
	Env []string
	// SSH is GIT_SSH_COMMAND; empty means "false", so no ssh can start.
	SSH    string
	Stdin  io.Reader
	Stdout io.Writer
}

func (g *Git) env(c Cmd) []string {
	ssh := c.SSH
	if ssh == "" {
		ssh = "false"
	}
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + g.Home,
		"LC_ALL=C",
		"GIT_ALLOW_PROTOCOL=" + g.Protocols,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_SSH_COMMAND=" + ssh,
	}
	return append(env, c.Env...)
}

// Run runs one git command without a shell. The error quotes at most the
// last 4 KiB of stderr, sanitized.
func (g *Git) Run(ctx context.Context, c Cmd) error {
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append([]string{}, gitConfig...)
	if c.GitDir != "" {
		args = append(args, "--git-dir="+c.GitDir)
	}
	args = append(args, c.Args...)
	cmd := exec.CommandContext(ctx, g.Bin, args...)
	cmd.Dir = "/"
	cmd.Env = g.env(c)
	cmd.Stdin = c.Stdin
	cmd.Stdout = c.Stdout
	errOut := &tail{max: maxErrorTail}
	cmd.Stderr = errOut
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return fmt.Errorf("git %s: %w: %s", subcommand(c.Args), err, errOut)
	}
	return nil
}

// Output runs a git command and returns its stdout, at most limit bytes.
func (g *Git) Output(ctx context.Context, c Cmd, limit int) ([]byte, error) {
	out := &capped{max: limit}
	c.Stdout = out
	if err := g.Run(ctx, c); err != nil {
		return nil, err
	}
	if out.over {
		return nil, fmt.Errorf("git %s: output exceeds %d bytes", subcommand(c.Args), limit)
	}
	return out.buf.Bytes(), nil
}

func subcommand(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return "command"
}

// capped keeps the first max bytes and records whether there was more.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

// tail keeps the last max bytes written to it.
type tail struct {
	buf []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tail) String() string { return Sanitize(string(t.buf)) }

// Sanitize makes untrusted output safe to print: invalid UTF-8 and control
// characters other than newline and tab become '?'.
func Sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		control := r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0)
		if r == utf8.RuneError || (control && r != '\n' && r != '\t') {
			r = '?'
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

var (
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	oidPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	slugPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	segPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
)

// MaxBranch is the longest branch name accepted.
const MaxBranch = 200

// ValidBranch checks a branch name: a strict subset of what git
// check-ref-format allows for refs/heads/<name>, as in wsm's gitmgr.
func ValidBranch(s string) error {
	bad := func(why string) error { return fmt.Errorf("branch %q: %s", Sanitize(s), why) }
	switch {
	case len(s) == 0 || len(s) > MaxBranch:
		return bad(fmt.Sprintf("must be 1-%d bytes", MaxBranch))
	case !branchPattern.MatchString(s):
		return bad("use letters, digits and . _ / -")
	case strings.HasPrefix(s, "-"):
		return bad("starts with a dash")
	case strings.Contains(s, ".."):
		return bad("contains ..")
	case strings.HasSuffix(s, "."):
		return bad("ends with a dot")
	case s == "HEAD":
		return bad("is HEAD")
	}
	for _, c := range strings.Split(s, "/") {
		if c == "" || strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock") {
			return bad("has an empty, dot-led or .lock component")
		}
	}
	return nil
}

// ValidRepoDir checks the repo argument of push_request: a path relative to
// /workspace, empty for /workspace itself. Each segment starts with a
// letter, digit or underscore, so "." and ".." cannot occur.
func ValidRepoDir(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > 200 {
		return errors.New("repo: longer than 200 bytes")
	}
	segs := strings.Split(s, "/")
	if len(segs) > 16 {
		return errors.New("repo: more than 16 segments")
	}
	for _, seg := range segs {
		if !segPattern.MatchString(seg) {
			return fmt.Errorf("repo: segment %q is not allowed; use a path relative to /workspace", Sanitize(seg))
		}
	}
	return nil
}
