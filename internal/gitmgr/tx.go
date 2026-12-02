package gitmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Tx is a project's mirror with its lock held. Git custody uses it to run
// a push request from mirror update to push without seeding or another
// request touching the mirror in between (ADR 0029).
type Tx struct {
	m          *Mirrors
	projectID  string
	mirror     string
	knownHosts string
}

// With takes the lock of a project's mirror and calls fn with it.
func (m *Mirrors) With(ctx context.Context, projectID string, fn func(*Tx) error) error {
	mirror, knownHosts, err := m.paths(projectID)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	defer m.lock(projectID)()
	return fn(&Tx{m: m, projectID: projectID, mirror: mirror, knownHosts: knownHosts})
}

// Dir is the mirror's directory. It may not exist before Update.
func (t *Tx) Dir() string { return t.mirror }

// TempDir makes a new 0700 directory next to the mirrors, on the same file
// system, so its files can be renamed into the mirror. The caller removes
// it; NewMirrors removes leftovers of a crash.
func (t *Tx) TempDir(prefix string) (string, error) {
	switch prefix {
	case "incoming-", "quarantine-", "code-":
	default:
		return "", fmt.Errorf("mirror: unknown temporary directory prefix %q", prefix)
	}
	dir, err := os.MkdirTemp(t.m.dir, prefix)
	if err != nil {
		return "", fmt.Errorf("mirror: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("mirror: %w", err)
	}
	return dir, nil
}

// Update brings the mirror up to date with its origin. Refs outside
// refs/heads and refs/tags, such as custody's refs/wsm/*, survive it.
func (t *Tx) Update(ctx context.Context, r Repo) error {
	if r.ProjectID != t.projectID {
		return errors.New("mirror: repo of another project")
	}
	return t.m.update(ctx, r)
}

// Cmd is one git command on the mirror. git gets --git-dir=<mirror>, the
// fixed options and environment of every mirror command, and Env on top.
type Cmd struct {
	Args []string
	// Env holds extra variables, such as GIT_OBJECT_DIRECTORY. Each must
	// be NAME=value with a name starting with GIT_.
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
}

func (t *Tx) cmdEnv(c Cmd, ssh string) ([]string, error) {
	env := t.m.env(ssh)
	for _, e := range c.Env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || !strings.HasPrefix(name, "GIT_") {
			return nil, fmt.Errorf("mirror: unexpected environment entry %q", name)
		}
		env = append(env, e)
	}
	return env, nil
}

// Git runs a git command on the mirror, without ssh.
func (t *Tx) Git(ctx context.Context, c Cmd) error {
	env, err := t.cmdEnv(c, "false")
	if err != nil {
		return err
	}
	args := append([]string{"--git-dir=" + t.mirror}, c.Args...)
	return t.m.runInput(ctx, t.mirror, env, c.Stdin, c.Stdout, args...)
}

// ErrOutputTooLarge is returned by Output when git wrote more than limit
// bytes.
var ErrOutputTooLarge = errors.New("git output exceeds its limit")

// Output runs a git command on the mirror and returns its stdout, at most
// limit bytes.
func (t *Tx) Output(ctx context.Context, c Cmd, limit int) ([]byte, error) {
	out := &capped{max: limit}
	c.Stdout = out
	if err := t.Git(ctx, c); err != nil {
		return nil, err
	}
	if out.over {
		return nil, fmt.Errorf("git %s: %w", subcommand(c.Args), ErrOutputTooLarge)
	}
	return out.buf.Bytes(), nil
}

// PushPrefix is the only namespace Push writes to on a remote.
const PushPrefix = "refs/heads/agent/"

// Push pushes one object from the mirror to dst on the origin with the
// deploy key. dst must lie under refs/heads/agent/. lease is what the
// mirror last saw on dst (empty: dst must not exist), so the push fails if
// someone moved the branch since.
func (t *Tx) Push(ctx context.Context, r Repo, src, dst, lease string) error {
	if r.ProjectID != t.projectID {
		return errors.New("mirror: repo of another project")
	}
	branch, ok := strings.CutPrefix(dst, "refs/heads/")
	if !strings.HasPrefix(dst, PushPrefix) || !ok || ValidBranch(branch) != nil {
		return fmt.Errorf("mirror: refusing to push to %q", dst)
	}
	if !oidPattern.MatchString(src) || (lease != "" && !oidPattern.MatchString(lease)) {
		return errors.New("mirror: push needs object ids")
	}
	if err := t.m.validURL(r.URL); err != nil {
		return err
	}
	return t.m.withKey(r.Key, func(keyFile string) error {
		ssh, err := sshCommand(keyFile, t.knownHosts)
		if err != nil {
			return err
		}
		return t.m.run(ctx, t.mirror, t.m.env(ssh), nil, "--git-dir="+t.mirror, "push", "--quiet", "--no-verify",
			"--force-with-lease="+dst+":"+lease, "--", r.URL, src+":"+dst)
	})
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

// oidPattern matches a SHA-1 object id.
var oidPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// AllowLocalRemotes lets the mirrors use file:// and local paths as
// remotes. Only tests in other packages call it; wsm itself never does.
func (m *Mirrors) AllowLocalRemotes() {
	m.protocols = "ssh:file"
	m.validURL = func(string) error { return nil }
}
