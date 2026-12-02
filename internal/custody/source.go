package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/podman"
)

// execUser is the sandbox's non-root user (CLAUDE.md invariant 9).
const execUser = "1000:1000"

// maxExecStderr caps the sandbox's stderr quoted in an error.
const maxExecStderr = 2 << 10

// PodmanSource runs git in a sandbox's work container through its
// project's Podman socket, as seeding does (ADR 0010): a fixed argv, no
// shell, as 1000:1000.
type PodmanSource struct {
	// Podman returns a client for the Podman socket of a project UID.
	Podman func(uid int) *podman.Client
	// Container names a sandbox's work container.
	Container func(sandboxID string) string
}

// checkDir accepts only the directories ValidRepoDir allows below
// /workspace.
func checkDir(dir string) error {
	rest, ok := strings.CutPrefix(dir, WorkspaceDir)
	if !ok || (rest != "" && !strings.HasPrefix(rest, "/")) || path.Clean(dir) != dir {
		return errors.New("invalid repository directory")
	}
	return ValidRepoDir(strings.TrimPrefix(rest, "/"))
}

// run runs argv in the sandbox, copies stdout to out and returns the exit
// code and the sanitized tail of stderr. An error from out ends the exec.
func (s PodmanSource) run(ctx context.Context, p db.Project, sb db.Sandbox, argv []string, out io.Writer) (int, string, error) {
	c := s.Podman(p.LinuxUID)
	defer c.Close()
	sess, err := c.StartExec(ctx, s.Container(sb.ID), podman.ExecConfig{
		AttachStdout: true, AttachStderr: true, Cmd: argv, User: execUser, WorkingDir: "/",
		Env: []string{"GIT_TERMINAL_PROMPT=0", "LC_ALL=C"},
	})
	if err != nil {
		return 0, "", err
	}
	defer sess.Close()
	stop := context.AfterFunc(ctx, func() { sess.Close() })
	defer stop()
	stderr := &tailBuf{max: maxExecStderr}
	err = sess.Demux(func(stream int, b []byte) error {
		if stream == podman.StreamStdout {
			_, err := out.Write(b)
			return err
		}
		_, _ = stderr.Write(b)
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return 0, "", fmt.Errorf("exec: %w", ctx.Err())
		}
		return 0, "", err
	}
	code, err := sess.Wait(ctx)
	if err != nil {
		return 0, "", err
	}
	return code, gitmgr.Sanitize(string(stderr.buf)), nil
}

// Tip implements Source.
func (s PodmanSource) Tip(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string) (string, error) {
	if err := checkDir(dir); err != nil {
		return "", err
	}
	if err := gitmgr.ValidBranch(branch); err != nil {
		return "", err
	}
	out := &capBuf{max: 128}
	code, stderr, err := s.run(ctx, p, sb, []string{"git", "-C", dir, "rev-parse", "--verify", "--quiet",
		"refs/heads/" + branch + "^{commit}"}, out)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("no branch %s in %s (exit %d) %s", branch, dir, code, stderr)
	}
	return strings.TrimSpace(string(out.buf)), nil
}

// Has implements Source.
func (s PodmanSource) Has(ctx context.Context, p db.Project, sb db.Sandbox, dir, oid string) (bool, error) {
	if err := checkDir(dir); err != nil {
		return false, err
	}
	if !oidPattern.MatchString(oid) {
		return false, errors.New("invalid object id")
	}
	code, _, err := s.run(ctx, p, sb, []string{"git", "-C", dir, "cat-file", "-e", oid + "^{commit}"}, io.Discard)
	return err == nil && code == 0, err
}

// Bundle implements Source.
func (s PodmanSource) Bundle(ctx context.Context, p db.Project, sb db.Sandbox, dir, branch string, exclude []string, w io.Writer) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	if err := gitmgr.ValidBranch(branch); err != nil {
		return err
	}
	argv := []string{"git", "-C", dir, "bundle", "create", "--quiet", "-", "refs/heads/" + branch}
	for _, oid := range exclude {
		if !oidPattern.MatchString(oid) {
			return errors.New("invalid object id")
		}
		argv = append(argv, "^"+oid)
	}
	code, stderr, err := s.run(ctx, p, sb, argv, w)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("git bundle create exited %d: %s", code, stderr)
	}
	return nil
}

// tailBuf keeps the last max bytes written to it.
type tailBuf struct {
	buf []byte
	max int
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

// capBuf keeps at most max bytes and fails beyond them.
type capBuf struct {
	buf []byte
	max int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if len(c.buf)+len(p) > c.max {
		return 0, errors.New("output too long")
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}
