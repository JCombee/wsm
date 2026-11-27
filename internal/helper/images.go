package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
)

// The build user builds the control room image and pulls the object store
// image, because a control room's user has no internet (ADR 0023, 0025).
// Its name and home are fixed; its UID comes from passwd.
const (
	BuildUser = "wsm-build"
	BuildHome = "/var/lib/wsm-build"
	// BuildContextDir is the build context of the control room image:
	// deploy/controlroom and integrations/paperclip-provider, as install.sh
	// copies them. Only root may write it.
	BuildContextDir = "/usr/local/share/wsm/controlroom"
	// BuildTag names the build user's latest control room image. Each
	// build also gets a tag of its own ID (see buildIDTag).
	BuildTag = "localhost/wsm-control-room:build"
)

// The tags a control room's user gives its approved images, so that a
// prune cannot take them while the pod is down.
const (
	ApprovedImageTag   = "localhost/wsm-control-room:approved"
	ApprovedS3ImageTag = "localhost/wsm-cr-s3:approved"
)

const (
	// buildMaxSec bounds one build or pull of the build user. The image
	// took 7 minutes on the small VM (spike 07).
	buildMaxSec = 50 * 60
	// transferMaxSec bounds one podman save or load.
	transferMaxSec = 30 * 60
	// maxImageArchive caps the bytes of one image the helper moves. The
	// control room image is about 3.2 GiB.
	maxImageArchive = 8 << 30
	// maxContextEntries caps the files and directories of the build
	// context.
	maxContextEntries = 1000
	// maxErrorTail is how much of a failed build's output its error
	// carries; the response caps errors at MaxMessage/2. The log gets the
	// whole tail.
	maxErrorTail = 1200
)

// buildIDTag is the tag that keeps a build of id until someone removes it,
// so that a later build does not leave an approved one to the prune.
func buildIDTag(id string) string { return "localhost/wsm-control-room:" + id[:12] }

// buildAccount returns the build user once its user manager is up, or the
// fake of a test.
func (o *SystemOps) buildAccount(ctx context.Context) (account, error) {
	if o.lookupBuildUser != nil {
		return o.lookupBuildUser(ctx)
	}
	a, err := lookupFixedUser(BuildUser, BuildHome)
	if err != nil {
		return a, err
	}
	if err := waitFor(ctx, fmt.Sprintf("/run/user/%d/bus", a.uid), 60*time.Second); err != nil {
		return a, fmt.Errorf("user manager of %s: %w", BuildUser, err)
	}
	return a, nil
}

// controlRoomAccountReady returns the user of control room crUID once its
// user manager is up, or the fake of a test.
func (o *SystemOps) controlRoomAccountReady(ctx context.Context, crUID int) (account, error) {
	if o.lookupControlRoomUser != nil {
		return o.lookupControlRoomUser(ctx, crUID)
	}
	return controlRoomReady(ctx, crUID)
}

// checkBuildContext checks that every entry of the build context in dir
// belongs to owner, that no one else can write it, and that it holds no
// symlink and nothing but files and directories. podman build reads it as
// the build user.
func checkBuildContext(dir string, owner uint32) error {
	n := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > maxContextEntries {
			return fmt.Errorf("more than %d entries", maxContextEntries)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is neither a file nor a directory", path)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != owner || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must belong to uid %d and be writable by it alone", path, owner)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("build context %s: %w", dir, err)
	}
	return nil
}

// checkContext checks the build context, or runs the fake of a test.
func (o *SystemOps) checkContext() error {
	if o.checkContextFn != nil {
		return o.checkContextFn()
	}
	return checkBuildContext(BuildContextDir, 0)
}

// BuildControlRoomImages builds the control room image as the build user
// and pulls the object store image, both pinned in internal/controlroom,
// and returns their image IDs. The request carries nothing: the build
// context and every reference are fixed.
func (o *SystemOps) BuildControlRoomImages(ctx context.Context) (string, string, error) {
	if err := o.checkContext(); err != nil {
		return "", "", err
	}
	a, err := o.buildAccount(ctx)
	if err != nil {
		return "", "", err
	}
	// The Containerfile builds with --pull=never, so its base comes first.
	for _, ref := range []string{controlroom.BaseImage, controlroom.S3ImageRef} {
		if _, err := o.podman(ctx, a, nil, "image", "exists", ref); err == nil {
			continue
		}
		o.logf("%s: pulling %s", a.name, ref)
		if _, err := o.podmanLong(ctx, a, buildMaxSec, "pull", "--quiet", ref); err != nil {
			return "", "", fmt.Errorf("pull %s: %w", ref, err)
		}
	}
	o.logf("%s: building the control room image", a.name)
	if _, err := o.podmanLong(ctx, a, buildMaxSec, "build", "--pull=never", "--layers", "--tag", BuildTag,
		"--file", filepath.Join(BuildContextDir, "deploy", "controlroom", "Containerfile"), BuildContextDir); err != nil {
		return "", "", fmt.Errorf("build the control room image: %w", err)
	}
	image, err := o.imageID(ctx, a, BuildTag)
	if err != nil {
		return "", "", err
	}
	if _, err := o.podman(ctx, a, nil, "tag", image, buildIDTag(image)); err != nil {
		return "", "", fmt.Errorf("tag image %.12s: %w", image, err)
	}
	s3Image, err := o.imageID(ctx, a, controlroom.S3ImageRef)
	if err != nil {
		return "", "", err
	}
	// The build's intermediate layers are dangling now. A small machine
	// needs the room (spike 07); every finished build keeps its tag.
	if _, err := o.podman(ctx, a, nil, "image", "prune", "--force"); err != nil {
		o.logf("%s: image prune: %v", a.name, err)
	}
	o.logf("%s: built image %.12s, object store image %.12s", a.name, image, s3Image)
	return image, s3Image, nil
}

// TransferControlRoomImages gives control room crUID the approved images
// from the build user, unless its user has them already, and checks that
// each arrives under its ID (ADR 0023). An image travels as a stream from
// podman save to podman load, never as a file the helper keeps.
func (o *SystemOps) TransferControlRoomImages(ctx context.Context, crUID int, image, s3Image string) error {
	if !cruid.Valid(crUID) {
		return fmt.Errorf("control-room uid %d is outside %d-%d", crUID, cruid.Min, cruid.Max)
	}
	if !controlroom.ValidImageID(image) || !controlroom.ValidImageID(s3Image) {
		return errors.New("an image ID is not a full image ID")
	}
	to, err := o.controlRoomAccountReady(ctx, crUID)
	if err != nil {
		return err
	}
	var from *account
	for _, img := range []struct{ id, tag string }{{image, ApprovedImageTag}, {s3Image, ApprovedS3ImageTag}} {
		if id, err := o.imageID(ctx, to, img.id); err != nil || id != img.id {
			if from == nil {
				a, err := o.buildAccount(ctx)
				if err != nil {
					return err
				}
				from = &a
			}
			if id, err := o.imageID(ctx, *from, img.id); err != nil || id != img.id {
				return fmt.Errorf("%w: %s has no image %.12s; build it first", ErrNotFound, from.name, img.id)
			}
			o.logf("%s: loading image %.12s from %s", to.name, img.id, from.name)
			if err := o.transfer(ctx, *from, to, img.id); err != nil {
				return err
			}
			got, err := o.imageID(ctx, to, img.id)
			if err != nil {
				return fmt.Errorf("image %.12s after loading: %w", img.id, err)
			}
			if got != img.id {
				return fmt.Errorf("image %.12s arrived as %.12s", img.id, got)
			}
		}
		if _, err := o.podman(ctx, to, nil, "tag", img.id, img.tag); err != nil {
			return fmt.Errorf("tag image %.12s for %s: %w", img.id, to.name, err)
		}
	}
	return nil
}

// imageID returns the full ID of ref in a's image store. podman's output
// may hold warnings, so exactly one line must be an image ID.
func (o *SystemOps) imageID(ctx context.Context, a account, ref string) (string, error) {
	out, err := o.podman(ctx, a, nil, "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", fmt.Errorf("inspect image %.80s of %s: %w", ref, a.name, err)
	}
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); controlroom.ValidImageID(line) {
			ids = append(ids, line)
		}
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("inspect image %.80s of %s: want one image ID, got %d", ref, a.name, len(ids))
	}
	return ids[0], nil
}

// transfer moves image id from one account to another, or runs the fake
// of a test.
func (o *SystemOps) transfer(ctx context.Context, from, to account, id string) error {
	if o.runTransfer != nil {
		return o.runTransfer(ctx, from, to, id)
	}
	return streamImage(ctx, from, to, id)
}

// userPodmanCmd returns podman with args as a transient unit of a's own
// user manager, limited to maxSec seconds: see svcPodman for why.
func userPodmanCmd(ctx context.Context, a account, maxSec int, args ...string) (*exec.Cmd, error) {
	var tools [3]string
	for i, name := range []string{"runuser", "systemd-run", "podman"} {
		p, err := lookTool(name)
		if err != nil {
			return nil, err
		}
		tools[i] = p
	}
	full := append([]string{"-u", a.name, "--", tools[1], "--user", "--wait", "--pipe", "--quiet", "--collect",
		"-p", fmt.Sprintf("RuntimeMaxSec=%d", maxSec), "--", tools[2]}, args...)
	cmd := exec.CommandContext(ctx, tools[0], full...)
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=" + strings.Join(toolPath, ":"), "LC_ALL=C", "HOME=" + a.home,
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", a.uid),
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", a.uid),
	}
	cmd.WaitDelay = 5 * time.Second
	return cmd, nil
}

// podmanLong runs a long podman command for a (a build or a pull) with its
// own time limit. It keeps the end of the output, where a failed build
// says why: the log gets all of that, the error its last part.
func (o *SystemOps) podmanLong(ctx context.Context, a account, maxSec int, args ...string) (string, error) {
	if o.runPodmanLong != nil {
		return o.runPodmanLong(ctx, a, args...)
	}
	cmd, err := userPodmanCmd(ctx, a, maxSec, args...)
	if err != nil {
		return "", err
	}
	var out tailBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		o.logf("podman %s as %s failed; its output ends with:\n%s", args[0], a.name, out.String())
		return out.String(), fmt.Errorf("podman %s as %s: %w: ...%s", args[0], a.name, err, lastBytes(out.String(), maxErrorTail))
	}
	return out.String(), nil
}

// streamImage runs podman save as from and podman load as to, each in its
// own user manager, and copies the archive from one to the other, at most
// maxImageArchive bytes.
func streamImage(ctx context.Context, from, to account, id string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	save, err := userPodmanCmd(ctx, from, transferMaxSec, "save", "--format", "oci-archive", id)
	if err != nil {
		return err
	}
	load, err := userPodmanCmd(ctx, to, transferMaxSec, "load", "--quiet")
	if err != nil {
		return err
	}
	var saveOut, loadOut cappedBuffer
	save.Stderr = &saveOut
	load.Stdout = &loadOut
	load.Stderr = &loadOut
	src, err := save.StdoutPipe()
	if err != nil {
		return err
	}
	dst, err := load.StdinPipe()
	if err != nil {
		return err
	}
	if err := load.Start(); err != nil {
		return fmt.Errorf("podman load as %s: %w", to.name, err)
	}
	if err := save.Start(); err != nil {
		cancel()
		dst.Close()
		load.Wait()
		return fmt.Errorf("podman save as %s: %w", from.name, err)
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, maxImageArchive+1))
	if copyErr == nil && n > maxImageArchive {
		copyErr = fmt.Errorf("the archive exceeds %d bytes", int64(maxImageArchive))
	}
	if copyErr != nil {
		cancel()
	}
	dst.Close()
	saveErr := save.Wait()
	loadErr := load.Wait()
	switch {
	case copyErr != nil:
		return fmt.Errorf("move image %.12s from %s to %s: %w", id, from.name, to.name, copyErr)
	case saveErr != nil:
		return fmt.Errorf("podman save as %s: %w: %s", from.name, saveErr, strings.TrimSpace(saveOut.String()))
	case loadErr != nil:
		return fmt.Errorf("podman load as %s: %w: %s", to.name, loadErr, strings.TrimSpace(loadOut.String()))
	}
	return nil
}

// tailBuffer keeps the last maxToolOutput bytes written to it.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if over := len(t.b) - maxToolOutput; over > 0 {
		t.b = append(t.b[:0], t.b[over:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.b) }

// lastBytes returns the end of s, at most n bytes.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
