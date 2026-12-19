package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/projectuid"
)

// TenantSocketName is the file name of a tenant socket in its directory;
// internal/tenant.SocketName is the same.
const TenantSocketName = "tenant.sock"

// TenantSocketRoot holds one directory per control room, named after its
// project's UID, with the tenant socket that wsm creates in it (ADR 0021).
// tmpfiles creates it at boot; internal/tenant uses the same path.
const TenantSocketRoot = "/run/wsm/tenant"

// ControlRoomHome returns the home directory of the control-room user for
// uid.
func ControlRoomHome(uid int) string { return filepath.Join(HomeRoot, ControlRoomUserName(uid)) }

// TenantSocketDir returns the tenant socket directory of the project with
// projectUID.
func TenantSocketDir(projectUID int) string {
	return filepath.Join(TenantSocketRoot, strconv.Itoa(projectUID))
}

func tenantTmpfilesFile(projectUID int) string {
	return filepath.Join(tmpfilesD, fmt.Sprintf("wsm-tenant-%d.conf", projectUID))
}

func controlRoomAccount(uid int) account {
	return account{name: ControlRoomUserName(uid), uid: uid, home: ControlRoomHome(uid)}
}

func checkControlRoomIDs(crUID, projectUID int) error {
	if !cruid.Valid(crUID) {
		return fmt.Errorf("control-room uid %d is outside %d-%d", crUID, cruid.Min, cruid.Max)
	}
	if !projectuid.Valid(projectUID) {
		return fmt.Errorf("project uid %d is outside %d-%d", projectUID, projectuid.Min, projectuid.Max)
	}
	return nil
}

// CreateControlRoomUser creates the control-room user for crUID: a user
// with its own group, no password, no login shell, subordinate IDs for
// rootless Podman and linger, and never a member of the manager's group,
// which opens every project's Podman socket. It also makes the tenant
// socket directory of the project of projectUID, now and at every boot:
// owned by the manager, group the control room, mode 0750. wsm creates the
// socket in it. Running it again finishes a partial earlier run.
func (o *SystemOps) CreateControlRoomUser(ctx context.Context, crUID, projectUID int) error {
	if err := checkControlRoomIDs(crUID, projectUID); err != nil {
		return err
	}
	if o.ManagerUID <= 0 {
		return errors.New("manager uid unknown")
	}
	a := controlRoomAccount(crUID)
	u, err := lookupAccount(a.name, crUID, a.home)
	if err != nil {
		return err
	}
	if u == nil {
		o.logf("creating control-room user %s", a.name)
		if _, err := run(ctx, nil, nil, "groupadd", "--gid", strconv.Itoa(crUID), a.name); err != nil &&
			!groupExists(a.name, crUID) {
			return err
		}
		if _, err := run(ctx, nil, nil, "useradd",
			"--uid", strconv.Itoa(crUID), "--gid", strconv.Itoa(crUID),
			"--home-dir", a.home, "--create-home",
			"--shell", "/usr/sbin/nologin", "--comment", "wsm control room",
			a.name); err != nil {
			return err
		}
		if u, err = lookupAccount(a.name, crUID, a.home); err != nil || u == nil {
			return fmt.Errorf("look up %s after useradd: %v", a.name, err)
		}
	}
	if err := o.checkNotManagerMember(u); err != nil {
		return err
	}
	if err := os.Chmod(a.home, 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", a.home, err)
	}
	if err := o.ensureSubIDsFor(ctx, a.name, crUID); err != nil {
		return err
	}
	if err := checkTenantRoot(); err != nil {
		return err
	}
	if err := writeTenantTmpfiles(projectUID, o.ManagerUID, crUID); err != nil {
		return err
	}
	if _, err := run(ctx, nil, nil, "systemd-tmpfiles", "--create", tenantTmpfilesFile(projectUID)); err != nil {
		return err
	}
	if err := fixTenantDir(TenantSocketDir(projectUID), o.ManagerUID, crUID); err != nil {
		return err
	}
	if _, err := run(ctx, nil, nil, "loginctl", "enable-linger", a.name); err != nil {
		return err
	}
	if err := waitFor(ctx, fmt.Sprintf("/run/user/%d/bus", crUID), 60*time.Second); err != nil {
		return fmt.Errorf("user manager of %s: %w", a.name, err)
	}
	o.logf("control-room user %s ready, tenant directory %s", a.name, TenantSocketDir(projectUID))
	return nil
}

// checkNotManagerMember refuses a control-room user in the manager's group.
func (o *SystemOps) checkNotManagerMember(u *user.User) error {
	gid, err := o.managerGID()
	if err != nil {
		return err
	}
	groups, err := u.GroupIds()
	if err != nil {
		return fmt.Errorf("groups of %s: %w", u.Username, err)
	}
	if slices.Contains(groups, strconv.Itoa(gid)) {
		return fmt.Errorf("user %s is in group %s; a control room must not be", u.Username, o.ManagerGroup)
	}
	return nil
}

// checkTenantRoot checks that TenantSocketRoot is a directory of root that
// nobody else can write to, creating it when it is missing.
func checkTenantRoot() error {
	if err := os.Mkdir(TenantSocketRoot, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("mkdir %s: %w", TenantSocketRoot, err)
	}
	fi, err := os.Lstat(TenantSocketRoot)
	if err != nil {
		return fmt.Errorf("stat %s: %w", TenantSocketRoot, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be a directory of root that only root can write", TenantSocketRoot)
	}
	return nil
}

// writeTenantTmpfiles makes systemd create the tenant socket directory at
// every boot.
func writeTenantTmpfiles(projectUID, managerUID, crUID int) error {
	content := fmt.Sprintf("# Written by wsm-helper (ADR 0021).\nd %s 0750 %d %d -\n",
		TenantSocketDir(projectUID), managerUID, crUID)
	return writeFileNoFollow(tenantTmpfilesFile(projectUID), []byte(content), 0o644, 0, 0)
}

// fixTenantDir makes sure dir is a real directory with the right owner,
// group and mode, whatever an earlier run left.
func fixTenantDir(dir string, managerUID, crUID int) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := os.Lchown(dir, managerUID, crUID); err != nil {
		return fmt.Errorf("chown %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// DeleteControlRoomUser removes the control-room user for crUID with
// everything it owns, and the tenant socket directory of the project of
// projectUID with its tmpfiles entry. A missing user is not an error.
func (o *SystemOps) DeleteControlRoomUser(ctx context.Context, crUID, projectUID int) error {
	if err := checkControlRoomIDs(crUID, projectUID); err != nil {
		return err
	}
	a := controlRoomAccount(crUID)
	u, err := lookupAccount(a.name, crUID, a.home)
	if err != nil {
		return err
	}
	if err := o.nft(ctx, controlroomRemoveScript(crUID)); err != nil {
		return fmt.Errorf("remove egress of %s: %w", a.name, err)
	}
	if u != nil {
		// Stop the pod first, so PostgreSQL shuts down cleanly; tearing
		// down the user ends it anyway.
		if err := o.StopControlRoom(ctx, crUID); err != nil {
			o.logf("stop pod of %s: %v", a.name, err)
		}
	}
	return o.teardownUser(ctx, a, u != nil, []string{
		a.home,
		ServiceUnitDir(crUID),
		TenantSocketDir(projectUID),
		tenantTmpfilesFile(projectUID),
		filepath.Join(lingerDir, a.name),
	})
}

// controlroomRemoveScript returns the nft script that removes everything a
// control room had; crUID is already checked.
func controlroomRemoveScript(crUID int) string {
	script, _ := netpolicy.CRRemoveScript(crUID)
	return script
}

// nft applies an nft script, or hands it to the fake of a test.
func (o *SystemOps) nft(ctx context.Context, script string) error {
	if o.runNft != nil {
		return o.runNft(ctx, script)
	}
	_, err := run(ctx, strings.NewReader(script), nil, "nft", "-f", "-")
	return err
}

// controlRoomReady returns the account of control-room user crUID once its
// user manager is up.
func controlRoomReady(ctx context.Context, crUID int) (account, error) {
	a := controlRoomAccount(crUID)
	u, err := lookupAccount(a.name, crUID, a.home)
	if err != nil {
		return a, err
	}
	if u == nil {
		return a, fmt.Errorf("control-room user %s does not exist", a.name)
	}
	if err := waitFor(ctx, fmt.Sprintf("/run/user/%d/bus", crUID), 60*time.Second); err != nil {
		return a, fmt.Errorf("user manager of %s: %w", a.name, err)
	}
	return a, nil
}

// ControlRoomUnits returns the units of the pod of control room crUID for
// the project of projectUID. The pod never starts by itself: after a
// reboot its tenant socket exists only once wsm has opened it again, so
// wsm starts the pod (ADR 0023).
func ControlRoomUnits(crUID, projectUID int, image, s3Image string, hosts controlroom.PodHosts) ([]controlroom.Unit, error) {
	if err := checkControlRoomIDs(crUID, projectUID); err != nil {
		return nil, err
	}
	if err := hosts.Validate(); err != nil {
		return nil, err
	}
	publicURL, hookURL := hosts.URLs()
	return controlroom.Units(controlroom.PodConfig{
		UID:            crUID,
		TenantSocket:   filepath.Join(TenantSocketDir(projectUID), TenantSocketName),
		Image:          image,
		S3Image:        s3Image,
		PublicURL:      publicURL,
		ChatWebhookURL: hookURL,
	})
}

// EnsureControlRoomPod writes the Podman secrets and the Quadlet units of
// the pod of control room crUID (ADR 0023, 0024). The secrets go to the
// user's Podman from stdin, inside the user's own user manager, never in
// argv or a file. The units go to the user's Quadlet directory as root.
// It does not start the pod. Running it again replaces the secrets and the
// units; the volumes keep their data.
func (o *SystemOps) EnsureControlRoomPod(ctx context.Context, crUID, projectUID int, image, s3Image string, hosts controlroom.PodHosts, secrets controlroom.Secrets) error {
	if err := secrets.Validate(); err != nil {
		return err
	}
	if err := secrets.RequireIngress(); err != nil {
		return err
	}
	units, err := ControlRoomUnits(crUID, projectUID, image, s3Image, hosts)
	if err != nil {
		return err
	}
	a, err := controlRoomReady(ctx, crUID)
	if err != nil {
		return err
	}
	for _, ps := range secrets.PodmanSecrets() {
		if _, err := o.podman(ctx, a, strings.NewReader(ps.Value), "secret", "create", "--replace", ps.Name, "-"); err != nil {
			return fmt.Errorf("podman secret %s of %s: %w", ps.Name, a.name, err)
		}
	}
	dir := ServiceUnitDir(crUID)
	if err := ensureRootDirs(filepath.Dir(QuadletUsersDir), QuadletUsersDir, dir); err != nil {
		return err
	}
	want := make(map[string]bool, len(units))
	for _, u := range units {
		want[u.Name] = true
		if err := writeFileNoFollow(filepath.Join(dir, u.Name), []byte(u.Content), 0o644, 0, 0); err != nil {
			return err
		}
	}
	// Remove units an earlier version wrote and this one does not.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read %s: %w", dir, err)
	}
	for _, e := range entries {
		if !want[e.Name()] {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("remove %s: %w", e.Name(), err)
			}
		}
	}
	if _, err := o.systemctl(ctx, a, "daemon-reload"); err != nil {
		return err
	}
	o.logf("control room %s: pod units and secrets written", a.name)
	return nil
}

// systemctl runs systemctl --user for the account, or the fake of a test.
func (o *SystemOps) systemctl(ctx context.Context, a account, args ...string) (string, error) {
	if o.runSystemctl != nil {
		return o.runSystemctl(ctx, a, args...)
	}
	return runAs(ctx, a, nil, "systemctl", append([]string{"--user"}, args...)...)
}

// StartControlRoom starts the pod of control room crUID and returns
// without waiting: the first start can take minutes (spike 07).
func (o *SystemOps) StartControlRoom(ctx context.Context, crUID int) error {
	if !cruid.Valid(crUID) {
		return fmt.Errorf("control-room uid %d is outside %d-%d", crUID, cruid.Min, cruid.Max)
	}
	a, err := controlRoomReady(ctx, crUID)
	if err != nil {
		return err
	}
	_, err = o.systemctl(ctx, a, "start", "--no-block", controlroom.PodService)
	return err
}

// StopControlRoom stops the pod of control room crUID. A pod whose units
// were never written is not an error.
func (o *SystemOps) StopControlRoom(ctx context.Context, crUID int) error {
	if !cruid.Valid(crUID) {
		return fmt.Errorf("control-room uid %d is outside %d-%d", crUID, cruid.Min, cruid.Max)
	}
	a, err := controlRoomReady(ctx, crUID)
	if err != nil {
		return err
	}
	out, err := o.systemctl(ctx, a, "stop", controlroom.PodService)
	if err != nil && (strings.Contains(out, "not loaded") || strings.Contains(err.Error(), "not loaded")) {
		return nil
	}
	return err
}

// SetControlRoomEgress replaces the egress allowlist of control room crUID
// and its DNS switch in one nft transaction (ADR 0025).
func (o *SystemOps) SetControlRoomEgress(ctx context.Context, crUID int, rules []netpolicy.EgressRule, dns bool) error {
	script, err := netpolicy.CREgressScript(crUID, rules, dns, o.WSM0Addr)
	if err != nil {
		return err
	}
	if err := o.nft(ctx, script); err != nil {
		return err
	}
	o.logf("control room %s: egress %d rules, dns %t", ControlRoomUserName(crUID), len(rules), dns)
	return nil
}
