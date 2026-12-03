package doctor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/JCombee/wsm/internal/netpolicy"
)

const aptFix = "sudo apt-get install -y podman passt uidmap dbus-user-session catatonit git openssh-client nftables iproute2 systemd " +
	"(podman, passt and catatonit need the universe component: sudo add-apt-repository universe)"

// checkOS: only Ubuntu 26.04 LTS is supported (ADR 0019).
func (r *runner) checkOS(context.Context) []Result {
	data, err := r.sys.ReadFile("/etc/os-release")
	if err != nil {
		return one(warn("os", "see docs/adr/0019-ubuntu-host-platform.md", "cannot read /etc/os-release: %v", err))
	}
	kv := parseEnvFile(data)
	if kv["ID"] == "ubuntu" && kv["VERSION_ID"] == "26.04" {
		return one(ok("os", "%s", firstNonEmpty(kv["PRETTY_NAME"], "Ubuntu 26.04")))
	}
	return one(warn("os", "install Ubuntu 26.04 LTS; see docs/adr/0019-ubuntu-host-platform.md and docs/guide/install.md",
		"%s is not supported; wsm is tested only on Ubuntu 26.04 LTS", firstNonEmpty(kv["PRETTY_NAME"], kv["ID"], "this OS")))
}

// checkCgroups: cgroups v2 with cpu, memory and pids, delegated to user
// managers by deploy/user-delegate.conf.
func (r *runner) checkCgroups(context.Context) []Result {
	data, err := r.sys.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		return one(fail("cgroups", "boot with the unified cgroup hierarchy (systemd.unified_cgroup_hierarchy=1); Ubuntu 26.04 has it by default",
			"cgroups v2 is not mounted at /sys/fs/cgroup"))
	}
	have := strings.Fields(string(data))
	var missing []string
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(have, c) {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		return one(fail("cgroups", "enable the controllers on the kernel command line; see "+troubleshooter,
			"cgroups v2 lacks the controllers %s", strings.Join(missing, ", ")))
	}
	conf, err := r.sys.ReadFile(DelegateConf)
	if err != nil {
		return one(fail("cgroups", installFix, "cgroups v2 is on, but %s is missing: project users get no cpu, memory and pids limits", DelegateConf))
	}
	delegated := delegatedControllers(conf)
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(delegated, c) {
			return one(fail("cgroups", installFix, "%s does not delegate %s", DelegateConf, c))
		}
	}
	return one(ok("cgroups", "cgroups v2 with cpu, memory and pids delegated to user managers"))
}

// delegatedControllers reads the Delegate= lines of a unit drop-in.
func delegatedControllers(conf []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(conf))
	for sc.Scan() {
		if v, found := strings.CutPrefix(strings.TrimSpace(sc.Text()), "Delegate="); found {
			out = append(out, strings.Fields(v)...)
		}
	}
	return out
}

// checkPackages: Podman 5 and the tools wsm and rootless Podman run.
func (r *runner) checkPackages(ctx context.Context) []Result {
	var out []Result
	if _, err := r.sys.LookPath("podman"); err != nil {
		out = append(out, fail("podman", aptFix, "podman is not installed"))
	} else if v, err := r.sys.Run(ctx, "podman", "--version"); err != nil {
		out = append(out, fail("podman", aptFix, "podman --version failed: %v", err))
	} else if major, ver := podmanMajor(v); major < 5 {
		out = append(out, fail("podman", "upgrade to Podman 5 (Ubuntu 26.04 ships it): "+aptFix, "Podman 5 or newer is required, found %q", ver))
	} else {
		out = append(out, ok("podman", "Podman %s", ver))
	}
	var missing []string
	for _, tool := range []string{"pasta", "passt", "newuidmap", "newgidmap", "catatonit", "nft", "git", "ssh"} {
		if _, err := r.sys.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		out = append(out, fail("packages", aptFix, "missing: %s", strings.Join(missing, ", ")))
	} else {
		out = append(out, ok("packages", "pasta, passt, newuidmap, newgidmap, catatonit, nft, git and ssh are installed"))
	}
	return out
}

// podmanMajor parses "podman version 5.7.0".
func podmanMajor(out string) (int, string) {
	f := strings.Fields(strings.TrimSpace(out))
	if len(f) == 0 {
		return 0, ""
	}
	ver := f[len(f)-1]
	major, _, _ := strings.Cut(ver, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return 0, ver
	}
	return n, ver
}

// apparmorProfiles are Ubuntu's profiles that let rootless Podman create
// user namespaces while AppArmor restricts them (ADR 0019).
var apparmorProfiles = []string{"/etc/apparmor.d/podman", "/etc/apparmor.d/crun"}

// checkUserns: user namespaces are allowed, and AppArmor's restriction is
// answered by Ubuntu's own profiles, never by loosening the sysctl.
func (r *runner) checkUserns(context.Context) []Result {
	data, err := r.sys.ReadFile("/proc/sys/user/max_user_namespaces")
	if err != nil {
		return one(fail("userns", "see "+troubleshooter, "cannot read user.max_user_namespaces: %v", err))
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err != nil || n <= 0 {
		return one(fail("userns", "sudo sysctl -w user.max_user_namespaces=63493 and remove the setting that zeroed it from /etc/sysctl.d",
			"user namespaces are disabled (user.max_user_namespaces = %s)", strings.TrimSpace(string(data))))
	}
	restrict, err := r.sys.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil || strings.TrimSpace(string(restrict)) != "1" {
		return one(ok("userns", "user namespaces are allowed"))
	}
	var missing []string
	for _, p := range apparmorProfiles {
		if _, err := r.sys.Stat(p); err != nil {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return one(fail("userns", "sudo apt-get install --reinstall apparmor podman crun (Ubuntu's profiles; do not set the sysctl to 0, ADR 0019)",
			"AppArmor restricts unprivileged user namespaces and the profiles %s are missing", strings.Join(missing, ", ")))
	}
	return one(ok("userns", "user namespaces are allowed through Ubuntu's AppArmor profiles for podman and crun"))
}

// hidepidFix is the remedy for a /proc without hidepid (ADR 0022).
const hidepidFix = "sudo deploy/install.sh; if it says logind is pending: sudo systemctl restart systemd-logind && sudo deploy/install.sh (ADR 0022)"

// checkHidepid: /proc is mounted with hidepid=invisible and gid=wsm-proc,
// and the fstab line keeps it so after a reboot (ADR 0022).
func (r *runner) checkHidepid(context.Context) []Result {
	mi, err := r.sys.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return one(fail("hidepid", hidepidFix, "cannot read /proc/self/mountinfo: %v", err))
	}
	opts, found := procMountOptions(mi)
	if !found {
		return one(fail("hidepid", hidepidFix, "/proc is not mounted"))
	}
	hide := opts["hidepid"]
	if hide != "invisible" && hide != "2" {
		return one(fail("hidepid", hidepidFix, "/proc is mounted without hidepid=invisible: every user sees every process and its argv"))
	}
	r.loadAccounts()
	g, haveGroup := r.groups["wsm-proc"]
	if !haveGroup {
		return one(fail("hidepid", hidepidFix, "/proc has hidepid=invisible, but group wsm-proc does not exist"))
	}
	if opts["gid"] != strconv.Itoa(g.gid) {
		return one(fail("hidepid", hidepidFix, "/proc has hidepid=invisible, but gid=%s instead of wsm-proc (%d): polkit and logind cannot see processes",
			firstNonEmpty(opts["gid"], "none"), g.gid))
	}
	fstab, err := r.sys.ReadFile("/etc/fstab")
	if err != nil || !fstabHasHidepid(fstab) {
		return one(warn("hidepid", hidepidFix, "/proc has hidepid=invisible now, but /etc/fstab has no such line: it is lost at the next reboot"))
	}
	return one(ok("hidepid", "/proc is mounted with hidepid=invisible,gid=wsm-proc"))
}

// procMountOptions returns the super options of the mount at /proc.
func procMountOptions(mountinfo []byte) (map[string]string, bool) {
	var opts map[string]string
	found := false
	sc := bufio.NewScanner(bytes.NewReader(mountinfo))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[4] != "/proc" {
			continue
		}
		sep := slices.Index(f, "-")
		if sep < 0 || sep+3 >= len(f) || f[sep+1] != "proc" {
			continue
		}
		// The last /proc mount is the one in effect.
		opts, found = map[string]string{}, true
		for _, o := range strings.Split(f[sep+3], ",") {
			k, v, _ := strings.Cut(o, "=")
			opts[k] = v
		}
	}
	return opts, found
}

// fstabHasHidepid reports whether fstab mounts /proc with hidepid.
func fstabHasHidepid(fstab []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(fstab))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 4 && !strings.HasPrefix(f[0], "#") && f[1] == "/proc" &&
			(strings.Contains(f[3], "hidepid=invisible") || strings.Contains(f[3], "hidepid=2")) {
			return true
		}
	}
	return false
}

// loadAccounts reads /etc/passwd and /etc/group once.
func (r *runner) loadAccounts() {
	if r.passwd != nil {
		return
	}
	r.passwd, r.groups = map[string]int{}, map[string]group{}
	if data, err := r.sys.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 3 {
				continue
			}
			if uid, err := strconv.Atoi(f[2]); err == nil {
				r.passwd[f[0]] = uid
			}
		}
	}
	if data, err := r.sys.ReadFile("/etc/group"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 4 {
				continue
			}
			gid, err := strconv.Atoi(f[2])
			if err != nil {
				continue
			}
			var members []string
			if f[3] != "" {
				members = strings.Split(f[3], ",")
			}
			r.groups[f[0]] = group{gid: gid, members: members}
		}
	}
}

// checkAccounts: the users and groups install.sh makes, and whether the
// caller may use the CLI.
func (r *runner) checkAccounts(context.Context) []Result {
	r.loadAccounts()
	var missing []string
	for _, u := range []string{"wsm", "wsm-svc", "wsm-build"} {
		if _, found := r.passwd[u]; !found {
			missing = append(missing, "user "+u)
		}
	}
	for _, g := range []string{"wsm", "wsm-admin", "wsm-proc"} {
		if _, found := r.groups[g]; !found {
			missing = append(missing, "group "+g)
		}
	}
	out := []Result{}
	if len(missing) > 0 {
		out = append(out, fail("accounts", installFix, "missing: %s", strings.Join(missing, ", ")))
	} else {
		out = append(out, ok("accounts", "users wsm, wsm-svc and wsm-build and groups wsm, wsm-admin and wsm-proc exist"))
	}
	return append(out, r.checkAdmin())
}

// checkAdmin reports whether the caller may open the API socket.
func (r *runner) checkAdmin() Result {
	if r.sys.Getuid() == 0 {
		return ok("cli-access", "running as root")
	}
	g, found := r.groups["wsm-admin"]
	if !found {
		return skip("cli-access", "group wsm-admin does not exist yet")
	}
	gids, _ := r.sys.Groups()
	if slices.Contains(gids, g.gid) {
		return ok("cli-access", "you are in group wsm-admin")
	}
	name := ""
	for n, uid := range r.passwd {
		if uid == r.sys.Getuid() {
			name = n
		}
	}
	if name != "" && slices.Contains(g.members, name) {
		return warn("cli-access", "log out and back in (or run: newgrp wsm-admin)", "you were added to wsm-admin, but this session does not have the group yet")
	}
	return warn("cli-access", "sudo usermod -aG wsm-admin "+firstNonEmpty(name, "$USER")+", then log in again (or install with --admin USER)",
		"you are not in group wsm-admin, so the CLI cannot reach wsm")
}

// checkFiles: the installed binaries, the state directory and wsm.env.
func (r *runner) checkFiles(context.Context) []Result {
	var out []Result
	for _, bin := range []string{"/usr/local/bin/wsm", "/usr/local/bin/wsm-helper", "/usr/local/lib/wsm/bin/wsm-fs"} {
		out = append(out, r.checkBinary(bin))
	}
	r.loadAccounts()
	st, err := r.sys.Stat(StateDir)
	switch {
	case err != nil:
		out = append(out, fail("state-dir", installFix+"; systemd creates it at the first start of wsm.service", "%s is missing", StateDir))
	case !st.Mode.IsDir():
		out = append(out, fail("state-dir", "move it away and run "+installFix, "%s is not a directory", StateDir))
	case st.UID != r.passwd["wsm"] || r.passwd["wsm"] == 0:
		out = append(out, fail("state-dir", "sudo chown -R wsm:wsm "+StateDir, "%s is not owned by user wsm", StateDir))
	case st.Mode.Perm()&0o077 != 0:
		out = append(out, fail("state-dir", "sudo chmod 0700 "+StateDir, "%s has mode %04o; only user wsm may read it", StateDir, st.Mode.Perm()))
	default:
		out = append(out, ok("state-dir", "%s belongs to wsm only", StateDir))
	}
	if _, err := r.sys.Stat(EnvFile); err != nil {
		out = append(out, fail("wsm.env", installFix+"; then edit "+EnvFile, "%s is missing", EnvFile))
	} else {
		out = append(out, ok("wsm.env", "%s exists", EnvFile))
	}
	return out
}

// checkBinary: root-owned, not writable by others, statically linked.
func (r *runner) checkBinary(path string) Result {
	id := path[strings.LastIndex(path, "/")+1:]
	st, err := r.sys.Stat(path)
	if err != nil {
		return fail(id, "make build && "+installFix, "%s is missing", path)
	}
	if st.UID != 0 || st.Mode.Perm()&0o022 != 0 {
		return fail(id, installFix, "%s must be owned by root and writable only by root (mode %04o, uid %d)", path, st.Mode.Perm(), st.UID)
	}
	static, err := r.sys.Static(path)
	if err != nil {
		return fail(id, "make build && "+installFix, "%s is not a readable ELF binary: %v", path, err)
	}
	if !static {
		return fail(id, "rebuild with CGO_ENABLED=0 (make build) && "+installFix, "%s is dynamically linked", path)
	}
	return ok(id, "%s is a static binary owned by root", path)
}

// checkSystemd: the sockets and the manager are enabled and running.
func (r *runner) checkSystemd(ctx context.Context) []Result {
	var out []Result
	for _, unit := range []string{"wsm-helper.socket", "wsm.socket", "wsm.service"} {
		// is-enabled and is-active exit non-zero for "disabled" and
		// "inactive"; their stdout is the answer either way.
		enabled, _ := r.sys.Run(ctx, "systemctl", "is-enabled", unit)
		active, err := r.sys.Run(ctx, "systemctl", "is-active", unit)
		enabled, active = strings.TrimSpace(enabled), strings.TrimSpace(active)
		if active == "" {
			out = append(out, fail(unit, "run doctor on the host itself, where systemd runs", "cannot ask systemd about %s: %v", unit, err))
			continue
		}
		if unit == "wsm.service" {
			r.wsmActive = active == "active"
		}
		fix := "sudo systemctl enable --now " + unit + "; see journalctl -u wsm -u wsm-helper"
		if enabled == "" || enabled == "not-found" {
			fix = installFix
			if unit == "wsm.service" {
				r.notInstalled = true
			}
		}
		switch {
		case active != "active":
			out = append(out, fail(unit, fix, "%s is %s", unit, active))
		case enabled != "enabled":
			out = append(out, warn(unit, fix, "%s is active but %s: it does not start at boot", unit, firstNonEmpty(enabled, "not enabled")))
		default:
			out = append(out, ok(unit, "%s is enabled and active", unit))
		}
	}
	for _, sock := range []string{APISocket, HelperSocket} {
		st, err := r.sys.Stat(sock)
		if err != nil || st.Mode.Type() != fs.ModeSocket {
			fix := "sudo systemctl restart wsm-helper.socket wsm.socket"
			if r.notInstalled {
				fix = installFix
			}
			out = append(out, fail("socket", fix, "%s does not exist", sock))
		} else {
			out = append(out, ok("socket", "%s exists", sock))
		}
	}
	return out
}

// checkNftables: wsm's base table is loaded. Listing it needs root.
func (r *runner) checkNftables(ctx context.Context) []Result {
	if r.sys.Getuid() != 0 {
		return one(skip("nftables", "listing table %s needs root: run as root", netpolicy.Table))
	}
	args := append([]string{"list", "table"}, strings.Fields(netpolicy.Table)...)
	if _, err := r.sys.Run(ctx, "nft", args...); err != nil {
		fix := "sudo systemctl restart wsm (it loads the base rules at start); see journalctl -u wsm -u wsm-helper"
		if r.notInstalled {
			fix = installFix
		}
		return one(fail("nftables", fix,
			"table %s is not loaded: sandboxes would run without egress rules", netpolicy.Table))
	}
	return one(ok("nftables", "table %s is loaded", netpolicy.Table))
}

// minSubIDs is the size of every range wsm hands out: a full 16-bit
// container ID space.
const minSubIDs = 65536

// checkSubIDs: wsm-svc, wsm-build and every project and control-room user
// have a range of subordinate IDs. useradd itself gives users below
// UID_MAX a range, so a project user's range need not be the one wsm
// derives from its UID (helper.SubIDRange); only presence and size count.
func (r *runner) checkSubIDs(context.Context) []Result {
	r.loadAccounts()
	files := map[string]map[string]string{}
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		data, err := r.sys.ReadFile(f)
		if err != nil {
			return one(fail("subids", installFix, "cannot read %s: %v", f, err))
		}
		files[f] = parseSubIDs(data)
	}
	var problems []string
	users := []string{"wsm-svc", "wsm-build"}
	for name := range r.passwd {
		if strings.HasPrefix(name, "wsm-p-") || strings.HasPrefix(name, "wsm-cr-") {
			users = append(users, name)
		}
	}
	slices.Sort(users[2:])
	checked := 0
	for _, name := range users {
		if _, exists := r.passwd[name]; !exists {
			continue // checkAccounts reports a missing system user
		}
		checked++
		for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
			got, found := files[f][name]
			switch {
			case !found:
				problems = append(problems, fmt.Sprintf("%s has no range in %s", name, f))
			case rangeCount(got) < minSubIDs:
				problems = append(problems, fmt.Sprintf("%s has only %s in %s, fewer than %d IDs", name, got, f, minSubIDs))
			}
		}
	}
	if len(problems) > 0 {
		return one(fail("subids", "for wsm-svc and wsm-build: "+installFix+"; for a project or control-room user see "+troubleshooter,
			"%s", strings.Join(problems, "; ")))
	}
	if checked == 0 {
		return one(skip("subids", "no wsm users yet"))
	}
	return one(ok("subids", "%d users have their subordinate ID ranges", checked))
}

// rangeCount returns the count of a "start:count" range.
func rangeCount(r string) int64 {
	_, c, _ := strings.Cut(r, ":")
	n, err := strconv.ParseInt(c, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// parseSubIDs maps a user to "start:count" from /etc/subuid or subgid.
func parseSubIDs(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) == 3 {
			if _, dup := out[f[0]]; !dup {
				out[f[0]] = f[1] + ":" + f[2]
			}
		}
	}
	return out
}

// checkDisk: images and control rooms need room (aandachtspunten: a
// control room is about 4.5 GB plus the agent images).
func (r *runner) checkDisk(context.Context) []Result {
	var out []Result
	for _, path := range []string{"/", "/var/tmp"} {
		free, err := r.sys.FreeBytes(path)
		id := "disk " + path
		switch {
		case err != nil:
			out = append(out, warn(id, "check df -h "+path, "cannot read free space: %v", err))
		case free < MinFreeBytes:
			out = append(out, warn(id, "free space or grow the disk; a control room takes about 4.5 GB plus the agent images; see "+troubleshooter,
				"%.1f GiB free, less than %d GiB", float64(free)/(1<<30), MinFreeBytes>>30))
		default:
			out = append(out, ok(id, "%.1f GiB free", float64(free)/(1<<30)))
		}
	}
	return out
}

// checkDNS: the host resolves names, the only outbound traffic doctor
// makes.
func (r *runner) checkDNS(ctx context.Context) []Result {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := r.sys.LookupHost(ctx, DNSProbeName); err != nil {
		return one(fail("dns", "check /etc/resolv.conf and systemd-resolved (resolvectl status); apt, image pulls and builds need DNS",
			"cannot resolve %s: %v", DNSProbeName, err))
	}
	return one(ok("dns", "%s resolves", DNSProbeName))
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
