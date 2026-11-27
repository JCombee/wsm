# 0022: hidepid=invisible on the host

## Status

Accepted on 27 November 2026. The owner decided to hide processes on 24 November 2026 (plan-paperclip §13.7); this ADR records how, as part of milestone P1. The checks on a VM are pending (brief P1).

## Context

- Spike S3 found that every host user can read the argv of processes in sandboxes, including those of other projects (`spikes/06-tenant-api/FINDINGS.md`, `argv-host`). Environment values do not leak: `/proc/<pid>/environ` is readable only by the process's own user.
- The owner decided that `/proc` on the host gets `hidepid=invisible`. Whatever must see every process gets a dedicated group through the mount option `gid=`. The owner asked to check first what this breaks, such as polkit or monitoring.
- With `hidepid=invisible`, the kernel hides `/proc/<pid>` from every user who may not ptrace-read that process. Members of the `gid=` group are exempt. A process may ptrace-read another when:
  - both run with the same user and group IDs and the target is dumpable; or
  - it holds `CAP_SYS_PTRACE` in the target's user namespace.

  So root with all capabilities sees everything, and so does a rootless user for its own containers. A root service whose capability bounding set lacks `CAP_SYS_PTRACE` does not.
- Two services read other users' entries in `/proc`:
  - **polkit** runs as its own user and reads the process that asks for an action, to learn its user and start time. Without that view it refuses.
  - **systemd-logind** runs as root, but without `CAP_SYS_PTRACE`. It reads a session leader's cgroup to place it in a session. OpenSSH makes its session processes non-dumpable, so even root-owned leaders would be hidden from logind. SSH logins would then get no logind session, with no `XDG_RUNTIME_DIR` and no user manager.

  Arch and NixOS users report the same fix for both: put the service in the `gid=` group.
- Restarting systemd-logind is not reliably safe: on several distributions it has ended running sessions.
- wsm's own parts:
  - wsm-helper runs as root with all capabilities. It scans `/proc` to wait until a user's processes are gone, and still sees everything.
  - wsm and wsm-fs need no other user's processes.
  - S3's extra check of the peer's cgroup needed that view, but the identity check itself, `SO_PEERCRED`, does not (ADR 0020).

## Decision

1. **The mount:** `deploy/install.sh` adds the line `proc /proc proc nosuid,nodev,noexec,hidepid=invisible,gid=<wsm-proc> 0 0` to `/etc/fstab`, replacing any earlier line for `/proc`. systemd-remount-fs applies it at every boot, before polkit and logind start. The line keeps `nosuid,nodev,noexec`, which a remount with `defaults` would drop.
2. **The group:** a system group `wsm-proc` sees every process. Only two services join it, through a drop-in `/etc/systemd/system/<unit>.d/wsm-proc.conf` with `SupplementaryGroups=wsm-proc`:
   - `polkit.service`;
   - `systemd-logind.service`.

   Nobody else is a member: not `wsm`, not project users, not control-room users and not the admin users. An administrator who wants a full process list uses root.
3. **When it takes effect:**
   - install.sh restarts polkit, which restarts cleanly.
   - It remounts `/proc` at once only when the running logind already has the group.
   - Otherwise it leaves logind alone, says that a reboot is needed, and hidepid starts at the next boot. On a fresh host that means one reboot after the first install. A later run of install.sh remounts directly.
4. **S3's cgroup check is dropped.** wsm does not join `wsm-proc`, so wsm cannot read the peer's cgroup. The tenant API logs the peer's PID instead.

## Consequences

- **What users see:** project users, control-room users and wsm see only their own processes. They can no longer read the argv of sandbox processes of other projects, or the processes of a control room.
- **What still sees everything:**
  - root with full capabilities, which covers wsm-helper and the isolation tests;
  - polkit and logind;
  - a rootless user for its own containers.
- **Upgrades:** a package that adds a service needing other users' processes must also get the drop-in. Monitoring agents, for example node_exporter's process collector, see only their own user's processes unless they join the group. wsm installs no such agent.
- **First install:** hidepid takes one reboot. Until then the host behaves as before, and the hidepid isolation test fails until the reboot.
- **To check on the VM** (brief P1):
  - after install.sh and a reboot, `/proc` is mounted with `hidepid=invisible`;
  - polkit and logind have the group;
  - SSH logins still get a logind session;
  - a project user and a control-room user see no other user's processes;
  - the existing isolation tests still pass.
