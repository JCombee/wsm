# Troubleshooting

Start with `wsm doctor` (add `--project SLUG` for a project). It prints one
line per check: `OK`, `WARN`, `FAIL` or `SKIP`, and a `fix:` line for every
`WARN` and `FAIL`. It only reads; nothing it suggests runs by itself.
`SKIP` means the check could not run: it needs root, group `wsm-admin`, or
a running wsm, and says which.

Logs: `journalctl -u wsm -u wsm-helper`.

## Host checks

### os

wsm is tested only on Ubuntu 26.04 LTS
([ADR 0019](../adr/0019-ubuntu-host-platform)). Elsewhere this is a `WARN`:
it may work, but nothing is promised.

### cgroups

Sandboxes get CPU, memory and process limits through cgroups v2. The host
must mount the unified hierarchy (Ubuntu does), and user managers must get
the `cpu`, `memory` and `pids` controllers. `install.sh` installs
`/etc/systemd/system/user@.service.d/wsm-delegate.conf` for that; it takes
effect for user managers that start afterwards.

### podman, packages

wsm needs Podman 5 and `pasta`/`passt`, `newuidmap`/`newgidmap`
(`uidmap`), `catatonit`, `nft`, `git` and `ssh`. `podman`, `passt` and
`catatonit` are in Ubuntu's universe component:
`sudo add-apt-repository universe`, then run `install.sh` again.

### userns

Rootless Podman needs user namespaces. Ubuntu restricts unprivileged user
namespaces through AppArmor and lets Podman and crun use them through its
own profiles in `/etc/apparmor.d/`. If those are missing, reinstall the
packages (`sudo apt-get install --reinstall apparmor podman crun`). Do not
turn the restriction off with
`kernel.apparmor_restrict_unprivileged_userns=0`; wsm does not need that
(ADR 0019).

### hidepid

`/proc` must be mounted with `hidepid=invisible,gid=<wsm-proc>`, so project
and control-room users cannot see each other's processes and command lines
([ADR 0022](../adr/0022-hidepid-on-the-host)). `install.sh` writes the
fstab line and remounts `/proc`, but only once `systemd-logind` runs with
group `wsm-proc`. After a first install, restart logind and run the script
again (or reboot):

```sh
sudo systemctl restart systemd-logind
sudo deploy/install.sh --bin bin
```

A `WARN` says the mount is right now, but the fstab line is missing, so a
reboot loses it.

### accounts, cli-access

`install.sh` creates the users `wsm`, `wsm-svc` and `wsm-build` and the
groups `wsm`, `wsm-admin` and `wsm-proc`. To use the CLI you must be in
`wsm-admin`: `sudo usermod -aG wsm-admin "$USER"`, then log in again. Until
you do, doctor says the group is not active in this session yet.

### wsm, wsm-helper, wsm-fs

The binaries must be static (built with `CGO_ENABLED=0`, as `make build`
does), owned by root and writable only by root. `wsm-fs` is mounted
read-only into every sandbox, so this matters.

### state-dir, wsm.env

`/var/lib/wsm` holds the database and `secret.key`; only user `wsm` may
read it (mode `0700`). `/etc/wsm/wsm.env` holds the flags of `wsm serve`.

### serve-flags, front-door, registrable

Doctor checks `WSM_SERVE_FLAGS` with the same code as `wsm serve`. A `FAIL`
there means wsm will not start with these flags; the message says why.
Without `--dashboard-host`, wsm runs for the CLI only (`WARN`). Without
`--board-domain` and `--hook-domain`, control-room boards and webhooks are
not reachable. Two names sharing a registrable domain give a `WARN`; see
[domains and TLS](./domains-and-tls).

### frontend

The dashboard frontend is built by `make web` (Node.js and npm) and
embedded by `make build`. A binary built without it serves a dashboard
that only asks for `make web`, so nobody can enroll a passkey or open a
board. With a dashboard configured that is a `FAIL`, otherwise a `WARN`.
Doctor checks the binary it runs as, so run the installed `wsm doctor`
after an install. Fix:

```sh
sudo apt-get install -y nodejs npm   # when npm is missing
make web && make build
sudo deploy/install.sh --bin bin
```

### wsm-helper.socket, wsm.socket, wsm.service, socket

The units must be enabled and active, and `/run/wsm/api.sock` and
`/run/wsm/helper.sock` must exist. If `wsm.service` fails, the journal has
the reason; a common one is a wrong flag in `wsm.env`.

### nftables

The table `inet wsm` holds the egress rules of every sandbox and control
room ([ADR 0001](../adr/0001-per-uid-egress-filter)). wsm loads it at
start and does not start without it. Listing it needs root, so doctor
skips this check for other users.

### subids

Rootless Podman maps container IDs to the user's subordinate IDs in
`/etc/subuid` and `/etc/subgid`. `wsm-svc`, `wsm-build` and every project
(`wsm-p-*`) and control-room (`wsm-cr-*`) user need a range of 65536.
`install.sh` adds them for `wsm-svc` and `wsm-build`; wsm-helper adds them
when it creates a project or a control room. If one is missing, delete and
recreate the project or control room.

### disk

Doctor warns below 6 GiB free on `/` and `/var/tmp`. A control room takes
about 4.5 GB (its image three times over and a temporary copy while
loading), and every project's agent image comes on top. `podman load`
copies an image to `/var/tmp` first.

### dns, dns NAME

The host must resolve names, for apt, image pulls and builds. For the
front-door names, doctor checks that they resolve to an address of this
host; behind NAT they resolve to the router's address, which is fine.

### proxy :443, listener

Something must serve HTTPS on port 443 (Caddy, see
[domains and TLS](./domains-and-tls)), and each of wsm's loopback listeners
must answer for the flags that are on.

### api

The API answers when `wsm.service` runs and you may open its socket.
Doctor asks it only when the service is already active, because a
connection to the socket would start it. A `WARN` with two versions means
the running wsm is not the binary you ran: run `install.sh` again.

### passkey

With a dashboard, at least one passkey must be enrolled: `wsm auth enroll`.

### admin-mcp

Only when `--admin-mcp-host` is set. The running wsm must serve the admin
MCP, and at least one admin token must be active: `wsm admin-token create
--name NAME`. Doctor sees only the number of active tokens, never a token.
A `WARN` that the running wsm does not serve it yet means wsm was not
restarted after you changed `wsm.env`. The listener and the DNS name are
checked under `listener admin MCP` and `dns`. See the
[admin MCP guide](./admin-mcp).

### controlroom-images

Every control room needs approved images: `wsm controlroom build`, then
`wsm controlroom images PROJECT IMAGE_ID S3_IMAGE_ID`.

## Project checks

### project, image, sandboxes

The project must exist. The agent image is built or pulled by the first
sandbox, or now with `wsm project image SLUG`. When the project has
`max_sandboxes` sandboxes, the control room cannot make another one: delete
some, or raise the cap with `wsm project set SLUG --max-sandboxes N`.

### repo, deploy-key, custody, forge

Without a repository, Paperclip gets no origin and nothing can be pushed;
a repository is set when the project is created. Custody needs a committer
name and email (`wsm project custody`). The `forge` line is always a
`WARN`: doctor cannot see from the host whether the deploy key has write
access, or whether the signing key is on your forge account.

### controlroom, controlroom-pod, tenant-socket, board, front-door

The control room must exist, have approved images, run, and have its
tenant socket open. `board` asks Paperclip's health endpoint inside the
pod; `starting` is normal for a few minutes after a start. A control room
learns its board and webhook URLs at its next start.

### paperclip

Always a `WARN`: doctor cannot read Paperclip's own settings without its
secrets. Check by hand that the project's workspace points at
`file:///paperclip/wsm/origin.git` and that there is an AI connection (see
[Paperclip](./paperclip)).

## Known pitfalls

- **After a reboot, sandboxes stay stopped.** wsm and the control rooms
  come back; start sandboxes with `wsm sandbox start PROJECT/SANDBOX`.
- **Docker Hub limits anonymous pulls** per IP address. Many new service
  tags or images at once can fail with `toomanyrequests`; wait, or pull
  less at a time.
- **Back up `/var/lib/wsm/secret.key`** with the database. Without it the
  deploy keys, the service passwords and the control-room secrets cannot
  be read. Do not restore the database without the matching service
  volumes.
- **Disk space** runs out first on small hosts; see [disk](#disk).
- **A stop that hangs:** Ubuntu's AppArmor profile for `nc.openbsd` also
  confines `nc` inside containers, and signals to it can be denied. Look
  for `nc` in that sandbox first (ADR 0019).
