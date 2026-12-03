# Install

This page takes a bare Ubuntu 26.04 host to a running wsm. The next pages
add the [domains and TLS](./domains-and-tls) for the dashboard and the
boards, and [Paperclip](./paperclip) on top.

::: danger Use a dedicated host
wsm creates Linux users, hides other users' processes, loads nftables rules
and runs containers. Install it on a machine or VM that does nothing else.
:::

## Requirements

- **Ubuntu 26.04 LTS** with systemd and cgroups v2. It is the only tested
  platform ([ADR 0019](../adr/0019-ubuntu-host-platform)). Other systemd
  hosts may work; `wsm doctor` warns about them.
- **The universe component**, for `podman`, `passt` and `catatonit`. Cloud
  images have it on; otherwise `sudo add-apt-repository universe`.
- **Podman 5** (Ubuntu 26.04 ships it), nftables, git and OpenSSH. The
  install script installs them from Ubuntu's packages, unless you pass
  `--no-packages`.
- **Disk:** at least 6 GiB free on `/` and `/var/tmp`. A control room takes
  about 4.5 GB, and each project's agent image comes on top.
- **To build:** Go (the version in `go.mod`) and, for the dashboard,
  Node.js with npm. You can build on another machine and copy the checkout
  over, `bin/` included.
- **Outbound internet** for apt, image pulls and builds. Inbound, only the
  TLS proxy needs to be reachable (see [domains and TLS](./domains-and-tls)).

## Check the host first

`wsm doctor` checks everything below, before and after the installation.
It only reads: it changes nothing and starts nothing. Build first, then run
it from the checkout:

```sh
git clone https://github.com/JCombee/wsm.git
cd wsm
make web     # the dashboard frontend; needs Node.js and npm
make build   # bin/wsm, bin/wsm-helper and bin/wsm-fs, all static
bin/wsm doctor
```

On a bare host most checks fail: the users, the binaries and the services
do not exist yet. What matters before the installation is that the OS,
cgroups v2, user namespaces, disk and DNS are `OK`. Every `WARN` and `FAIL`
comes with a `fix:` line; the [troubleshooting](./troubleshooting) page
explains each one. `bin/wsm doctor --json` gives the same for scripts; the
exit code is 1 when any check fails.

Some checks need root (the nftables table) or group `wsm-admin` (the API).
As another user they show `SKIP` with the reason.

## Install

Run the script from the checkout. It needs `deploy/` and
`integrations/paperclip-provider/` next to each other: the control-room
image is built from both.

```sh
sudo deploy/install.sh --bin bin --admin "$USER"
```

The script:

1. installs the packages: `podman passt uidmap dbus-user-session catatonit
   git openssh-client nftables iproute2 systemd`, and stops if Podman is
   older than 5;
2. creates the system user `wsm` with groups `wsm` and `wsm-admin`, the
   service user `wsm-svc` (shared services) and the build user `wsm-build`
   (control-room images), each with its own subordinate ID range;
3. hides other users' processes: `/proc` gets `hidepid=invisible` with
   group `wsm-proc` ([ADR 0022](../adr/0022-hidepid-on-the-host)), in
   `/etc/fstab` too;
4. installs `wsm` and `wsm-helper` in `/usr/local/bin`, `wsm-fs` in
   `/usr/local/lib/wsm/bin`, and the control-room build context in
   `/usr/local/share/wsm/controlroom`;
5. creates `/etc/wsm/wsm.env` once, from `deploy/wsm.env.example`, and
   leaves it alone afterwards;
6. installs the systemd units and the cgroup delegation for user managers,
   starts wsm and waits for its nftables base rules;
7. runs `wsm doctor` and prints the result. A `FAIL` there does not stop
   the script.

wsm keeps its state in `/var/lib/wsm`, which only the user `wsm` can read.
The script is idempotent: run it again after `make build` to update.

| Option | Meaning |
|---|---|
| `--bin DIR` | Directory with the three binaries (default: `../bin` next to the script). |
| `--admin USER` | Add `USER` to `wsm-admin`, so it can use the `wsm` CLI. Log in again afterwards. |
| `--no-packages` | Do not install packages with apt. |

## Hidepid and systemd-logind

`systemd-logind` must be in group `wsm-proc` before `/proc` can be
remounted with `hidepid`, or logins break. The script adds the group to
logind's unit, but does not restart logind itself, because a restart can
end sessions. On a first install it therefore ends with:

```
== reboot to hide other users' processes: systemd-logind gets group wsm-proc at its next start (ADR 0022)
== or, without a reboot: systemctl restart systemd-logind, then run this script again
```

and `wsm doctor` reports `FAIL hidepid`. Do one of:

```sh
sudo reboot
# or, on a server without a graphical session:
sudo systemctl restart systemd-logind
sudo deploy/install.sh --bin bin
```

SSH sessions survive the logind restart. Afterwards `wsm doctor` shows
`OK hidepid`.

## Check again

Log in again, so your shell has group `wsm-admin`, then:

```sh
wsm doctor
wsm version
wsm project list
```

`wsm doctor` should now show no `FAIL`. Expected `WARN`s at this point:

- `serve-flags`: there is no dashboard yet (CLI only);
- the DNS and proxy checks, until you set up
  [domains and TLS](./domains-and-tls);
- `passkey`, until you enroll one.

The CLI talks to the manager over a Unix socket that only `wsm-admin` can
open. Set `WSM_API_SOCKET` to use another socket.

## After a reboot

wsm and its control rooms come back by themselves. Sandboxes do not: start
the ones you need with `wsm sandbox start PROJECT/SANDBOX`.

Back up `/var/lib/wsm/secret.key`. It seals the deploy keys and the
control-room secrets; without it, a restored database is useless.

## Next

- [Domains and TLS](./domains-and-tls) for the dashboard, previews, boards
  and webhooks.
- [Create your first project](./first-project).
- [Run Paperclip on top](./paperclip).
