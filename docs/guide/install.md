# Install

## Requirements

- A Debian-like Linux host with systemd and cgroups v2. wsm is tested on
  Debian 13.
- Podman 5, nftables and git. The install script installs them from the
  distribution's packages unless you pass `--no-packages`. It does not check
  the Podman version, and Debian 12 and Ubuntu 22.04 ship Podman 4.
- Go and, for the dashboard, Node.js with npm, to build from source.

::: danger Use a dedicated host
wsm creates Linux users, loads nftables rules and runs containers. Install
it on a machine or VM that does nothing else.
:::

## Build

```sh
git clone https://github.com/JCombee/wsm.git
cd wsm
make web     # the dashboard frontend; optional, needs Node.js and npm
make build   # bin/wsm, bin/wsm-helper and bin/wsm-fs, all static
```

## Install

```sh
sudo deploy/install.sh --bin bin --admin "$USER"
```

The script:

1. installs the packages (Podman, passt, nftables, git and their companions);
2. creates the system user and group `wsm`, the group `wsm-admin` and the
   service user `wsm-svc`;
3. installs `wsm` and `wsm-helper` in `/usr/local/bin` and `wsm-fs` in
   `/usr/local/lib/wsm/bin`;
4. creates `/etc/wsm/wsm.env` once, from `deploy/wsm.env.example`, and
   leaves it alone afterwards;
5. installs the systemd units for `wsm` and `wsm-helper`;
6. starts wsm and loads its base nftables rules.

wsm keeps its state in `/var/lib/wsm`, which only the user `wsm` can read.

It is idempotent: run it again after `make build` to update.

| Option | Meaning |
|---|---|
| `--bin DIR` | Directory with the three binaries (default: `../bin` next to the script). |
| `--admin USER` | Add `USER` to `wsm-admin`, so it can use the `wsm` CLI. Log in again afterwards. |
| `--no-packages` | Do not install Debian packages. |

## Check

```sh
wsm version
wsm project list
```

The CLI talks to the manager over a Unix socket that only `wsm-admin` can
open. Set `WSM_API_SOCKET` to use another socket.

## Next

- [Create your first project](./first-project).
- Turn on the [dashboard and previews](../dashboard).
