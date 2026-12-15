# wsm

wsm is a self-hosted manager for isolated development sandboxes for AI
coding agents (working name).

- Each project runs under its own Linux user with rootless Podman.
- Agents work inside a sandbox. They get least-privilege access to shared
  services, such as MariaDB, through an MCP server.
- A web dashboard (file browser, editor, terminal) and a CLI manage
  everything.
- [Paperclip](https://github.com/paperclipai/paperclip) can run on top as
  the control plane: one control room per project, which drives that
  project's sandboxes through wsm.

> **Work in progress.** Interfaces can still change. Run wsm on a dedicated
> host or VM, never on a machine with data you cannot lose.

This README is the short path. The full guide is in [`docs/`](docs/index.md)
(`make docs` builds it as a site).

## Requirements

- **Ubuntu 26.04 LTS** with systemd and cgroups v2, on a dedicated host or VM.
  It is the only tested platform ([ADR 0019](docs/adr/0019-ubuntu-host-platform.md)).
- **The universe component** for `podman`, `passt` and `catatonit`. If it
  is off: `sudo add-apt-repository universe`.
- **At least 6 GiB free** on `/` and `/var/tmp`. A control room takes about
  4.5 GB, plus the agent images.
- **To build:** Go (the version in `go.mod`) and, for the dashboard,
  Node.js with npm.
- **Outbound internet** for apt, image pulls and builds.

### Packages on a fresh Ubuntu install

Everything a fresh Ubuntu 26.04 install needs, in the order you need it:

| Step | Packages | Who installs them |
|---|---|---|
| 1. Build | `git make golang-go nodejs npm` | you |
| 2. Install | `podman passt uidmap dbus-user-session catatonit git openssh-client nftables iproute2 systemd` | `deploy/install.sh` |
| 3. TLS | `caddy` | you |

In one go, for steps 1 and 3:

```sh
sudo add-apt-repository -y universe   # podman, passt, catatonit and caddy live here
sudo apt-get update
sudo apt-get install -y git make golang-go nodejs npm caddy
```

`install.sh` installs the step 2 packages itself; skip that with
`--no-packages` only if you install them yourself. For wildcard
certificates through DNS-01, Caddy needs a build with your DNS provider's
plugin instead of the apt package (see
[domains and TLS](docs/guide/domains-and-tls.md)). Building on another
machine? Then the server needs neither Go nor Node.js: copy the checkout,
with `bin/`, over.

## 1. Build and check the host

```sh
git clone https://github.com/JCombee/wsm.git
cd wsm
make web      # dashboard frontend (Node.js + npm)
make build    # bin/wsm, bin/wsm-helper, bin/wsm-fs (static)
bin/wsm doctor
```

Run `make web` before `make build`: `bin/wsm` embeds the frontend. Without
it the dashboard only says that the frontend is not built. Until the
install, `wsm` is not on your `PATH`; use `bin/wsm`.

`wsm doctor` only reads; it changes nothing. It prints `OK`, `WARN`, `FAIL`
or `SKIP` per check, and a `fix:` line for every problem.

Before the installation, most checks fail. What matters at this point is
that the OS, cgroups, user namespaces, disk and DNS are `OK`.

## 2. Install

```sh
sudo deploy/install.sh --bin bin --admin "$USER"
```

The script:

- installs the packages;
- creates the `wsm` users and groups;
- hides other users' processes (`/proc` with `hidepid`);
- installs the binaries and systemd units;
- starts wsm and runs `wsm doctor`.

It is idempotent: run it again after `make build` to update.

On a first install it ends with a hint about `systemd-logind`, and doctor
reports `FAIL hidepid`. Restart logind and run the script once more, or
reboot:

```sh
sudo systemctl restart systemd-logind
sudo deploy/install.sh --bin bin
```

On a machine with a graphical session, reboot instead: restarting logind
ends that session.

Log out and back in, so your shell has group `wsm-admin`, then:

```sh
wsm doctor        # no FAIL expected; DNS, TLS and passkey WARNs come next
wsm project list
```

Back up `/var/lib/wsm/secret.key`. Without it, the deploy keys and the
service passwords in a restored database cannot be read.

## 3. Domains, TLS and a passkey

The dashboard, previews, Paperclip boards and webhooks each need a name. Give
each one its own registrable domain:

| What | DNS record | Listener |
|---|---|---|
| Dashboard | `dash.example.com` | `127.0.0.1:8080` |
| Previews | `*.example-preview.net` | `127.0.0.1:8081` |
| Boards | `*.example-board.net` | `127.0.0.1:8082` |
| Webhooks | `*.example-hooks.net` | `127.0.0.1:8083` |

1. Point the records at the host.
2. Put Caddy in front, starting from
   [`deploy/Caddyfile.example`](deploy/Caddyfile.example). The wildcards need
   DNS-01; on a private network, use `tls internal`.
3. Set the flags in `/etc/wsm/wsm.env`:

   ```sh
   WSM_SERVE_FLAGS=--dashboard-host dash.example.com --preview-domain example-preview.net --board-domain example-board.net --hook-domain example-hooks.net
   ```

4. Restart wsm, check, and enroll a passkey:

   ```sh
   sudo systemctl restart wsm
   wsm doctor
   wsm auth enroll   # open the one-time link in a browser
   ```

Details: [domains and TLS](docs/guide/domains-and-tls.md).

## 4. A project and a sandbox

```sh
wsm project create --slug shop --containerfile examples/node/Containerfile \
  --repo git@github.com:acme/shop.git --branch main
wsm project key shop                     # add as a deploy key on the repository
wsm sandbox create shop/login-fix
wsm sandbox start shop/login-fix
wsm shell shop/login-fix
```

Details: [first project](docs/guide/first-project.md),
[workspace images](docs/guide/images.md) and
[agents and MCP](docs/guide/agents.md). To let another system (Claude Code,
Codex, Cursor) create and start projects and sandboxes for you, see the
[admin MCP](docs/guide/admin-mcp.md).

## 5. Paperclip on top

```sh
wsm project custody shop --name "Your Name" --email you@example.com
wsm controlroom create shop
wsm controlroom build                    # prints IMAGE_ID and S3_IMAGE_ID
wsm controlroom images shop IMAGE_ID S3_IMAGE_ID
wsm controlroom start shop
wsm controlroom board shop               # repeat until "ok"
wsm controlroom provision shop
wsm doctor --project shop
```

Then do these steps by hand; `wsm doctor` cannot check them:

- Give the deploy key **write access** on the repository.
- Add the signing key printed by `wsm project custody` to your forge
  account, as an SSH **signing** key.
- Open `https://shop.example-board.net` and log in with your passkey.
- In Paperclip:
  - add an AI connection;
  - point the project's workspace at `file:///paperclip/wsm/origin.git`;
  - create an agent in the `wsm` environment.

Agents push through the MCP tool `push_request`. Review their requests with
`wsm push list|diff|approve|changes`, or in the dashboard.

Details: [Paperclip](docs/guide/paperclip.md).

## When something is wrong

Run `wsm doctor`, or `wsm doctor --project SLUG` for a project. Then look
the check up in [troubleshooting](docs/guide/troubleshooting.md). Logs:
`journalctl -u wsm -u wsm-helper`.

After a reboot, wsm and the control rooms come back on their own, but
sandboxes do not: start them with `wsm sandbox start PROJECT/SANDBOX`.

## More

- [CLI reference](docs/reference/cli.md),
  [configuration](docs/reference/config.md) and
  [MCP tools](docs/reference/mcp.md).
- [Security model](docs/security.md).
- [Architecture decisions](docs/adr/index.md).

## Development

```sh
make test     # unit tests
make lint     # go vet and staticcheck
make docs     # documentation site (VitePress)
```

Isolation tests (`test/isolation/`, build tag `isolation`) run only as root
on a disposable VM: `make isolation-test`. The repository's working rules,
including the security invariants, are in [`CLAUDE.md`](CLAUDE.md).
