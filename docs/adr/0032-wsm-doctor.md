# 0032: wsm doctor and its read-only status routes

## Status

Accepted (3 December 2026). Builds on ADR 0019 (Ubuntu 26.04), 0021 (socket activation), 0022 (hidepid) and 0028 (front door).

## Context

Putting wsm with Paperclip on a real host takes many steps: packages, kernel settings, users and groups, the hidepid mount, systemd units, nftables, DNS, TLS in a reverse proxy, a passkey, the control-room image, and per project a deploy key, custody and a control room. `deploy/install.sh` checked only cgroups v2, the OS and the Podman version, and stopped at the first error. Nothing told the owner what was still missing, or how to fix it.

Some of what needs checking is known only to the running manager: its version, whether a passkey is enrolled, and whether a project's image is in its user's Podman storage. The existing routes could not answer without side effects: `POST /v1/projects/{project}/image` pulls or builds the image, and the passkey count lives only in the database, which sits in the manager's 0700 state directory next to the sealed keys.

## Decision

1. **`wsm doctor` is a subcommand of `wsm`, not a separate script.** It reuses `serve`'s flag parser and checks (`parseServeFlags`, `auth.Config.Validate`) on `WSM_SERVE_FLAGS` from `/etc/wsm/wsm.env`, so doctor and `serve` cannot disagree on what a valid configuration is. Nothing extra is installed.
2. **Doctor only looks.** It changes nothing and starts nothing, and it has no `--fix`. Every `WARN` and `FAIL` comes with a `fix:` line that gives the command or the document, so the owner sees what runs as root.
   - It calls the API only when `wsm.service` is already active. Because `wsm.socket` activates the service, a connection to the socket would otherwise start wsm.
   - It never connects to the helper socket. It only checks that the socket exists.
   - It never reads secrets: not `secret.key`, not the database, not tokens or Podman secrets. From `wsm.env` it uses only `WSM_SERVE_FLAGS`.
   - What needs root or group `wsm-admin` is `SKIP` with the reason.
3. **Two read-only API routes, for doctor:**
   - `GET /v1/status`: the manager's version, the dashboard host and the preview, board and hook domains it serves, and the number of enrolled passkeys.
   - `GET /v1/projects/{project}/status`: the project's image reference, and whether it is in the project user's Podman storage (an `exists` call, never a pull or build), the number of sandboxes against `max_sandboxes`, and whether the project has a repository and a deploy key. The key itself is not in the answer.

   Both are on the API socket (group `wsm-admin`), like every CLI route. They return no secrets and change nothing, so they are not audited, like the other read routes.
4. **Exit codes:** 0 without a `FAIL`, 1 with one, 2 for a usage error. `--json` prints the same results for machines.
5. **Heuristics, marked as such:**
   - "Own registrable domain" is checked by the last two labels, because the public suffix list would be a new dependency. A domain under a multi-label suffix (`example.co.uk`) can give a false `WARN`.
   - A DNS name that does not resolve to an address of this host gives only a `WARN`, because NAT and hairpin setups are normal.
   - The only outbound traffic is one DNS lookup of a fixed name.
6. **`install.sh` runs `wsm doctor` at the end** and shows its summary. The script does not fail on it: a `FAIL` right after the first install (such as hidepid before logind restarts) is expected, and the script stays idempotent.

## Consequences

- The owner can run `bin/wsm doctor` before the installation, as any user, and get a list of what is missing, with fixes. After the installation, the same command shows what is left: DNS, TLS, the passkey, the control-room image.
- The isolation test `TestDoctor` checks that a freshly installed host has no `FAIL`, and that removing hidepid gives a `FAIL` with the right fix.
- A check that cannot be done from the host stays a reminder (`WARN` or `SKIP` with the manual step): write access of the deploy key, the signing key on the forge account, the Paperclip workspace URL and the AI connection.
- New install requirements need a new doctor check, or doctor and `install.sh` drift apart. The checks live in `internal/doctor`, one function per check, with table-driven tests on fakes.
