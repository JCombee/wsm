# CLI

`wsm` is both the manager (`wsm serve`) and its command-line client. The
client talks to the manager over the API socket. Only members of
`wsm-admin` can open it; `WSM_API_SOCKET` overrides the path.

Running `wsm` without arguments prints the usage. A wrong call exits with
code 2.

## Synopsis

This is what `wsm` prints without arguments; a test keeps it equal to the
code.

```
wsm admin-token create --name NAME [--expires DURATION] | list | revoke NAME
wsm audit verify [--db PATH]
wsm auth enroll
wsm controlroom create|show|delete|start|stop|board PROJECT | list | build | provision PROJECT [--wait DURATION] | env-deny PROJECT (NAME... | --none) | egress PROJECT [--dns] (CIDR:PORT... | --none) | images PROJECT IMAGE_ID S3_IMAGE_ID
wsm doctor [--project SLUG] [--json]
wsm project create --slug SLUG (--image REF | --containerfile PATH) [--repo SSH-URL [--branch BASE]] [--name NAME] [--cpus N] [--memory SIZE] [--pids N] [--app-port PORT] | image SLUG | key SLUG | list | delete SLUG | block list SLUG | block set SLUG BLOCK --tag TAG [--tag TAG]... [--profile NAME] | block remove SLUG BLOCK | set SLUG --max-sandboxes N | custody SLUG [--name NAME --email EMAIL [--sensitive PATTERN... | --default-sensitive]] | config get SLUG | config apply SLUG --file PATH [--dry-run] [--revision REV]
wsm push list PROJECT | diff|approve PROJECT ID | changes PROJECT ID --comment TEXT
wsm sandbox create|start|stop|recreate|delete PROJECT/SANDBOX | list [PROJECT]
wsm serve [--db PATH] [--socket PATH] [--helper-socket PATH] [--dashboard-host HOST --dashboard-addr ADDR] [--preview-domain DOMAIN --preview-addr ADDR] [--board-domain DOMAIN --board-addr ADDR] [--hook-domain DOMAIN --hook-addr ADDR] [--admin-mcp-host HOST --admin-mcp-addr ADDR]
wsm service list
wsm shell PROJECT/SANDBOX
wsm version
```

## doctor

```sh
wsm doctor [--project SLUG] [--json]
```

Checks the host, and with `--project` one project, without changing
anything ([ADR 0032](../adr/0032-wsm-doctor)). Each check prints `OK`,
`WARN`, `FAIL` or `SKIP` and a finding; every `WARN` and `FAIL` has a
`fix:` line with the command or document. It works before the installation
(`bin/wsm doctor`) and as any user; checks that need root or group
`wsm-admin` are `SKIP` with the reason. It reads no secrets.

| Flag | Meaning |
|---|---|
| `--project` | Also check this project: image, sandbox cap, repository, deploy key, custody, control room and board. |
| `--json` | Print the results as JSON: `version`, `results` (`id`, `status`, `finding`, `fix`) and `summary`. |

Exit code 0 without a `FAIL`, 1 with one, 2 for a usage error. Every check
is explained in [troubleshooting](../guide/troubleshooting).

## project

```sh
wsm project create --slug SLUG (--image REF | --containerfile PATH)
                   [--repo SSH-URL [--branch BASE]] [--name NAME]
                   [--cpus N] [--memory SIZE] [--pids N] [--app-port PORT]
wsm project list
wsm project image SLUG
wsm project key SLUG
wsm project set SLUG --max-sandboxes N
wsm project custody SLUG [--name NAME --email EMAIL [--sensitive PATTERN... | --default-sensitive]]
wsm project config get SLUG
wsm project config apply SLUG --file PATH [--dry-run] [--revision REV]
wsm project delete SLUG
```

| Flag | Meaning |
|---|---|
| `--slug` | Project slug, required: 1-32 lowercase letters, digits and dashes, starting with a letter and not ending with a dash. |
| `--name` | Display name (default: the slug). |
| `--image` | Workspace image from a public registry. |
| `--containerfile` | Local Containerfile to build the workspace image from. |
| `--repo` | Git repository over SSH: `ssh://user@host[:port]/path` or `user@host:path`. |
| `--branch` | Base branch of the repository (default `main`). Needs `--repo`. |
| `--cpus` | CPU limit per sandbox, for example `1.5`: 0.1 to 64 (default 2). |
| `--memory` | Memory limit per sandbox with a `k`, `m` or `g` suffix, for example `2g`: 64 MiB to 256 GiB (default 2 GiB). |
| `--pids` | Process limit per sandbox: 64 to 65536 (default 1024). |
| `--app-port` | Port the app listens on in the sandbox, for the preview (default: no preview). |

Give exactly one of `--image` and `--containerfile`. The image is built or
pulled at the first `sandbox create`, not here. After it is created, a
project changes with `set`, `custody`, the block commands and, for
everything at once, [`config`](#project-config).

`image` rebuilds or pulls the workspace image again; new sandboxes use it.
`key` prints the public deploy key; give it write access for push
requests. `delete` deletes the project with all its sandboxes (revoking
their service grants), its control room, its Linux user, its home volume
and its git mirror.

`set --max-sandboxes N` caps the sandboxes the control room may make,
counting all of the project's sandboxes ([ADR 0020](../adr/0020-tenant-api)).

## project config

```sh
wsm project config get SLUG
wsm project config apply SLUG --file PATH [--dry-run] [--revision REV]
```

Reads and changes a project's whole ceiling as one YAML document
([ADR 0034](../adr/0034-project-config-yaml)); the fields are in the
[project config reference](./project-config). `get` prints the document in
canonical form. `apply` validates all of it first, then changes the project;
an invalid document is refused with one error per field, and nothing
changes.

| Flag | Meaning |
|---|---|
| `--file` | The document to apply, or `-` for standard input. Required. |
| `--dry-run` | Print the changes per field and change nothing. |
| `--revision` | The revision the document is based on. Without it, `apply` takes the project's current revision. Give the revision from `get` to refuse an apply when someone else changed the project in between. |

A document equal to the project's state prints "no changes". When a later
step fails, the error lists the parts that were applied; apply the same
document again to finish.

## project custody

```sh
wsm project custody SLUG
wsm project custody SLUG --name NAME --email EMAIL [--sensitive PATTERN... | --default-sensitive]
```

Shows or sets the project's git custody ([ADR 0029](../adr/0029-push-requests)).
The first form prints the committer, the public signing key and the
sensitive paths. The second sets the committer of re-signed commits and
creates the signing key on first use; add that key to the forge account of
`--email` as a signing key.

| Flag | Meaning |
|---|---|
| `--name` | Committer name of re-signed commits. Required when setting. |
| `--email` | Committer email: your verified address on the forge. Required when setting. |
| `--sensitive` | A path pattern whose changes need your review before a push; repeat for more. Replaces the project's list. |
| `--default-sensitive` | Go back to wsm's default list (CI, build and container files, submodules). |

Without `--sensitive` or `--default-sensitive`, the project keeps its list.

## project block

```sh
wsm project block list SLUG
wsm project block set SLUG BLOCK --tag TAG [--tag TAG]... [--profile NAME]
wsm project block remove SLUG BLOCK
```

Sets which services and versions the project's sandboxes may enable. Put
the project and the block before the flags. The first `--tag` is the
default; the only profile is `dev`. See [services](../guide/services).

## service

```sh
wsm service list
```

Lists the shared service instances that run on the host, one per block and
tag, with their address on `wsm0`, state (`ready` or `down`) and server
version. An instance appears once a project's block allows its tag. The
list is empty on a new host, and per-sandbox blocks (`redis`) never show up
here. The catalog itself is on the [services](../guide/services) page.

## sandbox

```sh
wsm sandbox create|start|stop|recreate|delete PROJECT/SANDBOX
wsm sandbox list [PROJECT]
```

A sandbox slug follows the same rules as a project slug. `create` gets the
project's image if needed and creates the pod; `start` seeds the code on
the first start of a project with a repository. `delete` also revokes the
sandbox's service accounts and drops its databases.

`list` has a `DRIFT` column: `-` for a sandbox that matches its project, or
the reasons it does not (`image`, `limits`, `app_port`, `env`, `spec`, or
`unknown` for a sandbox from before drift was recorded). `recreate` makes
the sandbox's pod and container again from the project as it is now
([ADR 0034](../adr/0034-project-config-yaml)): processes in the sandbox
stop, the code and the home volume stay, its service accounts stay, and it
gets a new MCP token (the old one stops working at once; agents inside need
to be restarted to see the new one). A sandbox that ran starts again. If
the project's image is missing, `recreate` pulls or builds it first.

## controlroom

```sh
wsm controlroom create|show|delete|start|stop|board PROJECT
wsm controlroom list
wsm controlroom build
wsm controlroom images PROJECT IMAGE_ID S3_IMAGE_ID
wsm controlroom provision PROJECT [--wait DURATION]
wsm controlroom env-deny PROJECT (NAME... | --none)
wsm controlroom egress PROJECT [--dns] (CIDR:PORT... | --none)
```

Manages a project's control room: a pod with Paperclip under its own Linux
user ([ADR 0023](../adr/0023-control-room-pod)). See [Paperclip](../guide/paperclip)
for the order of the steps.

| Subcommand | Meaning |
|---|---|
| `create` | Create the control room's user and tenant socket. |
| `show` | Print its user, socket, `env_deny`, egress, images, pod state and the board and webhook URLs. |
| `list` | List all control rooms. |
| `build` | Build the control-room image and pull the object store image (minutes); prints both IDs. |
| `images` | Approve the two image IDs for this project. The pod starts only with approved images. |
| `start`, `stop` | Start the pod (the first start takes minutes) or stop it. wsm starts enabled pods again after a restart. |
| `board` | Ask Paperclip's health endpoint: `ok`, `starting` or `down`. |
| `provision` | Seed the company and you as owner; waits for the board up to `--wait` (default 10m, at most 30m). |
| `env-deny` | Environment names that never reach a sandbox from this control room; `--none` clears the list ([ADR 0024](../adr/0024-control-room-secrets)). |
| `egress` | The control room's outbound allowlist as `a.b.c.d/n:port` or `a.b.c.d:port`, with `--dns` for DNS; `--none` closes it again ([ADR 0025](../adr/0025-control-room-egress)). |
| `delete` | Remove the control room, its pod, user and data. |

## push

```sh
wsm push list PROJECT
wsm push diff PROJECT ID
wsm push approve PROJECT ID
wsm push changes PROJECT ID --comment TEXT
```

Reviews push requests that agents made with the MCP tool `push_request`
([ADR 0029](../adr/0029-push-requests)). `list` shows them with their
state and sensitive paths; `diff` prints the diff, with control characters
removed; `approve` pushes the re-signed commits to `agent/<sandbox>`;
`changes` sends the request back with a comment the agent reads with
`push_status`. The CLI needs no step-up; the dashboard asks for the passkey
again ([ADR 0030](../adr/0030-step-up)).

## shell

```sh
wsm shell PROJECT/SANDBOX
```

Attaches the terminal to tmux in a running sandbox.

## auth

```sh
wsm auth enroll
```

Prints a one-time link (valid for 15 minutes) to register a dashboard
passkey. See [dashboard and previews](../dashboard).

## admin-token

```sh
wsm admin-token create --name NAME [--expires DURATION]
wsm admin-token list
wsm admin-token revoke NAME
```

Manages the bearer tokens of the [admin MCP](../guide/admin-mcp). They are
made and revoked with the CLI only: the dashboard refuses these routes.

- `create` prints the token on stdout, once. wsm stores only its hash, so a
  lost token cannot be shown again: revoke it and make a new one. `--name`
  is 1 to 40 lowercase letters, digits or dashes; `--expires` is a duration
  such as `720h` (default: no expiry).
- `list` shows each token's name, state (`active`, `revoked` or `expired`),
  creation time, expiry and last use. It never shows a value.
- `revoke` stops a token at once. The name stays taken, so the audit log's
  `admin-mcp:NAME` keeps its meaning.

## audit

```sh
sudo -u wsm wsm audit verify [--db PATH]
```

Checks the hash chain of the audit log. It reads the manager's database
(default `/var/lib/wsm/wsm.db`) directly and read-only, so it works while
the manager is down. Only the user `wsm` can read that directory, hence the
`sudo -u wsm`; the API socket is not used.

## serve

```sh
wsm serve [--db PATH] [--socket PATH] [--helper-socket PATH]
          [--secret-key PATH] [--helper-dir DIR]
          [--dashboard-host HOST --dashboard-addr ADDR]
          [--preview-domain DOMAIN --preview-addr ADDR]
          [--board-domain DOMAIN --board-addr ADDR]
          [--hook-domain DOMAIN --hook-addr ADDR]
          [--admin-mcp-host HOST --admin-mcp-addr ADDR]
```

Runs the manager. systemd starts it through `wsm.service`; set the flags in
`/etc/wsm/wsm.env` (see [configuration](./config)).

| Flag | Default | Meaning |
|---|---|---|
| `--db` | `/var/lib/wsm/wsm.db` | The manager's SQLite database. |
| `--socket` | `/run/wsm/api.sock` | The API socket, unless systemd passes one. |
| `--helper-socket` | `/run/wsm/helper.sock` | The socket of `wsm-helper`. |
| `--secret-key` | `/var/lib/wsm/secret.key` | Key that seals the deploy keys; created on the first start. |
| `--helper-dir` | `/usr/local/lib/wsm/bin` | Host directory with `wsm-fs`, mounted read-only into sandboxes. Without `wsm-fs` there, sandboxes get no file access from the dashboard. |

The dashboard, preview, board, webhook and admin MCP flags are in
[configuration](./config).

## version

```sh
wsm version
```
