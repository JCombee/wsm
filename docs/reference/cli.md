# CLI

`wsm` is both the manager (`wsm serve`) and its command-line client. The
client talks to the manager over the API socket. Only members of
`wsm-admin` can open it; `WSM_API_SOCKET` overrides the path.

Running `wsm` without arguments prints the usage. A wrong call exits with
code 2.

## project

```sh
wsm project create --slug SLUG (--image REF | --containerfile PATH)
                   [--repo SSH-URL [--branch BASE]] [--name NAME]
                   [--cpus N] [--memory SIZE] [--pids N] [--app-port PORT]
wsm project list
wsm project image SLUG
wsm project key SLUG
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
pulled at the first `sandbox create`, not here. A project cannot be changed
after it is created.

`image` rebuilds or pulls the workspace image again; new sandboxes use it.
`key` prints the public deploy key. `delete` deletes the project with all
its sandboxes (revoking their service grants), its Linux user, its home
volume and its git mirror.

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
wsm sandbox create|start|stop|delete PROJECT/SANDBOX
wsm sandbox list [PROJECT]
```

A sandbox slug follows the same rules as a project slug. `create` gets the
project's image if needed and creates the pod; `start` seeds the code on
the first start of a project with a repository. `delete` also revokes the
sandbox's service accounts and drops its databases.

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

The dashboard and preview flags are in [configuration](./config).

## version

```sh
wsm version
```
