# Project config

A project's whole ceiling is one YAML document ([ADR 0034](../adr/0034-project-config-yaml)).
Read it with `wsm project config get SLUG`, change it with
`wsm project config apply SLUG --file PATH`, or edit it in the dashboard
(tab **Config**, with a passkey step-up to apply).

```yaml
version: 1
project: shop
name: Shop
image:
  ref: docker.io/library/node:22
limits:
  cpus: "2"
  memory: 4Gi
  pids: 1024
app_port: 3000
max_sandboxes: 5
repo:
  url: git@github.com:acme/shop.git
  base_branch: main
custody:
  committer_name: Owner
  committer_email: owner@example.com
  sensitive: default
services:
  - block: mariadb
    tags: ["11.4"]
    profile: dev
control_room:
  env_deny: [AWS_SECRET_ACCESS_KEY]
  egress:
    dns: true
    allow: ["10.0.0.0/24:443"]
```

## Reading rules

- At most 256 KiB, exactly one YAML document.
- Unknown fields, duplicate keys, anchors, aliases and explicit tags (other
  than the plain scalar ones) are errors. Every error names the field:
  `limits.memory: must be at least 64Mi`.
- `get` prints the canonical form: defaults filled in, limits in their
  shortest form, sorted lists. The **revision** is the SHA-256 of that text.
- A section left out is left alone, except `repo`: `services`, `custody`,
  `control_room`, its `env_deny` and `egress`, and `custody.sensitive` keep
  what the project has. `services: []` removes every block. Leaving out
  `repo` means the project has no repository.

## Fields

| Field | Meaning |
|---|---|
| `version` | The document version. Must be `1`. |
| `project` | The project's slug. It must equal the project's own and cannot change. |
| `name` | Display name, at most 100 bytes without control characters. Default: the slug. |
| `image.ref` | Registry image reference. Give exactly one of `ref` and `containerfile`. |
| `image.containerfile` | The Containerfile text, at most 256 KiB. Changing the image or the Containerfile starts no build; run `wsm project image SLUG`. |
| `limits.cpus` | CPU limit per sandbox: `2`, `1.5` or `1500m`. 0.1 to 64. Default 2. |
| `limits.memory` | Memory limit per sandbox: bytes with an optional `Ki`, `Mi` or `Gi` suffix. 64Mi to 256Gi. Default 2Gi. |
| `limits.pids` | Process limit per sandbox: 64 to 65536. Default 1024. |
| `app_port` | Port the app listens on in the sandbox, for the preview. `0` or left out: no preview. |
| `max_sandboxes` | The most sandboxes the control room may make: 0 to 1000. Default 5. |
| `repo.url` | SSH repository: `ssh://user@host[:port]/path` or `user@host:path`. |
| `repo.base_branch` | Base branch. Default `main`. |
| `custody.committer_name`, `custody.committer_email` | The committer of re-signed commits ([ADR 0029](../adr/0029-push-requests)). Needs `repo`. Custody cannot be removed. |
| `custody.sensitive` | `default`, or a list of 1 to 200 path patterns. |
| `services[].block` | A block id, once per block. |
| `services[].tags` | Allowed versions; the first is the default. |
| `services[].profile` | The block's profile (default: the block's default, `dev`). |
| `control_room.env_deny` | Environment names the control room never passes on. The project needs a control room. |
| `control_room.egress.dns` | Whether the control room may use DNS. |
| `control_room.egress.allow` | The egress allowlist as `cidr:port` strings ([ADR 0025](../adr/0025-control-room-egress)). |

Not in the document: the slug, the Linux user, the deploy key, the signing
key and the control room's approved images, which keep their own commands
(`wsm project key`, `wsm controlroom images`).

## Applying

- `apply` checks the whole document first; any error means nothing changes.
- Then it changes the project columns in one transaction, then services,
  custody, `env_deny` and egress, in that order. If a later step fails, the
  error says which parts are applied; apply again to finish. Applying the
  same document twice changes nothing.
- With `If-Match` (the CLI sends the current revision, or `--revision`) an
  apply on top of a changed project is refused with 409.
- `--dry-run` prints the changes per field and changes nothing.
- The repository (URL and base branch) changes, appears or disappears only
  when the project has no sandboxes and no open push requests. A new URL
  drops the old mirror; a project that gets its first repository gets a
  deploy key (`wsm project key`). Removing the repository removes the deploy
  key.
- Sandboxes that exist keep what they were made with. A changed image,
  limit or app port shows as drift on the sandbox.
- Every apply that changes something writes the audit event
  `project.config.apply` with the revisions and the changed field paths,
  never the values.

## HTTP

`GET /v1/projects/{project}/config` returns the YAML and the header
`X-Config-Revision`. `PUT /v1/projects/{project}/config` takes the YAML and
`If-Match: <revision>`; `?dry_run=1` changes nothing. From the dashboard the
`PUT` needs a step-up for the scope `config:<project id>:<SHA-256 of the
body>`.
