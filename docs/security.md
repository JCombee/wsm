# Security model

wsm assumes that whatever runs inside a sandbox is hostile. These rules hold
everywhere in the code, and the isolation tests check them on a real host.

## The sandbox

- The workspace container runs as user 1000, with `--cap-drop=ALL`,
  `no-new-privileges`, the default seccomp profile, and CPU, memory and
  pids limits.
- Each project has its own Linux user with rootless Podman. Projects cannot
  see each other's containers, files or networks.
- Nothing from the host is mounted into a sandbox: not the Podman socket,
  not a host path. The one exception is the read-only `wsm-fs` helper at
  `/opt/wsm/bin`.
- An nftables egress filter per project user decides where a sandbox may
  connect.

## Code

- The manager never runs git in a directory an agent controls. Code goes
  into a sandbox only as a git bundle.
- On the host, git runs with hooks and fsmonitor disabled, a fixed
  environment, and only over SSH with a per-project deploy key.

## MCP and services

- A sandbox's identity comes only from its MCP bearer token. No tool takes a
  project or sandbox ID, and the MCP server has no admin tools.
- Blocks, project config and Containerfiles form the ceiling. They live in
  the manager's database and change only through the CLI or the dashboard.
- Service credentials are returned only after the matching nftables rule is
  active. Deleting a sandbox revokes its accounts and drops its databases.
- Every MCP call, including denied ones, goes into the audit log before the
  answer is sent. Secrets are redacted, and the log is append-only and
  hash-chained (`sudo -u wsm wsm audit verify`).

## The host

- `wsm-helper` is the only component that runs as root. It accepts only
  validated IDs and typed rule structs, never paths or shell commands, and
  serves only the `wsm` user (checked with `SO_PEERCRED`). Its one
  read-only call, `control_room_status`, takes only a control-room UID and
  answers with a fixed struct per fixed unit of that pod: values from an
  allowlist or at most 64 bytes, nothing else
  ([ADR 0034](./adr/0034-project-config-yaml)).
- The one stream between a control room and a sandbox for the Paperclip
  Runner is a tenant route (`connect`) that ends at a fixed loopback port
  inside the sandbox: no port or host argument, 8 streams per sandbox, an
  idle and a total deadline, and both ends audited without content
  ([ADR 0035](./adr/0035-paperclip-runner-ingress)).
- Everything that comes out of a sandbox (exec output, `wsm-fs` JSON,
  bundles) is untrusted input, with size limits and strict parsing.

## The dashboard

- Login is by passkey only. The RP ID is the dashboard host, with exactly
  one allowed origin, and cookies use the `__Host-` prefix.
- Previews run on separate origins. The preview proxy strips its own cookie
  before forwarding a request to a sandbox.
- Content from a sandbox is never rendered as HTML, Markdown or SVG. The
  dashboard shows it as text.

The reasoning behind each rule is in the [architecture decisions](./adr/).
