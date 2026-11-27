# 0020: The tenant API

## Status

Accepted on 27 November 2026, as part of milestone P1 of the Paperclip plan. The owner approved the plan as a whole on 24 November 2026 ("akkoord op alles") and asked for small choices to be made without a question round; this ADR records those choices for review. The checks on a VM are pending (brief P1).

## Context

- Paperclip runs one control room per project (plan-paperclip §5, decisions in §13.1). Three invariants bind it:
  - a control room never runs project code (CLAUDE.md invariant 12);
  - it has no network path to a sandbox; everything goes through wsm's tenant API, as exec or file transfer (invariant 13);
  - it reaches only its own project's sandboxes, within the ceiling. Its identity comes from the connection (SO_PEERCRED on its tenant socket), never from an argument, and the only host path it gets is its own tenant socket (invariant 14).
- Spike S3 (`spikes/06-tenant-api/FINDINGS.md`) built the API as a prototype and passed 28 of 28 checks on a VM. Its main results:
  - SO_PEERCRED works through rootless Podman. A keep-id container, or container root, connects as the control room's host UID. Any other container user arrives as a subuid.
  - The socket's inode dies when wsm restarts, which breaks a bind mount of it (ADR 0021).
  - The argv of a host process is readable by every host user, so exec environments must not travel in argv.
  - `wsm sandbox create` does not start a sandbox, and dash's `kill` rejects `--`, so the spike's shell wrappers were fragile.
- Spike S2 (`spikes/07-control-room/FINDINGS.md`) found that Paperclip passes its whole process environment into some execs, its own secrets included.
- After S3 the owner decided (plan §13.7):
  - the sandbox maximum counts every sandbox of the project, the owner's too;
  - `/proc` is mounted with `hidepid=invisible` (ADR 0022).

## Decision

### 1. One socket per control room

- **The record:** a control room is a row in `control_rooms` (migration 00011), one per project. It holds:
  - the project;
  - the Linux user `wsm-cr-<uid>`, with a UID from 60600–61099 (`internal/cruid`). That range lies inside the block systemd leaves unused, 60578–61183;
  - the `env_deny` list;
  - the creation time.
- **Why the UID is allocated, not derived:** plan-paperclip §6.1 gave as an example a UID derived from the project's (project 50012 → control room 60012) and the name `wsm-c-<id>`. Derived that way, project UIDs 50000–59999 would land on 60000–69999. That crosses systemd's ranges for systemd-homed (60001–60513) and DynamicUser (61184–65519), and `nobody` (65534). wsm therefore takes the lowest free UID from a block of 500 that systemd leaves unused, and the database records which project it belongs to. The name `wsm-cr-<uid>` follows the UID, like `wsm-p-<uid>` for project users.
- **Management:** only the management API and the CLI create, change or remove a control room:
  - `POST`, `GET` and `DELETE /v1/projects/{project}/controlroom`;
  - `PUT /v1/projects/{project}/controlroom/env-deny`;
  - `GET /v1/controlrooms`;
  - `wsm controlroom create|show|delete|list|env-deny`.
- **The user:** wsm-helper creates it with two new request types, `create_control_room_user` and `delete_control_room_user`. Both take `uid` (the project's) and `cr_uid` (the control room's), and the helper checks both ranges. The user gets:
  - a private group (GID = UID) and the shell `/usr/sbin/nologin`;
  - a home `/home/wsm-cr-<uid>` with mode 0700;
  - subuids `uid × 65536`, like a project user;
  - linger, so its rootless Podman runs without a login.

  It is never a member of the group `wsm`, so it cannot reach the management API socket.
- **The socket directory:** the helper creates `/run/wsm/tenant/<project-uid>`, owned by `wsm`, with the control room's group and mode 0750. A tmpfiles line in `/etc/tmpfiles.d/wsm-tenant-<project-uid>.conf` recreates it at boot. `/run/wsm/tenant` itself belongs to root with mode 0755.
- **The socket file:** wsm creates `tenant.sock` in that directory with mode 0666. The directory keeps every other user out, and the peer check below is the real gate. Before it listens, wsm checks the directory's owner, group and mode.
- **In the control room:** P2 bind-mounts that one socket into the control room's container (ADR 0023). It is the only host path the control room gets.

### 2. Identity

- **The project** is the one whose socket the request arrived on. No route takes a project ID, and a request with a query string gets 400.
- **The peer:** wsm reads SO_PEERCRED when it accepts a connection. A request is served only when the peer UID equals the control room's UID.
  - Everyone else gets 403: root, project users, other control rooms and subuids.
  - The refusal is audited with the UID and PID wsm saw.

### 3. Routes

Every route is under `/v1/tenant/`:

| Method and path | Does |
|---|---|
| `GET whoami` | Returns the project, the peer and the ceiling: image, CPU, memory, pids and the sandbox maximum. |
| `GET sandboxes` | Lists the control room's sandboxes. |
| `POST sandboxes` | Creates a sandbox, starts it and waits until it accepts execs (section 7). The optional body is `{image, cpu_millis, mem_bytes, pids_limit}`. Answers 201 with the sandbox. |
| `GET sandboxes/{id}` | Returns one sandbox. |
| `POST sandboxes/{id}/start` and `/stop` | Starts or stops it; 204. |
| `DELETE sandboxes/{id}` | Deletes it; 204. |
| `POST sandboxes/{id}/exec` | Runs a command, as a stream (section 6). |
| `POST sandboxes/{id}/archive` | Returns a directory of the sandbox as a tar archive that wsm checked and wrote out again (ADR 0027, P3). |

- **Tenant sandboxes:** a sandbox's tenant ID is its slug: `t` and ten random characters from `[a-z0-9]`. It gets the origin `tenant`.
- **What a control room sees:** only sandboxes with origin `tenant` in its own project, with an ID of that form. Any other sandbox, the owner's or another project's, gets the same 404 as an unknown ID.
- **Bodies:** strict JSON, refusing unknown fields and trailing data. They are capped at 16 KiB for a create, 2 MiB for an exec spec and 1 MiB for an archive spec.
- **Origins elsewhere:** the owner's API marks its sandboxes `cli`, or `dashboard` when the dashboard calls it (`api.Server.DashboardHandler`). Neither API takes an origin from the request body.

### 4. The ceiling

The ceiling lives in the manager's database and changes only through the management API (invariant 5). Nothing in the tenant API can change it.

- **Image:** a create may only name the project's own image (`sandbox.ProjectImage`). An empty image means that one.
- **Limits:** CPU, memory and pids are at most the project's and at least the minimums. 0 means the project's value. A sandbox keeps its own limits in `cpu_limit`, `mem_limit` and `pids_limit`, where NULL means the project's.
- **Sandbox maximum:** `projects.max_sandboxes` defaults to 5 and can be 0 to 1000. The owner changes it with `PATCH /v1/projects/{project}` or `wsm project set SLUG --max-sandboxes N`.
  - The tenant API refuses a create once the project has that many sandboxes, counting all of them, the owner's included.
  - The manager checks the count again under its lock, so two concurrent creates cannot both pass.
  - The owner is not held to the maximum.
- **`env_deny`:** a list of environment names per control room. The default is the 13 names from S2.
  - The names are removed from every exec's environment before Podman or the audit sees the spec.
  - The audit lists the removed names as `env_dropped`, never their values.

### 5. Audit

Every request is written to `audit_events` before its response, refusals included (invariant 6). If the write fails, the API answers 503 and does nothing.

- **The event:** the actor is `tenant:<project-id>` and the tool `tenant.<route>`. The result is `ok`, `denied` or `error`, with the reason as detail. A reason is cut to 512 bytes, because a parse error can quote the caller's input.
- **The arguments** (JSON) hold only:
  - the method, and the peer's UID and PID;
  - the caller's `X-Request-Id`, if it matches `[A-Za-z0-9._-]{1,64}`;
  - the sandbox ID, but only in the form wsm hands out;
  - the create request;
  - for an exec: `argv0`, the argument count, the environment names, `env_dropped`, the timeout and whether stdin is used.

  They never hold `argv[1:]`, environment values or any stream data. The keys avoid the words the audit's redaction matches, so the events stay readable.
- **Outcomes:** an action that fails after it was allowed adds a `tenant.<route>.result` event. An exec adds `tenant.exec.end`, with the exit code, `timed_out`, `stopped`, the duration, the byte counts and the reason.

### 6. Exec: the protocol `wsm-exec.v1`

- **The request** carries `Connection: Upgrade`, `Upgrade: wsm-exec.v1` and the spec as its JSON body:
  - `argv`: 1 to 64 elements and at most 256 KiB. `argv[0]` must not be empty or start with `-`.
  - `env`: a map of at most 256 names, each at most 128 bytes, and 1 MiB in total. With these caps the audit's record of an exec stays well below the audit's 64 KiB limit for arguments, so every exec leaves an event.
  - `workdir`: a clean absolute path.
  - `timeout_seconds`: 1 to 14400.
  - `stdin`: whether the client sends input.
  - `stdout_limit` and `stderr_limit`: 64 MiB by default, at most 512 MiB.
- **The answer:** every refusal comes before the upgrade, as a plain HTTP error. After that the server answers 101 and both sides exchange frames. A frame is 1 type byte, a 4-byte big-endian length and a payload of at most 1 MiB.
  - From the client: `0x00` stdin data, `0x01` end of stdin, `0x02` stop.
  - From the server: `0x10` stdout, `0x11` stderr, `0x12` exit (JSON with `code`, `timed_out`, `stopped` and `reason`), `0x13` error.
- **Concurrency:** at most 32 execs run at once per control room. Above that the API answers 429.
- **How it runs:** the command runs in the sandbox's workspace container through Podman's exec API, as `1000:1000` and never privileged (invariant 9). The environment goes into the libpod JSON, never into the argv of a host process.
- **`wsm-fs exec`:** the command runs under `wsm-fs exec <pidfile> <timeout> -- argv…`. wsm-fs is the read-only helper at `/opt/wsm/bin` (invariant 1). It:
  - starts the command in its own process group;
  - writes the PID to `/tmp/.wsm-exec-<16 hex>.pid`, created exclusively, without following links, with mode 0600;
  - enforces the deadline itself: TERM to the group, KILL 10 seconds later, then exit code 124.

  After a normal exit it passes on the command's exit code, or 128 plus the signal number. No shell is needed in the image.
- **Stopping:** `wsm-fs stop <pidfile> 5` sends TERM to the group and KILL 5 seconds later. wsm runs it when:
  - the client sends a stop frame or goes away;
  - an output limit is reached;
  - the deadline plus 20 seconds has passed without wsm-fs ending the command.
- **Why the sandbox keeps the deadline:** it still holds when wsm restarts or dies during an exec.

### 7. Readiness

- **After a create:** the tenant API starts the new sandbox and waits until `wsm-fs ready` prints `ok` in it, for at most 90 seconds. A sandbox that does not come up is deleted, and the call answers 504.
- **Without wsm-fs:** when the manager has no helper directory, an exec answers 503.

## Consequences

- **What a control room can do:** create, use and delete its own project's sandboxes. It cannot see or touch anything else, and it cannot raise its own ceiling.
- **Management changes:** the management API and the CLI gain the control-room and `max_sandboxes` routes, and `wsm sandbox list` shows each sandbox's origin.
- **Host users:** control-room users live in 60600–61099, which allows up to 500 control rooms. Their subuids end below 2³², above every project user's.
- **Restarts:** P2 bind-mounts the tenant socket, so it must survive a restart of wsm. ADR 0021 covers that.
- **Process privacy:** other host users must not see a control room's processes, or the processes wsm starts for it. ADR 0022 covers that.
- **Execs during a restart:** an exec in flight when wsm stops loses its stream and its end event. The audit keeps the decision, and the wsm-fs deadline still ends the command in the sandbox.
- **Background processes:** after a normal exit, wsm-fs leaves the command's other processes alone, as S2 measured in Paperclip's runs. A timeout or a stop kills the whole group, and stopping the sandbox kills everything.
- **Not in P1:**
  - the code-bundle route (P5);
  - labels for leases (P3);
  - a filter on environment values (P2, ADR 0024);
  - dashboard UI.
