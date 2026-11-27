# 0023: The control room as a rootless Quadlet pod

## Status

Accepted on 27 November 2026, as part of milestone P2a of the Paperclip plan. The owner approved the plan as a whole on 24 November 2026 ("akkoord op alles") and asked for small choices to be made without a question round; this ADR records those choices for review. The units and the image are tested locally; running them on a VM is P2b.

## Context

- Paperclip runs one control room per project (plan-paperclip §5, §6.1). Three invariants bind it:
  - it never runs project code (CLAUDE.md invariant 12);
  - it has no network path to a sandbox (invariant 13);
  - its only host path is its own tenant socket, and its identity comes from that socket (invariant 14).
- The Paperclip version and the plugins are part of the ceiling, pinned to a digest (invariant 16).
- P1 gave every control room a Linux user `wsm-cr-<uid>` (UID 60600–61099) with rootless Podman, linger and a tenant socket (ADR 0020, 0021).
- Spike S2 (`spikes/07-control-room/FINDINGS.md`) ran a control room by hand and found:
  - A managed Paperclip is a Cloud instance. It refuses its embedded database and local file storage, so it needs PostgreSQL, an S3 object store and a master key.
  - A Cloud instance creates no company through the API. An operator provisions it through trusted headers, which Paperclip reads only in `authenticated` mode. With `public` exposure Paperclip also refuses local stdio MCP servers.
  - The object store must enforce conditional writes (`If-None-Match: *`, `If-Match`), or Paperclip refuses it. Versity S3 Gateway's posix backend does; Garage v2.5.0 did not.
  - pasta forwards a published port only to the pod's own address, never its loopback, so Paperclip must listen on the pod's address.
  - Two gaps: runtime services of a workspace run in the control room (gap 1), and Paperclip passes its own secrets into some execs (gap 2, ADR 0024).
- The shared services already run as rootless Quadlet units that wsm-helper writes (ADR 0013).

## Decision

### 1. One pod per control room, as Quadlet units

- **Where:** wsm-helper writes the units to `/etc/containers/systemd/users/<cr-uid>/`, owned by root with mode 0644 and without following symlinks, like the units of `wsm-svc` (ADR 0013). The control room's user cannot change them.
- **What:** `internal/controlroom.Units` renders them from a `PodConfig` that holds only validated values: the control room's UID, its tenant socket path, two full image IDs, an optional public URL and webhook URL, and whether the pod starts at boot. The helper never takes unit text, paths or commands from a request.
- **The units:**

  | File | Makes | Limits |
  | --- | --- | --- |
  | `wsm-cr.pod` | the pod `wsm-cr` | |
  | `wsm-cr-paperclip-data.volume`, `wsm-cr-postgres-data.volume`, `wsm-cr-s3-data.volume` | one named volume each | |
  | `wsm-cr-postgres.container` | PostgreSQL | 512 MiB, 256 pids |
  | `wsm-cr-s3.container` | the object store | 256 MiB, 128 pids |
  | `wsm-cr-init.container` | the start check (oneshot) | 256 MiB, 64 pids |
  | `wsm-cr-paperclip.container` | Paperclip | 2 GiB, 512 pids |

  The limits are S2's, which ran a whole control room on a 3.9 GB machine. Each control room has its own user and so its own Podman, so the names need no project or UID.
- **The pod:** `Network=pasta`, `UserNS=keep-id:uid=1000,gid=1000`, and one published port: `127.0.0.1:<board port>:3100`.
  - The board port follows from the UID: `21000 + (uid − 60600)`, so 21000–21499. It needs no allocation and no column.
  - The range keeps clear of the service ports (20000–20999) and the preview ports (47000–48999).
  - Without autostart the pod has no `[Install]` section and stays down after a reboot. P2b relies on that. After a reboot, the tenant socket exists only once wsm has opened it again (ADR 0021), so wsm starts the pods itself, after its sockets. A pod that started first would fail its bind mount, and Paperclip would restart every 5 seconds until the socket appeared.
- **Every container gets the same hardening:** user and group 1000, `DropCapability=all`, `NoNewPrivileges=true`, `ReadOnly=true` (with Podman's tmpfs on `/tmp` and `/run`), the default seccomp profile, memory and pids limits, and `Pull=never`.
- **Mounts:** each container mounts only its own volume. Paperclip also gets the tenant socket at `/run/wsm/tenant.sock`, the only host path in the pod. ADR 0021 keeps that socket's inode alive across wsm restarts, so the bind mount stays valid.
- **Not in the units:** a secret, a capability, a device, a host network or user namespace, or another published port. Golden tests in `internal/controlroom/testdata/units` and property tests hold this.

### 2. Start order

1. The pod service starts every container.
2. PostgreSQL and the object store start. Both restart on failure.
3. The start check (`/opt/wsm-cr/init.mjs`) waits up to 120 s until PostgreSQL accepts connections and the object store answers. It creates Paperclip's bucket once, then checks that the store refuses a repeated `If-None-Match: *` put and a put with a wrong `If-Match`, both with 412.
4. Paperclip requires the start check. If the check fails, Paperclip does not start, and the pod's state says why.

PostgreSQL gets `StopSignal=SIGINT`, its fast shutdown, which does not wait for Paperclip's connections to end.

### 3. Paperclip as a Cloud stack, with wsm as its operator

- **Mode:** Paperclip runs `authenticated` with `public` exposure and sign-up off. Only requests with wsm's trusted headers and the tenant token get in (ADR 0024 makes the token).
- **The headers:** `controlroom.Operator.Headers` builds them: the tenant token, the owner's user ID, email and name, the stack ID, the role `owner` and the company name. The front door (P4) passes the same identity (spike 08).
- **The owner's identity** (`controlroom.OwnerOperator`): user ID `wsm-owner`, email `owner@wsm.invalid`, name `wsm owner`, the project's ID as the stack ID, and the project's name as the company name, or its slug when the name is not plain ASCII. Paperclip derives the company's ID from the stack ID, so it never changes.
- **Provisioning** (`wsm controlroom provision PROJECT [--wait DURATION]`, `POST /v1/projects/{project}/controlroom/provision?wait=SECONDS`): wsm asks `GET /api/companies` with the headers. The first such request makes Paperclip create the owner, the stack's company and the membership (`resolveCloudTenantActor` in 2026.1117.0); later ones change nothing. wsm returns the company's ID and requires exactly one. A board that is not ready yet is retried every 5 seconds until the wait is over, then answers 409.
- **Before the token leaves wsm:**
  - Paperclip must answer its health check as ready (`GET /api/health`, status `ok`), without credentials;
  - the socket that listens on `127.0.0.1` at the board port must belong to the control room's UID, per `/proc/net/tcp`. pasta, run by that user, binds it. Another local user who took the port while the pod was down would otherwise get the token;
  - the client follows no redirects, and Paperclip's answers are capped at 1 MiB and parsed strictly.
- **The board's state** (`wsm controlroom board PROJECT`, `GET /v1/projects/{project}/controlroom/board`): `ok`, `starting` or `down`, from the health check alone.
- **The lock is part of the image:** `PAPERCLIP_MANAGED_CONFIG` and `PAPERCLIP_HIDDEN_SETTINGS` are set in the Containerfile:
  - `plugins.autoInstall: ["wsm"]`;
  - one managed sandbox environment with provider `wsm`;
  - `enableManagedSandboxOnly`;
  - `enableSandboxDuplexBridge` (P3): runs use the duplex bridge, one tenant exec stream, instead of the file bridge (plan §13.6, decision 4). Paperclip's feature catalog marks it a managed feature, so the board cannot switch it off. A fallback to the file bridge counts as a failure in the end-to-end run;
  - plugin management hidden.

  A build step checks that the config parses, names the installed Paperclip version and sets both managed features; `TestContainerfileManagedConfig` parses it the same way. Approving the image ID therefore approves the lock as well.
- **Wiring in the units:** the units carry the rest, all as fixed values: deployment mode and exposure, sign-up off, listening on the pod's address, the public URL (default `http://127.0.0.1:<board port>`), and the object store's endpoint, bucket and region.

### 4. Images

- **The control room image** comes from `deploy/controlroom/Containerfile`, with the repository root as the build context:
  - node:24-trixie-slim pinned by digest;
  - Paperclip 2026.1117.0 from npm, without the native agent CLIs (invariant 12);
  - the tsx layout shim from S2, re-checked at every Paperclip upgrade;
  - the patch of ADR 0026, which keeps workspace commands out of the control room;
  - the plugin from `integrations/paperclip-provider`, typechecked, tested and built in a build stage. A failing test gives no image;
  - the plugin as a bundle of Paperclip's distribution catalog, with a digest (`deploy/controlroom/catalog.mjs`), read-only;
  - PostgreSQL's start script and the start check in `/opt/wsm-cr`.

  The same image runs PostgreSQL, with the binaries in Paperclip's package, and the start check.
- **The object store image** is Versity S3 Gateway, pinned by digest (v1.11.0 in S2).
- **The pins** live in `internal/controlroom`: `BaseImage`, `PaperclipVersion` and `S3ImageRef`. A test keeps the Containerfile's defaults equal to them.
- **References:** the units name both images by full image ID, because an ID survives `podman save` and `podman load`, and a repository digest may not.
- **Building:** a control room's user has no internet (ADR 0025), so a separate build user, `wsm-build`, builds and pulls the images (`wsm controlroom build`, `POST /v1/controlrooms/build`):
  - `install.sh` creates the user (with subordinate IDs and linger) and copies the build context to `/usr/local/share/wsm/controlroom`: `deploy/controlroom` and the plugin without `node_modules` and `dist`;
  - wsm-helper checks before every build that each entry of the context belongs to root, that only root can write it, and that it holds only files and directories;
  - it pulls the pinned base image and object store image, builds with `--pull=never`, and tags each build with its own ID, so a later build leaves an approved one alone;
  - it returns both image IDs and approves nothing.
- **Moving the images:** before a pod starts, wsm-helper gives the control room's user its approved images, unless it has them:
  - `podman save` as `wsm-build` streams into `podman load` as the control room's user, each in its own user manager, at most 8 GiB;
  - the image must then exist under exactly the approved ID, and gets a tag that keeps it from a prune;
  - an image the build user lacks is an error: build it first.

  `podman load` copies its input to a temporary file first, so a move needs room for the image twice more for a moment (about 6.5 GB for the control room image).
- **Approval:** the owner approves an image ID per project (`wsm controlroom images`). It is part of the ceiling (invariant 16).

### 5. Podman of a control room's user

Every podman command for a control room's user runs inside that user's own systemd user manager, through `systemd-run --user`, as for `wsm-svc` (ADR 0013 decision 5). That covers `podman secret create`, `podman load` and `systemctl --user`. A pause process started from the helper would keep the helper's private `/tmp`.

### 6. Management

- **The ceiling of the pod** lives in `control_rooms` (migration 00012): the approved image IDs and whether the owner wants the pod to run (`pod_enabled`). Only the management API and the CLI change them:

  | Route | CLI |
  | --- | --- |
  | `PUT /v1/projects/{project}/controlroom/images` | `wsm controlroom images PROJECT IMAGE_ID S3_IMAGE_ID` |
  | `POST /v1/projects/{project}/controlroom/start` (202) | `wsm controlroom start PROJECT` |
  | `POST /v1/projects/{project}/controlroom/stop` (204) | `wsm controlroom stop PROJECT` |

  `GET /v1/projects/{project}/controlroom` also shows the images, the egress, `pod_enabled` and the board port.
- **Starting** needs approved images (409 otherwise). It:
  1. makes the secrets if the control room has none yet;
  2. applies the egress;
  3. moves the approved images to the control room's user, if it lacks them;
  4. writes the Podman secrets and the units;
  5. starts the pod without waiting.
- **The helper requests** each take only typed fields:
  - `ensure_control_room_pod`: the project and control-room UIDs, the two image IDs and the secrets;
  - `start_control_room` and `stop_control_room`: the control-room UID;
  - `set_control_room_egress` (ADR 0025);
  - `build_control_room_images`: nothing; it answers with the two image IDs;
  - `transfer_control_room_images`: the control-room UID and the two image IDs.

  A build or a move takes minutes. The helper runs them under a lock of their own, so the other requests go on meanwhile. The manager likewise moves the images before it takes its own lock, and checks them again, quickly, under it.

  The helper derives the tenant socket's path and the unit text itself. It logs image IDs shortened and the secrets never. `delete_control_room_user` now also stops the pod and removes its units and egress.
- **After a restart of wsm** (`Manager.RestoreControlRooms`), once the tenant sockets are open, wsm applies every control room's egress again and starts the pods that are enabled. It runs in the background and takes the manager's lock per control room.

## Consequences

- **What it costs:** a control room needs up to about 3 GiB of memory (2 GiB Paperclip, 512 MiB PostgreSQL, 256 MiB object store, plus the start check for a moment), and three volumes under its user's home.
- **What is per project:** each project's control room has its own database and object store. A shared database would save memory but cross projects (plan §6.7).
- **Locking:** a control room can change neither its units nor its images nor its lock. A new Paperclip version means a new image, which the owner approves.
- **Deviations from S2 and the P2 brief:**
  - The secrets reach the pod as Podman secrets, not as env files (ADR 0024).
  - The board port is derived from the UID, not allocated and stored.
  - The start check replaces S2's manual bucket probe.
- **Still open:**
  - **P2b, still open:**
    - running the build and the move on a VM (built and unit-tested locally);
    - upgrades, which are a new image approval and a restart;
    - the operator's provisioning on a real Paperclip (built and unit-tested locally);
    - the isolation tests.
  - **P2c:** gap 1, as a small patch in the image (plan E11). ADR 0026 decides it; the VM run is still open.
  - **Not checked here:** whether Paperclip, as PID 1, leaves zombie processes behind. `RunInit=` needs catatonit on the host, which P2b checks first.
