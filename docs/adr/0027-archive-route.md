# 0027: The archive route

## Status

Accepted on 27 November 2026, as part of milestone P3 of the Paperclip plan, under the owner's approval of 24 November 2026 ("akkoord op alles"). Unit tests and the provider plugin's tests pass; the isolation test `TestTenantArchive` runs on P3's VM run.

## Context

- Everything that comes out of a sandbox is untrusted input, and wsm parses it strictly (CLAUDE.md invariant 8).
- The provider plugin syncs a sandbox directory back to the control room as a tar archive (Paperclip's `syncOut`). Until P3 it ran `tar -c` through the exec route and checked the stream with its own reader (`integrations/paperclip-provider/src/tar.ts`, spike 05).
- The plugin must stay a thin client: all security logic lives in wsm (plan §5.7). Plan §13.5 lists "an archive with a symlink or `../`" among the attacks P3 must stop in wsm.
- An agent controls every file in its sandbox, and tar runs inside it. So tar's output is as untrusted as the files, and so is its exit code.
- Go's `archive/tar` takes an archive cut off at a header boundary as complete (its `Next` returns `io.EOF`). A tar killed halfway therefore looks whole to a reader that does not require the end marker.

## Decision

### 1. The route

`POST /v1/tenant/sandboxes/{id}/archive`, with the spec as a strict JSON body of at most 1 MiB:

| Field | Meaning |
|---|---|
| `path` | The directory to archive: absolute and clean, at most 4096 bytes. |
| `exclude` | At most 64 entries, 64 KiB together, each 1 to 4096 bytes without NUL or newline. Tar patterns, matched anywhere. |
| `exclude_exact` | The entries are literal paths relative to `path` instead: clean, relative and inside it. This is Paperclip's `preserveSourceEntries` mode. |
| `follow_symlinks` | Archive what symlinks point to (tar's `-h`). |
| `timeout_seconds` | 1 to 14400, as for an exec. |

- **The refusals** are those of the exec route: 404 for a sandbox that is not the control room's own, 409 when it is not running, 403 when the path or an exclude carries one of the control room's own secrets (ADR 0024), 429 above the exec limit, 503 without wsm-fs.
- **The command:** wsm runs `tar -c --format=pax --hard-dereference -f - -C <path> [--anchored --no-wildcards] [--exclude=<entry>]… [-h] .` under `wsm-fs exec`, as the sandbox user, with the exec route's machinery: a PID file, the wsm-fs deadline, `wsm-fs stop` to end it early, and the server's guard 20 seconds past the deadline. Every exclude is part of one `--exclude=` argument, so it can never be an option of its own.
- **Hard links** go out as files of their own (`--hard-dereference`). The check refuses hard-link members, and a tree with hard links (a pnpm `node_modules`, for one) must still sync.
- **Concurrency:** an archive counts as an exec against the same per-control-room limit.

### 2. The check

`tenant.CopyArchive` reads tar's output and writes a canonical archive of the same tree into the response. The control room receives only what wsm parsed, so two parsers can never disagree about it.

- **Members:** only regular files, directories and symlinks. Hard links, devices, fifos, sparse files and global pax headers are refused. The root entry (`.` or `./`) is dropped.
- **Names:** relative, valid UTF-8, without NUL, without `..`, `.` or empty segments, at most 4096 bytes with segments of at most 255. A name may appear once. A member below an earlier symlink or file is refused: on extraction it would be written through that symlink.
- **Symlinks:** the target is relative, valid UTF-8 and resolves inside the root. `..` may only lead the target; after a normal segment it could climb through another symlink.
- **Canonical form:** PAX headers with the name, the rwx bits of the mode and the modification time in whole seconds. Owners, special bits and other pax records fall away.
- **Limits:** the provider plugin's own limits, so wsm refuses nothing on size that the plugin would take: 2 GiB of file content and 200,000 members. The raw stream may add three blocks per member for headers.
- **The end:** the archive must end with its end marker, and after it only zeros may follow, at most 64 KiB (GNU tar pads to a 10 KiB record).

### 3. The response

- **Before the stream:** wsm gathers the first 64 KiB of canonical output before it answers. A smaller archive that fails therefore gets a plain HTTP error: 422 with the reason when it was refused, 502 when tar exited with another code than 0 (with the tail of its stderr), 504 at the deadline.
- **During the stream:** the answer is `200` with `Content-Type: application/x-tar`. wsm always keeps the last 1024 bytes back: the end marker of the canonical archive.
- **The end:** the end marker goes out only when the archive passed, tar exited with 0 and the end line is in the audit. Otherwise wsm breaks the connection (`http.ErrAbortHandler`). The client sees a cut-off chunked response without an end marker, which every careful reader refuses.
- **A client that goes away** cancels: wsm stops tar through `wsm-fs stop`.

### 4. The audit

- **The decision line** `tenant.archive` keeps the path, the number of excludes and the flags. It never keeps an exclude: a pattern may hold anything. A request refused for a secret keeps only the counts.
- **The end line** `tenant.archive.end` adds the exit code, `timed_out`, the member counts, the file bytes, tar's output and stderr byte counts, the bytes sent, the duration and the reason: `exit`, `refused`, `timeout`, `guard`, `cancel` or `error`. A refused archive is `denied`, a failed one `error`.
- **Never in the audit:** a member name, stderr or a byte of content. The refusal's reason, which names the member, goes to wsm's log, quoted.

### 5. The provider plugin

- `syncOut` of a directory uses the route (`TenantClient.openArchive`). It sends `._*` plus Paperclip's excludes as patterns; in `preserveSourceEntries` mode it sends the exact paths, cleaned (`exactExcludes`).
- It still reads the stream with its own strict reader into a staging directory and swaps it in only when the whole archive passed. That reader stays as a second line, not as the guard.
- A file (`syncOut` of one file) still comes over `cat` through the exec route: its bytes land in a new temp file opened with `O_EXCL|O_NOFOLLOW`, and no structure is parsed.

## Consequences

- An agent cannot get a symlink out of its tree, a `..` name, a device or a hard link into a control room through a sync, even with a tar of its own.
- A control room can still run `tar` itself through the exec route. The route adds no power; it makes the safe path the one the plugin takes.
- A sync of a tree with a symlink that points out of it now fails as a whole, as it did with the plugin's reader. The fix is on the agent's side (`follow_symlinks`, or an exclude).
- wsm holds up to 64 KiB per archive in memory, and the stream adds wsm's parse and re-write to every sync-out.
- Tests: `internal/tenant` (`TestCopyArchive*`, `TestArchiveRoute*`), the plugin's `npm test` (the archive and sync-out tests need Unix sockets), and the isolation test `TestTenantArchive`.

## Still open

- The VM run: `TestTenantArchive` and a run from start to finish with the mock model (P3's VM step).
- Sync-in (control room to sandbox) still sends a host `tar` stream into `tar -x` in the sandbox. The sandbox is the boundary there, so wsm does not check it.
