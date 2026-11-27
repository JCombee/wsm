# 0021: Tenant sockets in systemd's fd store

## Status

Accepted on 27 November 2026, as part of milestone P1 of the Paperclip plan, under the owner's approval of the plan as a whole (24 November 2026). The checks on a VM are pending (brief P1).

## Context

- P2 bind-mounts each control room's tenant socket into its container (ADR 0020). A bind mount of a Unix socket refers to the socket's inode, not to its path.
- Spike S3 found that the inode dies when wsm restarts. wsm removed the old file and created a new socket, so the control room's mount pointed at a dead inode and every call failed until the control room restarted too.
- systemd can own a listening socket in two ways:
  - **A socket unit** (`wsm-tenant@<uid>.socket`). systemd creates the socket and passes it to wsm at start. But it cannot hand a new socket to a wsm that is already running: a new control room would need a restart of wsm, and each control room would need a unit file written at runtime.
  - **The fd store.** A running service passes a descriptor to systemd with `sd_pid_notify_with_fds()` and `FDSTORE=1`. systemd keeps it, and passes it back at the next start through `LISTEN_FDS` and `LISTEN_FDNAMES`, under the name the service gave it.
- wsm already takes its API socket from the socket unit `wsm.socket`. `internal/sdsocket` accepted exactly one passed descriptor.

## Decision

1. **wsm creates the socket itself** when a control room is created, or at start when the fd store has none for it. It does so in the directory wsm-helper made (ADR 0020) and turns off Go's unlink on close, so the file outlives the process.
2. **It keeps the socket in the fd store.** It sends one datagram to `$NOTIFY_SOCKET`:
   - the text `FDSTORE=1`, `FDNAME=tenant-<project-id>` and `FDPOLL=0`;
   - the descriptor as `SCM_RIGHTS`.

   `FDPOLL=0` stops systemd from dropping the descriptor on a hangup event.
3. **At start, wsm takes back what systemd passed.**
   - `sdsocket.FromEnv` reads every passed descriptor with its name, sets close-on-exec on each and clears the `LISTEN_*` variables.
   - `wsm.socket` arrives under the name `wsm.socket`. The tenant sockets arrive under `tenant-<project-id>`.
   - For each control room in the database, wsm reuses the passed socket when it is still bound to the expected path and that path still exists. Otherwise it creates a new one and stores that instead.
   - Passed sockets that no control room claims are closed and removed from the store.
4. **Removing a control room** stops its server, removes its descriptor from the store (`FDSTOREREMOVE=1` with its `FDNAME`) and deletes the file.
5. **A clean shutdown** stops serving but leaves both the files and the store alone.
6. **The unit** `wsm.service` gets:
   - `NotifyAccess=main`, so systemd sets `NOTIFY_SOCKET` and accepts messages from wsm's main process only;
   - `FileDescriptorStoreMax=1024`, enough for the 500 possible control rooms;
   - `FileDescriptorStorePreserve=yes`, so the store also survives `systemctl stop` followed by `start`, not only a restart;
   - `ReadWritePaths=-/run/wsm/tenant`, because `ProtectSystem=strict` makes `/run` read-only for wsm. tmpfiles creates `/run/wsm/tenant` (root, 0755) at boot, before wsm starts.
7. **Without `NOTIFY_SOCKET`**, for example when wsm runs outside systemd, the sockets still work but are created anew at every start. wsm logs that once.
8. **Two Go details:**
   - wsm never calls `os.File.Fd()` on a listener's file: that puts the shared open file description, and so the listener, into blocking mode. Accept would then hang and Close would deadlock. wsm uses `SyscallConn().Control` instead.
   - Go's `UnixConn` refuses ancillary data on a connected datagram socket, so wsm sends the notification with `syscall.Sendmsg` on an unconnected socket.

## Consequences

- **Restarts:** the control room's bind mount keeps working across restarts and crashes of wsm, because the inode stays the same. While wsm is down, new connections wait in the socket's backlog instead of failing. Connections open at the moment of a restart are lost, and so are exec streams in flight (ADR 0020).
- **No new units:** a new control room needs no unit file and no restart of wsm.
- **systemd holds a reference** to every tenant socket. Removing a control room must also remove its descriptor, or the socket lives on in systemd until the unit is unloaded. wsm drops leftovers at its next start.
- **Reboots:** the store does not survive a reboot. After a reboot wsm creates each socket anew, before any control room starts, so the mounts pick up the new inode. P2 must make the control room's unit wait for its tenant socket.
- **Platform:** the setup depends on `FileDescriptorStorePreserve=`, which needs systemd 254 or later. Ubuntu 24.04 already shipped 255, so 26.04 has it.
- **To check on the VM:** the socket survives `systemctl restart wsm` with the same inode, and a connection through it succeeds afterwards (brief P1).
