# 0026: No workspace commands in the control room

## Status

Accepted on 27 November 2026, as part of milestone P2c of the Paperclip plan, under the owner's approval of 24 November 2026 ("akkoord op alles"). The patch is checked against the source of Paperclip 2026.1117.0. Building the image and measuring the refusals on a VM is P2c's VM run.

## Context

- A control room never runs project code: no local adapters, no workspace services and no stdio MCP (CLAUDE.md invariant 12).
- Spike S2 found gap 1 (`spikes/07-control-room/FINDINGS.md`): a board user can give an execution workspace a runtime service and start it. Measured: the service ran in the Paperclip container. Its check `WS-SERVICE` failed.
- No managed or hidden setting turns workspace commands off (S2).
- Reading the server package of 2026.1117.0 (`@paperclipai/server`, `dist/`) shows that services are only one of several ways in:
  - **The routes** `POST /execution-workspaces/:id/runtime-services/:action` and `…/runtime-commands/:action` start, stop, restart, run and repair an execution workspace's commands. The same routes exist for a project workspace, without repair.
  - **Repair** runs a Paperclip CLI from the workspace itself (`cli/node_modules/tsx`, `cli/src/index.ts`): code from the checkout.
  - **At the start of every run,** `ensureRuntimeServicesForRunInvocation` starts the services that the workspace config wants running. That holds for runs in a sandbox environment too: there Paperclip skips only the provision command (`skipHostProvision`).
  - **Provision, teardown, seed and job commands** run as `$SHELL -c <command>` in the control room. Without a configured provision command, a repository's own `scripts/provision-worktree.sh` becomes the command (`resolveWorkspaceProvisionCommand`). An agent can commit that file.
  - **Every one of those shell commands** gets its shell from one function, `resolveShell()`. Git runs through `executeProcess` without a shell.
- The server starts other child processes too, none of them project code:
  - git, for the workspaces;
  - Paperclip's own short node programs (`node -e`);
  - `claude` for board chat and `python3` for a local browser login. The image removes the agent CLIs, and its slim base image has no Python.
- CLAUDE.md allows small, separate patches in the control-room image, mainly to block local execution (plan E11). Each patch is tested again at every Paperclip upgrade.
- The P2 brief chose a patch over Paperclip's volume-free mode (`PAPERCLIP_EPHEMERAL_SERVER`). That mode needs Paperclip Runner's runtime in every sandbox image and remote repository URLs, and S2 did not measure it.

## Decision

### 1. One patch script, applied at build time

`deploy/controlroom/paperclip-patches.mjs` patches the installed server package right after `npm install`, in the same image build.

| File | Where | What it does |
|---|---|---|
| `dist/routes/execution-workspaces.js` | `handleExecutionWorkspaceRuntimeCommand`, after the action check | Answers 422 `wsm_workspace_commands_disabled` for start, stop, restart, run and repair, before it looks anything up |
| `dist/routes/projects.js` | `handleProjectWorkspaceRuntimeCommand`, after the action check | The same for a project workspace |
| `dist/services/workspace-runtime.js` | `ensureRuntimeServicesForRunInvocation` | A run whose workspace wants services running fails with `WorkspaceRuntimeValidationFailure`, the way Paperclip already refuses services on remote workspace storage |
| `dist/services/workspace-runtime.js` | `resolveShell()` | Throws. This is the backstop for every workspace shell command: services, jobs, provision, teardown and seed |

An unknown action keeps Paperclip's own 404.

### 2. Pinned to one Paperclip version

The script fails, and with it the image build, unless all of these hold:

- the server package has the version it was checked against (`VERSION`, which a Go test keeps equal to `internal/controlroom.PaperclipVersion`);
- each file to patch has the sha256 it had in that version;
- each anchor occurs exactly once;
- after patching, each file holds one mark per hunk.

A new Paperclip version therefore fails the build at this step until someone has checked the paths above again and renewed `VERSION` and the hashes.

### 3. Part of the ceiling

The patch is part of the image, so approving the image ID approves the patch too (invariant 16). The build writes what it patched to `/opt/paperclip/.wsm-patches.txt` in the image.

## Consequences

- **What a control room cannot do:** run workspace commands. Board-defined services, jobs and provision or teardown commands are refused, and a run whose workspace config wants services fails with a clear error. A service that an agent needs runs in the agent's sandbox, which wsm can preview.
- **A repository cannot make the control room run code** through `scripts/provision-worktree.sh` or a configured command.
- **Upgrades:** each Paperclip upgrade needs this ADR's paths checked again in the new source. The build enforces that.
- **Later:** the volume-free mode can replace the patch once sandboxes carry Paperclip Runner's runtime. That needs its own spike.
- **Open for P2c on the VM:**
  - spike 07's `WS-SERVICE` check now passes: the start answers 422, and no marker or process appears in the control room;
  - a run with a configured service fails;
  - the image has no `claude` and no `python3`.
