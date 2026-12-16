# 0033: Admin MCP for the owner

## Status

Accepted (15 December 2026). Builds on ADR 0005 (API socket and `wsm-admin`), 0011 and 0012 (sandbox MCP and its tokens), 0028 (front door) and 0030 (step-up).

## Context

The owner wants to let another system (Claude Code, Codex, Cursor or their own agent) read wsm's state and create and start projects, control rooms and sandboxes. Today that takes the CLI on the host or the dashboard with a passkey.

Security invariant 2 says that no tool of the sandbox MCP accepts a project or sandbox ID and that the sandbox MCP has no admin tools. That rule protects the sandbox side: a sandbox agent is untrusted. An owner-only server on its own listener, with its own tokens, is a different thing, as long as no sandbox and no control room can reach it (invariants 13 and 14) and the ceiling still changes only through the API (invariant 5).

## Decision

1. **A second MCP server, `internal/adminmcp`, separate from `internal/mcp`.** The sandbox MCP is not changed and gets no admin tools.
2. **Its own listener**, `--admin-mcp-addr` (default `127.0.0.1:8084`, loopback only, like the other listeners), switched on by `--admin-mcp-host`. A reverse proxy (Caddy) publishes it on that host over HTTPS. The host must be a valid name and may not overlap with the dashboard, preview, board or hook domains.
3. **Bearer tokens, made only with the CLI.** `wsm admin-token create|list|revoke` calls `POST/GET/DELETE /v1/admin-tokens` on the API socket. The dashboard refuses these routes with 403. A token is `wsma_` followed by 32 random bytes as base64url. Only its SHA-256 is stored, in the table `admin_tokens`, with a unique name, an optional expiry, `revoked_at` and `last_used_at`. The value is shown once. OAuth 2.1 for claude.ai connectors is a later decision.
4. **Handler chain**, from the outside in: exact Host check (421), refusal of every request with an `Origin` header (403, because MCP clients are not browsers and this keeps CSRF and DNS rebinding out), audit, bearer token (401), body (one JSON object, at most 1 MiB, no duplicate keys), policy (`tools/call` only for the known tools), then the SDK's stateless Streamable HTTP handler.
5. **Audit.** Every HTTP request, denied ones too, is written to the audit log before the response. The actor is `admin-mcp:<token name>`, or `admin-mcp:-` when no valid token was presented. Secrets are redacted.
6. **Toolset: read, create and start.**
   - Read: `status`, `projects_list`, `project_status`, `controlrooms_list`, `controlroom_status`, `sandboxes_list`.
   - Project: `project_create`, `project_image`, `project_key` (public key only).
   - Control room: `controlroom_create`, `controlroom_build`, `controlroom_images`, `controlroom_start`, `controlroom_stop`, `controlroom_provision`.
   - Sandbox: `sandbox_create`, `sandbox_start`, `sandbox_stop`.
   - Jobs (read-only): `job_status`, `jobs_list` (point 9).

   Each tool is a thin layer over the same manager logic as the API handlers, so validation is shared.
7. **Not available as a tool:** deleting anything, custody, push approval and requests for changes, blocks, env-deny and egress, passkey enrolment, the audit log, admin tokens, the terminal and files. Those stay with the owner at the dashboard (with step-up) or the CLI.
8. **No approval flow.** A call takes effect at once. The audit log and revocable tokens are the control. A flow with a pending state and a passkey is a possible follow-up.
9. **Long tools are background jobs** (added 16 December 2026). `controlroom_build`, `project_image`, `controlroom_start` (it copies the approved images to the control room's user before the pod starts; added after the first live start timed out), `controlroom_provision` and `sandbox_start` can outlast a client's time-out, and their result (for a build: the image IDs) was lost with the connection. They now validate their arguments at once (an invalid call is `denied` and makes no job), store a job in the table `admin_jobs` (id `job_<random>`, tool, arguments, token name, state, result, error, times) and answer `{"job": "<id>", "state": "running"}`. The work runs in a goroutine on a context apart from the request, bounded by 30 minutes and by wsm's shutdown. A second call with the same tool and arguments while a job runs returns that job. Two read-only tools follow a job: `job_status` (with `wait_seconds` 0 to 50 as a long poll) and `jobs_list` (newest first, without result bodies). The end of a job is its own audit event (actor `admin-mcp:<token>`, detail `job <id>: ...`), stored before the row is marked finished. When the admin MCP starts, jobs still `running` become `interrupted` (with an audit event each) and finished jobs older than 7 days are deleted. Every active admin token sees every job. There is no tool to cancel a job.

## Consequences

- Whoever holds an admin token can create projects, control rooms and sandboxes and start and stop them, with the validation and limits the CLI has. They cannot delete anything, change blocks, egress or custody, or read secrets. One tool, `controlroom_images`, approves image IDs for a control room as the CLI does (invariant 16); the owner chose to include it, and it only accepts well-formed image IDs, as the CLI does.
- The tools run the CLI's own API handlers in-process (`api.Server.NewLocalClient`), so the sandboxes they create get origin `cli`, and validation cannot drift from the CLI's.
- Sandboxes and control rooms have no network path to `127.0.0.1:8084` or to the host's addresses on that port; an isolation test checks it. A sandbox-MCP token does not work on the admin MCP, nor the other way round: the tokens have different prefixes, tables and listeners.
- Losing a token is solved by `wsm admin-token revoke`. The audit log shows what it did.
- The tools list is fixed and tested (`TestToolSet`). Adding a tool needs a change to that test and to this ADR.
- The isolation test is written and compiles, but is not run on a VM yet.
