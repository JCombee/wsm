# 0031: low_trust_review, the MCP gateway and the audit summary under wsm

## Status

Accepted (P6, 3 December 2026). Builds on ADR 0020 (tenant API), 0023 (control room pod) and 0027 (archive route). Measured against Paperclip 2026.1117.0.

## Context

Plan-paperclip §13.3 closes with P6: "`low_trust_review`, de koppeling met de MCP-gateway, de audit-samenvatting". Reading Paperclip 2026.1117.0 showed three things:

- **low_trust_review** is enforced by Paperclip itself (`low-trust-runtime-containment`, `trust-preset-resolver`). A low-trust run needs the instance setting `enableIsolatedWorkspaces`, an `isolated_workspace` execution workspace (a shared one is upgraded for low-trust), an issue inside the boundary, and the `sandbox` driver. It refuses inline env values with key-like names (`low_trust_inline_sensitive_env_denied`) and runtime services without `runtime.manage`. The boundary comes from the agent's `permissions`, the project's `executionWorkspacePolicy` or the issue's `executionPolicy`, and must name projects, a root issue or issues. Our managed config did not set `enableIsolatedWorkspaces`, so every low-trust run failed closed.
- A sandbox provider never learns the trust preset: the lease parameters carry none. wsm cannot treat a low-trust sandbox differently from another one.
- **The MCP gateway** hands a run its servers as HTTP URLs on the server's `PAPERCLIP_API_URL` (`/api/mcp/project-tools`, `/api/mcp/gateways/<id>`). The claude adapter writes them into an mcp-config that it syncs into the sandbox. The sandbox callback bridge, the only path from a sandbox to the control room (invariant 13), allows no MCP route.
- **Paperclip domain events** reach a plugin with the `events.subscribe` capability, declared in the manifest. A run event's payload carries free text (`error`, `triggerDetail`) next to IDs and a status.

## Decision

1. **low_trust_review works as Paperclip defines it.** The managed config sets `enableIsolatedWorkspaces` (tier `managed`, so a board user cannot switch it off), not `enableIsolatedWorkspacesByDefault`: standard projects keep their shared workspace. wsm adds no separate low-trust profile:
   - every wsm lease is already ephemeral (`reuseLease: false`), which is plan decision B3's "tijdelijk voor low_trust_review";
   - every sandbox is already hardened, has no path to the control room, and gets its env filtered by the tenant API (ADR 0020, 0024).
2. **Paperclip's MCP gateway is not reachable from a wsm sandbox in this version, and wsm does not open it.** The answer to plan §14's question is "not through the bridge". Widening the bridge allowlist or rewriting MCP URLs would be a Paperclip patch that turns something on, so it is a ceiling change for the owner (invariant 16), not part of P6. Agents keep wsm's MCP for infrastructure (plan §6.5). External tools (Linear, GitHub reads) wait for a Paperclip version that routes gateway calls over the bridge, or for an owner decision on a patch. The e2e measures this on every run (`MCP-GW`, `LT-MCP`): it lists the servers Paperclip hands a run and checks that none answers from the sandbox.
3. **The audit summary goes through a new tenant route, `POST /v1/tenant/events`.**
   - The project comes from the peer, as on every tenant route.
   - The body is at most 64 KiB and 50 events, decoded strictly.
   - The event types form a closed list: the four run events, `approval.created`, `approval.decided`, `issue.created`, `agent.created`, `agent.status_changed` and the two budget incident events. `activity.logged`, `issue.updated` and comment events stay out: too many, and they are about content.
   - An event keeps only its ID, type and time, the actor type and ID, the entity type and ID, the company, run, issue and agent IDs, and a status token. IDs match `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`, tokens `[a-z][a-z0-9_]{0,31}`. No text from Paperclip crosses.
   - Each event becomes one audit event `paperclip.<type>` with actor `tenant:<project>`, written before the answer. The request itself is audited as `tenant.events`, like every tenant call.
   - A control room may write at most 600 events a minute; above that the route answers 429, audited as denied. The last 2048 event IDs per control room are remembered, so a retried batch is not written twice.
   - The plugin subscribes to the same list, maps strictly, and sends in batches of up to 20 every two seconds. A full queue drops the oldest event, and a batch that fails three times is dropped. Either way it is logged, and Paperclip is never blocked.

## Consequences

- A low-trust run gets an isolated execution workspace in the control room (a per-task worktree that Paperclip makes with its own git), and its agent a fresh wsm sandbox. The e2e (`run.sh lowtrust`) checks the run, the boundary (a comment on a parent issue outside it is refused), the refusal of an inline key and the leases.
- Because of 1, the e2e agent image carries the mock model's placeholder key as `ENV`, not as an inline agent value.
- Paperclip-managed MCP servers (project tools, gateways) fail in a wsm sandbox; a run goes on without them. That is a functional gap for external tools, logged in the aandachtspunten.
- Measured on the VM (P6 run): a run gets two MCP servers, `/api/mcp/project-tools` and `/mcp/runtime-tools`, both on the public board URL (`https://<project>.<board domain>`). Neither answered from the sandbox, but only because the test domain does not resolve (ENOTFOUND): the run says nothing yet about reachability on a real host.
- Reasoning, not measured: on a real host the name resolves to the host's public address. The sandbox egress filter rejects every address of the host itself (`fib daddr type local`, ADR 0001; `TestManagerAPINotReachable` checks that sandboxes do not reach 8082/8083). Behind hairpin NAT the public address is not local, so the request would come back in through the reverse proxy to the front door, which answers without the owner's passkey session with a redirect or 401 (ADR 0028). `MCP-GW` then turns FAIL, which is the intended alarm; this case is untested.
- The summary is evidence, not truth: a hijacked control room can write false summaries, but only under its own project's actor, within the rate limit, and never another project's. It cannot remove or change events (the hash-chained, append-only audit, invariant 6).
- The rate limit is per control room and in memory; a restart resets it. Rate limiting the other tenant routes and the MCP stays an open item.
- A new Paperclip event type needs a change in both lists (`tenant.EventTypes`, `AUDIT_EVENT_TYPES`); until then the plugin drops it.
