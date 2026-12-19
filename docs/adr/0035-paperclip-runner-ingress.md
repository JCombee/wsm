# 0035: Paperclip Runner through a wsm ingress

## Status

Accepted (20 December 2026).

## Context

Paperclip's onboarding "OpenAI API key" creates an agent with `adapterType: paperclip_runner`. That adapter does not run a local process. It stages the Paperclip Runner (`paperclip-runnerd`) and the provider CLI (Codex) in the environment and talks to the Runner over a WebSocket on port 43127 in the sandbox. Paperclip has two transports for that socket:

- **`direct_outbound`**: the sandbox dials Paperclip's public URL. That is a network path from a sandbox to a control room, which invariant 13 forbids.
- **`provider_ingress`**: Paperclip asks the environment plugin for a `wss://` endpoint (`onEnvironmentRunnerIngressEndpoint`) and dials it itself. The plugin declares the capability `runnerWebSocketIngress`.

Without the capability the environment test gave `runner_transport_ineligible` and no Runner agent could run on a wsm sandbox. Spike 10 (`spikes/10-runner-ingress/FINDINGS.md`) showed that `provider_ingress` works end to end: the onboarding test passed and a run with a mock model succeeded in 21 s, with no `direct_outbound` in the run logs and no new network path from a sandbox.

## Decision

1. **Only `provider_ingress`.** wsm never sets `PAPERCLIP_RUNNER_PUBLIC_URL`, never allows `direct_outbound`, and does not patch Paperclip.
2. **A tenant route to one fixed endpoint.** `POST /v1/tenant/sandboxes/{sandbox}/connect` upgrades to `wsm-connect.v1`: after the `101` the connection carries raw bytes, both ways. The route takes no body, no query and no port or host. The manager runs `wsm-fs connect` in the sandbox as an exec, and `wsm-fs connect` takes no arguments and dials only `127.0.0.1:43127`. The caller's identity is the tenant socket (`SO_PEERCRED`), and the sandbox must be a running tenant sandbox of that project (other projects, owner sandboxes and unknown IDs all answer 404).
3. **Limits.** At most 8 streams per sandbox, 5 minutes without bytes in either direction ends a stream, 24 hours at most. The 24 h deadline is allowed only for the bare argv `wsm-fs connect`; every other exec keeps its 4 h cap. There is no output cap, because this is a stream and not an answer. The exec's stderr is only counted.
4. **Audit.** `tenant.connect` when a stream opens and `tenant.connect.end` when it ends, with byte counts and the reason. Never content.
5. **The listener lives in the plugin, on the control room's loopback.** The plugin worker listens on `127.0.0.1` with a random port, TLS 1.3 only, and hands Paperclip `wss://127.0.0.1:<port>/<path>` plus a secret header. Every request must carry that header (constant-time comparison) and the exact path Paperclip asked for. A refresh replaces the secret and keeps open streams. A lease's streams are closed when the lease is released, because Paperclip's own `close` hook does nothing.
6. **TLS material per control room.** An ECDSA P-256 CA (10 years; its key is dropped after it has signed) and a leaf for the IP `127.0.0.1` (1 year; renewed at a start when under 30 days remain, with a new CA). They live in the sealed secrets, reach the pod as three Podman secrets at `/opt/wsm-ingress/{ca,cert,key}.pem` (owner 1000, mode 0400) and Paperclip trusts the CA through `NODE_EXTRA_CA_CERTS`. The plugin worker's environment is bare, so the paths are fixed and not variables.
7. **The model goes through a managed Codex config.** `OPENAI_BASE_URL` in the agent's environment is ignored by Codex. A `config.toml` in a `CODEX_HOME` (`model_provider`, `base_url`, `wire_api = "responses"`) works, and the end-to-end test uses it with a mock Responses API in the sandbox.
8. **Sync-in fix.** The spike found a real bug: the directory sync-in counted bytes with a `data` listener, which put the stream in flowing mode, so small archives were lost. The counter is now a `Transform`.

## Consequences

- A Runner agent with provider `codex` works in a wsm sandbox. Other Runner providers are not tried.
- There is still no network path from a sandbox to a control room (invariant 13): the stream is opened by the control room, goes through wsm's tenant API as an exec, and ends at a loopback port inside the sandbox.
- The sandbox image needs a glibc system (the Runner binary is glibc) and Codex (`@openai/codex` 0.160.0 with Node 24.11 or newer). Paperclip stages the Runner; the image brings Codex.
- The plugin listener is reachable by other local users of the control room's network namespace; TLS and the secret header protect it. Nothing outside the pod can reach it.
- Refreshing after a 401 or 403 was read from Paperclip's code, not proven live; it is a follow-up.
- A new tenant route and a new `wsm-fs` operation are added to the tested surface: unit tests, `TestTenantConnect` and the e2e phase `runner` cover them.
