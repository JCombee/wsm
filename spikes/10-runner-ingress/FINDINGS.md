# Spike 10: Paperclip Runner through a wsm ingress

Date: 2026-12-19/20. VM `tov-ddf64f67` (`ubuntu-26.04-public`, 13 GB disk), wsm at `235e90f`, Paperclip 2026.1117.0.
Results: `spikes/runs/20261220T0030Z-235e90f-tov-ddf64f67/` (summary, plugin log, `testEnvironment` answer, run logs).

## Verdict: GO for phases A to D

The whole chain works without `direct_outbound`, without `PAPERCLIP_RUNNER_PUBLIC_URL`, without a Paperclip patch and without `enableNativeRunner`:

1. **Onboarding test green.** `POST /adapters/paperclip_runner/test-environment` (provider `codex`, environment `wsm`) answered 200 `status=pass`, checks `sandbox_test_identity`, `codex_hello_probe_passed`. No `runner_transport_ineligible`.
2. **Real run `succeeded`.** An agent with `adapterType: paperclip_runner`, provider `codex`, on an issue: run `e73f8e43...` went `running` (6 s) → `succeeded` (21 s). The run log says `transport mode=provider_ingress`; no `direct_outbound` in any run log.
3. **No path sandbox → control room.** In a sandbox `/proc/net/tcp` shows only its own two mock listeners (127.0.0.1:8787, :8788) and no connection. A connect to the control room's ingress port, to :21000 and to :3100 (on 127.0.0.1 and 10.0.2.2) is refused. The nftables rules of the sandbox uids (`loopback_blocked`, `host_blocked`, `lan_blocked`) hold.
4. **Refresh after a rejected upgrade: read from the code, not run.** `runner-prp-outbound.js:360-380` calls `endpoint.refresh()` only after HTTP 401/403 and inside the recovery window. `environment-runtime.js:2102-2160` shows `refresh` is the same call to our hook again (`acquire`), with the same lease and path. The e2e phase `runner` in step 6 must prove it with a real rejected upgrade.

## How the spike did it (throwaway)

- `overlay/runner-ingress.ts`: a TLS listener (TLS 1.3, `127.0.0.1:0`) in the plugin worker. On an upgrade it checks the path and the `x-wsm-runner-ingress` secret in constant time, rebuilds the request head without the secret, and pipes the raw bytes through one existing tenant exec stream running a `node -e` socket pipe to `127.0.0.1:43127` in the sandbox. The hook `onEnvironmentRunnerIngressEndpoint` and the manifest key `runnerWebSocketIngress: true` are all Paperclip needs.
- TLS material: a spike CA, baked into the control-room image with `NODE_EXTRA_CA_CERTS`. The Paperclip server trusts it (it is the one that dials).
- Sandbox image: `debian:trixie-slim` + Node 24.22.3 + `@openai/codex@0.160.0` (Paperclip's pin) + `mockresponses.mjs`.
- `mockresponses.mjs`: SSE stream for `POST /v1/responses` (`response.created`, `output_item.added`, `content_part.added`, `output_text.delta/done`, `content_part.done`, `output_item.done`, `response.completed`). Codex 0.160.0 accepts it for the hello probe and for a full turn.

## What phases A to D must change (from the evidence)

1. **The plugin worker gets a bare environment.** `plugin-worker-manager.js:2100` passes only PATH, NODE_PATH, TZ, NODE_ENV and the plugin ID. `WSM_RUNNER_INGRESS_CERT/KEY` in the container env never reach the plugin (`ENOENT: open ''`). So the brief's env variables for the cert and key do not work: the plugin reads **fixed paths** (spike: `/opt/wsm-ingress/{cert,key}.pem`; phase B: Podman secrets mounted at fixed targets). `NODE_EXTRA_CA_CERTS` does work, because it is set on the Paperclip server process, which is the WebSocket client.
2. **The host's `close` is a no-op.** `getRunnerIngressEndpoint` returns `close: async () => undefined`; there is no close hook. Revoking a secret on `close` (brief, phase C) is impossible. Revoke on `onEnvironmentReleaseLease`/`DestroyLease` of that lease, on every new `endpoint()` call (the refresh), and on worker shutdown.
3. **The exact path matters.** Paperclip checks `websocketUrl.pathname === params.path`; the path is `/api/runner/v1/connect/<runId>`. Register path and lease per endpoint, as the brief says.
4. **The request head must end exactly once.** First spike bug: the rebuilt head got a second `\r\n\r\n`, and the Runner closed the socket (`socket hang up`). Test this in phase C (the head after stripping the secret header parses as exactly one request).
5. **Bug in existing plugin code (fixed in the main tree).** `syncInDir` (`src/sync.ts`) counted bytes with a `data` listener on a `PassThrough`. That put the stream in flowing mode before the exec stream read it, so a small directory vanished and the sandbox `tar` saw an empty stdin (`This does not look like a tar archive`). The Runner's directory sync-ins hit it every time. It is now a `Transform`.
6. **Codex model provider.** `OPENAI_BASE_URL` in the agent env is ignored: Codex called `https://api.openai.com/v1/responses` from the sandbox (401 for the placeholder key; the sandbox has internet egress). The way to a mock is a managed `config.toml` in a `CODEX_HOME` on the control room (`model_provider = "paperclip"`, `[model_providers.paperclip] base_url = "http://127.0.0.1:8788/v1"`, `wire_api = "responses"`, `requires_openai_auth = false`) and `env.CODEX_HOME` in the agent config. The base URL is resolved inside the sandbox. This is what the e2e phase must do; no real keys anywhere.
7. **Agent and issue traps for the e2e script.** A new agent is `paused` for a few seconds (poll for `idle` before creating the issue). An issue with the same title as a `blocked` one returns 200 and the old issue (use a unique title).
8. **A failed run leaks its sandbox.** After the sync-in failure Paperclip logged `failed to release environment lease`; the sandbox kept running. Not caused by this feature, but the e2e should end with a check that no tenant sandbox is left (like LT-LEASES).
9. **Disk.** On the 13 GB VM the three images (agent with Codex, control room, S3) plus `wsm-build` layers leave about 1.8 GB free; a second control-room build ENOSPC'd and one OOM'd. Prune `wsm-build` and old `<none>` agent images before a rebuild, and do not rebuild the agent image more than once.
10. **The listener is a loopback TCP port in the host network namespace.** Sandboxes cannot reach it (point 3 above), but another local user could connect to it. TLS plus the per-endpoint secret cover that. Phase D's isolation test should check that a non-wsm uid gets nothing without the secret.

## Numbers

- Control-room image build: 332 s on the 2-vCPU VM; board ready 378 s after start (cold).
- A run of one mock turn: 21 s, of which most is Paperclip staging the Runner binary and Codex preflight over exec.
- Agent image with Codex: about 1.2 GB (first build); the spike saw 2.37 GB once, after repeated rebuilds.

## Not proven here

- `wsm-fs connect` and the tenant route `connect` (the spike tunnelled through the existing exec route, with a 512 MiB output cap and 4 h maximum; the real route has neither cap).
- The refresh path with a real rejected upgrade (see 4).
- Other Runner providers (opencode, acpx, Claude).
