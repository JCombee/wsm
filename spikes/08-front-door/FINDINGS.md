# Spike 08 (S4): the front door — findings

**Status: passed on the VM (28 November 2026): 15 of 15 criteria PASS, go for P4.** The design findings below come from Paperclip's source (release commit `c0f13289`, v2026.1117.0) and from the prototype's tests; the VM run in "Results (VM)" confirms them against the real board.

## What is built

- **`frontdoor/`** (Go, standard library only): one loopback listener that picks by `Host`.
  - **The dashboard host:** everything goes to wsm's dashboard, except `/board-auth`.
    - `/board-auth` checks the dashboard session with `GET /auth/status` at wsm.
    - It then mints a one-time token (60 s, bound to one board host, only its hash stored) and redirects to that board host.
    - In P4 this becomes a route of wsm itself, next to `/preview-auth` (ADR 0017).
  - **A board host** per project (`<project>.<board domain>`):
    - `/__wsm/auth` swaps the token for `__Host-wsm_board` (Secure, HttpOnly, SameSite=Lax, 12 hours, bound to the host on the server).
    - Without that cookie: a GET or HEAD goes to `/board-auth`, anything else gets 401.
    - With it, the request goes to the control room's Paperclip port, after these changes:
      - out go every `__Host-wsm_*` cookie, `Authorization`, the client's `x-paperclip-cloud-*`, `Forwarded` and `X-Forwarded-*`;
      - in go the project's trusted Cloud headers and its own `X-Forwarded-*`;
      - from the response, the front door drops `Set-Cookie` for `__Host-wsm_*` and every `Access-Control-*`.
    - **Same origin only.** Every unsafe method and every WebSocket upgrade must carry `Origin: https://<that board host>`, exactly once.
  - **A webhook host** per project (`<project>.<hook domain>`):
    - only POST on Paperclip's webhook routes, with unescaped paths and no `.` or `..` segments;
    - no identity: no `Cookie`, no `Authorization`, no `x-paperclip-cloud-*`, and no `Set-Cookie` back;
    - limits: 1 MiB per body, and 60 requests per minute per host with a burst of 20.
  - **The audit:** every decision becomes one JSON line, with no query, header, cookie or token value.
- **The tests:** 14 table-driven tests, with an echo upstream that reports what it received. Trusted headers come back as a hash and cookies as names, so no secret travels back.
  - A mutation check proves the tests bite. With any one of these off, at least one test fails:
    - the Origin rule;
    - the cookie strip;
    - the drop of the client's Cloud headers;
    - the webhook rule for method and escapes;
    - one-time tokens.
- **`cmd/check`:** the VM checks as a client.
  - A real passkey login through the front door's dashboard host: the isolation tests' software key, with a small CBOR encoder.
  - A cookie jar that scopes cookies as a browser would.
  - A minimal WebSocket client.
- **`vm/run.sh`:**
  - It runs spike 07's setup with Paperclip's public URL set to the board origin and the chat webhook URL to the webhook origin. Those are two new optional variables in spike 07's runner.
  - It turns on wsm's dashboard and starts the front door and the echo upstream as the system user `s08door`, hardened with systemd.
  - It runs the checks.

## Findings from Paperclip's source

### One login is enough: the Cloud contract carries the owner (to measure)

- Paperclip Cloud authenticates browsers at its own edge, and the edge passes the identity in trusted headers: `x-paperclip-cloud-tenant-token` plus user, stack and role.
  - `server/src/middleware/auth.ts` turns them into a `cloud_tenant` board actor.
  - The live-events WebSocket reads the same headers on the upgrade (`realtime/live-events-ws.ts`): "Cloud-managed deployments authenticate proxied browsers with trusted x-paperclip-cloud-* headers, never a local Better Auth session".
- **So wsm's front door can be that edge:** after the passkey login it injects the owner's headers, and the owner never sees Paperclip's own login.
  - That answers plan §14 ("Kan Paperclip een login van een vertrouwde proxy aannemen?"): yes, on a Cloud-managed control room, which S2 already is.
  - The double login of plan §6.3 goes away. The VM run must confirm it against the real board.

### Paperclip trusts the edge to stop CSRF

- **`board-mutation-guard.ts`** is Paperclip's CSRF check: Origin or Referer must be the instance's own. It skips `cloud_tenant` actors: "trusted Cloud tenant calls … are not browser-session requests".
- **The live-events WebSocket** checks no Origin at all.
- **So the injected identity is ambient:** any page that makes the owner's browser send a request with the board cookie acts as the owner.
- **The front door therefore demands the board's own origin** for every unsafe method and every upgrade, and the tests pin it:
  - another board's origin, a preview's, the dashboard's, `null`, `http://` and a missing Origin are refused;
  - safe methods pass, because CORS keeps foreign pages from reading the answers.
  - The front door also drops all `Access-Control-*` on boards: a board never needs CORS.
- **Domain layout:** boards and webhook hosts each get a registrable domain of their own, apart from the dashboard and from previews.
  - A preview is content an agent controls. If it were same-site with a board, it could send the board cookie, and SameSite would not stop it.
  - Boards of different projects do share the board domain, so they are same-site with each other. The exact-origin rule keeps them apart.
  - Cookie tossing between boards can reach Paperclip's own cookies, never `__Host-wsm_board`. The VM run records which cookies Paperclip sets, and whether any carries a `Domain`.

### Webhooks have fixed, public routes

- **The routes,** with the code that defines them:

  | Route | Source |
  | --- | --- |
  | `POST /api/chat-webhooks/:publicId/:provider`, including `agentmail` for e-mail | `routes/chat-channels.ts`, `routes/email.ts` |
  | `POST /api/voice-webhooks/:publicId/events` and `/tools` | `routes/voice-sessions.ts` |
  | `POST /api/plugins/:pluginId/webhooks/:endpointKey` | `routes/plugins.ts`, under `/api` |
  | `POST /api/routine-triggers/public/:publicId/fire` | `routes/routines.ts`, under `/api` |

  - Every provider's signature is checked inside Paperclip.
  - The chat route also has its own rate limiter.
- **Paperclip can put chat webhook URLs on their own origin:** `PAPERCLIP_CHAT_WEBHOOK_PUBLIC_URL` (an HTTPS origin, `chat-webhook-public-url.ts`). The webhook host maps onto it.
- **The list is version-bound.** P4 must pin it to the Paperclip version and re-check it on every upgrade, like the image-layout shim of S2.
- **The OAuth returns are not webhooks** (`/api/chat-slack/oauth/callback`, `/api/tools/oauth/callback`, `/api/chat-github/manifest/callback`). The owner's browser comes back to them, so they belong on the board host.

### Paperclip's port is open to every host user

- **What:** S2 publishes Paperclip on `127.0.0.1:3100`, so every local user can connect to it.
  - Without the tenant token, the control room is an `authenticated` instance with sign-up off.
  - With the token, a caller is the operator. The token lives only in the control room's env file and in the front door's header file.
- **For P4:**
  - publish the port only to the front door: a Unix socket, or an nftables `meta skuid` rule on loopback;
  - keep the tenant token in wsm's core, which the plan already gives the operator role (S2, "For P2" item 4).
- The VM run records what another host user gets on that port (`direct-port`).

## For P4

1. **Make `/board-auth` a route of wsm's dashboard,** next to `/preview-auth`, with the same token store. The board proxy then becomes a sibling of `internal/preview`.
2. **Treat the Origin rule as part of the security boundary,** with an isolation test from another board origin and from a preview origin (plan §13.5, "Vanaf het internet").
3. **Generate and pin the webhook allowlist** per Paperclip version. Re-test it on every upgrade.
4. **Lock Paperclip's port to the front door** (see above).
5. **Hold the tenant token in wsm's core;** the front door is part of it.

## Results (VM)

Run `spikes/runs/20261128T1237Z-2bdac6c-tov-d24bc145` (fresh `ubuntu-26.04-public` VM, Ubuntu 26.04.1, kernel 7.0.0-43, Podman 5.7.0; src.tar `f0931885…` from commit `2bdac6c`): **15 of 15 PASS.**

- **One login is enough.** After the passkey login and the one-time `/board-auth` token, the board UI and `/api/companies` answer 200 with no Paperclip password (`BOARD-LOGIN`). The double login of plan §6.3 goes away.
- **The front door enforces CSRF.** An unsafe request or WebSocket upgrade with another board's origin, a preview origin, the dashboard origin, `null`, `http` or no `Origin` gets 403 from the front door; the board's own origin reaches Paperclip (`BOARD-ORIGIN`). The live-events WebSocket works through the front door and delivered its first event right after an issue was created (`BOARD-WS`).
- **Headers and cookies.** Only the injected `x-paperclip-cloud-*` headers reach Paperclip; client copies are replaced, and the wsm cookie, `Authorization` and `Forwarded` are stripped (`BOARD-STRIP`, `BOARD-HEADERS`). Paperclip set no cookies at all in this mode, so cookie tossing has nothing to reach (`COOKIES`).
- **Tokens.** A board token works once, only for its own host; a wrong try spends it, and it expires after 60 s (`BOARD-TOKEN`).
- **Webhooks.** Every listed webhook route reached Paperclip; any other route or method got 404 from the front door, bodies over 1 MiB got 413, and 12 of 30 quick requests got 429. The webhook host serves no board, not even with a board cookie (`HOOKS-*`).
- **Paperclip's port.** Another host user on Paperclip's loopback port, without headers, gets 403 on `/api/companies` (`direct-port`). That is Paperclip's sign-up-off answer, not a lock; P4 item 4 still applies.
- **Audit.** 95 JSON lines, each with a decision; no token, cookie, session or tenant-token value in the audit, the journal or any response (`AUDIT`).
- **S2 intact.** Spike 07's setup with the front door's public URLs: 10 PASS, 0 FAIL (`S2-INTACT`). The setup took about 700 s.
