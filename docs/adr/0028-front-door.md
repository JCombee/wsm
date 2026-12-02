# 0028: The front door for boards and webhooks

## Status

Accepted (P4, 2 December 2026).

## Context

Each project's control room runs Paperclip, which publishes its board on `127.0.0.1:<board port>` (ADR 0023). The owner must reach that board from a browser, and outside services must reach Paperclip's webhooks, without a second login and without weakening wsm's origins (CLAUDE.md invariant 10).

Spike 08 (S4, `spikes/08-front-door/FINDINGS.md`, 15 of 15 on the VM) measured the design against Paperclip v2026.1117.0:
- Paperclip's Cloud contract accepts the owner's identity from trusted `x-paperclip-cloud-*` headers, so a proxy that injects them after wsm's passkey login is the only login the owner sees.
- Paperclip then skips its own CSRF check (`board-mutation-guard.ts` exempts `cloud_tenant` actors), and its live-events WebSocket checks no Origin. The injected identity is ambient: any request the browser sends with the board cookie acts as the owner.
- Paperclip sets no cookies in this mode.
- Webhooks have fixed public routes, all POST, and Paperclip checks each provider's signature.
- Any host user can connect to the board port; without the headers Paperclip answers 403, but the port should belong to the front door.

## Decision

1. **Hosts.** Two new optional domains, each its own registrable domain in production, apart from the dashboard and from previews:
   - boards at `<project slug>.<board domain>` (`wsm serve --board-domain`, listener `--board-addr`, default `127.0.0.1:8082`);
   - webhooks at `<project slug>.<hook domain>` (`--hook-domain`, `--hook-addr`, default `127.0.0.1:8083`).
   - `auth.New` refuses a configuration in which the dashboard host and the preview, board and hook domains are not pairwise apart (equal, or one under another). A preview is agent-controlled content; on the same site as a board it could send the board cookie.
   - Both need `--dashboard-host`. TLS stays with the proxy in front (Caddy), as for the dashboard and previews.
2. **Board login** works like previews (ADR 0017):
   - Without a valid `__Host-wsm_board` cookie, GET and HEAD go to `https://<dashboard>/board-auth?host=…&next=…`; anything else gets 401.
   - `/board-auth` needs a dashboard session, and only hands out a token for a project that has a control room: 32 random bytes, valid 60 seconds, single-use, bound to the board host, only its hash stored. It shares the host-bound token and session tables with previews; the domain check in 1 keeps a host from ever being both.
   - `/__wsm/auth` on the board host swaps the token for the cookie (Secure, HttpOnly, SameSite=Lax, 12 hours, bound to the host on the server). `/__wsm/` is never forwarded.
3. **Origin rule.** Every unsafe method (anything but GET, HEAD and OPTIONS) and every upgrade on a board host must carry exactly one `Origin` equal to `https://<that board host>`. Anything else gets 403 before the request reaches Paperclip. This is part of the security boundary, because Paperclip does not check it for the identity wsm injects.
4. **What crosses to the board.**
   - Out: every `__Host-wsm_*` cookie, `Authorization`, `Forwarded`, the client's `X-Forwarded-*` and every client `x-paperclip-cloud-*` header.
   - In: the owner's trusted headers (`controlroom.OwnerOperator` with the tenant token, read from wsm's database on each request), and wsm's own `X-Forwarded-*` with `X-Forwarded-Proto: https`.
   - Back: `Set-Cookie` for any `__Host-wsm_*` name and every `Access-Control-*` header are dropped; a board never needs CORS.
   - A control room that is not enabled or has no secrets yet gets 503; the front door never forwards to a board without the identity.
5. **Webhooks.** Only POST, no upgrade, on an unescaped path that matches one of Paperclip's webhook routes (`internal/frontdoor/routes.go`). Each segment excludes `.` and `..`. No identity goes in (no `Cookie`, `Authorization` or `x-paperclip-cloud-*`) and no `Set-Cookie` or CORS header comes back. Limits: 1 MiB per body, 60 requests per minute per host with a burst of 20.
   - The route list carries its own `HookRoutesVersion`. A unit test fails when `controlroom.PaperclipVersion` changes, so every Paperclip upgrade re-reads the routes.
   - OAuth returns are no webhooks; the owner's browser comes back to them on the board host.
6. **Paperclip learns its public URLs.** The pod's `PAPERCLIP_MANAGED_RUNTIME_PUBLIC_URL` becomes `https://<board host>` and `PAPERCLIP_CHAT_WEBHOOK_PUBLIC_URL` becomes `https://<hook host>`, as spike 08 measured.
   - The manager passes them to `wsm-helper` as typed host names (`controlroom.PodHosts`), never as URLs or paths. The helper checks each is a lowercase DNS name and builds the URL itself (CLAUDE.md invariant 4).
   - A control room picks them up when its units are written again, on its next start.
7. **The board port belongs to the front door.**
   - nftables: at the top of `chain output`, a new connection to `127.0.0.0/8` or `::1` on the board port range (21000 to 21499) from any UID but root and the manager is rejected (counter `board_blocked`). Root stays allowed: it is the trust anchor anyway, and operators and tests use it.
   - That stops connecting, not binding. While a pod is down, another host user could bind its port and receive the tenant token. So on every new upstream connection the front door checks, in `/proc/net/tcp`, that the control room's UID owns the listener, as `Board.Provision` does. Pooled connections stay tied to the checked socket, because the pool is keyed by the port and a port belongs to one UID. A failed check gives 502, and nothing is sent.
8. **Audit.** Every decision of the front door is one JSON line in wsm's log (journald): kind, host, project, method, path, upgrade, decision and status, never a query, header value, cookie or token. Like dashboard actions, it is not in the hash-chained MCP audit table, which stays for MCP calls (invariant 6).
9. **API.** `GET /v1/controlrooms` and `wsm controlroom show` add `board_url` and `hook_url` when the domains are set.

## Consequences

- The owner logs in once, with the passkey; the board needs no Paperclip password.
- Boards need wildcard DNS and certificates for the board and hook domains, as previews do.
- Boards of different projects share the board domain and are same-site with each other. The exact-Origin rule keeps one board from acting on another; Paperclip sets no cookies, so cookie tossing has nothing to reach. Revisit when Paperclip starts setting cookies.
- Each Paperclip upgrade must re-read the webhook routes and the Cloud-header behaviour (the test in 5 forces the first).
- Existing control rooms keep `http://127.0.0.1:<port>` as their public URL until their next start.
- The dashboard's Vue frontend has no board button yet; the URL is in the API and the CLI.
