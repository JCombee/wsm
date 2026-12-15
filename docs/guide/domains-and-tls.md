# Domains and TLS

wsm serves four kinds of web traffic, each on its own loopback listener. A
TLS proxy such as Caddy puts them on the internet. Without any of this, wsm
works from the CLI only.

| What | Name | Flag | Listener |
|---|---|---|---|
| Dashboard | `dash.example.com` | `--dashboard-host` | `127.0.0.1:8080` |
| Previews of sandbox apps | `<sandbox>--<project>.example-preview.net` | `--preview-domain` | `127.0.0.1:8081` |
| Paperclip boards, behind the passkey login | `<project>.example-board.net` | `--board-domain` | `127.0.0.1:8082` |
| Paperclip webhooks, public | `<project>.example-hooks.net` | `--hook-domain` | `127.0.0.1:8083` |
| Admin MCP, for you only (optional) | `mcp.example.com` | `--admin-mcp-host` | `127.0.0.1:8084` |

The previews need the dashboard; the boards and webhooks need the dashboard
and a [control room](./paperclip). The admin MCP needs neither, only its own
name and a token ([admin MCP](./admin-mcp)). It serves no cookies and no
pages, so it does not need its own registrable domain.

## Why four registrable domains

A browser treats every name under one registrable domain (`example.com`,
`example.co.uk`) as the same site. Pages on one name can set cookies that
the others receive. So:

- **The dashboard host** is the passkey RP ID. It cannot change later
  without enrolling every passkey again.
- **Previews** run code an agent wrote. On their own registrable domain,
  that code cannot plant cookies on the dashboard
  ([ADR 0017](../adr/0017-preview-origins-and-access)).
- **Boards** show Paperclip, which may render agent HTML in its sandboxed
  iframe. **Webhooks** take unauthenticated requests from the internet. Each
  gets its own registrable domain, apart from the dashboard and each other
  ([ADR 0028](../adr/0028-front-door)).

wsm refuses names that overlap (one under another). `wsm doctor` also warns
when two of them share their last two labels; it cannot tell
`example.co.uk` from `example.com` without the public suffix list, so a
multi-label suffix can give a false warning.

## DNS records

Point each name at the host's public address:

```
dash.example.com.          A     203.0.113.5
*.example-preview.net.     A     203.0.113.5
*.example-board.net.       A     203.0.113.5
*.example-hooks.net.       A     203.0.113.5
```

Add `AAAA` records too if the host has IPv6. `wsm doctor` resolves the
dashboard host and `doctor-check.<domain>` for each domain, and warns when a
name does not resolve to an address of the host. Behind NAT that warning is
expected.

## Caddy

Install Caddy (`sudo apt-get install caddy`), copy
`deploy/Caddyfile.example` to `/etc/caddy/Caddyfile` and replace the names.

- **Public host:** a wildcard certificate needs the ACME DNS-01 challenge.
  That needs a Caddy build with your DNS provider's module (from
  [caddyserver.com/download](https://caddyserver.com/download) or
  `xcaddy`), and an API token for the provider in the `tls { dns ... }`
  blocks. The dashboard host gets a normal certificate.
- **Private network:** `tls internal` makes Caddy its own CA. Install
  Caddy's root certificate (`caddy trust`, or copy
  `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`) on the
  devices that open the dashboard.

```sh
sudo systemctl reload caddy
```

Passkeys work only over HTTPS, so the dashboard needs a certificate the
browser trusts.

## Tell wsm

Edit `/etc/wsm/wsm.env`:

```sh
WSM_SERVE_FLAGS=--dashboard-host dash.example.com --preview-domain example-preview.net --board-domain example-board.net --hook-domain example-hooks.net
```

```sh
sudo systemctl restart wsm
wsm doctor
```

`wsm doctor` runs the same checks on this line as `wsm serve`, so an error
shows there first, with the reason. A control room learns its board and
webhook URLs at its next start (`wsm controlroom stop` and `start`).

See [configuration](../reference/config) for all flags.

## Enroll a passkey

```sh
wsm auth enroll
```

prints a link that works once, for 15 minutes. Open it in a browser on
`https://dash.example.com`, name the passkey and create it. The same command
is the way back in when every passkey is lost; later passkeys are added the
same way. The passkey logs you in to the dashboard and, through it, to
every board.

`wsm doctor` shows `OK passkey` once one is enrolled.

## Next

[Run Paperclip on top](./paperclip).
