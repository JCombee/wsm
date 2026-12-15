# Configuration

## /etc/wsm/wsm.env

`wsm.service` reads the flags for `wsm serve` from `WSM_SERVE_FLAGS` in
`/etc/wsm/wsm.env`. Restart after a change:

```sh
sudo systemctl restart wsm
```

```sh
WSM_SERVE_FLAGS=--dashboard-host dash.example.com --preview-domain example-preview.net --board-domain example-board.net --hook-domain example-hooks.net
```

| Flag | Default | Meaning |
|---|---|---|
| `--dashboard-host` | none | Host name of the dashboard, for example `dash.example.com`. It is the passkey RP ID. Without it there is no dashboard, only the CLI. |
| `--dashboard-addr` | `127.0.0.1:8080` | Loopback address of the dashboard. |
| `--preview-domain` | none | Previews live at `<sandbox>--<project>.<domain>`. Use a separate registrable domain if you can ([ADR 0017](../adr/0017-preview-origins-and-access)). |
| `--preview-addr` | `127.0.0.1:8081` | Loopback address of the preview proxy. |
| `--board-domain` | none | Control-room boards live at `<project>.<domain>`, behind the passkey login. Its own registrable domain ([ADR 0028](../adr/0028-front-door)). |
| `--board-addr` | `127.0.0.1:8082` | Loopback address of the board proxy. |
| `--hook-domain` | none | Control-room webhooks arrive at `<project>.<domain>`. Its own registrable domain. |
| `--hook-addr` | `127.0.0.1:8083` | Loopback address of the webhook proxy. |
| `--admin-mcp-host` | none | Host name of the [admin MCP](../guide/admin-mcp), for example `mcp.example.com`. Without it there is no admin MCP. It does not need `--dashboard-host`, and it may not overlap with the other names. |
| `--admin-mcp-addr` | `127.0.0.1:8084` | Loopback address of the admin MCP. |

`--preview-domain`, `--board-domain` and `--hook-domain` need
`--dashboard-host`, because access goes through the dashboard login. The
names must not overlap. The addresses must be loopback addresses; wsm does
not start otherwise. `wsm doctor` runs the same checks on this file. See
[domains and TLS](../guide/domains-and-tls). A TLS proxy such as Caddy puts them on the
internet; see `deploy/Caddyfile.example`. Passkeys work only over HTTPS.

For the other flags of `wsm serve`, see the [CLI reference](./cli#serve).

## Environment of the CLI

| Variable | Meaning |
|---|---|
| `WSM_API_SOCKET` | Path of the manager's API socket, instead of the default. |

## Environment in a sandbox

See [agents and MCP](../guide/agents#environment).
