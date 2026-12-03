# Configuration

## /etc/wsm/wsm.env

`wsm.service` reads the flags for `wsm serve` from `WSM_SERVE_FLAGS` in
`/etc/wsm/wsm.env`. Restart after a change:

```sh
sudo systemctl restart wsm
```

```sh
WSM_SERVE_FLAGS=--dashboard-host dash.example.com --preview-domain example-preview.net
```

| Flag | Default | Meaning |
|---|---|---|
| `--dashboard-host` | none | Host name of the dashboard, for example `dash.example.com`. It is the passkey RP ID. Without it there is no dashboard, only the CLI. |
| `--dashboard-addr` | `127.0.0.1:8080` | Loopback address of the dashboard. |
| `--preview-domain` | none | Previews live at `<sandbox>--<project>.<domain>`. Use a separate registrable domain if you can ([ADR 0017](../adr/0017-preview-origins-and-access)). |
| `--preview-addr` | `127.0.0.1:8081` | Loopback address of the preview proxy. |

`--preview-domain` needs `--dashboard-host`, because preview access goes
through the dashboard login. The two addresses must be loopback addresses;
wsm does not start otherwise. A TLS proxy such as Caddy puts them on the
internet; see `deploy/Caddyfile.example`. Passkeys work only over HTTPS.

For the other flags of `wsm serve`, see the [CLI reference](./cli#serve).

## Environment of the CLI

| Variable | Meaning |
|---|---|
| `WSM_API_SOCKET` | Path of the manager's API socket, instead of the default. |

## Environment in a sandbox

See [agents and MCP](../guide/agents#environment).
