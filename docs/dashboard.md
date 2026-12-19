# Dashboard and previews: setup

How to turn on the web dashboard (M4) and the previews (M5) on a host where
`deploy/install.sh` has run. Background: ADR 0016 (login), 0017 (previews)
and 0018 (frontend).

## 1. Build with the frontend

```sh
make web     # needs Node.js and npm, once per release
make build   # bin/wsm embeds web/dist; bin/wsm-fs is the sandbox file helper
sudo deploy/install.sh --bin bin
```

Without `make web` the dashboard only says that the frontend is not built.

## 2. Names and TLS

- `dash.example.com` points to the server. It is the passkey RP ID, so it
  cannot change later without registering passkeys again.
- `*.example-preview.net` points to the server too. A separate registrable
  domain is advised; a subdomain of the dashboard's domain works, but then
  a sandbox app can set cookies that other previews receive (ADR 0017).
- Caddy terminates TLS and forwards to the loopback listeners; see
  `deploy/Caddyfile.example`. Passkeys work only over HTTPS.

## 3. Turn it on

Edit `/etc/wsm/wsm.env`:

```sh
WSM_SERVE_FLAGS=--dashboard-host dash.example.com --preview-domain example-preview.net
```

Then `sudo systemctl restart wsm`. The dashboard listens on
`127.0.0.1:8080`, the preview proxy on `127.0.0.1:8081`
(`--dashboard-addr`, `--preview-addr`). Both refuse other hosts.

## 4. Register a passkey

```sh
wsm auth enroll
```

prints a link that works once, for 15 minutes. Open it, give the passkey a
name and create it. The same command is the way back in when every passkey
is lost. Later passkeys can be added the same way.

## 5. Previews

Give a project the port its app listens on: `wsm project create ...
--app-port 3000`, or `app_port` in the [project config](./reference/project-config)
later. Every sandbox created afterwards publishes that port on
`127.0.0.1`, and gets `WSM_PREVIEW_URL`
(`https://<sandbox>--<project>.<preview domain>/`). The app must listen on
`0.0.0.0`. Opening the preview sends the browser once through the dashboard,
which hands over access to that one host for 12 hours.

A sandbox gets no preview when its slug or its project's slug contains
`--`, or when both together are longer than 61 characters.

## 6. Files

The dashboard reads and writes files through `wsm-fs`, mounted read-only at
`/opt/wsm/bin` in every sandbox created after this release. Files up to
512 KiB of UTF-8 text can be edited; a directory shows up to 2000 entries.
Sandboxes created before need to be created again for file access.

## 7. Project config

The **Config** button on a project opens its whole ceiling as one YAML
document in the editor ([ADR 0034](./adr/0034-project-config-yaml); the fields
are in the [reference](./reference/project-config)). **Compare** is a dry
run: it lists the changes per field and changes nothing. **Apply** asks for
a passkey step-up for exactly this text, then applies it; an invalid
document is refused with one error per line. The page keeps the revision it
was loaded with, so applying on top of someone else's change is refused:
reload and try again. The Config page never renders the text as HTML.

## 8. Drift and recreate

A sandbox keeps the image, limits and app port it was made with. When the
project changes (a new image, other limits, another app port), the sandbox
shows `drift` and the reasons (`image`, `limits`, `app_port`, `env`, `spec`,
or `unknown` for a sandbox from before drift was recorded). **Recreate**
makes its pod and container again from the project as it is now, after a
confirmation and a passkey step-up for that sandbox. Processes in the
sandbox stop and its MCP token is replaced; the code, the home volume and the
service accounts stay, and a sandbox that ran starts again.

## 9. Overview

The **Overview** page (the first in the navigation) shows per project how
everything is connected and what really runs ([ADR 0034](./adr/0034-project-config-yaml)):

- the image, and whether it is in the project user's storage;
- the repository, whether its mirror exists, and whether custody is set up;
- the control room: whether its pod is enabled, whether its tenant socket is
  open, the board address, and the state systemd reports for each unit of the
  pod (`active/running`, `failed`, ...), read through `wsm-helper`;
- every sandbox with its status in the database next to the state Podman
  reports for its pod and containers (a pod that Podman does not have shows
  as `missing`), and its drift;
- the services the project may use, with the instance of each tag
  (`ready` or `down`) and the sandboxes that use them.

Every state is also written as a word, so it reads without the colours. A part
that cannot be read in five seconds shows as `unavailable` with a short reason,
and the rest of the page stays complete. The page refreshes every ten seconds
while the tab is visible. It is read-only and shows no logs.
