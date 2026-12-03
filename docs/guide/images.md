# Workspace images

A project's workspace image is the environment the agent works in. It comes
from a public registry (`--image`) or from a Containerfile that wsm builds
(`--containerfile`).

## Requirements

- `tmux`, `git` and `bash` are installed;
- user 1000 exists, with home `/home/agent`;
- the main process keeps running. wsm always starts the container as
  `1000:1000`, whatever `USER` the image sets. When the image has neither
  `CMD` nor `ENTRYPOINT`, wsm runs `sleep infinity`; otherwise the image's
  own command must not exit, or the sandbox stops.

The container runs without root and without capabilities. Install system
packages in the Containerfile, not at runtime.

## Examples

The repository has ready-made Containerfiles in
[`examples/`](https://github.com/JCombee/wsm/tree/main/examples):

| Example | App port | Notes |
|---|---|---|
| `node/` | 3000 | Node.js 22; global npm packages go to the agent's home. |
| `laravel/` | 8000 | PHP 8.3 with the extensions Laravel needs, Composer, Node.js for assets, the Redis extension. |

## Previews

Give the project an app port with `--app-port`. The app must listen on
`0.0.0.0` at that port. Its preview is at
`https://<sandbox>--<project>.<preview domain>/`, and inside the sandbox in
`WSM_PREVIEW_URL`. See [dashboard and previews](../dashboard).

## Rebuild

```sh
wsm project image PROJECT
```

rebuilds or pulls the image again ("Rebuild image" in the dashboard).
Sandboxes created after the rebuild use the new image; existing sandboxes
keep the one they were created with. The Containerfile itself cannot be
changed after the project is created.
