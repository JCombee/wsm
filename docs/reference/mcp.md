# MCP tools

The MCP server is at `WSM_MCP_URL` and needs `WSM_MCP_TOKEN` as a bearer
token. It uses the streamable HTTP transport and is stateless.

## sandbox_info

Read-only, no input.

Shows the project, sandbox and branch this sandbox is, and its preview URL
and enabled services. Passwords are not included.

## services_available

Read-only, no input.

Lists the services this sandbox may enable, with their tags (versions) and
default tag.

## service_enable

Enables a service for this sandbox and returns its connection details.

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `block` | string | yes | The service block to enable, from `services_available`. |
| `tag` | string | no | The version to use, one of the block's tags. Default: its `default_tag`. |

- A shared service (`mariadb`) gives this sandbox its own account and database.
- A per-sandbox service (`redis`) runs privately in this sandbox, on
  `127.0.0.1`, without an account.
- Calling it again with the same tag returns the same details.
- Asking `redis` for another tag replaces it, and its data is lost.

## push_request

Asks wsm to push a branch of this sandbox to the project's repository
([ADR 0029](../adr/0029-push-requests)).

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `branch` | string | yes | The local branch to push. |
| `repo` | string | no | The repository's directory relative to `/workspace`; omit for `/workspace` itself. |

wsm takes the commits out of the sandbox as a git bundle, re-signs them
with the owner's key and pushes them to `agent/<this sandbox>`; base
branches are never pushed. Changes to sensitive paths wait for the owner's
review. Commit hashes on the remote differ from the sandbox's, because of
the re-signing.

## push_status

Read-only. Shows the state of a push request of this sandbox, and the
owner's comment when they asked for changes.

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `request` | string | no | A request ID from `push_request`; omit for this sandbox's latest request. |

## Audit

Every request to the MCP server, including denied and malformed ones,
becomes one audit event before the response is sent. Background:
[ADR 0011](../adr/0011-mcp-server) and [ADR 0012](../adr/0012-mcp-in-the-manager).
