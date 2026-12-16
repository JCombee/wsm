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

## Admin MCP

A second MCP server, for the owner's other systems ([admin MCP
guide](../guide/admin-mcp), [ADR 0033](../adr/0033-admin-mcp)). It is at
`https://<--admin-mcp-host>/mcp`, takes an admin token as a bearer token
(`wsm admin-token create`), and uses the same stateless streamable HTTP
transport. A request with an `Origin` header gets 403, one for another host
gets 421, and one without a valid token gets 401. Arguments are strict: an
unknown or missing argument is denied with `denied: ...`.

| Tool | Arguments (required in bold) | Result |
|---|---|---|
| `status` | none | Version, front-door hosts, passkey count, active admin tokens. |
| `projects_list` | none | `projects`. |
| `project_status` | **`project`** | Image, whether it is present, sandboxes against the maximum, repository and deploy key state. |
| `controlrooms_list` | none | `controlrooms`. |
| `controlroom_status` | **`project`** | `controlroom` and `board`. |
| `sandboxes_list` | `project` (omit for all) | `sandboxes`. |
| `project_create` | **`slug`**, `name`, `image`, `containerfile`, `repo`, `branch`, `app_port` | The project. Give exactly one of `image` and `containerfile`; `branch` needs `repo`. |
| `project_image` | **`project`** | A job (see below); its result is the image reference and ID. |
| `project_key` | **`project`** | The public deploy key. |
| `controlroom_create` | **`project`** | The control room. |
| `controlroom_build` | none | A job; its result is the IDs of the built images (`image`, `s3_image`). Approves nothing. |
| `controlroom_images` | **`project`**, **`image`**, **`s3_image`** | The control room with its approved image IDs. |
| `controlroom_start` | **`project`** | A job: copies the approved images to the control room's user, then starts the pod without waiting for the board. |
| `controlroom_stop` | **`project`** | Stops the pod. |
| `controlroom_provision` | **`project`**, `wait_seconds` (0 to 1800) | A job; its result is the company ID. |
| `sandbox_create` | **`project`**, **`sandbox`** | The sandbox. |
| `sandbox_start` | **`project`**, **`sandbox`** | A job; its result confirms the new state. |
| `sandbox_stop` | **`project`**, **`sandbox`** | Confirms the new state. |
| `job_status` | **`job`**, `wait_seconds` (0 to 50) | The job: `job`, `tool`, `state`, `created_at`, `finished_at`, `result` or `error`. With `wait_seconds` it waits until the job is done. |
| `jobs_list` | `limit` (1 to 100, default 20) | `jobs`, newest first, as `job_status` shows them but without `result`. |

A tool that fails returns `error: ...` with the manager's message.

### Jobs

`project_image`, `controlroom_build`, `controlroom_start`,
`controlroom_provision` and `sandbox_start` run as background jobs ([ADR 0033](../adr/0033-admin-mcp),
point 9). They validate their arguments first (an invalid call is `denied:`
and makes no job) and answer at once:

```json
{"job": "job_k3m9x2q7w1ab", "state": "running", "tool": "controlroom_build", "already_running": true, "next": "..."}
```

`already_running` appears when a job of the same tool with the same
arguments was running: that job is returned and nothing new starts. A job
is `running`, `succeeded`, `failed` (`error` is set) or `interrupted` (wsm
stopped while it ran). It runs at most 30 minutes and is kept 7 days after it
ends. An unknown job ID or a `wait_seconds` above 50 is denied.

## Audit

Every request to the MCP server, including denied and malformed ones,
becomes one audit event before the response is sent. The admin MCP does the
same, with the actor `admin-mcp:<token name>`. The end of a job is one more event, with that actor, the tool's name and the detail `job <id>: succeeded: ...` or `job <id>: failed: ...`. Background:
[ADR 0011](../adr/0011-mcp-server) and [ADR 0012](../adr/0012-mcp-in-the-manager).
