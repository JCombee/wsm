# Admin MCP

The admin MCP lets another system read wsm's state and create and start
projects, control rooms and sandboxes. That system can be Claude Code, Codex,
Cursor or an agent of your own. It is for you, the owner. It is a second MCP
server, apart from the one sandboxes use ([agents and MCP](./agents)): no
sandbox and no control room can reach it, and the sandbox MCP has no admin
tools. The decision is in [ADR 0033](../adr/0033-admin-mcp).

## Set it up

1. Choose a host name for it, such as `mcp.example.com`, and point DNS at
   this server. Give it its own name: it may not overlap with the dashboard,
   preview, board or webhook names.
2. Add the flag to `WSM_SERVE_FLAGS` in `/etc/wsm/wsm.env` and restart wsm
   (see [configuration](../reference/config)):

   ```sh
   WSM_SERVE_FLAGS=--dashboard-host dash.example.com ... --admin-mcp-host mcp.example.com
   ```

   wsm listens on `127.0.0.1:8084` (`--admin-mcp-addr`). The address must be
   a loopback address. The admin MCP does not need the dashboard.
3. Put Caddy in front, as in `deploy/Caddyfile.example`:

   ```caddyfile
   mcp.example.com {
   	reverse_proxy 127.0.0.1:8084
   }
   ```

   Caddy passes the `Host` header unchanged, and wsm answers only to the
   exact name you set (anything else gets 421).
4. Make a token, with the CLI on the host:

   ```sh
   wsm admin-token create --name laptop --expires 720h
   ```

   The token (it starts with `wsma_`) is printed once. wsm stores only its
   hash, so a lost token cannot be shown again. `--expires` is optional.
5. Connect the other system. For Claude Code:

   ```sh
   claude mcp add --transport http wsm-admin https://mcp.example.com/mcp \
     --header "Authorization: Bearer $WSM_ADMIN_TOKEN"
   ```

   The endpoint is `/mcp` on the host. Any MCP client that can send a bearer
   header over streamable HTTP works.
6. Run `wsm doctor`. Its `admin-mcp` check tells you when the running wsm does
   not serve it, or when no token is active.

## Manage tokens

```sh
wsm admin-token list
wsm admin-token revoke laptop
```

`list` shows each token's state, expiry and last use, never a value. A revoked
token stops working at once. Tokens are made and revoked with the CLI only:
the dashboard refuses these routes.

## What it can do

| Tool | What it does |
|---|---|
| `status` | wsm's version, front-door hosts and passkey count. |
| `projects_list`, `project_status` | The projects, and one project's image, sandbox count and repository state. |
| `controlrooms_list`, `controlroom_status` | The control rooms, and one control room with the state of its board. |
| `sandboxes_list` | The sandboxes of a project, or of all. |
| `project_create` | A project from a registry image or from the content of a Containerfile, with an optional repository, base branch and app port. |
| `project_image` | Build or pull the project's image (takes minutes; a background job). |
| `project_key` | The project's public deploy key. |
| `controlroom_create`, `controlroom_build`, `controlroom_images` | Create a control room, build the images (takes minutes; a background job), and approve the image IDs for a project. |
| `controlroom_start`, `controlroom_stop`, `controlroom_provision` | Start and stop the pod, and seed the stack's company in Paperclip (`controlroom_start` and `controlroom_provision` are background jobs). |
| `sandbox_create`, `sandbox_start`, `sandbox_stop` | Create, start and stop a sandbox (`sandbox_start` is a background job). |
| `job_status`, `jobs_list` | Follow a background job, and list the recent ones. |

Every tool runs the same code as the CLI, with the same validation and the
same limits, and a sandbox it creates has origin `cli`. The argument names are in
[MCP tools](../reference/mcp#admin-mcp).

## Long tools and jobs

`controlroom_build`, `project_image`, `controlroom_start`,
`controlroom_provision` and `sandbox_start` can take minutes, longer than many MCP clients wait. They
check their arguments at once and then answer with a job:

```json
{"job": "job_k3m9x2q7w1ab", "state": "running", "tool": "controlroom_build", "next": "..."}
```

The work goes on in wsm, also when the client gives up. To follow a build:

1. Call `controlroom_build`. Note the `job` ID. A second call while the build
   runs returns the same job (`"already_running": true`) and starts nothing.
2. Call `job_status` with `job` and `wait_seconds` (0 to 50). It returns when
   the job is done or the time is up, so call it again while `state` is
   `running`.
3. When `state` is `succeeded`, `result` holds what the tool would have
   returned: for a build, `image` and `s3_image`. Give them to
   `controlroom_images`. When it is `failed`, `error` says why.

`jobs_list` shows the recent jobs (default 20, at most 100) without their
results. A job is stored in wsm's database, so a result stays after a client
time-out. A job that was still running when wsm stopped becomes
`interrupted`: start the tool again. Finished jobs are deleted after 7 days.
A job runs at most 30 minutes. Every admin token sees every job, and there is
no tool to cancel one.

## What it cannot do

These are not tools, and no argument or token changes that:

- delete a project, control room or sandbox;
- git custody, and approving or rejecting a push request;
- blocks, env-deny and egress rules, and the other parts of the ceiling;
- enrolling a passkey, reading the audit log, managing admin tokens;
- the terminal and the files of a sandbox.

Do those in the dashboard (with a passkey) or with the CLI.

## Security

- A token is a bearer token: whoever holds it can do everything above. Give
  each system its own token, with an expiry, and revoke it when you stop
  using it.
- A request with an `Origin` header is refused (403), because MCP clients are
  not browsers. This keeps web pages out.
- Every request, denied ones too, is written to the audit log before the
  response, as `admin-mcp:<token name>`, or `admin-mcp:-` without a valid
  token. Tokens never reach the log.
- A call takes effect at once. There is no approval step.
- The start of a job is the audit event of the request (detail `job <id>`); its end is an event of its own, with the same actor.
