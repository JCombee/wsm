# Agents and MCP

Every sandbox gets a connection to wsm's MCP server. The agent uses it to
learn about its sandbox and to enable services.

## Environment

The workspace container has these variables:

| Variable | Content |
|---|---|
| `WSM_MCP_URL` | The sandbox's MCP endpoint, `http://10.255.0.1:7443/mcp/<sandbox-id>`. |
| `WSM_MCP_TOKEN` | The sandbox's bearer token. It lives as long as the sandbox. |
| `WSM_PROJECT`, `WSM_SANDBOX` | The project and sandbox slugs. |
| `WSM_BRANCH` | The sandbox's branch, `agent/<sandbox>`, when the project has a repository. |
| `WSM_PREVIEW_URL` | The preview URL, when the project has an app port. |

## Configure the client

Point your agent at `WSM_MCP_URL` with an `Authorization: Bearer` header
from `WSM_MCP_TOKEN`. Make the client configuration **refer to the
variables** instead of copying the token into a file: sandboxes of one
project share `/home/agent`.

For example, with Claude Code:

```sh
claude mcp add --transport http wsm "$WSM_MCP_URL" \
  --header "Authorization: Bearer $WSM_MCP_TOKEN"
```

The available tools are listed in the [MCP reference](../reference/mcp).

## What the agent cannot do

- The token decides which sandbox a call is for. No tool takes a project or
  sandbox ID, and there are no admin tools.
- It can enable only the services and versions in the project's blocks.
- Every call, including denied ones, is in the audit log. Check the chain
  with `sudo -u wsm wsm audit verify`.
