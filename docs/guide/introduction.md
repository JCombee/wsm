# Introduction

wsm is a self-hosted manager for development sandboxes that AI coding agents
work in. You give it a project (a workspace image and, optionally, a git
repository). It then starts as many isolated sandboxes for that project as
you need. The agent in a sandbox can change code and run the app, and it can
ask for services such as a database. It cannot reach the host, other
projects or anything you did not allow.

::: warning Work in progress
wsm is in its first phase. The parts below work, but interfaces can still
change. Do not run it on a machine that holds data you cannot lose.
:::

## Concepts

**Project**
: A Linux user (`wsm-p-…`) with its own rootless Podman, a workspace image,
  resource limits and an optional repository. The project's *blocks* say
  which services and versions its sandboxes may use.

**Sandbox**
: A Podman pod for one piece of work, called `<project>/<sandbox>`. It holds
  the workspace container, which runs as user 1000; `wsm shell` and the
  dashboard terminal attach to a tmux session in it. Its code lives in
  `/workspace`. When the project has a repository, that is a clone on the
  branch `agent/<sandbox>`; otherwise it starts empty.

**Block**
: A service from wsm's fixed catalog (`mariadb`, `redis`), with the tags
  (versions) and the profile a project allows. Blocks are the ceiling. An
  agent can enable less than that, never more.

**MCP server**
: Built into the manager. Each sandbox gets its own bearer token, and the
  token alone decides which sandbox a call is for.

## Components

| Binary | Runs as | Role |
|---|---|---|
| `wsm` | user `wsm` | The manager (`wsm serve`): API, MCP server, dashboard and preview proxy. The same binary is the CLI. |
| `wsm-helper` | root | Creates project users and loads nftables rules. It takes only validated IDs and typed rules, and talks only to `wsm`. |
| `wsm-fs` | in the sandbox | A read-only helper at `/opt/wsm/bin` that the dashboard uses to read and write files. |

## Where next

- [Install](./install) wsm on a host.
- [Create your first project](./first-project) and a sandbox.
- Read the [security model](../security) to see what a sandbox can and cannot do.
