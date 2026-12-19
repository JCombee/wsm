# Paperclip

[Paperclip](https://github.com/paperclipai/paperclip) is the control plane
on top of wsm: a board where you give agents work. Each project gets one
**control room**: a pod with its own Paperclip, under its own Linux user.
The control room runs no project code. Every agent run lands in a fresh wsm
sandbox, which Paperclip drives through wsm's tenant API
([ADR 0020](../adr/0020-tenant-api), [0023](../adr/0023-control-room-pod)).

This page goes from an installed host to a first agent run. It assumes:

- the [installation](./install) is done and `wsm doctor` shows no `FAIL`;
- [domains and TLS](./domains-and-tls) are set up with `--board-domain` and
  `--hook-domain`, and a passkey is enrolled;
- the project has a git repository on a forge (GitHub, GitLab, Gitea and
  the like) that you administer.

Steps marked **by hand** happen outside wsm; `wsm doctor` cannot check
them.

## 1. Create the project

```sh
wsm project create --slug shop \
  --containerfile examples/node/Containerfile \
  --repo git@github.com:acme/shop.git --branch main
wsm project image shop
```

`--repo` is set at creation only; without it Paperclip gets no origin and
agents cannot push. `wsm project image` builds the agent image now, so the
first run does not wait for it. The image must contain the agent's CLI (for
Claude, `claude`); see [workspace images](./images).

`wsm project set shop --max-sandboxes N` caps how many sandboxes the control
room may make (all of the project's sandboxes count).

## 2. Deploy key, with write access

```sh
wsm project key shop
```

prints the public deploy key. **By hand:** add it to the repository as a
deploy key **with write access**. wsm pushes the agents' work to
`agent/<sandbox>` branches with it; it never pushes the base branch.

## 3. Git custody

```sh
wsm project custody shop --name "Your Name" --email you@example.com
```

wsm takes agents' commits out of the sandbox as a git bundle, checks them,
and re-signs them with a key that only wsm holds
([ADR 0029](../adr/0029-push-requests)). The command prints that signing
key. **By hand:** add it to your forge account as an SSH **signing** key, for
the email address you gave, so the commits show as verified.

`wsm project custody shop` shows the settings. `--sensitive PATTERN` sets
which paths need your review before a push (default: CI, build and
container files, submodules); `--default-sensitive` goes back to the
default list.

## 4. The control room

```sh
wsm controlroom create shop
wsm controlroom build            # minutes; prints two image IDs
wsm controlroom images shop IMAGE_ID S3_IMAGE_ID
wsm controlroom start shop       # the first start takes minutes
wsm controlroom board shop       # repeat until: ... ok
wsm controlroom provision shop   # seeds the company and you as owner
wsm controlroom show shop
```

- `build` builds the control-room image (Paperclip with wsm's provider
  plugin, pinned to a digest) and pulls the object store image, as user
  `wsm-build`. `images` approves exactly those IDs for this project: the
  Paperclip version is part of the ceiling ([ADR 0023](../adr/0023-control-room-pod)).
- `provision` waits up to 10 minutes for the board (`--wait`).
- `show` prints the board URL, `https://shop.example-board.net`, and the
  webhook URL.

The control room has no network by default
([ADR 0025](../adr/0025-control-room-egress)): agents run in sandboxes,
which reach the internet. Open it only for what Paperclip itself must call,
with `wsm controlroom egress shop CIDR:PORT... [--dns]`.
`wsm controlroom env-deny` lists environment names that never reach a
sandbox ([ADR 0024](../adr/0024-control-room-secrets)).

Check it all:

```sh
wsm doctor --project shop
```

## 5. Open the board

Open `https://shop.example-board.net`. The front door sends you through the
dashboard's passkey login once, then shows Paperclip, logged in as the
owner ([ADR 0028](../adr/0028-front-door)). There is no separate Paperclip
password.

## 6. Set up Paperclip

**By hand, in the board:**

1. **An AI connection.** Add your model provider's key under Paperclip's
   secrets and AI connections. Paperclip hands it to the agent's run in the
   sandbox; wsm stores no AI keys.
2. **The workspace.** Point the project's workspace (repository) at
   `file:///paperclip/wsm/origin.git`. That is a read-only copy of your
   repository that wsm keeps up to date in the control room; the control
   room has no git credentials of its own (invariant 15).
3. **The environment.** The `wsm` environment is already there, managed
   by wsm: every run goes to a wsm sandbox, and a board user cannot switch
   that off.
4. **An agent.** Create one with a local adapter, for example
   `claude_local`, in the `wsm` environment. Give it an issue.

The run starts a sandbox (`wsm sandbox list shop` shows it with origin
`tenant`), runs the agent there and ends it afterwards.

**The Paperclip Runner.** The onboarding's "OpenAI API key" makes an agent
with the Paperclip Runner and Codex. That works in a wsm sandbox: Paperclip
reaches the Runner through a TLS listener on the control room's own loopback
and wsm's tenant API, so the sandbox needs no path to the control room
([ADR 0035](../adr/0035-paperclip-runner-ingress)). The project's image must
be glibc-based and contain Codex (`@openai/codex` 0.160.0, Node 24.11 or
newer); Paperclip stages the Runner itself. Only the provider `codex` has
been tried.

## 7. Push requests

An agent in a sandbox asks wsm to push with the MCP tool `push_request`
(see [MCP tools](../reference/mcp)). wsm takes the commits as a bundle,
re-signs them and pushes them to `agent/<sandbox>`. Commits that touch a
sensitive path wait for you:

```sh
wsm push list shop
wsm push diff shop REQUEST_ID
wsm push approve shop REQUEST_ID
wsm push changes shop REQUEST_ID --comment "Keep the CI file as it was"
```

The dashboard shows the same as a small merge request under
**Projects → Push requests**. Approving there asks for your passkey again
(step-up, [ADR 0030](../adr/0030-step-up)). The agent follows the request
with `push_status`, and sees your comment.

Open the merge request on the forge from the `agent/<sandbox>` branch, as
usual.

## 8. Untrusted input: `low_trust_review`

Give an agent Paperclip's `low_trust_review` trust preset when it handles
input from people you do not trust, such as public issues. Paperclip then
runs it in an isolated workspace, inside a boundary of projects or issues
you choose, and refuses inline secrets in its settings. wsm turns on the
feature it needs; the boundary is set on the agent
([ADR 0031](../adr/0031-low-trust-mcp-gateway-audit-summary)). Every wsm
sandbox is already fresh and hardened, low-trust or not.

## What does not work

- **Paperclip's MCP gateway.** Tools that Paperclip offers through its own
  MCP gateway (project tools, integrations such as Linear) are not
  reachable from a wsm sandbox: the only path from a sandbox to the control
  room carries no MCP. Agents keep wsm's MCP for services and pushes
  ([ADR 0031](../adr/0031-low-trust-mcp-gateway-audit-summary)).
- **Runtime services and workspace commands** that Paperclip would run in
  the control room are refused there (invariant 12,
  [ADR 0026](../adr/0026-no-workspace-commands-in-the-control-room)).

## Audit

Paperclip's run, approval, issue and agent events land in wsm's audit log
as `paperclip.*` events, with IDs only. Check the chain with
`sudo -u wsm wsm audit verify`.
