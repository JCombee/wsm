# First project

## 1. Create the project

A project needs a slug and a workspace image: either an image from a public
registry (`--image`) or a local Containerfile that wsm builds
(`--containerfile`). See [workspace images](./images) for what an image
must contain.

```sh
wsm project create --slug shop \
  --containerfile examples/node/Containerfile \
  --repo git@github.com:acme/shop.git --branch main \
  --cpus 2 --memory 4g --app-port 3000
```

wsm creates a Linux user for the project and, with `--repo`, an SSH deploy
key for the repository. It does not get the image yet: the first
`wsm sandbox create` builds or pulls it, so that step can take a while.

Without `--cpus`, `--memory` and `--pids` a sandbox gets 2 CPUs, 2 GiB of
memory and 1024 processes. You change these settings, the image source, the
app port and the repository later with `wsm project config` or in the
dashboard: see the [project config reference](../reference/project-config).

## 2. Add the deploy key

```sh
wsm project key shop
```

prints the public key. Add it to the repository as a deploy key before the
first sandbox starts: **read-only** is enough to seed sandboxes, but give it
**write access** if agents will push through
[push requests](./paperclip#_7-push-requests).

## 3. Allow services (optional)

```sh
wsm project block set shop mariadb --tag 11.4
wsm project block set shop redis --tag 7.4
wsm service list
```

Agents in this project's sandboxes can now enable those versions. For
`mariadb`, `block set` first pulls the image and starts the shared instance
for each tag, and waits until it is ready, so it can take minutes the first
time. `wsm service list` then shows the running instance. See
[services](./services) for the catalog.

## 4. Start a sandbox

```sh
wsm sandbox create shop/login-fix
wsm sandbox start shop/login-fix
```

`create` builds or pulls the project's image if it is not there yet and
creates the pod. With a repository, the first start updates wsm's mirror
and seeds `/workspace` from a git bundle, on a new branch `agent/login-fix`.
Without a repository, `/workspace` starts empty.

## 5. Work in it

```sh
wsm shell shop/login-fix
```

attaches your terminal to the sandbox's tmux session. Start your coding
agent there and point it at the MCP server; see [agents and MCP](./agents).

## 6. Clean up

```sh
wsm sandbox stop shop/login-fix
wsm sandbox delete shop/login-fix
```

Deleting a sandbox also revokes its service accounts and drops its databases.
