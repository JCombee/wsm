# Services

wsm has a fixed catalog of services, called blocks. Every block can run in
several versions side by side; a project picks the versions its agents may
use.

| Block | Kind | Oldest tag | What a sandbox gets |
|---|---|---|---|
| `mariadb` | shared | 10.11 | Its own account and database on a shared instance per version. |
| `redis` | per sandbox | 7.2 | A private Redis inside the sandbox on `127.0.0.1`, without an account. |

## Allow a service

```sh
wsm project block set PROJECT mariadb --tag 11.4 --tag 10.11
wsm project block list PROJECT
wsm project block remove PROJECT mariadb
```

A block with its tags is the ceiling for the project. Blocks are stored in
the manager's database and change only through the CLI or the dashboard,
never from inside a sandbox.

- Tags are `MAJOR.MINOR` or `MAJOR.MINOR.PATCH`, at least the block's
  oldest tag, and at most 8 per block. The first `--tag` is the default
  that `service_enable` uses when the agent gives none.
- The only profile is `dev`, which is also the default.
- `set` pulls the image of every tag. For a shared block it also starts the
  instance and waits until it is ready, so the first `set` can take
  minutes. The ceiling is stored only after that succeeded.
- `set` and `remove` refuse to drop a block or tag that a sandbox of the
  project still uses; delete those sandboxes first.
- `remove` leaves the shared instances running, because other projects
  may use them. `wsm service list` shows them.

## Enable a service

The agent calls the MCP tool `service_enable` with a block and a tag. For
`mariadb`, wsm:

1. creates an account and a database with the sandbox's prefix on the
   instance;
2. opens the nftables rule from that project to the instance;
3. returns the connection details only after the rule is active.

Calling it again with the same tag returns the same details. For `redis`,
asking for another tag replaces the instance, and its data is lost.

## Lifecycle

Shared instances run as rootless Quadlet units of the user `wsm-svc`.
Deleting a sandbox revokes its accounts and drops its databases. The
dashboard can also take a single service away from a sandbox.

Background: [ADR 0013](../adr/0013-shared-services-per-version),
[0014](../adr/0014-service-grants) and [0015](../adr/0015-per-sandbox-services).
