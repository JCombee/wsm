# 0034: A project's ceiling as one YAML document

## Status

Accepted (19 December 2026).

## Context

A project's ceiling was spread over several routes: `POST /v1/projects` set the image, limits, app port and repository once and for good, `PATCH` changed only `max_sandboxes`, and blocks, custody and the control room each had their own `PUT`. The owner could not review or change a whole project in one place, and image, limits and the app port could not be changed at all. Changes must also reach sandboxes that already exist.

## Decision

### The document

1. **One strict YAML document** (`internal/projectconfig`) holds the whole ceiling: project fields, services, custody and the control room's `env_deny` and egress. It is not in the document: the slug, the Linux user and UID, the deploy key, the signing key, the control room's approved images (CLAUDE.md invariant 16) and any status.
2. **Strict reading.** `go.yaml.in/yaml/v3` with `KnownFields(true)`, and on top of that: at most 256 KiB, exactly one YAML document, no anchors, aliases or explicit tags except the plain scalar ones, and no duplicate keys. Every error names the field path (`limits.memory: must be at least 64Mi`). The decoder's own errors only carry line numbers, so a walk over the node tree maps lines to paths.
3. **Canonical form.** `get` returns the document with defaults filled in, limits in their shortest form (`2`, `1500m`, `4Gi`) and lists sorted where order has no meaning. The **revision** is the SHA-256 of that form.
4. **Absent means untouched** for `services`, `custody`, `control_room` and its lists, and `custody.sensitive`: a document that leaves them out does not remove them. `services: []` removes every block. Custody cannot be removed: its signing key is never replaced or dropped. `repo` is the exception: leaving it out means the project has no repository.

### Applying

5. **`PUT /v1/projects/{p}/config`** carries the YAML and an `If-Match: <revision>`; another current revision gives 409, so two editors cannot overwrite each other. `GET` returns the YAML with `X-Config-Revision`. `?dry_run=1` returns the changes per field and changes nothing.
6. **Validate everything first**, with the validators the old routes use (image, limits, repository URL and branch, custody owner and patterns, block ceilings, env names, egress including wsm0), before anything changes. The one check that cannot run first is whether a ceiling still covers the grants that exist: the broker makes it per block.
7. **Fixed order of application:** the project's columns in one database transaction, then services, then custody, then the control room's `env_deny`, then its egress. A later step that fails reports which parts were applied; applying again finishes the job, because applying is idempotent: an equal document changes nothing ("no changes").
8. **Repository rule.** The repository URL and base branch change, appear or disappear only when the project has 0 sandboxes and 0 open push requests (state `running` or `review`); the error names both numbers. A new URL removes the old mirror and its known_hosts, and wsm makes a new one when it is needed. A project without a deploy key gets one when it first gets a repository; an existing key stays when the URL changes. Removing the repository also removes the deploy key (the table requires both together); custody stays in the database but does nothing without a repository.
9. **Step-up from the dashboard.** The scope is `config:<project id>:<SHA-256 of the exact body>`, as for custody (ADR 0030). The CLI needs none (ADR 0005). Without a checker the dashboard refuses.
10. **Audit.** A successful apply (not a dry run) writes one event `project.config.apply`, actor `cli` or `dashboard`, with the old and new revision and the changed field paths. It never holds a value: the Containerfile and the e-mail address do not belong in the log.
11. **No build.** Changing the image or the Containerfile starts no build or pull; the overview shows that the image is missing, and `wsm project image` stays the action.
12. **CLI:** `wsm project config get <project>` and `wsm project config apply <project> -f <file|-> [--dry-run] [--revision R]`. Without `--revision` the CLI reads the current one itself: the CLI is the owner.

## Consequences

- One reviewable text for the whole ceiling, usable from the dashboard (Monaco) and the CLI, with a revision that stops lost updates.
- The old routes keep working. They and the document use the same validators, so they cannot drift apart.
- A partial failure leaves the project between two states, but the error says which, and applying again completes it; every step is idempotent.
- Lowering a limit does not touch sandboxes that run: they show drift (see the drift section).
- The document grows with the ceiling; a new part of the ceiling needs a field here, in `docs/reference/project-config.md` and in the diff.
