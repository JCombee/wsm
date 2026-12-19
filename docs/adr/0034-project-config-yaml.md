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

### Drift and recreate

13. **What a sandbox is made from is recorded.** Migration 00016 adds `sandboxes.spec_hash`, `spec_parts` (a JSON object with one hash per part: image ID, effective limits, app port, environment without the token, and the rest of the pod and container spec) and `image_id`. They are set when the sandbox is created and when it is recreated. The MCP token and the host port number are not part of it.
14. **Drift** is the difference between the stored parts and the parts of a sandbox made now from the project and the image in the project user's storage. The API gives `drift` and `drift_reasons` (`image`, `limits`, `app_port`, `env`, `spec`). A missing image is drift `image`. A sandbox without a record (from before the migration) shows `unknown`. When Podman cannot be asked for the image, the answer carries no drift information rather than a wrong one. The effective limits of a sandbox never exceed the project's; a sandbox with its own limit above a lowered project limit drifts and gets the minimum when recreated.
15. **Recreate** (`POST .../sandboxes/{s}/recreate`, `wsm sandbox recreate`) stops the pod, removes pod and container (not the volumes), stores the hash of a new MCP token before the new container exists (so the old token stops working at once), hands out or frees a host port when the app port went from 0 to above 0 or back, makes pod and container again and starts the pod if it ran. The seed is not repeated. Grants hang on the sandbox ID, not on the pod, so service access stays. When a step fails the sandbox is `failed` with its volumes and grants intact, and a new recreate continues. The dashboard needs step-up with the scope `recreate:<sandbox id>`. The audit event is `sandbox.recreate`, without tokens. The tenant API has no recreate (a follow-up).

### Overview and the helper call

16. **`GET /v1/overview`** is read-only and covers all projects: image presence, repository and mirror, custody, the control room's units, every sandbox with the pod and container state from Podman and its drift, and the blocks with their instances and users. The calls run in parallel (at most 8 at once, 5 seconds each); a part that fails is `unavailable` with a short reason and the rest of the answer is complete.
17. **`PodInspect`** (`internal/podman`) reads the pod and then each container: answers are limited to 1 MiB, decoded into fixed structs, and every state is checked against an allowlist (anything else is `unknown`). A pod Podman does not have is `ErrNotFound`, shown as `missing`.
18. **`control_room_status`** is a new `wsm-helper` request (invariant 4). It holds only `cr_uid`, checked as for the other control-room calls; the strict decoder refuses any other field. The helper runs `systemctl --user show` as the control room's user for a fixed list of five units (the pod service and the containers postgres, s3, init and paperclip) and four fixed properties, `ActiveState`, `SubState`, `Result` and `ExecMainStartTimestamp`, plus `Id`, which ties each block of the answer to its unit and is checked against the list. The answer is a fixed struct per unit; a state outside its allowlist becomes `unknown`, a value of more than 64 bytes, an unexpected or repeated key or a block for another unit is an error, and the client checks the answer again. The call is read-only, so it does not wait for the helper's lock; only the `wsm` user can make it (`SO_PEERCRED`, as for every call). The output of `systemctl` is capped at 16 KiB by the helper's existing limit.

## Consequences

- One reviewable text for the whole ceiling, usable from the dashboard (Monaco) and the CLI, with a revision that stops lost updates.
- The old routes keep working. They and the document use the same validators, so they cannot drift apart.
- A partial failure leaves the project between two states, but the error says which, and applying again completes it; every step is idempotent.
- Lowering a limit does not touch sandboxes that run: they show drift (see the drift section).
- Recreate stops running processes; the dashboard says so before it asks for the passkey. If the project's image is gone, recreate pulls or builds it first, as a create does.
- The document grows with the ceiling; a new part of the ceiling needs a field here, in `docs/reference/project-config.md` and in the diff.
