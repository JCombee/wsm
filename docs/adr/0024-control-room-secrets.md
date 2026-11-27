# 0024: Control room secrets and the value filter

## Status

Accepted on 27 November 2026, as part of milestone P2a of the Paperclip plan, under the owner's approval of 24 November 2026 ("akkoord op alles"). The checks on a VM are part of P2b.

## Context

- A control room's pod needs six secrets of its own (ADR 0023):
  - the PostgreSQL password, and with it the database URL;
  - Paperclip's master key;
  - the object store's root key and secret;
  - the tenant token, which lets wsm act as the Cloud operator;
  - the auth secret, which signs Paperclip's sessions.
- Spike S2 found that Paperclip passes its whole process environment into some sandbox execs: two `sh -c` per run, right before the agent CLI starts, and a new agent's hello probe. That includes these secrets (gap 2). In S2 the tenant API stripped them by name (`env_deny`), and P1 ships those names in the default list (ADR 0020).
- Names are not enough on their own. Paperclip might pass the same value under another name, or inside a longer value such as a URL.
- The manager already seals deploy keys and service passwords at rest with `internal/secret` (ADR 0009).

## Decision

### 1. wsm makes the secrets

- **When:** when it creates a control room (`internal/controlroom.NewSecrets`), from crypto/rand. A new control room of the project gets new secrets.
- **Formats:**

  | Secret | Format |
  | --- | --- |
  | Database password | 32 lowercase hex characters (16 bytes) |
  | Master key | padded base64 of 32 bytes |
  | Object store key ID | `WSM` and 18 uppercase hex characters |
  | Object store secret | 40 hex characters (20 bytes) |
  | Tenant token, auth secret | 64 hex characters (32 bytes) each |

  None needs escaping in a URL or an environment file. `Validate` checks every format and that no two are the same.
- **Storage:** the secrets are sealed with the manager's key in `control_rooms.secrets_enc` (migration 00012).
  - The additional data is `controlroom:<project-id>`. The prefix keeps them apart from the project's deploy key, which is sealed with the bare project ID.
  - They are made once: the store refuses to overwrite them.
  - A manager without a key makes none, and the pod cannot start without them.

### 2. The pod gets them only as Podman secrets

- **Delivery:** wsm-helper creates seven Podman secrets in the control room user's store: one per secret, plus `wsm-cr-database-url`. It uses `podman secret create --replace <name> -` with the value on stdin, inside the user's own user manager (ADR 0023 decision 5).
- **Use:** the units refer to them as `Secret=<name>,type=env,target=<VAR>`.
- **Never:** a secret is never in a unit, in argv, or in a file that wsm writes. Podman keeps the values in the user's home, readable only by that user.
- **Deviation from S2:** S2 used env files owned by the control room's user. Podman secrets are what `wsm-svc` already uses (ADR 0013), and they need no extra directory.

### 3. The tenant API filters on value

Before anything else sees an exec spec, the audit included, the tenant API takes the control room's secret values (`Backend.SecretValues`) and does three things:
- **Drops:** any environment variable whose value contains one of them, also as part of a longer value, such as a database URL under another name. The audit lists the dropped names in `env_dropped` with the `env_deny` names, never a value.
- **Refuses:** an exec whose argv, workdir or an environment *name* contains one, with 403. Stripping it would change the command. The audit event of such a refusal holds only counts, because argv[0] or a name may itself be the secret.
- **Fails closed:** if the secrets cannot be read or opened, the exec gets 502. A control room without secrets yet (a P1 row) has nothing to filter.

`env_deny` stays: it also covers names whose values wsm does not know, such as `GH_TOKEN`.

## Consequences

- **Gap 2 closes twice:** by name (P1) and by value (this ADR).
- **What the filter is not:** a guard against a compromised control room. One that wants to leak a secret can encode it first. The filter catches the accidental leaks S2 measured. The board, the tenant API's ceiling and the egress rules (ADR 0025) bound the rest.
- **What it does not see:** stdin data and file transfers are not filtered.
- **Cost:** each exec reads and opens the sealed secrets once, a small SQLite read and one AES-GCM open.
- **No rotation yet.** New secrets would mean new Podman secrets, a pod restart, and for the master key the loss of what Paperclip encrypted with it. That waits until someone needs it.
