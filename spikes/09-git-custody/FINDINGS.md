# Spike 09 (S5): git custody — findings

**Status: passed on the VM (28 November 2026): 15 of 15 criteria PASS, go for P5.** See "Results (VM)" for the run and the two runner bugs it took.

- The findings below came first from local tests with real git 2.43 and OpenSSH 9.6; the VM run (git 2.53 on the host, 2.47 in the control room) confirms them.

## What is built

### `custody/`

Go, standard library only. It stands in for the custody in the wsm core.

- **One state directory per project** (0700), holding:
  - a bare mirror of the remote (only `refs/heads/*` and `refs/tags/*`);
  - a deploy key and a signing key: ed25519, each a 0600 seed;
  - one JSON file per push request.
- **git on the mirror** always runs with:
  - a complete environment, with no system or user config;
  - hooks, fsmonitor and auto-maintenance off;
  - `GIT_ALLOW_PROTOCOL=ssh`;
  - a 10-minute timeout;
  - at most 4 KiB of sanitized stderr in an error.
- **The code bundle for a control room:** `CodeBundle(project, branch)` updates the mirror and streams `git bundle create - refs/heads/<branch>`.
- **A push request**, `PushRequest(identity, branch, repo)`, runs synchronously:
  1. **Exec.** It updates the mirror, then runs `git -C /workspace/<repo> bundle create - refs/heads/<branch>` in the sandbox. The argv is fixed and the exec runs as 1000:1000 through the project's Podman socket. The stream is cut at 8 MiB.
  2. **Intake.** The bundle header is parsed strictly:
     - v2 only;
     - exactly one ref, `refs/heads/<branch>`;
     - no NUL or CR;
     - every prerequisite must exist in the mirror.

     The pack then goes through `git index-pack --stdin --strict --fix-thin`, in a temporary object directory with the mirror as alternate. Only when every object passes do the packs move into the mirror, under `refs/wsm/quarantine/<request>`.
  3. **Re-signing.** Each commit of the agent that is not on the remote's branches or tags is parsed strictly and rewritten:
     - `mergetag`, unknown headers and NUL are refused;
     - the committer becomes the owner;
     - the author and both dates stay;
     - parents are mapped to their re-signed versions;
     - the commit is signed with SSHSIG (namespace `git`, sha512).

     It is written with `git hash-object -w`, and its object ID is checked against Go's own computation.
  4. **Policy.** The requirements' sensitive files plus `.gitmodules` and gitlinks, checked per commit and per parent (`diff-tree -m`).
     - A pattern without a slash matches a file name at any depth.
     - Only commits whose re-signed version is not upstream yet count.
  5. **The outcome.**
     - Sensitive changes wait in `review`.
     - Otherwise wsm runs `git push --force-with-lease=refs/heads/agent/<slug>:<what the mirror saw> -- <url> <signed>:refs/heads/agent/<slug>`, and only to that ref.
     - With no new commits, the result is `up_to_date`.
- **Review:** `Approve` (only the latest request in `review`) and `RequestChanges` (a sanitized comment that `push_status` shows). A newer request supersedes an older one in review.
- **`MCP`:** a minimal stateless MCP server (JSON-RPC over HTTP) with `push_request {branch, repo?}` and `push_status {request?}`.
  - **Identity:** the bearer must look like a wsm MCP token (43 base64url characters). Its sha256 is looked up in wsm's `sandboxes.mcp_token_hash` (ADR 0012), read-only through the `sqlite3` CLI. No tool takes a project or sandbox.
  - **Parsing:** exactly one JSON-RPC object per body. A batch, trailing data or an unknown member gets 400; so does an unknown tool argument.
  - **Audit:** every HTTP request, a 401 included, becomes one line before the answer.
- **The audit:** JSON lines in a SHA-256 hash chain: MCP requests, push outcomes, admin actions and code bundles. No token, no key material, and only validated argument values.
- **`CodeHandler` and `AdminHandler`:** Unix sockets with `SO_PEERCRED`.
  - Code: only the tenant API's UID, with exactly `project` and `branch`.
  - Admin: root only. It offers `approve`, `changes`, `keys` and `update`, standing in for the dashboard with step-up.

### `cmd/custodyd`

- **`serve`:**
  - MCP on one IPv4 address, never a wildcard; on the VM that is `10.255.0.1:7444`;
  - the code socket (0666, in a 0750 directory of the tenant user's group) and the admin socket (0600);
  - systemd hardening, as the user `wsm`.
- **The other subcommands:** `keys`, `update`, `admin` and `audit-verify`.

### The tenant API (spike 06)

- **The route:** `GET /v1/tenant/code/bundle?branch=` gets the project from the peer check. It forwards to the code socket and streams the bundle back, capped at 512 MiB.
- **The audit:** `allow`, then `end` with the byte count.
- **Off by default.** It is on only when `code_socket` is set; spike 07's runner sets it from `S07_CODE_SOCKET`.

### `vm/`

- **`run.sh`:** setup on top of spike 07, the core checks in two wsm sandboxes, the control-room checks, the audit and collect.
- **`sb.sh`:** the steps inside a sandbox, run as the agent.
- **`mcp.mjs`:** the MCP client. The token comes only from the environment.
- **`scenario.sh`:** `.s05/run.sh` for the Paperclip run.
- **`cr-fetch.mjs` and `cr-run.sh`:** the control room's side.

### Local tests

| Package | Tests | What they cover |
| --- | --- | --- |
| `custody` | 18 | Parsers; the real pipeline against a `file://` remote; MCP over HTTP; the code socket with real `SO_PEERCRED` |
| tenant API (spike 06) | 1 more, plus 3 table rows | The new route |

Two of these tests need Unix sockets, which the local sandbox forbids. They skip there and passed outside it.

## Findings so far

### `git fetch` from a bundle runs no fsck, so intake uses `index-pack --strict`

- **Measured with git 2.43:** with `transfer.fsckObjects=true` or `fetch.fsckObjects=true`, `git fetch <bundle>` and `git bundle unbundle` still accepted a tree with a `.git` entry. git's fsck forbids that entry: it is the classic route to code execution on checkout.
- **`git index-pack --stdin --strict`** refused it (`hasDotgit: contains '.git'`).
- **The bundle transport counts as `file`** under `GIT_ALLOW_PROTOCOL`, so a mirror locked to `ssh` cannot fetch a bundle anyway.
- **A failed `index-pack` leaves `tmp_pack_*`** in its object directory. A temporary object directory per request keeps that out of the mirror.
- **Open:** whether newer git (Ubuntu 26.04's) does run fsck on a bundle fetch. The VM run records it (`git-fetch-fsck`).
- **For wsm:** wsm's seeding (ADR 0010) runs `git clone` from a bundle *inside* the sandbox, where it does not matter. Any place where wsm or the control room takes in a bundle that an agent made must not trust fetch-time fsck.
  - **The control room:** Paperclip imports `git-delta.bundle` after every run (S1), so the agent's objects arrive there unchecked. Whether Paperclip's git runs fsck is open; the VM run samples its argv (`CR-GIT-ARGV`).

### Re-signing can be deterministic, so pushes stay fast-forwards

- ed25519 signatures are deterministic, and SSHSIG has no timestamp or nonce. If re-signing keeps the agent's committer date, the same agent commit always becomes the same signed commit.
- **Measured:**
  - a second request for the same work gives `up_to_date`;
  - after one more commit, the earlier signed commit is the parent, a plain fast-forward;
  - no table of agent commits mapped to signed commits is needed.
- **The signature verifies** with `git verify-commit` and `git log --format=%G?` (`G`), with an `allowed_signers` file for the owner's address, and with `ssh-keygen -Y verify`. A changed message or another namespace fails.
- **The committer becomes the owner; the author stays the agent.**
  - GitHub shows "Verified" only when the committer's e-mail address is a verified address of the account that holds the signing key.
  - So P5 needs the owner's GitHub address as the committer address, and the custody's public key registered as a signing key on that account.
  - That is an owner step, and it is untested here (no account).
- **Re-signing changes object IDs.** Commits on the remote never equal the sandbox's. That is how the requirements put it ("de hashes veranderen pas dan").

### The policy runs on new work only

- Re-signing first and then asking `rev-list <signed> --not --branches --tags` gives exactly the commits the remote does not have yet. An approved sensitive commit therefore does not come back for review on every later push.
- Merges are compared with every parent (`-m`). An upstream change that a merge brings in can make a push sensitive. That fails safe.

### What the agent cannot do

- **Choose the target.** It is always `agent/<its sandbox>`. Base branches are never pushed.
- **Address another sandbox's request.** It is as unknown as a random ID.
- **Choose a path outside `/workspace`.** The `repo` segments start with a letter, digit or underscore, so `.` and `..` cannot occur.
- **Hand in a bundle with another ref, a tag, `HEAD`, two refs, a v3 header, a missing prerequisite, a `.git` tree, a commit with an unknown header or more than the size limit.** Each is refused, and the remote stays as it was.
- **Bad arguments never reach the sandbox:** no exec, no request, no push event.

## For P5

1. **Put the custody in the wsm core.**
   - Keep one mirror per project, shared with seeding (`internal/gitmgr`). The custody adds `refs/wsm/quarantine/*` and `refs/wsm/signed/*`, which `fetch --prune` of heads and tags leaves alone.
   - Seal both keys at rest (ADR 0009).
   - The MCP tools join `sandbox_info` in `internal/mcp`; the token lookup is the manager's own.
2. **Intake through `index-pack --strict` in quarantine, never `git fetch <bundle>`.** Decide the limits per project. The spike uses 8 MiB per bundle and 1000 new commits.
3. **Thin bundles.** wsm knows the mirror's tips and can pass them as `^<sha>` in the exec argv (its own values). Intake already accepts prerequisites that the mirror has. That keeps big repositories cheap.
4. **The mini-MR and step-up** in the dashboard replace the admin socket.
   - `review` holds `refs/wsm/signed/<id>`.
   - `approve` pushes exactly that object, after step-up.
   - `request changes` reaches the agent through `push_status`.
5. **Naming under Paperclip (owner decision).** A Paperclip run gets a fresh lease sandbox (`t…`), so `agent/<sandbox>` changes per run and one issue scatters over several branches. Options:
   - `agent/<issue>`, mapped by the plugin;
   - a stable sandbox per agent;
   - accepting it.
6. **Clean up `refs/wsm/quarantine/*`** of refused and old requests, so a gc can drop their objects.
7. **Register the custody's signing key with the forge**, and use the owner's forge address as the committer (see above).
8. **The control room imports agent bundles too** (`git-delta.bundle`). Check how Paperclip does that (fsck, hooks) before P3 relies on it.

## Results (VM)

Run `spikes/runs/20261128T1328Z-047855a-tov-d24bc145` (fresh `ubuntu-26.04-public` VM, Ubuntu 26.04.1, kernel 7.0.0-43, Podman 5.7.0): **15 of 15 PASS.**

- **Push requests** work end to end through the MCP with each sandbox's own token: `pushed`, `up_to_date`, a forced rewrite on `agent/<sandbox>` only, `review` for `.github/workflows/ci.yml` with `changes_requested` and then an approval, and `main` never changes. Re-signed commits verify as `G` with the agent as author and the owner as committer; re-signing is deterministic (`PUSH-FF`). A push request takes 0.4 to 2 s.
- **Hostile input** is refused: a tree with `.git`, a commit with an odd header and a bundle over 8 MiB, and five bad arguments before any exec. No quarantine ref is left for the `.git` tree (`PUSH-HOSTILE`). Sandbox B gets the same answer for A's request as for a random ID (`PUSH-CROSS`).
- **No credentials** in a sandbox or in the control room: no key files, no env, no credential helper (`NO-CREDS-*`).
- **The control room** fetches the code bundle over its tenant socket (extra parameters and a bad branch get 400), and a Paperclip run on that origin pushes through the MCP (`CR-BUNDLE`, `CR-RUN`).
- **Audit:** the chain is intact; 29 MCP lines for 29 client requests, 401s included; no token or key material (`AUDIT`).
- **Open question answered:** git 2.53 (Ubuntu 26.04) *does* run fsck on `git fetch <bundle>` with `transfer.fsckObjects`; it refused a `.git` tree (`git-fetch-fsck`). The intake keeps `index-pack --strict` in a temporary object directory anyway: it does not depend on the git version.
- **The control room's git** is 2.47.3; its argv sampler saw one distinct git command and no `-c` options during the run (`cr-git-argv`). Whether Paperclip runs fsck on `git-delta.bundle` remains open for P5.

What the run took (all runner bugs, no custody change):
- The seed push ran as `s09git` from `/root/s09` (0700), so the test remote stayed empty, and `SETUP-REMOTE` passed on two empty values. The seed now lives in `s09git`'s home, and an empty main fails (`171ed8a`).
- Paperclip ran the agent three times, because the issue is never set to `done` (an S1 trap), and each run pushed once. The audit check counted only the first run's calls and expected two lines fewer than custodyd had rightly written. It now sums one count per run log (`fa5ba24`, `047855a`). The final `AUDIT` was measured on the same VM with the corrected count, by rerunning only `audit` and `collect`.
- For P5: close the issue at the end of a run, or the agent keeps waking and pushing.
