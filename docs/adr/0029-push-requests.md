# 0029: Git custody and push requests

## Status

Accepted (P5a, 2 December 2026). Step-up for approvals in the dashboard followed in P5b (ADR 0030); so did the provider plugin's side (item 7).

## Context

Under Paperclip, agents work in sandboxes on code that arrives as bundles (ADR 0010, plan-paperclip §6.4). Code must reach the remote only through wsm: git credentials and signing keys never enter a sandbox or a control room (CLAUDE.md invariant 15), and wsm never runs git in a directory an agent controls (invariant 3). The requirements ask for "git via de manager: review + push aanvragen", with re-signing by the owner and review of sensitive files.

Spike 09 (S5, `spikes/09-git-custody/FINDINGS.md`, 15 of 15 on the VM) built and measured the design:
- `git fetch` from a bundle ran no fsck in git 2.43, even with `transfer.fsckObjects`; git 2.53 does. `git index-pack --stdin --strict` refuses a `.git` tree in both.
- ed25519 SSHSIG signatures are deterministic, so re-signing that keeps the agent's committer date maps the same agent commit to the same signed commit, and later pushes are fast-forwards.
- GitHub shows "Verified" only when the committer's e-mail address is a verified address of the account that holds the signing key.

## Decision

1. **One mirror per project, shared.** Seeding (ADR 0010), code bundles for the control room and push requests all use the project's mirror in `gitmgr`. A per-project lock serializes them; a push request holds it from mirror update to push. Every git command on a mirror runs with hooks, fsmonitor, gc, maintenance and credential helpers off, with a complete environment and no system or user config. Custody's own refs live under `refs/wsm/`, which a `fetch --prune` of heads and tags leaves alone.
2. **Custody setup is part of the ceiling.** `PUT /v1/projects/{p}/custody` (`wsm project custody`) sets the committer name and e-mail of re-signed commits and, optionally, a list of sensitive path patterns (at least one) that replaces the project's list, or a return to the default list; without either, the list stays. The first call makes the project's ed25519 signing key, sealed with the manager's key and bound to `signing:<project id>` (ADR 0009); the key is never replaced through this route. Without a committer, push requests are refused.
3. **The push request** (`push_request {branch, repo?}` on the wsm MCP; the sandbox comes only from the token):
   1. wsm updates the mirror and reads the branch's tip in the sandbox (`git rev-parse`, run in the sandbox as 1000:1000 with a fixed argv and no shell).
   2. If the mirror lacks that commit, wsm takes a bundle out of the sandbox: `git bundle create - refs/heads/<branch> ^<oid>...`. The excluded commits are the base branch's tip and the sandbox's last pushed work, each only when both the mirror and the sandbox have it (one `cat-file -e` exec each). The stream is cut at 8 MiB.
   3. **Intake:** the bundle header is parsed strictly (v2, exactly one ref `refs/heads/<branch>`, no NUL or CR, every prerequisite in the mirror). The pack goes through `index-pack --stdin --strict --fix-thin` in a temporary object directory with the mirror as alternate; only when every object passes do the packs move into the mirror. wsm never relies on fetch-time fsck.
   4. **Re-signing:** every commit not on the remote's branches or tags (at most 1000) is parsed strictly (no `mergetag`, unknown headers, NUL or stray continuation lines) and rewritten: the owner becomes the committer, the author, both dates, the encoding and the message stay, parents map to their re-signed versions, and the commit is signed with SSHSIG (namespace `git`, sha512). wsm checks git's object ID against its own.
   5. **Policy:** the default sensitive paths are the requirements' list (CI files, Deployer and Envoy, `.env.example`, `app/etc/config.php`, container and compose files, `Makefile`, `.husky/**`) plus `.gitmodules`; a gitlink is always sensitive. Only commits that are new upstream count, compared with every parent.
   6. **Outcome:** sensitive changes wait in `review`. Otherwise wsm pushes the signed tip with `--force-with-lease` to `refs/heads/agent/<sandbox>` and nowhere else; `gitmgr.Tx.Push` refuses any other target. No new commits on the branch gives `up_to_date`.
   - Refusals of the agent's input end in `refused`, wsm's failures in `failed`. One request per sandbox runs at a time; a new one supersedes the sandbox's requests in `review` or `changes_requested`. At startup, a request still `running` becomes `failed`.
   - Every outcome is one audit event (`custody`, tool `push`) with the request ID, tips, counts and sensitive paths, and no key material. The MCP call itself is audited as before (invariant 6).
4. **Review.** `wsm push list|diff|approve|changes`. A request in review keeps `refs/wsm/signed/<id>`; approval pushes exactly that object after checking it still matches the stored signed tip, and claims the request first, so a second approval fails. "Request changes" stores a sanitized comment that `push_status` shows the agent. The diff is served as `text/plain` with `nosniff` and a sandboxing CSP; clients show it as text only (invariant 11).
5. **Who approves.** The CLI approves over the admin socket, which only `wsm-admin` reaches and which is full administration already (ADR 0005); step-up adds nothing there. The dashboard API approves, and changes custody, only with step-up with the passkey (ADR 0030): a custody change can shrink the sensitive paths, which is as good as an approval. Viewing a diff and requesting changes stay open to the dashboard; both fail safe.
6. **The control room's code** comes from `GET /v1/tenant/code/bundle?branch=` on its tenant socket: the project from the peer (ADR 0020), exactly one `branch` parameter, a bundle made from the freshly updated mirror into a temporary file under the lock and streamed afterwards, at most 512 MiB, with `allow` and an `end` line with the byte count in the audit. At most two code bundles run per control room at once, and each counts as an exec, so a control room cannot fill the host's disk with slow readers.
7. **The control room's local origin** (P5b). `whoami` on the tenant socket names the project's base branch (`base_branch`, empty without a repository); the branch never comes from plugin config. The provider plugin fetches that branch's bundle into a bare repository on the control room's volume, `/paperclip/wsm/origin.git`, at plugin start, on a probe and before every lease (at most once a minute, one refresh at a time). It writes the bundle to a fresh 0600 file, then runs `git fetch <bundle> +refs/heads/<b>:refs/heads/<b>` with hooks, fsmonitor, submodules, gc and credential helpers off, fsck on, no user or system config and `GIT_ALLOW_PROTOCOL=file`. A failed refresh keeps the old origin. The owner points the Paperclip project workspace at `file:///paperclip/wsm/origin.git`; the file URL is fine because the control room runs the P2 patch, not Paperclip's volume-free mode (ADR 0026).

## Consequences

- **The deploy key needs write access.** Pushes use the project's deploy key. Owners who added it read-only (as the M2b docs said) must allow writes before push requests work.
- **The owner registers the signing key** (`wsm project custody SLUG` prints it) as a signing key on the forge account of the committer address. Without that, commits verify locally but the forge does not show "Verified".
- **Hashes change.** Commits on the remote never equal the sandbox's; an agent sees this in `push_status` (`agent_tip` and `signed_tip`).
- **Thin bundles keep big repositories cheap**, but a sandbox that is not based on the base branch (or never pushed) sends its whole history, which must fit in 8 MiB.
- **Branch names under Paperclip:** a lease sandbox per run means one issue can spread over several `agent/<sandbox>` branches. Mapping to `agent/<issue>` or stable sandboxes per agent is an open owner decision.
- **Objects of refused or old requests stay in the mirror** until a gc; their refs are dropped right away. A gc policy for mirrors is open.
- **Not covered yet:** step-up and the review page in the dashboard, the plugin fetching the base branch over the code route, and whether Paperclip's own git checks `git-delta.bundle` (open from S5).
