# 0030: Step-up for approvals in the dashboard

## Status

Accepted (P5b, 2 December 2026). Completes item 5 of ADR 0029.

## Context

ADR 0029 lets the owner approve a push request in review, and change a project's custody setup, only through the CLI: the dashboard API refused both with 403 until step-up existed. Both actions are as strong as a push to the remote: an approval pushes re-signed work with sensitive files, and a custody change can shrink the sensitive paths. A dashboard session lives seven days in a cookie (ADR 0016), so a stolen or left-open session must not be enough. Plan-paperclip §6.4 asks for "een mini-MR in wsm, met step-up voor goedkeuren".

## Decision

1. **A fresh passkey assertion inside the session.** `POST /auth/stepup/begin {scope}` and `POST /auth/stepup/finish` need a valid session, the dashboard origin and the session's CSRF token. Begin starts a non-discoverable assertion for the session's own user with user verification required; the ceremony (the usual one-time, five-minute `__Host-` ceremony cookie) is bound to the session and the scope. Finish refuses a ceremony of another kind or another session, refuses a passkey whose sign counter went backwards, and records the use, as login does.
2. **A one-time token for exactly one action.** Finish returns a random token, kept only as its hash in memory, valid for two minutes and bound to the session and the scope. The API request carries it in `X-WSM-Step-Up`. Checking uses the token up, whatever the outcome; a restart drops all tokens.
3. **The API computes the scope itself**, from the action it is about to perform, never from the client:
   - approve: `push_approve:<project id>:<request id>:<signed tip>`, with the signed tip stored with the request. The owner's browser asks for the tip it showed, so a token for one review cannot approve another, nor the same request after it changed.
   - custody: `custody:<project id>:<SHA-256 of the exact request body>`. The browser hashes the bytes it sends; any other body needs its own step-up.
4. **The CLI needs none.** The admin socket is full administration already (ADR 0005). The audit tells the paths apart: the actor of an approval is `cli` or `dashboard+stepup`.
5. **Fail closed.** Without the step-up checker (no dashboard configured) the dashboard API refuses both actions, as before. Viewing a diff and requesting changes need no step-up: both fail safe.
6. **The mini-MR** is a page per project in the dashboard (`/p/<project>/pushes`): the requests, the diff of one in review as plain text in a `<pre>` (invariant 11), approve with the passkey, and request changes with a comment. The custody setup is shown there and can be changed with the passkey.

## Consequences

- An attacker with only a session cookie (and the CSRF token from `/auth/status`) cannot approve or weaken the policy: each needs the owner's passkey and user verification, for that one action, within two minutes.
- Step-up tokens live in memory, so they do not survive a restart or reach a second wsm instance; there is only one.
- The step-up ceremony shares the ceremony cookie with login and enrolment, so starting one cancels another that is in progress in the same browser.
- Isolation tests drive the real ceremony with a software passkey: no token, a token for another tip, a replayed token and a token from another session are all refused, and a valid one pushes.
