# 0025: Control room egress

## Status

Accepted on 27 November 2026, as part of milestone P2a of the Paperclip plan, under the owner's approval of 24 November 2026 ("akkoord op alles"). The rules are tested as text; nftables applies them on a VM in P2b.

## Context

- A control room has no network path to a sandbox (CLAUDE.md invariant 13). It reaches wsm only through its tenant socket (invariant 14). Plan-paperclip §6.2 closes its egress except for what the owner allows, such as a model API.
- Sandboxes already have per-UID rules in the table `inet wsm` (ADR 0001):
  - an `output` chain for the project UIDs 50000–59999;
  - open to the internet, closed to the host, loopback, wsm0, the LAN and link-local.
- Rootless Podman sends a pod's traffic out through pasta, which runs as the pod's user. `meta skuid` therefore sees the control room's UID, as it does a project's (spike 01).
- S2 measured an allowlist for the control room's user. One destination was allowed; 8 were refused.

## Decision

### 1. A closed chain for the whole range

- **The jump:** the first rule of `output` sends every UID in 60600–61099 to the chain `controlroom`. The bounds are `internal/cruid`'s, and `netpolicy.Config` refuses ranges that overlap.
- **The chain, in order:**
  1. Replies on connections someone else opened, such as the board port that pasta publishes on 127.0.0.1.
  2. DNS (TCP and UDP, port 53) to the host resolvers, but only for UIDs in the set `cr_dns`. A resolver can be on loopback, so this comes before rule 3.
  3. Always refused, whatever the allowlist says: loopback, wsm0, link-local, and every local address of the host (`fib daddr type local`).
  4. `meta skuid vmap @cr_chains`: the control room's own allowlist, if it has one.
  5. Refuse the rest.
- **IPv6:** the allowlist holds only IPv4 rules, so IPv6 always ends at rule 5.
- **Counters:** every outcome has one: `cr_dns_allowed`, `cr_allowed`, `cr_loopback_blocked`, `cr_wsm0_blocked`, `cr_linklocal_blocked`, `cr_host_blocked` and `cr_blocked`.

### 2. One chain per control room

- **The chain:** a control room's allowlist is the chain `cr_<uid>`. It holds one rule per entry: `ip daddr <cidr> tcp dport <port> counter name cr_allowed accept`. The map `cr_chains` holds `<uid> : jump cr_<uid>`.
- **Changing it:** `netpolicy.CREgressScript` writes one nft script that adds the chain, flushes it, adds the rules, sets the map element, and adds the UID to `cr_dns` or removes it. nft applies a script as one transaction, so a control room never runs with half an allowlist.
- **Removing it:** `netpolicy.CRRemoveScript` removes the map element, the `cr_dns` element and the chain. Anything already gone is no error.
- **Deviation from the P2 brief:** the brief named one set `cr_allow4` of uid, address and port. A CIDR in a concatenated set needs interval flags. A chain per control room is easier to replace as a whole and to remove, and its rules read like the allowlist.

### 3. The allowlist is part of the ceiling

- **Storage:** `control_rooms.egress` (a JSON array of `{"cidr", "port"}`) and `control_rooms.egress_dns` (0 or 1), from migration 00012. Only the management API changes them (invariant 5).
- **Default:** closed, DNS included.
- **Valid entries:**
  - at most 64 entries, none twice;
  - each an IPv4 prefix without host bits, with a TCP port above 0;
  - none inside loopback, "this network" (0/8), link-local, multicast or reserved space, and none equal to wsm0. Rule 3 would refuse those anyway, so they are mistakes.
- **Checks:** the store checks the entries again when it reads them. The CLI form is `a.b.c.d/n:port`, or `a.b.c.d:port` for one address (`netpolicy.ParseEgressRule`).
- **Names:** the allowlist holds no host names. Names come later, if someone needs them.

## Consequences

- **What a control room reaches:** only its allowlist and, with the switch on, the host resolvers. It cannot reach a sandbox, wsm, another control room's board or the host, also with a wide allowlist.
- **What sandboxes reach:** they still cannot reach a control room. Their own chain refuses loopback and the host's local addresses, so the board ports on 127.0.0.1 are out of reach.
- **The image:** the control room's user cannot pull images, so a separate build user does that (ADR 0023).
- **Applying it:** wsm-helper applies an allowlist with the request `set_control_room_egress` (the control-room UID, the rules as `CIDR:PORT` strings and the DNS switch), and checks wsm0 with its own configuration. `delete_control_room_user` removes the chain, the map element and the `cr_dns` element.
- **When it is applied:**
  - when a control room is created: closed, whatever an earlier one with the same UID had;
  - when the owner changes it (`PUT /v1/projects/{project}/controlroom/egress`, `wsm controlroom egress PROJECT [--dns] (CIDR:PORT... | --none)`): the database first, then nftables;
  - before every pod start;
  - again after every start of wsm, because loading the base rules removes the per-room chains. Until then a control room is closed.
- **Isolation tests** (plan §13.5): `TestControlRoomEgress` checks every refusal and the allowlist as the control room's user on the host; `TestControlRoomPod` checks the refusal from inside the pod. Both are written; they run on the VM in P2b.
