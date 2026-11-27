# 0019: Ubuntu 26.04 LTS as the host platform

## Status

Accepted on 26 November 2026 by the owner.

The VM verification in decision 4 is partly done. On 26 November 2026, on a fresh `ubuntu-26.04-public` VM, `deploy/install.sh` and all isolation tests passed (61 of 61, `test/isolation/runs/20261126T202301Z-610c078-dirty-tov-65e4baca/`). The reruns of spikes 05 to 07 are still pending; this ADR records their results when they are in.

## Context

- Until now Debian 13 (trixie) was the host platform in practice, but no ADR said so.
  - `deploy/install.sh` targeted "a Debian-like host".
  - Every VM run used the `debian-13-public` template: the spikes, the isolation tests of M1 to M5, and the Paperclip spikes S1 to S3. That template had Podman 5.4.2, crun 1.21, nftables 1.1.3 and kernel 6.12.
- The owner wants a standard Ubuntu system instead, including on the always-on machine that will run agents.
- wsm needs Podman 5:
  - its REST client speaks the libpod API `v5.0.0` (ADR 0003);
  - sandboxes use pasta networking and a keep-id user namespace at pod level;
  - shared services are rootless Quadlet units (ADR 0013).
- Ubuntu 24.04 LTS ships Podman 4.9, which is too old. Ubuntu 26.04 LTS ships Podman 5.7, in universe.
- Ubuntu differs from Debian in ways that touch wsm. Each of these needs a check on a VM:
  - **User namespaces:** AppArmor restricts unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns`). Rootless Podman then depends on Ubuntu's AppArmor profiles for podman, crun and pasta.
  - **DNS:** `/etc/resolv.conf` points to the systemd-resolved stub at 127.0.0.53. The helper allows the resolvers from that file in the `dns4` set, and that rule comes before the loopback block, so a sandbox's DNS goes to the stub on port 53 only.
  - **Core tools:** coreutils and sudo may be the Rust implementations. The installer, the isolation tests and the spike runners call coreutils, and the isolation tests use `runuser` from util-linux.
  - **Packages:** podman, passt and catatonit come from the universe component.

## Decision

1. **Platform:** Ubuntu 26.04 LTS on amd64 is the only supported and tested host platform. Debian is no longer tested.
2. **Neutral code:** the code stays distribution-neutral where that costs nothing. `deploy/install.sh` installs with apt and refuses a Podman older than 5. On another distribution or release it only warns.
3. **VM template:** VM runs use the `ubuntu-26.04-public` template. Its network setup matches `debian-13-public`: an address in 198.51.100.0/24, NAT to the internet, and no access to the LAN or the Proxmox host.
4. **Verification:** the switch counts as done only after one VM on that template passes all of these:
   - `deploy/install.sh`;
   - all isolation tests;
   - spikes 05, 06 and 07 (S1 to S3), because P1 to P6 build on their results.

   Spikes 01 to 04 are not rerun: the isolation tests now cover what they proved.
5. **Container images:** this decision does not cover them. Sandbox, test and example images keep their own base, such as `debian:trixie-slim`.

## Consequences

- **Earlier results:** FINDINGS, the M3d preflight in ADR 0015 and earlier isolation runs were measured on Debian 13. They stay valid as a record. Reruns on Ubuntu get their own run directories, and the FINDINGS of spikes 05 to 07 each get a section on the Ubuntu rerun.
- **The owner's machines** must run Ubuntu 26.04 LTS, because 24.04's Podman is too old for wsm.
- **Upgrades:** a Podman upgrade within 26.04 can change pasta and keep-id behaviour. The isolation tests are the check for that.

## Verification results

Measured on 26 November 2026 on Ubuntu 26.04.1 LTS with kernel 7.0.0-43-generic. The stack was Podman 5.7.0, crun 1.21 as the default runtime (runc is not installed), pasta of 20 January 2026, nftables 1.1.6, uutils coreutils 0.10.0 and sudo-rs 0.2.13.

- **Installer:** `deploy/install.sh` exits 0 and prints no warning. The packages come from main and universe without extra setup.
- **Isolation tests:** 61 of 61 pass on the first run, with no code change, in 6.5 minutes.
- **User namespaces:** AppArmor keeps restricting them as shipped (`kernel.apparmor_restrict_unprivileged_userns = 1`). Rootless Podman works through Ubuntu's own profiles for podman, crun, pasta and passt. Nothing was loosened.
- **DNS:** the helper puts the stub resolver in the `dns4` set (`{ 127.0.0.53 }`), and sandbox DNS works through it.
- **Core tools:** the installer and the tests run unchanged with the Rust coreutils and sudo-rs.
- **AppArmor denials:** the boot logged 46, and none came from wsm. One is worth knowing. Ubuntu's `nc.openbsd` profile attaches by path, so it also confines `nc` inside rootless containers. crun and conmon may then not signal that process: its TERM and KILL are denied. The tests did not notice, and the run did not show why. A cgroup kill is not mediated by AppArmor, which may explain it. If a stop ever hangs, check for `nc` in that sandbox first.
- **Spikes 05 to 07:** pending.
