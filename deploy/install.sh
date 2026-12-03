#!/usr/bin/env bash
# Install wsm on Ubuntu 26.04 LTS (ADR 0019), a host with systemd, cgroups v2,
# nftables and Podman 5 (docs/plan/bouwplan-fase-1.md, section 7). Run as
# root:
#
#   deploy/install.sh [--bin DIR] [--admin USER] [--no-packages]
#
#   --bin DIR      directory with the wsm, wsm-helper and wsm-fs binaries (default:
#                  ../bin next to this script)
#   --admin USER   add USER to group wsm-admin, so it can use the wsm CLI
#   --no-packages  do not install the required packages with apt
#
# The script is idempotent: running it again updates binaries and units.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN_SRC=$HERE/../bin
ADMIN=
PACKAGES=1

while (($#)); do
	case $1 in
	--bin)
		BIN_SRC=${2:?--bin needs a directory}
		shift 2
		;;
	--admin)
		ADMIN=${2:?--admin needs a user}
		shift 2
		;;
	--no-packages)
		PACKAGES=0
		shift
		;;
	*)
		echo "install.sh: unknown argument $1" >&2
		exit 2
		;;
	esac
done

log() { printf '== %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
	echo "install.sh: must run as root" >&2
	exit 1
fi
for f in wsm wsm-helper wsm-fs; do
	if [[ ! -x $BIN_SRC/$f ]]; then
		echo "install.sh: $BIN_SRC/$f is missing; run make build first" >&2
		exit 1
	fi
done
if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
	echo "install.sh: cgroups v2 is required" >&2
	exit 1
fi

# Only Ubuntu 26.04 LTS is supported and tested (ADR 0019). Elsewhere wsm may
# work, so this only warns.
os_id= os_version=
if [[ -r /etc/os-release ]]; then
	os_id=$(. /etc/os-release && printf '%s' "${ID:-}")
	os_version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
fi
if [[ $os_id != ubuntu || $os_version != 26.04 ]]; then
	echo "install.sh: warning: this host is ${os_id:-unknown}${os_version:+ $os_version}; wsm supports only Ubuntu 26.04 LTS" >&2
fi

if ((PACKAGES)); then
	log "installing packages"
	export DEBIAN_FRONTEND=noninteractive
	# On a fresh host, cloud-init or unattended-upgrades may hold the apt
	# lock for a few minutes; wait for it instead of failing.
	apt-get -o DPkg::Lock::Timeout=600 update -q
	# podman, passt and catatonit are in Ubuntu's universe component.
	if ! apt-get -o DPkg::Lock::Timeout=600 install -y -q podman passt uidmap dbus-user-session catatonit git openssh-client \
		nftables iproute2 systemd; then
		echo "install.sh: apt-get install failed; podman, passt and catatonit need the universe component" >&2
		exit 1
	fi
fi

# wsm speaks the libpod API v5 and relies on Podman 5 for pasta pods and
# Quadlet services (ADR 0003, 0019).
podman_version=$(podman --version 2>/dev/null | awk '{print $NF}') || podman_version=
if [[ ! ${podman_version%%.*} =~ ^[0-9]+$ ]] || ((${podman_version%%.*} < 5)); then
	echo "install.sh: Podman 5 or newer is required (found: ${podman_version:-none})" >&2
	exit 1
fi

log "creating users and groups"
getent group wsm >/dev/null || groupadd --system wsm
getent group wsm-admin >/dev/null || groupadd --system wsm-admin
if ! id -u wsm >/dev/null 2>&1; then
	useradd --system --gid wsm --home-dir /var/lib/wsm --no-create-home \
		--shell /usr/sbin/nologin --comment "wsm manager" wsm
fi
if [[ -n $ADMIN ]]; then
	usermod --append --groups wsm-admin "$ADMIN"
fi

# wsm-svc runs the shared service instances as rootless Quadlet units
# (ADR 0013). wsm-helper writes one unit per instance; this script only
# prepares the user and pulls no images. The subordinate IDs are a fixed
# range below the project users' ranges (uid * 65536 from 50000 on).
log "preparing service user wsm-svc"
SVC_SUBIDS=1879048192-1879113727
if ! id -u wsm-svc >/dev/null 2>&1; then
	useradd --system --user-group --home-dir /var/lib/wsm-svc --create-home \
		--shell /usr/sbin/nologin --comment "wsm shared services" wsm-svc
fi
install -d -m 0700 -o wsm-svc -g wsm-svc /var/lib/wsm-svc
grep -q '^wsm-svc:' /etc/subuid 2>/dev/null || usermod --add-subuids "$SVC_SUBIDS" wsm-svc
grep -q '^wsm-svc:' /etc/subgid 2>/dev/null || usermod --add-subgids "$SVC_SUBIDS" wsm-svc
loginctl enable-linger wsm-svc
SVC_UID=$(id -u wsm-svc)
install -d -m 0755 -o root -g root /etc/containers/systemd/users/"$SVC_UID"

# wsm-build builds the control room image and pulls the object store image
# (ADR 0023), because a control room's user has no internet (ADR 0025).
# wsm-helper runs its podman; the images then move to each control room's
# user. Its subordinate IDs are the range after wsm-svc's.
log "preparing build user wsm-build"
BUILD_SUBIDS=1879113728-1879179263
if ! id -u wsm-build >/dev/null 2>&1; then
	useradd --system --user-group --home-dir /var/lib/wsm-build --create-home \
		--shell /usr/sbin/nologin --comment "wsm image builds" wsm-build
fi
install -d -m 0700 -o wsm-build -g wsm-build /var/lib/wsm-build
grep -q '^wsm-build:' /etc/subuid 2>/dev/null || usermod --add-subuids "$BUILD_SUBIDS" wsm-build
grep -q '^wsm-build:' /etc/subgid 2>/dev/null || usermod --add-subgids "$BUILD_SUBIDS" wsm-build
loginctl enable-linger wsm-build

# Host processes are visible only to their own user (ADR 0022): /proc gets
# hidepid=invisible, so no project or control-room user can read another
# user's processes or their argv. Members of group wsm-proc still see every
# process. polkit needs that to check who is asking, and so does
# systemd-logind, which runs as root but without CAP_SYS_PTRACE, to place
# processes in sessions.
log "hiding other users' processes in /proc"
getent group wsm-proc >/dev/null || groupadd --system wsm-proc
PROC_GID=$(getent group wsm-proc | cut -d: -f3)
PROC_OPTS="hidepid=invisible,gid=$PROC_GID"
PROC_LINE="proc /proc proc nosuid,nodev,noexec,$PROC_OPTS 0 0"
PROC_UNITS=()
for unit in polkit.service systemd-logind.service; do
	if systemctl cat "$unit" >/dev/null 2>&1; then
		install -d -m 0755 "/etc/systemd/system/$unit.d"
		printf '# Written by wsm install.sh (ADR 0022).\n[Service]\nSupplementaryGroups=wsm-proc\n' \
			>"/etc/systemd/system/$unit.d/wsm-proc.conf"
		PROC_UNITS+=("$unit")
	fi
done
# systemd-remount-fs applies the fstab line at every boot, before polkit and
# logind start.
if grep -qE '^[^#[:space:]]+[[:space:]]+/proc[[:space:]]' /etc/fstab; then
	if ! grep -qxF "$PROC_LINE" /etc/fstab; then
		sed -i -E "s|^[^#[:space:]]+[[:space:]]+/proc[[:space:]].*\$|$PROC_LINE|" /etc/fstab
	fi
else
	printf '%s\n' "$PROC_LINE" >>/etc/fstab
fi

# unit_has_group UNIT GID: true when UNIT does not run, or when its main
# process already has GID among its groups.
unit_has_group() {
	local pid
	pid=$(systemctl show --property MainPID --value "$1" 2>/dev/null) || pid=0
	[[ -z $pid || $pid == 0 ]] && return 0
	awk -v g="$2" '$1 == "Groups:" { for (i = 2; i <= NF; i++) if ($i == g) found = 1 }
		END { exit !found }' "/proc/$pid/status"
}

log "installing binaries"
install -m 0755 -o root -g root "$BIN_SRC/wsm" /usr/local/bin/wsm
install -m 0755 -o root -g root "$BIN_SRC/wsm-helper" /usr/local/bin/wsm-helper
# wsm-fs is mounted read-only into every sandbox at /opt/wsm/bin; the
# directory holds nothing else (CLAUDE.md invariant 1).
install -d -m 0755 -o root -g root /usr/local/lib/wsm/bin
install -m 0755 -o root -g root "$BIN_SRC/wsm-fs" /usr/local/lib/wsm/bin/wsm-fs

# The build context of the control room image: the Containerfile with its
# scripts, and the provider plugin without its node_modules and dist. Only
# root may write it; wsm-helper checks that before every build. Without
# the plugin next to this script there is nothing to build from.
CR_SRC=/usr/local/share/wsm/controlroom
if [[ -f $HERE/controlroom/Containerfile && -f $HERE/../integrations/paperclip-provider/package.json ]]; then
	log "installing the control room build context"
	rm -rf "$CR_SRC.new"
	install -d -m 0755 -o root -g root "$CR_SRC.new/deploy" "$CR_SRC.new/integrations/paperclip-provider"
	cp -R "$HERE/controlroom" "$CR_SRC.new/deploy/controlroom"
	for f in package.json package-lock.json tsconfig.json src test; do
		cp -R "$HERE/../integrations/paperclip-provider/$f" "$CR_SRC.new/integrations/paperclip-provider/"
	done
	chown -R root:root "$CR_SRC.new"
	chmod -R u=rwX,go=rX "$CR_SRC.new"
	rm -rf "$CR_SRC.old"
	if [[ -e $CR_SRC ]]; then
		mv "$CR_SRC" "$CR_SRC.old"
	fi
	mv "$CR_SRC.new" "$CR_SRC"
	rm -rf "$CR_SRC.old"
else
	log "no control room build context next to this script; skipping it"
fi

# Dashboard and preview settings. The file is created once and then left
# to the administrator.
install -d -m 0755 /etc/wsm
if [[ ! -e /etc/wsm/wsm.env ]]; then
	install -m 0644 "$HERE/wsm.env.example" /etc/wsm/wsm.env
fi

log "installing systemd units"
install -d -m 0755 /etc/systemd/system/user@.service.d
# Must be in place before the first project user's manager starts.
install -m 0644 "$HERE/user-delegate.conf" /etc/systemd/system/user@.service.d/wsm-delegate.conf
install -m 0644 "$HERE/tmpfiles-wsm.conf" /etc/tmpfiles.d/wsm.conf
for u in wsm-helper.socket wsm-helper.service wsm.socket wsm.service; do
	install -m 0644 "$HERE/systemd/$u" "/etc/systemd/system/$u"
done
systemctl daemon-reload
systemd-tmpfiles --create /etc/tmpfiles.d/wsm.conf

# polkit restarts cleanly and picks up group wsm-proc. systemd-logind can
# end sessions when it restarts, so it gets the group at the next boot, and
# /proc is remounted now only when the running logind already has it.
if [[ " ${PROC_UNITS[*]} " == *" polkit.service "* ]]; then
	systemctl try-restart polkit.service
fi
PROC_PENDING=
if unit_has_group systemd-logind.service "$PROC_GID"; then
	mount -o "remount,$PROC_OPTS" /proc
else
	PROC_PENDING=1
fi

# run_doctor shows what is still missing (ADR 0032). It only reads, and its
# FAILs do not stop this script: right after a first install, hidepid can
# still wait for systemd-logind, and DNS, TLS and the passkey are for the
# owner to set up.
run_doctor() {
	log "checking the installation: wsm doctor"
	/usr/local/bin/wsm doctor || true
}

log "starting wsm"
systemctl enable --now wsm-helper.socket wsm.socket
systemctl enable wsm-helper.service wsm.service
systemctl restart wsm-helper.service
systemctl restart wsm.service

for _ in $(seq 1 30); do
	if systemctl is-active --quiet wsm.service && nft list table inet wsm >/dev/null 2>&1; then
		log "wsm is running; base rules loaded"
		if [[ -n $PROC_PENDING ]]; then
			log "reboot to hide other users' processes: systemd-logind gets group wsm-proc at its next start (ADR 0022)"
			log "or, without a reboot: systemctl restart systemd-logind, then run this script again"
		fi
		run_doctor
		exit 0
	fi
	sleep 1
done
echo "install.sh: wsm did not come up; see journalctl -u wsm -u wsm-helper" >&2
run_doctor
exit 1
