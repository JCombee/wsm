#!/usr/bin/env bash
# SPIKE 10 on a disposable VM, as root. The tree (repo copy with bin/) is
# uploaded to /root/pc. Usage: bash run.sh prep | bash run.sh e2e <phase>...
set -uo pipefail
cd /
SPIKE=/root/pc/spikes/10-runner-ingress
case ${1:-} in
prep)
	touch /etc/wsm-spike-disposable
	apt-get install -y --no-install-recommends jq curl python3 openssl >/dev/null 2>&1 || true
	bash "$SPIKE/overlay/apply.sh" /root/pc
	;;
*) echo usage; exit 2 ;;
esac
