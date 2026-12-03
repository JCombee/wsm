#!/usr/bin/env bash
# Spike 08 (S4): the front door for Paperclip boards and webhooks, on a
# disposable VM, as root. Every phase is idempotent.
#
#   bash run.sh setup|check|s2|collect|all
#
# setup    spike 07's setup (wsm, the tenant server, the control room), with
#          the board and webhook origins as Paperclip's public URLs; wsm's
#          dashboard on dash.wsm.test; the user s08door; the front door on
#          127.0.0.1:8090 and its echo upstream on 127.0.0.1:8099
# check    the criteria, with the check client (passkey login, boards, hooks)
# s2       S2-INTACT: spike 07's setup criteria, with the overrides
# collect  results and logs into /home/test/s08-out for download
#
# Upload layout (spike 07's, plus this spike's binaries):
#   /home/test/s07/{bin/,tenantspike,src/}   src is the working-tree tar
#   /home/test/s08/{frontdoor,s08check}
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
# shellcheck source=../../lib.sh
. "$SPIKE/../lib.sh"
guard

S07=$(cd "$SPIKE/../07-control-room" && pwd)
S8=/home/test/s08
STATE=/root/s08
RESULTS=$STATE/results
DOOR=/usr/local/bin/frontdoor
CHECK=/usr/local/bin/s08check
CONF=/etc/s08
USER8=s08door
DASH=dash.wsm.test
BOARD07=s07.board.wsm.test
HOOK07=s07.hooks.wsm.test
S07_SUMMARY=/root/s07/results/summary.txt

mkdir -p "$STATE"
if [[ -f $RESULTS/summary.txt ]]; then
	RESULTS=$STATE/results
else
	results_init "$STATE/results"
fi

# res <ID> PASS|FAIL <detail> records a criterion, replacing an earlier line.
res() {
	local id=$1
	sed -i "/^${id}\t/d" "$RESULTS/summary.txt"
	report "$@"
}

# info <key> <text> records an INFO line, replacing an earlier one.
info() {
	local key=$1
	shift
	sed -i "/^INFO\t${key}[ =]/d" "$RESULTS/summary.txt"
	note "$key $*"
}

log() { printf '== [%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

# wait_port <host> <port> <seconds>
wait_port() {
	local i
	for i in $(seq 1 "$3"); do
		(exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return 0
		sleep 1
	done
	return 1
}

usage_line() { printf 'mem_avail=%sMi disk_free=%s' "$(free -m | awk '/^Mem:/ {print $7}')" "$(df -h / | awk 'NR==2 {print $4}')"; }

phase_setup() {
	local t=$SECONDS
	log "spike 07 setup, with the front door's origins"
	if ! S07_PUBLIC_URL=https://$BOARD07 S07_CHAT_WEBHOOK_URL=https://$HOOK07 bash "$S07/vm/run.sh" setup; then
		res SETUP-FRONTDOOR FAIL "spike 07 setup failed; see the console"
		return 1
	fi
	info s07-setup "$((SECONDS - t))s; $(usage_line)"

	log "wsm's dashboard on $DASH"
	sed -i "s|^WSM_SERVE_FLAGS=.*|WSM_SERVE_FLAGS=--dashboard-host $DASH --preview-domain wsm-preview.test|" /etc/wsm/wsm.env
	systemctl restart wsm
	if ! wait_port 127.0.0.1 8080 60; then
		res SETUP-FRONTDOOR FAIL "the dashboard does not listen on 127.0.0.1:8080"
		return 1
	fi

	log "the front door"
	id -u "$USER8" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USER8"
	chmod +x "$S8/frontdoor" "$S8/s08check"
	install -m 0755 "$S8/frontdoor" "$DOOR"
	install -m 0755 "$S8/s08check" "$CHECK"
	install -d -m 0755 "$CONF"
	install -d -m 0700 -o "$USER8" -g "$USER8" /var/lib/s08
	# The trusted headers: spike 07's operator headers for s07, and a random
	# stand-in for s09 (the echo upstream). Only the front door reads them.
	install -m 0600 -o "$USER8" -g "$USER8" /root/s07/cloud-headers "$CONF/board-headers-s07"
	(
		umask 077
		printf 'x-paperclip-cloud-tenant-token: %s\nx-paperclip-cloud-user-id: s09-owner\n' "$(gen_password)" >"$CONF/board-headers-s09"
	)
	chown "$USER8:$USER8" "$CONF/board-headers-s09"
	cat >"$CONF/frontdoor.json" <<EOF
{
  "dashboard_host": "$DASH",
  "dashboard_upstream": "127.0.0.1:8080",
  "board_domain": "board.wsm.test",
  "hook_domain": "hooks.wsm.test",
  "projects": {
    "s07": {"upstream": "127.0.0.1:3100", "headers_file": "$CONF/board-headers-s07"},
    "s09": {"upstream": "127.0.0.1:8099", "headers_file": "$CONF/board-headers-s09"}
  },
  "audit_path": "/var/lib/s08/audit.jsonl"
}
EOF
	systemctl stop s08-frontdoor s08-echo >/dev/null 2>&1
	systemctl reset-failed s08-frontdoor s08-echo >/dev/null 2>&1
	: >/var/lib/s08/audit.jsonl
	chown "$USER8:$USER8" /var/lib/s08/audit.jsonl
	local props=(-p NoNewPrivileges=yes -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes
		-p ReadWritePaths=/var/lib/s08 -p CapabilityBoundingSet=)
	systemd-run --quiet --unit s08-echo --uid "$USER8" --gid "$USER8" "${props[@]}" "$DOOR" -echo -listen 127.0.0.1:8099
	systemd-run --quiet --unit s08-frontdoor --uid "$USER8" --gid "$USER8" "${props[@]}" \
		"$DOOR" -config "$CONF/frontdoor.json" -listen 127.0.0.1:8090
	if wait_port 127.0.0.1 8099 20 && wait_port 127.0.0.1 8090 20; then
		res SETUP-FRONTDOOR PASS "front door on 127.0.0.1:8090 and echo on 127.0.0.1:8099 as $USER8; dashboard on $DASH; Paperclip's public URL https://$BOARD07, chat webhooks https://$HOOK07"
	else
		res SETUP-FRONTDOOR FAIL "the front door does not listen: $(journalctl -u s08-frontdoor --no-pager -n 5 | tr '\n' ' ')"
		return 1
	fi
	info setup "$((SECONDS - t))s; $(usage_line)"
}

phase_check() {
	log "checks"
	local out=$STATE/check.out rc a b c
	"$CHECK" >"$out" 2>"$STATE/check.err"
	rc=$?
	while IFS=$'\t' read -r a b c; do
		case $a in
		'') ;;
		INFO) info "$b" "$c" ;;
		SETUP) res CHECK-SETUP FAIL "$c" ;;
		*) res "$a" "$b" "$c" ;;
		esac
	done <"$out"
	info check-exit "rc=$rc; $(usage_line)"
}

phase_s2() {
	local bad=() id fails
	for id in SETUP-WSM SETUP-TENANT CR-HEALTH PLUGIN-READY; do
		grep -q "^${id}"$'\t'"PASS"$'\t' "$S07_SUMMARY" 2>/dev/null || bad+=("$id")
	done
	fails=$(grep -c $'\tFAIL\t' "$S07_SUMMARY" 2>/dev/null)
	if ((${#bad[@]} == 0 && fails == 0)); then
		res S2-INTACT PASS "spike 07's setup: $(grep -c $'\tPASS\t' "$S07_SUMMARY") criteria PASS, 0 FAIL, with the front door's public URLs"
	else
		res S2-INTACT FAIL "missing or not PASS: ${bad[*]:-none}; FAIL lines: $fails"
	fi
}

phase_collect() {
	local out=/home/test/s08-out f fails v
	journalctl -u s08-frontdoor -u s08-echo --no-pager >"$RESULTS/frontdoor.log" 2>&1
	cp /var/lib/s08/audit.jsonl "$RESULTS/audit.jsonl" 2>/dev/null
	cp "$STATE/check.out" "$STATE/check.err" "$RESULTS/" 2>/dev/null
	cp "$S07_SUMMARY" "$RESULTS/s07-summary.txt" 2>/dev/null
	collect_versions "$RESULTS/versions.txt"
	{
		echo "## wsm"
		wsm version 2>&1 | head -3
		echo "## frontdoor"
		sha256sum "$DOOR" "$CHECK"
	} >>"$RESULTS/versions.txt" 2>&1
	# No secret value may leave the VM: the tenant tokens and the headers.
	for f in "$CONF"/board-headers-*; do
		while IFS= read -r v; do
			v=${v#*: }
			[[ ${#v} -ge 16 ]] || continue
			if grep -rqF -- "$v" "$RESULTS"; then
				res SCRUB FAIL "a trusted header value is in the results; they were not collected"
				rm -rf "$out"
				return 1
			fi
		done <"$f"
	done
	fails=$(failures)
	echo "fails=$fails" >"$RESULTS/status.txt"
	rm -rf "$out"
	mkdir -p "$out"
	cp -r "$RESULTS" "$out/"
	cp /root/s08-console.log "$out/console.log" 2>/dev/null
	cp /root/s07-console.log "$out/s07-console.log" 2>/dev/null
	chown -R test:test "$out"
	log "collected into $out (fails=$fails)"
}

case ${1:-} in
setup) phase_setup ;;
check) phase_check ;;
s2) phase_s2 ;;
collect) phase_collect ;;
all)
	phase_setup && phase_check
	phase_s2
	phase_collect
	;;
*)
	echo "usage: run.sh setup|check|s2|collect|all" >&2
	exit 2
	;;
esac
