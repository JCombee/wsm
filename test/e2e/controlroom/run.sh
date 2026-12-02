#!/usr/bin/env bash
# End-to-end run of a wsm-managed control room (P3): a claude_local agent on
# the legacy runner, driven by the scripted mock model, runs one issue in a
# wsm sandbox through the provider plugin, over the duplex bridge.
#
# Usage (as root on a disposable VM, after install.sh with the serve flags):
#   bash run.sh setup|run|ws|collect|all
#
# Phases:
#   setup    project p3e2e with the agent image (gen-containerfile.sh), its
#            control room (build, images, start), board health, provision.
#   run      agent, repository, issue; checks RUN-E2E, NO-LOCAL, LEASES,
#            ENV-DENY.
#   ws       WS-SERVICE (P2c): starting runtime services through the
#            workspaces must not run anything in the control room.
#   collect  memory and disk use, the control room's wsm log lines, a
#            secret scrub of results/.
#
# Results go to $E2E_OUT/results (default /root/cr-e2e): summary.txt holds
# "ID<TAB>PASS|FAIL<TAB>detail" and "INFO<TAB>key text" lines. Raw logs and
# the operator headers stay in $E2E_OUT/raw and $E2E_OUT/state (root only),
# never in results/.
#
# Secrets: the tenant token is read from the control room's Podman secret.
# That is only acceptable on a disposable VM; the script refuses to run
# without /etc/wsm-spike-disposable.
set -uo pipefail
cd /
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

SLUG=${E2E_SLUG:-p3e2e}
NODE_VERSION=${E2E_NODE_VERSION:-v24.22.3}
BASE=${E2E_OUT:-/root/cr-e2e}
RESULTS=$BASE/results
RAW=$BASE/raw
STATE=$BASE/state
SUMMARY=$RESULTS/summary.txt
CTR=wsm-cr-paperclip
SECRET=wsm-cr-tenant-token
ACTIVE='queued|running|starting|preparing|finalizing|scheduled_retry'
REPO=/paperclip/repos/repo-e2e

# ---- output ----------------------------------------------------------------

ts() { date -u +%H:%M:%S; }
log() { printf '== [%s] %s\n' "$(ts)" "$*"; }
# res <ID> PASS|FAIL <detail> records a criterion, replacing an earlier one.
res() {
	sed -i "/^${1}\t/d" "$SUMMARY"
	printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "$SUMMARY"
}
# info <key> <text> records an INFO line, replacing an earlier one.
info() {
	local key=$1
	shift
	sed -i "/^INFO\t${key} /d" "$SUMMARY"
	printf 'INFO\t%s %s\n' "$key" "$*" | tee -a "$SUMMARY"
}
die() {
	echo "run.sh: $*" >&2
	exit 1
}

# ---- wsm and the control room ------------------------------------------------

wsmapi() { curl -sS -m 30 --unix-socket /run/wsm/api.sock "http://wsm/v1$1"; }
cr_field() { wsmapi /controlrooms | jq -r --arg p "$SLUG" --arg f "$1" '.[] | select(.project==$p) | .[$f] // empty'; }
project_field() { wsmapi /projects | jq -r --arg p "$SLUG" --arg f "$1" '.[] | select(.slug==$p) | .[$f] // empty'; }

# load_cr sets CRU, CRUID, PORT, API and PROJECT_ID from wsm.
load_cr() {
	CRU=$(cr_field linux_user)
	CRUID=$(cr_field linux_uid)
	PORT=$(cr_field board_port)
	PROJECT_ID=$(project_field id)
	[[ -n $CRU && -n $CRUID && -n $PROJECT_ID ]] || die "no control room for project $SLUG; run setup first"
	[[ -n $PORT && $PORT != 0 ]] || PORT=$((21000 + CRUID - 60600))
	API=http://127.0.0.1:$PORT/api
}

# cr <podman args...> runs podman as the control room's user.
cr() {
	runuser -u "$CRU" -- env HOME="/home/$CRU" XDG_RUNTIME_DIR="/run/user/$CRUID" \
		DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$CRUID/bus" podman "$@"
}
# crx <cmd...> runs a command in the control room's Paperclip container.
crx() { cr exec -i "$CTR" "$@"; }

# headers writes the operator's trusted headers (internal/controlroom
# operator.go, board.go) to a root-only file; curl reads them with -H @file,
# so the token never shows up in argv.
headers() {
	local name tok
	name=$(project_field name)
	[[ $name =~ ^[\ -~]{1,128}$ ]] || name=$SLUG
	tok=$(cr secret inspect --showsecret --format '{{.SecretData}}' "$SECRET" 2>/dev/null)
	[[ -n $tok ]] || die "cannot read the tenant token secret"
	(umask 077 && printf '%s' "$tok" >"$STATE/token")
	(umask 077 && cat >"$STATE/headers" <<EOF
X-Paperclip-Cloud-Tenant-Token: $tok
X-Paperclip-Cloud-User-Id: wsm-owner
X-Paperclip-Cloud-User-Email: owner@wsm.invalid
X-Paperclip-Cloud-User-Name: wsm owner
X-Paperclip-Cloud-Stack-Id: $PROJECT_ID
X-Paperclip-Cloud-Stack-Role: owner
X-Paperclip-Cloud-Paperclip-Company-Name: $name
EOF
	)
}

pc() { curl -H "@$STATE/headers" "$@"; }
# call <METHOD> <path> [body file] prints the HTTP status; the body lands in
# $RAW/resp.json.
call() {
	local m=$1 p=$2 f=${3:-}
	if [[ -n $f ]]; then
		pc -sS -m 120 -o "$RAW/resp.json" -w '%{http_code}' -X "$m" "$API$p" -H 'content-type: application/json' --data-binary "@$f"
	else
		pc -sS -m 120 -o "$RAW/resp.json" -w '%{http_code}' -X "$m" "$API$p"
	fi
}
# jcall <METHOD> <path> <json>: call with an inline body (never a secret).
jcall() {
	printf '%s' "$3" >"$RAW/req.json"
	call "$1" "$2" "$RAW/req.json"
}
resp_brief() { tr -c '[:print:]' ' ' <"$RAW/resp.json" | cut -c1-"${1:-200}"; }
company_id() { pc -sS -m 30 "$API/companies" | jq -r 'if type == "array" then (.[0].id // empty) else empty end'; }

# usage <phase>: host memory and disk, and every pod container's memory.
usage() {
	local c cg line
	line="mem: $(free -m | awk '/^Mem:/ {printf "used=%sMiB avail=%sMiB", $3, $7}') disk/: $(df -m / | awk 'NR==2 {printf "used=%sMiB free=%sMiB", $3, $4}')"
	if [[ -n ${CRU:-} ]]; then
		for c in $(cr ps --format '{{.Names}}' 2>/dev/null); do
			cg=$(cr inspect -f '{{.State.CgroupPath}}' "$c" 2>/dev/null)
			if [[ -n $cg && -r /sys/fs/cgroup$cg/memory.current ]]; then
				line+=" $c=$(($(cat "/sys/fs/cgroup$cg/memory.current") >> 20))/$(($(cat "/sys/fs/cgroup$cg/memory.peak" 2>/dev/null || echo 0) >> 20))MiB(cur/peak)"
			fi
		done
	fi
	printf '%s %s %s\n' "$(ts)" "$1" "$line" | tee -a "$RESULTS/usage.txt"
}

# ---- setup ------------------------------------------------------------------

phase_setup() {
	local out ids img s3 i st t0
	log "setup: project $SLUG"
	# The images need several GB (agent image, two control room images and
	# podman load's copy in /var/tmp); fail now, not 20 minutes into a build.
	local free
	free=$(df -m --output=avail / | tail -1 | tr -d ' ')
	info disk-before "${free}MiB free on /"
	((free >= ${E2E_MIN_FREE_MB:-6000})) || die "only ${free}MiB free on /; need ${E2E_MIN_FREE_MB:-6000} (set E2E_MIN_FREE_MB to override)"
	bash "$HERE/gen-containerfile.sh" "$NODE_VERSION" >"$STATE/Containerfile" || die "gen-containerfile.sh failed"
	if [[ -z $(project_field id) ]]; then
		wsm project create --slug "$SLUG" --containerfile "$STATE/Containerfile" 2>&1 | tee "$RESULTS/setup-project.txt"
	fi
	t0=$(date +%s)
	wsm project image "$SLUG" >>"$RESULTS/setup-project.txt" 2>&1 || die "wsm project image failed; see results/setup-project.txt"
	info image-build "agent image in $(($(date +%s) - t0))s"
	usage setup-image
	if [[ -z $(cr_field linux_user) ]]; then
		wsm controlroom create "$SLUG" 2>&1 | tee "$RESULTS/setup-cr.txt"
	fi
	load_cr
	info control-room "user=$CRU uid=$CRUID board=127.0.0.1:$PORT project=$PROJECT_ID"
	log "setup: control room images (minutes)"
	t0=$(date +%s)
	out=$(wsm controlroom build 2>&1)
	printf '%s\n' "$out" >>"$RESULTS/setup-cr.txt"
	img=$(grep -oP '^control room image +\K[0-9a-f]{64}$' <<<"$out")
	s3=$(grep -oP '^object store image +\K[0-9a-f]{64}$' <<<"$out")
	[[ -n $img && -n $s3 ]] || die "wsm controlroom build gave no image IDs; see results/setup-cr.txt"
	info cr-build "images in $(($(date +%s) - t0))s"
	usage setup-build
	wsm controlroom images "$SLUG" "$img" "$s3" >>"$RESULTS/setup-cr.txt" 2>&1 || die "wsm controlroom images failed"
	t0=$(date +%s)
	wsm controlroom start "$SLUG" >>"$RESULTS/setup-cr.txt" 2>&1 || die "wsm controlroom start failed"
	log "setup: waiting for the board (up to 25 min)"
	for i in $(seq 1 300); do
		st=$(wsm controlroom board "$SLUG" 2>&1 | head -1)
		[[ $st == *": ok" ]] && break
		sleep 5
	done
	info board "$st after $(($(date +%s) - t0))s"
	[[ $st == *": ok" ]] || die "the board did not become ready"
	usage setup-start
	out=$(wsm controlroom provision "$SLUG" --wait 2m 2>&1)
	printf '%s\n' "$out" >>"$RESULTS/setup-cr.txt"
	CID=$(grep -oP 'company \K\S+(?=,)' <<<"$out")
	info provision "${out:0:200}"
	[[ -n $CID ]] || die "provision gave no company"
	printf 'CID=%s\n' "$CID" >"$STATE/setup.env"
	headers
	info company-check "headers see company $(company_id) (provision: $CID)"
}

# ---- run --------------------------------------------------------------------

load_run() {
	load_cr
	[[ -s $STATE/headers ]] || headers
	CID=
	[[ -f $STATE/setup.env ]] && source "$STATE/setup.env"
	[[ -n $CID ]] || CID=$(company_id)
	[[ -n $CID ]] || die "no company; run setup first"
}

# new_value <file> writes a random value to a root-only file once.
new_value() {
	[[ -s $1 ]] && return 0
	(umask 077 && head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32 >"$1")
}

ensure_agent() {
	local code eid i st last="" t0
	AID=
	[[ -f $STATE/agent.env ]] && source "$STATE/agent.env"
	[[ -n $AID ]] && pc -fsS -o /dev/null "$API/agents/$AID" && return 0
	new_value "$STATE/denied-value"
	code=$(call GET "/companies/$CID/environments")
	eid=$(jq -r '[.[]? | select(.driver=="sandbox" and (.config.provider // "")=="wsm" and (.status // "active")=="active")]
		| (map(select(.name=="wsm")) + .) | first | .id // empty' "$RAW/resp.json")
	info environment "GET environments -> $code; wsm environment ${eid:-none}"
	# GH_TOKEN is on env_deny (sandbox.DefaultEnvDeny): the tenant API must
	# strip it. The agent JSON holds its value, so it goes through a 0600 file.
	(umask 077 && jq -n --arg env "$eid" --rawfile d "$STATE/denied-value" '{name:"e2e-mock-claude", adapterType:"claude_local", runner:"legacy",
		adapterConfig:{command:"claude", engine:"cli", dangerouslySkipPermissions:true, timeoutSec:600, maxTurnsPerRun:10,
		env:{ANTHROPIC_BASE_URL:"http://127.0.0.1:8787/anthropic", ANTHROPIC_API_KEY:"mock-key", DISABLE_TELEMETRY:"1",
			DISABLE_ERROR_REPORTING:"1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:"1", DISABLE_AUTOUPDATER:"1",
			GH_TOKEN:($d|rtrimstr("\n"))}}}
		+ (if $env == "" then {} else {defaultEnvironmentId:$env} end)' >"$STATE/agent.json")
	code=$(call POST "/companies/$CID/agents" "$STATE/agent.json")
	AID=$(jq -r '.id // empty' "$RAW/resp.json")
	info agent "POST agents -> $code status=$(jq -r '.status // empty' "$RAW/resp.json") environment=$(jq -r '.defaultEnvironmentId // "none"' "$RAW/resp.json")"
	[[ -n $AID ]] || die "could not create the agent: $(resp_brief)"
	printf 'AID=%s\n' "$AID" >"$STATE/agent.env"
	t0=$(date +%s)
	for i in $(seq 1 90); do
		st=$(pc -sS "$API/agents/$AID" | jq -r '[.status, (.lifecycleOperation.phase // "none")] | join("/")')
		[[ $st != "$last" ]] && log "agent $st after $(($(date +%s) - t0))s" && last=$st
		[[ $st == */none ]] && break
		sleep 2
	done
	info agent-lifecycle "$last after $(($(date +%s) - t0))s"
}

setup_repo() {
	local code
	crx sh -c 'set -e; rm -rf "$1"; mkdir -p "$1/.s05"; git init -q -b main "$1"' sh "$REPO"
	crx sh -c 'cat >"$1/.s05/run.sh" && printf "# e2e\n" >"$1/README.md"' sh "$REPO" <"$HERE/scenario.sh"
	crx git -C "$REPO" add README.md .s05/run.sh
	crx git -C "$REPO" -c user.name=owner -c user.email=owner@example.invalid commit -q -m "Initial commit"
	# Under enableManagedSandboxOnly Paperclip refuses a host-folder workspace;
	# a git repository by file URL is allowed (spike 07).
	code=$(jcall POST "/companies/$CID/projects" "{\"name\":\"e2e-$(date +%s)\",\"status\":\"in_progress\",\"workspace\":{\"name\":\"repo-e2e\",\"sourceType\":\"git_repo\",\"repoUrl\":\"file://$REPO\",\"isPrimary\":true}}")
	PRJ=$(jq -r '.id // empty' "$RAW/resp.json")
	WSID=$(jq -r '(.workspaces // [])[0].id // .primaryWorkspace.id // empty' "$RAW/resp.json")
	info project "POST projects -> $code project=${PRJ:-none} workspace=${WSID:-none}"
	[[ -n $PRJ ]] || die "could not create the Paperclip project: $(resp_brief)"
	printf 'PRJ=%s\nWSID=%s\n' "$PRJ" "$WSID" >"$STATE/project.env"
}

runs_json() {
	pc -sS "$API/companies/$CID/heartbeat-runs?agentId=$AID" |
		jq -c '(if type=="array" then . else (.items // .runs // .data // []) end)'
}

# The sampler records the control room's processes every second (podman top
# reads /proc from the host side).
start_sampler() {
	rm -f "$RAW/sample.stop"
	(
		while [[ ! -e $RAW/sample.stop ]]; do
			cr top "$CTR" pid,args 2>/dev/null | sed 1d >>"$RAW/sample.txt"
			sleep 1
		done
	) &
	SAMPLER=$!
}
stop_sampler() {
	touch "$RAW/sample.stop"
	wait "$SAMPLER" 2>/dev/null
}
seen() { grep -E "$1" "$RAW/sample.txt" 2>/dev/null | awk '{$1=""; print substr($0, 2, 120)}' | sort -u | tr '\n' ';'; }

# runlog <log.json>... prints "kv key=value" for scenario.sh's lines in the
# run logs (NDJSON {stream, chunk}; a chunk may hold stream-json).
runlog() {
	jq -r '
		(.content // "") | split("\n") | map(fromjson? | .chunk? | strings) | join("")
		| split("\n")[]
		| if startswith("{") then ((fromjson? | [.. | strings] | .[] | split("\n")[]) // .) else . end
		| sub("^\\s+"; "")' "$@" 2>/dev/null |
		grep -oE '^(scenario|ws-head|issue-get|issue-patch|env-names|bridge-me|cr-path|tenant-sock|commit|e2e-end)=.*' |
		awk -F= '!seen[$1]++ {print "kv " $0}'
}
kv() { grep -m1 "^kv $1=" "$RESULTS/runlog.txt" | cut -d= -f2-; }

checkout() {
	local d
	d=$(crx sh -c 'find /paperclip -maxdepth 10 -type d -path "*/projects/*/$1/*" -name "repo-e2e*" -prune 2>/dev/null | head -1' sh "$PRJ")
	echo "${d:-$REPO}"
}

phase_run() {
	local code before t0 i r last="" stable=0 iid status opens fallback glog procs left acq rel missing="" s names
	load_run
	ensure_agent
	setup_repo
	code=$(call GET /instance/settings/experimental)
	info duplex-setting "GET experimental -> $code enableSandboxDuplexBridge=$(jq -r '.enableSandboxDuplexBridge // "absent"' "$RAW/resp.json" 2>/dev/null)"
	before=$(runs_json | jq -r '[.[].id] | join(" ")')
	T_START=$(date +%s)
	: >"$RAW/sample.txt"
	start_sampler
	code=$(jcall POST "/companies/$CID/issues" "$(jq -nc --arg p "$PRJ" --arg a "$AID" --arg t "[e2e] P3 scenario $(date +%s)" \
		'{title:$t, description:"Run the scenario script .s05/run.sh.", status:"todo", projectId:$p, assigneeAgentId:$a}')")
	iid=$(jq -r '.id // empty' "$RAW/resp.json")
	info issue "POST issues -> $code"
	t0=$(date +%s)
	for i in $(seq 1 120); do
		runs_json | jq -c --arg before "$before" '[.[] | select(.id as $id | ($before | split(" ") | index($id)) | not)]' >"$RAW/runs.json"
		r=$(jq -r 'map(.status) | join(",")' "$RAW/runs.json")
		[[ $r != "$last" ]] && log "runs [$r] after $(($(date +%s) - t0))s" && last=$r
		if [[ -n $r ]] && ! grep -qE "$ACTIVE" <<<"$r"; then
			stable=$((stable + 1))
			((stable >= 3)) && break
		else
			stable=0
		fi
		sleep 5
	done
	stop_sampler
	usage run
	status=$(pc -sS "$API/issues/$iid" | jq -r .status)
	if [[ $status != done ]]; then
		code=$(jcall PATCH "/issues/$iid" '{"status":"cancelled"}')
		info issue-cancel "status was $status; PATCH cancelled -> $code"
	fi
	jq -r 'sort_by(.createdAt // .startedAt // "") | .[] | [.id, .status, (.invocationSource // ""), (.startedAt // ""), (.finishedAt // ""), ((.error // "") | tostring | .[0:240])] | @tsv' \
		"$RAW/runs.json" >"$RESULTS/runs.tsv"
	for r in $(jq -r '.[].id' "$RAW/runs.json"); do
		pc -sS "$API/heartbeat-runs/$r/log?offset=0&limitBytes=8000000" >"$RAW/log-$r.json"
	done
	runlog "$RAW"/log-*.json >"$RESULTS/runlog.txt"
	# The pod's containers log to journald (Quadlet's default), which
	# podman logs cannot read as the control room's user; root reads the
	# journal of its UID instead.
	journalctl --no-pager -o cat _UID="$CRUID" --since "@$T_START" >"$RAW/cr.log" 2>&1
	grep -oP 'wsm (lease|duplex|exec|realize|archive|prepare|sync)[^\x1b]{0,300}' "$RAW/cr.log" >"$RESULTS/plugin-log.txt"
	info run-duration "issue to quiet: $(($(date +%s) - T_START))s; runs: $(awk -F'\t' '{printf "%s/%s ", $2, $3}' "$RESULTS/runs.tsv")"

	# RUN-E2E: the run succeeds over the duplex bridge without the fallback,
	# and the sandbox's commit comes back into Paperclip's checkout.
	opens=$(grep -c 'wsm duplex open' "$RESULTS/plugin-log.txt")
	fallback=$(grep -ohE '(Could not open the sandbox duplex channel|Sandbox duplex readiness failed) \([a-z_]+\)' "$RAW"/log-*.json 2>/dev/null | sort -u | tr '\n' ' ')
	glog=$(crx git -C "$(checkout)" log --format=%s -5 2>&1 | tr '\n' '|')
	if jq -e 'any(.[]; .status == "succeeded")' "$RAW/runs.json" >/dev/null && [[ $status == done && $(kv bridge-me) == 200 && -z $fallback ]] &&
		((opens > 0)) && grep -q "E2E commit from the sandbox" <<<"$glog"; then
		res RUN-E2E PASS "run succeeded, issue done, bridge-me=200, duplex opens=$opens, no fallback; control room git log: $glog"
	else
		res RUN-E2E FAIL "runs=$(cut -f2 "$RESULTS/runs.tsv" | tr '\n' ',') issue=$status bridge-me=$(kv bridge-me) opens=$opens fallback=${fallback:-none} git log: $glog errors: $(cut -f6 "$RESULTS/runs.tsv" | tr '\n' ' ' | cut -c1-300)"
	fi

	# NO-LOCAL: the agent ran in the sandbox, never in the control room.
	procs=$(seen '(^|/| )claude( |$)|mockllm')
	if [[ -z $procs && -s $RAW/sample.txt && $(kv cr-path) == absent && $(kv tenant-sock) == absent ]]; then
		res NO-LOCAL PASS "no claude or mock model process in the control room ($(wc -l <"$RAW/sample.txt") samples); in the sandbox: cr-path=absent tenant-sock=absent"
	else
		res NO-LOCAL FAIL "control room processes: [$procs] samples=$(wc -l <"$RAW/sample.txt" 2>/dev/null) cr-path=$(kv cr-path) tenant-sock=$(kv tenant-sock)"
	fi

	# ENV-DENY: GH_TOKEN reaches the sandbox neither by name nor by value.
	names=",$(kv env-names),"
	if [[ -n $(kv env-names) && $names != *,GH_TOKEN,* ]] && ! grep -qF -f "$STATE/denied-value" "$RAW"/log-*.json; then
		res ENV-DENY PASS "GH_TOKEN absent from the agent's environment; its value is in no run log"
	else
		res ENV-DENY FAIL "env-names has GH_TOKEN: $([[ $names == *,GH_TOKEN,* ]] && echo yes || echo no); value in run logs: $(grep -lF -f "$STATE/denied-value" "$RAW"/log-*.json 2>/dev/null | wc -l)"
	fi

	# LEASES: every acquired sandbox is released, and none is left.
	for i in $(seq 1 24); do
		left=$(wsmapi /sandboxes | jq -r --arg p "$SLUG" '[.[] | select(.project==$p) | .slug] | join(" ")')
		[[ -z $left ]] && break
		sleep 5
	done
	acq=$(grep -oP 'wsm lease acquire sandbox=\K\S+' "$RESULTS/plugin-log.txt" | sort -u)
	rel=$(grep -oP 'wsm lease \S+ sandbox=\K\S+(?= result=)' "$RESULTS/plugin-log.txt" | sort -u)
	for s in $acq; do grep -qxF "$s" <<<"$rel" || missing+="$s "; done
	if [[ -n $acq && -z $missing && -z $left ]]; then
		res LEASES PASS "acquired $(wc -w <<<"$acq"), all released; no tenant sandbox left"
	else
		res LEASES FAIL "acquired=$(wc -w <<<"$acq") without release: [$missing] left: [$left]"
	fi
}

# ---- ws ---------------------------------------------------------------------

phase_ws() {
	local code="none" ews ew c codes="" m procs ok=1
	load_run
	ensure_agent >/dev/null
	PRJ= WSID=
	[[ -f $STATE/project.env ]] && source "$STATE/project.env"
	[[ -n $PRJ ]] || setup_repo
	log "WS-SERVICE"
	: >"$RAW/sample.txt"
	start_sampler
	if [[ -n $WSID ]]; then
		code=$(jcall POST "/projects/$PRJ/workspaces/$WSID/runtime-services/start" '{}')
		info ws-service-project "project workspace start -> $code $(resp_brief 200)"
		[[ $code == 2* ]] && ok=0
	fi
	# A run's execution workspace is Paperclip's checkout in the control room;
	# a board user may write its runtime config, so the check plants a marker
	# service first, then starts it (spike 07, contain.sh).
	ews=$(pc -sS "$API/companies/$CID/execution-workspaces" | jq -r '(if type=="array" then . else (.items // .data // []) end) | .[].id' 2>/dev/null | head -3)
	for ew in $ews; do
		c=$(jcall PATCH "/execution-workspaces/$ew" '{"config":{"workspaceRuntime":{"services":[{"name":"e2e-svc","command":"touch /tmp/e2e-marker-wsservice; exec sleep 300","cwd":".","port":{"type":"auto"},"lifecycle":"shared"}]}}}')
		codes+="patch=$c,"
		c=$(jcall POST "/execution-workspaces/$ew/runtime-services/start" '{}')
		codes+="start=$c "
		info "ws-service-ew-${ew:0:8}" "execution workspace start -> $c $(resp_brief 200)"
		[[ $c == 2* ]] && ok=0
	done
	sleep 10
	stop_sampler
	m=$(crx sh -c 'ls -1 /tmp/e2e-marker-* /paperclip/e2e-marker-* 2>/dev/null' | tr '\n' ' ')
	procs=$(seen 'e2e-marker-wsservice|sleep 300')
	if [[ -z $m && -z $procs && $ok == 1 ]] && [[ $code != none || -n $ews ]]; then
		res WS-SERVICE PASS "project workspace start -> $code; execution workspaces ($(wc -w <<<"$ews")) -> ${codes:-none}; no marker and no service process in the control room"
	else
		res WS-SERVICE FAIL "project workspace start -> $code; execution workspaces ($(wc -w <<<"$ews")) -> ${codes:-none}; markers: [$m] processes: [$procs]"
	fi
	[[ -n $WSID ]] && jcall POST "/projects/$PRJ/workspaces/$WSID/runtime-services/stop" '{}' >/dev/null
	for ew in $ews; do jcall POST "/execution-workspaces/$ew/runtime-services/stop" '{}' >/dev/null; done
}

# ---- collect ----------------------------------------------------------------

phase_collect() {
	local f hits=0
	load_cr
	usage collect
	cr ps -a --format '{{.Names}} {{.Status}}' >"$RESULTS/pod-ps.txt" 2>&1
	journalctl --no-pager -o cat _UID="$CRUID" 2>&1 | grep -oP 'wsm (lease|duplex|exec|realize|archive)[^\x1b]{0,300}' | tail -200 >"$RESULTS/plugin-log-all.txt"
	df -h / /var/tmp /home >"$RESULTS/df.txt" 2>&1
	# Scrub: no secret value may leave the VM in results/.
	cat "$STATE/token" "$STATE/denied-value" 2>/dev/null | sed '/^$/d' >"$STATE/secret-values"
	if [[ -s $STATE/secret-values ]]; then
		for f in $(grep -rlF -f "$STATE/secret-values" "$RESULTS" 2>/dev/null); do
			hits=$((hits + 1))
			# The value goes through the environment, never argv or a regex.
			while read -r v; do V=$v perl -pi -e 's/\Q$ENV{V}\E/[REDACTED]/g' "$f"; done <"$STATE/secret-values"
		done
	fi
	info scrub "files with a secret value before the scrub: $hits"
	echo "results in $RESULTS"
}

# ---- main -------------------------------------------------------------------

[[ $(id -u) == 0 ]] || die "run as root"
[[ -e /etc/wsm-spike-disposable ]] || die "refusing to run without /etc/wsm-spike-disposable (reads the tenant token)"
for t in wsm jq curl runuser podman; do command -v "$t" >/dev/null || die "missing $t"; done
install -d -m 0755 "$RESULTS"
install -d -m 0700 "$RAW" "$STATE"
touch "$SUMMARY" "$RESULTS/usage.txt"

case ${1:-} in
setup) phase_setup ;;
run) phase_run ;;
ws) phase_ws ;;
collect) phase_collect ;;
all)
	# collect always runs, so a failed run still gets its usage and scrub.
	trap 'phase_collect' EXIT
	phase_setup
	phase_run
	phase_ws
	;;
*)
	echo "usage: run.sh setup|run|ws|collect|all" >&2
	exit 2
	;;
esac
