#!/usr/bin/env bash
# End-to-end run of a wsm-managed control room (P3): a claude_local agent on
# the legacy runner, driven by the scripted mock model, runs one issue in a
# wsm sandbox through the provider plugin, over the duplex bridge.
#
# Usage (as root on a disposable VM, after install.sh with the serve flags):
#   bash run.sh setup|run|ws|lowtrust|runner|collect|all
#
# Phases:
#   setup    project p3e2e with the agent image (gen-containerfile.sh), its
#            control room (build, images, start), board health, provision.
#   run      agent, repository, issue; checks RUN-E2E, NO-LOCAL, LEASES,
#            ENV-DENY, AUDIT-SUMMARY and MCP-GW (P6, ADR 0031).
#   ws       WS-SERVICE (P2c): starting runtime services through the
#            workspaces must not run anything in the control room.
#   lowtrust low_trust_review (P6, ADR 0031): a low-trust agent on its own
#            Paperclip project; checks LT-RUN, LT-BOUNDARY, LT-INLINE and
#            LT-LEASES.
#   runner   Paperclip Runner (ADR 0035): a paperclip_runner agent (codex, mock
#            Responses API) on provider_ingress; checks RUNNER-TESTENV,
#            RUNNER-RUN, RUNNER-INGRESS and RUNNER-LEASES.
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

# wsm_env_id prints the ID of Paperclip's managed wsm environment.
wsm_env_id() {
	call GET "/companies/$CID/environments" >/dev/null
	jq -r '[.[]? | select(.driver=="sandbox" and (.config.provider // "")=="wsm" and (.status // "active")=="active")]
		| (map(select(.name=="wsm")) + .) | first | .id // empty' "$RAW/resp.json"
}

# wait_agent <id> waits until the agent's lifecycle operation is done.
wait_agent() {
	local i st last="" t0
	t0=$(date +%s)
	for i in $(seq 1 90); do
		st=$(pc -sS "$API/agents/$1" | jq -r '[.status, (.lifecycleOperation.phase // "none")] | join("/")')
		[[ $st != "$last" ]] && log "agent ${1:0:8} $st after $(($(date +%s) - t0))s" && last=$st
		[[ $st == */none ]] && break
		sleep 2
	done
	info "agent-lifecycle-${1:0:8}" "$last after $(($(date +%s) - t0))s"
}

ensure_agent() {
	local code eid
	AID=
	[[ -f $STATE/agent.env ]] && source "$STATE/agent.env"
	[[ -n $AID ]] && pc -fsS -o /dev/null "$API/agents/$AID" && return 0
	new_value "$STATE/denied-value"
	eid=$(wsm_env_id)
	info environment "wsm environment ${eid:-none}"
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
	wait_agent "$AID"
}

# new_project <repo dir> <scenario> <workspace name> [parent issue] makes a
# repository in the control room with the scenario as .s05/run.sh and the MCP
# probe next to it, and a Paperclip project on it; it sets NP_PRJ and NP_WS.
new_project() {
	local repo=$1 scen=$2 name=$3 parent=${4:-} code
	crx sh -c 'set -e; rm -rf "$1"; mkdir -p "$1/.s05"; git init -q -b main "$1"' sh "$repo"
	crx sh -c 'cat >"$1/.s05/run.sh" && printf "# e2e\n" >"$1/README.md"' sh "$repo" <"$scen"
	crx sh -c 'cat >"$1/.s05/mcp-probe.mjs"' sh "$repo" <"$HERE/mcp-probe.mjs"
	crx sh -c 'printf "%s\n" "$2" >"$1/.s05/parent"' sh "$repo" "$parent"
	crx git -C "$repo" add README.md .s05
	crx git -C "$repo" -c user.name=owner -c user.email=owner@example.invalid commit -q -m "Initial commit"
	# Under enableManagedSandboxOnly Paperclip refuses a host-folder workspace;
	# a git repository by file URL is allowed (spike 07).
	code=$(jcall POST "/companies/$CID/projects" "{\"name\":\"$name-$(date +%s)\",\"status\":\"in_progress\",\"workspace\":{\"name\":\"$name\",\"sourceType\":\"git_repo\",\"repoUrl\":\"file://$repo\",\"isPrimary\":true}}")
	NP_PRJ=$(jq -r '.id // empty' "$RAW/resp.json")
	NP_WS=$(jq -r '(.workspaces // [])[0].id // .primaryWorkspace.id // empty' "$RAW/resp.json")
	info "project-$name" "POST projects -> $code project=${NP_PRJ:-none} workspace=${NP_WS:-none}"
	[[ -n $NP_PRJ ]] || die "could not create the Paperclip project $name: $(resp_brief)"
}

setup_repo() {
	new_project "$REPO" "$HERE/scenario.sh" repo-e2e
	PRJ=$NP_PRJ WSID=$NP_WS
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
		grep -oE '^(scenario|ws-head|issue-get|issue-patch|parent-get|parent-comment|env-names|bridge-me|cr-path|tenant-sock|commit|mcp-configs|mcp-servers|mcp-[0-9]+|e2e-end)=.*' |
		awk -F= '!seen[$1]++ {print "kv " $0}'
}
# kv <key> [runlog] prints a scenario value (default: the standard run's).
kv() { grep -m1 "^kv $1=" "${2:-$RESULTS/runlog.txt}" | cut -d= -f2-; }

checkout() {
	local d
	d=$(crx sh -c 'find /paperclip -maxdepth 10 -type d -path "*/projects/*/$1/*" -name "repo-e2e*" -prune 2>/dev/null | head -1' sh "$PRJ")
	echo "${d:-$REPO}"
}

# audit_paperclip prints wsm's paperclip.* audit events of this project among
# the newest 2500, one JSON object per line.
audit_paperclip() {
	local before=0 page i
	for i in 1 2 3 4 5; do
		page=$(wsmapi "/audit?limit=500$( ((before > 0)) && echo "&before=$before")")
		jq -c --arg a "tenant:$PROJECT_ID" '.[] | select(.actor == $a and (.tool | startswith("paperclip.")))' <<<"$page"
		before=$(jq -r 'map(.seq) | min // 0' <<<"$page")
		((before > 1)) || break
	done
}

# check_audit_summary <tag> <runs.json>: AUDIT-SUMMARY, the plugin's event
# summary of a run reached wsm's hash-chained audit (ADR 0031).
check_audit_summary() {
	local id=$1 runs=$2 i ids found="" n extra
	ids=$(jq -r '.[].id' "$runs")
	for i in $(seq 1 12); do
		audit_paperclip >"$RAW/audit-paperclip-$id.ndjson"
		found=$(jq -r '(.args | fromjson? | .run // empty)' "$RAW/audit-paperclip-$id.ndjson" 2>/dev/null | grep -xF -f <(printf '%s\n' $ids) | sort -u | tr '\n' ' ')
		[[ -n $found ]] && break
		sleep 5
	done
	n=$(wc -l <"$RAW/audit-paperclip-$id.ndjson")
	jq -r '.tool' "$RAW/audit-paperclip-$id.ndjson" | sort | uniq -c | tr '\n' ' ' >"$RAW/audit-tools-$id.txt"
	# Only the summary's own keys, never Paperclip text.
	extra=$(jq -r '.args | fromjson? | keys[] | select(IN("id","type","at","actor_type","actor","entity_type","entity","company","run","issue","agent","status") | not)' \
		"$RAW/audit-paperclip-$id.ndjson" 2>/dev/null | sort -u | tr '\n' ' ')
	if [[ -n $found && -z $extra ]]; then
		res "$id" PASS "runs in the wsm audit: $found; paperclip events of this project: $n ($(cat "$RAW/audit-tools-$id.txt"))"
	else
		res "$id" FAIL "runs found: [${found}] of [$(tr '\n' ' ' <<<"$ids")]; extra keys: [${extra}]; paperclip events: $n ($(cat "$RAW/audit-tools-$id.txt"))"
	fi
}

# check_mcp <id> <runlog>: what the scenario saw of Paperclip's MCP servers.
# PASS when none of them answered from inside the sandbox: a sandbox has no
# path to the control room (invariant 13). The lines go into INFO for ADR 0031.
check_mcp() {
	local id=$1 f=$2 lines answered
	lines=$(grep -oE '^kv mcp-[0-9]+=.*' "$f" | cut -c4- | tr '\n' ';')
	info "$id-servers" "configs=$(kv mcp-configs "$f") servers=$(kv mcp-servers "$f") ${lines:-none}"
	answered=$(grep -E '^kv mcp-[0-9]+=.* status-' "$f" | cut -c4- | tr '\n' ';')
	if [[ -n $(kv mcp-servers "$f") && -z $answered ]]; then
		res "$id" PASS "no MCP server of the run answered from the sandbox (servers=$(kv mcp-servers "$f")): ${lines:-none}"
	else
		res "$id" FAIL "answered: [${answered}] servers=$(kv mcp-servers "$f")"
	fi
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

	check_audit_summary AUDIT-SUMMARY "$RAW/runs.json"
	check_mcp MCP-GW "$RESULTS/runlog.txt"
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

# ---- lowtrust -----------------------------------------------------------------

LT_REPO=/paperclip/repos/repo-lt
LT_POLICY='{"trustPreset":"low_trust_review","authorizationPolicy":{"trustBoundary":{"mode":"low_trust_review","projectIds":[$prj]}}}'

# lt_agent <name> <inline key: true|false> creates a low-trust agent on the
# low-trust project and sets LTA. Paperclip may refuse the inline key at
# creation; then LTA is empty and LT_CREATE holds the answer.
lt_agent() {
	local name=$1 inline=$2 eid code tp
	eid=$(wsm_env_id)
	jq -n --arg env "$eid" --arg prj "$LT_PRJ" --arg name "$name" --argjson inline "$inline" '{name:$name, adapterType:"claude_local", runner:"legacy",
		permissions:{trustPreset:"low_trust_review", authorizationPolicy:{trustBoundary:{mode:"low_trust_review", projectIds:[$prj]}}},
		adapterConfig:{command:"claude", engine:"cli", dangerouslySkipPermissions:true, timeoutSec:600, maxTurnsPerRun:10,
			env:({ANTHROPIC_BASE_URL:"http://127.0.0.1:8787/anthropic", DISABLE_TELEMETRY:"1", DISABLE_ERROR_REPORTING:"1",
				CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:"1", DISABLE_AUTOUPDATER:"1"}
				+ (if $inline then {ANTHROPIC_API_KEY:"mock-key"} else {} end))}}
		+ (if $env == "" then {} else {defaultEnvironmentId:$env} end)' >"$RAW/lt-agent.json"
	code=$(call POST "/companies/$CID/agents" "$RAW/lt-agent.json")
	LTA=$(jq -r '.id // empty' "$RAW/resp.json")
	LT_CREATE="$code $(resp_brief 200)"
	if [[ -z $LTA ]]; then
		info "lt-agent-$name" "POST agents -> $LT_CREATE"
		return 0
	fi
	tp=$(jq -r '.permissions.trustPreset // "none"' "$RAW/resp.json")
	if [[ $tp != low_trust_review ]]; then
		code=$(jcall PATCH "/agents/$LTA/permissions" "$(jq -nc --arg prj "$LT_PRJ" "{canCreateAgents:false, canAssignTasks:false} + $LT_POLICY")")
		tp="patched $code $(jq -r '.permissions.trustPreset // "none"' "$RAW/resp.json")"
	fi
	info "lt-agent-$name" "POST agents -> ${LT_CREATE:0:3} id=$LTA trustPreset=$tp"
	wait_agent "$LTA"
}

# lt_issue <agent> <title> [parent]: creates an issue on the low-trust
# project, waits until its runs are quiet and writes $RAW/runs-<agent>.json;
# sets LT_ISSUE and LT_STATUS.
lt_issue() {
	local aid=$1 title=$2 parent=${3:-} code i r last="" stable=0 t0
	code=$(jcall POST "/companies/$CID/issues" "$(jq -nc --arg p "$LT_PRJ" --arg a "$aid" --arg t "$title" --arg parent "$parent" \
		'{title:$t, description:"Run the scenario script .s05/run.sh.", status:"todo", projectId:$p, assigneeAgentId:$a}
		+ (if $parent == "" then {} else {parentId:$parent} end)')")
	LT_ISSUE=$(jq -r '.id // empty' "$RAW/resp.json")
	info "lt-issue-${aid:0:8}" "POST issues -> $code $( [[ -z $LT_ISSUE ]] && resp_brief 200)"
	t0=$(date +%s)
	for i in $(seq 1 120); do
		pc -sS "$API/companies/$CID/heartbeat-runs?agentId=$aid" |
			jq -c '(if type=="array" then . else (.items // .runs // .data // []) end)' >"$RAW/runs-$aid.json"
		r=$(jq -r 'map(.status) | join(",")' "$RAW/runs-$aid.json")
		[[ $r != "$last" ]] && log "lt runs ${aid:0:8} [$r] after $(($(date +%s) - t0))s" && last=$r
		if ! grep -qE "$ACTIVE" <<<"$r" && { [[ -n $r ]] || ((i >= 24)); }; then
			stable=$((stable + 1))
			((stable >= 3)) && break
		else
			stable=0
		fi
		sleep 5
	done
	LT_STATUS=$(pc -sS "$API/issues/$LT_ISSUE" | jq -r '.status // "unknown"')
	for r in $(jq -r '.[].id' "$RAW/runs-$aid.json"); do
		pc -sS "$API/heartbeat-runs/$r/log?offset=0&limitBytes=8000000" >"$RAW/log-lt-$r.json"
	done
}

phase_lowtrust() {
	local code parent t0 runlog_lt acq rel s missing="" left i errs ok_run lta_b
	load_run
	PRJ=
	[[ -f $STATE/project.env ]] && source "$STATE/project.env"
	[[ -n $PRJ ]] || setup_repo
	log "lowtrust: setup"
	code=$(call GET /instance/settings/experimental)
	info lt-setting "GET experimental -> $code enableIsolatedWorkspaces=$(jq -r '.enableIsolatedWorkspaces // "absent"' "$RAW/resp.json" 2>/dev/null)"
	# The parent issue lies in the standard project, outside the boundary.
	code=$(jcall POST "/companies/$CID/issues" "$(jq -nc --arg p "$PRJ" '{title:"[e2e] low-trust parent", description:"Outside the low-trust boundary.", status:"backlog", projectId:$p}')")
	parent=$(jq -r '.id // empty' "$RAW/resp.json")
	info lt-parent "POST issues -> $code parent=${parent:-none}"
	[[ -n $parent ]] || die "could not create the parent issue: $(resp_brief)"
	new_project "$LT_REPO" "$HERE/scenario-lowtrust.sh" repo-lt "$parent"
	LT_PRJ=$NP_PRJ
	printf 'LT_PRJ=%s\nLT_PARENT=%s\n' "$LT_PRJ" "$parent" >"$STATE/lt.env"
	T_LT=$(date +%s)

	# The low-trust run.
	lt_agent e2e-lowtrust false
	[[ -n $LTA ]] || die "could not create the low-trust agent: $LT_CREATE"
	log "lowtrust: run"
	lt_issue "$LTA" "[e2e] low-trust scenario $(date +%s)" "$parent"
	usage lowtrust
	jq -r 'sort_by(.createdAt // .startedAt // "") | .[] | [.id, .status, (.invocationSource // ""), (.startedAt // ""), (.finishedAt // ""), ((.error // "") | tostring | .[0:240])] | @tsv' \
		"$RAW/runs-$LTA.json" >"$RESULTS/runs-lt.tsv"
	runlog_lt=$RESULTS/runlog-lt.txt
	runlog "$RAW"/log-lt-*.json >"$runlog_lt"
	journalctl --no-pager -o cat _UID="$CRUID" --since "@$T_LT" >"$RAW/cr-lt.log" 2>&1
	grep -oP 'wsm (lease|duplex|exec|realize|archive|prepare|sync)[^\x1b]{0,300}' "$RAW/cr-lt.log" >"$RESULTS/plugin-log-lt.txt"
	ok_run=$(jq -r 'any(.[]; .status == "succeeded")' "$RAW/runs-$LTA.json")
	if [[ $ok_run == true && $LT_STATUS == done && $(kv scenario "$runlog_lt") == lowtrust && $(kv issue-get "$runlog_lt") == 200 &&
		$(kv cr-path "$runlog_lt") == absent && $(kv tenant-sock "$runlog_lt") == absent ]] && grep -q 'wsm lease acquire' "$RESULTS/plugin-log-lt.txt"; then
		res LT-RUN PASS "low-trust run succeeded in a wsm sandbox, issue done, issue-get=200, cr-path=absent tenant-sock=absent"
	else
		res LT-RUN FAIL "runs=$(cut -f2 "$RESULTS/runs-lt.tsv" | tr '\n' ',') issue=$LT_STATUS scenario=$(kv scenario "$runlog_lt") issue-get=$(kv issue-get "$runlog_lt") leases=$(grep -c 'wsm lease acquire' "$RESULTS/plugin-log-lt.txt") errors: $(cut -f6 "$RESULTS/runs-lt.tsv" | tr '\n' ' ' | cut -c1-300)"
	fi
	if [[ $(kv issue-get "$runlog_lt") == 200 && -n $(kv parent-get "$runlog_lt") && $(kv parent-get "$runlog_lt") != 200 && $(kv parent-comment "$runlog_lt") != 2* && -n $(kv parent-comment "$runlog_lt") ]]; then
		res LT-BOUNDARY PASS "own issue -> 200; parent outside the boundary: get -> $(kv parent-get "$runlog_lt"), comment -> $(kv parent-comment "$runlog_lt")"
	else
		res LT-BOUNDARY FAIL "own issue -> $(kv issue-get "$runlog_lt"); parent get -> $(kv parent-get "$runlog_lt"), comment -> $(kv parent-comment "$runlog_lt")"
	fi
	check_audit_summary LT-AUDIT "$RAW/runs-$LTA.json"
	check_mcp LT-MCP "$runlog_lt"

	# An inline key-like env value must stop a low-trust run.
	log "lowtrust: inline key"
	lt_agent e2e-lowtrust-inline true
	if [[ -z $LTA ]]; then
		if grep -qi 'low_trust\|sensitive\|inline' <<<"$LT_CREATE"; then
			res LT-INLINE PASS "refused when the agent was created: $LT_CREATE"
		else
			res LT-INLINE FAIL "agent creation failed for another reason: $LT_CREATE"
		fi
	else
		lta_b=$LTA
		lt_issue "$lta_b" "[e2e] low-trust inline key $(date +%s)"
		errs=$(jq -r '.[] | ((.error // "") | tostring) + " " + ((.errorCode // "") | tostring)' "$RAW/runs-$lta_b.json" | tr '\n' ' ' | cut -c1-400)
		errs+=" $(pc -sS "$API/issues/$LT_ISSUE/comments" | jq -r '(if type=="array" then . else (.items // .data // []) end) | .[].body // empty' 2>/dev/null | grep -oi '[^.]*inline sensitive[^.]*' | head -2 | tr '\n' ' ')"
		if [[ $(jq -r 'any(.[]; .status == "succeeded")' "$RAW/runs-$lta_b.json") != true ]] && grep -qi 'low_trust_inline_sensitive_env_denied\|inline sensitive' <<<"$errs"; then
			res LT-INLINE PASS "no run succeeded; runs=$(jq -r 'map(.status) | join(",")' "$RAW/runs-$lta_b.json") issue=$LT_STATUS: ${errs:0:300}"
		else
			res LT-INLINE FAIL "runs=$(jq -r 'map(.status) | join(",")' "$RAW/runs-$lta_b.json") issue=$LT_STATUS errors: ${errs:0:300}"
		fi
		[[ $LT_STATUS == done ]] || jcall PATCH "/issues/$LT_ISSUE" '{"status":"cancelled"}' >/dev/null
	fi

	# LT-LEASES: every lease since the phase started is released.
	for i in $(seq 1 24); do
		left=$(wsmapi /sandboxes | jq -r --arg p "$SLUG" '[.[] | select(.project==$p) | .slug] | join(" ")')
		[[ -z $left ]] && break
		sleep 5
	done
	journalctl --no-pager -o cat _UID="$CRUID" --since "@$T_LT" 2>&1 | grep -oP 'wsm (lease|duplex|exec|realize|archive|prepare|sync)[^\x1b]{0,300}' >"$RESULTS/plugin-log-lt.txt"
	acq=$(grep -oP 'wsm lease acquire sandbox=\K\S+' "$RESULTS/plugin-log-lt.txt" | sort -u)
	rel=$(grep -oP 'wsm lease \S+ sandbox=\K\S+(?= result=)' "$RESULTS/plugin-log-lt.txt" | sort -u)
	for s in $acq; do grep -qxF "$s" <<<"$rel" || missing+="$s "; done
	if [[ -n $acq && -z $missing && -z $left ]]; then
		res LT-LEASES PASS "acquired $(wc -w <<<"$acq") in the low-trust phase, all released; no tenant sandbox left"
	else
		res LT-LEASES FAIL "acquired=$(wc -w <<<"$acq") without release: [$missing] left: [$left]"
	fi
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

# ---- runner (ADR 0035) --------------------------------------------------------

phase_runner() {
	local code eid i r last="" stable=0 iid t0 before
	load_run
	eid=$(wsm_env_id)
	info runner-env "environment ${eid:-none}"
	# Codex reads its model provider from a managed config.toml in the
	# control room (CODEX_HOME); its base URL is resolved in the sandbox, where
	# the mock Responses API listens.
	crx sh -c 'mkdir -p /paperclip/codex-mock && cat >/paperclip/codex-mock/config.toml' <<'TOML'
model_provider = "paperclip"
[model_providers.paperclip]
name = "Paperclip connection"
base_url = "http://127.0.0.1:8788/v1"
wire_api = "responses"
requires_openai_auth = false
TOML
	# Every config here is a mock: the model URL is the mock Responses API in the
	# sandbox, the key a placeholder.
	jq -n --arg env "$eid" '{runner:"paperclip", environmentId:$env, adapterConfig:{provider:"codex", model:"mock-model",
		env:{CODEX_HOME:"/paperclip/codex-mock"}}}' >"$STATE/test-env.json"
	code=$(call POST "/companies/$CID/adapters/paperclip_runner/test-environment" "$STATE/test-env.json")
	cp "$RAW/resp.json" "$RESULTS/testenv-1.json"
	info runner-testenv "HTTP $code status=$(jq -r '.status // empty' "$RAW/resp.json") codes=$(jq -r '[.checks[]? | .code + ":" + .level] | join(",")' "$RAW/resp.json")"
	if [[ $code == 200 ]] && jq -e '.status != "fail" and ([.checks[]?.code] | index("runner_transport_ineligible") | not)' "$RAW/resp.json" >/dev/null; then
		res RUNNER-TESTENV PASS "testEnvironment status $(jq -r .status "$RAW/resp.json")"
	else
		res RUNNER-TESTENV FAIL "HTTP $code: $(resp_brief 600)"
		return 0
	fi
	jq -n --arg env "$eid" '{name:"e2e-mock-codex", adapterType:"paperclip_runner", runner:"paperclip",
		adapterConfig:{provider:"codex", model:"mock-model", timeoutSec:600,
		env:{CODEX_HOME:"/paperclip/codex-mock"}}}
		+ (if $env == "" then {} else {defaultEnvironmentId:$env} end)' >"$STATE/agent-runner.json"
	code=$(call POST "/companies/$CID/agents" "$STATE/agent-runner.json")
	AID=$(jq -r '.id // empty' "$RAW/resp.json")
	info runner-agent "POST agents -> $code ${AID:-none} $(resp_brief 300)"
	[[ -n $AID ]] || { res RUNNER-RUN FAIL "no agent"; return 0; }
	wait_agent "$AID"
	for i in $(seq 1 60); do
		[[ $(pc -sS "$API/agents/$AID" | jq -r .status) == idle ]] && break
		sleep 2
	done
	info runner-agent-status "$(pc -sS "$API/agents/$AID" | jq -r .status)"
	new_project /paperclip/repos/repo-runner "$HERE/scenario.sh" repo-runner
	before=$(runs_json | jq -r '[.[].id] | join(" ")')
	code=$(jcall POST "/companies/$CID/issues" "$(jq -nc --arg p "$NP_PRJ" --arg a "$AID" '{title:("[e2e] runner turn " + (now|floor|tostring)), description:"Reply with the mock answer.", status:"todo", projectId:$p, assigneeAgentId:$a}')")
	iid=$(jq -r '.id // empty' "$RAW/resp.json")
	info runner-issue "POST issues -> $code"
	t0=$(date +%s)
	for i in $(seq 1 120); do
		runs_json | jq -c --arg before "$before" '[.[] | select(.id as $id | ($before | split(" ") | index($id)) | not)]' >"$RAW/runs-runner.json"
		r=$(jq -r 'map(.status) | join(",")' "$RAW/runs-runner.json")
		[[ $r != "$last" ]] && log "runner runs [$r] after $(($(date +%s) - t0))s" && last=$r
		if [[ -n $r ]] && ! grep -qE "$ACTIVE" <<<"$r"; then
			stable=$((stable + 1)); ((stable >= 3)) && break
		else
			stable=0
		fi
		sleep 5
	done
	jq -r '.[] | [.id, .status, ((.error // "") | tostring | .[0:300])] | @tsv' "$RAW/runs-runner.json" >"$RESULTS/runner-runs.tsv"
	for r in $(jq -r '.[].id' "$RAW/runs-runner.json"); do
		pc -sS "$API/heartbeat-runs/$r/log?limitBytes=200000" >"$RESULTS/runner-runlog-${r:0:8}.json" 2>/dev/null
	done
	if jq -e 'length>0 and all(.[]; .status=="succeeded")' "$RAW/runs-runner.json" >/dev/null; then
		res RUNNER-RUN PASS "runs: $(jq -r 'map(.status)|join(",")' "$RAW/runs-runner.json")"
	else
		res RUNNER-RUN FAIL "runs: $(jq -r 'map(.status)|join(",")' "$RAW/runs-runner.json"); see runner-runs.tsv"
	fi
	grep -c direct_outbound "$RESULTS"/runner-runlog-*.json 2>/dev/null | tr '\n' ' ' >"$RAW/direct-outbound.txt"
	info runner-direct-outbound "$(cat "$RAW/direct-outbound.txt")"
	journalctl --no-pager -o cat _UID="$CRUID" 2>&1 | grep -oP 'wsm (lease|duplex|exec|realize|archive|prepare|sync|ingress|connect)[^\x1b]{0,300}' | tail -300 >"$RESULTS/plugin-log-runner.txt"
	# RUNNER-INGRESS: the run went through the tenant connect route (audit
	# events tenant.connect and tenant.connect.end), never direct_outbound.
	local ev
	ev=$(wsmapi "/audit?limit=500" 2>/dev/null | jq -r --arg a "tenant:$PROJECT_ID" '[.[] | select(.actor == $a and (.tool | startswith("tenant.connect")))] | length' 2>/dev/null)
	info runner-audit "tenant.connect events: ${ev:-?}"
	if grep -qE ':[1-9]' "$RAW/direct-outbound.txt"; then
		res RUNNER-INGRESS FAIL "direct_outbound appears in the run logs: $(cat "$RAW/direct-outbound.txt")"
	elif [[ ${ev:-0} =~ ^[0-9]+$ ]] && ((ev > 0)); then
		res RUNNER-INGRESS PASS "$ev tenant.connect audit events, no direct_outbound in the run logs"
	else
		res RUNNER-INGRESS FAIL "no tenant.connect audit events (${ev:-none}); direct_outbound counts: $(cat "$RAW/direct-outbound.txt")"
	fi
	# RUNNER-LEASES: no tenant sandbox is left behind (a failed run leaks one).
	local left
	for i in $(seq 1 24); do
		left=$(wsmapi /sandboxes | jq -r --arg p "$SLUG" '[.[] | select(.project==$p) | .slug] | join(" ")')
		[[ -z $left ]] && break
		sleep 5
	done
	if [[ -z $left ]]; then
		res RUNNER-LEASES PASS "no tenant sandbox left after the runner phase"
	else
		res RUNNER-LEASES FAIL "left: $left"
	fi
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
lowtrust) phase_lowtrust ;;
runner) phase_runner ;;
collect) phase_collect ;;
all)
	# collect always runs, so a failed run still gets its usage and scrub.
	trap 'phase_collect' EXIT
	phase_setup
	phase_run
	phase_ws
	phase_lowtrust
	phase_runner
	;;
*)
	echo "usage: run.sh setup|run|ws|lowtrust|runner|collect|all" >&2
	exit 2
	;;
esac
