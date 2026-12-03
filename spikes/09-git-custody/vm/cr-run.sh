#!/usr/bin/env bash
# Spike 09: one Paperclip run on a project whose workspace is the control
# room's bare origin, which the code bundle filled. Uses spike 07's helpers,
# company and agent (spike 07's e2e.sh file creates them first). Prints
# KEY=value lines for run.sh; raw logs stay in /root/s09/raw.
#
#   bash cr-run.sh <origin path in the control room>
set -uo pipefail
cd /
S9VM=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../../07-control-room/vm/common.sh
source "$S9VM/../../07-control-room/vm/common.sh"
ORIGIN=${1:?origin}
RAW=/root/s09/raw/cr-run
rm -rf "$RAW"
mkdir -p "$RAW"
chmod 0700 /root/s09/raw
ACTIVE='queued|running|starting|preparing|finalizing|scheduled_retry'

# shellcheck disable=SC1091
source "$STATE/e2e.env" 2>/dev/null
if [[ -z ${CID:-} || -z ${AID:-} ]]; then
	echo "cr-error=no company or agent from spike 07's e2e"
	exit 1
fi

runs_json() {
	pc -sS "$API/companies/$CID/heartbeat-runs?agentId=$AID" |
		jq -c '(if type=="array" then . else (.items // .runs // .data // []) end)'
}

code=$(jcall POST "/companies/$CID/projects" "{\"name\":\"s09-custody-$(date +%s)\",\"status\":\"in_progress\",\"workspace\":{\"name\":\"s09-origin\",\"sourceType\":\"git_repo\",\"repoUrl\":\"file://$ORIGIN\",\"isPrimary\":true}}")
PID_=$(jq -r '.id // empty' "$RAW/resp.json")
echo "cr-project=$code ${PID_:-none}"
[[ -n $PID_ ]] || exit 1

before=$(runs_json | jq -r '[.[].id] | join(" ")')
T_START=$(date +%s)
code=$(jcall POST "/companies/$CID/issues" "$(jq -nc --arg p "$PID_" --arg a "$AID" --arg t "[s09] S5 custody $(date +%s)" \
	'{title:$t, description:"Run the scenario script .s05/run.sh.", status:"todo", projectId:$p, assigneeAgentId:$a}')")
IID=$(jq -r '.id // empty' "$RAW/resp.json")
echo "cr-issue=$code"
last="" stable=0
for _ in $(seq 1 120); do
	runs_json | jq -c --arg before "$before" '[.[] | select(.id as $id | ($before | split(" ") | index($id)) | not)]' >"$RAW/runs.json"
	r=$(jq -r 'map(.status) | join(",")' "$RAW/runs.json")
	[[ $r != "$last" ]] && {
		log "runs [$r] after $(($(date +%s) - T_START))s" >&2
		last=$r
	}
	if [[ -n $r ]] && ! grep -qE "$ACTIVE" <<<"$r"; then
		stable=$((stable + 1))
		((stable >= 3)) && break
	else
		stable=0
	fi
	sleep 5
done
echo "cr-runs=$(jq -r 'map(.status) | join(",")' "$RAW/runs.json") after $(($(date +%s) - T_START))s"
echo "cr-issue-status=$(pc -sS "$API/issues/$IID" | jq -r .status)"
for rid in $(jq -r '.[].id' "$RAW/runs.json"); do
	pc -sS "$API/heartbeat-runs/$rid/log?offset=0&limitBytes=8000000" >"$RAW/log-$rid.json"
done
# The scenario's KEY=value lines, out of Paperclip's NDJSON run logs, one
# file per run (a run's log can hold a line twice: the stdout chunk and the
# result event).
run_kv() {
	jq -r '
		(.content // "") | split("\n") | map(fromjson? | .chunk? | strings) | join("")
		| split("\n")[]
		| if startswith("{") then ((fromjson? | [.. | strings] | .[] | split("\n")[]) // .) else . end
		| sub("^\\s+"; "")' "$1" 2>/dev/null |
		grep -oE '^(scenario|commit|commit-tree|custody-[a-z_-]+|s07-end)=.*'
}
: >"$RAW/run-kv.txt"
calls_all=0
for f in "$RAW"/log-*.json; do
	[[ -e $f ]] || continue
	run_kv "$f" >>"$RAW/run-kv.txt"
	# Paperclip may wake the agent more than once, and every run calls the
	# MCP: the audit check needs the calls of all runs, not of the first.
	c=$(run_kv "$f" | sed -n 's/^custody-calls=//p' | head -1)
	calls_all=$((calls_all + ${c:-0}))
done
awk -F= '!seen[$1]++' "$RAW/run-kv.txt" | sed 's/^/run-/'
echo "run-custody-calls-all=$calls_all"
cr_log_since "$T_START" | grep -F '[plugin]' | grep -oE 's07 lease acquire sandbox=t[a-z0-9]{10}' | sort -u | sed 's/^.*sandbox=/run-sandbox=/' | head -3
