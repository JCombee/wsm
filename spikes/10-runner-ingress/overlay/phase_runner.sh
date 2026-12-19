# ---- runner (spike 10) --------------------------------------------------------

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
	journalctl --no-pager -o cat _UID="$CRUID" 2>&1 | grep -E 'spike ingress|wsm (exec|duplex|archive)' | tail -300 >"$RESULTS/plugin-log-runner.txt"
}
