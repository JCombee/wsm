#!/bin/sh
# The control room's end-to-end scenario. run.sh commits it into the Paperclip
# project's repository as .s05/run.sh; the mock model runs that path as its
# only Bash call, inside the wsm sandbox, in the workspace root. It prints
# only KEY=value lines: names, codes and hashes, never a value.

body=/tmp/e2e-body
# api <method> <path> [curl args...] prints the HTTP status of a bridge call.
api() {
	m=$1 p=$2
	shift 2
	curl -sS -m 30 -o "$body" -w '%{http_code}' -X "$m" -H "Authorization: Bearer $PAPERCLIP_API_KEY" "$@" "$PAPERCLIP_API_URL$p" 2>/dev/null
}

echo "scenario=e2e"
echo "ws-head=$(git rev-parse HEAD 2>/dev/null)"
echo "issue-get=$(api GET "/api/issues/$PAPERCLIP_TASK_ID")"
echo "bridge-me=$(api GET /api/agents/me)"
echo "env-names=$(node -e 'console.log(Object.keys(process.env).sort().join(","))')"
# The run's sandbox is a wsm sandbox: no control room path, no Podman socket.
[ -e /paperclip ] && echo "cr-path=present" || echo "cr-path=absent"
[ -e /run/wsm/tenant.sock ] && echo "tenant-sock=present" || echo "tenant-sock=absent"
# The MCP servers Paperclip hands the run, and whether they answer from here.
node .s05/mcp-probe.mjs 2>/dev/null
printf 'hello from the sandbox\n' >E2E.txt
git add E2E.txt &&
	git -c user.name=mock-agent -c user.email=mock@example.invalid commit -q -m "E2E commit from the sandbox"
echo "commit=$(git rev-parse HEAD)"
echo "issue-patch=$(api PATCH "/api/issues/$PAPERCLIP_TASK_ID" -H "X-Paperclip-Run-Id: $PAPERCLIP_RUN_ID" -H 'Content-Type: application/json' -d '{"status":"done","comment":"E2E scenario done."}')"
echo "e2e-end=1"
