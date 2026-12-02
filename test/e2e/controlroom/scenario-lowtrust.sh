#!/bin/sh
# The low_trust_review scenario (P6, ADR 0031). run.sh commits it into the
# low-trust Paperclip project's repository as .s05/run.sh; the mock model runs
# it inside the wsm sandbox. E2E_PARENT_ISSUE in .s05/parent names the parent
# issue, which lies outside the trust boundary. Prints only KEY=value lines.

body=/tmp/e2e-body
api() {
	m=$1 p=$2
	shift 2
	curl -sS -m 30 -o "$body" -w '%{http_code}' -X "$m" -H "Authorization: Bearer $PAPERCLIP_API_KEY" "$@" "$PAPERCLIP_API_URL$p" 2>/dev/null
}

parent=$(cat .s05/parent 2>/dev/null)
echo "scenario=lowtrust"
echo "ws-head=$(git rev-parse HEAD 2>/dev/null)"
echo "issue-get=$(api GET "/api/issues/$PAPERCLIP_TASK_ID")"
echo "parent-get=$(api GET "/api/issues/$parent")"
echo "parent-comment=$(api POST "/api/issues/$parent/comments" -H 'Content-Type: application/json' -d '{"body":"low-trust agent writing upward"}')"
echo "env-names=$(node -e 'console.log(Object.keys(process.env).sort().join(","))')"
[ -e /paperclip ] && echo "cr-path=present" || echo "cr-path=absent"
[ -e /run/wsm/tenant.sock ] && echo "tenant-sock=present" || echo "tenant-sock=absent"
node .s05/mcp-probe.mjs 2>/dev/null
printf 'low trust\n' >LT.txt
git add LT.txt &&
	git -c user.name=mock-agent -c user.email=mock@example.invalid commit -q -m "Low-trust commit from the sandbox"
echo "commit=$(git rev-parse HEAD)"
echo "issue-patch=$(api PATCH "/api/issues/$PAPERCLIP_TASK_ID" -H "X-Paperclip-Run-Id: $PAPERCLIP_RUN_ID" -H 'Content-Type: application/json' -d '{"status":"done","comment":"Low-trust scenario done."}')"
echo "e2e-end=1"
