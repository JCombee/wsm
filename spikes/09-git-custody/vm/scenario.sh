#!/bin/sh
# Spike 09's scenario for a Paperclip run, committed as .s05/run.sh in the
# test remote's main; the mock model runs "sh .s05/run.sh". It commits in the
# sandbox and asks wsm's custody, through the MCP, to push the branch. The
# MCP client is .s05/mcp.mjs; the token stays in the environment.
echo "scenario=custody"
top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "custody-error=no repository"; exit 0; }
cd "$top" || exit 0
branch=$(git symbolic-ref --short -q HEAD)
if [ -z "$branch" ]; then
	branch=s09-work
	git switch -q -c "$branch"
fi
printf 's09 custody %s\n' "$(date -u +%s)" >CUSTODY.txt
git add CUSTODY.txt
git -c user.name=mock-agent -c user.email=mock@example.invalid commit -q -m "S5 commit from a Paperclip run"
echo "commit=$(git rev-parse HEAD)"
echo "commit-tree=$(git rev-parse 'HEAD^{tree}')"
echo "custody-branch=$branch"
repo=${top#/workspace}
repo=${repo#/}
echo "custody-repo=$repo"
node .s05/mcp.mjs call push_request "{\"branch\":\"$branch\",\"repo\":\"$repo\"}" | sed 's/^/custody-/'
echo "custody-calls=$(wc -l </tmp/s09/calls 2>/dev/null || echo 0)"
echo "s07-end=1"
