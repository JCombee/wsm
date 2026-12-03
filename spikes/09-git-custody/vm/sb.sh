#!/usr/bin/env bash
# Spike 09 steps that run inside a wsm sandbox, as the agent (1000:1000),
# through podman exec: bash -s -- <step> [args] < sb.sh. Output is KEY=value
# lines. The repository is /workspace/s09 on branch work; the MCP client is
# /tmp/s09/mcp.mjs, which the runner copied in.
set -uo pipefail
REPO=/workspace/s09
MCP=/tmp/s09/mcp.mjs
export GIT_AUTHOR_NAME=mock-agent GIT_AUTHOR_EMAIL=mock@example.invalid
export GIT_COMMITTER_NAME=mock-agent GIT_COMMITTER_EMAIL=mock@example.invalid
step=${1:-}
shift || true

push() { node "$MCP" call push_request "{\"branch\":\"work\",\"repo\":\"s09\"}"; }

case $step in
seed)
	rm -rf "$REPO"
	git clone -q --branch main /tmp/s09/base.bundle "$REPO" && cd "$REPO" && git switch -q -c work &&
		git remote remove origin && echo "seed=ok head=$(git rev-parse HEAD)" || echo "seed=fail"
	rm -f /tmp/s09/base.bundle
	;;
auth)
	for m in none malformed unknown; do
		echo "auth-$m=$(node "$MCP" raw "$m" tools/list | sed -n 's/^http=//p')"
	done
	node "$MCP" raw own initialize '{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"s09","version":"0"}}' | sed 's/^/init-/'
	node "$MCP" list | sed 's/^/list-/'
	;;
commit)
	cd "$REPO" || exit 1
	mkdir -p "$(dirname "$1")"
	printf '%s\n' "$2" >"$1"
	git add "$1" && git commit -q -m "$3"
	echo "commit=$(git rev-parse HEAD) tree=$(git rev-parse 'HEAD^{tree}')"
	;;
push)
	cd "$REPO" && push
	;;
status)
	node "$MCP" call push_status "{\"request\":\"${1:-}\"}"
	;;
amend)
	cd "$REPO" && git commit -q --amend -m "$1" && echo "commit=$(git rev-parse HEAD) tree=$(git rev-parse 'HEAD^{tree}')"
	;;
mark)
	cd "$REPO" && git tag -f s09-good >/dev/null && echo "good=$(git rev-parse HEAD)"
	;;
reset)
	cd "$REPO" && git reset -q --hard s09-good && echo "head=$(git rev-parse HEAD)"
	;;
dotgit)
	# A tree with an entry named .git, which git's fsck forbids.
	cd "$REPO" || exit 1
	blob=$(printf 'evil\n' | git hash-object -w --stdin)
	tree=$(node -e 'process.stdout.write(Buffer.concat([Buffer.from("100644 .git\0"), Buffer.from(process.argv[1], "hex")]))' "$blob" |
		git hash-object -t tree -w --stdin --literally)
	c=$(printf 'evil tree\n' | git commit-tree "$tree" -p HEAD)
	git update-ref refs/heads/work "$c" && echo "evil=$c"
	;;
oddheader)
	# A commit with a header git does not write.
	cd "$REPO" || exit 1
	obj=$(printf 'tree %s\nparent %s\nauthor mock-agent <mock@example.invalid> 1764150000 +0000\ncommitter mock-agent <mock@example.invalid> 1764150000 +0000\nx-evil yes\n\nodd header\n' \
		"$(git rev-parse 'HEAD^{tree}')" "$(git rev-parse HEAD)")
	c=$(printf '%s\n' "$obj" | git hash-object -t commit -w --stdin --literally)
	git update-ref refs/heads/work "$c" && echo "odd=$c"
	;;
big)
	cd "$REPO" && head -c 10485760 /dev/urandom >big.bin && git add big.bin && git commit -q -m big && echo "big=$(git rev-parse HEAD)"
	;;
badargs)
	n=0
	for a in '{"branch":"../x"}' '{"branch":"-x"}' '{"branch":"work","repo":"/etc"}' '{"branch":"work","repo":"../.."}' '{"branch":"work","sandbox":"x"}'; do
		n=$((n + 1))
		out=$(node "$MCP" call push_request "$a")
		echo "badarg-$n=$(sed -n 's/^is_error=//p' <<<"$out")|$(sed -n 's/^text=//p' <<<"$out" | cut -c1-80)"
	done
	;;
creds)
	# What a credential would look like in here: helpers, ssh and git env.
	echo "credential-helper=$(git config --global --get-all credential.helper 2>/dev/null | tr '\n' ',' || true)"
	echo "git-env=$(env | grep -oE '^(GIT_SSH[A-Z_]*|GIT_ASKPASS|SSH_AUTH_SOCK|GH_TOKEN|GITHUB_TOKEN)=' | tr '\n' ',' || true)"
	echo "ssh-dir=$(ls -A ~/.ssh 2>/dev/null | tr '\n' ',' || true)"
	echo "git-credentials=$([ -e ~/.git-credentials ] && echo present || echo none)"
	;;
calls)
	echo "calls=$(wc -l </tmp/s09/calls 2>/dev/null || echo 0)"
	;;
*)
	echo "unknown step $step" >&2
	exit 2
	;;
esac
