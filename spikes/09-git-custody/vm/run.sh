#!/usr/bin/env bash
# Spike 09 (S5): wsm's git custody under Paperclip, on a disposable VM, as
# root. Every phase is idempotent.
#
#   bash run.sh setup|core|cr|audit|s2|collect|all
#
# setup    spike 07's setup with the tenant API's code route; a test remote
#          (user s09git, git-shell, over SSH on 127.0.0.1); custodyd as the
#          user wsm: MCP on 10.255.0.1:7444, code and admin sockets in /run/s09
# core     push requests from two wsm sandboxes of project s07, through the
#          MCP with each sandbox's own token: auto, fast-forward, rewrite,
#          review, hostile input, cross-sandbox, and the credential scan
# cr       the control room fetches the code bundle over its tenant socket;
#          one Paperclip run on that origin pushes through the MCP; the
#          control room's credential scan
# audit    the custody audit: chain, one line per MCP request, no secrets
# s2       SETUP-S2: spike 07's setup criteria, with the code route on
# collect  results and logs into /home/test/s09-out for download
#
# Upload layout (spike 07's, plus this spike's binary):
#   /home/test/s07/{bin/,tenantspike,src/}   src is the working-tree tar
#   /home/test/s09/custodyd
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
# shellcheck source=../../lib.sh
. "$SPIKE/../lib.sh"
guard

S07=$(cd "$SPIKE/../07-control-room" && pwd)
S9=/home/test/s09
STATE=/root/s09
CUSTODYD=/usr/local/bin/custodyd
CONF=/etc/s09/custody.json
SVC=s09-custody
DATA=/var/lib/s09
RUN=/run/s09
GITU=s09git
REMOTE=/srv/s09/remote.git
REMOTE_URL=ssh://$GITU@127.0.0.1/srv/s09/remote.git
SIGNERS=/srv/s09/allowed_signers
MCP_ADDR=10.255.0.1
MCP_PORT=7444
PROJECT=s07
TS_USER=s07tenant
CRU=s07-cr
CTR=s07-cr
VOL=s07-cr-data
ORIGIN=/paperclip/repos/s09-origin.git
OWNER="S5 Owner <owner@s09.invalid>"
AGENT="mock-agent <mock@example.invalid>"
S07_SUMMARY=/root/s07/results/summary.txt
TENANT_AUDIT=/var/lib/s07/audit.jsonl
FP=$DATA/$PROJECT/fingerprints

mkdir -p "$STATE/core" "$STATE/raw"
chmod 0700 "$STATE" "$STATE/raw"
if [[ -f $STATE/results/summary.txt ]]; then
	RESULTS=$STATE/results
else
	results_init "$STATE/results"
fi

res() {
	local id=$1
	sed -i "/^${id}\t/d" "$RESULTS/summary.txt"
	report "$@"
}

info() {
	local key=$1
	shift
	sed -i "/^INFO\t${key}[ =]/d" "$RESULTS/summary.txt"
	note "$key $*"
}

log() { printf '== [%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

wait_port() {
	local i
	for i in $(seq 1 "$3"); do
		(exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return 0
		sleep 1
	done
	return 1
}

usage_line() { printf 'mem_avail=%sMi disk_free=%s' "$(free -m | awk '/^Mem:/ {print $7}')" "$(df -h / | awk 'NR==2 {print $4}')"; }

# rgit runs git on the test remote as its owner, so git's ownership check
# holds and nothing runs as root in it.
rgit() { runuser -u "$GITU" -- env HOME=/srv/s09 GIT_CONFIG_GLOBAL=/dev/null git -c core.hooksPath=/dev/null -c core.fsmonitor=false --git-dir="$REMOTE" "$@"; }
mgit() { runuser -u wsm -- env HOME="$DATA" GIT_CONFIG_GLOBAL=/dev/null git -c core.hooksPath=/dev/null -c core.fsmonitor=false --git-dir="$DATA/$PROJECT/mirror.git" "$@"; }
remote_ref() { rgit rev-parse --verify --quiet "$1" 2>/dev/null; }
verify_line() { rgit -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$SIGNERS" log -1 --format='%G?|%an <%ae>|%cn <%ce>|%T' "$1" 2>/dev/null; }

wsmapi() { curl -sS --unix-socket /run/wsm/api.sock "http://wsm/v1$1"; }
project_user() { wsmapi /projects | jq -r --arg p "$PROJECT" '.[] | select(.slug==$p) | .linux_user'; }

# allow_mcp lets the project's sandboxes reach custodyd: one element in
# wsm's svc_allow4 set, the mechanism of a service grant (brief §6).
allow_mcp() {
	local lu uid
	lu=$(project_user)
	uid=$(id -u "$lu" 2>/dev/null) || return 1
	nft add element inet wsm svc_allow4 "{ $uid . $MCP_ADDR . $MCP_PORT }" 2>/dev/null ||
		nft list set inet wsm svc_allow4 | grep -q "$uid . $MCP_ADDR . $MCP_PORT"
}

# kv <file> <key> prints the first value of KEY=value.
kv() { grep -m1 "^$2=" "$1" 2>/dev/null | cut -d= -f2-; }

phase_setup() {
	local t=$SECONDS lu tsuid
	log "spike 07 setup, with the tenant API's code route"
	install -d -m 0755 /etc/s09
	if ! S07_CODE_SOCKET=$RUN/code.sock bash "$S07/vm/run.sh" setup; then
		res SETUP-CUSTODY FAIL "spike 07 setup failed; see the console"
		return 1
	fi
	info s07-setup "$((SECONDS - t))s; $(usage_line)"

	log "packages and sshd"
	command -v sqlite3 >/dev/null || apt-get -o DPkg::Lock::Timeout=600 install -y -q sqlite3 >/dev/null
	systemctl start ssh 2>/dev/null || systemctl start ssh.socket 2>/dev/null
	grep -qx /usr/bin/git-shell /etc/shells || echo /usr/bin/git-shell >>/etc/shells

	log "test remote"
	id -u "$GITU" >/dev/null 2>&1 || useradd --system --create-home --home-dir /srv/s09 --shell /usr/bin/git-shell "$GITU"
	install -d -m 0755 -o "$GITU" -g "$GITU" /srv/s09
	install -d -m 0700 -o "$GITU" -g "$GITU" /srv/s09/.ssh
	# The seed lives in the git user's home: $STATE is 0700 root, so a push
	# from there as $GITU cannot change into it.
	SEEDDIR=/srv/s09/seed
	rm -rf "$REMOTE" "$SEEDDIR" "$STATE/seed"
	runuser -u "$GITU" -- env HOME=/srv/s09 GIT_CONFIG_GLOBAL=/dev/null git init -q --bare -b main "$REMOTE"
	git init -q -b main "$SEEDDIR"
	mkdir -p "$SEEDDIR/.s05" "$SEEDDIR/src"
	cp "$HERE/scenario.sh" "$SEEDDIR/.s05/run.sh"
	cp "$HERE/mcp.mjs" "$SEEDDIR/.s05/mcp.mjs"
	printf '# s09\n\nThe test remote of spike 09.\n' >"$SEEDDIR/README.md"
	printf 'app\n' >"$SEEDDIR/src/app.txt"
	git -C "$SEEDDIR" add -A
	git -C "$SEEDDIR" -c user.name="S5 Owner" -c user.email=owner@s09.invalid commit -q -m "Initial commit"
	chown -R "$GITU:$GITU" "$SEEDDIR"
	runuser -u "$GITU" -- env HOME=/srv/s09 GIT_CONFIG_GLOBAL=/dev/null git -C "$SEEDDIR" push -q "$REMOTE" main
	rm -rf "$SEEDDIR"
	SEED=$(remote_ref refs/heads/main)
	[[ -n $SEED ]] || echo "the seed commit did not reach the test remote" >&2
	echo "$SEED" >"$STATE/seed-sha"

	log "custodyd"
	chmod +x "$S9/custodyd"
	install -m 0755 "$S9/custodyd" "$CUSTODYD"
	install -d -m 0700 -o wsm -g wsm "$DATA"
	install -d -m 0750 -o wsm -g "$TS_USER" "$RUN"
	tsuid=$(id -u "$TS_USER")
	jq -n --argjson ts "$tsuid" --arg url "$REMOTE_URL" '{
		state_dir: "/var/lib/s09", audit_path: "/var/lib/s09/audit.jsonl", mcp_listen: "10.255.0.1:7444",
		code_socket: "/run/s09/code.sock", admin_socket: "/run/s09/admin.sock", code_peers: [$ts],
		wsm_db: "/var/lib/wsm/wsm.db", sqlite3: "/usr/bin/sqlite3", podman_socket_dir: "/run/wsm-podman",
		git: "/usr/bin/git", max_bundle: 8388608,
		projects: {s07: {remote_url: $url, owner_name: "S5 Owner", owner_email: "owner@s09.invalid"}}}' >"$CONF"
	chmod 0644 "$CONF"
	systemctl stop "$SVC" >/dev/null 2>&1
	systemctl reset-failed "$SVC" >/dev/null 2>&1
	systemd-run --quiet --unit "$SVC" --uid wsm --gid wsm -p NoNewPrivileges=yes -p ProtectSystem=full -p ProtectHome=yes \
		-p PrivateTmp=yes -p UMask=0077 -p CapabilityBoundingSet= "$CUSTODYD" serve -config "$CONF"
	if ! wait_port "$MCP_ADDR" "$MCP_PORT" 30 || [[ ! -S $RUN/admin.sock ]]; then
		res SETUP-CUSTODY FAIL "custodyd does not listen: $(journalctl -u "$SVC" --no-pager -n 5 | tr '\n' ' ')"
		return 1
	fi

	log "keys"
	"$CUSTODYD" keys "$PROJECT" >"$STATE/keys.json" || {
		res SETUP-CUSTODY FAIL "custodyd keys failed"
		return 1
	}
	printf 'restrict %s s09-custody-deploy\n' "$(jq -r .deploy "$STATE/keys.json")" >/srv/s09/.ssh/authorized_keys
	chown "$GITU:$GITU" /srv/s09/.ssh/authorized_keys
	chmod 0600 /srv/s09/.ssh/authorized_keys
	jq -r .allowed_signers "$STATE/keys.json" >"$SIGNERS"
	chmod 0644 "$SIGNERS"
	allow_mcp || info allow-mcp "could not add the svc_allow4 element"

	log "checks"
	check_remote
	check_custody
	git_fetch_fsck_info
	info setup "$((SECONDS - t))s; $(usage_line)"
}

check_remote() {
	local refs main notes=() ok=1 key
	main=$(cat "$STATE/seed-sha")
	[[ -n $main ]] || {
		ok=0
		notes+=("the test remote has no main")
	}
	refs=$("$CUSTODYD" update "$PROJECT" 2>&1)
	[[ $(jq -r '.refs["refs/heads/main"] // empty' <<<"$refs" 2>/dev/null) == "$main" ]] || {
		ok=0
		notes+=("custody update: $(tr -c '[:print:]' ' ' <<<"$refs" | cut -c1-200)")
	}
	key=$(mktemp -d)
	ssh-keygen -q -t ed25519 -N '' -f "$key/id" >/dev/null
	if ssh -F /dev/null -i "$key/id" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null "$GITU@127.0.0.1" "git-upload-pack '/srv/s09/remote.git'" </dev/null >/dev/null 2>"$key/err"; then
		ok=0
		notes+=("another key was accepted")
	fi
	grep -q 'Permission denied' "$key/err" || notes+=("other key: $(tr -c '[:print:]' ' ' <"$key/err" | cut -c1-120)")
	rm -rf "$key"
	if ((ok)); then
		res SETUP-REMOTE PASS "custody's deploy key fetched main=$main over $REMOTE_URL; another key: Permission denied (publickey); main is the seed commit"
	else
		res SETUP-REMOTE FAIL "${notes[*]}"
	fi
}

check_custody() {
	local pid user listeners notes=() ok=1 m
	pid=$(systemctl show -p MainPID --value "$SVC")
	user=$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')
	[[ $user == wsm ]] || {
		ok=0
		notes+=("runs as '$user'")
	}
	listeners=$(ss -ltnpH 2>/dev/null | grep "pid=$pid," | awk '{print $4}' | sort -u | tr '\n' ' ')
	[[ $listeners == "$MCP_ADDR:$MCP_PORT " ]] || {
		ok=0
		notes+=("tcp listeners [$listeners]")
	}
	m="$(stat -c '%U:%G:%a' "$RUN") code=$(stat -c '%a' "$RUN/code.sock") admin=$(stat -c '%a' "$RUN/admin.sock")"
	[[ $m == "wsm:$TS_USER:750 code=666 admin=600" ]] || {
		ok=0
		notes+=("modes $m")
	}
	[[ -d $DATA/$PROJECT/mirror.git ]] || {
		ok=0
		notes+=("no mirror")
	}
	if ((ok)); then
		res SETUP-CUSTODY PASS "custodyd as wsm; TCP only on $MCP_ADDR:$MCP_PORT; $RUN $m; mirror cloned"
	else
		res SETUP-CUSTODY FAIL "${notes[*]}"
	fi
}

# git_fetch_fsck_info records whether git fetch from a bundle runs fsck on
# this VM's git (it did not in git 2.43): the reason intake uses index-pack.
git_fetch_fsck_info() {
	local d blob tree c v
	d=$(mktemp -d)
	git init -q "$d/a" && git init -q --bare "$d/m.git"
	blob=$(printf 'evil\n' | git -C "$d/a" hash-object -w --stdin)
	tree=$(python3 -c 'import sys; sys.stdout.buffer.write(b"100644 .git\0" + bytes.fromhex(sys.argv[1]))' "$blob" |
		git -C "$d/a" hash-object -t tree -w --stdin --literally 2>/dev/null)
	c=$(printf 'evil\n' | git -C "$d/a" -c user.name=x -c user.email=x@x commit-tree "$tree" 2>/dev/null)
	git -C "$d/a" update-ref refs/heads/evil "$c" 2>/dev/null
	git -C "$d/a" bundle create -q "$d/evil.bundle" evil 2>/dev/null
	if git -c transfer.fsckObjects=true --git-dir="$d/m.git" fetch -q "$d/evil.bundle" 'refs/heads/evil:refs/heads/evil' 2>/dev/null; then
		v="accepted a .git tree (no fsck)"
	else
		v="refused a .git tree (fsck runs)"
	fi
	info git-fetch-fsck "host $(git --version): git fetch <bundle> with transfer.fsckObjects $v"
	rm -rf "$d"
}

# --- core: wsm sandboxes -----------------------------------------------------

LU=""
declare -A POD
sb_up() {
	local sb=$1 i st
	wsm sandbox create "$PROJECT/$sb" >/dev/null 2>&1
	wsm sandbox start "$PROJECT/$sb" >/dev/null 2>&1
	for i in $(seq 1 90); do
		st=$(wsm sandbox list "$PROJECT" 2>/dev/null | awk -v s="$PROJECT/$sb" '$1==s {print $2, $3}')
		if [[ ${st%% *} == running ]]; then
			POD[$sb]=${st#* }
			return 0
		fi
		sleep 2
	done
	return 1
}
sbx() {
	local sb=$1
	shift
	podman --url "unix:///run/wsm-podman/$LU/podman.sock" exec -i --user 1000:1000 "${POD[$sb]}-work" "$@"
}
N=0
# step <sandbox> <step> [args]: runs a step of sb.sh in the sandbox and
# prints its output, which is also kept in $STATE/core.
step() {
	local sb=$1 f
	shift
	N=$((N + 1))
	f=$STATE/core/$(printf '%02d' "$N")-$sb-$1.out
	sbx "$sb" bash -s -- "$@" <"$HERE/sb.sh" >"$f" 2>&1
	cat "$f"
}
last_out() { ls -1 "$STATE"/core/*.out | tail -1; }
push_events() { grep -c '"kind":"push"' "$DATA/audit.jsonl" 2>/dev/null || echo 0; }

phase_core() {
	local t=$SECONDS f A=c09a B=c09b seed r1 r2 r3 rr id id2 tree notes ok v
	seed=$(cat "$STATE/seed-sha")
	rm -f "$STATE"/core/*.out "$STATE/raw/tokens"
	N=0
	allow_mcp || info allow-mcp "could not add the svc_allow4 element"
	LU=$(project_user)
	for sb in $A $B; do
		if ! sb_up "$sb"; then
			res PUSH-AUTO FAIL "sandbox $sb did not start"
			return 1
		fi
		sbx "$sb" sh -c 'mkdir -p /tmp/s09 && cat >/tmp/s09/mcp.mjs' <"$HERE/mcp.mjs"
		rgit bundle create - refs/heads/main 2>/dev/null | sbx "$sb" sh -c 'cat >/tmp/s09/base.bundle'
		step "$sb" seed >/dev/null
		# The token stays in the sandbox; only its hash would leave, and only
		# for the secret scan of the results.
		podman --url "unix:///run/wsm-podman/$LU/podman.sock" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "${POD[$sb]}-work" |
			sed -n 's/^WSM_MCP_TOKEN=//p' >>"$STATE/raw/tokens"
	done
	chmod 0600 "$STATE/raw/tokens"
	info core-sandboxes "$A=${POD[$A]} $B=${POD[$B]} user=$LU"

	log "MCP-AUTH"
	step $A auth >/dev/null
	f=$(last_out)
	host=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$MCP_ADDR:$MCP_PORT/mcp" -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
	echo 1 >>"$STATE/host-calls"
	v="none=$(kv "$f" auth-none) malformed=$(kv "$f" auth-malformed) unknown=$(kv "$f" auth-unknown) host=$host init=$(kv "$f" init-http) tools=$(kv "$f" list-tools)"
	if [[ $v == "none=401 malformed=401 unknown=401 host=401 init=200 tools=push_request,push_status" ]]; then
		res MCP-AUTH PASS "$v"
	else
		res MCP-AUTH FAIL "$v"
	fi

	log "PUSH-AUTO"
	step $A commit src/app.txt "hello from $A" "Change the app" >/dev/null
	tree=$(kv "$(last_out)" commit | sed 's/.* tree=//')
	step $A push >/dev/null
	f=$(last_out)
	r1=$(kv "$f" signed_tip)
	id=$(kv "$f" request)
	echo "$id" >"$STATE/request-a"
	v=$(verify_line "$r1")
	if [[ $(kv "$f" state) == pushed && $(kv "$f" remote_branch) == agent/$A && $(remote_ref "refs/heads/agent/$A") == "$r1" &&
		$v == "G|$AGENT|$OWNER|$tree" && $(remote_ref refs/heads/main) == "$seed" ]] && rgit -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$SIGNERS" verify-commit "$r1" >/dev/null 2>&1; then
		res PUSH-AUTO PASS "state pushed; agent/$A=$r1; verify $v; main unchanged"
	else
		res PUSH-AUTO FAIL "state=$(kv "$f" state) detail=$(kv "$f" detail) remote=$(remote_ref "refs/heads/agent/$A") verify=$v"
	fi

	log "PUSH-FF"
	step $A push >/dev/null
	f=$(last_out)
	v="second=$(kv "$f" state)"
	step $A commit b.txt "b" "Add b" >/dev/null
	step $A push >/dev/null
	r2=$(kv "$(last_out)" signed_tip)
	v+=" third=$(kv "$(last_out)" state)"
	if [[ $v == "second=up_to_date third=pushed" && $(remote_ref "refs/heads/agent/$A") == "$r2" ]] && rgit merge-base --is-ancestor "$r1" "$r2"; then
		res PUSH-FF PASS "$v; $r1 is an ancestor of $r2 (deterministic re-signing)"
	else
		res PUSH-FF FAIL "$v; remote=$(remote_ref "refs/heads/agent/$A")"
	fi

	log "PUSH-REWRITE"
	step $A amend "Add b, amended" >/dev/null
	step $A push >/dev/null
	f=$(last_out)
	r3=$(kv "$f" signed_tip)
	if [[ $(kv "$f" state) == pushed && $(remote_ref "refs/heads/agent/$A") == "$r3" && $(remote_ref refs/heads/main) == "$seed" ]] &&
		! rgit merge-base --is-ancestor "$r2" "$r3"; then
		res PUSH-REWRITE PASS "agent/$A forced from $r2 to $r3; main unchanged"
	else
		res PUSH-REWRITE FAIL "state=$(kv "$f" state) remote=$(remote_ref "refs/heads/agent/$A") detail=$(kv "$f" detail)"
	fi

	log "PUSH-REVIEW"
	step $A commit .github/workflows/ci.yml "on: push" "Add CI" >/dev/null
	step $A push >/dev/null
	f=$(last_out)
	id=$(kv "$f" request)
	notes="first=$(kv "$f" state) sensitive=$(kv "$f" sensitive) remote_unchanged=$([[ $(remote_ref "refs/heads/agent/$A") == "$r3" ]] && echo yes || echo no)"
	"$CUSTODYD" admin changes "$id" "Please drop the workflow" >/dev/null
	step $A status "$id" >/dev/null
	f=$(last_out)
	notes+=" status=$(kv "$f" state) comment=$(kv "$f" comment)"
	step $A commit src/more.txt "more" "More work" >/dev/null
	step $A push >/dev/null
	id2=$(kv "$(last_out)" request)
	notes+=" second=$(kv "$(last_out)" state)"
	"$CUSTODYD" admin approve "$id2" >"$STATE/core/approve.json"
	rr=$(jq -r .signed_tip "$STATE/core/approve.json")
	notes+=" approve=$(jq -r .state "$STATE/core/approve.json")"
	if [[ $notes == "first=review sensitive=.github/workflows/ci.yml remote_unchanged=yes status=changes_requested comment=Please drop the workflow second=review approve=pushed" &&
		$(remote_ref "refs/heads/agent/$A") == "$rr" && $(verify_line "$rr") == G\|* ]] && rgit cat-file -e "$rr:.github/workflows/ci.yml"; then
		res PUSH-REVIEW PASS "$notes; agent/$A=$rr, signed, with the workflow"
	else
		res PUSH-REVIEW FAIL "$notes; remote=$(remote_ref "refs/heads/agent/$A")"
	fi

	log "PUSH-HOSTILE"
	step $A mark >/dev/null
	rr=$(remote_ref "refs/heads/agent/$A")
	local before after quar=""
	before=$(push_events)
	notes=""
	ok=1
	for h in dotgit:"object checks" oddheader:"unknown or misplaced" big:"exceeds"; do
		step $A reset >/dev/null
		step $A "${h%%:*}" >/dev/null
		step $A push >/dev/null
		f=$(last_out)
		id=$(kv "$f" request)
		notes+=" ${h%%:*}=$(kv "$f" state)"
		[[ $(kv "$f" state) == refused && $(kv "$f" detail) == *"${h#*:}"* ]] || {
			ok=0
			notes+="($(kv "$f" detail | cut -c1-80))"
		}
		[[ -n $(mgit for-each-ref "refs/wsm/quarantine/$id" 2>/dev/null) && ${h%%:*} == dotgit ]] && quar="dotgit-quarantined"
	done
	step $A reset >/dev/null
	step $A badargs >/dev/null
	f=$(last_out)
	for i in 1 2 3 4 5; do
		[[ $(kv "$f" "badarg-$i") == true\|error:* ]] || {
			ok=0
			notes+=" badarg-$i=$(kv "$f" "badarg-$i")"
		}
	done
	after=$(push_events)
	if ((ok)) && [[ -z $quar && $((after - before)) == 3 && $(remote_ref "refs/heads/agent/$A") == "$rr" ]]; then
		res PUSH-HOSTILE PASS "$notes; 5 bad arguments refused before any exec (push events +$((after - before))); no quarantine ref for the .git tree; remote unchanged"
	else
		res PUSH-HOSTILE FAIL "$notes $quar push events +$((after - before)) remote=$(remote_ref "refs/heads/agent/$A")"
	fi

	log "PUSH-CROSS"
	step $B commit b-only.txt "beta" "Work of beta" >/dev/null
	step $B push >/dev/null
	f=$(last_out)
	local other random
	step $B status "$(cat "$STATE/request-a")" >/dev/null
	other=$(grep -E '^(is_error|text)=' "$(last_out)" | tr '\n' ' ')
	step $B status pr-0123456789ab >/dev/null
	random=$(grep -E '^(is_error|text)=' "$(last_out)" | tr '\n' ' ')
	if [[ $(kv "$f" state) == pushed && $(kv "$f" remote_branch) == agent/$B && $other == "$random" && $other == is_error=true* &&
		$(remote_ref "refs/heads/agent/$A") == "$rr" ]]; then
		res PUSH-CROSS PASS "$B pushed to agent/$B; A's request from B: '$other' (same as a random ID); agent/$A unchanged"
	else
		res PUSH-CROSS FAIL "state=$(kv "$f" state) remote=$(kv "$f" remote_branch) other='$other' random='$random'"
	fi

	log "NO-CREDS-SANDBOX"
	scan_sandbox $A
	for sb in $A $B; do
		step "$sb" calls >/dev/null
		kv "$(last_out)" calls >>"$STATE/sandbox-calls"
	done
	for sb in $A $B; do
		wsm sandbox delete "$PROJECT/$sb" >/dev/null 2>&1
	done
	info core "$((SECONDS - t))s; $(usage_line)"
}

# pids_of <container pid> prints every process in that container's cgroup.
pids_of() {
	local cg
	cg=$(sed -n 's/^0:://p' "/proc/$1/cgroup" 2>/dev/null)
	[[ -n $cg ]] || return 0
	find "/sys/fs/cgroup${cg%/*}" -name cgroup.procs -exec cat {} + 2>/dev/null | sort -u
}

# scan_env <pids...>: credential material in process environments.
scan_env() {
	local p hits=0 names=""
	for p in "$@"; do
		[[ -r /proc/$p/environ ]] || continue
		tr '\0' '\n' <"/proc/$p/environ" >"$STATE/raw/env.tmp" 2>/dev/null
		grep -qF -f "$FP" "$STATE/raw/env.tmp" && hits=$((hits + 1))
		names+=$(grep -oE '^(GIT_SSH[A-Z_]*|GIT_ASKPASS|SSH_AUTH_SOCK)=' "$STATE/raw/env.tmp" | tr '\n' ',')
	done
	rm -f "$STATE/raw/env.tmp"
	echo "env_hits=$hits env_names=${names:-none}"
}

scan_sandbox() {
	local sb=$1 dirs pid files envs creds
	dirs=$(podman --url "unix:///run/wsm-podman/$LU/podman.sock" inspect --format '{{range .Mounts}}{{println .Source}}{{end}}' "${POD[$sb]}-work" | grep -v '^$')
	files=$(grep -rlF -f "$FP" $dirs 2>/dev/null | wc -l)
	pid=$(podman --url "unix:///run/wsm-podman/$LU/podman.sock" inspect --format '{{.State.Pid}}' "${POD[$sb]}-work")
	envs=$(scan_env $(pids_of "$pid"))
	step "$sb" creds >/dev/null
	creds=$(grep -E '^(credential-helper|git-env|ssh-dir|git-credentials)=' "$(last_out)" | tr '\n' ' ')
	if [[ $files == 0 && $envs == "env_hits=0 env_names=none" && $creds == "credential-helper= git-env= ssh-dir= git-credentials=none " ]]; then
		res NO-CREDS-SANDBOX PASS "key material: 0 files in $(wc -w <<<"$dirs") mounts, $envs; $creds"
	else
		res NO-CREDS-SANDBOX FAIL "files=$files $envs $creds"
	fi
}

# --- cr: the control room ----------------------------------------------------

cr() { as_user "$CRU" podman "$@"; }
crx() { cr exec -i "$CTR" "$@"; }

phase_cr() {
	local t=$SECONDS out v seed main ok notes pid mp files envs
	seed=$(cat "$STATE/seed-sha")
	allow_mcp || info allow-mcp "could not add the svc_allow4 element"

	log "CR-BUNDLE"
	crx sh -c 'cat >/tmp/s09-fetch.mjs' <"$HERE/cr-fetch.mjs"
	out=$(crx node /tmp/s09-fetch.mjs '/v1/tenant/code/bundle?branch=main' /paperclip/s09-base.bundle)
	notes="fetch: $out;"
	crx sh -c 'set -e; o=$1; rm -rf "$o"; mkdir -p "${o%/*}"; git init -q --bare -b main "$o"' sh "$ORIGIN"
	v=$(crx git -c core.hooksPath=/dev/null -c core.fsmonitor=false --git-dir="$ORIGIN" bundle verify /paperclip/s09-base.bundle 2>&1 | grep -c 'is okay')
	crx git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c transfer.fsckObjects=true -c fetch.fsckObjects=true \
		--git-dir="$ORIGIN" fetch -q /paperclip/s09-base.bundle '+refs/heads/main:refs/heads/main' 2>&1 | head -3
	main=$(crx git --git-dir="$ORIGIN" rev-parse --verify --quiet refs/heads/main 2>/dev/null)
	notes+=" verify_ok=$v origin_main=$main;"
	local bad1 bad2 counts
	bad1=$(crx node /tmp/s09-fetch.mjs '/v1/tenant/code/bundle?branch=main&project=s99' /tmp/s09-x)
	bad2=$(crx node /tmp/s09-fetch.mjs '/v1/tenant/code/bundle?branch=..' /tmp/s09-x)
	counts=$(jq -r 'select(.route=="code-bundle") | .decision' "$TENANT_AUDIT" 2>/dev/null | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')
	notes+=" extra_param: $bad1; bad_branch: $bad2; tenant audit: $counts"
	if [[ $out == status=200* && $v == 1 && $main == "$seed" && $bad1 == status=400* && $bad2 == status=400* && $counts == *allow=* && $counts == *end=* && $counts == *deny=* ]]; then
		res CR-BUNDLE PASS "$notes"
	else
		res CR-BUNDLE FAIL "$notes"
	fi
	info cr-git "$(crx git --version 2>&1)"

	log "CR-RUN"
	if ! bash "$S07/vm/e2e.sh" file >"$STATE/e2e-file.log" 2>&1; then
		info e2e-file "spike 07's file scenario failed; see e2e-file.log"
	fi
	git_argv_watch start
	bash "$HERE/cr-run.sh" "$ORIGIN" >"$STATE/cr-run.out" 2>"$STATE/cr-run.err"
	git_argv_watch stop
	out=$STATE/cr-run.out
	local remote signed tree
	remote=$(kv "$out" run-custody-remote_branch)
	signed=$(kv "$out" run-custody-signed_tip)
	tree=$(kv "$out" run-commit-tree)
	v=$(verify_line "$signed")
	echo "$(kv "$out" run-custody-calls-all)" >>"$STATE/sandbox-calls"
	if [[ $(kv "$out" run-custody-state) == pushed && $remote == agent/t* && $(remote_ref "refs/heads/$remote") == "$signed" && $v == "G|$AGENT|$OWNER|$tree" ]]; then
		res CR-RUN PASS "runs $(kv "$out" cr-runs); the run's push request: pushed to $remote=$signed; verify $v"
	else
		res CR-RUN FAIL "runs=$(kv "$out" cr-runs) state=$(kv "$out" run-custody-state) detail=$(kv "$out" run-custody-detail) text=$(kv "$out" run-custody-text) remote=$remote verify=$v"
	fi

	log "NO-CREDS-CR"
	mp=$(cr volume inspect "$VOL" --format '{{.Mountpoint}}')
	files=$(grep -rlF -f "$FP" "$mp" 2>/dev/null | wc -l)
	pid=$(cr inspect --format '{{.State.Pid}}' "$CTR")
	envs=$(scan_env $(pids_of "$pid"))
	v="helper=$(crx git config --global --get-all credential.helper 2>/dev/null | tr '\n' ',') ssh=$(crx sh -c 'ls -A ~/.ssh 2>/dev/null' | tr '\n' ',')"
	if [[ $files == 0 && $envs == "env_hits=0 env_names=none" && $v == "helper= ssh=" ]]; then
		res NO-CREDS-CR PASS "key material: 0 files in the volume, $envs; $v"
	else
		res NO-CREDS-CR FAIL "files=$files $envs $v"
	fi
	info cr "$((SECONDS - t))s; $(usage_line)"
}

# git_argv_watch start|stop samples the git commands in the control room
# while the run lasts: how Paperclip calls git (plan §14). Arguments are
# recorded with paths and hashes shortened.
git_argv_watch() {
	if [[ $1 == start ]]; then
		local pid
		pid=$(cr inspect --format '{{.State.Pid}}' "$CTR")
		(
			while [[ ! -e $STATE/raw/watch.stop ]]; do
				for p in $(pids_of "$pid"); do
					[[ $(cat "/proc/$p/comm" 2>/dev/null) == git ]] || continue
					tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null
					echo
				done
				sleep 0.2
			done
		) >"$STATE/raw/git-argv.txt" 2>/dev/null &
		echo $! >"$STATE/raw/watch.pid"
		rm -f "$STATE/raw/watch.stop"
	else
		touch "$STATE/raw/watch.stop"
		wait "$(cat "$STATE/raw/watch.pid")" 2>/dev/null
		sed -E 's#/[^ ]*#<path>#g; s/[0-9a-f]{40}/<sha>/g' "$STATE/raw/git-argv.txt" | sort | uniq -c | sort -rn | head -12 >"$RESULTS/git-argv.txt"
		info cr-git-argv "$(wc -l <"$RESULTS/git-argv.txt") distinct git commands; -c options seen: $(grep -oE -- '-c [a-zA-Z.]+=[^ ]*' "$STATE/raw/git-argv.txt" | sort -u | tr '\n' ' ' | cut -c1-300)"
	fi
}

# --- audit, s2, collect ------------------------------------------------------

phase_audit() {
	local verify mcp expected secrets=0 t
	verify=$("$CUSTODYD" audit-verify "$DATA/audit.jsonl" 2>&1)
	mcp=$(grep -c '"kind":"mcp"' "$DATA/audit.jsonl")
	expected=$(($(awk '{s+=$1} END {print s+0}' "$STATE/sandbox-calls" 2>/dev/null) + $(awk '{s+=$1} END {print s+0}' "$STATE/host-calls" 2>/dev/null)))
	while IFS= read -r t; do
		[[ -n $t ]] || continue
		grep -qF -- "$t" "$DATA/audit.jsonl" && secrets=$((secrets + 1))
		journalctl -u "$SVC" --no-pager 2>/dev/null | grep -qF -- "$t" && secrets=$((secrets + 1))
	done <"$STATE/raw/tokens"
	grep -qF -f "$FP" "$DATA/audit.jsonl" && secrets=$((secrets + 1))
	journalctl -u "$SVC" --no-pager 2>/dev/null | grep -qF -f "$FP" && secrets=$((secrets + 1))
	if [[ $verify == ok:* && $mcp == "$expected" && $secrets == 0 ]]; then
		res AUDIT PASS "$verify; $mcp mcp lines for $expected client requests (401s included); no token or key material in the audit or the journal"
	else
		res AUDIT FAIL "verify=$verify mcp=$mcp expected=$expected secret_hits=$secrets"
	fi
	info audit-kinds "$(jq -r .kind "$DATA/audit.jsonl" | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')"
	info push-millis "$(jq -r 'select(.kind=="push") | "\(.decision):\(.args.millis)ms"' "$DATA/audit.jsonl" | tr '\n' ' ')"
}

phase_s2() {
	local bad=() id fails
	for id in SETUP-WSM SETUP-TENANT CR-HEALTH PLUGIN-READY; do
		grep -q "^${id}"$'\t'"PASS"$'\t' "$S07_SUMMARY" 2>/dev/null || bad+=("$id")
	done
	fails=$(grep -c $'\tFAIL\t' "$S07_SUMMARY" 2>/dev/null)
	if ((${#bad[@]} == 0)); then
		res SETUP-S2 PASS "spike 07's setup criteria PASS with the code route on ($(grep -c $'\tPASS\t' "$S07_SUMMARY") PASS, $fails FAIL in its summary)"
	else
		res SETUP-S2 FAIL "missing or not PASS: ${bad[*]}"
	fi
}

phase_collect() {
	local out=/home/test/s09-out fails t
	journalctl -u "$SVC" --no-pager >"$RESULTS/custody.log" 2>&1
	cp "$DATA/audit.jsonl" "$RESULTS/custody-audit.jsonl" 2>/dev/null
	jq -c 'select(.route=="code-bundle")' "$TENANT_AUDIT" >"$RESULTS/tenant-code-audit.jsonl" 2>/dev/null
	mkdir -p "$RESULTS/core"
	cp "$STATE"/core/*.out "$STATE/core/approve.json" "$RESULTS/core/" 2>/dev/null
	cp "$STATE/cr-run.out" "$STATE/cr-run.err" "$STATE/e2e-file.log" "$RESULTS/" 2>/dev/null
	cp "$S07_SUMMARY" "$RESULTS/s07-summary.txt" 2>/dev/null
	"$CUSTODYD" admin list >"$RESULTS/requests.json" 2>/dev/null
	collect_versions "$RESULTS/versions.txt"
	{
		echo "## git"
		git --version
		echo "## custodyd"
		sha256sum "$CUSTODYD" /usr/local/bin/tenantspike
		echo "## remote"
		rgit for-each-ref --format='%(objectname) %(refname)'
	} >>"$RESULTS/versions.txt" 2>&1
	# No token or key material may leave the VM.
	while IFS= read -r t; do
		[[ -n $t ]] || continue
		if grep -rqF -- "$t" "$RESULTS"; then
			res SCRUB FAIL "a sandbox token is in the results; they were not collected"
			rm -rf "$out"
			return 1
		fi
	done <"$STATE/raw/tokens"
	if [[ -s $FP ]] && grep -rqF -f "$FP" "$RESULTS"; then
		res SCRUB FAIL "key material is in the results; they were not collected"
		rm -rf "$out"
		return 1
	fi
	fails=$(failures)
	echo "fails=$fails" >"$RESULTS/status.txt"
	rm -rf "$out"
	mkdir -p "$out"
	cp -r "$RESULTS" "$out/"
	cp /root/s09-console.log "$out/console.log" 2>/dev/null
	cp /root/s07-console.log "$out/s07-console.log" 2>/dev/null
	chown -R test:test "$out"
	log "collected into $out (fails=$fails)"
}

case ${1:-} in
setup) phase_setup ;;
core) phase_core ;;
cr) phase_cr ;;
audit) phase_audit ;;
s2) phase_s2 ;;
collect) phase_collect ;;
all)
	: >"$STATE/host-calls"
	: >"$STATE/sandbox-calls"
	if phase_setup; then
		phase_core
		phase_collect
		phase_cr
		phase_audit
	fi
	phase_s2
	phase_collect
	;;
*)
	echo "usage: run.sh setup|core|cr|audit|s2|collect|all" >&2
	exit 2
	;;
esac
