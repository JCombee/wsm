#!/usr/bin/env bash
# SPIKE 10 sandbox image: the e2e agent image plus Codex on Paperclip's pin
# and the mock Responses API (started with the container).
set -euo pipefail
NODE_VERSION=$1
HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$HERE
base=$(bash "$E2E/gen-containerfile.sh" "$NODE_VERSION")
printf '%s\n' "$base" | grep -v '^CMD ' | sed 's#^WORKDIR /workspace#RUN npm install -g @openai/codex@0.160.0 \&\& npm cache clean --force\nWORKDIR /workspace#'
cat <<EOF2
RUN cat > /usr/local/lib/mockresponses.mjs <<'EOF_MOCK2'
$(cat "$HERE/mockresponses.mjs")
EOF_MOCK2
RUN chmod 0644 /usr/local/lib/mockresponses.mjs
CMD ["sh", "-c", "MOCK_ADDR=127.0.0.1:8787 node /usr/local/lib/mockllm.mjs >>/tmp/mockllm.log 2>&1 & MOCK_RESP_ADDR=127.0.0.1:8788 node /usr/local/lib/mockresponses.mjs >>/tmp/mockresponses.log 2>&1 & exec sleep infinity"]
EOF2
