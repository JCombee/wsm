#!/usr/bin/env bash
# Prints the agent image for the control room's end-to-end run: Node, Claude
# Code and the scripted mock model (from spike 05). wsm's build context holds
# only the Containerfile (ADR 0008), so the mock model comes in as a heredoc.
# Usage: gen-containerfile.sh <node-version, e.g. v24.22.3>
set -euo pipefail
NODE_VERSION=$1
HERE=$(cd "$(dirname "$0")" && pwd)
cat <<EOF
FROM docker.io/library/debian:trixie-slim
RUN apt-get update \\
 && apt-get install -y --no-install-recommends bash tmux git ca-certificates curl xz-utils \\
 && rm -rf /var/lib/apt/lists/* \\
 && cd /tmp \\
 && curl -fsSLO https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-x64.tar.xz \\
 && curl -fsSLO https://nodejs.org/dist/${NODE_VERSION}/SHASUMS256.txt \\
 && grep " node-${NODE_VERSION}-linux-x64.tar.xz\\\$" SHASUMS256.txt | sha256sum -c - \\
 && tar -xJf node-${NODE_VERSION}-linux-x64.tar.xz -C /usr/local --strip-components=1 --no-same-owner \\
 && rm -f node-${NODE_VERSION}-linux-x64.tar.xz SHASUMS256.txt \\
 && npm install -g @anthropic-ai/claude-code@2.1.330 @openai/codex@0.160.0 \\
 && npm cache clean --force \\
 && groupadd --gid 1000 agent \\
 && useradd --uid 1000 --gid 1000 --home-dir /home/agent --create-home --shell /bin/bash agent \\
 && install -d -o 1000 -g 1000 /workspace
RUN cat > /usr/local/lib/mockllm.mjs <<'EOF_MOCK'
$(cat "$HERE/mockllm.mjs")
EOF_MOCK
RUN chmod 0644 /usr/local/lib/mockllm.mjs
# The mock Responses API for the Paperclip Runner's Codex (runner phase). The
# Runner binary itself is staged by Paperclip, not baked in.
RUN cat > /usr/local/lib/mockresponses.mjs <<'EOF_MOCK2'
$(cat "$HERE/mockresponses.mjs")
EOF_MOCK2
RUN chmod 0644 /usr/local/lib/mockresponses.mjs
# The mock model's fake key lives in the image, not in the agent config:
# Paperclip refuses an inline value with a key-like name for a low_trust_review
# run (ADR 0031). It is a fixed placeholder, not a secret.
ENV ANTHROPIC_API_KEY=mock-key
WORKDIR /workspace
# wsm keeps the image CMD (ADR 0007): the mock model starts with the container.
CMD ["sh", "-c", "MOCK_ADDR=127.0.0.1:8787 node /usr/local/lib/mockllm.mjs >>/tmp/mockllm.log 2>&1 & MOCK_RESP_ADDR=127.0.0.1:8788 node /usr/local/lib/mockresponses.mjs >>/tmp/mockresponses.log 2>&1 & exec sleep infinity"]
EOF
