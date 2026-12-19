#!/usr/bin/env bash
# Applies the spike overlay to a copy of the repository tree (arg 1): the
# ingress module, the capability, the hook, and TLS material baked into the
# control room image (the spike skips wsm's secrets; ADR 0035 does it right).
set -euo pipefail
T=$1
HERE=$(cd "$(dirname "$0")" && pwd)
P=$T/integrations/paperclip-provider
cp "$HERE/runner-ingress.ts" "$P/src/runner-ingress.ts"
python3 - "$P" <<'PY'
import sys,re
p=sys.argv[1]
m=open(p+"/src/manifest.ts").read()
m=m.replace("duplexCommandStream: true,","duplexCommandStream: true,\n        runnerWebSocketIngress: true,")
open(p+"/src/manifest.ts","w").write(m)
s=open(p+"/src/plugin.ts").read()
s=s.replace('import { Origin } from "./origin.ts";','import { Origin } from "./origin.ts";\nimport { RunnerIngress } from "./runner-ingress.ts";')
s=s.replace("const seenExtraKeys","const ingress = new RunnerIngress(tenant, log);\nconst seenExtraKeys",1)
hook='''  async onEnvironmentRunnerIngressEndpoint(params: any) {
    const lease = await sandboxes.resolve(params.lease.providerLeaseId);
    return await ingress.endpoint(lease.leaseId, lease.sandbox, params.path);
  },

  async onEnvironmentExecute('''
s=s.replace("  async onEnvironmentExecute(",hook,1)
open(p+"/src/plugin.ts","w").write(s)
PY

# ---- TLS material (spike: baked into the image; throwaway) -------------------
D=$T/deploy/controlroom/ingress
mkdir -p "$D"
openssl ecparam -name prime256v1 -genkey -noout -out "$D/ca.key" 2>/dev/null
openssl req -x509 -new -key "$D/ca.key" -sha256 -days 30 -subj "/CN=spike ingress CA" -out "$D/ca.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$D/key.pem" 2>/dev/null
openssl req -new -key "$D/key.pem" -subj "/CN=127.0.0.1" -out "$D/csr.pem" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"$D/ext"
openssl x509 -req -in "$D/csr.pem" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 30 -sha256 -extfile "$D/ext" -out "$D/cert.pem" 2>/dev/null
rm -f "$D/ca.key" "$D/csr.pem" "$D/ext" "$D/ca.srl"
cat >>"$T/deploy/controlroom/Containerfile" <<'CF'
COPY deploy/controlroom/ingress/ca.pem deploy/controlroom/ingress/cert.pem deploy/controlroom/ingress/key.pem /opt/wsm-ingress/
RUN chmod 0444 /opt/wsm-ingress/*.pem
ENV NODE_EXTRA_CA_CERTS=/opt/wsm-ingress/ca.pem WSM_RUNNER_INGRESS_CERT=/opt/wsm-ingress/cert.pem WSM_RUNNER_INGRESS_KEY=/opt/wsm-ingress/key.pem
CF

# ---- e2e: spike sandbox image and the runner phase ----------------------------
E=$T/test/e2e/controlroom
mv "$E/gen-containerfile.sh" "$E/gen-containerfile.orig.sh"
sed 's#gen-containerfile.sh#gen-containerfile.orig.sh#' "$HERE/gen-containerfile.sh" >"$E/gen-containerfile.sh"
cp "$HERE/mockresponses.mjs" "$E/mockresponses.mjs"
python3 - "$E/run.sh" "$HERE/phase_runner.sh" <<'PY'
import sys
r=open(sys.argv[1]).read(); ph=open(sys.argv[2]).read()
r=r.replace("# ---- collect ---", ph+"\n# ---- collect ---",1)
r=r.replace("lowtrust) phase_lowtrust ;;","lowtrust) phase_lowtrust ;;\nrunner) phase_runner ;;",1)
open(sys.argv[1],"w").write(r)
PY
