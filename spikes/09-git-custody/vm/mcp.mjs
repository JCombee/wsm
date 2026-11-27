// A minimal MCP client for spike 09, run inside a sandbox with node. The
// token comes only from the environment (WSM_MCP_TOKEN), never from argv,
// so no host user can read it in /proc.
//
//   node mcp.mjs raw <own|none|malformed|unknown> <method> [params-json]
//   node mcp.mjs call <tool> [arguments-json]
//   node mcp.mjs list
//
// Every HTTP request appends a line to /tmp/s09/calls, so the run can
// compare its count with the custody audit. Output is KEY=value lines.
import fs from 'node:fs';
import crypto from 'node:crypto';

const url = process.env.S09_MCP_URL || 'http://10.255.0.1:7444/mcp';

function tokenFor(mode) {
  switch (mode) {
    case 'own':
      return process.env.WSM_MCP_TOKEN || '';
    case 'malformed':
      return 'short';
    case 'unknown':
      return crypto.randomBytes(32).toString('base64url');
    default:
      return '';
  }
}

let id = 0;
async function rpc(mode, method, params, notify = false) {
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  const token = tokenFor(mode);
  if (token) headers.authorization = `Bearer ${token}`;
  const body = { jsonrpc: '2.0', method };
  if (!notify) body.id = ++id;
  if (params !== undefined) body.params = params;
  fs.mkdirSync('/tmp/s09', { recursive: true });
  fs.appendFileSync('/tmp/s09/calls', `${method}\n`);
  const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(400_000) });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // Not JSON: keep the status only.
  }
  return { status: res.status, json };
}

// clean keeps a value on one printable line.
const clean = (v) => String(v ?? '').replace(/[^\x20-\x7e]/g, '?').slice(0, 400);

async function main() {
  const [cmd, a, b, c] = process.argv.slice(2);
  if (cmd === 'raw') {
    const r = await rpc(a, b, c ? JSON.parse(c) : undefined);
    console.log(`http=${r.status}`);
    if (r.json?.result?.protocolVersion) console.log(`protocol=${clean(r.json.result.protocolVersion)}`);
    return;
  }
  if (cmd === 'list') {
    await rpc('own', 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 's09', version: '0' } });
    await rpc('own', 'notifications/initialized', undefined, true);
    const r = await rpc('own', 'tools/list');
    console.log(`http=${r.status}`);
    console.log(`tools=${(r.json?.result?.tools ?? []).map((t) => t.name).join(',')}`);
    return;
  }
  if (cmd === 'call') {
    const r = await rpc('own', 'tools/call', { name: a, arguments: b ? JSON.parse(b) : {} });
    console.log(`http=${r.status}`);
    const res = r.json?.result ?? {};
    console.log(`is_error=${res.isError === true}`);
    const sc = res.structuredContent;
    if (sc) {
      for (const k of ['request', 'state', 'remote_branch', 'agent_tip', 'signed_tip', 'commits', 'detail', 'comment']) {
        console.log(`${k}=${clean(sc[k])}`);
      }
      console.log(`sensitive=${clean((sc.sensitive ?? []).join(','))}`);
    } else {
      console.log(`text=${clean(res.content?.[0]?.text)}`);
    }
    return;
  }
  console.error('usage: node mcp.mjs raw|call|list ...');
  process.exitCode = 2;
}

main().catch((e) => {
  console.log(`error=${clean(e.message)}`);
  process.exitCode = 1;
});
