// Measures, from inside the sandbox, whether the MCP servers Paperclip hands
// a run are reachable (ADR 0031: plan §14 asks whether MCP gateway calls reach
// the control room). run.sh commits it next to the scenario as
// .s05/mcp-probe.mjs. It prints KEY=value lines only: each server's scheme,
// host and path and the outcome of an MCP initialize. Never a header, query
// or token.
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

function find(dir, depth, out) {
  if (depth < 0 || out.length >= 5) return;
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (const n of names) {
    const p = path.join(dir, n);
    let st;
    try {
      st = statSync(p);
    } catch {
      continue;
    }
    if (st.isDirectory()) find(p, depth - 1, out);
    else if (n === "mcp-config.json") out.push(p);
  }
}

const files = [];
for (const root of ["/workspace", "/home", "/tmp"]) find(root, 8, files);
console.log(`mcp-configs=${files.length}`);
let i = 0;
for (const f of files) {
  let servers = {};
  try {
    servers = JSON.parse(readFileSync(f, "utf8")).mcpServers ?? {};
  } catch {
    console.log(`mcp-config-parse=failed`);
    continue;
  }
  for (const s of Object.values(servers)) {
    i++;
    let where = "invalid-url";
    try {
      const u = new URL(s.url);
      where = `${u.protocol}//${u.host}${u.pathname}`;
    } catch {
      console.log(`mcp-${i}=${where}`);
      continue;
    }
    let outcome;
    try {
      const r = await fetch(s.url, {
        method: "POST",
        headers: { ...(s.headers ?? {}), "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "wsm-e2e", version: "0" } } }),
        signal: AbortSignal.timeout(8000),
      });
      outcome = `status-${r.status}`;
    } catch (e) {
      outcome = `error-${(e.cause && e.cause.code) || e.name || "unknown"}`;
    }
    console.log(`mcp-${i}=${where} ${outcome}`);
  }
}
console.log(`mcp-servers=${i}`);
