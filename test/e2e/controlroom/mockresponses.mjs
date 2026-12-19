// E2E runner phase (ADR 0035): minimal OpenAI Responses API stand-in for one
// Codex turn. It never calls a real API. Every POST /responses (and /v1/responses) streams one
// assistant message "mock-codex-ok" and completes. Request bodies are logged
// (keys only) so FINDINGS can say what Codex really sends.
import http from "node:http";
const [host, port] = (process.env.MOCK_RESP_ADDR ?? "127.0.0.1:8788").split(":");
const log = (m) => process.stderr.write(`${new Date().toISOString()} ${m}\n`);
let n = 0;
function sse(res, ev, data) { res.write(`event: ${ev}\ndata: ${JSON.stringify({ type: ev, ...data })}\n\n`); }
http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const url = req.url ?? "";
    let body = {};
    try { body = JSON.parse(Buffer.concat(chunks).toString() || "{}"); } catch {}
    log(`${req.method} ${url} keys=${Object.keys(body).join(",")} stream=${body.stream}`);
    if (req.method === "GET" && /models/.test(url)) {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ object: "list", data: [{ id: "mock-model", object: "model" }] }));
    }
    if (req.method !== "POST" || !/\/responses$/.test(url.split("?")[0])) { res.writeHead(404); return res.end("{}"); }
    const id = `resp_mock_${++n}`, mid = `msg_mock_${n}`, text = "mock-codex-ok";
    const msg = { id: mid, type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text, annotations: [] }] };
    const full = { id, object: "response", created_at: Math.floor(Date.now() / 1000), status: "completed", model: body.model ?? "mock-model", output: [msg], usage: { input_tokens: 10, output_tokens: 5, total_tokens: 15, input_tokens_details: { cached_tokens: 0 }, output_tokens_details: { reasoning_tokens: 0 } } };
    if (body.stream === false) { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify(full)); }
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    sse(res, "response.created", { response: { ...full, status: "in_progress", output: [] } });
    sse(res, "response.output_item.added", { output_index: 0, item: { ...msg, status: "in_progress", content: [] } });
    sse(res, "response.content_part.added", { item_id: mid, output_index: 0, content_index: 0, part: { type: "output_text", text: "", annotations: [] } });
    sse(res, "response.output_text.delta", { item_id: mid, output_index: 0, content_index: 0, delta: text });
    sse(res, "response.output_text.done", { item_id: mid, output_index: 0, content_index: 0, text });
    sse(res, "response.content_part.done", { item_id: mid, output_index: 0, content_index: 0, part: msg.content[0] });
    sse(res, "response.output_item.done", { output_index: 0, item: msg });
    sse(res, "response.completed", { response: full });
    res.end();
  });
}).listen(Number(port), host, () => log(`mock responses on ${host}:${port}`));
