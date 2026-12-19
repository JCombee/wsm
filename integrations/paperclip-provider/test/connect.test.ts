// The tenant client's connect: a raw byte stream to the Runner in a sandbox
// (ADR 0035). A fake tenant socket plays wsm; where Unix sockets are not
// allowed, the tests skip.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import type { Duplex } from "node:stream";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { CONNECT_PROTOCOL, TenantClient, TenantError } from "../src/tenant.ts";

interface Seen {
  method: string;
  url: string;
  upgrade: string;
  connection: string;
  contentLength: string;
}

async function fakeConnect(t: TestContext): Promise<{ client: TenantClient; seen: Seen[] } | null> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "wsm-connect-"));
  const socketPath = path.join(dir, "tenant.sock");
  const seen: Seen[] = [];
  const upgraded = new Set<Duplex>();
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(409, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "sandbox is not running" }));
  });
  server.on("upgrade", (req: http.IncomingMessage, socket: Duplex) => {
    upgraded.add(socket);
    socket.on("close", () => upgraded.delete(socket));
    socket.on("error", () => {});
    seen.push({
      method: req.method ?? "",
      url: req.url ?? "",
      upgrade: String(req.headers.upgrade ?? ""),
      connection: String(req.headers.connection ?? ""),
      contentLength: String(req.headers["content-length"] ?? ""),
    });
    if ((req.url ?? "").includes("tstopped001")) {
      // wsm refuses before the upgrade, as a plain HTTP error.
      const body = JSON.stringify({ error: "sandbox is not running" });
      socket.end(`HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body}`);
      return;
    }
    // The first bytes of the stream ride with the 101, then it echoes.
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ${CONNECT_PROTOCOL}\r\n\r\nhello:`);
    socket.on("data", (c: Buffer) => socket.write(c));
    socket.on("end", () => socket.end());
  });
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, () => resolve());
    });
  } catch (e) {
    await fs.rm(dir, { recursive: true, force: true });
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "EPERM" || code === "EACCES") {
      t.skip("Unix sockets are not allowed here");
      return null;
    }
    throw e;
  }
  t.after(async () => {
    server.closeAllConnections();
    for (const s of upgraded) s.destroy();
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(dir, { recursive: true, force: true });
  });
  return { client: new TenantClient(socketPath), seen };
}

test("openConnect upgrades, hands over the early bytes, and carries raw bytes both ways", async (t) => {
  const f = await fakeConnect(t);
  if (!f) return;
  const { socket, head } = await f.client.openConnect("tabcdefghij");
  assert.equal(head.toString(), "hello:");
  const got = new Promise<string>((resolve) => socket.once("data", (d: Buffer) => resolve(d.toString("latin1"))));
  socket.write(Buffer.from([0, 1, 2, 255, 13, 10]));
  assert.deepEqual([...Buffer.from(await got, "latin1")], [0, 1, 2, 255, 13, 10]);
  socket.destroy();
  // The request: POST, the connect route of that sandbox, the upgrade token,
  // no body, no query: nothing in it chooses a host or a port.
  assert.equal(f.seen.length, 1);
  const s = f.seen[0] as Seen;
  assert.equal(s.method, "POST");
  assert.equal(s.url, "/v1/tenant/sandboxes/tabcdefghij/connect");
  assert.equal(s.upgrade, CONNECT_PROTOCOL);
  assert.match(s.connection.toLowerCase(), /upgrade/);
  assert.equal(s.contentLength, "0");
});

test("openConnect turns a refusal into a TenantError with the status", async (t) => {
  const f = await fakeConnect(t);
  if (!f) return;
  await assert.rejects(f.client.openConnect("tstopped001"), (e: unknown) => e instanceof TenantError && e.status === 409 && /sandbox is not running/.test(e.message));
});

test("openConnect refuses a malformed sandbox ID before it connects", async () => {
  const c = new TenantClient("/nonexistent/tenant.sock");
  for (const id of ["", "../etc", "tabcdefghij/../x", "T1", "tabcdefghij?port=22"]) {
    await assert.rejects(c.openConnect(id), (e: unknown) => e instanceof TenantError && /invalid sandbox id/.test(e.message), id);
  }
});
