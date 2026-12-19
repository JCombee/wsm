import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { PassThrough, Duplex } from "node:stream";
import tls from "node:tls";
import { after, before, test } from "node:test";
import manifest from "../src/manifest.ts";
import {
  MAX_HEAD_BYTES,
  parseHead,
  RunnerIngress,
  SECRET_HEADER,
  type IngressEndpoint,
  type OpenConnect,
} from "../src/runner-ingress.ts";
import { silentLog } from "../src/exec.ts";

// Throwaway TLS material for 127.0.0.1, made by openssl for this run.
let dir = "";
let ca = "";
let cert = Buffer.alloc(0);
let key = Buffer.alloc(0);
let haveOpenssl = true;

before(() => {
  dir = mkdtempSync(path.join(tmpdir(), "wsm-ingress-test-"));
  try {
    const run = (...a: string[]) => execFileSync("openssl", a, { cwd: dir, stdio: "pipe" });
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key");
    run("req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "2", "-subj", "/CN=test", "-out", "ca.pem");
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "leaf.key");
    run("pkcs8", "-topk8", "-nocrypt", "-in", "leaf.key", "-out", "key.pem");
    run("req", "-new", "-key", "leaf.key", "-subj", "/CN=127.0.0.1", "-out", "leaf.csr");
    writeFileSync(path.join(dir, "ext"), "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-sha256", "-extfile", "ext", "-out", "cert.pem");
    ca = readFileSync(path.join(dir, "ca.pem"), "utf8");
    cert = readFileSync(path.join(dir, "cert.pem"));
    key = readFileSync(path.join(dir, "key.pem"));
  } catch {
    haveOpenssl = false;
  }
});
after(() => rmSync(dir, { recursive: true, force: true }));

/** pair makes two ends of an in-memory duplex stream. */
function pair(): [Duplex, Duplex] {
  const ab = new PassThrough();
  const ba = new PassThrough();
  const near = Duplex.from({ readable: ba, writable: ab });
  const far = Duplex.from({ readable: ab, writable: ba });
  // Destroying one end aborts the other; a test does not care.
  near.on("error", () => {});
  far.on("error", () => {});
  return [near, far];
}

interface Rig {
  ingress: RunnerIngress;
  opened: string[];
  /** far holds the sandbox end of every tunnel, in order. */
  far: Duplex[];
  failNext: { v: boolean };
  port: number;
  ep: IngressEndpoint;
  secret: string;
}

async function rig(over: { maxPerLease?: number; path?: string; headTimeoutMs?: number } = {}): Promise<Rig> {
  const opened: string[] = [];
  const far: Duplex[] = [];
  const failNext = { v: false };
  const open: OpenConnect = async (sandbox) => {
    opened.push(sandbox);
    if (failNext.v) {
      failNext.v = false;
      throw new Error("tenant API connect: status 409");
    }
    const [near, f] = pair();
    far.push(f);
    return { socket: near, head: Buffer.alloc(0) };
  };
  const ingress = new RunnerIngress({ open, log: silentLog, tlsMaterial: () => ({ cert, key }), maxPerLease: over.maxPerLease, headTimeoutMs: over.headTimeoutMs });
  const ep = await ingress.endpoint("wsm:tabcdefghij", "tabcdefghij", over.path ?? "/api/runner/v1/connect/run-1");
  return { ingress, opened, far, failNext, port: ingress.port as number, ep, secret: ep.secretHeaders[0]?.value ?? "" };
}

/** upgrade sends a request and returns the socket and the first bytes back. */
function request(r: Rig, head: string | Buffer, extra?: Buffer): Promise<{ sock: tls.TLSSocket; first: string }> {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => {
      sock.write(head);
      if (extra) sock.write(extra);
    });
    sock.once("data", (d) => resolve({ sock, first: d.toString("latin1") }));
    sock.once("error", reject);
    sock.once("close", () => resolve({ sock, first: "" }));
  });
}

function upgradeHead(r: Rig, over: { path?: string; secret?: string | null; extra?: string } = {}): string {
  const p = over.path ?? new URL(r.ep.websocketUrl).pathname;
  const secret = over.secret === undefined ? r.secret : over.secret;
  return (
    `GET ${p} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n` +
    (secret === null ? "" : `${SECRET_HEADER}: ${secret}\r\n`) +
    (over.extra ?? "") +
    "\r\n"
  );
}

const withRig = (name: string, fn: (r: Rig) => Promise<void>, over?: { maxPerLease?: number; path?: string; headTimeoutMs?: number }) =>
  test(name, { skip: !haveOpenssl && "openssl is not available" }, async () => {
    const r = await rig(over);
    try {
      await fn(r);
    } finally {
      await r.ingress.closeAll();
    }
  });

function collectFar(f: Duplex): Promise<Buffer> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    f.on("data", (c: Buffer) => chunks.push(c));
    setTimeout(() => resolve(Buffer.concat(chunks)), 150);
  });
}

test("the manifest advertises the runner ingress next to the duplex bridge", () => {
  const caps = manifest.environmentDrivers?.[0]?.sandboxCapabilities as Record<string, unknown>;
  assert.equal(caps.runnerWebSocketIngress, true);
  assert.equal(caps.duplexCommandStream, true);
});

withRig("an endpoint is a wss URL on the loopback with a 256-bit secret and a generation", async (r) => {
  const u = new URL(r.ep.websocketUrl);
  assert.equal(u.protocol, "wss:");
  assert.equal(u.hostname, "127.0.0.1");
  assert.equal(u.pathname, "/api/runner/v1/connect/run-1");
  assert.equal(u.search + u.hash + u.username + u.password, "");
  assert.equal(r.ep.kind, "authenticated_websocket");
  assert.equal(r.ep.secretHeaders.length, 1);
  assert.equal(r.ep.secretHeaders[0]?.name, SECRET_HEADER);
  assert.match(r.secret, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(r.ep.generation, "1");
  const again = await r.ingress.endpoint("wsm:tabcdefghij", "tabcdefghij", "/api/runner/v1/connect/run-1");
  assert.equal(again.generation, "2");
  assert.notEqual(again.secretHeaders[0]?.value, r.secret);
  assert.equal(new URL(again.websocketUrl).port, u.port, "one listener serves every endpoint");
});

withRig("a valid secret opens the tunnel; the head goes on without the secret, once, and bytes flow both ways", async (r) => {
  const head = upgradeHead(r, { extra: "X-Other: kept\r\n" });
  const { sock } = await new Promise<{ sock: tls.TLSSocket; first: string }>((resolve, reject) => {
    const s = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => {
      // The head and the first bytes after it arrive in one write.
      s.write(Buffer.concat([Buffer.from(head, "latin1"), Buffer.from("FIRST")]));
    });
    s.once("error", reject);
    setTimeout(() => resolve({ sock: s, first: "" }), 100);
  });
  for (let i = 0; i < 50 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  assert.deepEqual(r.opened, ["tabcdefghij"]);
  const far = r.far[0] as Duplex;
  const got = collectFar(far);
  sock.write("MORE");
  far.write("101 from the runner");
  const answer = await new Promise<string>((resolve) => sock.once("data", (d) => resolve(d.toString())));
  assert.equal(answer, "101 from the runner");
  const forwarded = (await got).toString("latin1");
  const blank = forwarded.indexOf("\r\n\r\n");
  assert.ok(blank > 0, "the forwarded head ends with a blank line");
  assert.equal(forwarded.indexOf("\r\n\r\n", blank + 4) === -1 || forwarded.slice(blank + 4).startsWith("FIRST"), true);
  assert.ok(forwarded.slice(blank + 4).startsWith("FIRSTMORE"), `bytes after the head: ${JSON.stringify(forwarded.slice(blank + 4))}`);
  assert.ok(!forwarded.toLowerCase().includes(SECRET_HEADER), "the secret header went on");
  assert.ok(!forwarded.includes(r.secret), "the secret value went on");
  assert.ok(forwarded.startsWith(`GET /api/runner/v1/connect/run-1 HTTP/1.1\r\n`) && forwarded.includes("X-Other: kept\r\n"));
  assert.equal(parseHead(Buffer.from(forwarded.slice(0, blank + 4), "latin1"))?.secret, null, "the forwarded head parses as one request");
  assert.equal(r.ingress.open("wsm:tabcdefghij"), 1);
  sock.destroy();
});

withRig("a head that arrives in pieces still works", async (r) => {
  const head = upgradeHead(r);
  const sock = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" });
  await new Promise((x) => sock.once("secureConnect", x));
  for (let i = 0; i < head.length; i += 17) {
    sock.write(head.slice(i, i + 17));
    await new Promise((x) => setTimeout(x, 2));
  }
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  sock.destroy();
});

withRig("a wrong, missing, doubled or malformed secret is a 401 and opens nothing", async (r) => {
  const cases: [string, string][] = [
    ["wrong", upgradeHead(r, { secret: "A".repeat(43) })],
    ["missing", upgradeHead(r, { secret: null })],
    ["empty", upgradeHead(r, { secret: "" })],
    ["short prefix", upgradeHead(r, { secret: r.secret.slice(0, 20) })],
    ["doubled", upgradeHead(r, { extra: `${SECRET_HEADER}: ${r.secret}\r\n` })],
    ["wrong case name is still the header", upgradeHead(r, { secret: "B".repeat(43) }).replace(SECRET_HEADER, "X-WSM-Runner-Ingress")],
  ];
  for (const [name, head] of cases) {
    const { first } = await request(r, head);
    assert.match(first, /^HTTP\/1\.1 401 /, name);
  }
  assert.equal(r.opened.length, 0);
});

withRig("the case of the header name does not matter for the right secret", async (r) => {
  const head = upgradeHead(r).replace(SECRET_HEADER, "X-WSM-Runner-Ingress");
  const sock = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => sock.write(head));
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  sock.destroy();
});

withRig("a refresh makes the old secret worthless; the new one works; an open stream stays", async (r) => {
  const first = { sock: tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => first.sock.write(upgradeHead(r))) };
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  const ep2 = await r.ingress.endpoint("wsm:tabcdefghij", "tabcdefghij", "/api/runner/v1/connect/run-1");
  const old = await request(r, upgradeHead(r));
  assert.match(old.first, /^HTTP\/1\.1 401 /, "the old secret");
  assert.equal(r.far.length, 1);
  assert.equal(r.ingress.open("wsm:tabcdefghij"), 1, "the stream opened with the old secret is still open");
  const fresh = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () =>
    fresh.write(upgradeHead(r, { secret: ep2.secretHeaders[0]?.value })),
  );
  for (let i = 0; i < 100 && r.far.length < 2; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 2);
  fresh.destroy();
  first.sock.destroy();
});

withRig("a path that is not registered is a 404, and so is a path of another run", async (r) => {
  for (const p of ["/x", "/api/runner/v1/connect/run-2", "/api/runner/v1/connect/run-1/x", "/api/runner/v1/connect/RUN-1"]) {
    const { first } = await request(r, upgradeHead(r, { path: p }));
    assert.match(first, /^HTTP\/1\.1 404 /, p);
  }
  assert.equal(r.opened.length, 0);
});

withRig("a malformed request is a 400", async (r) => {
  const bad = [
    "POST /api/runner/v1/connect/run-1 HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET /api/runner/v1/connect/run-1 HTTP/1.0\r\nHost: x\r\n\r\n",
    "GET /api/runner/v1/connect/run-1 HTTP/1.1\r\nHost: x\r\n folded: header\r\n\r\n",
    "GET /api/runner/v1/connect/run-1 HTTP/1.1\r\nbad name: x\r\n\r\n",
    "GET http://x/api/runner/v1/connect/run-1 HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET /a b HTTP/1.1\r\nHost: x\r\n\r\n",
  ];
  for (const b of bad) {
    const { first } = await request(r, b);
    assert.match(first, /^HTTP\/1\.1 400 /, JSON.stringify(b));
  }
  assert.equal(r.opened.length, 0);
});

withRig("a head over 16 KiB is refused", async (r) => {
  const big = upgradeHead(r, { extra: `X-Big: ${"a".repeat(MAX_HEAD_BYTES)}\r\n` });
  const { first } = await request(r, big);
  assert.match(first, /^HTTP\/1\.1 431 /);
  // The same without a blank line at all.
  const { first: f2 } = await request(r, "GET / HTTP/1.1\r\n" + "a: b\r\n".repeat(4000));
  assert.match(f2, /^HTTP\/1\.1 431 /);
  assert.equal(r.opened.length, 0);
});

withRig(
  "a head that never ends is dropped",
  async (r) => {
    const sock = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => sock.write("GET /api"));
    const closed = await new Promise<boolean>((resolve) => {
      sock.once("close", () => resolve(true));
      setTimeout(() => resolve(false), 2000);
    });
    assert.equal(closed, true);
  },
  { headTimeoutMs: 200 },
);

withRig(
  "the ninth stream of a lease is a 429, and a closed stream frees its slot",
  async (r) => {
    const socks: tls.TLSSocket[] = [];
    for (let i = 0; i < 2; i++) {
      const s = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => s.write(upgradeHead(r)));
      socks.push(s);
    }
    for (let i = 0; i < 100 && r.far.length < 2; i++) await new Promise((x) => setTimeout(x, 10));
    assert.equal(r.far.length, 2);
    const over = await request(r, upgradeHead(r));
    assert.match(over.first, /^HTTP\/1\.1 429 /);
    socks[0]?.destroy();
    for (let i = 0; i < 100 && r.ingress.open("wsm:tabcdefghij") > 1; i++) await new Promise((x) => setTimeout(x, 10));
    const s3 = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => s3.write(upgradeHead(r)));
    for (let i = 0; i < 100 && r.far.length < 3; i++) await new Promise((x) => setTimeout(x, 10));
    assert.equal(r.far.length, 3);
    for (const s of [...socks, s3]) s.destroy();
  },
  { maxPerLease: 2 },
);

withRig("a sandbox that refuses the stream is a 502 and takes no slot", async (r) => {
  r.failNext.v = true;
  const { first } = await request(r, upgradeHead(r));
  assert.match(first, /^HTTP\/1\.1 502 /);
  assert.equal(r.ingress.open("wsm:tabcdefghij"), 0);
  const s = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => s.write(upgradeHead(r)));
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  s.destroy();
});

withRig("releasing the lease closes its streams and ends its endpoints", async (r) => {
  const s = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () => s.write(upgradeHead(r)));
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.equal(r.far.length, 1);
  const closed = new Promise<boolean>((resolve) => s.once("close", () => resolve(true)));
  const farClosed = new Promise<boolean>((resolve) => (r.far[0] as Duplex).once("close", () => resolve(true)));
  r.ingress.revokeLease("wsm:tabcdefghij");
  assert.equal(await closed, true);
  assert.equal(await farClosed, true);
  assert.equal(r.ingress.open("wsm:tabcdefghij"), 0);
  const late = await request(r, upgradeHead(r));
  assert.match(late.first, /^HTTP\/1\.1 404 /, "the endpoint is gone");
});

withRig("other leases are not touched by a release", async (r) => {
  const other = await r.ingress.endpoint("wsm:tother000001", "tother000001", "/api/runner/v1/connect/run-9");
  r.ingress.revokeLease("wsm:tabcdefghij");
  const s = tls.connect({ host: "127.0.0.1", port: r.port, ca, servername: "127.0.0.1" }, () =>
    s.write(upgradeHead(r, { path: "/api/runner/v1/connect/run-9", secret: other.secretHeaders[0]?.value })),
  );
  for (let i = 0; i < 100 && r.far.length === 0; i++) await new Promise((x) => setTimeout(x, 10));
  assert.deepEqual(r.opened, ["tother000001"]);
  s.destroy();
});

test("an endpoint with a bad path or without TLS material is refused", async () => {
  const ing = new RunnerIngress({ open: async () => ({ socket: new PassThrough() as unknown as Duplex, head: Buffer.alloc(0) }), log: silentLog, tlsMaterial: () => ({ cert, key }) });
  await assert.rejects(ing.endpoint("wsm:t", "tabcdefghij", "no-slash"));
  await assert.rejects(ing.endpoint("wsm:t", "tabcdefghij", "/a?b=1"));
  await assert.rejects(ing.endpoint("wsm:t", "tabcdefghij", "/a#b"));
  await ing.closeAll();
  const noTls = new RunnerIngress({ open: async () => ({ socket: new PassThrough() as unknown as Duplex, head: Buffer.alloc(0) }), log: silentLog, tlsMaterial: () => { throw new Error("ENOENT"); } });
  await assert.rejects(noTls.endpoint("wsm:t", "tabcdefghij", "/a/b"), /no TLS material/);
});

test("parseHead keeps every other header and cuts only the secret", () => {
  const h = parseHead(Buffer.from(`GET /p HTTP/1.1\r\nA: 1\r\n${SECRET_HEADER}: s3cret\r\nB: 2\r\n\r\n`, "latin1"));
  assert.ok(h);
  assert.equal(h?.secret, "s3cret");
  assert.equal(h?.forward.toString("latin1"), "GET /p HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n");
  assert.equal(parseHead(Buffer.from("GET /p HTTP/1.1\r\n\r\n", "latin1"))?.forward.toString("latin1"), "GET /p HTTP/1.1\r\n\r\n");
  assert.equal(parseHead(Buffer.from("GET /p HTTP/1.1\r\nA: 1\r\n", "latin1")), null);
});
