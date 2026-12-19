// SPIKE 10: throwaway runner ingress. A TLS listener on 127.0.0.1 in the
// plugin worker; an authenticated upgrade is piped, as raw bytes, through a
// tenant exec stream to 127.0.0.1:43127 in the sandbox (a node one-liner there
// stands in for the later `wsm-fs connect`).
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import type { TenantClient } from "./tenant.ts";

const HEADER = "x-wsm-runner-ingress";
const MAX_HEAD = 16 * 1024;
const PIPE_JS =
  'const s=require("net").connect(43127,"127.0.0.1");' +
  'process.stdin.pipe(s);s.pipe(process.stdout);' +
  's.on("error",()=>process.exit(2));s.on("close",()=>process.exit(0));process.stdin.on("end",()=>s.end());';

interface Reg { sandbox: string; path: string; secret: Buffer; generation: number; conns: Set<Duplex>; }

export class RunnerIngress {
  private server: tls.Server | null = null;
  private port = 0;
  private regs = new Map<string, Reg>();
  private gens = new Map<string, number>();
  private tenant: TenantClient;
  private log: { info(m: string): void; warn(m: string): void };
  constructor(tenant: TenantClient, log: { info(m: string): void; warn(m: string): void }) {
    this.tenant = tenant;
    this.log = log;
  }

  private async listen(): Promise<number> {
    if (this.server) return this.port;
    const cert = readFileSync("/opt/wsm-ingress/cert.pem");
    const key = readFileSync("/opt/wsm-ingress/key.pem");
    const srv = tls.createServer({ cert, key, minVersion: "TLSv1.3" }, (sock) => this.onConn(sock));
    await new Promise<void>((res, rej) => { srv.once("error", rej); srv.listen(0, "127.0.0.1", () => res()); });
    this.server = srv;
    this.port = (srv.address() as { port: number }).port;
    this.log.info(`spike ingress listening 127.0.0.1:${this.port}`);
    return this.port;
  }

  async endpoint(leaseId: string, sandbox: string, path: string) {
    const port = await this.listen();
    const old = this.regs.get(leaseId);
    if (old) { for (const c of old.conns) c.destroy(); }
    const gen = (this.gens.get(leaseId) ?? 0) + 1;
    this.gens.set(leaseId, gen);
    const secret = randomBytes(32);
    this.regs.set(leaseId, { sandbox, path, secret, generation: gen, conns: new Set() });
    this.log.info(`spike ingress endpoint lease=${leaseId} path=${path} gen=${gen}`);
    return {
      kind: "authenticated_websocket" as const,
      websocketUrl: `wss://127.0.0.1:${port}${path}`,
      secretHeaders: [{ name: HEADER, value: secret.toString("base64url") }],
      generation: String(gen),
    };
  }

  private onConn(sock: tls.TLSSocket): void {
    let buf = Buffer.alloc(0);
    const onData = (c: Buffer) => {
      buf = Buffer.concat([buf, c]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) { if (buf.length > MAX_HEAD) sock.destroy(); return; }
      sock.off("data", onData);
      sock.pause();
      void this.route(sock, buf, end + 4).catch((e) => { this.log.warn(`spike ingress route: ${e}`); sock.destroy(); });
    };
    sock.on("data", onData);
    sock.on("error", () => {});
  }

  private async route(sock: tls.TLSSocket, buf: Buffer, headEnd: number): Promise<void> {
    const head = buf.subarray(0, headEnd).toString("latin1");
    const lines = head.split("\r\n");
    const m = /^GET (\S+) HTTP\/1\.1$/.exec(lines[0] ?? "");
    const presented = lines.slice(1).map((l) => /^([^:]+):\s*(.*)$/.exec(l)).find((x) => x !== null && (x[1] ?? "").toLowerCase() === HEADER)?.[2] ?? "";
    let reg: Reg | undefined;
    for (const r of this.regs.values()) {
      const a = Buffer.from(presented), b = Buffer.from(r.secret.toString("base64url"));
      if (m && m[1] === r.path && a.length === b.length && timingSafeEqual(a, b)) reg = r;
    }
    if (!reg) { sock.end("HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"); return; }
    const rebuilt = lines.filter((l, i) => i === 0 || !l.toLowerCase().startsWith(HEADER + ":")).join("\r\n");
    const reqHead = Buffer.from(rebuilt, "latin1");
    const rest = buf.subarray(headEnd);
    const ex = await this.tenant.openExec(reg.sandbox, { argv: ["node", "-e", PIPE_JS], timeoutSeconds: 4 * 3600, stdin: true, stdoutLimit: 512 << 20, stderrLimit: 64 << 10 }, {
      stdout: (c) => { sock.write(c); },
      stderr: (c) => this.log.warn(`spike ingress sandbox stderr: ${c.toString("latin1").slice(0, 200)}`),
    });
    reg.conns.add(sock);
    sock.on("close", () => { reg.conns.delete(sock); ex.close(); });
    ex.done.then((i) => { this.log.info(`spike ingress exec ended code=${i.code}`); sock.destroy(); }, () => sock.destroy());
    await ex.writeStdin(Buffer.concat([reqHead, rest]));
    sock.on("data", (c: Buffer) => { void ex.writeStdin(c); });
    sock.resume();
  }
}
