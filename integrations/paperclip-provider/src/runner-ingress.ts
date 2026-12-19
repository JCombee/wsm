// The runner ingress (ADR 0035): how the Paperclip Runner in a sandbox reaches
// Paperclip without any network path from the sandbox to the control room.
//
// Paperclip asks for an authenticated wss: endpoint for a lease and dials it.
// The plugin worker listens for that with TLS on the pod's loopback, checks a
// per-endpoint secret, and pipes the raw bytes through wsm's tenant API
// (POST .../connect) to the Runner's listener in the sandbox. The plugin only
// pipes bytes: wsm decides whether the sandbox is this project's, where the
// stream goes (one fixed endpoint in the sandbox) and for how long.
//
// - The secret goes to Paperclip as a header value and is checked in constant
//   time. It is removed from the request head before the head goes on.
// - A refresh (Paperclip asks again after a 401) replaces the secret: the
//   old one stops working, streams that are open stay. Paperclip's own
//   `close` is a no-op on its side, so a lease's endpoints end when the lease
//   is released, or the worker shuts down.
// - The certificate and key come from fixed paths: a plugin worker gets a
//   bare environment, so no variable could name them.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { Socket } from "node:net";
import type { ExecLog } from "./exec.ts";

export const INGRESS_CERT_PATH = "/opt/wsm-ingress/cert.pem";
export const INGRESS_KEY_PATH = "/opt/wsm-ingress/key.pem";
/** SECRET_HEADER carries the endpoint's secret from Paperclip to the listener. */
export const SECRET_HEADER = "x-wsm-runner-ingress";
export const MAX_HEAD_BYTES = 16 * 1024;
export const MAX_CONNECTIONS_PER_LEASE = 8;
export const MAX_PENDING_SOCKETS = 64;
export const HEAD_TIMEOUT_MS = 10_000;

const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const PATH_RE = /^\/[A-Za-z0-9._~\/-]{1,512}$/;
const REQUEST_LINE_RE = /^GET (\/\S*) HTTP\/1\.1$/;

/** IngressEndpoint is what Paperclip gets for a lease: PluginEnvironmentRunnerIngressEndpoint. */
export interface IngressEndpoint {
  kind: "authenticated_websocket";
  websocketUrl: string;
  secretHeaders: Array<{ name: string; value: string }>;
  generation: string;
}

/** OpenConnect opens a raw stream to the Runner in a sandbox (TenantClient.openConnect). */
export type OpenConnect = (sandbox: string) => Promise<{ socket: Duplex; head: Buffer }>;

export interface IngressOptions {
  open: OpenConnect;
  log: ExecLog;
  /** tlsMaterial reads the certificate and key; fixed paths by default. */
  tlsMaterial?: () => { cert: Buffer; key: Buffer };
  headTimeoutMs?: number;
  maxPerLease?: number;
}

interface Registration {
  leaseId: string;
  sandbox: string;
  path: string;
  secret: Buffer;
  generation: number;
  conns: Set<Duplex>;
}

export class RunnerIngressError extends Error {}

/** reply writes a bodyless refusal; it says nothing about why. */
function refuse(sock: Duplex, status: number, text: string): void {
  sock.end(`HTTP/1.1 ${status} ${text}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`);
}

/** ParsedHead is a request head with the endpoint secret taken out. */
export interface ParsedHead {
  path: string;
  secret: string | null;
  /** duplicateSecret is true when the secret header appears more than once. */
  duplicateSecret: boolean;
  /** forward is the head to pass on: the secret header gone, ending in one blank line. */
  forward: Buffer;
}

/**
 * parseHead reads a request head (up to and including the blank line). It
 * accepts only `GET <path> HTTP/1.1` with token header names and no folded
 * lines; anything else is null.
 */
export function parseHead(head: Buffer): ParsedHead | null {
  const text = head.toString("latin1");
  if (!text.endsWith("\r\n\r\n")) return null;
  const lines = text.slice(0, -4).split("\r\n");
  const m = REQUEST_LINE_RE.exec(lines[0] ?? "");
  if (!m || !m[1] || !PATH_RE.test(m[1])) return null;
  const keep: string[] = [lines[0] as string];
  let secret: string | null = null;
  let duplicateSecret = false;
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon <= 0) return null;
    const name = line.slice(0, colon);
    if (!TOKEN_RE.test(name)) return null;
    if (name.toLowerCase() === SECRET_HEADER) {
      if (secret !== null) duplicateSecret = true;
      secret = line.slice(colon + 1).trim();
      continue;
    }
    keep.push(line);
  }
  return { path: m[1], secret, duplicateSecret, forward: Buffer.from(keep.join("\r\n") + "\r\n\r\n", "latin1") };
}

function sameSecret(presented: string, want: Buffer): boolean {
  const a = Buffer.from(presented, "latin1");
  // timingSafeEqual needs equal lengths; the length of a secret is not a secret.
  return a.length === want.length && timingSafeEqual(a, want);
}

export class RunnerIngress {
  private opts: IngressOptions;
  private server: tls.Server | null = null;
  private listening: Promise<number> | null = null;
  /** regs by lease ID and path. */
  private regs = new Map<string, Registration>();
  private generations = new Map<string, number>();
  private pending = new Set<Socket>();

  constructor(opts: IngressOptions) {
    this.opts = opts;
  }

  /** port is the listener's port once it listens (for tests). */
  get port(): number | null {
    return this.server ? (this.server.address() as { port: number } | null)?.port ?? null : null;
  }

  private material(): { cert: Buffer; key: Buffer } {
    return this.opts.tlsMaterial ? this.opts.tlsMaterial() : { cert: readFileSync(INGRESS_CERT_PATH), key: readFileSync(INGRESS_KEY_PATH) };
  }

  private listen(): Promise<number> {
    this.listening ??= new Promise<number>((resolve, reject) => {
      let srv: tls.Server;
      try {
        const { cert, key } = this.material();
        srv = tls.createServer({ cert, key, minVersion: "TLSv1.3" }, (sock) => this.onSocket(sock));
      } catch (e) {
        reject(new RunnerIngressError(`runner ingress: no TLS material: ${(e as Error).message}`));
        return;
      }
      srv.maxConnections = MAX_PENDING_SOCKETS + 8 * 64;
      srv.once("error", reject);
      // Loopback only; the port is chosen by the system.
      srv.listen(0, "127.0.0.1", () => {
        this.server = srv;
        const port = (srv.address() as { port: number }).port;
        this.opts.log.info(`wsm runner ingress listening on 127.0.0.1:${port}`);
        resolve(port);
      });
    });
    this.listening.catch(() => {
      this.listening = null;
    });
    return this.listening;
  }

  /**
   * endpoint makes (or, on a refresh, renews) the endpoint of a lease. The
   * path comes from Paperclip and is kept exactly: the dial must use it.
   */
  async endpoint(leaseId: string, sandbox: string, path: string): Promise<IngressEndpoint> {
    if (!PATH_RE.test(path)) throw new RunnerIngressError("runner ingress: invalid path");
    const port = await this.listen();
    const key = `${leaseId}\n${path}`;
    const generation = (this.generations.get(leaseId) ?? 0) + 1;
    this.generations.set(leaseId, generation);
    const old = this.regs.get(key);
    // The secret is compared as the text Paperclip sends back.
    const secretText = randomBytes(32).toString("base64url");
    const secret = Buffer.from(secretText, "latin1");
    // The old secret stops working at once; streams it opened stay.
    this.regs.set(key, { leaseId, sandbox, path, secret, generation, conns: old?.conns ?? new Set() });
    this.opts.log.info(`wsm runner ingress endpoint lease=${leaseId} generation=${generation}`);
    return {
      kind: "authenticated_websocket",
      websocketUrl: `wss://127.0.0.1:${port}${path}`,
      secretHeaders: [{ name: SECRET_HEADER, value: secretText }],
      generation: String(generation),
    };
  }

  /** revokeLease ends every endpoint of a lease and closes its streams. */
  revokeLease(leaseId: string): void {
    for (const [key, reg] of this.regs) {
      if (reg.leaseId !== leaseId) continue;
      this.regs.delete(key);
      for (const c of reg.conns) c.destroy();
      reg.conns.clear();
    }
    this.generations.delete(leaseId);
  }

  /** closeAll ends everything: the listener, every endpoint and every stream. */
  async closeAll(): Promise<void> {
    for (const leaseId of new Set([...this.regs.values()].map((r) => r.leaseId))) this.revokeLease(leaseId);
    for (const s of this.pending) s.destroy();
    this.pending.clear();
    const srv = this.server;
    this.server = null;
    this.listening = null;
    if (srv) await new Promise<void>((resolve) => srv.close(() => resolve()));
  }

  /** open counts the open streams of a lease (for tests and logs). */
  open(leaseId: string): number {
    let n = 0;
    for (const reg of this.regs.values()) if (reg.leaseId === leaseId) n += reg.conns.size;
    return n;
  }

  private onSocket(sock: Socket): void {
    this.pending.add(sock);
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => sock.destroy(), this.opts.headTimeoutMs ?? HEAD_TIMEOUT_MS);
    const done = (): void => {
      clearTimeout(timer);
      this.pending.delete(sock);
    };
    sock.on("close", done);
    sock.on("error", () => sock.destroy());
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0 || end + 4 > MAX_HEAD_BYTES) {
        // No end of head within the limit.
        if (buf.length > MAX_HEAD_BYTES) {
          sock.off("data", onData);
          refuse(sock, 431, "Request Header Fields Too Large");
        }
        return;
      }
      sock.off("data", onData);
      sock.pause();
      clearTimeout(timer);
      this.pending.delete(sock);
      void this.route(sock, buf.subarray(0, end + 4), buf.subarray(end + 4)).catch((e) => {
        this.opts.log.warn(`wsm runner ingress: ${(e as Error).message}`);
        sock.destroy();
      });
    };
    sock.on("data", onData);
  }

  /** match finds the registration of a path whose secret the request holds. */
  private match(head: ParsedHead): { reg?: Registration; pathKnown: boolean } {
    let pathKnown = false;
    for (const reg of this.regs.values()) {
      if (reg.path !== head.path) continue;
      pathKnown = true;
      if (head.secret !== null && !head.duplicateSecret && sameSecret(head.secret, reg.secret)) return { reg, pathKnown };
    }
    return { pathKnown };
  }

  private async route(sock: Socket, headBytes: Buffer, rest: Buffer): Promise<void> {
    const head = parseHead(headBytes);
    if (!head) {
      refuse(sock, 400, "Bad Request");
      return;
    }
    const { reg, pathKnown } = this.match(head);
    if (!pathKnown) {
      refuse(sock, 404, "Not Found");
      return;
    }
    if (!reg) {
      // Paperclip refreshes the endpoint after a 401.
      refuse(sock, 401, "Unauthorized");
      return;
    }
    if (reg.conns.size >= (this.opts.maxPerLease ?? MAX_CONNECTIONS_PER_LEASE)) {
      refuse(sock, 429, "Too Many Requests");
      return;
    }
    // Reserve the slot before the await, so a burst cannot pass the limit.
    reg.conns.add(sock);
    let tunnel: { socket: Duplex; head: Buffer };
    try {
      tunnel = await this.opts.open(reg.sandbox);
    } catch (e) {
      reg.conns.delete(sock);
      this.opts.log.warn(`wsm runner ingress: connect to sandbox ${reg.sandbox} failed: ${(e as Error).message.slice(0, 200)}`);
      refuse(sock, 502, "Bad Gateway");
      return;
    }
    const t = tunnel.socket;
    const end = (): void => {
      reg.conns.delete(sock);
      sock.destroy();
      t.destroy();
    };
    sock.once("close", end);
    sock.once("error", end);
    t.once("close", end);
    t.once("error", end);
    if (!this.regs.has(`${reg.leaseId}\n${reg.path}`)) {
      // The lease was released while the stream opened.
      end();
      return;
    }
    // The head goes on without the secret; whatever came after it follows.
    t.write(head.forward);
    if (rest.length > 0) t.write(rest);
    if (tunnel.head.length > 0) sock.write(tunnel.head);
    sock.pipe(t);
    t.pipe(sock);
    sock.resume();
  }
}
