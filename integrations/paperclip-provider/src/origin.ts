// The control room's local "origin" (plan §6.4): a bare repository on the
// control room's volume that holds the project's base branch, which the
// plugin fetches from wsm's mirror as a bundle over the tenant socket. A
// Paperclip project workspace points at it with a file:// URL, so Paperclip
// clones and fetches as usual, and no git credential ever enters the control
// room (invariant 15). The branch comes from wsm (whoami), never from config.
//
// The bundle comes from wsm's mirror, not from a sandbox; git still runs with
// hooks and fsmonitor off, fsck on and submodules not followed.
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { constants as FS, promises as fs } from "node:fs";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { Transform, type Readable } from "node:stream";
import { BRANCH_RE, MAX_CODE_BUNDLE, TenantError, type WhoAmI } from "./tenant.ts";

/** ORIGIN_DIR is the bare repository on the control room's data volume. */
export const ORIGIN_DIR = "/paperclip/wsm/origin.git";
export const HOST_GIT = "/usr/bin/git";
/** A refresh within this window is skipped. */
export const REFRESH_INTERVAL_MS = 60_000;
const IDLE_MS = 120_000;
const GIT_TIMEOUT_MS = 300_000;

export class OriginError extends Error {}

export interface OriginTenant {
  whoami(): Promise<WhoAmI>;
  openCodeBundle(branch: string, idleMs: number): Promise<Readable>;
}

export interface OriginLog {
  info(msg: string): void;
  warn(msg: string): void;
}

export interface OriginOptions {
  dir?: string;
  git?: string;
  now?: () => number;
  maxBytes?: number;
}

export interface OriginState {
  branch: string;
  tip: string;
  bytes: number;
}

/** gitEnv is the whole environment of every git call: no user or system config. */
function gitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: "/usr/bin:/bin",
    LANG: "C.UTF-8",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    GIT_ALLOW_PROTOCOL: "file",
  };
}

// SAFE are the -c options of every git call on the origin.
const SAFE = [
  "-c", "core.hooksPath=/dev/null",
  "-c", "core.fsmonitor=false",
  "-c", "transfer.fsckObjects=true",
  "-c", "fetch.fsckObjects=true",
  "-c", "receive.fsckObjects=true",
  "-c", "submodule.recurse=false",
  "-c", "gc.auto=0",
  "-c", "maintenance.auto=false",
  "-c", "credential.helper=",
];

/** Origin keeps the bare origin repository up to date. One refresh runs at a time. */
export class Origin {
  readonly dir: string;
  private git: string;
  private now: () => number;
  private maxBytes: number;
  private running: Promise<OriginState | null> | null = null;
  private last = 0;
  private state: OriginState | null = null;
  private tenant: OriginTenant;
  private log: OriginLog;

  constructor(tenant: OriginTenant, log: OriginLog, opts: OriginOptions = {}) {
    this.tenant = tenant;
    this.log = log;
    this.dir = opts.dir ?? ORIGIN_DIR;
    this.git = opts.git ?? HOST_GIT;
    this.now = opts.now ?? Date.now;
    this.maxBytes = opts.maxBytes ?? MAX_CODE_BUNDLE;
  }

  /** current is the last state a refresh reached, or null. */
  get current(): OriginState | null {
    return this.state;
  }

  /**
   * refresh fetches the base branch into the origin. It returns null when the
   * project has no repository. A refresh within REFRESH_INTERVAL_MS of the last
   * good one is skipped unless force is set; concurrent callers share one run.
   */
  refresh(force = false): Promise<OriginState | null> {
    if (this.running) return this.running;
    if (!force && this.state && this.now() - this.last < REFRESH_INTERVAL_MS) return Promise.resolve(this.state);
    this.running = this.doRefresh().finally(() => {
      this.running = null;
    });
    return this.running;
  }

  private async doRefresh(): Promise<OriginState | null> {
    const me = await this.tenant.whoami();
    if (me.baseBranch === "") return null;
    const branch = me.baseBranch;
    if (!BRANCH_RE.test(branch)) throw new OriginError("invalid base branch");
    const parent = path.dirname(this.dir);
    await fs.mkdir(parent, { recursive: true, mode: 0o700 });
    const tmp = path.join(parent, `.bundle-${randomBytes(8).toString("hex")}`);
    try {
      const bytes = await this.download(branch, tmp);
      await this.ensureRepo(branch);
      await this.run(["--git-dir=" + this.dir, ...SAFE, "fetch", "--no-recurse-submodules", "--no-write-fetch-head",
        "--no-tags", "--quiet", tmp, `+refs/heads/${branch}:refs/heads/${branch}`]);
      await this.run(["--git-dir=" + this.dir, ...SAFE, "symbolic-ref", "HEAD", `refs/heads/${branch}`]);
      const tip = (await this.run(["--git-dir=" + this.dir, ...SAFE, "rev-parse", "--verify", `refs/heads/${branch}^{commit}`])).trim();
      if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(tip)) throw new OriginError("unexpected rev-parse output");
      this.state = { branch, tip, bytes };
      this.last = this.now();
      this.log.info(`wsm origin ${branch} at ${tip.slice(0, 12)} (${bytes} bytes)`);
      return this.state;
    } finally {
      await fs.rm(tmp, { force: true });
    }
  }

  /** download writes the code bundle to a new 0600 file, capped at maxBytes. */
  private async download(branch: string, file: string): Promise<number> {
    const stream = await this.tenant.openCodeBundle(branch, IDLE_MS);
    const max = this.maxBytes;
    let bytes = 0;
    const cap = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        bytes += chunk.length;
        if (bytes > max) cb(new OriginError(`code bundle exceeds ${max} bytes`));
        else cb(null, chunk);
      },
    });
    const fh = await fs.open(file, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
    try {
      await pipeline(stream, cap, fh.createWriteStream());
    } catch (e) {
      stream.destroy();
      throw e instanceof OriginError || e instanceof TenantError ? e : new OriginError(`code bundle: ${(e as Error).message}`);
    } finally {
      await fh.close().catch(() => {});
    }
    if (bytes === 0) throw new OriginError("empty code bundle");
    return bytes;
  }

  private async ensureRepo(branch: string): Promise<void> {
    try {
      const st = await fs.lstat(this.dir);
      if (!st.isDirectory()) throw new OriginError(`${this.dir} is not a directory`);
      return;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
    await this.run([...SAFE, "init", "--quiet", "--bare", `--initial-branch=${branch}`, this.dir]);
  }

  private run(args: string[]): Promise<string> {
    return new Promise((resolve, reject) => {
      execFile(this.git, args, { cwd: "/", env: gitEnv(), timeout: GIT_TIMEOUT_MS, maxBuffer: 1 << 20, shell: false },
        (err, stdout, stderr) => {
          if (err) {
            const why = String(stderr).replace(/[^\x20-\x7e\n]/g, "?").slice(0, 300);
            reject(new OriginError(`git ${args.find((a) => !a.startsWith("-") && !a.includes("=")) ?? ""} failed: ${why || err.message}`));
            return;
          }
          resolve(String(stdout));
        });
    });
  }
}
