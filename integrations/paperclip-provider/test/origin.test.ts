import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { Origin, OriginError, type OriginTenant } from "../src/origin.ts";
import { TenantError, type WhoAmI } from "../src/tenant.ts";

const env = { PATH: "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", HOME: "/" };

function git(dir: string, ...args: string[]): string {
  return execFileSync("/usr/bin/git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { env }).toString().trim();
}

/** fixture is an upstream repository and a fake tenant serving its bundles. */
function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "wsm-origin-"));
  const up = path.join(root, "up");
  execFileSync("/usr/bin/git", ["init", "-q", "--initial-branch=trunk", up], { env });
  const commit = (name: string) => {
    execFileSync("/bin/sh", ["-c", `echo ${name} > "$1/${name}"`, "sh", up]);
    git(up, "add", ".");
    git(up, "commit", "-q", "-m", name);
    return git(up, "rev-parse", "HEAD");
  };
  const calls: string[] = [];
  const tenant: OriginTenant & { who: WhoAmI; fail?: Error; extra?: Buffer } = {
    who: { project: "app", peerUid: 1, baseBranch: "trunk" },
    async whoami() {
      return this.who;
    },
    async openCodeBundle(branch: string) {
      calls.push(branch);
      if (this.fail) throw this.fail;
      const data = execFileSync("/usr/bin/git", ["-C", up, "bundle", "create", "-", `refs/heads/${branch}`], { env, stdio: ["ignore", "pipe", "ignore"] });
      return Readable.from([this.extra ? Buffer.concat([data, this.extra]) : data]);
    },
  };
  const logs: string[] = [];
  const log = { info: (m: string) => logs.push(m), warn: (m: string) => logs.push("warn " + m) };
  const dir = path.join(root, "cr", "wsm", "origin.git");
  return { root, up, commit, tenant, calls, logs, log, dir, done: () => rmSync(root, { recursive: true, force: true }) };
}

test("origin follows the base branch", async () => {
  const f = fixture();
  try {
    let now = 1_000_000;
    const o = new Origin(f.tenant, f.log, { dir: f.dir, now: () => now });
    const first = f.commit("a");
    const st = await o.refresh();
    assert.equal(st?.branch, "trunk");
    assert.equal(st?.tip, first);
    assert.equal(git(f.dir, "rev-parse", "refs/heads/trunk"), first);
    assert.equal(git(f.dir, "symbolic-ref", "HEAD"), "refs/heads/trunk");
    assert.equal(git(f.dir, "rev-parse", "--is-bare-repository"), "true");
    // No temporary bundle stays behind.
    assert.deepEqual(readdirSync(path.dirname(f.dir)), ["origin.git"]);

    // Within the interval a refresh is skipped; concurrent ones share a run.
    const second = f.commit("b");
    assert.equal((await o.refresh())?.tip, first);
    assert.equal(f.calls.length, 1);
    now += 61_000;
    const [x, y] = await Promise.all([o.refresh(), o.refresh()]);
    assert.equal(x?.tip, second);
    assert.equal(y, x);
    assert.equal(f.calls.length, 2);

    // A forced update upstream (history rewritten) follows too.
    git(f.up, "reset", "-q", "--hard", first);
    const third = f.commit("c");
    assert.equal((await o.refresh(true))?.tip, third);

    // Hooks in the origin never run: the fetch disables them.
    execFileSync("/bin/sh", ["-c", 'mkdir -p "$1/hooks" && printf "#!/bin/sh\\ntouch \\"$2\\"\\n" > "$1/hooks/reference-transaction" && chmod +x "$1/hooks/reference-transaction"', "sh", f.dir, path.join(f.root, "hooked")]);
    f.commit("d");
    await o.refresh(true);
    assert.equal(readdirSync(f.root).includes("hooked"), false);
  } finally {
    f.done();
  }
});

test("origin without a repository does nothing", async () => {
  const f = fixture();
  try {
    f.tenant.who = { project: "app", peerUid: 1, baseBranch: "" };
    const o = new Origin(f.tenant, f.log, { dir: f.dir });
    assert.equal(await o.refresh(), null);
    assert.equal(f.calls.length, 0);
  } finally {
    f.done();
  }
});

test("origin refuses bad bundles and keeps the old state", async () => {
  const f = fixture();
  try {
    const o = new Origin(f.tenant, f.log, { dir: f.dir, maxBytes: 4096 });
    const first = f.commit("a");
    await o.refresh();
    f.commit("b");

    f.tenant.fail = new TenantError("tenant API code bundle: status 400", 400);
    await assert.rejects(o.refresh(true), TenantError);
    f.tenant.fail = undefined;

    f.tenant.extra = Buffer.alloc(8192);
    await assert.rejects(o.refresh(true), OriginError);
    f.tenant.extra = undefined;

    assert.equal(git(f.dir, "rev-parse", "refs/heads/trunk"), first);
    assert.equal(o.current?.tip, first);
    assert.deepEqual(readdirSync(path.dirname(f.dir)), ["origin.git"]);

    // Garbage is refused by git.
    const garbage = new Origin({ ...f.tenant, whoami: f.tenant.whoami.bind(f.tenant), openCodeBundle: async () => Readable.from([Buffer.from("not a bundle\n")]) }, f.log, { dir: f.dir });
    await assert.rejects(garbage.refresh(true), OriginError);
    assert.equal(git(f.dir, "rev-parse", "refs/heads/trunk"), first);
    assert.ok(readFileSync(path.join(f.dir, "HEAD"), "utf8").includes("refs/heads/trunk"));
  } finally {
    f.done();
  }
});
