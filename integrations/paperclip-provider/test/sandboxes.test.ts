// Sandboxes: a fresh sandbox is prepared before its lease is handed out, and
// deleted again when preparing it fails.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Sandboxes, type ResolvedLease } from "../src/sandboxes.ts";

import { silentLog } from "../src/exec.ts";

function fakeTenant(status = "running") {
  const removed: string[] = [];
  return {
    removed,
    tenant: {
      async create() { return { id: "tabcdef1234", status }; },
      async get(id: string) { return { id, status }; },
      async remove(id: string) { removed.push(id); return true; },
    },
  };
}

test("acquire prepares the sandbox before handing out the lease", async () => {
  const f = fakeTenant();
  const prepared: string[] = [];
  const s = new Sandboxes(f.tenant as never, silentLog, async (l: ResolvedLease) => { prepared.push(l.sandbox); });
  const lease = await s.acquire();
  assert.deepEqual(prepared, ["tabcdef1234"]);
  assert.equal(lease.sandbox, "tabcdef1234");
  assert.deepEqual(f.removed, []);
});

test("acquire deletes the sandbox when preparing it fails", async () => {
  const f = fakeTenant();
  const s = new Sandboxes(f.tenant as never, silentLog, async () => { throw new Error("mkdir failed"); });
  await assert.rejects(s.acquire(), /mkdir failed/);
  assert.deepEqual(f.removed, ["tabcdef1234"]);
  assert.equal(s.cached("wsm:tabcdef1234"), null);
});

test("acquire without a prepare step still works", async () => {
  const f = fakeTenant();
  const s = new Sandboxes(f.tenant as never, silentLog);
  assert.equal((await s.acquire()).sandbox, "tabcdef1234");
});
