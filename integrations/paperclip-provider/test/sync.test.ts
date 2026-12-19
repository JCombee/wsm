import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { setTenantClient, silentLog } from "../src/exec.ts";
import { syncIn } from "../src/sync.ts";
import type { ExecHandlers, ExitInfo, TenantClient, TenantExecSpec } from "../src/tenant.ts";

// A small directory must reach the sandbox's tar even when the exec stream
// opens late: the archive may not be consumed (and lost) before the exec
// stream reads it. The fake client opens slowly, like the tenant API does.
test("sync-in of a small directory delivers the whole archive to a late exec stream", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "wsm-sync-"));
  try {
    await writeFile(path.join(dir, "a.txt"), "hello\n");
    const received: Buffer[] = [];
    const exit: ExitInfo = { code: 0, timedOut: false, stopped: false, reason: "exit" };
    const client = {
      async openExec(_id: string, _spec: TenantExecSpec, _h: ExecHandlers) {
        await new Promise((r) => setTimeout(r, 150));
        let finish: (e: ExitInfo) => void = () => {};
        const done = new Promise<ExitInfo>((r) => (finish = r));
        return {
          done,
          errors: [] as string[],
          async writeStdin(d: Uint8Array) {
            received.push(Buffer.from(d));
          },
          async endStdin() {
            finish(exit);
          },
          close() {},
        };
      },
    };
    setTenantClient(client as unknown as TenantClient);
    const res = await syncIn({ target: { sandbox: "tabcdefghij" }, timeoutMs: 10_000, log: silentLog }, [
      { operationId: "op1", files: [{ sourcePath: dir, targetPath: "/workspace/x", kind: "directory" }] },
    ]);
    const all = Buffer.concat(received);
    assert.ok(all.length >= 512, `archive reached the exec stream: ${all.length} bytes`);
    assert.ok(all.includes(Buffer.from("a.txt")), "the archive lists the file");
    assert.equal(res.length, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
