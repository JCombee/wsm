// The control room's start check (ADR 0023). Paperclip starts only after it
// passed: wsm-cr-paperclip.container requires it. It waits until the pod's
// PostgreSQL accepts connections and its object store answers, creates
// Paperclip's bucket once, and checks that the store enforces conditional
// writes. Paperclip's run-log journal publishes with If-None-Match: * and
// If-Match and refuses a store that ignores them (spike 07). The object
// store key comes from the environment; this file holds no secret.
import net from "node:net";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const s3 = require("/opt/paperclip/lib/node_modules/paperclipai/node_modules/@aws-sdk/client-s3");

const WAIT_MS = 120_000;
const deadline = Date.now() + WAIT_MS;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const status = (x) => x?.$metadata?.httpStatusCode ?? x?.name ?? String(x);

// pgReady sends a startup message for the user paperclip. A server that
// accepts connections asks for authentication ('R'); one that is still
// starting answers with an error ('E').
function pgReady() {
  return new Promise((resolve) => {
    const params = Buffer.from("user\0paperclip\0database\0postgres\0\0");
    const msg = Buffer.alloc(8 + params.length);
    msg.writeInt32BE(msg.length, 0);
    msg.writeInt32BE(196608, 4); // protocol 3.0
    params.copy(msg, 8);
    const sock = net.connect(5432, "127.0.0.1");
    const done = (ok) => {
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(3000, () => done(false));
    sock.on("connect", () => sock.write(msg));
    sock.once("data", (d) => done(d[0] === 0x52));
    sock.on("error", () => done(false));
  });
}

// until retries fn every second until it returns true or the deadline
// passes; the error names the last failure.
async function until(what, fn) {
  let last = "no answer";
  for (;;) {
    try {
      if (await fn()) return;
    } catch (x) {
      last = String(status(x)).slice(0, 200);
    }
    if (Date.now() > deadline) throw new Error(`${what} is not ready after ${WAIT_MS / 1000} s (${last})`);
    await sleep(1000);
  }
}

const env = process.env;
const client = new s3.S3Client({
  region: env.PAPERCLIP_STORAGE_S3_REGION,
  endpoint: env.PAPERCLIP_STORAGE_S3_ENDPOINT,
  forcePathStyle: true,
});
const Bucket = env.PAPERCLIP_STORAGE_S3_BUCKET;

try {
  await until("PostgreSQL", pgReady);
  let bucket = "exists";
  await until("the object store", async () => {
    try {
      await client.send(new s3.HeadBucketCommand({ Bucket }));
    } catch (x) {
      if (![404, "NotFound", "NoSuchBucket"].includes(status(x))) throw x;
      await client.send(new s3.CreateBucketCommand({ Bucket }));
      bucket = "created";
    }
    return true;
  });
  const Key = `wsm-start-check-${Date.now()}`;
  const put = async (extra) => {
    try {
      return (await client.send(new s3.PutObjectCommand({ Bucket, Key, Body: "wsm", ...extra }))).$metadata.httpStatusCode;
    } catch (x) {
      return status(x);
    }
  };
  const first = await put({ IfNoneMatch: "*" });
  const again = await put({ IfNoneMatch: "*" });
  const wrong = await put({ IfMatch: '"wsm-impossible-etag"' });
  await client.send(new s3.DeleteObjectCommand({ Bucket, Key })).catch(() => {});
  console.log(`bucket=${bucket} put=${first} repeat-if-none-match=${again} if-match-wrong=${wrong}`);
  if (first !== 200 || again !== 412 || wrong !== 412) {
    throw new Error("the object store does not enforce conditional writes, so Paperclip would refuse it");
  }
} catch (x) {
  console.error(`start check failed: ${x.message ?? x}`);
  process.exit(1);
}
