// Runs inside the control room: fetches a tenant API path over the tenant
// socket into a 0600 file, the way the provider plugin would fetch the
// project's code (plan §6.4). Prints KEY=value lines.
//
//   node cr-fetch.mjs <path?query> <out-file>
import http from 'node:http';
import fs from 'node:fs';

const [path, out] = process.argv.slice(2);
const req = http.get(
  { socketPath: '/run/wsm/tenant.sock', host: 'tenant', path, headers: { 'X-S06-Req': `s09-${Date.now()}` } },
  (res) => {
    const f = fs.createWriteStream(out, { mode: 0o600 });
    res.pipe(f);
    f.on('finish', () => console.log(`status=${res.statusCode} bytes=${f.bytesWritten}`));
  },
);
req.setTimeout(600_000, () => req.destroy(new Error('timeout')));
req.on('error', (e) => {
  console.log(`error=${String(e.message).replace(/[^\x20-\x7e]/g, '?')}`);
  process.exitCode = 1;
});
