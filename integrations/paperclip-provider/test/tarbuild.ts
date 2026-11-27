// Test helpers, not a test file: a tiny ustar/pax writer, so every test
// archive is built byte by byte.

export interface Hdr {
  name: string;
  type?: string;
  size?: number;
  link?: string;
  mode?: number;
  prefix?: string;
  magic?: string;
  version?: string;
}

export function header(o: Hdr): Buffer {
  const h = Buffer.alloc(512);
  const type = o.type ?? "0";
  h.write(o.name, 0, 100, "utf8");
  h.write(`${(o.mode ?? (type === "5" ? 0o755 : 0o644)).toString(8).padStart(7, "0")}\0`, 100, 8, "ascii");
  h.write("0001750\0", 108, 8, "ascii");
  h.write("0001750\0", 116, 8, "ascii");
  h.write(`${(o.size ?? 0).toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  h.write("15000000000\0", 136, 12, "ascii");
  h.write("        ", 148, 8, "ascii");
  h.write(type, 156, 1, "ascii");
  if (o.link !== undefined) h.write(o.link, 157, 100, "utf8");
  h.write(o.magic ?? "ustar\0", 257, 6, "binary");
  h.write(o.version ?? "00", 263, 2, "binary");
  if (o.prefix !== undefined) h.write(o.prefix, 345, 155, "utf8");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return h;
}

export function member(o: Hdr, data: Buffer = Buffer.alloc(0)): Buffer {
  const pad = Buffer.alloc((512 - (data.length % 512)) % 512);
  return Buffer.concat([header({ ...o, size: o.size ?? data.length }), data, pad]);
}

export function paxBody(records: Record<string, string>): Buffer {
  let body = "";
  for (const [k, v] of Object.entries(records)) {
    const tail = ` ${k}=${v}\n`;
    let len = Buffer.byteLength(tail) + 1;
    for (;;) {
      const rec = `${len}${tail}`;
      const n = Buffer.byteLength(rec);
      if (n === len) {
        body += rec;
        break;
      }
      len = n;
    }
  }
  return Buffer.from(body, "utf8");
}

export function pax(records: Record<string, string>): Buffer {
  return member({ name: "PaxHeaders/0", type: "x" }, paxBody(records));
}

export const END = Buffer.alloc(1024);

export function archive(...parts: Buffer[]): Buffer {
  return Buffer.concat([...parts, END]);
}

export async function* chunked(b: Buffer, size = 700): AsyncGenerator<Buffer> {
  for (let i = 0; i < b.length; i += size) yield b.subarray(i, i + size);
}
