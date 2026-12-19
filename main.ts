import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// Deny Everything: The Cat on the Keyboard.
// The shipped entry.png is a flat PIL cartoon: an orange tabby sits on
// the keyboard with one paw still planted on the keys, the other
// raised in protest under a tilted halo, while the monitor glows with
// the gibberish it just typed — already sent to the boss. This
// program proves the picture passes the gate (whole PNG, 1024x1024,
// at most 1 MiB) and hands it in byte-identical.

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = resolve(HERE, "entry.png");
// The picture must be the file this repository ships, never a symlink
// escaping to some other image on the grader's disk.
const realSource = realpathSync(SOURCE);
if (!realSource.startsWith(realpathSync(HERE) + sep)) {
  console.error("entry.png rejected: resolves outside the repository");
  process.exit(1);
}
const OUT_DIR = process.env.MAKEFUN_OUTPUT_DIR ?? "/output";
const TARGET = join(OUT_DIR, "entry.png");
const MAX_BYTES = 1024 * 1024;
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

// CRC-32 (IEEE) table, built once; PNG chunk CRCs are checked against it.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer, start: number, end: number): number {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function fail(message: string): never {
  console.error(`entry.png rejected: ${message}`);
  process.exit(1);
}

const png = readFileSync(SOURCE);
if (png.length === 0 || png.length > MAX_BYTES) {
  fail(`size ${png.length} is outside 1..${MAX_BYTES} bytes`);
}
if (!png.subarray(0, 8).equals(PNG_SIGNATURE)) {
  fail("missing PNG signature");
}

// Walk every chunk: length + type + data + CRC must tile the file
// exactly, IHDR first with the gate's dimensions, IEND last.
let offset = 8;
let chunkCount = 0;
let sawIend = false;
let sawIdat = false;
while (offset < png.length) {
  if (offset + 12 > png.length) fail(`truncated chunk header at ${offset}`);
  const length = png.readUInt32BE(offset);
  const type = png.toString("ascii", offset + 4, offset + 8);
  const dataStart = offset + 8;
  const dataEnd = dataStart + length;
  if (dataEnd + 4 > png.length) fail(`chunk ${type} overruns the file`);
  const stored = png.readUInt32BE(dataEnd);
  if (crc32(png, offset + 4, dataEnd) !== stored) {
    fail(`chunk ${type} CRC mismatch`);
  }
  if (chunkCount === 0) {
    if (type !== "IHDR" || length !== 13) fail("first chunk is not IHDR");
    const width = png.readUInt32BE(dataStart);
    const height = png.readUInt32BE(dataStart + 4);
    if (width !== 1024 || height !== 1024) {
      fail(`IHDR says ${width}x${height}, gate wants 1024x1024`);
    }
  }
  chunkCount++;
  if (type === "IDAT") sawIdat = true;
  offset = dataEnd + 4;
  if (type === "IEND") {
    sawIend = true;
    break;
  }
}
if (!sawIend) fail("no IEND chunk");
if (!sawIdat) fail("no IDAT chunk: header without a picture");
if (offset !== png.length) fail(`${png.length - offset} trailing bytes after IEND`);

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(TARGET, png);

const digest = (buf: Buffer): string =>
  createHash("sha256").update(buf).digest("hex");
const written = readFileSync(TARGET);
if (digest(written) !== digest(png)) fail("written copy differs from source");

console.log(
  `ok: ${png.length} bytes, ${chunkCount} chunks CRC-verified, ` +
    `sha256 ${digest(png)} -> ${TARGET}`,
);
