// Local long-trace memory and resume-equivalence check.
//
// Generates a single capture in [64 MiB, 80 MiB] shaped with at most 4 active
// threads and call depth <= 64, then measures the kernel peak RSS of:
//   1. one complete streaming analysis (`analyze`)
//   2. one breakpoint recovery (`resume` from an atomic checkpoint)
// and proves the recovered bundle has the same report SHA-256 as the full read.
//
// Usage: node scripts/memory-check.mjs [targetMiB]
import { createHash } from 'node:crypto';
import { openSync, writeSync, closeSync } from 'node:fs';
import { mkdtemp, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'bin', 'venue-trace.mjs');
const MiB = 1024 * 1024;
const LIMIT_KIB = 128 * 1024;

const targetMiB = Number(process.argv[2] ?? 72);
const targetBytes = targetMiB * MiB;
const HEADER = 32;
const RECORD = 48;
const THREADS = 4;
const DEPTH = 32; // <= 64
const SYMBOLS = 32;
const BASE = 0x10000000n;
const IMAGE_ID = 1;
const BUILD = 'c'.repeat(64);

// Record layout budget: one MAP + THREADS frame opens + bulk chains + closes.
const fixedRecords = 1 + THREADS + THREADS + 1; // map, opens, closes, final unmap
const chainRecords = THREADS * DEPTH * 2; // enter+leave per depth level per thread
const totalRecords = Math.floor((targetBytes - HEADER) / RECORD);
// Round chain cycles up so the produced file reaches the requested lower bound;
// fall back to floor if rounding would cross the 80 MiB upper bound.
let cycles = Math.ceil(Math.max(0, totalRecords - fixedRecords) / chainRecords);
let recordCount = fixedRecords + cycles * chainRecords;
let fileSize = HEADER + RECORD * recordCount;
if (fileSize > 80 * MiB) {
  cycles = Math.floor(Math.max(0, totalRecords - fixedRecords) / chainRecords);
  recordCount = fixedRecords + cycles * chainRecords;
  fileSize = HEADER + RECORD * recordCount;
}

if (fileSize < 64 * MiB || fileSize > 80 * MiB) {
  throw new Error(`generated capture ${fileSize} bytes outside [64MiB,80MiB]`);
}

const directory = await mkdtemp(join(tmpdir(), 'venue-memory-'));
if (process.env.VT_KEEP_DIR) console.log('KEEP DIR', directory);
const capturePath = join(directory, 'big.vtr');
const manifestPath = join(directory, 'big.json');
const stateDir = join(directory, 'state');
const fullBundle = join(directory, 'full.bundle.json');
const resumedBundle = join(directory, 'resumed.bundle.json');
const rssFull = join(directory, 'rss-full.json');
const rssResume = join(directory, 'rss-resume.json');
const rssCheckpoint = join(directory, 'rss-checkpoint.json');

console.log(`generating ${(fileSize / MiB).toFixed(2)} MiB capture: ${recordCount} records, ` +
  `${cycles} chain cycles, ${THREADS} threads, depth ${DEPTH}`);

const hash = createHash('sha256');
const fd = openSync(capturePath, 'w', 0o600);
const buffer = Buffer.alloc(1 << 20);
let buffered = 0;
let sequence = 0;
let tick = 0n;

function flush() {
  if (buffered === 0) return;
  hash.update(buffer.subarray(0, buffered));
  let written = 0;
  while (written < buffered) {
    const n = writeSync(fd, buffer, written, buffered - written);
    written += n;
  }
  buffered = 0;
}

function emit(kind, thread, a, b, c) {
  if (buffered + RECORD > buffer.length) flush();
  const offset = buffered;
  buffer[offset] = kind;
  buffer[offset + 1] = 0;
  buffer.writeUInt16LE(0, offset + 2);
  buffer.writeUInt32LE(++sequence, offset + 4);
  tick += 1000n; // 1 us per record, strictly monotone
  buffer.writeBigUInt64LE(tick, offset + 8);
  buffer.writeUInt32LE(1, offset + 16); // pid
  buffer.writeUInt32LE(thread, offset + 20);
  buffer.writeBigUInt64LE(BigInt(a), offset + 24);
  buffer.writeBigUInt64LE(BigInt(b), offset + 32);
  buffer.writeBigUInt64LE(BigInt(c), offset + 40);
  buffered += RECORD;
}

// Header (written through the same buffered path so the hash covers it).
{
  const header = Buffer.alloc(HEADER);
  header.write('VTR1', 0, 'ascii');
  header.writeUInt16LE(1, 4);
  header.writeUInt16LE(HEADER, 6);
  header.writeBigUInt64LE(9001n, 8);
  header.writeUInt32LE(recordCount, 16);
  header.writeUInt32LE(0, 20);
  header.writeBigUInt64LE(0n, 24);
  if (buffered + HEADER > buffer.length) flush();
  header.copy(buffer, buffered);
  buffered += HEADER;
}

const MAP = 1, UNMAP = 2, ENTER = 3, LEAVE = 4, BEGIN = 5, END = 6;
emit(MAP, 0, IMAGE_ID, BASE, 0x1000000n);
for (let t = 1; t <= THREADS; t++) emit(BEGIN, t, 1n, 10n ** 15n, 0n);

const addressFor = level => BASE + 0x1000n + BigInt(level) * 0x100n;
for (let cycle = 0; cycle < cycles; cycle++) {
  for (let t = 1; t <= THREADS; t++) {
    for (let level = 0; level < DEPTH; level++) emit(ENTER, t, addressFor(level), 0n, 0n);
    for (let level = DEPTH - 1; level >= 0; level--) emit(LEAVE, t, addressFor(level), 0n, 0n);
  }
}
for (let t = 1; t <= THREADS; t++) emit(END, t, 1n, 0n, 0n);
emit(UNMAP, 0, IMAGE_ID, BASE, 0n);
flush();
closeSync(fd);
const captureSha256 = hash.digest('hex');

const symbols = [];
for (let level = 0; level < SYMBOLS; level++) {
  symbols.push({
    offset: (0x1000 + level * 0x100).toString(16),
    size: '80',
    name: `stage_call_${level}`
  });
}
await writeFile(manifestPath, JSON.stringify({
  format: 'venue-manifest/1',
  run: '9001',
  scenario: 'memory-rehearsal',
  profile: 'stage-load',
  captureSha256,
  images: [{ id: IMAGE_ID, name: 'big-player', buildId: BUILD, symbols }]
}) + '\n');

async function runCli(label, args, rssFile) {
  const started = Date.now();
  const result = spawnSync(process.execPath, [CLI, ...args, '--rss-report', rssFile], {
    encoding: 'utf8',
    maxBuffer: 64 * MiB,
    timeout: 300000
  });
  const elapsed = Date.now() - started;
  if (result.status !== 0) {
    console.error(`[${label}] failed (${elapsed}ms):`, result.stderr || result.stdout);
    throw new Error(`${label} CLI failed`);
  }
  const rss = JSON.parse(await readFile(rssFile, 'utf8'));
  let stdout = null;
  try { stdout = JSON.parse(result.stdout); } catch { /* publication summary or bundle */ }
  console.log(`[${label}] ${elapsed}ms  maxRSS=${(rss.maxRssKiB / 1024).toFixed(1)} MiB ` +
    `(limit 128 MiB)  rss=${(rss.rssBytes / MiB).toFixed(1)} MiB`);
  return { elapsed, rss, stdout, stdoutText: result.stdout };
}

const full = await runCli('full-analyze', ['analyze', capturePath, manifestPath, '--out', fullBundle], rssFull);
const checkpoint = await runCli('checkpoint', [
  'investigate', capturePath, manifestPath, '--state', stateDir,
  '--stop-after', '400000', '--block-records', '2048', '--checkpoint-every', '16384'
], rssCheckpoint);
const resumed = await runCli('resume', ['resume', stateDir, '--out', resumedBundle], rssResume);

const fullBundleDoc = JSON.parse(await readFile(fullBundle, 'utf8'));
const resumedBundleDoc = JSON.parse(await readFile(resumedBundle, 'utf8'));
const sameHash = fullBundleDoc.reportSha256 === resumedBundleDoc.reportSha256;
console.log('report hash equal after recovery:', sameHash, fullBundleDoc.reportSha256.slice(0, 20));
console.log('frame counts full:', JSON.stringify(fullBundleDoc.report.counts));
console.log('frame counts resumed:', JSON.stringify(resumedBundleDoc.report.counts));

const verify = spawnSync(process.execPath, [CLI, 'verify', resumedBundle, capturePath, manifestPath], {
  encoding: 'utf8', maxBuffer: 16 * MiB, timeout: 300000
});
if (verify.status !== 0) {
  console.error('verify failed:', verify.stderr);
  throw new Error('verify failed after recovery');
}
console.log('verify after recovery:', verify.stdout.trim());

const explain = spawnSync(process.execPath, [
  CLI, 'explain', resumedBundle, capturePath, manifestPath,
  '--pid', '1', '--thread', '1', '--frame', '1'
], { encoding: 'utf8', maxBuffer: 16 * MiB, timeout: 300000 });
if (explain.status !== 0) {
  console.error('explain failed:', explain.stderr);
  throw new Error('explain failed after recovery');
}
const proof = JSON.parse(explain.stdout);
console.log('explain frame 1/t1:', JSON.stringify({
  opening: proof.opening, closure: proof.closure,
  mappings: proof.mappings.map(m => [m.record, m.image, m.symbols.length])
}));

const failures = [];
if (full.rss.maxRssKiB > LIMIT_KIB) failures.push(`full analyze maxRSS ${full.rss.maxRssKiB} KiB > 131072 KiB`);
if (resumed.rss.maxRssKiB > LIMIT_KIB) failures.push(`resume maxRSS ${resumed.rss.maxRssKiB} KiB > 131072 KiB`);
if (!sameHash) failures.push('resumed report differs from full read');
if (fullBundleDoc.report.frames.length !== THREADS) failures.push('expected 4 frames');

console.log('\nMEMORY RESULT', JSON.stringify({
  captureMiB: Number((fileSize / MiB).toFixed(2)),
  records: recordCount,
  fullMaxRssMiB: Number((full.rss.maxRssKiB / 1024).toFixed(2)),
  resumeMaxRssMiB: Number((resumed.rss.maxRssKiB / 1024).toFixed(2)),
  checkpointMaxRssMiB: Number((checkpoint.rss.maxRssKiB / 1024).toFixed(2)),
  fullMs: full.elapsed,
  resumeMs: resumed.elapsed,
  hashEqual: sameHash,
  verify: JSON.parse(verify.stdout).status,
  failures
}, null, 2));

if (!process.env.VT_KEEP_DIR) await rm(directory, { recursive: true, force: true });
if (failures.length > 0) {
  console.error('MEMORY CHECK FAILED:\n - ' + failures.join('\n - '));
  process.exit(1);
}
console.log('MEMORY CHECK PASSED');
