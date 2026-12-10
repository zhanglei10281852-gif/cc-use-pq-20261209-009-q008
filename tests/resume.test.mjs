import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { analyzeCapture, analyzeCaptureFile } from '../src/analyze.mjs';
import { runInvestigation, inspectInvestigation } from '../src/replay/investigation.mjs';
import { readManifestDocument } from '../src/address/catalog.mjs';
import { packReport } from '../src/evidence/bundle.mjs';
import { readCaptureStream } from '../src/capture/stream.mjs';
import { HEADER_BYTES, EVENT_BYTES, encodeCapture } from '../src/capture/format.mjs';
import { sha256 } from '../src/contracts.mjs';
import {
  begin, end, enter, input, makeManifest, map, reset, unmap, leave, simpleFrame
} from './support.mjs';

const CLI = fileURLToPath(new URL('../bin/venue-trace.mjs', import.meta.url));

async function temporary(t) {
  const directory = await mkdtemp(join(tmpdir(), 'venue-resume-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

function cli(...args) {
  return JSON.parse(execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }));
}

async function writeCase(directory, records, run = 1n, { declared, manifestChanges } = {}) {
  const { capture, manifest } = input(records, run, { declared, changes: manifestChanges });
  const capturePath = join(directory, 'case.vtr');
  const manifestPath = join(directory, 'case.json');
  await writeFile(capturePath, capture);
  await writeFile(manifestPath, manifest);
  return { capture, manifest, capturePath, manifestPath, manifestDoc: readManifestDocument(manifest) };
}

// The critical cross-boundary shape: the frame stays open across the recovery
// point; the active call was entered under image 1; image 1 is unloaded and the
// same base is reused by image 2 before the next entry.
const crossBoundaryRecords = [
  map(0, 0x1000, { a: 1 }),
  begin(1, 1, 100),
  enter(2, 0x1010, { sequence: 3 }),
  unmap(10, 0x1000, { a: 1, sequence: 4 }),
  map(11, 0x1000, { a: 2, sequence: 5 }),
  enter(12, 0x1010, { sequence: 6 }),
  leave(20, 0x1010, { sequence: 7 }),
  leave(30, 0x1010, { sequence: 8 }),
  end(31, 1, { sequence: 9 })
];

test('streaming file analysis matches the in-memory single read', async t => {
  const directory = await temporary(t);
  const records = [
    map(0),
    begin(2),
    enter(3),
    enter(8, 0x103f),
    leave(23, 0x103f),
    enter(25, 0x1070),
    leave(26, 0x1070),
    leave(29),
    end(31),
    map(40, 0x2000, { pid: 2, a: 2 }),
    begin(41, 1, 50, { pid: 2, thread: 3 }),
    enter(42, 0x2010, { pid: 2, thread: 3 }),
    end(60, 1, { pid: 2, thread: 3 })
  ];
  const fixture = await writeCase(directory, records);
  const buffered = analyzeCapture(fixture.capture, fixture.manifest);
  const streamed = await analyzeCaptureFile(fixture.capturePath, fixture.manifestPath);
  assert.equal(packReport(streamed).reportSha256, packReport(buffered).reportSha256);
  assert.deepEqual(streamed.frames.map(f => [f.pid, f.thread, f.id, f.durationNs, f.verdict]),
    buffered.frames.map(f => [f.pid, f.thread, f.id, f.durationNs, f.verdict]));
});

test('streaming enforces the same physical extent rules as the buffer reader', async t => {
  const directory = await temporary(t);
  const fixture = await writeCase(directory, [map(1), begin(3), enter(5), end(30), end(31)]);
  // Header declares fewer records than the complete records present.
  const underDeclared = Buffer.from(fixture.capture);
  underDeclared.writeUInt32LE(3, 16);
  const underPath = join(directory, 'under.vtr');
  await writeFile(underPath, underDeclared);
  await assert.rejects(analyzeCaptureFile(underPath, fixture.manifestPath), { code: 'TRACE_LENGTH' });
  await assert.rejects(
    (async () => {
      const { openCapture } = await import('../src/capture/format.mjs');
      openCapture(underDeclared).records();
    })(),
    { code: 'TRACE_LENGTH' });

  // Exactly the declared complete count plus one trailing byte is an error,
  // not a valid partial record of a declared future record.
  const extraTail = Buffer.concat([fixture.capture, Buffer.from([0x01])]);
  const extraPath = join(directory, 'extra.vtr');
  await writeFile(extraPath, extraTail);
  await assert.rejects(analyzeCaptureFile(extraPath, fixture.manifestPath), { code: 'TRACE_LENGTH' });

  // A genuinely truncated capture (fewer declared records present plus a
  // partial tail) streams to the same unfinished-frame report as the buffer.
  const truncated = fixture.capture.subarray(0, HEADER_BYTES + 3 * EVENT_BYTES + 25);
  const truncPath = join(directory, 'trunc.vtr');
  const truncManifest = makeManifest(truncated, 1n);
  const truncManifestPath = join(directory, 'trunc.json');
  await writeFile(truncPath, truncated);
  await writeFile(truncManifestPath, truncManifest);
  const bufferedTrunc = analyzeCapture(truncated, truncManifest);
  const streamedTrunc = await analyzeCaptureFile(truncPath, truncManifestPath);
  assert.equal(packReport(streamedTrunc).reportSha256, packReport(bufferedTrunc).reportSha256);
  assert.equal(streamedTrunc.frames[0].status, 'truncated');
});

test('checkpoint resume is identical to one full read across unmap and address reuse', async t => {
  const directory = await temporary(t);
  const fixture = await writeCase(directory, crossBoundaryRecords);
  const stateDir = join(directory, 'state');
  const fullHash = packReport(analyzeCapture(fixture.capture, fixture.manifest)).reportSha256;

  const stopped = await runInvestigation({
    capturePath: fixture.capturePath,
    manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc,
    stateDir,
    blockRecords: 2,
    checkpointEveryRecords: 2,
    stopAfterRecords: 4
  });
  assert.equal(stopped.stopped, true);
  assert.equal(stopped.committedRecords, 4);
  assert.equal(stopped.committedOffset, HEADER_BYTES + EVENT_BYTES * 4);
  const midway = await inspectInvestigation(stateDir);
  assert.equal(midway.phase, 'checkpointed');
  assert.equal(midway.openFrames, 1);
  assert.equal(midway.confirmedFrames, 0);

  const resumed = await runInvestigation({
    capturePath: fixture.capturePath,
    manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc,
    stateDir,
    blockRecords: 2,
    checkpointEveryRecords: 2
  });
  assert.equal(resumed.stopped, false);
  assert.equal(resumed.reportSha256, fullHash);
  assert.equal(resumed.frames.length, 1);
  const frame = resumed.frames[0];
  assert.equal(frame.status, 'closed');
  assert.equal(frame.durationNs, '30');
  assert.deepEqual(frame.symbols.map(symbol => [symbol.name, symbol.ns, symbol.mappings]), [
    ['decode', '20', [1]],
    ['blend', '8', [5]]
  ]);
  // Confirmed evidence is counted exactly once: unique opening sequences.
  const openingSequences = resumed.frames.map(frame => frame.startSequence);
  assert.equal(new Set(openingSequences).size, openingSequences.length);
  assert.equal(resumed.counts.closed, 1);

  const completed = await inspectInvestigation(stateDir);
  assert.equal(completed.reportSha256, fullHash);
});

test('a sequence gap crossing the recovery boundary is synthesized once and matches', async t => {
  const directory = await temporary(t);
  // Prefix ends after sequence 5 (an open call); suffix resumes at sequence 10,
  // so sequences 6..9 are a normal record gap straddling the checkpoint.
  const records = [
    map(0, 0x1000, { sequence: 1 }),
    begin(1, 1, 100, { sequence: 2 }),
    enter(2, 0x1010, { sequence: 3 }),
    leave(4, 0x1010, { sequence: 4 }),
    enter(5, 0x1010, { sequence: 5 }),
    enter(20, 0x1030, { sequence: 10 }),
    leave(24, 0x1030, { sequence: 11 }),
    leave(30, 0x1010, { sequence: 12 }),
    end(31, 1, { sequence: 13 })
  ];
  const fixture = await writeCase(directory, records);
  const stateDir = join(directory, 'gap-state');
  const full = analyzeCapture(fixture.capture, fixture.manifest);
  const fullHash = packReport(full).reportSha256;

  await runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir,
    blockRecords: 3, checkpointEveryRecords: 3, stopAfterRecords: 5
  });
  const resumed = await runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir, blockRecords: 3
  });
  assert.equal(resumed.reportSha256, fullHash);
  assert.equal(resumed.report.quality.missingSequences, 4);
  const gapDiagnostics = resumed.report.diagnostics.filter(d => d.code === 'capture-gap');
  assert.deepEqual(gapDiagnostics.map(d => [d.firstSequence, d.lastSequence]), [[6, 9]]);
  // The gap invalidated the stack; the frame keeps the pre-gap symbol time and
  // records capture-gap plus stack-untrusted unknown time exactly like one read.
  assert.equal(resumed.frames[0].unknownByReason.find(r => r.reason === 'capture-gap')?.ns, '15');
});

test('a trailing half-written record is excluded from the recovery boundary and reported as tail', async t => {
  const directory = await temporary(t);
  const fullBytes = encodeCapture(1n, [map(1), begin(3), enter(5), end(30)], 4);
  const prefix = fullBytes.subarray(0, HEADER_BYTES + 3 * EVENT_BYTES + 25);
  const capturePath = join(directory, 'trunc.vtr');
  const manifestPath = join(directory, 'trunc.json');
  await writeFile(capturePath, prefix);
  const manifest = makeManifest(prefix, 1n);
  await writeFile(manifestPath, manifest);
  const manifestDoc = readManifestDocument(manifest);
  const expected = analyzeCapture(prefix, manifest);
  assert.equal(expected.frames[0].status, 'truncated');
  assert.deepEqual(expected.diagnostics, [
    { code: 'capture-truncated', available: 3, declared: 4, partialBytes: 25 }
  ]);

  // The streaming reader sees exactly three complete records and 25 tail bytes;
  // no block boundary ever points inside the partial record.
  const ends = [];
  for await (const item of readCaptureStream(capturePath, { blockRecords: 2 })) {
    if (item.kind === 'block-end') {
      assert.ok(item.offset <= HEADER_BYTES + 3 * EVENT_BYTES);
    }
    if (item.kind === 'end') ends.push(item);
  }
  assert.equal(ends[0].available, 3);
  assert.equal(ends[0].tail, 25);
  assert.equal(ends[0].truncated, true);

  // Stop exactly at the boundary where the partial tail begins: the checkpoint
  // digest must cover only the complete-record prefix.
  const stateDir = join(directory, 'tail-state');
  const stopped = await runInvestigation({
    capturePath, manifestPath, manifest: manifestDoc, stateDir,
    blockRecords: 2, checkpointEveryRecords: 2, stopAfterRecords: 3
  });
  assert.equal(stopped.committedOffset, HEADER_BYTES + 3 * EVENT_BYTES);
  const checkpoint = JSON.parse(await readFile(join(stateDir, 'investigation.json'), 'utf8'));
  const expectedPrefix = createHash('sha256')
    .update(prefix.subarray(0, HEADER_BYTES + 3 * EVENT_BYTES)).digest('hex');
  assert.equal(checkpoint.prefixSha256, expectedPrefix);

  const resumed = await runInvestigation({
    capturePath, manifestPath, manifest: manifestDoc, stateDir, blockRecords: 2
  });
  assert.equal(resumed.reportSha256, packReport(expected).reportSha256);
  assert.equal(resumed.report.quality.partialBytes, 25);
  assert.equal(resumed.frames[0].status, 'truncated');
  assert.equal(resumed.report.diagnostics.filter(d => d.code === 'capture-truncated').length, 1);

  // Reopening the terminal checkpoint replays the empty suffix and must not
  // append a second truncation diagnostic or change the report.
  const reopened = await runInvestigation({
    capturePath, manifestPath, manifest: manifestDoc, stateDir, blockRecords: 2
  });
  assert.equal(reopened.reportSha256, resumed.reportSha256);
  assert.equal(reopened.report.diagnostics.filter(d => d.code === 'capture-truncated').length, 1);
});

test('an empty capture completes and its terminal checkpoint can be reopened', async t => {
  const directory = await temporary(t);
  const fixture = await writeCase(directory, []);
  assert.equal(fixture.capture.length, HEADER_BYTES);
  const stateDir = join(directory, 'empty-state');
  const first = await runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir
  });
  assert.equal(first.stopped, false);
  assert.equal(first.report.frames.length, 0);
  assert.equal(first.report.quality.declaredRecords, 0);
  const fullHash = packReport(analyzeCapture(fixture.capture, fixture.manifest)).reportSha256;
  assert.equal(first.reportSha256, fullHash);
  const second = await runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir
  });
  assert.equal(second.reportSha256, fullHash);
});

test('tampered prefix or a changed manifest refuses resume and preserves the checkpoint', async t => {
  const directory = await temporary(t);
  const fixture = await writeCase(directory, crossBoundaryRecords);
  const stateDir = join(directory, 'tamper-state');
  await runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir,
    blockRecords: 2, checkpointEveryRecords: 2, stopAfterRecords: 4
  });
  const checkpointPath = join(stateDir, 'investigation.json');
  const before = await readFile(checkpointPath);
  const entriesBefore = await readdir(stateDir);

  // Flip a byte inside the committed prefix (the sequence field of record 2).
  const tampered = Buffer.from(fixture.capture);
  tampered[HEADER_BYTES + EVENT_BYTES + 4] ^= 0x01;
  await writeFile(fixture.capturePath, tampered);
  await assert.rejects(runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir, blockRecords: 2
  }), { code: 'INVESTIGATION_TAMPER' });

  const after = await readFile(checkpointPath);
  assert.deepEqual(after, before, 'the verified checkpoint must not be overwritten');
  assert.deepEqual(await readdir(stateDir), entriesBefore, 'no temporary state may remain');
  const info = await inspectInvestigation(stateDir);
  assert.equal(info.committedRecords, 4);

  // A shortened file is also a prefix-boundary tamper.
  await writeFile(fixture.capturePath, fixture.capture.subarray(0, 100));
  await assert.rejects(runInvestigation({
    capturePath: fixture.capturePath, manifestPath: fixture.manifestPath,
    manifest: fixture.manifestDoc, stateDir, blockRecords: 2
  }), { code: 'INVESTIGATION_TAMPER' });

  // A different manifest identity is a conflict, not an attach.
  const otherManifest = makeManifest(fixture.capture, 1n, { scenario: 'different-scenario' });
  const otherManifestPath = join(directory, 'other.json');
  await writeFile(otherManifestPath, otherManifest);
  const otherDoc = readManifestDocument(otherManifest);
  // Restore the original capture bytes first so the failure is the manifest.
  await writeFile(fixture.capturePath, fixture.capture);
  await assert.rejects(runInvestigation({
    capturePath: fixture.capturePath, manifestPath: otherManifestPath,
    manifest: otherDoc, stateDir, blockRecords: 2
  }), { code: 'INVESTIGATION_CONFLICT' });
});

test('CLI investigate/resume/verify/explain round trip preserves boundaries and mappings', async t => {
  const directory = await temporary(t);
  const records = [
    map(0),
    begin(1, 1, 100),
    enter(2, 0x1010, { sequence: 3 }),
    enter(3, 0x1030, { sequence: 4 }),
    leave(12, 0x1030, { sequence: 5 }),
    leave(20, 0x1010, { sequence: 6 }),
    end(22, 1, { sequence: 7 })
  ];
  const fixture = await writeCase(directory, records);
  const stateDir = join(directory, 'cli-state');
  const fullBundle = join(directory, 'full.json');
  const resumedBundle = join(directory, 'resumed.json');

  const fullPublication = cli('analyze', fixture.capturePath, fixture.manifestPath, '--out', fullBundle);
  assert.equal(fullPublication.state, 'saved');

  const stopped = cli('investigate', fixture.capturePath, fixture.manifestPath,
    '--state', stateDir, '--stop-after', '4', '--block-records', '2', '--checkpoint-every', '2');
  assert.equal(stopped.state, 'checkpointed');
  assert.equal(stopped.committedRecords, 4);

  const stateInfo = cli('state', stateDir);
  assert.equal(stateInfo.phase, 'checkpointed');
  assert.equal(stateInfo.openFrames, 1);

  const resumedPublication = cli('resume', stateDir, '--out', resumedBundle);
  assert.equal(resumedPublication.reportSha256, fullPublication.reportSha256);

  const stateAfter = cli('state', stateDir);
  assert.equal(stateAfter.phase, 'complete');
  assert.equal(stateAfter.reportSha256, fullPublication.reportSha256);

  const verification = cli('verify', resumedBundle, fixture.capturePath, fixture.manifestPath);
  assert.deepEqual(verification, { run: '1', reportSha256: fullPublication.reportSha256, status: 'verified' });

  const proof = cli('explain', resumedBundle, fixture.capturePath, fixture.manifestPath,
    '--pid', '1', '--thread', '1', '--frame', '1');
  assert.equal(proof.opening.record, 2);
  assert.equal(proof.opening.kind, 'begin');
  assert.equal(proof.closure.record, 7);
  assert.equal(proof.closure.kind, 'end');
  assert.deepEqual(proof.mappings.map(row => [row.record, row.symbols.map(s => s.name)]), [
    [1, ['decode', 'compose']]
  ]);

  const page = cli('timeline', fixture.capturePath, fixture.manifestPath, '--thread', '1', '--limit', '2');
  assert.equal(page.records[0].kind, 'map');
  assert.equal(page.nextAfter, 2);

  // Tamper through the CLI yields the structured error and exit code 1.
  const tampered = Buffer.from(fixture.capture);
  tampered[HEADER_BYTES] ^= 0xff;
  await writeFile(fixture.capturePath, tampered);
  const failed = spawnSync(process.execPath, [CLI, 'resume', stateDir], { encoding: 'utf8' });
  assert.notEqual(failed.status, 0);
  assert.equal(JSON.parse(failed.stderr).error, 'INVESTIGATION_TAMPER');
});

test('a SIGKILLed analysis leaves an atomic checkpoint that resume completes identically', async t => {
  const directory = await temporary(t);
  // About 6 MiB of balanced call records across one thread: enough that the
  // first checkpoint lands while the process is still running.
  const records = [];
  let sequence = 0;
  let tick = 0n;
  records.push(map(Number(tick), 0x1000, { sequence: ++sequence }));
  tick += 1n;
  records.push(begin(Number(tick), 1, 10 ** 12, { sequence: ++sequence }));
  for (let cycle = 0; cycle < 60000; cycle++) {
    tick += 1n;
    records.push(enter(Number(tick), 0x1010, { sequence: ++sequence }));
    tick += 1n;
    records.push(leave(Number(tick), 0x1010, { sequence: ++sequence }));
  }
  tick += 1n;
  records.push(end(Number(tick), 1, { sequence: ++sequence }));
  const fixture = await writeCase(directory, records);
  const stateDir = join(directory, 'kill-state');

  const child = spawn(process.execPath, [
    CLI, 'investigate', fixture.capturePath, fixture.manifestPath,
    '--state', stateDir, '--checkpoint-every', '4096'
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', chunk => { stderr += chunk.toString(); });

  // Wait for the first atomic checkpoint, then kill the process. If the machine
  // is fast and the run already finished, the completed checkpoint still has to
  // resume to the same evidence.
  const checkpointPath = join(stateDir, 'investigation.json');
  const deadline = Date.now() + 20000;
  let checkpointSeen = false;
  while (Date.now() < deadline) {
    try {
      await readFile(checkpointPath);
      checkpointSeen = true;
      break;
    } catch {
      await new Promise(resolve => setTimeout(resolve, 5));
    }
  }
  assert.ok(checkpointSeen, 'a checkpoint must be published before/around interruption');
  if (child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
  }
  await new Promise(resolve => child.on('exit', resolve));
  assert.ok(child.killed || child.exitCode === 0 || child.signalCode === 'SIGKILL',
    'interrupted process must be gone');

  // The surviving checkpoint is always parseable and at a record boundary.
  const checkpoint = JSON.parse(await readFile(checkpointPath, 'utf8'));
  assert.equal(checkpoint.format, 'venue-investigation/1');
  assert.equal((checkpoint.committedOffset - HEADER_BYTES) % EVENT_BYTES, 0);

  const fullHash = packReport(analyzeCapture(fixture.capture, fixture.manifest)).reportSha256;
  const bundle = join(directory, 'kill-resumed.json');
  const publication = cli('resume', stateDir, '--out', bundle);
  assert.equal(publication.reportSha256, fullHash);
  const verification = cli('verify', bundle, fixture.capturePath, fixture.manifestPath);
  assert.equal(verification.status, 'verified');
});

test('checkpoint may be a .json file and analyze --resume continues it', async t => {
  const directory = await temporary(t);
  const fixture = await writeCase(directory, simpleFrame(13));
  const checkpointFile = join(directory, 'custom-checkpoint.json');
  const fullBundle = join(directory, 'full.json');
  const resumedBundle = join(directory, 'resumed.json');

  const stopped = cli('investigate', fixture.capturePath, fixture.manifestPath,
    '--state', checkpointFile, '--stop-after', '3', '--block-records', '2');
  assert.equal(stopped.state, 'checkpointed');
  assert.equal(stopped.checkpointPath, checkpointFile);
  const info = cli('state', checkpointFile);
  assert.equal(info.checkpointPath, checkpointFile);
  assert.equal(info.phase, 'checkpointed');

  const full = cli('analyze', fixture.capturePath, fixture.manifestPath, '--out', fullBundle);
  const resumed = cli('analyze', fixture.capturePath, fixture.manifestPath,
    '--resume', checkpointFile, '--out', resumedBundle);
  assert.equal(resumed.reportSha256, full.reportSha256);
  const completed = cli('state', checkpointFile);
  assert.equal(completed.phase, 'complete');
  assert.equal(completed.reportSha256, full.reportSha256);
});
