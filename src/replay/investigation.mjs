import { mkdir, readFile, rename, open, stat } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import {
  canonicalJson, expect, EvidenceError, sha256
} from '../contracts.mjs';
import { HEADER_BYTES, EVENT_BYTES, assertCaptureExtent } from '../capture/format.mjs';
import { readCaptureStream, verifyCapturePrefix, DEFAULT_BLOCK_RECORDS } from '../capture/stream.mjs';
import { Session } from './session.mjs';
import { verifyReport } from '../evidence/schema.mjs';

export const INVESTIGATION_FORMAT = 'venue-investigation/1';
export const CHECKPOINT_FILE = 'investigation.json';
export const DEFAULT_CHECKPOINT_EVERY_RECORDS = 16384;

export class InvestigationError extends EvidenceError {}

export function assembleReport(manifest, reconstructed) {
  return verifyReport({
    format: 'venue-evidence/1',
    run: manifest.run.toString(),
    scenario: manifest.scenario,
    profile: manifest.profile,
    inputs: {
      captureSha256: manifest.captureSha256,
      manifestSha256: manifest.manifestSha256
    },
    ...reconstructed
  });
}

/**
 * Stateless streaming replay of a capture file. Produces exactly the same
 * verified report as {@link analyzeCapture} over the full byte buffer while
 * keeping only one small read block in memory.
 */
export async function replayCaptureFile(capturePath, manifest, options = {}) {
  const session = new Session(manifest.images);
  let extent = null;
  for await (const item of readCaptureStream(capturePath, options.reader ?? {})) {
    if (item.kind === 'header') {
      expect(item.run === manifest.run, 'RUN_MISMATCH',
        'manifest and capture run identifiers differ');
    } else if (item.kind === 'end') {
      extent = item;
    } else if (item.kind === 'record') {
      session.apply(item.event);
    } else if (item.kind === 'loss') {
      session.apply(item);
    }
  }
  expect(extent !== null, 'TRACE_HEADER', 'capture stream produced no extent');
  assertCaptureExtent(extent.declared, extent.available, extent.tail);
  expect(extent.sha256 === manifest.captureSha256, 'CAPTURE_HASH',
    'capture bytes differ from the manifest');
  return assembleReport(manifest, session.finalize(extent));
}

export function resolveStateLocation(state) {
  const absolute = resolve(state);
  return {
    absolute,
    async locate() {
      let info;
      try {
        info = await stat(absolute);
      } catch {
        info = null;
      }
      if (info !== null && info.isFile()) {
        return { stateDir: dirname(absolute), checkpointPath: absolute };
      }
      if (info !== null && info.isDirectory()) {
        return { stateDir: absolute, checkpointPath: join(absolute, CHECKPOINT_FILE) };
      }
      if (absolute.endsWith('.json')) {
        return { stateDir: dirname(absolute), checkpointPath: absolute };
      }
      return { stateDir: absolute, checkpointPath: join(absolute, CHECKPOINT_FILE) };
    }
  };
}

export async function readCheckpointFile(checkpointPath) {
  const bytes = await readFile(checkpointPath);
  const doc = JSON.parse(bytes.toString('utf8'));
  expect(doc && typeof doc === 'object', 'CHECKPOINT_CORRUPT', 'checkpoint is not an object');
  expect(doc.format === INVESTIGATION_FORMAT, 'CHECKPOINT_CORRUPT',
    'unsupported investigation checkpoint format');
  return doc;
}

export async function writeCheckpointAtomic(checkpointPath, doc) {
  await mkdir(dirname(checkpointPath), { recursive: true });
  const temporary = join(dirname(checkpointPath),
    '.' + CHECKPOINT_FILE + '.' + randomUUID() + '.tmp');
  const handle = await open(temporary, 'wx', 0o600);
  try {
    await handle.writeFile(JSON.stringify(doc) + '\n');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await rename(temporary, checkpointPath);
  try {
    const directory = await open(dirname(checkpointPath), 'r');
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  } catch {
    // Directory fsync is best effort on filesystems that do not support it.
  }
}

function envelopeIdentity(doc, manifest) {
  expect(doc.manifestSha256 === manifest.manifestSha256, 'INVESTIGATION_CONFLICT',
    'the manifest no longer matches the sealed investigation');
  expect(doc.captureSha256 === manifest.captureSha256, 'INVESTIGATION_CONFLICT',
    'the capture identity no longer matches the sealed investigation');
  expect(doc.run === manifest.run.toString(), 'RUN_MISMATCH',
    'the capture run differs from the sealed investigation');
}

/**
 * Runs (or resumes) a resumable investigation.
 *
 * A checkpoint is an atomic full snapshot at a complete 48-byte record
 * boundary. Restoring it restores every confirmed frame row and every open
 * frame accumulator, so prefix records are never re-applied and confirmed
 * evidence is never counted twice.
 */
export async function runInvestigation(options) {
  const manifest = options.manifest;
  expect(manifest !== undefined, 'USAGE', 'runInvestigation requires a parsed manifest');
  const capturePath = resolve(options.capturePath);
  const stateLocation = resolveStateLocation(options.stateDir ?? options.state);
  const { stateDir, checkpointPath } = await stateLocation.locate();
  await mkdir(stateDir, { recursive: true });

  const blockRecords = options.blockRecords ?? DEFAULT_BLOCK_RECORDS;
  const checkpointEvery = options.checkpointEveryRecords ?? DEFAULT_CHECKPOINT_EVERY_RECORDS;
  const stopAfterRecords = options.stopAfterRecords ?? null;

  let doc = null;
  let resumed = false;
  try {
    doc = await readCheckpointFile(checkpointPath);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      doc = null;
    } else {
      throw error;
    }
  }

  let session;
  let startOffset = HEADER_BYTES;
  let cursor = { sequence: 0, tick: 0n };
  let committedRecords = 0;
  let boundaryHash = null;
  let resumeWholeSha256 = null;

  if (doc !== null) {
    envelopeIdentity(doc, manifest);
    expect(Number.isInteger(doc.committedOffset) && doc.committedOffset >= HEADER_BYTES &&
      (doc.committedOffset - HEADER_BYTES) % EVENT_BYTES === 0,
      'CHECKPOINT_CORRUPT', 'checkpoint boundary is not a record boundary');
    expect(typeof doc.prefixSha256 === 'string' && /^[a-f0-9]{64}$/.test(doc.prefixSha256),
      'CHECKPOINT_CORRUPT', 'checkpoint prefix digest is invalid');
    // Verify every original byte before the recovery point (and the whole file
    // against the manifest) before attaching the file to the old investigation.
    const proof = await verifyCapturePrefix(capturePath, doc.committedOffset);
    expect(proof.prefixSha256 === doc.prefixSha256, 'INVESTIGATION_TAMPER',
      'capture bytes before the recovery boundary changed; refusing to resume');
    expect(proof.wholeSha256 === manifest.captureSha256, 'CAPTURE_HASH',
      'capture bytes differ from the manifest');
    session = Session.restore(doc.snapshot, manifest.images);
    startOffset = doc.committedOffset;
    cursor = { sequence: doc.lastSequence ?? 0, tick: BigInt(doc.lastTick ?? '0') };
    committedRecords = doc.committedRecords ??
      Math.floor((doc.committedOffset - HEADER_BYTES) / EVENT_BYTES);
    boundaryHash = proof.prefixHash;
    resumeWholeSha256 = proof.wholeSha256;
    resumed = true;
  } else {
    session = new Session(manifest.images);
    doc = {
      format: INVESTIGATION_FORMAT,
      version: 1,
      phase: 'checkpointed',
      run: manifest.run.toString(),
      scenario: manifest.scenario,
      profile: manifest.profile,
      capturePath,
      manifestPath: options.manifestPath ? resolve(options.manifestPath) : null,
      captureSha256: manifest.captureSha256,
      manifestSha256: manifest.manifestSha256,
      blockRecords,
      committedOffset: HEADER_BYTES,
      committedRecords: 0,
      lastSequence: 0,
      lastTick: '0',
      prefixSha256: sha256(Buffer.alloc(0)),
      updatedAt: new Date().toISOString(),
      reportSha256: null,
      bundlePath: null,
      snapshot: session.snapshot()
    };
  }

  const checkpoints = [];
  let regionRecords = 0;
  let lastSequence = cursor.sequence;
  let lastTick = cursor.tick;
  let extent = null;
  let stopped = false;
  let lastBoundaryDigest = doc?.prefixSha256 ?? null;

  const persist = async (boundary) => {
    const globalRecords = committedRecords + boundary.records;
    const prefixSha256 = boundary.prefixSha256;
    expect(typeof prefixSha256 === 'string' && /^[a-f0-9]{64}$/.test(prefixSha256),
      'CHECKPOINT_STATE', 'stream did not provide a boundary prefix digest');
    const next = {
      ...doc,
      format: INVESTIGATION_FORMAT,
      version: 1,
      phase: 'checkpointed',
      run: manifest.run.toString(),
      scenario: manifest.scenario,
      profile: manifest.profile,
      capturePath,
      manifestPath: options.manifestPath ? resolve(options.manifestPath) : (doc.manifestPath ?? null),
      captureSha256: manifest.captureSha256,
      manifestSha256: manifest.manifestSha256,
      blockRecords,
      committedOffset: boundary.offset,
      committedRecords: globalRecords,
      lastSequence,
      lastTick: lastTick.toString(),
      prefixSha256,
      updatedAt: new Date().toISOString(),
      reportSha256: doc.reportSha256 ?? null,
      bundlePath: doc.bundlePath ?? null,
      snapshot: session.snapshot()
    };
    await writeCheckpointAtomic(checkpointPath, next);
    doc = next;
    checkpoints.push({ offset: boundary.offset, records: globalRecords });
  };

  const reader = readCaptureStream(capturePath, {
    startOffset, cursor, blockRecords, boundaryHash, initialRecords: committedRecords
  });
  for await (const item of reader) {
    if (item.kind === 'header') {
      expect(item.run === manifest.run, 'RUN_MISMATCH',
        'manifest and capture run identifiers differ');
      if (!resumed && typeof item.headerSha256 === 'string') {
        lastBoundaryDigest = item.headerSha256;
      }
      continue;
    }
    if (item.kind === 'end') {
      extent = item;
      continue;
    }
    if (item.kind === 'block-end') {
      lastBoundaryDigest = item.prefixSha256;
      const firstDurable = checkpoints.length === 0;
      const sinceDurable = committedRecords + item.records - doc.committedRecords;
      const reachedInterval = sinceDurable >= checkpointEvery;
      const stopDue = stopAfterRecords !== null && regionRecords >= stopAfterRecords;
      if (firstDurable || reachedInterval || stopDue) {
        await persist(item);
      }
      if (stopDue) {
        stopped = true;
        break;
      }
      continue;
    }
    if (item.kind === 'record') {
      session.apply(item.event);
      regionRecords++;
      lastSequence = item.event.sequence;
      lastTick = item.event.tick;
    } else {
      session.apply(item);
    }
  }

  if (stopped) {
    return {
      stopped: true,
      resumed,
      stateDir,
      checkpointPath,
      checkpoints,
      committedRecords: doc.committedRecords,
      committedOffset: doc.committedOffset,
      lastSequence: doc.lastSequence
    };
  }

  expect(extent !== null, 'TRACE_HEADER', 'capture stream produced no extent');
  const totalAvailable = committedRecords + extent.available;
  const finalBoundaryOffset = HEADER_BYTES + EVENT_BYTES * totalAvailable;
  assertCaptureExtent(extent.declared, totalAvailable, extent.tail);
  const wholeSha256 = resumed ? resumeWholeSha256 : extent.sha256;
  expect(wholeSha256 === manifest.captureSha256, 'CAPTURE_HASH',
    'capture bytes differ from the manifest');
  const reconstructed = session.finalize({
    declared: extent.declared,
    available: totalAvailable,
    tail: extent.tail,
    truncated: totalAvailable < extent.declared
  });
  const report = assembleReport(manifest, reconstructed);
  const reportSha256 = sha256(canonicalJson(report));

  // Durable terminal checkpoint: a later resume is a no-op replay of the empty
  // suffix and can rebuild the same report if the bundle is missing.
  const terminal = {
    ...doc,
    phase: 'checkpointed',
    committedOffset: finalBoundaryOffset,
    committedRecords: totalAvailable,
    lastSequence,
    lastTick: lastTick.toString(),
    prefixSha256: lastBoundaryDigest ?? doc.prefixSha256,
    updatedAt: new Date().toISOString(),
    reportSha256,
    snapshot: session.snapshot()
  };
  await writeCheckpointAtomic(checkpointPath, terminal);
  doc = terminal;

  return {
    stopped: false,
    resumed,
    stateDir,
    checkpointPath,
    checkpoints,
    report,
    reportSha256,
    quality: report.quality,
    counts: report.counts,
    frames: report.frames
  };
}

export async function markInvestigationComplete(checkpointPath, { reportSha256, bundlePath }) {
  const doc = await readCheckpointFile(checkpointPath);
  const next = {
    ...doc,
    phase: 'complete',
    reportSha256,
    bundlePath: resolve(bundlePath),
    completedAt: new Date().toISOString()
  };
  await writeCheckpointAtomic(checkpointPath, next);
  return next;
}

export async function inspectInvestigation(state) {
  const location = await resolveStateLocation(state).locate();
  const doc = await readCheckpointFile(location.checkpointPath);
  return {
    format: doc.format,
    phase: doc.phase,
    stateDir: location.stateDir,
    checkpointPath: location.checkpointPath,
    run: doc.run,
    scenario: doc.scenario,
    profile: doc.profile,
    capturePath: doc.capturePath,
    manifestPath: doc.manifestPath,
    captureSha256: doc.captureSha256,
    manifestSha256: doc.manifestSha256,
    committedOffset: doc.committedOffset,
    committedRecords: doc.committedRecords,
    lastSequence: doc.lastSequence,
    prefixSha256: doc.prefixSha256,
    reportSha256: doc.reportSha256 ?? null,
    bundlePath: doc.bundlePath ?? null,
    confirmedFrames: Array.isArray(doc.snapshot?.frames) ? doc.snapshot.frames.length : 0,
    openFrames: Array.isArray(doc.snapshot?.threads)
      ? doc.snapshot.threads.filter(thread => thread.frame !== null).length
      : 0,
    diagnostics: Array.isArray(doc.snapshot?.diagnostics) ? doc.snapshot.diagnostics.length : 0,
    updatedAt: doc.updatedAt ?? null,
    completedAt: doc.completedAt ?? null
  };
}

export { sha256 };