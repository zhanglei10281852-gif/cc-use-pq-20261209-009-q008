import { open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { expect } from '../contracts.mjs';
import {
  HEADER_BYTES, EVENT_BYTES, decodeHeader, decodeEventAt, SequenceTracker,
  assertCaptureExtent
} from './format.mjs';

// A block holds an integer number of 48-byte records, so every block start is
// also a valid record boundary even when the reader resumes mid-file.
export const DEFAULT_BLOCK_RECORDS = 2048;
export const DEFAULT_BLOCK_BYTES = DEFAULT_BLOCK_RECORDS * EVENT_BYTES;
const HASH_COPY_LIMIT = 1 << 20;

/**
 * Sequential, bounded-memory capture reader.
 *
 * Yields `header`, `loss`, `record` and `block-end` items (and a terminal
 * `end` item). Records are decoded exactly like the in-memory
 * {@link openCapture} path, including sequence-gap synthesis. The reader never
 * retains more than one block plus the 32-byte header.
 *
 * `startOffset` must equal `HEADER_BYTES + EVENT_BYTES * k`; it is used when a
 * checkpointed investigation resumes after a durable record boundary.
 */
export async function* readCaptureStream(path, options = {}) {
  const blockRecords = options.blockRecords ?? DEFAULT_BLOCK_RECORDS;
  const blockBytes = blockRecords * EVENT_BYTES;
  const startOffset = options.startOffset ?? HEADER_BYTES;
  const cursor = options.cursor ?? { sequence: 0, tick: 0n };
  const initialRecords = options.initialRecords ?? 0;
  expect(startOffset >= HEADER_BYTES && (startOffset - HEADER_BYTES) % EVENT_BYTES === 0,
    'CHECKPOINT_BOUNDARY', 'stream start offset is not a record boundary');

  const fh = await open(path, 'r');
  // regionHash covers every byte this reader consumes (header plus the block
  // region). For a from-zero read it is the whole-file SHA-256.
  const regionHash = createHash('sha256');
  // boundaryHash yields the exact SHA-256 of [0, blockBoundary). A resumed
  // reader receives a live hash already seeded with the verified prefix; a
  // from-zero reader creates one and seeds it with the 32-byte header.
  const seededBoundary = options.boundaryHash ?? null;
  const boundaryHash = seededBoundary ?? createHash('sha256');
  const block = Buffer.allocUnsafe(blockBytes);
  try {
    const headerBuffer = Buffer.alloc(HEADER_BYTES);
    let headerFilled = 0;
    while (headerFilled < HEADER_BYTES) {
      const result = await fh.read(headerBuffer, headerFilled, HEADER_BYTES - headerFilled, headerFilled);
      if (result.bytesRead === 0) break;
      headerFilled += result.bytesRead;
    }
    expect(headerFilled === HEADER_BYTES, 'TRACE_HEADER', 'trace header is incomplete');
    const header = decodeHeader(headerBuffer);
    regionHash.update(headerBuffer);
    if (seededBoundary === null) boundaryHash.update(headerBuffer);
    yield {
      kind: 'header',
      run: header.run,
      declared: header.count,
      headerSha256: createHash('sha256').update(headerBuffer).digest('hex')
    };

    const tracker = new SequenceTracker(cursor);
    let position = startOffset;
    let regionRecords = 0;
    let tail = 0;

    while (true) {
      let filled = 0;
      while (filled < blockBytes) {
        const result = await fh.read(block, filled, blockBytes - filled, position + filled);
        if (result.bytesRead === 0) break;
        filled += result.bytesRead;
      }
      if (filled === 0) break;

      const completeInBlock = Math.floor(filled / EVENT_BYTES);
      tail = filled % EVENT_BYTES;
      for (let index = 0; index < completeInBlock; index++) {
        const recordOffset = index * EVENT_BYTES;
        const event = decodeEventAt(block, recordOffset);
        // Fail at the first record past the declaration, matching the buffer
        // reader's upfront physical-extent rejection.
        const globalRecordNumber = initialRecords + regionRecords + index + 1;
        expect(globalRecordNumber <= header.count, 'TRACE_LENGTH',
          'capture has bytes beyond its declaration');
        // Feed the exact record bytes to the rolling hashes so the digest at a
        // block boundary covers precisely the durable prefix.
        const recordBytes = block.subarray(recordOffset, recordOffset + EVENT_BYTES);
        regionHash.update(recordBytes);
        boundaryHash.update(recordBytes);
        const loss = tracker.observe(event);
        if (loss !== null) yield { kind: 'loss', ...loss };
        yield {
          kind: 'record',
          event,
          index: regionRecords + index,
          offset: position + recordOffset
        };
      }
      const boundaryOffset = position + completeInBlock * EVENT_BYTES;
      // Copy before feeding a possible partial tail: this digest is exactly the
      // bytes [0, boundaryOffset) (or the seeded-prefix extension on resume).
      const prefixSha256 = boundaryHash.copy().digest('hex');
      yield {
        kind: 'block-end',
        offset: boundaryOffset,
        records: regionRecords + completeInBlock,
        completeInBlock,
        tail,
        prefixSha256
      };
      if (tail > 0) {
        // The trailing partial record is hashed for the whole-file digest but
        // never decoded or used as a recovery boundary.
        const tailBytes = block.subarray(completeInBlock * EVENT_BYTES, filled);
        regionHash.update(tailBytes);
        boundaryHash.update(tailBytes);
      }
      regionRecords += completeInBlock;
      position += filled;
      if (filled < blockBytes) break;
    }

    yield {
      kind: 'end',
      declared: header.count,
      available: regionRecords,
      tail,
      truncated: regionRecords < header.count,
      sha256: regionHash.digest('hex')
    };
  } finally {
    await fh.close();
  }
}

/**
 * Reads a capture in fixed chunks and verifies the prefix ending at
 * `prefixOffset`. Returns the prefix and whole-file digests plus the live
 * prefix hash (state after exactly `prefixOffset` bytes) so a resumed reader
 * can extend it incrementally without re-reading the prefix per checkpoint.
 */
export async function verifyCapturePrefix(path, prefixOffset) {
  const fh = await open(path, 'r');
  const whole = createHash('sha256');
  const prefixHash = createHash('sha256');
  const chunk = Buffer.alloc(HASH_COPY_LIMIT);
  let position = 0;
  let prefixRemaining = BigInt(prefixOffset);
  try {
    while (true) {
      const result = await fh.read(chunk, 0, chunk.length, position);
      if (result.bytesRead === 0) break;
      const bytes = result.bytesRead;
      whole.update(chunk.subarray(0, bytes));
      if (prefixRemaining > 0n) {
        const take = Number(prefixRemaining < BigInt(bytes) ? prefixRemaining : BigInt(bytes));
        prefixHash.update(chunk.subarray(0, take));
        prefixRemaining -= BigInt(take);
      }
      position += bytes;
    }
  } finally {
    await fh.close();
  }
  expect(prefixRemaining === 0n, 'INVESTIGATION_TAMPER',
    'capture is shorter than the committed recovery boundary');
  // Digest a copy so the returned prefixHash remains live and can be extended.
  const prefixSha256 = prefixHash.copy().digest('hex');
  return {
    size: position,
    prefixSha256,
    wholeSha256: whole.digest('hex'),
    prefixHash
  };
}

// Backwards-compatible wrapper for callers that only need the digests.
export async function hashCapturePrefixAndWhole(path, prefixOffset) {
  const proof = await verifyCapturePrefix(path, prefixOffset);
  return {
    size: proof.size,
    prefixSha256: proof.prefixSha256,
    wholeSha256: proof.wholeSha256
  };
}
