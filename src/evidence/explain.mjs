import { loadManifest, readManifestDocument } from '../address/catalog.mjs';
import { analyzeCapture } from '../analyze.mjs';
import { openCapture } from '../capture/format.mjs';
import { readCaptureStream } from '../capture/stream.mjs';
import {
  MAX_MANIFEST_BYTES, decimal, expect, integer, readBounded
} from '../contracts.mjs';
import { packReport, readBundle } from './bundle.mjs';
import { replayCaptureFile } from '../replay/investigation.mjs';

function frameIdentity(options) {
  return {
    pid: integer(options.pid, 'frame process', 1),
    thread: integer(options.thread, 'frame thread', 1),
    id: decimal(options.frame, 'frame id', 1n).toString()
  };
}

function questionFrame(report, options) {
  const identity = frameIdentity(options);
  const frame = report.frames.find(row =>
    row.pid === identity.pid && row.thread === identity.thread && row.id === identity.id);
  expect(frame !== undefined, 'FRAME_NOT_FOUND', 'selected frame is absent from the evidence');
  return frame;
}

function boundary(event) {
  return {
    record: event.sequence,
    kind: event.kind,
    timeNs: event.tick.toString(),
    frame: event.a.toString()
  };
}

function summarizeMapping(event, catalog, symbols) {
  const image = catalog.get(Number(event.a));
  expect(image !== undefined, 'PROVENANCE_IMAGE', 'observed mapping lacks an image');
  const base = event.b;
  const extent = event.c;
  const eligible = symbols.filter(symbol => symbol.mappings.includes(event.sequence));
  for (const symbol of eligible) {
    expect(symbol.buildId === image.buildId, 'PROVENANCE_IMAGE', 'symbol and mapping builds differ');
    const definition = image.symbols.find(item => item.start === BigInt('0x' + symbol.offset));
    expect(definition !== undefined && definition.start < extent,
      'PROVENANCE_SYMBOL', 'symbol start cannot be reached through its mapping');
  }
  return {
    record: event.sequence,
    timeNs: event.tick.toString(),
    pid: event.pid,
    image: image.name,
    buildId: image.buildId,
    base: base.toString(16),
    extent: extent.toString(16),
    symbols: eligible.map(({ key, name, offset }) => ({ key, name, offset }))
  };
}

function relevantGap(event, frame) {
  return event.last > frame.startSequence &&
    (frame.endSequence === null || event.first < frame.endSequence);
}

// Reducer shared by the in-memory buffer scan and the streaming file scan so
// both provenance paths apply identical boundary/mapping rules.
class FrameEvidenceScan {
  constructor(manifest, frame) {
    this.manifest = manifest;
    this.frame = frame;
    this.needed = new Set(frame.symbols.flatMap(symbol => symbol.mappings));
    this.mappings = [];
    this.gaps = [];
    this.opening = null;
    this.closure = null;
  }

  observe(event) {
    const { manifest, frame } = this;
    if (event.kind === 'loss') {
      if (relevantGap(event, frame)) {
        this.gaps.push({
          firstSequence: event.first,
          lastSequence: event.last,
          fromNs: event.from.toString(),
          untilNs: event.until.toString()
        });
      }
      return;
    }
    if (event.sequence === frame.startSequence) {
      expect(event.kind === 'begin' && event.a.toString() === frame.id,
        'PROVENANCE_FRAME', 'frame opening does not match capture');
      this.opening = boundary(event);
    }
    if (event.sequence === frame.endSequence) {
      expect(event.kind === (frame.status === 'superseded' ? 'begin' : 'end'),
        'PROVENANCE_FRAME', 'frame closing record has the wrong kind');
      this.closure = boundary(event);
    }
    if (this.needed.delete(event.sequence)) {
      expect(event.kind === 'map' && event.pid === frame.pid,
        'PROVENANCE_MAPPING', 'symbol mapping record does not match process');
      this.mappings.push(summarizeMapping(event, manifest.images, frame.symbols));
    }
  }

  result() {
    const { frame } = this;
    expect(this.opening !== null && this.needed.size === 0,
      'PROVENANCE_MISSING', 'evidence references absent records');
    expect(frame.endSequence === null || this.closure !== null,
      'PROVENANCE_MISSING', 'closing record is absent');
    return { opening: this.opening, closure: this.closure, mappings: this.mappings, gaps: this.gaps };
  }
}

function frameEvidence(capture, manifest, frame) {
  const scan = new FrameEvidenceScan(manifest, frame);
  for (const event of capture.records()) {
    scan.observe(event);
  }
  return scan.result();
}

export function explainFrame(bundle, captureBytes, manifestBytes, options) {
  const reproduced = analyzeCapture(captureBytes, manifestBytes);
  expect(packReport(reproduced).reportSha256 === bundle.reportSha256,
    'REPLAY_MISMATCH', 'evidence does not match supplied capture and manifest');
  const frame = questionFrame(reproduced, options);
  const capture = openCapture(captureBytes);
  const manifest = loadManifest(manifestBytes, captureBytes, capture.run);
  const evidence = frameEvidence(capture, manifest, frame);
  return {
    run: reproduced.run,
    inputs: reproduced.inputs,
    reportSha256: bundle.reportSha256,
    frame,
    ...evidence
  };
}

export async function explainFrameFile(bundle, capturePath, manifestBytes, options) {
  const manifest = readManifestDocument(manifestBytes);
  const reproduced = await replayCaptureFile(capturePath, manifest);
  expect(packReport(reproduced).reportSha256 === bundle.reportSha256,
    'REPLAY_MISMATCH', 'evidence does not match supplied capture and manifest');
  const frame = questionFrame(reproduced, options);
  const scan = new FrameEvidenceScan(manifest, frame);
  for await (const item of readCaptureStream(capturePath)) {
    if (item.kind === 'record') scan.observe(item.event);
    else if (item.kind === 'loss') scan.observe(item);
  }
  const evidence = scan.result();
  return {
    run: reproduced.run,
    inputs: reproduced.inputs,
    reportSha256: bundle.reportSha256,
    frame,
    ...evidence
  };
}

export async function explainFiles(bundlePath, capturePath, manifestPath, options) {
  const [bundle, manifestBytes] = await Promise.all([
    readBundle(bundlePath),
    readBounded(manifestPath, MAX_MANIFEST_BYTES)
  ]);
  return explainFrameFile(bundle, capturePath, manifestBytes, options);
}
