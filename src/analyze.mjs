import {
  expect, MAX_MANIFEST_BYTES, readBounded
} from './contracts.mjs';
import { openCapture } from './capture/format.mjs';
import { loadManifest, readManifestDocument } from './address/catalog.mjs';
import { replay } from './replay/session.mjs';
import { replayCaptureFile } from './replay/investigation.mjs';
import { verifyReport } from './evidence/schema.mjs';

export function analyzeCapture(captureBytes, manifestBytes) {
  const capture = openCapture(captureBytes);
  const manifest = loadManifest(manifestBytes, captureBytes, capture.run);
  const reconstructed = replay(capture, manifest);
  return verifyReport({
    format: 'venue-evidence/1',
    run: capture.run.toString(),
    scenario: manifest.scenario,
    profile: manifest.profile,
    inputs: {
      captureSha256: manifest.captureSha256,
      manifestSha256: manifest.manifestSha256
    },
    ...reconstructed
  });
}

export async function analyzeCaptureFile(capturePath, manifestPath, options = {}) {
  const manifestBytes = await readBounded(manifestPath, MAX_MANIFEST_BYTES);
  const manifest = readManifestDocument(manifestBytes);
  return replayCaptureFile(capturePath, manifest, options);
}

export async function analyzeFiles(capturePath, manifestPath) {
  return analyzeCaptureFile(capturePath, manifestPath);
}

export async function verifyInputs(report, capturePath, manifestPath) {
  const actual = await analyzeCaptureFile(capturePath, manifestPath);
  expect(report.run === actual.run && report.inputs.captureSha256 === actual.inputs.captureSha256 &&
    report.inputs.manifestSha256 === actual.inputs.manifestSha256,
  'INPUT_MISMATCH', 'supplied inputs do not belong to the bundle');
  return actual;
}
