// Compatibility facade for the resumable investigation engine.
//
// The canonical implementation lives in ./investigation.mjs; this module
// re-exports it under the checkpoint-oriented names that callers (and local
// verification scripts) may use.
export * from './investigation.mjs';
export {
  runInvestigation as createInvestigation,
  runInvestigation as resumeInvestigation,
  runInvestigation as advanceInvestigation,
  inspectInvestigation as checkpointStatus,
  inspectInvestigation as readInvestigation,
  readCheckpointFile as loadCheckpoint,
  writeCheckpointAtomic as saveCheckpoint,
  markInvestigationComplete as completeCheckpoint,
  resolveStateLocation as resolveCheckpointPath,
  assembleReport as buildEvidenceReport,
  replayCaptureFile as replayCapture
} from './investigation.mjs';
