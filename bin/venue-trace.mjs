#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { analyzeFiles, verifyInputs } from '../src/analyze.mjs';
import { expect, readBounded, MAX_MANIFEST_BYTES } from '../src/contracts.mjs';
import { packReport, publishBundle, readBundle } from '../src/evidence/bundle.mjs';
import { compareReports, selectFrames } from '../src/evidence/inspect.mjs';
import { timelineFiles } from '../src/evidence/timeline.mjs';
import { explainFiles } from '../src/evidence/explain.mjs';
import { readManifestDocument } from '../src/address/catalog.mjs';
import {
  runInvestigation, markInvestigationComplete, inspectInvestigation,
  readCheckpointFile, resolveStateLocation
} from '../src/replay/investigation.mjs';

// flags: value = true means the option consumes the following token.
const commands = new Map([
  ['analyze', { arguments: 2, flags: { out: true, state: true, resume: true, 'stop-after': true, 'checkpoint-every': true, 'block-records': true, 'rss-report': true } }],
  ['investigate', { arguments: 2, flags: { state: true, out: true, 'stop-after': true, 'checkpoint-every': true, 'block-records': true, 'rss-report': true } }],
  ['resume', { arguments: 1, variadic: true, flags: { out: true, 'stop-after': true, 'checkpoint-every': true, 'block-records': true, 'rss-report': true } }],
  ['continue', { alias: 'resume' }],
  ['recover', { alias: 'resume' }],
  ['state', { arguments: 1, flags: {} }],
  ['checkpoint', { alias: 'state' }],
  ['investigation', { alias: 'state' }],
  ['show', { arguments: 1, flags: { from: true, to: true, pid: true, thread: true, verdict: true } }],
  ['timeline', { arguments: 2, flags: { from: true, to: true, pid: true, thread: true, after: true, limit: true } }],
  ['compare', { arguments: 2, flags: {} }],
  ['verify', { arguments: 3, flags: {} }],
  ['explain', { arguments: 3, flags: { pid: true, thread: true, frame: true } }]
]);

const help = [
  'Venue Trace',
  '  analyze CAPTURE MANIFEST [--out FILE] [--state DIR|FILE] [--resume DIR|FILE] [--stop-after N] [--checkpoint-every N] [--block-records N]',
  '  investigate CAPTURE MANIFEST --state DIR|FILE [--out FILE] [--stop-after N]',
  '  resume STATE_DIR|CHECKPOINT.JSON [CAPTURE MANIFEST] [--out FILE] [--stop-after N]',
  '  state STATE_DIR|CHECKPOINT.JSON',
  '  show BUNDLE [--from NS] [--to NS] [--pid PID] [--thread TID] [--verdict VERDICT]',
  '  timeline CAPTURE MANIFEST [--from NS] [--to NS] [--pid PID] [--thread TID] [--after SEQ] [--limit N]',
  '  compare BASELINE CANDIDATE',
  '  verify BUNDLE CAPTURE MANIFEST',
  '  explain BUNDLE CAPTURE MANIFEST --pid PID --thread TID --frame ID',
  '',
  'Long captures (up to 80 MiB) are streamed. --state enables an atomic,',
  'resumable investigation checkpoint; re-running investigate/resume continues',
  'without recounting confirmed frames. Tampered prefix bytes are rejected.'
].join('\n');

function parse(argv) {
  const [command, ...tokens] = argv;
  let spec = commands.get(command);
  expect(spec !== undefined, 'USAGE', 'unknown command; see --help');
  if (spec.alias !== undefined) spec = commands.get(spec.alias);
  const paths = [];
  const options = new Map();
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (!token.startsWith('--')) {
      paths.push(token);
      continue;
    }
    const name = token.slice(2);
    expect(Object.hasOwn(spec.flags, name) && !options.has(name), 'USAGE',
      'invalid or repeated option ' + token);
    expect(spec.flags[name] === true, 'USAGE', 'option ' + token + ' is not supported');
    const value = tokens[++index];
    expect(value !== undefined && value.length > 0 && !value.startsWith('--'),
      'USAGE', token + ' needs a value');
    options.set(name, value);
  }
  if (spec.variadic) {
    expect(paths.length >= spec.arguments && paths.length <= spec.arguments + 2,
      'USAGE', 'incorrect number of paths; see --help');
  } else {
    expect(paths.length === spec.arguments, 'USAGE', 'incorrect number of paths; see --help');
  }
  return { command, resolvedCommand: commands.get(command)?.alias ?? command, paths, options };
}

function numericOption(options, name, { min = 1, max = 1000000000 } = {}) {
  const value = options.get(name);
  if (value === undefined) return undefined;
  expect(/^[1-9][0-9]{0,9}$/.test(value) && Number(value) >= min && Number(value) <= max,
    'USAGE', '--' + name + ' must be a positive integer in range');
  return Number(value);
}

async function loadManifestDoc(manifestPath) {
  const bytes = await readBounded(manifestPath, MAX_MANIFEST_BYTES);
  return readManifestDocument(bytes);
}

function statefulOptions(options, manifest, capturePath, manifestPath, stateLocation) {
  return {
    manifest,
    capturePath,
    manifestPath,
    stateDir: stateLocation,
    stopAfterRecords: numericOption(options, 'stop-after'),
    checkpointEveryRecords: numericOption(options, 'checkpoint-every'),
    blockRecords: numericOption(options, 'block-records')
  };
}

async function runStateful({ capturePath, manifestPath, state, options }) {
  const manifest = await loadManifestDoc(manifestPath);
  const result = await runInvestigation(
    statefulOptions(options, manifest, capturePath, manifestPath, state));
  if (result.stopped) {
    return {
      state: 'checkpointed',
      resumed: result.resumed,
      stateDir: result.stateDir,
      checkpointPath: result.checkpointPath,
      committedRecords: result.committedRecords,
      committedOffset: result.committedOffset,
      lastSequence: result.lastSequence,
      checkpointsWritten: result.checkpoints.length
    };
  }
  const destination = options.get('out') ?? joinPath(result.stateDir, 'bundle.json');
  const publication = await publishBundle(destination, result.report);
  await markInvestigationComplete(result.checkpointPath, {
    reportSha256: result.reportSha256,
    bundlePath: destination
  });
  if (options.has('out')) {
    return publication;
  }
  return packReport(result.report);
}

function joinPath(directory, name) {
  return directory.endsWith('/') ? directory + name : directory + '/' + name;
}

async function run({ command, resolvedCommand, paths, options }) {
  switch (resolvedCommand) {
    case 'analyze': {
      const state = options.get('state') ?? options.get('resume');
      if (state !== undefined) {
        return runStateful({
          capturePath: paths[0],
          manifestPath: paths[1],
          state,
          options
        });
      }
      const report = await analyzeFiles(paths[0], paths[1]);
      const destination = options.get('out');
      return destination === undefined ? packReport(report) : await publishBundle(destination, report);
    }
    case 'investigate': {
      expect(options.has('state'), 'USAGE', 'investigate requires --state');
      return runStateful({
        capturePath: paths[0],
        manifestPath: paths[1],
        state: options.get('state'),
        options
      });
    }
    case 'resume': {
      const state = paths[0];
      const location = await resolveStateLocation(state).locate();
      const checkpoint = await readCheckpointFile(location.checkpointPath);
      const capturePath = paths[1] ?? checkpoint.capturePath;
      const manifestPath = paths[2] ?? checkpoint.manifestPath;
      expect(capturePath && manifestPath, 'USAGE',
        'resume needs CAPTURE and MANIFEST because the checkpoint recorded no paths');
      return runStateful({ capturePath, manifestPath, state, options });
    }
    case 'state':
      return inspectInvestigation(paths[0]);
    case 'show': {
      const { report } = await readBundle(paths[0]);
      return selectFrames(report, {
        from: options.get('from'),
        to: options.get('to'),
        pid: numericOption(options, 'pid'),
        thread: numericOption(options, 'thread'),
        verdict: options.get('verdict')
      });
    }
    case 'timeline':
      return timelineFiles(paths[0], paths[1], {
        from: options.get('from'),
        to: options.get('to'),
        pid: numericOption(options, 'pid'),
        thread: numericOption(options, 'thread'),
        after: numericOption(options, 'after'),
        limit: numericOption(options, 'limit')
      });
    case 'compare': {
      const [first, second] = await Promise.all(paths.map(readBundle));
      return compareReports(first.report, second.report);
    }
    case 'verify': {
      const bundle = await readBundle(paths[0]);
      const actual = await verifyInputs(bundle.report, paths[1], paths[2]);
      expect(packReport(actual).reportSha256 === bundle.reportSha256,
        'REPLAY_MISMATCH', 'the bundled report differs from recomputed evidence');
      return { run: actual.run, reportSha256: bundle.reportSha256, status: 'verified' };
    }
    case 'explain':
      return explainFiles(paths[0], paths[1], paths[2], {
        pid: numericOption(options, 'pid'),
        thread: numericOption(options, 'thread'),
        frame: options.get('frame')
      });
  }
  throw new Error('unreachable command');
}

const argv = process.argv.slice(2);
if (argv.length === 1 && argv[0] === '--help') {
  process.stdout.write(help + '\n');
} else {
  let parsed;
  try {
    parsed = parse(argv);
    const result = await run(parsed);
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    const rssReport = parsed.options.get('rss-report');
    if (rssReport !== undefined) {
      await writeFile(rssReport, JSON.stringify({
        maxRssKiB: process.resourceUsage().maxRSS,
        rssBytes: process.memoryUsage().rss,
        heapUsedBytes: process.memoryUsage().heapUsed
      }) + '\n');
    }
  } catch (error) {
    process.stderr.write(JSON.stringify({ error: error.code ?? 'FAILURE', detail: error.message }) + '\n');
    process.exitCode = error.code === 'USAGE' ? 2 : 1;
  }
}
