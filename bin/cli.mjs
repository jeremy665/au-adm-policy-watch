#!/usr/bin/env node
import { randomBytes } from 'node:crypto';
import { appendFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { SCHEMA_VERSION, runWatch, writeJsonFile } from '../src/index.mjs';

const HELP_TEXT = `au-adm-policy-watch v${SCHEMA_VERSION}
Watch public Australian privacy policies for Privacy Act APP 1.7-1.9 ADM wording and human-review route diffs.

Usage:
  au-adm-policy-watch --urls <watchlist.json> [options]

Options:
  --urls <path>          Path to JSON watchlist array (required)
  --baseline <path>      Path to baseline snapshot JSON (initialized if missing)
  --update-baseline      Overwrite --baseline with the new snapshot even if it exists
  --no-write-baseline    Do not create or update --baseline
  --out <path>           Write full JSON report (diff, snapshot, summaryMarkdown)
  --summary <path>       Write Markdown summary table to a file
  --write-summary        Append Markdown summary to GITHUB_STEP_SUMMARY (if set)
  --fail-on-change       Exit with code 2 when any policy changes
  --timeout-ms <ms>      Per-URL HTTP timeout in milliseconds (default: 15000)
  --concurrency <n>      Concurrent HTTP GET workers, 1-10 (default: 4)
  --quiet                Suppress stdout summary lines
  -h, --help             Show this help text
  -v, --version          Show version number

Exit codes:
  0  Success (no changes, or changes detected without --fail-on-change)
  1  Invalid arguments or runtime error
  2  Policy change detected and --fail-on-change is set
`;

function parseArgs(argv) {
  const opts = {
    urlsFile: null,
    baselineFile: null,
    updateBaseline: false,
    writeBaseline: true,
    outFile: null,
    summaryFile: null,
    writeSummary: false,
    failOnChange: false,
    timeoutMs: 15000,
    concurrency: 4,
    quiet: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const eqIndex = arg.indexOf('=');
    const flag = eqIndex >= 0 ? arg.slice(0, eqIndex) : arg;
    const inlineVal = eqIndex >= 0 ? arg.slice(eqIndex + 1) : undefined;

    const takeValue = () => {
      if (inlineVal !== undefined) return inlineVal;
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for option: ${flag}`);
      }
      return argv[++i];
    };

    switch (flag) {
      case '--urls':
      case '-u':
        opts.urlsFile = takeValue();
        break;
      case '--baseline':
      case '-b':
        opts.baselineFile = takeValue();
        break;
      case '--update-baseline':
        opts.updateBaseline = true;
        break;
      case '--no-write-baseline':
        opts.writeBaseline = false;
        break;
      case '--out':
      case '-o':
        opts.outFile = takeValue();
        break;
      case '--summary':
        opts.summaryFile = takeValue();
        break;
      case '--write-summary':
        opts.writeSummary = true;
        break;
      case '--fail-on-change':
        opts.failOnChange = true;
        break;
      case '--timeout-ms':
        opts.timeoutMs = Number(takeValue());
        if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 100) {
          throw new Error('--timeout-ms must be a number >= 100');
        }
        break;
      case '--concurrency':
        opts.concurrency = Number(takeValue());
        if (!Number.isInteger(opts.concurrency) || opts.concurrency < 1 || opts.concurrency > 10) {
          throw new Error('--concurrency must be an integer between 1 and 10');
        }
        break;
      case '--quiet':
      case '-q':
        opts.quiet = true;
        break;
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--version':
      case '-v':
        opts.version = true;
        break;
      default:
        throw new Error(`Unknown option: ${flag}`);
    }
  }

  return opts;
}

async function appendGithubOutput(filePath, key, value) {
  const str = String(value ?? '');
  if (!str.includes('\n')) {
    await appendFile(filePath, `${key}=${str}\n`, 'utf8');
    return;
  }
  const delimiter = `EOF_${randomBytes(12).toString('hex')}`;
  await appendFile(filePath, `${key}<<${delimiter}\n${str}\n${delimiter}\n`, 'utf8');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (opts.version) {
    process.stdout.write(`${SCHEMA_VERSION}\n`);
    return 0;
  }

  if (!opts.urlsFile) {
    throw new Error('Missing required option: --urls <watchlist.json>');
  }

  const result = await runWatch({
    urlsFile: opts.urlsFile,
    baselineFile: opts.baselineFile,
    updateBaseline: opts.updateBaseline,
    writeBaseline: opts.writeBaseline,
    timeoutMs: opts.timeoutMs,
    concurrency: opts.concurrency,
  });

  const reportPayload = {
    schemaVersion: SCHEMA_VERSION,
    generatedAt: result.diff.generatedAt,
    baselineGeneratedAt: result.diff.baselineGeneratedAt,
    baselineWritten: result.baselineWritten,
    diff: result.diff,
    snapshot: result.snapshot,
    summaryMarkdown: result.summaryMarkdown,
  };

  if (opts.outFile) {
    await writeJsonFile(opts.outFile, reportPayload);
  }

  if (opts.summaryFile) {
    await mkdir(path.dirname(path.resolve(opts.summaryFile)), { recursive: true });
    await writeFile(opts.summaryFile, result.summaryMarkdown, 'utf8');
  }

  if (opts.writeSummary && process.env.GITHUB_STEP_SUMMARY) {
    await appendFile(process.env.GITHUB_STEP_SUMMARY, `${result.summaryMarkdown}\n`, 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    await appendGithubOutput(process.env.GITHUB_OUTPUT, 'changed-count', result.diff.summary.changedCount);
    await appendGithubOutput(process.env.GITHUB_OUTPUT, 'report-json', opts.outFile || '');
    await appendGithubOutput(process.env.GITHUB_OUTPUT, 'summary-markdown', result.summaryMarkdown.trimEnd());
  }

  if (!opts.quiet) {
    const s = result.diff.summary;
    process.stdout.write(
      `au-adm-policy-watch: ${s.total} watched | ${s.changedCount} changed (${s.signalChanged} signal, ${s.contentChanged} content) | ${s.newBaseline} new baseline | ${s.unchanged} unchanged | ${s.blockedOrFailed} blocked/failed\n`
    );
    for (const row of result.diff.changes) {
      const app = row.signals ? (row.signals.app17Citation ? 'APP1.7+' : 'no-APP-ref') : '-';
      const adm = row.signals ? (row.signals.admClause || row.signals.computerPrograms ? 'ADM' : 'no-ADM') : '-';
      const rev = row.signals ? (row.signals.humanReviewRoute ? 'human-review' : 'no-review-route') : '-';
      const hash = row.currentHash ? row.currentHash.slice(0, 12) : 'n/a';
      process.stdout.write(`  - ${row.organisation} [${row.status}] ${app} | ${adm} | ${rev} | ${row.currentWordCount ?? 0}w | ${hash}\n`);
    }
    if (opts.baselineFile && result.baselineWritten) {
      process.stdout.write(`Baseline written: ${opts.baselineFile}\n`);
    }
    if (opts.outFile) {
      process.stdout.write(`Report written: ${opts.outFile}\n`);
    }
  }

  if (opts.failOnChange && result.diff.summary.changedCount > 0) {
    return 2;
  }
  return 0;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`Error: ${err?.message || err}\n`);
    process.exitCode = 1;
  });
