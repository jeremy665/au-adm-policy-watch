import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  analyzePolicyText,
  detectBlockOrChallenge,
  diffSnapshots,
  extractCleanText,
  formatMarkdownSummary,
  runWatch,
  sha256Hex,
} from '../src/index.mjs';

const CLI_PATH = path.resolve(new URL('../bin/cli.mjs', import.meta.url).pathname);

function runCli(args, env = process.env) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI_PATH, ...args], { env }, (err, stdout, stderr) => {
      resolve({
        status: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout,
        stderr,
      });
    });
  });
}

function makeHtml(body, headExtra = '') {
  return `<!DOCTYPE html><html lang="en-AU"><head><title>Privacy Policy</title>${headExtra}<style>.hidden{display:none}</style></head><body>${body}</body></html>`;
}

function makeMockFetch(routes) {
  return async (url) => {
    const entry = routes[url];
    if (!entry) {
      return new Response('Not found', { status: 404, headers: { 'content-type': 'text/html' } });
    }
    return new Response(entry.body, {
      status: entry.status ?? 200,
      headers: { 'content-type': 'text/html; charset=utf-8' },
    });
  };
}

describe('extractCleanText & SHA-256 normalization', () => {
  it('strips scripts, styles, SVGs, comments, and decodes entities deterministically', () => {
    const htmlA = makeHtml(`
      <!-- nonce=abc123 -->
      <script>window.__TOKEN__ = "111";</script>
      <style>body { color: #000; }</style>
      <svg><title>Icon</title><path d="M0 0h10v10z"/></svg>
      <h1>Privacy &amp; Data Policy</h1>
      <p>Last updated: 10 December 2026</p>
      <p>Decisions made using computer programs&nbsp;are subject to review.</p>
    `);

    const htmlB = makeHtml(
      `
      <!-- nonce=xyz999 -->
      <script>window.__TOKEN__ = "222";</script>
      <div>
        <h1>Privacy & Data Policy</h1>
        <p>Last updated: 10 December 2026</p>
        <p>Decisions made using computer programs   are subject to review.</p>
      </div>
    `,
      '<meta name="build-id" content="v999">'
    );

    const textA = extractCleanText(htmlA);
    const textB = extractCleanText(htmlB);

    assert.equal(textA.includes('__TOKEN__'), false);
    assert.equal(textA.includes('Icon'), false);
    assert.equal(textA.includes('nonce='), false);
    assert.equal(textA.includes('Privacy & Data Policy'), true);

    const hashA = analyzePolicyText(textA).contentHash;
    const hashB = analyzePolicyText(textB).contentHash;
    assert.equal(hashA, hashB);
    assert.equal(hashA, sha256Hex('Privacy & Data Policy Last updated: 10 December 2026 Decisions made using computer programs are subject to review.'));
  });
});

describe('analyzePolicyText signal detection', () => {
  it('detects plural "Australian Privacy Principles 1.7 to 1.9" and statutory computer-program phrasing', () => {
    const text = `
      Privacy Policy
      Effective date: 30 November 2026
      Annex 3: Automated Decision-Making
      In accordance with Australian Privacy Principles 1.7 to 1.9, this annex describes decisions made using computer programs that use your personal information.
      Where an automated decision materially affects you, you may request a review of the decision by a suitably authorised representative and provide further information.
      Contact our Privacy Officer at privacy@example.com.au or 1300 123 456.
    `;

    const result = analyzePolicyText(text);
    assert.equal(result.signals.app17Citation, true);
    assert.equal(result.signals.computerPrograms, true);
    assert.equal(result.signals.admClause, true);
    assert.equal(result.signals.humanReviewRoute, true);
    assert.equal(result.signals.privacyOfficerContact, true);
    assert.equal(result.detectedDate, '30 November 2026');
    assert.deepEqual(result.contacts.emails, ['privacy@example.com.au']);
    assert.deepEqual(result.contacts.phones, ['1300 123 456']);
    assert.match(result.evidence.app17Citation, /Australian Privacy Principles 1\.7 to 1\.9/i);
    assert.match(result.evidence.computerPrograms, /decisions made using computer programs/i);
  });

  it('detects singular "APP 1.7" citation and distinguishes overseas GDPR-only language', () => {
    const auText = 'Under APP 1.7, we disclose automated processes. GDPR Article 22 also applies to EEA visitors.';
    const auAnalysis = analyzePolicyText(auText);
    assert.equal(auAnalysis.signals.app17Citation, true);
    assert.equal(auAnalysis.signals.overseasGdprOnly, false);

    const gdprOnlyText = 'For individuals in the EEA, GDPR Article 22 gives rights regarding automated decision-making.';
    const gdprAnalysis = analyzePolicyText(gdprOnlyText);
    assert.equal(gdprAnalysis.signals.app17Citation, false);
    assert.equal(gdprAnalysis.signals.admClause, true);
    assert.equal(gdprAnalysis.signals.overseasGdprOnly, true);
  });

  it('distinguishes internal-only staff oversight from customer human-review routes', () => {
    const internalOnlyText =
      'Our system flags risky transactions for manual review by staff. Internal staff oversight ensures accuracy.';
    const result = analyzePolicyText(internalOnlyText);
    assert.equal(result.signals.internalOversightOnly, true);
    assert.equal(result.signals.humanReviewRoute, false);
  });

  it('avoids false positives on generic privacy policy text without AI, ADM, or APP 1.7-1.9', () => {
    const genericText =
      'We said our main goal is to maintain accurate records of your postal address. Contact us for mail preferences or to obtain a copy of your details.';
    const result = analyzePolicyText(genericText);
    assert.equal(result.signals.app17Citation, false);
    assert.equal(result.signals.computerPrograms, false);
    assert.equal(result.signals.admClause, false);
    assert.equal(result.signals.aiOrMlMention, false);
    assert.equal(result.signals.humanReviewRoute, false);
    assert.equal(result.matchedTerms.length, 0);
  });

  it('matches real Australian computer-program and team-review phrasing variants', () => {
    const finderStyle = analyzePolicyText(
      'We use computer programs to make some decisions about you. We can arrange for a member of our team to review and ask you for more information.'
    );
    assert.equal(finderStyle.signals.computerPrograms, true);
    assert.equal(finderStyle.signals.admClause, true);
    assert.equal(finderStyle.signals.humanReviewRoute, true);

    const commaStyle = analyzePolicyText('This annex describes kinds of decisions made, by computer programs.');
    assert.equal(commaStyle.signals.computerPrograms, true);

    const bankStyle = analyzePolicyText('We explain the use of computer programs to make decisions.');
    assert.equal(bankStyle.signals.computerPrograms, true);

    const energyStyle = analyzePolicyText('We may use computer programs to make or assist us in making decisions.');
    assert.equal(energyStyle.signals.computerPrograms, true);
  });
});

describe('block and CAPTCHA detection', () => {
  it('flags HTTP 403 and Cloudflare/reCAPTCHA challenge pages without attempting bypass', () => {
    assert.equal(detectBlockOrChallenge({ status: 403, html: 'Forbidden', text: 'Forbidden' }), 'http_403_forbidden');
    assert.equal(detectBlockOrChallenge({ status: 429, html: 'Too Many Requests', text: 'Too Many Requests' }), 'http_429_rate_limited');
    assert.equal(
      detectBlockOrChallenge({
        status: 200,
        html: '<div id="cf-challenge">Just a moment...</div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
        text: 'Verify you are human before accessing this website.',
      }),
      'waf_or_captcha_challenge'
    );
    assert.equal(
      detectBlockOrChallenge({
        status: 200,
        html: '<main><p>Full privacy policy text about personal information.</p></main>',
        text: 'Full privacy policy text about personal information.',
      }),
      null
    );
  });
});

describe('diffSnapshots and formatMarkdownSummary', () => {
  it('reports new_baseline, unchanged, signal_changed, content_changed, and removed accurately', () => {
    const baseText = 'Privacy policy. Updated: 1 December 2026. We collect contact details.';
    const updatedSignalsText =
      'Privacy policy. Updated: 10 December 2026. Under Australian Privacy Principles 1.7 to 1.9, decisions made using computer programs are disclosed. You may request a review of the decision by a human.';
    const minorEditText = 'Privacy policy. Updated: 12 December 2026. We collect contact details and phone numbers.';

    const snap1 = {
      schemaVersion: '1.0.0',
      generatedAt: '2026-12-10T00:00:00.000Z',
      entries: {
        'org-a': { id: 'org-a', organisation: 'Org A', sector: 'Finance', url: 'https://a.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(baseText) },
        'org-b': { id: 'org-b', organisation: 'Org B', sector: 'Energy', url: 'https://b.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(baseText) },
        'org-c': { id: 'org-c', organisation: 'Org C', sector: 'HR', url: 'https://c.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(baseText) },
        'org-d': { id: 'org-d', organisation: 'Org D', sector: 'Retail', url: 'https://d.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(baseText) },
      },
    };

    const initialDiff = diffSnapshots(null, snap1);
    assert.equal(initialDiff.summary.newBaseline, 4);
    assert.equal(initialDiff.summary.changedCount, 0);

    const snap2 = {
      schemaVersion: '1.0.0',
      generatedAt: '2026-12-19T00:00:00.000Z',
      entries: {
        'org-a': { id: 'org-a', organisation: 'Org A', sector: 'Finance', url: 'https://a.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(baseText) },
        'org-b': { id: 'org-b', organisation: 'Org B', sector: 'Energy', url: 'https://b.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(updatedSignalsText) },
        'org-c': { id: 'org-c', organisation: 'Org C', sector: 'HR', url: 'https://c.example.au/privacy', fetchStatus: 'ok', httpStatus: 200, analysis: analyzePolicyText(minorEditText) },
      },
    };

    const diff2 = diffSnapshots(snap1, snap2);
    assert.equal(diff2.summary.unchanged, 1);
    assert.equal(diff2.summary.signalChanged, 1);
    assert.equal(diff2.summary.contentChanged, 1);
    assert.equal(diff2.summary.removed, 1);
    assert.equal(diff2.summary.changedCount, 2);

    const orgB = diff2.changes.find((c) => c.id === 'org-b');
    assert.equal(orgB.status, 'signal_changed');
    assert.ok(orgB.signalDiffs.some((s) => s.signal === 'app17Citation' && s.direction === 'added'));
    assert.ok(orgB.signalDiffs.some((s) => s.signal === 'computerPrograms' && s.direction === 'added'));
    assert.ok(orgB.signalDiffs.some((s) => s.signal === 'humanReviewRoute' && s.direction === 'added'));

    const markdown = formatMarkdownSummary(diff2);
    assert.match(markdown, /## AU ADM Policy Watch \(APP 1\.7-1\.9\)/);
    assert.match(markdown, /\| \[Org B\]\(https:\/\/b\.example\.au\/privacy\) \| SIGNAL CHANGED \|/);
    assert.match(markdown, /Signal ADDED: \*\*APP 1\.7-1\.9 explicit citation\*\*/);
    assert.match(markdown, /does not establish legal non-compliance/i);
    assert.equal(markdown.includes('\u2014'), false);
  });
});

describe('runWatch integration (mocked fetchImpl)', () => {
  it('initializes baseline, reports unchanged on repeat, then detects ADM additions', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'au-adm-watch-'));
    try {
      const baselineFile = path.join(dir, 'snapshot.json');
      const urls = [
        { id: 'acme', organisation: 'Acme AU', sector: 'Finance', url: 'https://acme.example.au/privacy' },
        { id: 'gated', organisation: 'Gated AU', sector: 'Retail', url: 'https://gated.example.au/privacy' },
      ];

      const run1 = await runWatch({
        urls,
        baselineFile,
        now: () => '2026-12-10T01:00:00.000Z',
        fetchImpl: makeMockFetch({
          'https://acme.example.au/privacy': { body: makeHtml('<p>We respect your privacy and store account details.</p>') },
          'https://gated.example.au/privacy': { status: 403, body: 'Forbidden' },
        }),
      });
      assert.equal(run1.baselineWritten, true);
      assert.equal(run1.diff.summary.newBaseline, 1);
      assert.equal(run1.diff.summary.blockedOrFailed, 1);

      const run2 = await runWatch({
        urls,
        baselineFile,
        now: () => '2026-12-11T01:00:00.000Z',
        fetchImpl: makeMockFetch({
          'https://acme.example.au/privacy': { body: makeHtml('<p>We respect your privacy and store account details.</p>') },
          'https://gated.example.au/privacy': { status: 403, body: 'Forbidden' },
        }),
      });
      assert.equal(run2.baselineWritten, false);
      assert.equal(run2.diff.summary.unchanged, 1);
      assert.equal(run2.diff.summary.changedCount, 0);

      const run3 = await runWatch({
        urls,
        baselineFile,
        updateBaseline: true,
        now: () => '2026-12-19T01:00:00.000Z',
        fetchImpl: makeMockFetch({
          'https://acme.example.au/privacy': {
            body: makeHtml('<p>In accordance with Australian Privacy Principles 1.7 to 1.9, we disclose decisions made using computer programs. You may request a human review.</p>'),
          },
          'https://gated.example.au/privacy': { status: 403, body: 'Forbidden' },
        }),
      });
      assert.equal(run3.baselineWritten, true);
      assert.equal(run3.diff.summary.signalChanged, 1);
      assert.equal(run3.diff.summary.changedCount, 1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('CLI exit codes and GitHub Actions outputs', () => {
  it('exits 0 on baseline/no-change, 2 on change with --fail-on-change, 1 on bad args, and writes GITHUB_OUTPUT + GITHUB_STEP_SUMMARY', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'au-adm-cli-'));
    let currentHtml = makeHtml('<p>Privacy policy version 1.</p>');
    const server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(currentHtml);
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const urlsFile = path.join(dir, 'urls.json');
      const baselineFile = path.join(dir, 'baseline.json');
      const outFile = path.join(dir, 'report.json');
      const ghOutput = path.join(dir, 'gh-output.txt');
      const ghSummary = path.join(dir, 'gh-summary.md');

      await writeFile(
        urlsFile,
        JSON.stringify([{ id: 'local-test', organisation: 'Local Test AU', url: `http://127.0.0.1:${port}/privacy` }]),
        'utf8'
      );

      // Missing --urls -> exit 1
      const bad = await runCli([]);
      assert.equal(bad.status, 1);

      // Initial baseline -> exit 0
      const first = await runCli(['--urls', urlsFile, '--baseline', baselineFile, '--out', outFile, '--fail-on-change']);
      assert.equal(first.status, 0);

      // Unchanged -> exit 0
      const second = await runCli(['--urls', urlsFile, '--baseline', baselineFile, '--out', outFile, '--fail-on-change']);
      assert.equal(second.status, 0);

      // Change policy -> exit 2 with --fail-on-change, still writes report + GitHub outputs
      currentHtml = makeHtml(
        '<p>Privacy policy version 2. Under APP 1.7, decisions made using computer programs may be reviewed by a human.</p>'
      );
      const third = await runCli(
        ['--urls', urlsFile, '--baseline', baselineFile, '--out', outFile, '--fail-on-change', '--write-summary'],
        {
          ...process.env,
          GITHUB_OUTPUT: ghOutput,
          GITHUB_STEP_SUMMARY: ghSummary,
        }
      );
      assert.equal(third.status, 2);

      const report = JSON.parse(await readFile(outFile, 'utf8'));
      assert.equal(report.diff.summary.changedCount, 1);
      assert.equal(report.diff.summary.signalChanged, 1);

      const outputTxt = await readFile(ghOutput, 'utf8');
      assert.match(outputTxt, /changed-count=1/);
      assert.match(outputTxt, /report-json=/);
      assert.match(outputTxt, /summary-markdown<</);

      const summaryMd = await readFile(ghSummary, 'utf8');
      assert.match(summaryMd, /Local Test AU/);
      assert.match(summaryMd, /SIGNAL CHANGED/);

      // Same change without --fail-on-change -> exit 0
      const fourth = await runCli(['--urls', urlsFile, '--baseline', baselineFile, '--out', outFile]);
      assert.equal(fourth.status, 0);
    } finally {
      server.closeAllConnections?.();
      server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
