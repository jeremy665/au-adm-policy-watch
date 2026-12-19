# au-adm-policy-watch

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)
![Privacy Act APP 1.7-1.9](https://img.shields.io/badge/Privacy%20Act%201988-APP%201.7--1.9-1E40FF.svg)

A zero-dependency, MIT-licensed CLI tool and GitHub Action for Australian legal teams, journalists, researchers, and engineers to watch public Australian privacy policies for **Privacy Act 1988 (Cth) APP 1.7-1.9** automated decision-making (ADM) wording changes and human-review route diffs in CI.

## What it does

- Fetches public privacy policy URLs via **plain HTTP GET only** (zero headless browsers, zero paid APIs, zero bot-challenge or CAPTCHA bypass).
- Extracts deterministic clean text from static HTML and computes stable **SHA-256** content hashes (ignoring scripts, styles, SVGs, comments, and layout whitespace shifts).
- Tracks key APP 1.7-1.9 textual signals:
  - Explicit citations (`APP 1.7`, `APP 1.8`, `APP 1.9`, `APP 1.7-1.9`, `Australian Privacy Principles 1.7 to 1.9`)
  - Statutory computer-program phrasing (`decisions made using computer programs`, `computer programs that use personal information`)
  - General ADM clauses (`automated decision-making`, `solely automated`, `algorithmic decisions`)
  - AI and machine learning references
  - Customer human-review routes vs internal-only staff oversight wording
  - Privacy Officer contact details (email and AU phone numbers)
  - Overseas GDPR Article 22-only mentions (informative marker when no AU APP 1.7-1.9 citation appears)
- Diffs current observations against a saved SHA-256 baseline snapshot and writes:
  - Full JSON report (`diff`, `snapshot`, `summaryMarkdown`)
  - Clean **GitHub Step Summary** Markdown table with verbatim evidence excerpts for added signals
  - Clear CI exit codes (`0` = ok/unchanged, `1` = error/bad args, `2` = policy change detected with `--fail-on-change`)

## Quick Start: CLI

Requires **Node.js 20+** (built-ins only, zero runtime dependencies).

```bash
# Run against the bundled 5-organisation Australian sample watchlist
npx au-adm-policy-watch \
  --urls examples/au-sample-urls.json \
  --baseline snapshot.json \
  --out report.json
```

When running from a local clone:

```bash
node ./bin/cli.mjs \
  --urls examples/au-sample-urls.json \
  --baseline snapshot.json \
  --out report.json \
  --summary summary.md
```

### CLI Options

| Flag | Description |
| --- | --- |
| `--urls <path>` | Path to JSON watchlist array (required) |
| `--baseline <path>` | Baseline snapshot JSON path (initialized automatically if missing) |
| `--update-baseline` | Overwrite `--baseline` with the latest snapshot even if it exists |
| `--no-write-baseline` | Never create or update `--baseline` |
| `--out <path>` | Write full JSON report (`diff`, `snapshot`, `summaryMarkdown`) |
| `--summary <path>` | Write Markdown diff summary to a file |
| `--write-summary` | Append Markdown summary to `GITHUB_STEP_SUMMARY` when set |
| `--fail-on-change` | Exit with code `2` when any policy changes |
| `--timeout-ms <ms>` | Per-URL HTTP timeout in milliseconds (default: `15000`) |
| `--concurrency <n>` | Concurrent HTTP GET workers from `1` to `10` (default: `4`) |
| `--quiet` | Suppress stdout summary lines |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (no changes, or changes detected without `--fail-on-change`) |
| `1` | Invalid CLI arguments, unreadable watchlist, or unexpected error |
| `2` | At least one policy changed (signal or content) and `--fail-on-change` is set |

## Quick Start: GitHub Action

Copy `.github/workflows/watch-au-adm.yml` into your repository:

```yaml
name: Watch AU ADM Privacy Policies

on:
  schedule:
    # Weekly on Monday at 08:00 AEST (Sunday 22:00 UTC)
    - cron: '0 22 * * 0'
  workflow_dispatch:

permissions:
  contents: read

jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run AU ADM Policy Watch
        id: adm_watch
        uses: ./
        with:
          urls-file: examples/au-sample-urls.json
          baseline-file: snapshot.json
          fail-on-change: 'false'
          write-summary: 'true'

      - name: Upload report artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: au-adm-watch-report
          path: ${{ steps.adm_watch.outputs.report-json }}
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `urls-file` | `examples/au-sample-urls.json` | JSON watchlist path |
| `baseline-file` | `snapshot.json` | SHA-256 baseline snapshot path |
| `fail-on-change` | `'false'` | Exit with code `2` when any watched policy changes |
| `write-summary` | `'true'` | Append Markdown summary to `GITHUB_STEP_SUMMARY` |

### Action Outputs

| Output | Description |
| --- | --- |
| `changed-count` | Number of policies with detected content or signal changes |
| `summary-markdown` | Rendered Markdown diff summary |
| `report-json` | Path to the generated JSON report file |

## Watchlist Format

`examples/au-sample-urls.json` ships with 5 verified public Australian privacy policies (Finder Australia, Employment Hero, Travelex Australia, Momentum Energy, and Commonwealth Bank):

```json
[
  {
    "id": "finder-australia",
    "organisation": "Finder Australia",
    "sector": "Finance & Banking",
    "url": "https://www.finder.com.au/finder-group-privacy-cookies-policy"
  }
]
```

## Programmatic API

```js
import {
  extractCleanText,
  analyzePolicyText,
  diffSnapshots,
  formatMarkdownSummary,
  runWatch,
} from 'au-adm-policy-watch';

const cleanText = extractCleanText('<html><body><p>APP 1.7 automated decision disclosure</p></body></html>');
const analysis = analyzePolicyText(cleanText);
```

## Testing

```bash
npm test
```

Runs the built-in `node --test` unit and integration suite with zero external test dependencies.

## Honest Legal Scope Boundary

This tool performs **static HTML observation via plain HTTP GET** only. Detecting or failing to detect specific words in a public HTML privacy policy **does not establish legal compliance or non-compliance** with the *Privacy Act 1988* (Cth) or the Australian Privacy Principles.

- An organisation may not make qualifying decisions under APP 1.7.
- Disclosures may live in linked PDFs, product disclosure statements, JavaScript-rendered views, or authenticated customer portals that static HTML fetching does not inspect.
- Hosts returning HTTP 403, HTTP 429, or bot/CAPTCHA challenges are recorded honestly as `blocked_by_host` and never bypassed.
- Always review the primary source policy text and seek qualified legal advice before drawing compliance conclusions.

## Primary Statutory References

- [OAIC Australian Privacy Principles Guidelines: Chapter 1 (APP 1, Open and transparent management of personal information, including APP 1.7-1.9)](https://www.oaic.gov.au/privacy/australian-privacy-principles/australian-privacy-principles-guidelines/chapter-1-app-1-open-and-transparent-management-of-personal-information)
- [OAIC Media Centre: New AI transparency rule gives Australians greater control over their data](https://www.oaic.gov.au/news/media-centre/new-ai-transparency-rule-gives-australians-greater-control-over-their-data)

## Optional Open Data Attribution

The sample watchlist and detection taxonomy draw on open observational research published under CC-BY-4.0:

- The AI Consultancy Australia, *Australian Automated Decision Register (Dataset #9, CC-BY-4.0)*: [theaiconsultancy.com.au/automated-decision-register-australia/](https://theaiconsultancy.com.au/automated-decision-register-australia/)
- Permanent archival baseline (CERN Zenodo Concept DOI): [10.5281/zenodo.25075440](https://doi.org/10.5281/zenodo.25075440)

## Licence

[MIT](./LICENSE) Copyright (c) 2026 The AI Consultancy Australia.
