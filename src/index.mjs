import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const SCHEMA_VERSION = '1.0.0';
export const DEFAULT_USER_AGENT =
  'au-adm-policy-watch/1.0 (+https://github.com/jeremy665/au-adm-policy-watch; static HTML observer)';

const NAMED_ENTITIES = Object.freeze({
  nbsp: ' ',
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  rsquo: "'",
  lsquo: "'",
  rdquo: '"',
  ldquo: '"',
  ndash: '-',
  mdash: '-',
  hellip: '...',
  middot: ' ',
  copy: '(c)',
  reg: '(R)',
  trade: 'TM',
});

const BLOCK_TAG_RE =
  /<\/?(?:p|div|section|article|main|header|footer|aside|nav|h[1-6]|li|ul|ol|dl|dt|dd|tr|td|th|table|thead|tbody|tfoot|blockquote|pre|br|hr)\b[^>]*>/gi;

const NON_CONTENT_TAG_RE =
  /<(script|style|noscript|svg|template|iframe|object|embed)\b[^>]*>[\s\S]*?<\/\1>/gi;

const SIGNAL_PATTERNS = Object.freeze({
  app17Citation:
    /\b(?:APP(?:s)?\s*1\.[789](?:\s*(?:to|[-\u2013\u2014&/,]|and)\s*(?:APP\s*)?1\.[789])?|Australian\s+Privacy\s+Principles?(?:\s*\(APPs?\))?\s*1\.[789](?:\s*(?:to|[-\u2013\u2014&/,]|and)\s*(?:APP(?:s)?\s*)?1\.[789])?)\b/i,
  computerPrograms:
    /\b(?:decisions?\s+(?:made,?\s*|that\s+(?:are|is|may\s+be)\s+made,?\s*)(?:by|using|through|with)\s+(?:a\s+)?computer\s+programs?|(?:use(?:s|ing)?|use\s+of)\s+(?:a\s+)?computer\s+programs?\s+to\s+(?:make|inform|assist\s+(?:us\s+)?in\s+making)(?:\s+(?:some|or\s+(?:inform|assist\s+(?:us\s+)?in\s+making)))?\s+(?:some\s+)?decisions?|computer\s+programs?\s+that\s+(?:use|uses|process|processes|make|makes)\s+personal\s+information|automated\s+computer\s+programs?)\b/i,
  admClause:
    /\b(?:automated\s+decision[\s-]*making|automated\s+decisions?|solely\s+(?:by\s+)?automated|automated\s+processing(?:\s+including\s+profiling)?|algorithmic\s+decisions?|decisions?\s+(?:made,?\s*|that\s+(?:are|is|may\s+be)\s+made,?\s*)(?:by|using|through|with)\s+(?:a\s+)?computer\s+programs?|(?:use(?:s|ing)?|use\s+of)\s+(?:a\s+)?computer\s+programs?\s+to\s+(?:make|inform|assist\s+(?:us\s+)?in\s+making)(?:\s+(?:some|or\s+(?:inform|assist\s+(?:us\s+)?in\s+making)))?\s+(?:some\s+)?decisions?)\b/i,
  aiOrMlMention:
    /\b(?:artificial\s+intelligence|machine\s+learning|generative\s+AI|large\s+language\s+models?|AI\s+(?:systems?|tools?|models?|technology|technologies|algorithms?|powered|assisted|generated))\b/i,
  humanReviewRoute:
    /\b(?:request\s+(?:a\s+)?(?:human\s+|team\s+)?review(?:\s+of\s+(?:the|that|an|such)\s+(?:automated\s+)?decision)?|ask\s+(?:us\s+)?(?:for|to\s+conduct)\s+(?:a\s+)?(?:human\s+|team\s+)?review|arrange\s+(?:for\s+)?(?:a\s+)?(?:human|person|member\s+of\s+our\s+team|team\s+member|staff\s+member)\s+to\s+review|human\s+intervention|human\s+(?:reconsideration|review)\s+(?:of|to|on|where|by)|contest\s+(?:the|an|that|any)\s+(?:automated\s+)?decision|challenge\s+(?:the|an|that|any)\s+(?:automated\s+)?decision|opportunity\s+to\s+(?:provide\s+further\s+information\s+and\s+)?(?:query|review|contest|challenge)|review\s+(?:of\s+the\s+decision\s+)?by\s+a\s+(?:person|human|team|staff\s+member|suitably\s+authorised|representative)|speak\s+(?:to|with)\s+(?:a\s+person|someone|our\s+team)(?:\s+at\s+[a-z0-9 '&.-]{2,30})?\s+(?:about|to\s+review)\s+(?:an|the|a)\s+(?:automated\s+)?decision|express\s+your\s+point\s+of\s+view)\b/i,
  internalOversightOnly:
    /\b(?:human[\s-]in[\s-]the[\s-]loop|manual\s+(?:review|override|assessment)|internal\s+(?:staff\s+)?oversight|staff\s+(?:may\s+)?review|referred?\s+to\s+(?:a\s+)?(?:staff|team|specialist|human)|subject\s+to\s+human\s+oversight)\b/i,
  privacyOfficerContact:
    /\b(?:privacy\s+officer|privacy\s+team|privacy@[a-z0-9.-]+\.[a-z]{2,}|privacyofficer@[a-z0-9.-]+\.[a-z]{2,}|dpo@[a-z0-9.-]+\.[a-z]{2,})\b/i,
  overseasGdprOnly:
    /\b(?:GDPR|General\s+Data\s+Protection\s+Regulation|Article\s+22|EEA|UK\s+GDPR)\b/i,
});

export const SIGNAL_KEYS = Object.freeze(Object.keys(SIGNAL_PATTERNS));

export const SIGNAL_LABELS = Object.freeze({
  app17Citation: 'APP 1.7-1.9 explicit citation',
  computerPrograms: 'Computer-program decision phrasing',
  admClause: 'ADM clause wording',
  aiOrMlMention: 'AI / ML mention',
  humanReviewRoute: 'Customer human-review route',
  internalOversightOnly: 'Internal oversight wording',
  privacyOfficerContact: 'Privacy Officer contact',
  overseasGdprOnly: 'GDPR / overseas Article 22 mention',
});

const DATE_PATTERNS = [
  /(?:last\s+updated(?:\s+on)?|updated\s+on|effective(?:\s+date)?|last\s+reviewed(?:\s+on)?|version\s+date|date\s+of\s+effect|was\s+last\s+updated(?:\s+on)?)[:\s]+(\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+20\d{2})/i,
  /(?:last\s+updated(?:\s+on)?|updated\s+on|effective(?:\s+date)?|last\s+reviewed(?:\s+on)?|version\s+date|was\s+last\s+updated(?:\s+on)?)[:\s]+((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+20\d{2})/i,
  /(?:last\s+updated(?:\s+on)?|updated\s+on|effective(?:\s+date)?|last\s+reviewed(?:\s+on)?)[:\s]+(\d{1,2}\/\d{1,2}\/20\d{2}|20\d{2}-\d{2}-\d{2})/i,
  /(?:last\s+updated(?:\s+on)?|effective(?:\s+date)?|last\s+reviewed(?:\s+on)?)[:\s]+((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+20\d{2})/i,
];

const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const AU_PHONE_RE = /\b(?:1300|1800)\s*\d{3}\s*\d{3}\b|\b13\s*\d{2}\s*\d{2}\b|\b\+?61\s*\d\s*\d{4}\s*\d{4}\b/g;

/**
 * Compute lowercase SHA-256 hex digest of a UTF-8 string.
 * @param {string} value
 * @returns {string}
 */
export function sha256Hex(value) {
  return createHash('sha256').update(String(value), 'utf8').digest('hex');
}

/**
 * Decode common named and numeric HTML entities.
 * @param {string} input
 * @returns {string}
 */
function decodeHtmlEntities(input) {
  return input
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return ' ';
      return String.fromCodePoint(code);
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return ' ';
      return String.fromCodePoint(code);
    })
    .replace(/&([a-zA-Z]+);/g, (match, name) => {
      const key = name.toLowerCase();
      return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, key) ? NAMED_ENTITIES[key] : match;
    });
}

/**
 * Extract deterministic, clean plain text from static HTML for diffing and signal detection.
 * Strips script, style, noscript, svg, template, iframe, and comment blocks.
 * @param {string} html
 * @returns {string}
 */
export function extractCleanText(html) {
  if (typeof html !== 'string' || html.length === 0) {
    return '';
  }

  let body = html;
  const bodyMatch = html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  if (bodyMatch) {
    body = bodyMatch[1];
  }

  let cleaned = body
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(NON_CONTENT_TAG_RE, ' ')
    .replace(BLOCK_TAG_RE, '\n')
    .replace(/<[^>]+>/g, ' ');

  cleaned = decodeHtmlEntities(cleaned)
    .replace(/\u2014/g, '-')
    .replace(/\r\n?/g, '\n')
    .replace(/[\t\f\v\u00a0]+/g, ' ')
    .split('\n')
    .map((line) => line.replace(/ {2,}/g, ' ').trim())
    .filter(Boolean)
    .join('\n');

  return cleaned;
}

/**
 * Canonicalize text to a single-space string for stable SHA-256 hashing across layout shifts.
 * @param {string} text
 * @returns {string}
 */
export function normalizeForHash(text) {
  return String(text || '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Count whitespace-delimited words in text.
 * @param {string} text
 * @returns {number}
 */
export function countWords(text) {
  const normalized = normalizeForHash(text);
  if (!normalized) return 0;
  return normalized.split(' ').length;
}

/**
 * Detect common WAF, CAPTCHA, or bot-challenge pages without attempting to bypass them.
 * @param {{ status?: number, html?: string, text?: string }} params
 * @returns {string | null}
 */
export function detectBlockOrChallenge({ status = 200, html = '', text = '' }) {
  if (status === 403) return 'http_403_forbidden';
  if (status === 429) return 'http_429_rate_limited';
  if (status === 503 && /cloudflare|attention required|just a moment|captcha|turnstile|ddos/i.test(html)) {
    return 'waf_or_captcha_challenge';
  }
  const combined = `${html.slice(0, 12000)}\n${text.slice(0, 4000)}`;
  if (
    /cf-browser-verification|cf-challenge|challenge-platform|__cf_chl_opt|turnstile\/v0|g-recaptcha|hcaptcha\.com\/1\/api\.js|verify you are human|checking your browser before accessing|access denied\s*-\s*akamai|edgesuite\.net/i.test(
      combined
    ) &&
    countWords(text) < 400
  ) {
    return 'waf_or_captcha_challenge';
  }
  return null;
}

/**
 * Extract a short verbatim evidence snippet around the first regex match.
 * @param {string} text
 * @param {RegExp} regex
 * @param {number} [maxLen=260]
 * @returns {string | null}
 */
export function extractEvidenceSnippet(text, regex, maxLen = 260) {
  const flat = normalizeForHash(text);
  const match = regex.exec(flat);
  if (!match || match.index === undefined) return null;

  const half = Math.max(40, Math.floor((maxLen - match[0].length) / 2));
  const start = Math.max(0, match.index - half);
  const end = Math.min(flat.length, match.index + match[0].length + half);

  let snippet = flat.slice(start, end).trim();
  if (start > 0) snippet = `...${snippet}`;
  if (end < flat.length) snippet = `${snippet}...`;
  return snippet.replace(/\u2014/g, '-');
}

/**
 * Detect a revision or effective date near the top of the policy text.
 * @param {string} text
 * @returns {string | null}
 */
export function detectPolicyDate(text) {
  const flat = normalizeForHash(text);
  for (const re of DATE_PATTERNS) {
    const match = flat.match(re);
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  return null;
}

/**
 * Extract capped unique contact emails and Australian phone numbers.
 * @param {string} text
 * @returns {{ emails: string[], phones: string[] }}
 */
function extractContacts(text) {
  const emails = [...new Set((text.match(EMAIL_RE) || []).map((e) => e.toLowerCase()))]
    .filter((e) => !/\.(png|jpg|jpeg|svg|webp|gif)$/i.test(e))
    .slice(0, 5);
  const phones = [...new Set((text.match(AU_PHONE_RE) || []).map((p) => p.replace(/\s+/g, ' ').trim()))].slice(0, 5);
  return { emails, phones };
}

/**
 * Analyze extracted plain text from a privacy policy for APP 1.7-1.9 ADM signals.
 * Pure and deterministic: no network or filesystem access.
 * @param {string} text
 * @returns {object}
 */
export function analyzePolicyText(text) {
  const normalized = normalizeForHash(text);
  const wordCount = normalized ? normalized.split(' ').length : 0;
  const contentHash = sha256Hex(normalized);
  const detectedDate = detectPolicyDate(normalized);

  /** @type {Record<string, boolean>} */
  const signals = {};
  /** @type {Record<string, string>} */
  const evidence = {};
  /** @type {string[]} */
  const matchedTerms = [];

  for (const key of SIGNAL_KEYS) {
    const pattern = SIGNAL_PATTERNS[key];
    const hit = pattern.test(normalized);
    signals[key] = hit;
    if (hit) {
      matchedTerms.push(key);
      const snippet = extractEvidenceSnippet(normalized, pattern, 240);
      if (snippet) {
        evidence[key] = snippet;
      }
    }
  }

  // Flag overseasGdprOnly strictly when GDPR/Art 22 appears without explicit AU APP 1.7-1.9 citation
  if (signals.overseasGdprOnly && signals.app17Citation) {
    signals.overseasGdprOnly = false;
    delete evidence.overseasGdprOnly;
    const idx = matchedTerms.indexOf('overseasGdprOnly');
    if (idx >= 0) matchedTerms.splice(idx, 1);
  }

  const contacts = extractContacts(normalized);
  const signalFingerprint = sha256Hex(JSON.stringify(signals));

  return {
    wordCount,
    contentHash,
    signalFingerprint,
    detectedDate,
    signals,
    matchedTerms: matchedTerms.sort(),
    evidence,
    contacts,
  };
}

/**
 * Build a stable slug id from an organisation name or URL.
 * @param {string} input
 * @returns {string}
 */
export function slugifyId(input) {
  return String(input || 'policy')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'policy';
}

/**
 * Diff two watch snapshots (previous may be null on initial baseline run).
 * @param {object | null | undefined} previousSnapshot
 * @param {object} currentSnapshot
 * @returns {object}
 */
export function diffSnapshots(previousSnapshot, currentSnapshot) {
  const prevEntries = previousSnapshot?.entries || {};
  const currEntries = currentSnapshot?.entries || {};

  const summary = {
    total: Object.keys(currEntries).length,
    unchanged: 0,
    signalChanged: 0,
    contentChanged: 0,
    newBaseline: 0,
    removed: 0,
    blockedOrFailed: 0,
    changedCount: 0,
  };

  /** @type {Array<object>} */
  const changes = [];

  for (const [id, curr] of Object.entries(currEntries)) {
    const prev = prevEntries[id] || null;

    if (curr.fetchStatus === 'blocked') {
      summary.blockedOrFailed += 1;
      changes.push({
        id,
        organisation: curr.organisation,
        sector: curr.sector || '',
        url: curr.url,
        status: 'blocked_by_host',
        httpStatus: curr.httpStatus ?? null,
        reason: curr.reason || 'blocked_by_host',
        previousHash: prev?.analysis?.contentHash || null,
        currentHash: null,
        previousWordCount: prev?.analysis?.wordCount ?? null,
        currentWordCount: null,
        wordDelta: null,
        previousDate: prev?.analysis?.detectedDate || null,
        currentDate: null,
        signals: prev?.analysis?.signals || null,
        signalDiffs: [],
        evidenceAdded: {},
      });
      continue;
    }

    if (curr.fetchStatus === 'failed') {
      summary.blockedOrFailed += 1;
      changes.push({
        id,
        organisation: curr.organisation,
        sector: curr.sector || '',
        url: curr.url,
        status: 'fetch_failed',
        httpStatus: curr.httpStatus ?? null,
        reason: curr.reason || 'fetch_failed',
        previousHash: prev?.analysis?.contentHash || null,
        currentHash: null,
        previousWordCount: prev?.analysis?.wordCount ?? null,
        currentWordCount: null,
        wordDelta: null,
        previousDate: prev?.analysis?.detectedDate || null,
        currentDate: null,
        signals: prev?.analysis?.signals || null,
        signalDiffs: [],
        evidenceAdded: {},
      });
      continue;
    }

    if (!prev || prev.fetchStatus !== 'ok' || !prev.analysis) {
      summary.newBaseline += 1;
      changes.push({
        id,
        organisation: curr.organisation,
        sector: curr.sector || '',
        url: curr.finalUrl || curr.url,
        status: 'new_baseline',
        httpStatus: curr.httpStatus ?? 200,
        reason: null,
        previousHash: null,
        currentHash: curr.analysis.contentHash,
        previousWordCount: null,
        currentWordCount: curr.analysis.wordCount,
        wordDelta: null,
        previousDate: null,
        currentDate: curr.analysis.detectedDate || null,
        signals: curr.analysis.signals,
        signalDiffs: [],
        evidenceAdded: curr.analysis.evidence || {},
      });
      continue;
    }

    const signalDiffs = [];
    /** @type {Record<string, string>} */
    const evidenceAdded = {};

    for (const key of SIGNAL_KEYS) {
      const before = Boolean(prev.analysis.signals?.[key]);
      const after = Boolean(curr.analysis.signals?.[key]);
      if (before !== after) {
        signalDiffs.push({
          signal: key,
          label: SIGNAL_LABELS[key] || key,
          before,
          after,
          direction: after ? 'added' : 'removed',
        });
        if (after && curr.analysis.evidence?.[key]) {
          evidenceAdded[key] = curr.analysis.evidence[key];
        }
      }
    }

    const hashChanged = prev.analysis.contentHash !== curr.analysis.contentHash;
    const wordDelta = curr.analysis.wordCount - prev.analysis.wordCount;

    let status = 'unchanged';
    if (signalDiffs.length > 0) {
      status = 'signal_changed';
      summary.signalChanged += 1;
      summary.changedCount += 1;
    } else if (hashChanged) {
      status = 'content_changed';
      summary.contentChanged += 1;
      summary.changedCount += 1;
    } else {
      summary.unchanged += 1;
    }

    changes.push({
      id,
      organisation: curr.organisation,
      sector: curr.sector || '',
      url: curr.finalUrl || curr.url,
      status,
      httpStatus: curr.httpStatus ?? 200,
      reason: null,
      previousHash: prev.analysis.contentHash,
      currentHash: curr.analysis.contentHash,
      previousWordCount: prev.analysis.wordCount,
      currentWordCount: curr.analysis.wordCount,
      wordDelta,
      previousDate: prev.analysis.detectedDate || null,
      currentDate: curr.analysis.detectedDate || null,
      signals: curr.analysis.signals,
      signalDiffs,
      evidenceAdded,
    });
  }

  for (const [id, prev] of Object.entries(prevEntries)) {
    if (!Object.prototype.hasOwnProperty.call(currEntries, id)) {
      summary.removed += 1;
      changes.push({
        id,
        organisation: prev.organisation,
        sector: prev.sector || '',
        url: prev.url,
        status: 'removed',
        httpStatus: null,
        reason: 'removed_from_watchlist',
        previousHash: prev?.analysis?.contentHash || null,
        currentHash: null,
        previousWordCount: prev?.analysis?.wordCount ?? null,
        currentWordCount: null,
        wordDelta: null,
        previousDate: prev?.analysis?.detectedDate || null,
        currentDate: null,
        signals: prev?.analysis?.signals || null,
        signalDiffs: [],
        evidenceAdded: {},
      });
    }
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    generatedAt: currentSnapshot.generatedAt,
    baselineGeneratedAt: previousSnapshot?.generatedAt || null,
    summary,
    changes,
  };
}

function yesNo(value) {
  if (value === null || value === undefined) return 'n/a';
  return value ? 'Yes' : 'No';
}

function escapeCell(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .replace(/\u2014/g, '-')
    .trim();
}

function statusBadge(status) {
  switch (status) {
    case 'signal_changed':
      return 'SIGNAL CHANGED';
    case 'content_changed':
      return 'CONTENT CHANGED';
    case 'new_baseline':
      return 'NEW BASELINE';
    case 'unchanged':
      return 'Unchanged';
    case 'blocked_by_host':
      return 'Blocked (host)';
    case 'fetch_failed':
      return 'Fetch failed';
    case 'removed':
      return 'Removed';
    default:
      return status;
  }
}

/**
 * Format a watch diff as clean GitHub Step Summary Markdown.
 * @param {object} diff
 * @returns {string}
 */
export function formatMarkdownSummary(diff) {
  const s = diff.summary;
  const lines = [
    '## AU ADM Policy Watch (APP 1.7-1.9)',
    '',
    `Run timestamp: \`${diff.generatedAt}\`${diff.baselineGeneratedAt ? ` | Baseline: \`${diff.baselineGeneratedAt}\`` : ' | Baseline: initial snapshot'}`,
    '',
    `**Summary:** ${s.total} watched | ${s.changedCount} changed (${s.signalChanged} signal, ${s.contentChanged} content) | ${s.newBaseline} new baseline | ${s.unchanged} unchanged | ${s.blockedOrFailed} blocked/failed${s.removed > 0 ? ` | ${s.removed} removed` : ''}`,
    '',
    '| Organisation | Status | APP 1.7-1.9 | ADM / Computer Program | Human Review | Words | Policy Date | SHA-256 |',
    '| --- | --- | --- | --- | --- | ---: | --- | --- |',
  ];

  for (const row of diff.changes) {
    const sig = row.signals;
    const admLabel = sig ? yesNo(Boolean(sig.admClause || sig.computerPrograms)) : 'n/a';
    const wordText =
      row.currentWordCount === null
        ? 'n/a'
        : row.wordDelta !== null && row.wordDelta !== 0
          ? `${row.currentWordCount} (${row.wordDelta > 0 ? '+' : ''}${row.wordDelta})`
          : String(row.currentWordCount);
    const hashShort = row.currentHash ? `\`${row.currentHash.slice(0, 12)}\`` : 'n/a';
    const orgCell = row.url ? `[${escapeCell(row.organisation)}](${row.url})` : escapeCell(row.organisation);

    lines.push(
      `| ${orgCell} | ${statusBadge(row.status)} | ${yesNo(sig?.app17Citation)} | ${admLabel} | ${yesNo(sig?.humanReviewRoute)} | ${wordText} | ${escapeCell(row.currentDate || 'Not stated')} | ${hashShort} |`
    );
  }

  const notable = diff.changes.filter(
    (row) => row.status === 'signal_changed' || row.status === 'content_changed'
  );

  if (notable.length > 0) {
    lines.push('', '### Detected Changes', '');
    for (const row of notable) {
      lines.push(`#### ${escapeCell(row.organisation)} (${statusBadge(row.status)})`);
      if (row.previousHash && row.currentHash) {
        lines.push(`- SHA-256: \`${row.previousHash.slice(0, 12)}\` -> \`${row.currentHash.slice(0, 12)}\``);
      }
      if (row.wordDelta !== null && row.wordDelta !== 0) {
        lines.push(`- Word count: ${row.previousWordCount} -> ${row.currentWordCount} (${row.wordDelta > 0 ? '+' : ''}${row.wordDelta})`);
      }
      if (row.previousDate !== row.currentDate && (row.previousDate || row.currentDate)) {
        lines.push(`- Detected date: ${row.previousDate || 'Not stated'} -> ${row.currentDate || 'Not stated'}`);
      }
      for (const sd of row.signalDiffs) {
        const verb = sd.direction === 'added' ? 'ADDED' : 'REMOVED';
        lines.push(`- Signal ${verb}: **${escapeCell(sd.label)}** (\`${sd.signal}\`)`);
        if (sd.direction === 'added' && row.evidenceAdded?.[sd.signal]) {
          lines.push(`  > ${escapeCell(row.evidenceAdded[sd.signal])}`);
        }
      }
      lines.push('');
    }
  }

  const blocked = diff.changes.filter(
    (row) => row.status === 'blocked_by_host' || row.status === 'fetch_failed'
  );
  if (blocked.length > 0) {
    lines.push('', '### Unreachable or Blocked URLs', '');
    for (const row of blocked) {
      lines.push(
        `- **${escapeCell(row.organisation)}**: ${statusBadge(row.status)} (${escapeCell(row.reason || 'unknown')}${row.httpStatus ? `, HTTP ${row.httpStatus}` : ''}). Plain HTTP GET only; no bot-challenge bypass attempted.`
      );
    }
  }

  lines.push(
    '',
    '---',
    '_Observational notice: Static HTML monitoring records text and wording signals observed via plain HTTP GET. Absence of observed wording does not establish legal non-compliance under the Privacy Act 1988 (Cth); organisations may not perform qualifying APP 1.7 decisions or may publish disclosures in PDFs, client-rendered apps, or authenticated portals._'
  );

  return lines.join('\n').replace(/\u2014/g, '-') + '\n';
}

/**
 * Fetch a single public privacy policy URL via plain HTTP GET.
 * Never attempts to solve or bypass CAPTCHAs, WAFs, or bot challenges.
 * @param {string} url
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number, userAgent?: string }} [options]
 * @returns {Promise<object>}
 */
export async function fetchPolicyHtml(url, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15000;
  const userAgent = options.userAgent || DEFAULT_USER_AGENT;

  if (typeof fetchImpl !== 'function') {
    return { ok: false, fetchStatus: 'failed', httpStatus: null, finalUrl: url, reason: 'fetch_unavailable' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'user-agent': userAgent,
        accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
        'accept-language': 'en-AU,en;q=0.9',
      },
    });

    const httpStatus = response.status;
    const finalUrl = response.url || url;
    const html = await response.text();
    const text = extractCleanText(html);

    const blockReason = detectBlockOrChallenge({ status: httpStatus, html, text });
    if (blockReason) {
      return { ok: false, fetchStatus: 'blocked', httpStatus, finalUrl, reason: blockReason };
    }

    if (httpStatus < 200 || httpStatus >= 300) {
      return { ok: false, fetchStatus: 'failed', httpStatus, finalUrl, reason: `http_${httpStatus}` };
    }

    return { ok: true, fetchStatus: 'ok', httpStatus, finalUrl, text };
  } catch (err) {
    const reason =
      err?.name === 'AbortError'
        ? `timeout_${timeoutMs}ms`
        : `fetch_error:${String(err?.cause?.code || err?.message || err).slice(0, 80)}`;
    return { ok: false, fetchStatus: 'failed', httpStatus: null, finalUrl: url, reason };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Load and validate a watchlist JSON array from disk.
 * @param {string} urlsFile
 * @returns {Promise<Array<{ id: string, organisation: string, sector: string, url: string }>>}
 */
export async function loadWatchlist(urlsFile) {
  const raw = await readFile(urlsFile, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error(`Watchlist file must contain a non-empty JSON array: ${urlsFile}`);
  }
  return parsed.map((item, index) => {
    if (!item || typeof item.url !== 'string' || !/^https?:\/\//i.test(item.url)) {
      throw new Error(`Invalid URL entry at index ${index} in ${urlsFile}`);
    }
    const organisation = typeof item.organisation === 'string' && item.organisation.trim()
      ? item.organisation.trim()
      : item.name && typeof item.name === 'string'
        ? item.name.trim()
        : new URL(item.url).hostname;
    const id = typeof item.id === 'string' && item.id.trim()
      ? slugifyId(item.id)
      : slugifyId(organisation);
    const sector = typeof item.sector === 'string' ? item.sector.trim() : '';
    return { id, organisation, sector, url: item.url.trim() };
  });
}

/**
 * Read a previous snapshot file if it exists, otherwise return null.
 * @param {string | null | undefined} baselineFile
 * @returns {Promise<object | null>}
 */
export async function readSnapshotFile(baselineFile) {
  if (!baselineFile) return null;
  try {
    const raw = await readFile(baselineFile, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.entries !== 'object') {
      throw new Error(`Invalid snapshot format in ${baselineFile}`);
    }
    return parsed;
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

/**
 * Write JSON safely to disk, creating parent directories if needed.
 * @param {string} filePath
 * @param {unknown} data
 * @returns {Promise<void>}
 */
export async function writeJsonFile(filePath, data) {
  await mkdir(path.dirname(path.resolve(filePath)), { recursive: true });
  await writeFile(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

/**
 * Execute an end-to-end watch run against a watchlist and optional baseline snapshot.
 * @param {object} options
 * @returns {Promise<{ snapshot: object, diff: object, summaryMarkdown: string, baselineWritten: boolean }>}
 */
export async function runWatch(options = {}) {
  const entriesInput = Array.isArray(options.urls)
    ? options.urls.map((item) => ({
        id: item.id ? slugifyId(item.id) : slugifyId(item.organisation || item.url),
        organisation: item.organisation || new URL(item.url).hostname,
        sector: item.sector || '',
        url: item.url,
      }))
    : await loadWatchlist(options.urlsFile);

  const baselineFile = options.baselineFile || null;
  const previousSnapshot = options.previousSnapshot !== undefined
    ? options.previousSnapshot
    : await readSnapshotFile(baselineFile);

  const concurrency = Math.max(1, Math.min(10, Number(options.concurrency) || 4));
  const timeoutMs = Number(options.timeoutMs) || 15000;
  const now = typeof options.now === 'function' ? options.now : () => new Date().toISOString();
  const generatedAt = now();

  /** @type {Array<object>} */
  const fetched = new Array(entriesInput.length);
  let cursor = 0;

  async function worker() {
    while (cursor < entriesInput.length) {
      const idx = cursor++;
      const target = entriesInput[idx];
      const result = await fetchPolicyHtml(target.url, {
        fetchImpl: options.fetchImpl,
        timeoutMs,
        userAgent: options.userAgent,
      });

      if (result.ok) {
        const analysis = analyzePolicyText(result.text);
        fetched[idx] = {
          id: target.id,
          organisation: target.organisation,
          sector: target.sector,
          url: target.url,
          finalUrl: result.finalUrl,
          fetchStatus: 'ok',
          httpStatus: result.httpStatus,
          reason: null,
          fetchedAt: generatedAt,
          analysis,
        };
      } else {
        fetched[idx] = {
          id: target.id,
          organisation: target.organisation,
          sector: target.sector,
          url: target.url,
          finalUrl: result.finalUrl,
          fetchStatus: result.fetchStatus,
          httpStatus: result.httpStatus,
          reason: result.reason,
          fetchedAt: generatedAt,
          analysis: null,
        };
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, entriesInput.length) }, () => worker()));

  /** @type {Record<string, object>} */
  const entries = {};
  for (const item of fetched) {
    entries[item.id] = item;
  }

  const snapshot = {
    schemaVersion: SCHEMA_VERSION,
    generatedAt,
    entries,
  };

  const diff = diffSnapshots(previousSnapshot, snapshot);
  const summaryMarkdown = formatMarkdownSummary(diff);

  let baselineWritten = false;
  const shouldWriteBaseline =
    Boolean(baselineFile) &&
    options.writeBaseline !== false &&
    (previousSnapshot === null || options.updateBaseline === true);

  if (shouldWriteBaseline) {
    await writeJsonFile(baselineFile, snapshot);
    baselineWritten = true;
  }

  return {
    snapshot,
    diff,
    summaryMarkdown,
    baselineWritten,
  };
}
