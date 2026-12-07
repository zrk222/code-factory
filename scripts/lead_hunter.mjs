// Lead hunter (hunter.v4): a model reads each in-scope changed file of a case, blind,
// and names the lines a fix would most likely change. Its lines are review leads, like
// sink-coverage alerts: they are scored with the registered hit rule and never reported
// as findings until a reviewer confirms them.
//
// Blinding: packets carry the file path and numbered code only, never the repository,
// advisory, CWE, fix, diff or hunk. Files are the old-side files the recall harness
// scores for the case (ecosystem scope, test paths excluded), capped at FILE_LINES lines.
import { createHash } from 'node:crypto';
import { FAMILIES, isTestPath, parseHunks, scopeExtensions } from './recall_harness.mjs';

/** Prompt and packet format version; pinned with deploy/deep-adapters/hunter/hunter.md. */
export const HUNTER_VERSION = 'hunter.v4';
/** Families a finding may name: the recall harness's CWE families. */
export const HUNTER_FAMILIES = Object.freeze([...new Set(Object.values(FAMILIES))].sort());
/** Lines per file and batch, findings per file, reason length and answers per batch. */
export const HUNTER_LIMITS = Object.freeze({ fileLines: 4000, batchLines: 6000, findings: 8, reason: 400, items: 2000 });

/** Plain words for each family, shown to verifiers and labellers instead of rule ids or lanes. */
export const FAMILY_TEXT = Object.freeze({ cmd: 'command or argument injection', sql: 'SQL injection', path: 'path traversal or unsafe file access',
  xss: 'cross-site scripting or unsafe HTML/URL output', code: 'code or template injection', deser: 'unsafe deserialization',
  tls: 'disabled or incomplete certificate checks', incl: 'unsafe file inclusion', overflow: 'integer or buffer overflow' });

const sha256 = value => createHash('sha256').update(value).digest('hex');

/** Stable id for one hunted file of one case. */
export function hunterId(caseId, path) {
  return `H${sha256(`${HUNTER_VERSION}|${caseId}|${path}`).slice(0, 16)}`;
}

/**
 * Old-side files the harness can score for a case: ecosystem scope, no test paths, at least
 * one old-side hunk line (a file added by the fix has none), sorted.
 */
export function huntedFiles(diff, ecosystem) {
  return Object.entries(parseHunks(diff, scopeExtensions(ecosystem)))
    .filter(([path, hunk]) => hunk.old.length && !isTestPath(path)).map(([path]) => path).sort();
}

/** One blinded item: numbered code of a file, cut at HUNTER_LIMITS.fileLines. */
export function hunterItem(caseId, path, text) {
  const lines = text.split('\n').slice(0, HUNTER_LIMITS.fileLines);
  const id = hunterId(caseId, path);
  const body = lines.map((line, index) => `${String(index + 1).padStart(5)} | ${line.slice(0, 240)}`);
  return { id, case: caseId, path, lines: lines.length, digest: sha256(text),
    text: [`===== ITEM ${id} | file: ${path} | ${lines.length} lines =====`, ...body, `===== END ${id} =====`] };
}

/**
 * Deterministic plain-text batches a model can page through: items in order, a new batch
 * whenever the next item would pass HUNTER_LIMITS.batchLines. The first line lists the ids.
 */
export function hunterBatches(items) {
  const batches = [];
  let current = [];
  let size = 0;
  for (const item of items) {
    if (current.length && size + item.text.length > HUNTER_LIMITS.batchLines) { batches.push(current); current = []; size = 0; }
    current.push(item);
    size += item.text.length;
  }
  if (current.length) batches.push(current);
  return batches.map(batch => {
    const body = batch.flatMap(item => item.text);
    return { ids: batch.map(item => item.id), text: `ITEMS IN THIS FILE: ${batch.map(item => item.id).join(' ')}\nTOTAL LINES: ${body.length + 2}\n${body.join('\n')}\n` };
  });
}

const knownFamily = value => HUNTER_FAMILIES.includes(value);
// `also`: absent, one family, or a list of up to 2, each known, distinct and other than `family`.
function alsoFamilies(finding) {
  if (finding.also === undefined) return [];
  const list = Array.isArray(finding.also) ? finding.also : [finding.also];
  const valid = list.length >= 1 && list.length <= 2 && list.every(knownFamily) && new Set([finding.family, ...list]).size === list.length + 1;
  return valid ? list : null;
}

const FINDING_CHECKS = Object.freeze([
  [(finding, item) => Number.isInteger(finding.line) && finding.line >= 1 && finding.line <= item.lines,
    finding => `line ${String(finding.line).slice(0, 12)} is outside the file`],
  [finding => knownFamily(finding.family), finding => `unknown family ${String(finding.family).slice(0, 20)}`],
  [finding => alsoFamilies(finding) !== null, () => 'also must name up to 2 other known families'],
  [finding => finding.reason === undefined || (typeof finding.reason === 'string' && finding.reason.length <= HUNTER_LIMITS.reason),
    () => 'reason must be a short string'],
]);

function checkedFinding(finding, item) {
  if (!finding || typeof finding !== 'object') throw new Error(`${item.id}: each finding must be an object`);
  const failed = FINDING_CHECKS.find(([valid]) => !valid(finding, item));
  if (failed) throw new Error(`${item.id}: ${failed[1](finding)}`);
  return { line: finding.line, families: [finding.family, ...alsoFamilies(finding)].sort() };
}

function checkedRow(row, byId, seen) {
  const item = byId.get(row?.id);
  if (!item) throw new Error(`answer for unknown item ${String(row?.id).slice(0, 40)}`);
  if (seen.has(row.id)) throw new Error(`duplicate answer ${row.id}`);
  const findings = row.findings ?? [];
  if (!Array.isArray(findings) || findings.length > HUNTER_LIMITS.findings) throw new Error(`${row.id}: findings must be a list of at most ${HUNTER_LIMITS.findings}`);
  return findings.map(finding => checkedFinding(finding, item));
}

/**
 * Strictly checks one batch answer against its items: every id exactly once, at most
 * HUNTER_LIMITS.findings findings each, lines inside the file, known families.
 */
export function parseHunterAnswer(value, items) {
  const byId = new Map(items.map(item => [item.id, item]));
  if (!Array.isArray(value) || value.length > HUNTER_LIMITS.items) throw new Error('hunter answer must be a bounded JSON array');
  const seen = new Map();
  for (const row of value) seen.set(row?.id, checkedRow(row, byId, seen));
  const missing = items.filter(item => !seen.has(item.id)).map(item => item.id);
  if (missing.length) throw new Error(`${missing.length} items have no answer (first ${missing[0]})`);
  return seen;
}

/** Hunter leads of one case as harness findings: rule `hunter.<family>[-<also>]`, in answer order. */
export function hunterLeads(items, answers, top = HUNTER_LIMITS.findings) {
  return items.flatMap(item => (answers.get(item.id) ?? []).slice(0, top)
    .map(finding => ({ rule: `hunter.${finding.families.join('-')}`, path: item.path, line: finding.line })));
}

/** Rule families for the harness scorer: `hunter.a-b` counts for families a and b, nothing else. */
export function hunterRules(leads) {
  return Object.fromEntries(leads.map(lead => [lead.rule, lead.rule.slice('hunter.'.length).split('-')]));
}

function placeable(hunks, deletedLines, path, lines) {
  const within = line => line >= 1 && line <= lines;
  const hunkLines = hunks[path] ? hunks[path].old : [];
  return { hunk: new Set(hunkLines.filter(within)).size, deleted: [...(deletedLines.get(path) ?? [])].filter(within).length };
}

/**
 * Chance control for one case: the probability that `count` family-matching leads, placed
 * uniformly at random over the case's old-side scored files, would land on a hunk line
 * (`hunk`) or on a line the fix deleted (`deleted`). `fileLines` maps each scored path to
 * its old-side line count. Pooled over files, like the harness's per-case alert counts.
 */
export function chanceOfHit({ hunks, editedLines, fileLines, count }) {
  let total = 0, inHunk = 0, deleted = 0;
  const deletedLines = editedLines?.deleted ?? new Map();
  for (const [path, lines] of Object.entries(fileLines)) {
    const share = placeable(hunks, deletedLines, path, lines);
    total += lines; inHunk += share.hunk; deleted += share.deleted;
  }
  const miss = share => (total ? (1 - share / total) ** count : 1);
  return { hunk: 1 - miss(inHunk), deleted: 1 - miss(deleted) };
}
