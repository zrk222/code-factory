// Lead hunter (hunter.v5): blind whole-file vulnerability leads with static anchors, chunking, and callee/caller tracing.
// Packets omit repository, advisory, CWE, fix diff, and hunk details.
import { createHash } from 'node:crypto';
import { FAMILIES, isTestPath, parseHunks, scopeExtensions } from './recall_harness.mjs';

/** Prompt and packet format version; pinned with deploy/deep-adapters/hunter/hunter.md. */
export const HUNTER_VERSION = 'hunter.v5';
/** Families a finding may name: the recall harness's CWE families. */
export const HUNTER_FAMILIES = Object.freeze([...new Set(Object.values(FAMILIES))].sort());
/** Bounds for files, adaptive chunks, line length, batches, findings per file, reason and answers. */
export const HUNTER_LIMITS = Object.freeze({
  fileLines: 8000, chunkLines: 600, chunkOverlap: 40, chunkThreshold: 900,
  lineChars: 1200, batchLines: 6000, findings: 8, reason: 400, items: 2000,
});

/** Plain words for each family, shown to verifiers and labellers instead of rule ids or lanes. */
export const FAMILY_TEXT = Object.freeze({ cmd: 'command or argument injection', sql: 'SQL injection', path: 'path traversal or unsafe file access',
  xss: 'cross-site scripting or unsafe HTML/URL output', code: 'code or template injection', deser: 'unsafe deserialization',
  tls: 'disabled or incomplete certificate checks', incl: 'unsafe file inclusion', overflow: 'integer or buffer overflow' });

const sha256 = value => createHash('sha256').update(value).digest('hex');

const TEMPLATE_EXT_RE = /\.(?:html|htm|xhtml|svg|xml|xsl|xslt|vue|svelte|astro|mdx|twig|tpl|tmpl|gohtml|gotmpl|jinja2?|j2|njk|erb|haml|slim|jspx?|jspf|tag|vm|ftlh?|mustache|hbs|handlebars|ejs|pug|jade|cshtml|razor|aspx|ascx|master|liquid|latte|phtml|eex|heex|gsp)$/i;

const STATIC_ANCHOR_RULES = Object.freeze([
  ['xss', /(\|\s*(?:safe|raw)\b|\{\{\{|<%-|v-html\b|dangerouslySetInnerHTML|\{@html\b|template\.HTML\b|th:utext\b|<\?=|innerHTML\b|outerHTML\b|document\.write\s*\(|mark_safe\s*\()/i],
  ['code', /(\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|render_template_string\s*\(|\bTemplate\s*\(|\bvm\.runIn|ScriptEngine|SpelExpressionParser|Ognl\.|MVEL\.|create_function\s*\()/i],
  ['deser', /(\bpickle\.loads?\s*\(|\byaml\.(?:unsafe_)?load\s*\(|\bunserialize\s*\(|ObjectInputStream|Marshal\.load|BinaryFormatter|torch\.load\s*\(|joblib\.load\s*\(|readObject\s*\(|IonReader)/i],
  ['cmd', /(\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|exec\.Command\s*\(|Runtime\.getRuntime\(\)\.exec)/i],
  ['path', /(\bos\.path\.join\s*\(|filepath\.Join\s*\(|path\.join\s*\(|send_file\s*\(|send_from_directory\s*\(|\bextractall\s*\(|ZipInputStream|file_get_contents\s*\(|readFile(?:Sync)?\s*\()/i],
  ['sql', /(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+|\$\{|\{\s*\w|%s|%v|\.\s*\$)/i],
  ['incl', /(\b(?:include|require)(?:_once)?\s*\(|\bimportlib\.import_module\s*\(|__import__\s*\()/i],
  ['tls', /(InsecureSkipVerify|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|VERIFY_NONE|SSL_VERIFYPEER)/i],
]);

const BOUNDARY_DEF_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:public|private|protected|static|async|override|\s)*(?:def|function|func|fn|class|interface|struct|impl)\s+[A-Za-z_]/;
const ENCLOSING_DEF_RE = /(?:^|\s)(?:async\s+)?(?:def|function|func|fn|public|private|protected|static|export)\s+(?:async\s+)?(?:function\s+)?(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*\(/;

/** Stable id for one hunted file (or chunk) of one case. */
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

function matchStaticAnchor(raw) {
  if (!raw || raw.length > 4000) return null;
  const hit = STATIC_ANCHOR_RULES.find(([, regex]) => regex.test(raw));
  return hit ? hit[0] : null;
}

/** Extract blinded high-signal static sink/template anchors for hybrid hunting. */
export function extractStaticAnchors(path, text, { startLine = 1, endLine = Infinity, extraLeads = [], maxAnchors = 10 } = {}) {
  const lines = String(text).split('\n');
  const limitEnd = Math.min(lines.length, endLine);
  const byLine = new Map();
  for (const lead of extraLeads) {
    if (lead.line >= startLine && lead.line <= limitEnd && knownFamily(lead.family)) byLine.set(lead.line, { line: lead.line, family: lead.family, source: 'sink' });
  }
  for (let lineNo = startLine; lineNo <= limitEnd && byLine.size < maxAnchors * 2; lineNo += 1) {
    if (byLine.has(lineNo)) continue;
    const family = matchStaticAnchor(lines[lineNo - 1]);
    if (family) byLine.set(lineNo, { line: lineNo, family, source: 'static' });
  }
  return [...byLine.values()].sort((a, b) => (a.source === 'sink' ? 0 : 1) - (b.source === 'sink' ? 0 : 1) || a.line - b.line)
    .slice(0, maxAnchors).sort((a, b) => a.line - b.line);
}

/** Extract top file header/import lines for chunks or verification windows that start past line 1. */
export function extractHeaderLines(text, maxLines = 25) {
  const lines = String(text).split('\n').slice(0, maxLines);
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (/^(?:import|from|require|use|using|package|include|#include|const|let|var|namespace|module|def\b|class\b|@)/.test(trimmed) || i < 8) {
      out.push(`   ${String(i + 1).padStart(5)} | ${lines[i].slice(0, HUNTER_LIMITS.lineChars)}`);
    }
  }
  return out;
}

/** Walk backward from a target line to find the enclosing function or method name. */
export function findEnclosingSymbol(text, targetLine) {
  const lines = String(text).split('\n');
  const start = Math.min(lines.length, Math.max(1, targetLine)) - 1;
  const skip = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'constructor']);
  for (let i = start; i >= Math.max(0, start - 120); i -= 1) {
    const match = lines[i].match(ENCLOSING_DEF_RE);
    if (match && !skip.has(match[1].toLowerCase())) return match[1];
  }
  return null;
}

/** Find 1-hop caller snippets for `symbol` across sibling old-side files in the same case. */
export function findSiblingCallers(fileMap, targetPath, symbol, { maxCallers = 3, radius = 10 } = {}) {
  if (!symbol || symbol.length < 3) return [];
  const pattern = new RegExp(`\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`);
  const hits = [];
  for (const [path, text] of fileMap.entries()) {
    if (path === targetPath || isTestPath(path)) continue;
    const lines = String(text).split('\n');
    const idx = lines.findIndex(line => pattern.test(line));
    if (idx < 0) continue;
    const low = Math.max(1, idx + 1 - radius), high = Math.min(lines.length, idx + 1 + radius);
    const out = [];
    for (let n = low; n <= high; n += 1) {
      out.push(`${n === idx + 1 ? '>>' : '  '} ${String(n).padStart(5)} | ${lines[n - 1].slice(0, 240)}`);
    }
    hits.push({ path, line: idx + 1, context: out.join('\n') });
    if (hits.length >= maxCallers) break;
  }
  return hits;
}

/** Find up to `limit` callee definitions invoked on `lineNo` outside its +/-80 window or in sibling files. */
export function findSiblingCallees(fileMap, currentPath, text, lineNo, limit = 3) {
  const row = String(text ?? '').split('\n')[lineNo - 1] ?? '';
  const skip = new Set(['if', 'for', 'while', 'switch', 'return', 'catch', 'new', 'typeof', 'sizeof', 'function', 'def', 'func', 'print', 'len', 'str', 'int', 'bool', 'open', 'join', 'format', 'append', 'push', 'map', 'filter', 'slice', 'split', 'trim', 'toString', 'require', 'import', 'super', 'this']);
  const names = [...new Set([...row.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(/g)].map(m => m[1]))].filter(n => !skip.has(n));
  const hits = [];
  for (const sym of names) {
    const defRe = new RegExp(`^(?:\\s*(?:export|public|private|protected|static|async|override|inline|fn)\\b\\s*)*(?:(?:def|function|func|fn)\\s+${sym}\\b|(?:const|let|var)\\s+${sym}\\s*=\\s*(?:async\\s*)?(?:\\([^)]*\\)|[A-Za-z_][A-Za-z0-9_]*)\\s*=>|(?:[A-Za-z_][\\w<>\\[\\], ]+\\s+)?${sym}\\s*\\()`);
    for (const [path, raw] of fileMap.entries()) {
      if (isTestPath(path)) continue;
      const lines = String(raw).split('\n');
      const idx = lines.findIndex((l, i) => !(path === currentPath && Math.abs(i + 1 - lineNo) <= 80) && defRe.test(l) && !/[;]$/.test(l.trim()));
      if (idx >= 0) { hits.push({ path, line: idx + 1, symbol: sym, snippet: lines.slice(idx, idx + 6).map((l, k) => `${String(idx + 1 + k).padStart(5)} | ${l.slice(0, 240)}`).join('\n') }); break; }
    }
    if (hits.length >= limit) break;
  }
  return hits;
}

function formatLineSlice(lines, startLine, endLine) {
  const out = [];
  for (let n = startLine; n <= endLine; n += 1) {
    out.push(`${String(n).padStart(5)} | ${lines[n - 1].slice(0, HUNTER_LIMITS.lineChars)}`);
  }
  return out;
}

/** One blinded item: numbered code of a file (or chunk), with optional static anchor header. */
export function hunterItem(caseId, path, text, options = {}) {
  const allLines = String(text).split('\n');
  const cappedCount = Math.min(allLines.length, HUNTER_LIMITS.fileLines);
  const startLine = Math.max(1, options.startLine ?? 1);
  const endLine = Math.min(cappedCount, options.endLine ?? cappedCount);
  const chunkKey = options.chunkIndex ? `${path}#chunk:${options.chunkIndex}` : path;
  const id = hunterId(caseId, chunkKey);
  const anchors = options.includeAnchors ? extractStaticAnchors(path, text, { startLine, endLine, extraLeads: options.extraLeads ?? [] }) : [];
  const rangeNote = options.chunkCount > 1 ? ` | lines ${startLine}-${endLine} of ${cappedCount} (chunk ${options.chunkIndex}/${options.chunkCount})` : ` | ${cappedCount} lines`;
  const header = [`===== ITEM ${id} | file: ${path}${rangeNote} =====`];
  if (anchors.length) {
    header.push(`ANCHORS (unverified static leads — inspect, trace, or refute): ${anchors.map(a => `L${a.line}:${a.family}`).join(', ')}`);
  }
  if (startLine > 1) {
    const fileHead = extractHeaderLines(text, 20);
    if (fileHead.length) header.push('--- FILE HEADER (imports/declarations) ---', ...fileHead, `--- CHUNK LINES ${startLine}-${endLine} ---`);
  }
  const body = formatLineSlice(allLines, startLine, endLine);
  return {
    id, case: caseId, path, lines: cappedCount, start_line: startLine, end_line: endLine,
    ...(options.chunkCount > 1 ? { chunk: options.chunkIndex, chunks: options.chunkCount } : {}),
    digest: sha256(text), text: [...header, ...body, `===== END ${id} =====`],
  };
}

function chooseSplitLine(lines, targetEnd, minEnd, maxEnd) {
  for (let n = Math.min(targetEnd, maxEnd); n >= minEnd; n -= 1) {
    if (BOUNDARY_DEF_RE.test(lines[n - 1])) return n - 1;
  }
  for (let n = Math.min(targetEnd, maxEnd); n >= minEnd; n -= 1) {
    if (!lines[n - 1].trim()) return n;
  }
  return Math.min(targetEnd, maxEnd);
}

/** Split oversized files (> chunkThreshold lines) into overlapping function-aligned chunks. */
export function hunterItemsForFile(caseId, path, text, options = {}) {
  const lines = String(text).split('\n').slice(0, HUNTER_LIMITS.fileLines);
  if (lines.length <= HUNTER_LIMITS.chunkThreshold) {
    return [hunterItem(caseId, path, text, options)];
  }
  const ranges = [];
  let start = 1;
  while (start <= lines.length) {
    const rawEnd = Math.min(lines.length, start + HUNTER_LIMITS.chunkLines - 1);
    const end = rawEnd < lines.length ? chooseSplitLine(lines, rawEnd, start + Math.floor(HUNTER_LIMITS.chunkLines * 0.6), lines.length) : lines.length;
    ranges.push([start, Math.max(start, end)]);
    if (end >= lines.length) break;
    start = Math.max(start + 1, end - HUNTER_LIMITS.chunkOverlap + 1);
  }
  return ranges.map(([startLine, endLine], index) => hunterItem(caseId, path, text, {
    ...options, startLine, endLine, chunkIndex: index + 1, chunkCount: ranges.length,
  }));
}

/** Deterministic plain-text batches bounded by HUNTER_LIMITS.batchLines; first line lists ids. */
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
  [(finding, item) => Number.isInteger(finding.line) && finding.line >= (item.start_line ?? 1) && finding.line <= (item.end_line ?? item.lines),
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
  const out = { line: finding.line, families: [finding.family, ...alsoFamilies(finding)].sort() };
  if (typeof finding.reason === 'string' && finding.reason.trim()) out.reason = finding.reason.trim();
  return out;
}

function checkedRow(row, byId, seen) {
  const item = byId.get(row?.id);
  if (!item) throw new Error(`answer for unknown item ${String(row?.id).slice(0, 40)}`);
  if (seen.has(row.id)) throw new Error(`duplicate answer ${row.id}`);
  const findings = row.findings ?? [];
  if (!Array.isArray(findings) || findings.length > HUNTER_LIMITS.findings) throw new Error(`${row.id}: findings must be a list of at most ${HUNTER_LIMITS.findings}`);
  return findings.map(finding => checkedFinding(finding, item));
}

/** Strictly checks one batch answer against its items (bounds, lines, families). */
export function parseHunterAnswer(value, items) {
  const byId = new Map(items.map(item => [item.id, item]));
  if (!Array.isArray(value) || value.length > HUNTER_LIMITS.items) throw new Error('hunter answer must be a bounded JSON array');
  const seen = new Map();
  for (const row of value) seen.set(row?.id, checkedRow(row, byId, seen));
  const missing = items.filter(item => !seen.has(item.id)).map(item => item.id);
  if (missing.length) throw new Error(`${missing.length} items have no answer (first ${missing[0]})`);
  return seen;
}

const DESER_OP_RE = /\b(?:pickle|yaml|unserialize|Marshal|ObjectInputStream|BinaryFormatter|readObject|IonReader|torch\.load|joblib\.load|xml\.etree|lxml|PHPExcel|deserialize)\b/i;
const TEMPLATE_OP_RE = /\b(?:render_template_string|Template|twig|jinja|mustache|handlebars|ejs|pug|Velocity|Freemarker|MVEL|OGNL|SpEL|eval|Function|innerHTML|dangerouslySetInnerHTML)\b|\{\{|\{\%|<\?=/i;
const INCLUDE_OP_RE = /\b(?:include|require|include_once|require_once|importlib|__import__|load_module|dlopen)\b/i;
const SHELL_OP_RE = /\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec|passthru|proc_open|subprocess|Runtime\.getRuntime|exec\.Command)\b/i;

const CO_FAMILY_RULES = Object.freeze([
  [['deser', 'overflow'], text => DESER_OP_RE.test(text), ['deser', 'code']],
  [['code', 'xss'], (text, path) => TEMPLATE_EXT_RE.test(path) || TEMPLATE_OP_RE.test(text), ['code', 'xss']],
  [['incl', 'path'], text => INCLUDE_OP_RE.test(text), ['incl', 'path', 'code']],
  [['path'], text => SHELL_OP_RE.test(text), ['cmd']],
]);

/**
 * Deterministic, out-of-sample-safe family normalization based on the flagged source line
 * and file type (zero extra lines emitted, zero chance-density inflation).
 */
export function normalizeFindingFamilies(families, lineText = '', path = '') {
  const set = new Set(families.filter(knownFamily));
  const text = String(lineText ?? '');
  for (const [triggers, matches, extras] of CO_FAMILY_RULES) {
    if (triggers.some(f => set.has(f)) && matches(text, path)) {
      for (const extra of extras) set.add(extra);
    }
  }
  return [...set].sort();
}

function lineAt(readLine, path, lineNo) {
  if (!readLine) return '';
  try { return readLine(path, lineNo) ?? ''; }
  catch { return ''; }
}

function mergeLeadEntry(entries, line, fams, reason) {
  const existing = entries.get(line);
  if (!existing) {
    entries.set(line, { line, families: [...fams], ...(reason ? { reason } : {}) });
    return;
  }
  existing.families = [...new Set([...existing.families, ...fams])].sort();
  if (!existing.reason && reason) existing.reason = reason;
}

/** Hunter leads of one case as harness findings, deduplicated and capped at `top` per file. */
export function hunterLeads(items, answers, top = HUNTER_LIMITS.findings, { normalize = false, readLine = null } = {}) {
  const byPath = new Map();
  for (const item of items) {
    const entries = byPath.get(item.path) ?? new Map();
    byPath.set(item.path, entries);
    for (const finding of answers.get(item.id) ?? []) {
      const fams = normalize ? normalizeFindingFamilies(finding.families, lineAt(readLine, item.path, finding.line), item.path) : finding.families;
      mergeLeadEntry(entries, finding.line, fams, finding.reason);
    }
  }
  return [...byPath.entries()].flatMap(([path, entries]) => [...entries.values()].slice(0, top)
    .map(entry => ({ rule: `hunter.${entry.families.join('-')}`, path, line: entry.line, ...(entry.reason ? { reason: entry.reason } : {}) })));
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
