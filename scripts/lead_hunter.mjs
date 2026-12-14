// Lead hunter (hunter.v5): blind whole-file vulnerability leads with static anchors, chunking, and callee/caller tracing.
// Packets omit repository, advisory, CWE, fix diff, and hunk details.
import { createHash } from 'node:crypto';
import { FAMILIES, isTestPath, parseHunks, scopeExtensions } from './recall_harness.mjs';
import { snippet } from './lead_router.mjs';

/** Prompt and packet format version; pinned with deploy/deep-adapters/hunter/hunter.md. */
export const HUNTER_VERSION = 'hunter.v5';
/** Families a finding may name: the recall harness's CWE families. */
export const HUNTER_FAMILIES = Object.freeze([...new Set(Object.values(FAMILIES))].sort());
/** Bounds for files, adaptive chunks, line length, batches, findings per file, reason and answers. */
export const HUNTER_LIMITS = Object.freeze({
  fileLines: 8000, chunkLines: 600, chunkOverlap: 40, chunkThreshold: 900,
  lineChars: 1200, batchLines: 6000, findings: 8, reason: 400, items: 2000, calleeLines: 30,
});

/** Plain words for each family, shown to verifiers and labellers instead of rule ids or lanes. */
export const FAMILY_TEXT = Object.freeze({ cmd: 'command or argument injection', sql: 'SQL injection', path: 'path traversal or unsafe file access',
  xss: 'cross-site scripting or unsafe HTML/URL output', code: 'code or template injection', deser: 'unsafe deserialization',
  tls: 'disabled or incomplete certificate checks', incl: 'unsafe file inclusion', overflow: 'integer or buffer overflow' });

const sha256 = value => createHash('sha256').update(value).digest('hex');

const TEMPLATE_EXT_RE = /\.(?:html|htm|xhtml|svg|xml|xsl|xslt|vue|svelte|astro|mdx|twig|tpl|tmpl|gohtml|gotmpl|jinja2?|j2|njk|erb|haml|slim|jspx?|jspf|tag|vm|ftlh?|mustache|hbs|handlebars|ejs|pug|jade|cshtml|razor|aspx|ascx|master|liquid|latte|phtml|eex|heex|gsp)$/i;

const STATIC_ANCHOR_RULES = Object.freeze([
  ['xss', /(\|\s*(?:safe|raw|safeHTML)\b|\{\{\{|<%-|<%==|v-html\b|dangerouslySetInnerHTML|\{@html\b|template\.HTML\b|th:utext\b|<\?=|innerHTML\b|outerHTML\b|document\.write(?:ln)?\s*\(|mark_safe\s*\(|insertAdjacentHTML\s*\(|\bsrcdoc\b|bypassSecurityTrust\w*\s*\(|\btrustAsHtml\s*\(|Html\.Raw\s*\(|\bHtmlString\s*\(|\bhtml_safe\b|\{%-?\s*autoescape\s+(?:false|off)\b|\bnofilter\b|\.html\s*\(\s*["'`]\s*<|\$\(\s*["'`]\s*<[a-z][^"'`]*["'`]\s*\+)/i],
  ['code', /(\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|render_template_string\s*\(|\bTemplate\s*\(|\bvm\.runIn|ScriptEngine|SpelExpressionParser|Ognl\.|MVEL\.|create_function\s*\(|GroovyShell|createValueExpression|JexlEngine|Velocity\.evaluate|\$where\b|set(?:Timeout|Interval)\s*\(\s*["'`]|\b(?:instance|class)_eval\b)/i],
  ['deser', /(\bpickle\.loads?\s*\(|\byaml\.(?:unsafe_)?load\s*\(|\bunserialize\s*\(|ObjectInputStream|Marshal\.load|BinaryFormatter|torch\.load\s*\(|joblib\.load\s*\(|readObject\s*\(|IonReader|XMLDecoder|\.fromXML\s*\(|(?:enable|activate)DefaultTyping|jsonpickle\.decode|\b(?:dill|cloudpickle)\.loads?\s*\(|\bshelve\.open\s*\(|HessianInput|new\s+Yaml\s*\()/i],
  ['cmd', /(\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|exec\.Command\s*\(|Runtime\.getRuntime\(\)\.exec|\bpopen\s*\(|ProcessBuilder\s*\(|\bexecFile(?:Sync)?\s*\(|shell\s*=\s*True|Open3\.|IO\.popen|%x\{|\bsystem\s*\()/i],
  ['path', /(\bos\.path\.join\s*\(|filepath\.Join\s*\(|path\.join\s*\(|send_file\s*\(|send_from_directory\s*\(|\bextractall\s*\(|ZipInputStream|file_get_contents\s*\(|readFile(?:Sync)?\s*\(|sendFile\s*\(|res\.download\s*\(|create(?:Read|Write)Stream\s*\(|http\.ServeFile\s*\(|\bos\.(?:Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll)\s*\(|ioutil\.(?:ReadFile|WriteFile)\s*\(|new\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|Files\.(?:newInputStream|newOutputStream|newBufferedReader|readAllBytes|readString|write|copy|delete|move)\s*\(|Paths\.get\s*\(|\bfopen\s*\(|\bunlink\s*\(|move_uploaded_file\s*\(|shutil\.(?:copy\w*|move|rmtree)\s*\(|tarfile\.open\s*\()/i],
  ['sql', /((?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+|\$\{|\{\s*\w|%s|%v|\.\s*\$)|\b(?:where|orderBy|having|select)Raw\s*\(|DB::raw\s*\(|Sequelize\.literal\s*\(|\.(?:query|execute|raw)\s*\(\s*f["']|createNativeQuery\s*\(|\.extra\s*\(\s*where)/i],
  ['incl', /(\b(?:include|require)(?:_once)?\s*\(|\bimportlib\.import_module\s*\(|__import__\s*\()/i],
  ['tls', /(InsecureSkipVerify|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|VERIFY_NONE|SSL_VERIFYPEER|CURLOPT_SSL_VERIFYHOST\s*,\s*(?:0|false)|_create_unverified_context|ALLOW_ALL_HOSTNAME_VERIFIER|NODE_TLS_REJECT_UNAUTHORIZED|setHostnameVerifier\s*\(|TrustAll)/i],
]);

const BOUNDARY_DEF_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:public|private|protected|static|async|override|\s)*(?:def|function|func|fn|class|interface|struct|impl)\s+[A-Za-z_]/;
const ENCLOSING_DEF_RE = /(?:^|\s)(?:async\s+)?(?:def|function|func|fn|public|private|protected|static|export)\s+(?:async\s+)?(?:function\s+)?(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*\(/;

/** Stable id for one hunted file (or chunk) of one case. */
export function hunterId(caseId, path) {
  return `H${sha256(`${HUNTER_VERSION}|${caseId}|${path}`).slice(0, 16)}`;
}

/** Old-side files the harness can score: ecosystem scope, not tests, with an old-side hunk line (added files have none), sorted. */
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
  const lines = String(text).split('\n'), limitEnd = Math.min(lines.length, endLine), inRange = line => line >= startLine && line <= limitEnd;
  const byLine = new Map(extraLeads.filter(lead => inRange(lead.line) && knownFamily(lead.family))
    .map(lead => [lead.line, { line: lead.line, family: lead.family, source: 'sink' }]));
  const chosen = new Map([...byLine.values()].sort((a, b) => a.line - b.line).slice(0, maxAnchors).map(anchor => [anchor.line, anchor]));
  const statics = Array.from({ length: Math.max(0, limitEnd - startLine + 1) }, (_, i) => startLine + i).filter(line => !byLine.has(line))
    .map(line => ({ line, family: matchStaticAnchor(lines[line - 1]), source: 'static' })).filter(anchor => anchor.family);
  return takeRarestFirst([...Map.groupBy(statics, anchor => anchor.family).values()], chosen, maxAnchors);
}

// Rarest family first, one line each in turn, so a repeated family cannot crowd out a rarer one.
function takeRarestFirst(groups, chosen, maxAnchors) {
  const queues = groups.sort((a, b) => a.length - b.length || (a[0].family < b[0].family ? -1 : 1));
  for (let round = 0; chosen.size < maxAnchors && queues.some(queue => queue.length > round); round += 1) {
    for (const queue of queues) if (chosen.size < maxAnchors && queue[round]) chosen.set(queue[round].line, queue[round]);
  }
  return [...chosen.values()].sort((a, b) => a.line - b.line);
}

/** Extract top file header/import lines for chunks or verification windows that start past line 1. */
export function extractHeaderLines(text, maxLines = 25) {
  const header = /^(?:import|from|require|use|using|package|include|#include|const|let|var|namespace|module|def\b|class\b|@)/;
  return String(text).split('\n').slice(0, maxLines).flatMap((line, i) => (line.trim() && (i < 8 || header.test(line.trim()))
    ? [`   ${String(i + 1).padStart(5)} | ${line.slice(0, HUNTER_LIMITS.lineChars)}`] : []));
}

// Also `def name` without parentheses, typed methods, class methods and arrow-function constants.
const DEFINITION_RES = Object.freeze([ENCLOSING_DEF_RE,
  /^\s*(?:def|defp|fun)\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]{1,63})\b/,
  /^\s*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|override|virtual|async|open|suspend|inline|unsafe|extern|partial|sealed)\s+)*([A-Za-z_][\w<>[\],.?]*)\s+([A-Za-z_][A-Za-z0-9_]{1,63})\s*\([^;=]*$/,
  /^\s*(?:(?:public|private|protected|static|async|override|readonly)\s+)*([A-Za-z_$][\w$]{1,63})\s*\([^)]*\)\s*(?::\s*[^={;]+)?\{\s*$/,
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]{1,63})\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/]);
// Statement keywords that look like `name(...)` but define nothing.
const NOT_DEFINED = new Set(`if for foreach while switch catch return new constructor else elif do try with throw await yield case echo
  print typeof sizeof function using lock goto raise assert defer go func def fn when synchronized unless until rescue del import
  from require include puts println printf not and or in is lambda instanceof`.split(/\s+/));

/** The function or method a source line defines, or null for calls, control flow and statements. */
export function definedSymbol(line) {
  const text = String(line ?? ''), matches = text.length > 400 ? [] : DEFINITION_RES.map(pattern => text.match(pattern));
  // A typed method's first token is its return type, so control flow there is not a definition.
  const match = matches.find((m, index) => m && !(index === 2 && NOT_DEFINED.has(m[1].toLowerCase())) && !NOT_DEFINED.has(m.at(-1).toLowerCase()));
  return match ? match.at(-1) : null;
}

/** Walk backward from a target line to find the enclosing function or method name. */
export function findEnclosingSymbol(text, targetLine) {
  const lines = String(text).split('\n');
  const start = Math.min(lines.length, Math.max(1, targetLine)) - 1;
  for (let i = start; i >= Math.max(0, start - 120); i -= 1) if (definedSymbol(lines[i])) return definedSymbol(lines[i]);
  return null;
}

/** 1-hop caller snippets for `symbol` in sibling files, and with `self` ({ low, high }) in the target file outside those lines. */
export function findSiblingCallers(fileMap, targetPath, symbol, { maxCallers = 3, radius = 10, self = null } = {}) {
  if (!symbol || symbol.length < 3) return [];
  const pattern = new RegExp(`\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`);
  const hits = [];
  const ordered = [...fileMap.entries()].sort(([a], [b]) => Number(b === targetPath) - Number(a === targetPath));
  for (const [path, text] of ordered) {
    if ((path === targetPath && !self) || isTestPath(path)) continue;
    const outside = index => path !== targetPath || index + 1 < self.low || index + 1 > self.high;
    const lines = String(text).split('\n');
    const idx = lines.findIndex((line, index) => outside(index) && pattern.test(line) && definedSymbol(line) !== symbol);
    if (idx >= 0) hits.push({ path, line: idx + 1, context: snippet(text, idx + 1, { before: radius, after: radius }) });
    if (hits.length >= maxCallers) break;
  }
  return hits;
}

const CALL_SKIP = new Set(['if', 'for', 'while', 'switch', 'return', 'catch', 'new', 'typeof', 'sizeof', 'function', 'def', 'func', 'print', 'len', 'str', 'int', 'bool', 'open', 'join', 'format', 'append', 'push', 'map', 'filter', 'slice', 'split', 'trim', 'toString', 'require', 'import', 'super', 'this']);
/** Distinct names called on one source row, control-flow and generic names skipped: the names a callee is looked up by. */
export function calledNames(row) { return [...new Set([...String(row).matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(/g)].map(m => m[1]))].filter(n => !CALL_SKIP.has(n)); }
export function calleeSnippet(lines, idx) { return lines.slice(idx, idx + HUNTER_LIMITS.calleeLines).map((l, k) => `${String(idx + 1 + k).padStart(5)} | ${l.slice(0, 240)}`).join('\n'); }
/** First definition of `sym` in a non-test file of `fileMap`, outside the +/-80 window around `lineNo` of `currentPath` (undefined if none). */
function definitionIn(fileMap, currentPath, lineNo, sym) {
  const defRe = new RegExp(`^(?:\\s*(?:export|public|private|protected|static|async|override|inline|fn)\\b\\s*)*(?:(?:def|function|func|fn)\\s+${sym}\\b|(?:const|let|var)\\s+${sym}\\s*=\\s*(?:async\\s*)?(?:\\([^)]*\\)|[A-Za-z_][A-Za-z0-9_]*)\\s*=>|(?:[A-Za-z_][\\w<>\\[\\], ]+\\s+)?${sym}\\s*\\()`);
  for (const [path, raw] of fileMap.entries()) {
    const lines = isTestPath(path) ? [] : String(raw).split('\n');
    const idx = lines.findIndex((l, i) => !(path === currentPath && Math.abs(i + 1 - lineNo) <= 80) && defRe.test(l) && !/[;]$/.test(l.trim()));
    if (idx >= 0) return { path, line: idx + 1, symbol: sym, snippet: calleeSnippet(lines, idx) };
  }
}
/** Up to `limit` callee definitions invoked on `lineNo`: outside its +/-80 window or in sibling files, then from `repo` (hunt-index callees). */
export function findSiblingCallees(fileMap, currentPath, text, lineNo, limit = 3, repo = null) {
  const names = calledNames(String(text ?? '').split('\n')[lineNo - 1] ?? ''), hits = [];
  for (const hit of names.map(sym => definitionIn(fileMap, currentPath, lineNo, sym)).filter(Boolean)) if (hits.length < limit) hits.push(hit);
  for (const sym of names) if (repo && hits.length < limit && Object.hasOwn(repo, sym) && !hits.some(hit => hit.symbol === sym)) hits.push({ ...repo[sym], symbol: sym });
  return hits;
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
  if (anchors.length) header.push(`ANCHORS (unverified static leads — inspect, trace, or refute): ${anchors.map(a => `L${a.line}:${a.family}`).join(', ')}`);
  if (startLine > 1) {
    const fileHead = extractHeaderLines(text, 20);
    if (fileHead.length) header.push('--- FILE HEADER (imports/declarations) ---', ...fileHead, `--- CHUNK LINES ${startLine}-${endLine} ---`);
  }
  const body = allLines.slice(startLine - 1, endLine).map((line, i) => `${String(startLine + i).padStart(5)} | ${line.slice(0, HUNTER_LIMITS.lineChars)}`);
  return {
    id, case: caseId, path, lines: cappedCount, start_line: startLine, end_line: endLine,
    ...(options.chunkCount > 1 ? { chunk: options.chunkIndex, chunks: options.chunkCount } : {}),
    digest: sha256(text), text: [...header, ...body, `===== END ${id} =====`],
  };
}

function chooseSplitLine(lines, targetEnd, minEnd, maxEnd) {
  for (let n = Math.min(targetEnd, maxEnd); n >= minEnd; n -= 1) if (BOUNDARY_DEF_RE.test(lines[n - 1])) return n - 1;
  for (let n = Math.min(targetEnd, maxEnd); n >= minEnd; n -= 1) if (!lines[n - 1].trim()) return n;
  return Math.min(targetEnd, maxEnd);
}

/** Split oversized files (> chunkThreshold lines) into overlapping function-aligned chunks. */
export function hunterItemsForFile(caseId, path, text, options = {}) {
  const lines = String(text).split('\n').slice(0, HUNTER_LIMITS.fileLines);
  if (lines.length <= HUNTER_LIMITS.chunkThreshold) return [hunterItem(caseId, path, text, options)];
  const ranges = [];
  let start = 1;
  while (start <= lines.length) {
    const rawEnd = Math.min(lines.length, start + HUNTER_LIMITS.chunkLines - 1);
    const end = rawEnd < lines.length ? chooseSplitLine(lines, rawEnd, start + Math.floor(HUNTER_LIMITS.chunkLines * 0.6), lines.length) : lines.length;
    ranges.push([start, Math.max(start, end)]);
    if (end >= lines.length) break;
    start = Math.max(start + 1, end - HUNTER_LIMITS.chunkOverlap + 1);
  }
  return ranges.map(([startLine, endLine], index) => hunterItem(caseId, path, text,
    { ...options, startLine, endLine, chunkIndex: index + 1, chunkCount: ranges.length }));
}

/** Deterministic plain-text batches bounded by HUNTER_LIMITS.batchLines; first line lists ids. */
export function hunterBatches(items) {
  const batches = [];
  let current = [], size = 0;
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

/** Family normalization from the flagged line and file type alone: no extra lines, so no chance-density inflation. */
export function normalizeFindingFamilies(families, lineText = '', path = '') {
  const set = new Set(families.filter(knownFamily));
  const text = String(lineText ?? '');
  for (const [triggers, matches, extras] of CO_FAMILY_RULES) if (triggers.some(f => set.has(f)) && matches(text, path)) extras.forEach(extra => set.add(extra));
  return [...set].sort();
}

function lineAt(readLine, path, lineNo) {
  try { return readLine?.(path, lineNo) ?? ''; } catch { return ''; }
}

// Findings on one line merge: the first reason, every family (a new line keeps its own order).
function mergeLeadEntry(entries, line, fams, reason) {
  const known = entries.get(line), kept = known?.reason || reason;
  const families = known ? [...new Set([...known.families, ...fams])].sort() : [...fams];
  entries.set(line, { line, families, ...(kept ? { reason: kept } : {}) });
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
