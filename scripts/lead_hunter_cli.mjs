#!/usr/bin/env node
// Lead hunter CLI (hunter.v5). Cohort mode over a recall-harness score and its workdir:
//   node scripts/lead_hunter_cli.mjs packets --score SCORE --workdir DIR --out-dir D
//     writes D/items.json and D/batch-NNN.txt (blinded, pageable, hybrid-anchored, chunked for large files);
//     one model reviewer per batch, following deploy/deep-adapters/hunter/hunter.md, answers D/answers-NNN.json
//   node scripts/lead_hunter_cli.mjs merge --items D/items.json --answers A1,A2,... --out F
//   node scripts/lead_hunter_cli.mjs evaluate --score SINK --baseline BASE --workdir DIR --items D/items.json
//     --findings F [--top 8] [--subset CASES] [--out E]
//   node scripts/lead_hunter_cli.mjs verify-packets --items D/items.json --findings F --workdir DIR --score SINK
//     [--top 8] [--memory deploy/deep-adapters/router/memory.json] --out P
//     (confirmation packets carrying hunter_reason, file_header, enclosing_symbol, static_agreement & 1-hop callers;
//      judge with deploy/deep-adapters/hunter/confirm.md)
//   node scripts/lead_hunter_cli.mjs caller-packets --confirmed C --packets P --workdir DIR --score SINK
//     [--hunt-index I --hunt-workdir H] --out P2   (expanded +/-120 line + 1-hop caller packets for UNCLEAR lines)
//   node scripts/lead_hunter_cli.mjs confirm --items D/items.json --findings F --packets P --elephant V
//     [--second-elephant V2] --score SINK --workdir DIR [--top 8] --out C
//   node scripts/lead_hunter_cli.mjs precision-packets --router-evaluation RE --confirmed C --score SINK --workdir DIR
//     --seed S [--size 400] [--batch 25] --out-dir L   (blinded label batches and a sealed key)
//   node scripts/lead_hunter_cli.mjs precision --key L/key.json --labels FINAL --out R
// Every source read is contained to the workdir and checked against the score's retained digest.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chanceOfHit, extractHeaderLines, FAMILY_TEXT, findEnclosingSymbol, findSiblingCallers, HUNTER_LIMITS, HUNTER_VERSION,
  huntedFiles, hunterBatches, hunterItemsForFile, hunterLeads, hunterRules, parseHunterAnswer } from './lead_hunter.mjs';
import { packetId, parseVerdicts, snippet, STAGES } from './lead_router.mjs';
import { containedReader, memoryFrom } from './lead_router_cli.mjs';
import { HUNT_SOURCES_SCHEMA, SOURCE_EXTENSIONS } from './hunt_sources.mjs';
import { familiesFor, isTestPath, parseHunks, scopeExtensions, scoreCase } from './recall_harness.mjs';
import { checkRuleFile, normalizeLeadPath, PROFILE_PATH, RULES_PATH, sarifLeads, wilson } from './sink_coverage.mjs';
import { LEAD_NOTICE } from './sink_coverage_cli.mjs';

/** Bad arguments or inputs; the CLI prints the message and exits 1. */
export class HunterUsageError extends Error {}
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const need = (value, message) => { if (value === null || value === undefined) throw new HunterUsageError(message); return value; };
const options = args => ({
  option: (name, fallback = null) => { const index = args.indexOf(`--${name}`); return index < 0 ? fallback : args[index + 1] ?? null; },
  flag: name => args.includes(`--${name}`),
});

function readJson(path, label) {
  try { return JSON.parse(readFileSync(need(path, `${label} is required`), 'utf8')); }
  catch (error) { throw error instanceof HunterUsageError ? error : new HunterUsageError(`${label} is not readable JSON`); }
}

function positiveInt(option, name, fallback) {
  const value = Number(option(name, String(fallback)));
  if (!Number.isInteger(value) || value < 1) throw new HunterUsageError(`--${name} must be a positive integer`);
  return value;
}

// The case directory holds diff.patch and old/; the score names it through the old-side source root.
function caseSources(row, workdir) {
  const sourceRoot = need(row.captures?.old?.source_root, 'no source root');
  const digests = new Map((row.source_packets?.old ?? []).map(item => [normalizeLeadPath(item.path), item.sha256]));
  const caseDir = containedReader(workdir);
  const diff = caseDir(join(dirname(sourceRoot), 'diff.patch')).toString('utf8');
  return { diff, read: containedReader(join(workdir, sourceRoot), digests) };
}

// Source scope (registered from Q9): --hunt-index/--hunt-workdir name a hunt_sources.mjs index whose
// cases carry the fix diff and old-side files over every source and template type. A case the
// index has no ready sources for falls back to the harness case directory (ecosystem scope).
function huntIndex(option) {
  const path = option('hunt-index');
  if (!path) return null;
  const index = readJson(path, '--hunt-index');
  if (index.schema !== HUNT_SOURCES_SCHEMA) throw new HunterUsageError('--hunt-index must be a hunt-sources index');
  const workdir = need(option('hunt-workdir'), '--hunt-workdir is required with --hunt-index');
  const ready = new Map(index.cases.filter(row => row.status === 'ready').map(row => [row.ghsa, row]));
  const get = ghsa => {
    const row = ready.get(ghsa);
    if (!row) return null;
    const caseReader = containedReader(workdir);
    const diff = caseReader(join(row.root, 'diff.patch'), row.diff_sha256).toString('utf8');
    const read = containedReader(join(workdir, row.root, 'old'), new Map(row.old.map(item => [normalizeLeadPath(item.path), item.sha256])));
    const callers = loadCaseCallers(caseReader, row);
    return { scope: 'source', diff, read, callers, extensions: SOURCE_EXTENSIONS, paths: row.old.map(item => item.path) };
  };
  return { index, sha256: sha256(readFileSync(path)), ready, get };
}

function loadCaseCallers(caseReader, row) {
  if (!row.callers_sha256) return null;
  try {
    const parsed = JSON.parse(caseReader(join(row.root, 'callers.json'), row.callers_sha256).toString('utf8'));
    return parsed?.schema === 'factory.hunt-callers.v1' ? (parsed.callers ?? {}) : null;
  } catch { return null; }
}

// The hunt index for this score's cohort, or null when none was given.
function huntFor(option, score) {
  const hunt = huntIndex(option);
  if (hunt && hunt.index.manifest_cases_sha256 !== score.manifest_cases_sha256) throw new HunterUsageError('--hunt-index comes from a different cohort');
  return hunt;
}

// Cases with sources: harness-scored cases, plus any case the hunt index has ready sources for.
function huntedRows(score, hunt) {
  return hunt ? score.cases.filter(row => hunt.ready.has(row.ghsa) || row.status === 'scored') : scoredRows(score);
}

const scoredOrNull = row => (row?.status === 'scored' ? row : null);
const scopeOf = hunt => (hunt ? 'source' : 'ecosystem');

function sourcesOf(ghsa, row, workdir, hunt) {
  const hunted = hunt?.get(ghsa);
  if (hunted) return hunted;
  if (!row) throw new HunterUsageError('no sources for this case');
  const { diff, read } = caseSources(row, need(workdir, '--workdir is required'));
  return { scope: 'ecosystem', diff, read, extensions: scopeExtensions(row.ecosystem), paths: huntedFiles(diff, row.ecosystem) };
}

function scoredRows(score) {
  return need(score?.cases, 'score has no cases').filter(row => row.status === 'scored');
}

function sinkLeadsForRow(row, workdir, familyOf) {
  const report = row?.captures?.old?.report_path ?? row?.captures?.old?.sarif_path;
  if (!report || !workdir) return new Map();
  const full = join(workdir, report);
  if (!existsSync(full)) return new Map();
  try {
    const byPath = new Map();
    for (const lead of sarifLeads(JSON.parse(readFileSync(full, 'utf8')))) {
      const family = familyOf(lead.rule);
      if (!family) continue;
      const list = byPath.get(lead.path) ?? [];
      list.push({ line: lead.line, family, rule: lead.rule });
      byPath.set(lead.path, list);
    }
    return byPath;
  } catch { return new Map(); }
}

function runPackets({ option, flag }) {
  const score = readJson(option('score'), '--score');
  const workdir = need(option('workdir'), '--workdir is required');
  const dir = need(option('out-dir'), '--out-dir is required');
  const hunt = huntFor(option, score);
  const includeAnchors = !flag('no-anchors');
  const familyOf = includeAnchors ? sinkFamilies() : () => null;
  const items = [], unreadable = [];
  for (const row of huntedRows(score, hunt)) {
    try {
      const { paths, read } = sourcesOf(row.ghsa, scoredOrNull(row), workdir, hunt);
      const sinkByPath = includeAnchors ? sinkLeadsForRow(row, workdir, familyOf) : new Map();
      for (const path of paths) {
        const text = read(path).toString('utf8');
        const extraLeads = sinkByPath.get(normalizeLeadPath(path)) ?? [];
        for (const item of hunterItemsForFile(row.ghsa, path, text, { includeAnchors, extraLeads })) items.push(item);
      }
    } catch (error) { unreadable.push(`${row.ghsa}: ${error.message}`); }
  }
  mkdirSync(dir, { recursive: true });
  const batches = hunterBatches(items);
  const batchOf = new Map();
  batches.forEach((batch, index) => {
    const name = `batch-${String(index + 1).padStart(3, '0')}.txt`;
    writeFileSync(join(dir, name), batch.text);
    for (const id of batch.ids) batchOf.set(id, index + 1);
  });
  const index = items.map(({ text, ...item }) => ({ ...item, batch: batchOf.get(item.id) }));
  writeFileSync(join(dir, 'items.json'), `${JSON.stringify({ schema: 'factory.lead-hunter-items.v1', hunter: HUNTER_VERSION,
    scope: scopeOf(hunt), hunt_index_sha256: hunt?.sha256 ?? null,
    manifest_cases_sha256: score.manifest_cases_sha256 ?? null, unreadable_cases: unreadable, items: index }, null, 1)}\n`);
  return { items: items.length, batches: batches.length, unreadable_cases: unreadable.length };
}

function loadItems(option) {
  const file = readJson(option('items'), '--items');
  if (file.schema !== 'factory.lead-hunter-items.v1') throw new HunterUsageError('--items must be a lead-hunter items file');
  return file;
}

function runMerge({ option }) {
  const file = loadItems(option);
  const paths = need(option('answers'), '--answers is required').split(',');
  const batches = Math.max(0, ...file.items.map(item => item.batch));
  if (paths.length !== batches) throw new HunterUsageError(`expected ${batches} answer files, got ${paths.length}`);
  const findings = {};
  paths.forEach((path, index) => {
    const items = file.items.filter(item => item.batch === index + 1);
    let answers;
    try { answers = parseHunterAnswer(readJson(path, path), items); }
    catch (error) { throw new HunterUsageError(`${path}: ${error.message}`); }
    for (const item of items) findings[item.id] = answers.get(item.id);
  });
  const out = { schema: 'factory.lead-hunter-findings.v1', hunter: HUNTER_VERSION, items_sha256: sha256(readFileSync(option('items'))), findings };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(out, null, 1)}\n`);
  return { items: file.items.length, findings: Object.values(findings).reduce((sum, list) => sum + list.length, 0) };
}

function loadFindings(option, file) {
  const merged = readJson(option('findings'), '--findings');
  if (merged.schema !== 'factory.lead-hunter-findings.v1') throw new HunterUsageError('--findings must be merged lead-hunter findings');
  if (merged.items_sha256 !== sha256(readFileSync(option('items')))) throw new HunterUsageError('--findings were merged from a different items file');
  return new Map(file.items.map(item => [item.id, merged.findings[item.id] ?? []]));
}

const rate = (count, total) => ({ hits: count, of: total, rate: total ? Math.round(count / total * 10000) / 10000 : 0, wilson95: wilson(count, total) });

// One case for every arm: the registered hunk rule, the deleted-line rule and the chance
// expectation of each at the arm's own density of family-matching leads.
// Static arms come from the score rows (scored cases only); the hunter is scored over `extensions`
// of the case's sources, and chance spreads each arm's leads over those files' lines.
function fileLineReader(read) {
  const cache = new Map();
  return (path, lineNo) => {
    let lines = cache.get(path);
    if (!lines) { lines = read(path).toString('utf8').split('\n'); cache.set(path, lines); }
    return lines[lineNo - 1] ?? '';
  };
}

function staticInfo(baseRow, row, workdir, familyOf, inScope, families) {
  const collect = entry => {
    const map = entry ? sinkLeadsForRow(entry, workdir, familyOf) : new Map();
    const list = [];
    for (const [path, items] of map) {
      if (inScope(path)) for (const it of items) if (families.includes(it.family)) list.push(`${path}\0${it.line}\0${it.family}`);
    }
    return { hasSarif: map.size > 0, list };
  };
  const base = collect(baseRow), sink = collect(row);
  return { keys: new Set([...base.list, ...sink.list]), baseHasSarif: base.hasSarif, sinkHasSarif: sink.hasSarif };
}

function novelHunterLeads(leads, keys) {
  if (!keys.size) return leads;
  return leads.flatMap(lead => {
    const kept = lead.rule.slice('hunter.'.length).split('-').filter(f => !keys.has(`${normalizeLeadPath(lead.path)}\0${lead.line}\0${f}`));
    return kept.length ? [{ ...lead, rule: `hunter.${kept.join('-')}` }] : [];
  });
}

function hunterCase(row, baseRow, context, sources, extensions = sources.extensions, paths = sources.paths) {
  const inScope = path => extensions.some(ext => path.endsWith(`.${ext}`)) && !isTestPath(path);
  const items = (context.byCase.get(row.ghsa) ?? []).filter(item => inScope(item.path));
  const leads = hunterLeads(items, context.answers, context.top, { normalize: true, readLine: fileLineReader(sources.read) });
  const editedLines = {};
  const hunks = parseHunks(sources.diff, extensions, editedLines);
  const rules = hunterRules(leads);
  const families = row.families ?? familiesFor(row.cwes ?? []);
  const scored = scoreCase({ families, hunks, editedLines, oldFindings: leads, newFindings: [], rules });
  const fileLines = Object.fromEntries(paths.filter(inScope).map(path => [path, sources.read(path).toString('utf8').split('\n').length]));
  const chance = count => chanceOfHit({ hunks, editedLines, fileLines, count });
  const [baseline, sink, hunter] = [scoredOrNull(baseRow) ?? {}, scoredOrNull(row) ?? {}, scored].map(result => armResult(result, chance));
  const st = staticInfo(scoredOrNull(baseRow), scoredOrNull(row), context.workdir, context.familyOf, inScope, families);
  const novel = novelHunterLeads(leads, st.keys);
  const hunter_novel = armResult(novel.length === leads.length ? scored : scoreCase({ families, hunks, editedLines, oldFindings: novel, newFindings: [], rules: hunterRules(novel) }), chance);
  const staticDistinct = st.keys.size + (st.baseHasSarif ? 0 : baseline.leads) + (st.sinkHasSarif ? 0 : sink.leads);
  return { case: row.ghsa, lines: leads.length, hunk_findings: scored.hunk_findings, anchor_echo_leads: Math.max(0, hunter.leads - hunter_novel.leads),
    baseline, sink, hunter, hunter_novel, static_union_chance: chance(staticDistinct), union_chance: chance(staticDistinct + hunter_novel.leads) };
}

// Source scope (primary from Q9) and ecosystem scope (continuity) from the same hunter answers.
function scopedCases(row, baseRow, context) {
  const sources = sourcesOf(row.ghsa, scoredOrNull(row), context.workdir, context.hunt);
  const ecoPaths = huntedFiles(sources.diff, row.ecosystem).filter(path => sources.paths.includes(path));
  const inEcosystem = scoredOrNull(row) || ecoPaths.length;
  return { source: hunterCase(row, baseRow, context, sources),
    ecosystem: inEcosystem ? hunterCase(row, baseRow, context, sources, scopeExtensions(row.ecosystem), ecoPaths) : null };
}

// One arm's case result: a score row or a scoreCase result, with its family-matching lead count.
function armResult(result, chance) {
  const leads = result.family_alerts_in_changed_files ?? 0;
  return { hit: Boolean(result.hunk_hit), deleted: Boolean(result.edited_lines?.deleted_line_hit), leads, chance: chance(leads) };
}

function runEvaluate({ option }) {
  const sink = readJson(option('score'), '--score');
  const baseline = readJson(option('baseline'), '--baseline');
  if (sink.manifest_cases_sha256 !== baseline.manifest_cases_sha256) throw new HunterUsageError('baseline and sink scores come from different cohorts');
  const file = loadItems(option);
  const hunt = huntFor(option, sink);
  if (scopeOf(hunt) !== (file.scope ?? 'ecosystem')) throw new HunterUsageError('items and --hunt-index disagree on scope');
  const context = { workdir: option('workdir'), hunt, top: positiveInt(option, 'top', HUNTER_LIMITS.findings),
    familyOf: sinkFamilies(), answers: loadFindings(option, file), byCase: Map.groupBy(file.items, item => item.case) };
  const { cases, ecosystemCases, unreadable } = evaluateRows(huntedRows(sink, hunt), new Map(baseline.cases.map(row => [row.ghsa, row])), context);
  const total = sink.cases.length;
  const result = { schema: 'factory.lead-hunter-evaluation.v1', hunter_version: HUNTER_VERSION, notice: LEAD_NOTICE, top: context.top,
    scope: scopeOf(hunt), manifest_cases_sha256: sink.manifest_cases_sha256, inputs: inputDigests(option),
    ...armSummary(cases, total), ...(hunt ? { ecosystem_scope: armSummary(ecosystemCases, total) } : {}), ...subsetSummary(option, cases, sink),
    unreadable_cases: [...file.unreadable_cases, ...unreadable], cases };
  if (option('out')) writeFileSync(option('out'), `${JSON.stringify(result, null, 1)}\n`);
  return result;
}

function evaluateRows(rows, baseRows, context) {
  const cases = [], ecosystemCases = [], unreadable = [];
  for (const row of rows) {
    try {
      const scoped = scopedCases(row, baseRows.get(row.ghsa), context);
      cases.push(scoped.source);
      if (scoped.ecosystem) ecosystemCases.push(scoped.ecosystem);
    } catch (error) { unreadable.push(`${row.ghsa}: ${error.message}`); }
  }
  return { cases, ecosystemCases, unreadable };
}

const inputDigests = option => Object.fromEntries(['score', 'baseline', 'items', 'findings', 'subset', 'hunt-index']
  .map(name => [name, option(name) ? sha256(readFileSync(option(name))) : null]));

const ARMS = Object.freeze({
  baseline: item => [item.baseline], sink_coverage: item => [item.sink], hunter: item => [item.hunter],
  hunter_novel: item => [item.hunter_novel], static_union: item => [item.baseline, item.sink], union: item => [item.baseline, item.sink, item.hunter],
});

// Per arm: hits under both rules, and the chance-corrected count (hits minus the sum of each
// case's random-placement expectation). A union's expectation uses the arms' combined density.
function armRate(cases, total, pick, chanceOf) {
  const sum = values => Math.round(values.reduce((a, b) => a + b, 0) * 10) / 10;
  const hits = cases.filter(item => pick(item).some(arm => arm.hit)).length;
  const deleted = cases.filter(item => pick(item).some(arm => arm.deleted)).length;
  const chanceHunk = sum(cases.map(item => chanceOf(item).hunk)), chanceDeleted = sum(cases.map(item => chanceOf(item).deleted));
  return { ...rate(hits, total), deleted_line: rate(deleted, total),
    chance: { hunk_expected: chanceHunk, hunk_above_chance: Math.round((hits - chanceHunk) * 10) / 10,
      deleted_expected: chanceDeleted, deleted_above_chance: Math.round((deleted - chanceDeleted) * 10) / 10 } };
}

const CHANCE = Object.freeze({ baseline: item => item.baseline.chance, sink_coverage: item => item.sink.chance,
  hunter: item => item.hunter.chance, hunter_novel: item => item.hunter_novel.chance,
  static_union: item => item.static_union_chance, union: item => item.union_chance });

function subsetSummary(option, cases, sink) {
  if (!option('subset')) return {};
  const subset = new Set(readJson(option('subset'), '--subset'));
  return { subset: armSummary(cases.filter(item => subset.has(item.case)), sink.cases.filter(row => subset.has(row.ghsa)).length) };
}

function armSummary(cases, total) {
  const arms = Object.fromEntries(Object.entries(ARMS).map(([name, pick]) => [name, armRate(cases, total, pick, CHANCE[name])]));
  return { registered: total, ...arms,
    hunter_lines_per_scored_case: cases.length ? Math.round(cases.reduce((sum, item) => sum + item.lines, 0) / cases.length * 100) / 100 : 0 };
}

function readCaseFiles(paths, read) {
  const files = new Map();
  for (const path of paths) {
    try { files.set(path, read(path).toString('utf8')); }
    catch { /* skip unreadable sibling */ }
  }
  return files;
}

function hasStaticAgreement(sinkLeads, line) {
  return (sinkLeads ?? []).some(entry => Math.abs(entry.line - line) <= 2);
}

// Confirmation packets carrying hunter_reason, file_header, enclosing_symbol, static_agreement & 1-hop callers.
function runVerifyPackets({ option }) {
  const file = loadItems(option);
  const answers = loadFindings(option, file);
  const sink = readJson(option('score'), '--score');
  const workdir = option('workdir');
  const hunt = huntIndex(option);
  const top = positiveInt(option, 'top', HUNTER_LIMITS.findings);
  const rows = new Map(scoredRows(sink).map(row => [row.ghsa, row]));
  const familyOf = sinkFamilies();
  const packets = new Map(), skipped = [];
  for (const [caseId, items] of Map.groupBy(file.items, item => item.case)) {
    try {
      const sources = sourcesOf(caseId, rows.get(caseId), workdir, hunt);
      const caseFiles = readCaseFiles(sources.paths, sources.read);
      const sinkByPath = sinkLeadsForRow(rows.get(caseId), workdir, familyOf);
      const leads = hunterLeads(items, answers, top, { normalize: true, readLine: fileLineReader(sources.read) });
      for (const lead of leads) {
        addVerifyPacket(packets, verifyPacket(caseId, lead, sources, caseFiles, sinkByPath));
      }
    } catch (error) { skipped.push(`${caseId}: ${error.message}`); }
  }
  const unique = [...packets.values()];
  const memory = routerMemory(option('memory'));
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify({ schema: 'factory.lead-router-packets.v1', stage: 'elephant',
    hunter: HUNTER_VERSION, ...(memory.length ? { memory } : {}), unreadable_cases: skipped, unreadable_lines: [], packets: unique }, null, 1)}\n`);
  return { packets: unique.length, unreadable_cases: skipped.length };
}

// Two hunter findings on one line become one packet carrying every family either named.
function addVerifyPacket(packets, packet) {
  const known = packets.get(packet.id);
  if (!known) { packets.set(packet.id, packet); return; }
  const ids = new Set(known.rules.map(rule => rule.id));
  known.rules = [...known.rules, ...packet.rules.filter(rule => !ids.has(rule.id))].sort((a, b) => (a.id < b.id ? -1 : 1));
  if (!known.hunter_reason && packet.hunter_reason) known.hunter_reason = packet.hunter_reason;
}

function resolveCallers(symbol, path, sources, caseFiles) {
  if (!symbol) return [];
  const indexed = sources.callers?.[symbol] ?? [];
  if (indexed.length) return indexed;
  return findSiblingCallers(caseFiles, path, symbol);
}

function verifyPacket(caseId, lead, sources, caseFiles, sinkByPath, window = STAGES.elephant) {
  const families = lead.rule.slice('hunter.'.length).split('-');
  const text = caseFiles.get(lead.path) ?? sources.read(lead.path).toString('utf8');
  const symbol = findEnclosingSymbol(text, lead.line);
  const callers = resolveCallers(symbol, lead.path, sources, caseFiles);
  const fileHeader = lead.line > window.before + 1 ? extractHeaderLines(text, 25) : [];
  const staticAgreement = hasStaticAgreement(sinkByPath.get(normalizeLeadPath(lead.path)), lead.line);
  return {
    id: packetId(caseId, lead.path, lead.line), stage: 'elephant', path: lead.path, line: lead.line,
    rules: families.map(family => ({ id: `hunter.${family}`, family, tier: 'lead', message: `A first reviewer flagged this line as possible ${FAMILY_TEXT[family]}.` })),
    ...(lead.reason ? { hunter_reason: lead.reason } : {}),
    static_agreement: staticAgreement,
    ...(symbol ? { enclosing_symbol: symbol } : {}),
    ...(fileHeader.length ? { file_header: fileHeader.join('\n') } : {}),
    ...(callers.length ? { callers } : {}),
    context: snippet(text, lead.line, window),
  };
}

function runCallerPackets({ option }) {
  const confirmed = readJson(option('confirmed'), '--confirmed');
  if (confirmed.schema !== 'factory.lead-hunter-confirmed.v1') throw new HunterUsageError('--confirmed must be lead-hunter confirm output');
  const prior = readJson(option('packets'), '--packets');
  const priorById = new Map((prior.packets ?? []).map(p => [p.id, p]));
  const sink = readJson(option('score'), '--score');
  const workdir = option('workdir');
  const hunt = huntIndex(option);
  const rows = new Map(scoredRows(sink).map(row => [row.ghsa, row]));
  const familyOf = sinkFamilies();
  const expanded = [], skipped = [];
  const wideWindow = { before: 120, after: 120 };
  for (const [caseId, needs] of Map.groupBy(confirmed.needs_caller_lines ?? [], line => line.case)) {
    try {
      const sources = sourcesOf(caseId, rows.get(caseId), workdir, hunt);
      const caseFiles = readCaseFiles(sources.paths, sources.read);
      const sinkByPath = sinkLeadsForRow(rows.get(caseId), workdir, familyOf);
      for (const entry of needs) {
        const old = priorById.get(entry.id);
        const lead = { rule: `hunter.${entry.families.join('-')}`, path: entry.path, line: entry.line, reason: old?.hunter_reason };
        expanded.push(verifyPacket(caseId, lead, sources, caseFiles, sinkByPath, wideWindow));
      }
    } catch (error) { skipped.push(`${caseId}: ${error.message}`); }
  }
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify({ schema: 'factory.lead-router-packets.v1', stage: 'elephant',
    pass: 2, hunter: HUNTER_VERSION, unreadable_cases: skipped, unreadable_lines: [], packets: expanded }, null, 1)}\n`);
  return { packets: expanded.length, unreadable_cases: skipped.length };
}

function routerMemory(path) {
  try { return memoryFrom(path); }
  catch (error) { throw new HunterUsageError(error.message); }
}

// Hunter lines of every case keyed by packet id, with their case and families.
function hunterLines(file, answers, top, { rows, workdir, hunt } = {}) {
  const lines = new Map();
  for (const [caseId, items] of Map.groupBy(file.items, item => item.case)) {
    let readLine = null;
    if (rows) {
      try { readLine = fileLineReader(sourcesOf(caseId, rows.get(caseId), workdir, hunt).read); }
      catch { readLine = null; }
    }
    for (const lead of hunterLeads(items, answers, top, { normalize: Boolean(readLine), readLine })) {
      const id = packetId(caseId, lead.path, lead.line);
      const known = lines.get(id);
      const families = lead.rule.slice('hunter.'.length).split('-');
      lines.set(id, { id, case: caseId, path: lead.path, line: lead.line, families: [...new Set([...(known?.families ?? []), ...families])].sort() });
    }
  }
  return lines;
}

function fixHunkHit(line, row, families, workdir, hunt) {
  const sources = sourcesOf(line.case, row, workdir, hunt);
  const hunks = parseHunks(sources.diff, sources.extensions);
  return Boolean(hunks[line.path]?.old.includes(line.line)) && line.families.some(family => families.includes(family));
}

function mergeSecondPassVerdicts(verdicts, option) {
  const secondPath = option('second-elephant');
  if (!secondPath) return verdicts;
  const unclearIds = [...verdicts.verdicts.entries()].filter(([, label]) => label === 'UNCLEAR').map(([id]) => id);
  let second;
  try { second = parseVerdicts(readJson(secondPath, '--second-elephant'), unclearIds); }
  catch (error) { throw new HunterUsageError(`--second-elephant: ${error.message}`); }
  const merged = new Map(verdicts.verdicts);
  for (const [id, label] of second.verdicts.entries()) merged.set(id, label);
  return { verdicts: merged, missing: verdicts.missing };
}

function runConfirm({ option }) {
  const file = loadItems(option);
  const answers = loadFindings(option, file);
  const packets = readJson(option('packets'), '--packets');
  const ids = (packets.packets ?? []).map(packet => packet.id);
  let verdicts;
  try { verdicts = parseVerdicts(readJson(option('elephant'), '--elephant'), ids); }
  catch (error) { throw new HunterUsageError(`--elephant: ${error.message}`); }
  if (verdicts.missing.length) throw new HunterUsageError(`${verdicts.missing.length} hunter lines have no elephant verdict (first ${verdicts.missing[0]}); rerun that batch`);
  verdicts = mergeSecondPassVerdicts(verdicts, option);
  const score = readJson(option('score'), '--score');
  const hunt = huntIndex(option);
  const rows = new Map(scoredRows(score).map(row => [row.ghsa, row]));
  const familiesOf = new Map(score.cases.map(row => [row.ghsa, row.families ?? familiesFor(row.cwes ?? [])]));
  const workdir = option('workdir');
  const lines = [...hunterLines(file, answers, positiveInt(option, 'top', HUNTER_LIMITS.findings), { rows, workdir, hunt }).values()]
    .filter(line => verdicts.verdicts.has(line.id));
  const withHunk = line => ({ ...line, fix_hunk: fixHunkHit(line, rows.get(line.case), familiesOf.get(line.case) ?? [], workdir, hunt) });
  const confirmed = lines.filter(line => verdicts.verdicts.get(line.id) === 'TP').map(withHunk);
  const needsCaller = lines.filter(line => verdicts.verdicts.get(line.id) === 'UNCLEAR').map(withHunk);
  const cases = new Set(confirmed.filter(line => line.fix_hunk).map(line => line.case));
  const regCount = hunt ? score.cases.length : rows.size;
  const out = { schema: 'factory.lead-hunter-confirmed.v1', hunter: HUNTER_VERSION, scope: scopeOf(hunt), registered: regCount,
    confirmed_fix_hunk_recall: rate(cases.size, regCount),
    inputs: Object.fromEntries(['items', 'findings', 'packets', 'elephant', 'score'].map(name => [name, sha256(readFileSync(option(name)))])),
    verified: lines.length, labels: Object.fromEntries(['TP', 'FP', 'UNCLEAR'].map(label => [label, lines.filter(line => verdicts.verdicts.get(line.id) === label).length])),
    confirmed: confirmed.length, fix_hunk_lines: confirmed.filter(line => line.fix_hunk).length,
    needs_caller: needsCaller.length, advisories_with_confirmed_fix_hunk: [...cases].sort(), lines: confirmed, needs_caller_lines: needsCaller };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(out, null, 1)}\n`);
  return { verified: out.verified, confirmed: out.confirmed, fix_hunk_lines: out.fix_hunk_lines, advisories: cases.size };
}

function addConfirmed(lines, line, lane, families) {
  const known = lines.get(line.id) ?? { id: line.id, case: line.case, path: line.path, line: line.line, lanes: [], families: [] };
  known.lanes = [...new Set([...known.lanes, lane])].sort();
  known.families = [...new Set([...known.families, ...families])].sort();
  lines.set(line.id, known);
}

// The reported tier: router-confirmed sink lines and elephant-confirmed hunter lines, one entry per line.
function confirmedPopulation(routerEvaluation, hunterConfirmed, familyOf) {
  const lines = new Map();
  for (const row of routerEvaluation.cases ?? []) {
    for (const line of row.confirmed ?? []) addConfirmed(lines, { ...line, case: row.case }, 'sink', line.rules.map(familyOf).filter(Boolean));
  }
  for (const line of hunterConfirmed.lines ?? []) addConfirmed(lines, line, 'hunter', line.families);
  return [...lines.values()];
}

function sinkFamilies() {
  const checked = checkRuleFile(readFileSync(RULES_PATH, 'utf8'), JSON.parse(readFileSync(PROFILE_PATH, 'utf8')));
  const families = new Map(checked.rules.map(rule => [rule.id, rule.family]));
  return id => families.get(id) ?? null;
}

function labelItem(entry, index, read) {
  return { id: `L${String(index + 1).padStart(3, '0')}`, path: entry.path, line: entry.line,
    leads: entry.families.map(family => ({ family, text: FAMILY_TEXT[family] })), context: snippet(read(entry.path).toString('utf8'), entry.line, { before: 30, after: 30 }) };
}

function runPrecisionPackets({ option }) {
  const evaluation = readJson(option('router-evaluation'), '--router-evaluation');
  const hunterConfirmed = readJson(option('confirmed'), '--confirmed');
  if (hunterConfirmed.schema !== 'factory.lead-hunter-confirmed.v1') throw new HunterUsageError('--confirmed must be lead-hunter confirm output');
  const seed = need(option('seed'), '--seed is required');
  const rows = new Map(scoredRows(readJson(option('score'), '--score')).map(row => [row.ghsa, row]));
  const workdir = option('workdir');
  const hunt = huntIndex(option);
  const order = entry => sha256(`${seed}|${entry.id}`);
  const population = confirmedPopulation(evaluation, hunterConfirmed, sinkFamilies()).sort((a, b) => (order(a) < order(b) ? -1 : 1));
  const drawn = population.slice(0, positiveInt(option, 'size', 400));
  const items = drawn.map((entry, index) => labelItem(entry, index, sourcesOf(entry.case, rows.get(entry.case), workdir, hunt).read));
  const dir = need(option('out-dir'), '--out-dir is required');
  mkdirSync(dir, { recursive: true });
  const size = positiveInt(option, 'batch', 25);
  for (let start = 0; start < items.length; start += size) {
    writeFileSync(join(dir, `label-batch-${String(start / size + 1).padStart(3, '0')}.json`), `${JSON.stringify(items.slice(start, start + size), null, 1)}\n`);
  }
  const key = { schema: 'factory.lead-precision-key.v1', seed, population: population.length, drawn: drawn.length,
    inputs: { router_evaluation: sha256(readFileSync(option('router-evaluation'))), confirmed: sha256(readFileSync(option('confirmed'))) },
    items: drawn.map((entry, index) => ({ label_id: items[index].id, ...entry })) };
  writeFileSync(join(dir, 'key.json'), `${JSON.stringify(key, null, 1)}\n`);
  return { population: population.length, drawn: drawn.length, batches: Math.ceil(items.length / size) };
}

function laneRate(entries, labels, lane) {
  const chosen = lane ? entries.filter(entry => entry.lanes.includes(lane)) : entries;
  const tp = chosen.filter(entry => labels[entry.label_id] === 'TP').length;
  const unclear = chosen.filter(entry => labels[entry.label_id] === 'UNCLEAR').length;
  return { ...rate(tp, chosen.length), unclear, excluding_unclear: rate(tp, chosen.length - unclear) };
}

function runPrecision({ option }) {
  const key = readJson(option('key'), '--key');
  if (key.schema !== 'factory.lead-precision-key.v1') throw new HunterUsageError('--key must be a lead-precision key');
  const raw = readJson(option('labels'), '--labels');
  const labels = raw.final ?? raw;
  const missing = key.items.filter(entry => !['TP', 'FP', 'UNCLEAR'].includes(labels[entry.label_id]));
  if (missing.length) throw new HunterUsageError(`${missing.length} drawn lines have no final label (first ${missing[0].label_id})`);
  const result = { schema: 'factory.lead-precision-result.v1', seed: key.seed, population: key.population, drawn: key.drawn,
    inputs: { key: sha256(readFileSync(option('key'))), labels: sha256(readFileSync(option('labels'))) },
    confirmed: laneRate(key.items, labels, null), sink: laneRate(key.items, labels, 'sink'), hunter: laneRate(key.items, labels, 'hunter') };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(result, null, 1)}\n`);
  return result;
}

export const SUPPORTED_MODEL_PROVIDERS = ['claude-cli', 'anthropic', 'openai', 'openai-compatible'];

export async function runModelProvider(prompt, { provider = 'openai-compatible', model, apiKey, baseUrl } = {}) {
  if (!SUPPORTED_MODEL_PROVIDERS.includes(provider)) throw new HunterUsageError(`unsupported --provider ${provider}; choose ${SUPPORTED_MODEL_PROVIDERS.join('|')}`);
  if (provider === 'claude-cli') return { provider, transport: 'prompt_packet', prompt };
  if (provider === 'anthropic') {
    const key = apiKey ?? process.env.ANTHROPIC_API_KEY;
    if (!key) throw new HunterUsageError('ANTHROPIC_API_KEY is required for --provider anthropic');
    const r = await fetch(baseUrl ?? 'https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify({ model: model ?? 'claude-sonnet-4-5', max_tokens: 4096, messages: [{ role: 'user', content: prompt }] }) });
    if (!r.ok) throw new HunterUsageError(`Anthropic API HTTP ${r.status}`);
    const d = await r.json(); return { provider, text: (d.content ?? []).map(c => c.text ?? '').join('') };
  }
  const url = `${(baseUrl ?? process.env.OPENAI_BASE_URL ?? 'https://api.openai.com/v1').replace(/\/$/, '')}/chat/completions`;
  const key = apiKey ?? process.env.OPENAI_API_KEY ?? (provider === 'openai-compatible' ? 'local' : '');
  if (!key) throw new HunterUsageError('OPENAI_API_KEY is required for --provider openai');
  const r = await fetch(url, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: JSON.stringify({ model: model ?? 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] }) });
  if (!r.ok) throw new HunterUsageError(`OpenAI-compatible API HTTP ${r.status}`);
  const d = await r.json(); return { provider, text: d.choices?.[0]?.message?.content ?? '' };
}

const COMMANDS = { packets: runPackets, merge: runMerge, evaluate: runEvaluate, 'verify-packets': runVerifyPackets,
  'caller-packets': runCallerPackets, confirm: runConfirm, 'precision-packets': runPrecisionPackets, precision: runPrecision };
/** One-line usage; the file header documents each command. */
export const HUNTER_USAGE = 'Usage: node scripts/lead_hunter_cli.mjs packets|merge|evaluate|verify-packets|caller-packets|confirm|precision-packets|precision (see the header of scripts/lead_hunter_cli.mjs)';

/** Runs one hunter command; throws HunterUsageError on bad input. */
export function hunterMain(args) {
  const [command, ...rest] = args;
  const run = COMMANDS[command];
  if (!run) throw new HunterUsageError(HUNTER_USAGE);
  return run(options(rest));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    const result = hunterMain(process.argv.slice(2));
    const { cases, ...summary } = result;
    console.log(JSON.stringify(summary, null, 2));
  } catch (error) {
    console.error(error instanceof HunterUsageError ? error.message : error.stack);
    process.exit(1);
  }
}
