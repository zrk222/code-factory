#!/usr/bin/env node
// Lead hunter CLI (hunter.v5): packets, merge, evaluate, verify-packets, caller-packets, falsify-packets, confirm, precision-packets, precision.
// Every source read is contained to the workdir and checked against the score's retained digest.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chanceOfHit, extractHeaderLines, FAMILY_TEXT, findEnclosingSymbol, findSiblingCallees, findSiblingCallers, HUNTER_LIMITS, HUNTER_VERSION,
  huntedFiles, hunterBatches, hunterItemsForFile, hunterLeads, hunterRules, parseHunterAnswer } from './lead_hunter.mjs';
import { packetId, parseVerdicts, snippet, STAGES } from './lead_router.mjs';
import { containedReader, memoryFrom } from './lead_router_cli.mjs';
import { HUNT_SOURCES_SCHEMA, SOURCE_EXTENSIONS } from './hunt_sources.mjs';
import { familiesFor, isTestPath, parseHunks, ruleFamilies, scopeExtensions, scoreCase, sha256 } from './recall_harness.mjs';
import { normalizeLeadPath, RULES_PATH, rowPacketPaths, ruleResolver, sarifLeads, wilson } from './sink_coverage.mjs';
import { LEAD_NOTICE } from './sink_coverage_cli.mjs';

/** Bad arguments or inputs; the CLI prints the message and exits 1. */
export class HunterUsageError extends Error {}
const need = (value, message) => { if (value === null || value === undefined) throw new HunterUsageError(message); return value; };
function options(args) {
  const option = (name, fallback = null) => {
    const index = args.indexOf('--' + name);
    return index < 0 ? fallback : args[index + 1] ?? null;
  };
  // Bind the exact bytes parsed in this invocation, even if a file is replaced later.
  option.digests = {};
  option.read = name => readJson(option(name), '--' + name, bytes => { option.digests[name] = sha256(bytes); });
  return { option, flag: name => args.includes('--' + name) };
}

const writeOutput = (option, value) => writeFileSync(need(option('out'), '--out is required'), JSON.stringify(value, null, 1) + '\n');

function readJson(path, label, record) {
  try {
    const bytes = readFileSync(need(path, label + ' is required'));
    record?.(bytes);
    return JSON.parse(bytes);
  } catch (error) { throw error instanceof HunterUsageError ? error : new HunterUsageError(`${label} is not readable JSON`); }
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

// Use the source index where ready and the ecosystem report elsewhere.
function huntFor(option, score) {
  if (!option('hunt-index')) return null;
  const index = option.read('hunt-index');
  if (index.schema !== HUNT_SOURCES_SCHEMA) throw new HunterUsageError('--hunt-index must be a hunt-sources index');
  if (index.manifest_cases_sha256 !== score.manifest_cases_sha256) throw new HunterUsageError('--hunt-index comes from a different cohort');
  const workdir = need(option('hunt-workdir'), '--hunt-workdir is required with --hunt-index');
  const ready = new Map(index.cases.filter(row => row.status === 'ready').map(row => [row.ghsa, row]));
  const extra = callerIndexFor(option, index, ready);
  const get = ghsa => {
    const row = ready.get(ghsa);
    if (!row) return null;
    const caseReader = containedReader(workdir);
    const diff = caseReader(join(row.root, 'diff.patch'), row.diff_sha256).toString('utf8');
    const read = containedReader(join(workdir, row.root, 'old'), new Map(row.old.map(item => [normalizeLeadPath(item.path), item.sha256])));
    const callers = extra ? extra(ghsa) : loadCaseCallers(caseReader, row);
    return { scope: 'source', diff, read, callers, extensions: SOURCE_EXTENSIONS, paths: row.old.map(item => item.path) };
  };
  return { index, sha256: option.digests['hunt-index'], ready, get };
}

// --callers-index: callers from a later `fetch --with-callers`, only if its diffs and old files match byte for byte.
function callerIndexFor(option, index, ready) {
  if (!option('callers-index')) return null;
  const extra = option.read('callers-index'), workdir = need(option('callers-workdir'), '--callers-workdir is required with --callers-index');
  const rows = new Map(extra.cases.filter(row => row.status === 'ready').map(row => [row.ghsa, row]));
  const same = row => rows.get(row.ghsa)?.diff_sha256 === row.diff_sha256 && JSON.stringify(rows.get(row.ghsa).old) === JSON.stringify(row.old);
  if (extra.schema !== HUNT_SOURCES_SCHEMA || extra.manifest_cases_sha256 !== index.manifest_cases_sha256 || ![...ready.values()].every(same))
    throw new HunterUsageError('--callers-index sources differ from --hunt-index');
  return ghsa => loadCaseCallers(containedReader(workdir), rows.get(ghsa));
}

function loadCaseCallers(caseReader, row) {
  const parsed = row.callers_sha256 ? JSON.parse(caseReader(join(row.root, 'callers.json'), row.callers_sha256)) : null;
  if (row.callers_sha256 && parsed?.schema !== 'factory.hunt-callers.v1') throw new HunterUsageError('bad caller index');
  return parsed ? parsed.callers ?? {} : null;
}

// Cases with sources: harness-scored cases, plus any case the hunt index has ready sources for.
function huntedRows(score, hunt) {
  return need(score.cases, 'score has no cases').filter(row => row.status === 'scored' || hunt?.ready.has(row.ghsa));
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

// A case's sources, its files' text and its sink leads by path: what a verify packet is built from.
function caseEvidence(caseId, row, workdir, hunt, familyOf) {
  const sources = sourcesOf(caseId, row, workdir, hunt);
  return [sources, new Map(sources.paths.map(path => [path, sources.read(path).toString('utf8')])), sinkLeadsForRow(row, workdir, familyOf)];
}

function sinkLeadsForRow(row, workdir, familyOf) {
  const capture = row?.captures?.old, report = capture?.sarif;
  if (!report && !capture?.sarif_path && !capture?.report_path && !row?.family_alerts_in_changed_files) return new Map();
  if (!report?.path || !report.sha256) throw new HunterUsageError('missing retained SARIF path or digest');
  const bytes = containedReader(workdir)(report.path, report.sha256);
  const leads = sarifLeads(JSON.parse(bytes), rowPacketPaths(row));
  if (leads.some(lead => !familyOf(lead.rule))) throw new HunterUsageError('unresolved SARIF rule');
  if (row.family_alerts_in_changed_files && !leads.length) throw new HunterUsageError('empty SARIF contradicts score');
  return Map.groupBy(leads.flatMap(lead => familyOf(lead.rule).map(family => ({ ...lead, family }))), lead => lead.path);
}

function runPackets({ option, flag }) {
  const score = option.read('score');
  const workdir = need(option('workdir'), '--workdir is required'), dir = need(option('out-dir'), '--out-dir is required');
  const hunt = huntFor(option, score);
  const includeAnchors = !flag('no-anchors');
  const familyOf = includeAnchors && sinkFamilies(score);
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
  const file = option.read('items');
  if (file.schema !== 'factory.lead-hunter-items.v1' || !Array.isArray(file.items) || new Set(file.items.map(item => item.id)).size !== file.items.length) throw new HunterUsageError('--items must be a lead-hunter items file');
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
    const answers = (() => { try { return parseHunterAnswer(readJson(path, path), items); } catch (error) { throw new HunterUsageError(`${path}: ${error.message}`); } })();
    for (const item of items) findings[item.id] = answers.get(item.id);
  });
  const out = { schema: 'factory.lead-hunter-findings.v1', hunter: HUNTER_VERSION, items_sha256: option.digests.items, findings };
  writeOutput(option, out);
  return { items: file.items.length, findings: Object.values(findings).reduce((sum, list) => sum + list.length, 0) };
}

function loadFindings(option, file) {
  const merged = option.read('findings');
  if (merged.schema !== 'factory.lead-hunter-findings.v1') throw new HunterUsageError('--findings must be merged lead-hunter findings');
  if (merged.items_sha256 !== option.digests.items) throw new HunterUsageError('--findings were merged from a different items file');
  const answers = new Map(Object.entries(merged.findings ?? {}));
  if (answers.size !== file.items.length || file.items.some(item => !Array.isArray(answers.get(item.id))))
    throw new HunterUsageError('expected exactly one answer per hunter item');
  return answers;
}

const rate = (count, total) => ({ hits: count, of: total, rate: total ? Math.round(count / total * 10000) / 10000 : 0, wilson95: wilson(count, total) });

function fileLineReader(read) {
  const cache = new Map();
  return (path, lineNo) => (cache.get(path) ?? cache.set(path, read(path).toString('utf8').split('\n')).get(path))[lineNo - 1] ?? '';
}

function staticInfo(baseRow, row, context, inScope, families) {
  const keys = new Set();
  const collect = (entry, root, familyOf) => {
    const map = sinkLeadsForRow(entry, root, familyOf);
    for (const [path, items] of map) if (inScope(path)) {
      for (const it of items) if (families.includes(it.family)) keys.add([path, it.line, it.family].join('\0'));
    }
    return map.size > 0;
  };
  return { keys, baseHasSarif: collect(baseRow, context.baselineRoot, context.baselineFamilies),
    sinkHasSarif: collect(row, context.workdir, context.familyOf) };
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
  const st = staticInfo(scoredOrNull(baseRow), scoredOrNull(row), context, inScope, families);
  const novel = novelHunterLeads(leads, st.keys);
  const hunter_novel = armResult(novel === leads ? scored : scoreCase({ families, hunks, editedLines, oldFindings: novel, newFindings: [], rules: hunterRules(novel) }), chance);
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

function checkScope(file, hunt, score) {
  if (scopeOf(hunt) !== (file.scope ?? 'ecosystem')) throw new HunterUsageError('items and --hunt-index disagree on scope');
  if (file.manifest_cases_sha256 !== (score.manifest_cases_sha256 ?? null) || file.hunt_index_sha256 !== (hunt?.sha256 ?? null))
    throw new HunterUsageError('hunter cohort or source index changed');
}

function runEvaluate({ option }) {
  const sink = option.read('score');
  const baseline = option.read('baseline');
  if (sink.manifest_cases_sha256 !== baseline.manifest_cases_sha256) throw new HunterUsageError('baseline and sink scores come from different cohorts');
  const file = loadItems(option);
  const hunt = huntFor(option, sink);
  checkScope(file, hunt, sink);
  const baselineRoot = option('baseline-workdir', option('workdir'));
  const baselineFamilies = baseline.cases.some(row => row.captures?.old?.sarif) && sinkFamilies(baseline, true);
  const context = { baselineRoot, baselineFamilies, workdir: option('workdir'), hunt, top: positiveInt(option, 'top', HUNTER_LIMITS.findings),
    familyOf: sinkFamilies(sink), answers: loadFindings(option, file), byCase: Map.groupBy(file.items, item => item.case) };
  const { cases, ecosystemCases, unreadable } = evaluateRows(huntedRows(sink, hunt), new Map(baseline.cases.map(row => [row.ghsa, row])), context);
  const total = sink.cases.length;
  const subset = subsetSummary(option, cases, sink);
  const result = { schema: 'factory.lead-hunter-evaluation.v1', hunter_version: HUNTER_VERSION, notice: LEAD_NOTICE, top: context.top,
    scope: scopeOf(hunt), manifest_cases_sha256: sink.manifest_cases_sha256, inputs: { subset: null, 'hunt-index': null, ...option.digests },
    ...armSummary(cases, total), ...(hunt ? { ecosystem_scope: armSummary(ecosystemCases, total) } : {}), ...subset,
    status: file.unreadable_cases.length || unreadable.length ? 'INCOMPLETE' : 'COMPLETE',
    unreadable_cases: [...new Set([...file.unreadable_cases, ...unreadable])], cases };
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
  const subset = new Set(option.read('subset'));
  return { subset: armSummary(cases.filter(item => subset.has(item.case)), sink.cases.filter(row => subset.has(row.ghsa)).length) };
}

function armSummary(cases, total) {
  const arms = Object.fromEntries(Object.entries(ARMS).map(([name, pick]) => [name, armRate(cases, total, pick, CHANCE[name])]));
  return { registered: total, ...arms,
    hunter_lines_per_scored_case: cases.length ? Math.round(cases.reduce((sum, item) => sum + item.lines, 0) / cases.length * 100) / 100 : 0 };
}

// Confirmation packets carrying hunter_reason, file_header, enclosing_symbol, static_agreement & 1-hop callers.
function runVerifyPackets({ option }, second = false) {
  const file = second ? loadConfirmed(option) : loadItems(option);
  const answers = second ? null : loadFindings(option, file);
  const { score, rows, hunt, workdir } = reviewScope(option);
  if (!second) checkScope(file, hunt, score);
  const prior = second ? reviewPackets(option) : null;
  if (second && (file.inputs.packets !== prior.digest || file.inputs.score !== option.digests.score || file.inputs['hunt-index'] !== hunt?.sha256))
    throw new HunterUsageError('caller review inputs changed');
  const top = positiveInt(option, 'top', HUNTER_LIMITS.findings), familyOf = sinkFamilies(score);
  const packets = new Map(), skipped = [];
  for (const [caseId, items] of Map.groupBy(second ? file.needs_caller_lines : file.items, item => item.case)) {
    try {
      const [sources, caseFiles, sinkByPath] = caseEvidence(caseId, rows.get(caseId), workdir, hunt, familyOf);
      const leads = second ? items.map(line => ({ ...line, rule: 'hunter.' + line.families.join('-'),
        reason: prior.byId.get(line.id)?.hunter_reason })) : hunterLeads(items, answers, top, { normalize: true, readLine: fileLineReader(sources.read) });
      for (const lead of leads) {
        const packet = verifyPacket(caseId, lead, sources, caseFiles, sinkByPath, second ? WIDE_WINDOW : STAGES.elephant);
        addVerifyPacket(packets, second ? prior.bind('caller', packet) : packet);
      }
    } catch (error) { skipped.push(caseId + ': ' + error.message); }
  }
  const memory = second ? [] : routerMemory(option('memory'));
  writeOutput(option, { schema: 'factory.lead-router-packets.v1', stage: 'elephant', hunter: HUNTER_VERSION,
    manifest_cases_sha256: score.manifest_cases_sha256, inputs: option.digests, ...(second ? { pass: 2 } : {}), ...(memory.length ? { memory } : {}),
    unreadable_cases: skipped, unreadable_lines: [], packets: [...packets.values()] });
  return { packets: packets.size, unreadable_cases: skipped.length };
}

// Two hunter findings on one line become one packet carrying every family either named.
function addVerifyPacket(packets, packet) {
  const known = packets.get(packet.id);
  if (!known) { packets.set(packet.id, packet); return; }
  const ids = new Set(known.rules.map(rule => rule.id));
  known.rules = [...known.rules, ...packet.rules.filter(rule => !ids.has(rule.id))].sort((a, b) => (a.id < b.id ? -1 : 1));
  if (!known.hunter_reason && packet.hunter_reason) known.hunter_reason = packet.hunter_reason;
}

function verifyPacket(caseId, lead, sources, caseFiles, sinkByPath, window = STAGES.elephant) {
  const families = lead.rule.slice('hunter.'.length).split('-');
  const text = caseFiles.get(lead.path) ?? sources.read(lead.path).toString('utf8');
  const symbol = findEnclosingSymbol(text, lead.line);
  const callers = symbol ? leadCallers(sources, caseFiles, lead, symbol, window) : [];
  const callees = findSiblingCallees(caseFiles, lead.path, text, lead.line);
  const fileHeader = lead.line > window.before + 1 ? extractHeaderLines(text, 25) : [];
  const staticAgreement = (sinkByPath.get(normalizeLeadPath(lead.path)) ?? []).some(e => families.includes(e.family) && Math.abs(e.line - lead.line) <= 2);
  return {
    id: packetId(caseId, lead.path, lead.line), stage: 'elephant', path: lead.path, line: lead.line,
    rules: families.map(family => ({ id: `hunter.${family}`, family, tier: 'lead', message: `A first reviewer flagged this line as possible ${FAMILY_TEXT[family]}.` })),
    ...(lead.reason ? { hunter_reason: lead.reason } : {}), static_agreement: staticAgreement, ...(symbol ? { enclosing_symbol: symbol } : {}),
    ...(fileHeader.length ? { file_header: fileHeader.join('\n') } : {}), ...(callers.length ? { callers } : {}), ...(callees.length ? { callees } : {}),
    context: snippet(text, lead.line, window),
  };
}

const MAX_PACKET_CALLERS = 5, WIDE_WINDOW = Object.freeze({ before: 120, after: 120 });

// Callers of the enclosing symbol: own file outside the window, other fix files, then the repository index; one a file.
function leadCallers(sources, caseFiles, lead, symbol, window) {
  const local = findSiblingCallers(caseFiles, lead.path, symbol, { maxCallers: MAX_PACKET_CALLERS, self: { low: lead.line - window.before, high: lead.line + window.after } });
  const seen = new Set(local.map(hit => hit.path));
  return [...local, ...(sources.callers?.[symbol] ?? []).filter(hit => !seen.has(hit.path))].slice(0, MAX_PACKET_CALLERS);
}

function reviewScope(option) {
  const score = option.read('score'), hunt = huntFor(option, score);
  return { score, hunt, workdir: option('workdir'), rows: new Map(huntedRows(score).map(row => [row.ghsa, row])) };
}

function loadConfirmed(option) {
  const confirmed = option.read('confirmed');
  if (confirmed.schema !== 'factory.lead-hunter-confirmed.v2') throw new HunterUsageError('--confirmed must be lead-hunter confirm output');
  return confirmed;
}

function routerMemory(path) {
  try { return memoryFrom(path); } catch (error) { throw new HunterUsageError(error.message); }
}

// Hunter lines of every case keyed by packet id, with their case and families.
function hunterLines(file, answers, top, { rows, workdir, hunt } = {}) {
  const lines = new Map();
  for (const [caseId, items] of Map.groupBy(file.items, item => item.case)) {
    let readLine = null;
    try { readLine = rows ? fileLineReader(sourcesOf(caseId, rows.get(caseId), workdir, hunt).read) : null; } catch { readLine = null; }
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

function reviewPackets(option) {
  const file = option.read('packets'), digest = option.digests.packets;
  const byId = new Map((file.packets ?? []).map(p => [p.id, p]));
  if (file.schema !== 'factory.lead-router-packets.v1' || file.stage !== 'elephant' || file.pass === 2
      || byId.size !== file.packets?.length || file.packets.some(p => p.stage !== 'elephant'))
    throw new HunterUsageError('--packets must be unique first-pass elephant packets');
  const bind = (role, { id, ...body }) => ({ ...body, parent_id: id, id: sha256(JSON.stringify([role, digest, id, body])) });
  return { file, digest, byId, bind };
}

function reviewVerdicts(option) {
  const packets = reviewPackets(option), keys = [...packets.byId.keys()];
  const verdicts = parseVerdictsSafe(option, 'elephant', keys);
  const reconcile = (name, role, ids) => {
    const batch = option.read(role + '-packets');
    if (batch.schema !== packets.file.schema || batch.manifest_cases_sha256 !== packets.file.manifest_cases_sha256 ||
        (role === 'caller' ? batch.pass !== 2 || batch.stage !== 'elephant' : batch.stage !== 'falsify'))
      throw new HunterUsageError('invalid ' + role + ' packet set');
    const expected = new Set(ids), keyed = new Map();
    for (const { id, parent_id, ...body } of batch.packets) {
      if (!expected.delete(parent_id) || id !== packets.bind(role, { ...body, id: parent_id }).id)
        throw new HunterUsageError('unknown packet or changed ' + role + ' evidence');
      keyed.set(parent_id, id);
    }
    if (expected.size) throw new HunterUsageError('missing ' + role + ' packets');
    const answers = parseVerdictsSafe(option, name, [...keyed.values()]);
    return new Map(ids.map(key => [key, answers.get(keyed.get(key))]));
  };
  if (option('second-elephant')) {
    const unclear = keys.filter(k => verdicts.get(k) === 'UNCLEAR');
    for (const [key, label] of reconcile('second-elephant', 'caller', unclear)) verdicts.set(key, label);
  }
  return { packets, verdicts, reconcile };
}

// With --score each survivor carries the caller pass's evidence (wide window, every caller); else the first-pass packet.
function runFalsifyPackets({ option }) {
  const { packets, verdicts } = reviewVerdicts(option);
  const widen = option('score') ? widenedPackets(option, packets) : null;
  const survivors = packets.file.packets.filter(p => verdicts.get(p.id) === 'TP')
    .map(p => packets.bind('falsify', { ...(widen?.(p) ?? p), stage: 'falsify' }));
  writeOutput(option, { ...packets.file, stage: 'falsify', ...(widen ? { window: WIDE_WINDOW } : {}), packets: survivors });
  return { packets: survivors.length, source_packets: packets.byId.size, widened: Boolean(widen) };
}

function widenedPackets(option, packets) {
  const { score, hunt, workdir, rows, lines } = boundLines(option, packets), familyOf = sinkFamilies(score), cases = new Map();
  return packet => {
    const line = need(lines.get(packet.id), 'packet lines do not match hunter findings');
    if (!cases.has(line.case)) cases.set(line.case, caseEvidence(line.case, rows.get(line.case), workdir, hunt, familyOf));
    const lead = { path: packet.path, line: packet.line, rule: 'hunter.' + packet.rules.map(rule => rule.family).join('-'), reason: packet.hunter_reason };
    const wide = verifyPacket(line.case, lead, ...cases.get(line.case), WIDE_WINDOW);
    if (wide.id !== packet.id) throw new HunterUsageError('widened packet differs from its first-pass line');
    return { ...wide, rules: packet.rules, static_agreement: packet.static_agreement };
  };
}

// Hunter lines of the run the packets were built from, keyed by packet id, after the cohort and input checks.
function boundLines(option, packets) {
  const file = loadItems(option), answers = loadFindings(option, file), scope = reviewScope(option);
  checkScope(file, scope.hunt, scope.score);
  if (packets.file.manifest_cases_sha256 !== scope.score.manifest_cases_sha256 ||
      ['items', 'findings', 'score', 'hunt-index'].some(k => packets.file.inputs?.[k] !== option.digests[k]))
    throw new HunterUsageError('packet cohort or input mismatch');
  return { ...scope, unreadable: file.unreadable_cases, lines: hunterLines(file, answers, positiveInt(option, 'top', HUNTER_LIMITS.findings), scope) };
}

function runConfirm({ option }) {
  const { packets, verdicts, reconcile } = reviewVerdicts(option);
  const { score, hunt, workdir, rows, unreadable, lines: byId } = boundLines(option, packets);
  const familiesOf = new Map(score.cases.map(r => [r.ghsa, r.families ?? familiesFor(r.cwes ?? [])])), lines = [...byId.values()];
  if (lines.length !== verdicts.size || lines.some(line => !verdicts.has(line.id))) throw new HunterUsageError('packet lines do not match hunter findings');
  const hunks = new Map(), withHunk = line => ({ ...line, fix_hunk: hunks.get(line.id)
    ?? hunks.set(line.id, fixHunkHit(line, rows.get(line.case), familiesOf.get(line.case) ?? [], workdir, hunt)).get(line.id) });
  const tpLines = lines.filter(l => verdicts.get(l.id) === 'TP').map(withHunk), fPath = option('falsifier');
  const falsified = fPath ? reconcile('falsifier', 'falsify', tpLines.map(l => l.id)) : null;
  const confirmed = falsified ? tpLines.filter(l => falsified.get(l.id) === 'TP') : tpLines;
  const disputed = falsified ? tpLines.filter(l => falsified.get(l.id) === 'UNCLEAR') : [];
  const falsifierRejected = falsified ? tpLines.filter(l => falsified.get(l.id) === 'FP').length : 0;
  const needsCaller = [...lines.filter(l => verdicts.get(l.id) === 'UNCLEAR').map(withHunk), ...disputed];
  const cases = new Set(confirmed.filter(l => l.fix_hunk).map(l => l.case)), regCount = score.cases.length;
  const out = { schema: 'factory.lead-hunter-confirmed.v2', hunter: HUNTER_VERSION, scope: scopeOf(hunt), consensus: Boolean(fPath),
    unreadable_cases: [...new Set([...unreadable, ...packets.file.unreadable_cases])],
    registered: regCount, confirmed_fix_hunk_recall: rate(cases.size, regCount), inputs: option.digests,
    verified: lines.length, labels: Object.fromEntries(['TP', 'FP', 'UNCLEAR'].map(lbl => [lbl, lines.filter(l => verdicts.get(l.id) === lbl).length])),
    ...(fPath ? { falsifier_rejected: falsifierRejected, disputed: disputed.length } : {}),
    confirmed: confirmed.length, fix_hunk_lines: confirmed.filter(l => l.fix_hunk).length,
    needs_caller: needsCaller.length, advisories_with_confirmed_fix_hunk: [...cases].sort(),
    funnel: confirmFunnel(lines.map(withHunk), verdicts, falsified), lines: confirmed, needs_caller_lines: needsCaller };
  writeOutput(option, out);
  return { verified: out.verified, confirmed: out.confirmed, fix_hunk_lines: out.fix_hunk_lines, advisories: cases.size, ...(fPath ? { falsifier_rejected: falsifierRejected, disputed: disputed.length } : {}) };
}

// Fix-hunk cases at each stage; a lost case counts under the best label its fix-hunk lines reached where it stopped.
function confirmFunnel(lines, verdicts, falsified) {
  const lost = { verify_fp: 0, verify_unclear: 0, ...(falsified ? { falsifier_fp: 0, falsifier_unclear: 0 } : {}) };
  const passes = (caseLines, label, stage) => {
    const got = new Set(caseLines.map(line => label.get(line.id)));
    if (!got.has('TP')) lost[`${stage}_${got.has('UNCLEAR') ? 'unclear' : 'fp'}`] += 1;
    return got.has('TP');
  };
  const leads = [...Map.groupBy(lines.filter(line => line.fix_hunk), line => line.case).values()];
  const verified = leads.filter(caseLines => passes(caseLines, verdicts, 'verify')).map(caseLines => caseLines.filter(line => verdicts.get(line.id) === 'TP'));
  const confirmed = falsified ? verified.filter(tp => passes(tp, falsified, 'falsifier')) : verified;
  return { lead_cases: leads.length, verified_cases: verified.length, confirmed_cases: confirmed.length, lost };
}

function parseVerdictsSafe(option, name, ids) {
  let parsed;
  try { parsed = parseVerdicts(option.read(name), ids); } catch (error) { throw new HunterUsageError(`--${name}: ${error.message}`); }
  if (parsed.missing.length) throw new HunterUsageError(`${parsed.missing.length} hunter lines have no ${name} verdict (first ${parsed.missing[0]}); rerun that batch`);
  return parsed.verdicts;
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
    for (const line of row.confirmed ?? []) addConfirmed(lines, { ...line, case: row.case }, 'sink', line.rules.flatMap(id => familyOf(id) ?? []));
  }
  for (const line of hunterConfirmed.lines ?? []) addConfirmed(lines, line, 'hunter', line.families);
  return [...lines.values()];
}

function sinkFamilies(score, baseline = false) {
  const path = baseline ? RULES_PATH.replace('sink-coverage', 'pattern-limited') : RULES_PATH;
  const text = readFileSync(path, 'utf8');
  if (score?.ruleset_sha256 && score.ruleset_sha256 !== sha256(text)) throw new HunterUsageError('score ruleset differs');
  const resolve = ruleResolver(Object.entries(ruleFamilies(text)).map(([id, families]) => ({ id, families })));
  const cache = new Map();
  return id => {
    if (!cache.has(id)) cache.set(id, resolve(id)?.families);
    return cache.get(id);
  };
}

function labelItem(entry, index, read) {
  return { id: `L${String(index + 1).padStart(3, '0')}`, path: entry.path, line: entry.line,
    leads: entry.families.map(family => ({ family, text: FAMILY_TEXT[family] })), context: snippet(read(entry.path).toString('utf8'), entry.line, { before: 30, after: 30 }) };
}

function runPrecisionPackets({ option }) {
  const evaluation = option.read('router-evaluation');
  const hunterConfirmed = loadConfirmed(option), seed = need(option('seed'), '--seed is required');
  const { rows, workdir, hunt } = reviewScope(option);
  if (hunterConfirmed.inputs.score !== option.digests.score || hunterConfirmed.inputs['hunt-index'] !== hunt?.sha256)
    throw new HunterUsageError('precision inputs differ from confirmed scope');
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
    inputs: { router_evaluation: option.digests['router-evaluation'], confirmed: option.digests.confirmed, score: option.digests.score, 'hunt-index': hunt?.sha256 },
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
  const key = option.read('key');
  if (key.schema !== 'factory.lead-precision-key.v1') throw new HunterUsageError('--key must be a lead-precision key');
  const raw = option.read('labels');
  const labels = raw.final ?? raw;
  const missing = key.items.filter(entry => !['TP', 'FP', 'UNCLEAR'].includes(labels[entry.label_id]));
  if (missing.length) throw new HunterUsageError(`${missing.length} drawn lines have no final label (first ${missing[0].label_id})`);
  const result = { schema: 'factory.lead-precision-result.v1', seed: key.seed, population: key.population, drawn: key.drawn,
    inputs: option.digests,
    confirmed: laneRate(key.items, labels, null), sink: laneRate(key.items, labels, 'sink'), hunter: laneRate(key.items, labels, 'hunter') };
  writeOutput(option, result);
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
  'caller-packets': args => runVerifyPackets(args, true), 'falsify-packets': runFalsifyPackets, confirm: runConfirm, 'precision-packets': runPrecisionPackets, precision: runPrecision };
/** One-line usage; the file header documents each command. */
export const HUNTER_USAGE = 'Usage: node scripts/lead_hunter_cli.mjs packets|merge|evaluate|verify-packets|caller-packets|falsify-packets|confirm|precision-packets|precision';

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
