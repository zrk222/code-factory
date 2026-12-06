// Lead router: the Elephant-Goldfish verifier stage behind sink-coverage triage.
//
// 1. Triage (rules, priors, file busyness) ranks every lead deterministically.
// 2. Goldfish: a fast model judges each of the top leads alone, from a short
//    snippet, with no memory of other leads, so no earlier verdict anchors it.
// 3. Elephant: a stronger model re-judges only what the goldfish kept or could
//    not decide, with about 80 lines either side, each rule's track record and labelled
//    reference examples as memory.
// 4. Gate: lines both passes keep are read first; nothing is ever dropped.
//
// Model calls happen outside this module. It builds blinded packets, validates
// verdict files strictly, and routes deterministically, so a run can be
// replayed byte for byte from its packets and verdicts.
import { createHash } from 'node:crypto';
import { normalizeLeadPath, rowPacketPaths, ruleResolver, sarifLeads, triageLeads, wilson } from './sink_coverage.mjs';

export const ROUTER_VERSION = 'lead-router.v1';
export const LABELS = Object.freeze(['TP', 'FP', 'UNCLEAR']);
export const STAGES = Object.freeze({ goldfish: { before: 20, after: 20 }, elephant: { before: 80, after: 80 } });
export const LIMITS = Object.freeze({ verdicts: 20000, reason: 600, lineChars: 240, packets: 20000 });
// Route tiers, read in this order. Lower index is read first.
export const ROUTES = Object.freeze(['both-tp', 'elephant-tp', 'elephant-unclear', 'goldfish-unclear', 'goldfish-fp', 'elephant-fp']);
// Routes where the elephant confirmed the line: the "confirmed" tier.
export const CONFIRMED_ROUTES = Object.freeze(['both-tp', 'elephant-tp']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

/** Stable, versioned id for one reviewed line. */
export function packetId(caseId, path, line) {
  return `P${sha256(`${ROUTER_VERSION}|${caseId}|${normalizeLeadPath(path)}|${line}`).slice(0, 16)}`;
}

/**
 * Blinded context: numbered lines around the lead, marked with >>.
 */
export function snippet(text, line, { before, after }) {
  const lines = String(text).split('\n');
  if (!Number.isInteger(line) || line < 1 || line > lines.length) throw new Error('lead line is outside the file');
  const low = Math.max(1, line - before), high = Math.min(lines.length, line + after);
  const out = [];
  for (let n = low; n <= high; n += 1) {
    out.push(`${n === line ? '>>' : '  '} ${String(n).padStart(5)} | ${lines[n - 1].slice(0, LIMITS.lineChars)}`);
  }
  return out.join('\n');
}

/**
 * One packet per reviewed line. Packets name the file but never the repository, the advisory,
 * its CWE, the fix, hunk membership or the triage score. With `onError`, a line whose source
 * cannot be read is reported and skipped (its verdict is then missing, which routes as UNCLEAR);
 * without it the first such line throws.
 */
export function buildPackets(items, rules, readSource, { stage = 'goldfish', priors = null, onError = null } = {}) {
  const window = STAGES[stage];
  if (!window) throw new Error(`unknown router stage ${stage}`);
  if (!Array.isArray(items) || items.length > LIMITS.packets) throw new Error('packet items must be a bounded list');
  const resolve = ruleResolver(rules);
  const seen = new Set();
  const packets = [];
  for (const item of items) {
    const id = packetId(item.case, item.path, item.line);
    if (seen.has(id)) throw new Error(`duplicate packet ${id}`);
    seen.add(id);
    const ruleRows = item.rules.map(ruleId => describeRule(resolve(ruleId), ruleId, stage === 'elephant' ? priors : null));
    const context = packetContext(item, readSource, window, onError);
    if (context !== null) packets.push({ id, stage, path: normalizeLeadPath(item.path), line: item.line, rules: ruleRows, context });
  }
  return packets;
}

function packetContext(item, readSource, window, onError) {
  if (!onError) return snippet(readSource(item), item.line, window);
  try { return snippet(readSource(item), item.line, window); }
  catch (error) { onError(item, error); return null; }
}

function describeRule(rule, ruleId, priors) {
  if (!rule) throw new Error(`unknown rule ${ruleId}`);
  const out = { id: rule.id, cwe: rule.cwes[0], family: rule.family, tier: rule.tier, message: rule.message ?? null };
  if (priors) out.track_record = priors.get(rule.id) ?? 0;
  return out;
}

/**
 * Strict verdict files: a JSON array of {id, label, reason?, confidence?}.
 * Unknown ids, duplicates, bad labels or oversize reasons reject the file.
 */
export function parseVerdicts(value, packetIds) {
  const known = new Set(packetIds);
  if (!Array.isArray(value) || value.length > LIMITS.verdicts) throw new Error('verdicts must be a bounded JSON array');
  const verdicts = new Map();
  for (const row of value) verdicts.set(checkedVerdict(row, known, verdicts), row.label);
  const missing = packetIds.filter(id => !verdicts.has(id));
  return { verdicts, missing };
}

function checkedVerdict(row, known, verdicts) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('each verdict must be an object');
  if (!known.has(row.id)) throw new Error(`verdict for unknown packet ${String(row.id).slice(0, 40)}`);
  if (verdicts.has(row.id)) throw new Error(`duplicate verdict ${row.id}`);
  if (!LABELS.includes(row.label)) throw new Error(`verdict ${row.id} has label ${String(row.label).slice(0, 20)}`);
  const badReason = typeof row.reason !== 'string' || row.reason.length > LIMITS.reason;
  if (row.reason !== undefined && badReason) throw new Error(`verdict ${row.id} reason must be a short string`);
  return row.id;
}

/**
 * A missing goldfish verdict is treated as UNCLEAR (it goes on to the
 * elephant); a missing elephant verdict keeps the goldfish route.
 */
export function routeOf(goldfish, elephant) {
  const g = goldfish ?? 'UNCLEAR';
  if (g === 'FP') return 'goldfish-fp';
  if (elephant === 'TP') return g === 'TP' ? 'both-tp' : 'elephant-tp';
  if (elephant === 'UNCLEAR') return 'elephant-unclear';
  if (elephant === 'FP') return 'elephant-fp';
  return g === 'TP' ? 'elephant-unclear' : 'goldfish-unclear';
}

/**
 * Lines needing an elephant verdict: every goldfish TP or UNCLEAR, and missing ones.
 */
export function elephantQueue(lines, goldfish) {
  return lines.filter(line => (goldfish.get(line.id) ?? 'UNCLEAR') !== 'FP');
}

/** Orders triaged lines by route, then triage rank; nothing is dropped, only deferred past the budget. */
export function routeLeads(lines, goldfish, elephant, { budget = 5 } = {}) {
  if (!Number.isInteger(budget) || budget < 1) throw new Error('budget must be a positive integer');
  const routed = lines.map((line, rank) => ({ ...line, triage_rank: rank,
    route: routeOf(goldfish.get(line.id), elephant.get(line.id)) }));
  routed.sort((a, b) => ROUTES.indexOf(a.route) - ROUTES.indexOf(b.route) || a.triage_rank - b.triage_rank);
  const counts = Object.fromEntries(ROUTES.map(route => [route, routed.filter(line => line.route === route).length]));
  return { review: routed.slice(0, budget).map(line => ({ status: 'lead', ...line })), deferred: Math.max(routed.length - budget, 0), counts };
}

/**
 * The router's input for one case: triaged lines, no family focus, with ids.
 */
export function caseLines(caseId, leads, rules, { top = 15, priors = null } = {}) {
  return triageLeads(leads, rules, { budget: top, priors }).review
    .map(line => ({ id: packetId(caseId, line.path, line.line), case: caseId, ...line }));
}

/**
 * Registered evaluation over every scored case. Reports reach at each budget for triage (with
 * and without rule priors) and for the router, the confirmed tier, and each case's first
 * `review` routed lines (the population the precision sample is drawn from). Cases whose
 * report cannot be read, or that `unusable` (Map of case id to reason) excludes because its
 * packets could not be built, are listed, never silently dropped. `subset` (a Set of case ids)
 * adds the same figures over that subset.
 */
export function evaluateRouter(rows, { rules, priors, readSarif, goldfish, elephant, top = 15, budgets = [1, 3, 5, 10], review = 5, subset = null,
  unusable = new Map() }) {
  const context = { rules, priors, readSarif, goldfish, elephant, top, budgets, review };
  const cases = [], unreadable = [];
  for (const row of rows.filter(item => item.status === 'scored')) {
    const outcome = unusable.get(row.ghsa) ?? evaluateCase(row, context);
    if (typeof outcome === 'string') unreadable.push(`${row.ghsa}: ${outcome}`);
    else cases.push(outcome);
  }
  const result = { registered: rows.length, top, review_budget: review, ...reachSummary(cases, rows.length, budgets),
    confirmed: confirmedSummary(cases, rows.length) };
  if (subset) result.subset = subsetSummary(rows, cases, subset, budgets);
  return { ...result, cases, unreadable_reports: unreadable };
}

function evaluateCase(row, { rules, priors, readSarif, goldfish, elephant, top, budgets, review }) {
  const good = new Set(row.hunk_hit ? (row.hunk_findings ?? []).map(([, path, line]) => `${normalizeLeadPath(path)}|${line}`) : []);
  let leads;
  try { leads = sarifLeads(readSarif(row.captures?.old?.sarif?.path, row.captures?.old?.sarif?.sha256), rowPacketPaths(row)); }
  catch (error) { return error.message; }
  const lines = caseLines(row.ghsa, leads, rules, { top, priors });
  const unweighted = caseLines(row.ghsa, leads, rules, { top: Math.max(...budgets), priors: null });
  const routed = lines.length ? routeLeads(lines, goldfish, elephant, { budget: lines.length }).review : [];
  const hit = line => good.has(`${line.path}|${line.line}`);
  const reach = list => budgets.filter(budget => list.slice(0, budget).some(hit));
  const brief = line => ({ id: line.id, path: line.path, line: line.line, rules: line.rules, route: line.route, fix_hunk: hit(line) });
  return { case: row.ghsa, reached: { triage: reach(lines), unweighted: reach(unweighted), router: reach(routed) },
    review: routed.slice(0, review).map(brief), confirmed: routed.filter(line => CONFIRMED_ROUTES.includes(line.route)).map(brief) };
}

function reachSummary(cases, total, budgets) {
  const rates = arm => Object.fromEntries(budgets.map(budget =>
    [`top_${budget}`, rateOf(cases.filter(item => item.reached[arm].includes(budget)).length, total)]));
  return { triage_without_focus: rates('triage'), triage_without_priors: rates('unweighted'), router_without_focus: rates('router') };
}

function confirmedSummary(cases, total) {
  const lines = cases.flatMap(item => item.confirmed);
  return { lines: lines.length, fix_hunk_lines: lines.filter(line => line.fix_hunk).length,
    advisories_with_confirmed_fix_hunk: rateOf(cases.filter(item => item.confirmed.some(line => line.fix_hunk)).length, total) };
}

function subsetSummary(rows, cases, subset, budgets) {
  const total = rows.filter(row => subset.has(row.ghsa)).length;
  const inside = cases.filter(item => subset.has(item.case));
  return { registered: total, ...reachSummary(inside, total, budgets), confirmed: confirmedSummary(inside, total) };
}

function rateOf(count, total) {
  return { hits: count, of: total, rate: total ? Math.round(count / total * 10000) / 10000 : 0, wilson95: wilson(count, total) };
}

/**
 * Registered precision samples, ordered by sha256(seed|id) and blinded (no route, no fix-hunk
 * flag) so labellers judge the code alone; join back to the evaluation by id after labelling.
 * Population A is every evaluated case's routed review lines (first `size` kept). Population B
 * is every confirmed line not drawn into A (first `confirmed` kept).
 */
export function samplePrecision(cases, { seed, size = 200, confirmed = 0 }) {
  if (typeof seed !== 'string' || !seed) throw new Error('sample needs a registered seed');
  if (!Number.isInteger(size) || size < 1 || !Number.isInteger(confirmed) || confirmed < 0) throw new Error('sample size must be a positive integer');
  const blind = (item, line) => ({ id: line.id, case: item.case, path: line.path, line: line.line, rules: line.rules });
  const populationA = hashOrder(cases.flatMap(item => item.review.map(line => blind(item, line))), seed);
  const drawn = new Set(populationA.slice(0, size).map(row => row.id));
  const populationB = hashOrder(cases.flatMap(item => (item.confirmed ?? []).filter(line => !drawn.has(line.id)).map(line => blind(item, line))), seed);
  return { seed, population: populationA.length, size: Math.min(size, populationA.length), lines: populationA.slice(0, size),
    confirmed_population: populationB.length, confirmed_lines: populationB.slice(0, confirmed) };
}

function hashOrder(rows, seed) {
  const keyed = rows.map(row => ({ key: sha256(`${seed}|${row.id}`), row }));
  keyed.sort((a, b) => (a.key < b.key ? -1 : 1));
  return keyed.map(item => item.row);
}

/** Deterministic model batches: packets in file order, `size` per batch. */
export function splitPackets(packets, size) {
  if (!Array.isArray(packets) || !Number.isInteger(size) || size < 1) throw new Error('split needs packets and a positive batch size');
  const batches = [];
  for (let start = 0; start < packets.length; start += size) batches.push(packets.slice(start, start + size));
  return batches;
}

/** Joins batch verdict files, each checked strictly against its own batch, into one array in packet order. */
export function mergeVerdicts(batches, verdictFiles) {
  if (batches.length !== verdictFiles.length) throw new Error(`expected ${batches.length} verdict files, got ${verdictFiles.length}`);
  return batches.flatMap((batch, index) => {
    const ids = batch.map(packet => packet.id);
    const { verdicts } = parseVerdicts(verdictFiles[index], ids);
    const rows = new Map(verdictFiles[index].map(row => [row.id, row]));
    return ids.filter(id => verdicts.has(id)).map(id => rows.get(id));
  });
}
