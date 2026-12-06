// Lead router: the Elephant-Goldfish verifier stage behind sink-coverage triage.
//
// 1. Triage (rules, priors, file busyness) ranks every lead deterministically.
// 2. Goldfish: a fast model judges each of the top leads alone, from a short
//    snippet, with no memory of other leads, so no earlier verdict anchors it.
// 3. Elephant: a stronger model re-judges only what the goldfish kept or could
//    not decide, with the whole file, each rule's track record and labelled
//    reference examples as memory.
// 4. Gate: lines both passes keep are read first; nothing is ever dropped.
//
// Model calls happen outside this module. It builds blinded packets, validates
// verdict files strictly, and routes deterministically, so a run can be
// replayed byte for byte from its packets and verdicts.
import { createHash } from 'node:crypto';
import { normalizeLeadPath, ruleResolver, sarifLeads, triageLeads, wilson } from './sink_coverage.mjs';

export const ROUTER_VERSION = 'lead-router.v1';
export const LABELS = Object.freeze(['TP', 'FP', 'UNCLEAR']);
export const STAGES = Object.freeze({ goldfish: { before: 20, after: 20 }, elephant: { before: 80, after: 80 } });
export const LIMITS = Object.freeze({ verdicts: 20000, reason: 600, lineChars: 240, packets: 20000 });
// Route tiers, read in this order. Lower index is read first.
export const ROUTES = Object.freeze(['both-tp', 'elephant-tp', 'elephant-unclear', 'goldfish-unclear', 'goldfish-fp', 'elephant-fp']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export function packetId(caseId, path, line) {
  return `P${sha256(`${ROUTER_VERSION}|${caseId}|${normalizeLeadPath(path)}|${line}`).slice(0, 16)}`;
}

// Blinded context: numbered lines around the lead, marked with >>.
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

// One packet per reviewed line. Packets name the repository and file but never
// the advisory, its CWE, the fix, hunk membership or the triage score.
export function buildPackets(items, rules, readSource, { stage = 'goldfish', priors = null } = {}) {
  const window = STAGES[stage];
  if (!window) throw new Error(`unknown router stage ${stage}`);
  if (!Array.isArray(items) || items.length > LIMITS.packets) throw new Error('packet items must be a bounded list');
  const resolve = ruleResolver(rules);
  const seen = new Set();
  return items.map(item => {
    const id = packetId(item.case, item.path, item.line);
    if (seen.has(id)) throw new Error(`duplicate packet ${id}`);
    seen.add(id);
    const text = readSource(item);
    const packet = { id, stage, repository: item.repository ?? null, path: normalizeLeadPath(item.path), line: item.line,
      rules: item.rules.map(ruleId => describeRule(resolve(ruleId), ruleId, stage === 'elephant' ? priors : null)),
      context: snippet(text, item.line, window) };
    return packet;
  });
}

function describeRule(rule, ruleId, priors) {
  if (!rule) throw new Error(`unknown rule ${ruleId}`);
  const out = { id: rule.id, cwe: rule.cwes[0], family: rule.family, tier: rule.tier, message: rule.message ?? null };
  if (priors) out.track_record = priors.get(rule.id) ?? 0;
  return out;
}

// Strict verdict files: a JSON array of {id, label, reason?, confidence?}.
// Unknown ids, duplicates, bad labels or oversize reasons reject the file.
export function parseVerdicts(value, packetIds) {
  const known = new Set(packetIds);
  if (!Array.isArray(value) || value.length > LIMITS.verdicts) throw new Error('verdicts must be a bounded JSON array');
  const verdicts = new Map();
  for (const row of value) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('each verdict must be an object');
    if (!known.has(row.id)) throw new Error(`verdict for unknown packet ${String(row.id).slice(0, 40)}`);
    if (verdicts.has(row.id)) throw new Error(`duplicate verdict ${row.id}`);
    if (!LABELS.includes(row.label)) throw new Error(`verdict ${row.id} has label ${String(row.label).slice(0, 20)}`);
    if (row.reason !== undefined && (typeof row.reason !== 'string' || row.reason.length > LIMITS.reason)) {
      throw new Error(`verdict ${row.id} reason must be a short string`);
    }
    verdicts.set(row.id, row.label);
  }
  const missing = packetIds.filter(id => !verdicts.has(id));
  return { verdicts, missing };
}

// A missing goldfish verdict is treated as UNCLEAR (it goes on to the
// elephant); a missing elephant verdict keeps the goldfish route.
export function routeOf(goldfish, elephant) {
  const g = goldfish ?? 'UNCLEAR';
  if (g === 'FP') return 'goldfish-fp';
  if (elephant === 'TP') return g === 'TP' ? 'both-tp' : 'elephant-tp';
  if (elephant === 'UNCLEAR') return 'elephant-unclear';
  if (elephant === 'FP') return 'elephant-fp';
  return g === 'TP' ? 'elephant-unclear' : 'goldfish-unclear';
}

// Lines needing an elephant verdict: every goldfish TP or UNCLEAR, and missing ones.
export function elephantQueue(lines, goldfish) {
  return lines.filter(line => (goldfish.get(line.id) ?? 'UNCLEAR') !== 'FP');
}

export function routeLeads(lines, goldfish, elephant, { budget = 5 } = {}) {
  if (!Number.isInteger(budget) || budget < 1) throw new Error('budget must be a positive integer');
  const routed = lines.map((line, rank) => ({ ...line, triage_rank: rank,
    route: routeOf(goldfish.get(line.id), elephant.get(line.id)) }));
  routed.sort((a, b) => ROUTES.indexOf(a.route) - ROUTES.indexOf(b.route) || a.triage_rank - b.triage_rank);
  const counts = Object.fromEntries(ROUTES.map(route => [route, routed.filter(line => line.route === route).length]));
  return { review: routed.slice(0, budget).map(line => ({ status: 'lead', ...line })), deferred: Math.max(routed.length - budget, 0), counts };
}

// The router's input for one case: triaged lines, no family focus, with ids.
export function caseLines(caseId, leads, rules, { top = 15, priors = null } = {}) {
  return triageLeads(leads, rules, { budget: top, priors }).review
    .map(line => ({ id: packetId(caseId, line.path, line.line), case: caseId, ...line }));
}

// Registered evaluation: for every scored case, did the first `budget` lines
// a reviewer reads include a fix-hunk alert, with triage alone and with the router?
export function evaluateRouter(rows, { rules, priors, readSarif, goldfish, elephant, top = 15, budgets = [1, 3, 5, 10] }) {
  const total = rows.length;
  const reach = { triage: {}, router: {} };
  for (const budget of budgets) { reach.triage[budget] = 0; reach.router[budget] = 0; }
  const unreadable = [];
  for (const row of rows.filter(item => item.status === 'scored' && item.hunk_hit)) {
    const good = new Set((row.hunk_findings ?? []).map(([, path, line]) => `${normalizeLeadPath(path)}|${line}`));
    let leads;
    try { leads = sarifLeads(readSarif(row.captures?.old?.sarif?.path, row.captures?.old?.sarif?.sha256)); }
    catch (error) { unreadable.push(`${row.ghsa}: ${error.message}`); continue; }
    const lines = caseLines(row.ghsa, leads, rules, { top, priors });
    for (const budget of budgets) {
      if (lines.slice(0, budget).some(line => good.has(`${line.path}|${line.line}`))) reach.triage[budget] += 1;
      if (routeLeads(lines, goldfish, elephant, { budget }).review.some(line => good.has(`${line.path}|${line.line}`))) reach.router[budget] += 1;
    }
  }
  const rate = count => ({ hits: count, of: total, rate: Math.round(count / total * 10000) / 10000, wilson95: wilson(count, total) });
  return { registered: total, top, triage_without_focus: Object.fromEntries(budgets.map(b => [`top_${b}`, rate(reach.triage[b])])),
    router_without_focus: Object.fromEntries(budgets.map(b => [`top_${b}`, rate(reach.router[b])])), unreadable_reports: unreadable };
}
