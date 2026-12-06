// Sink-coverage lane: rule-file checks, fixture controls and lead triage.
// The lane is high recall by design. Its alerts are candidate leads for the
// review/model lane, never findings on their own; triage decides what a
// reviewer reads first and says why a family produced nothing.
import { createHash } from 'node:crypto';
import { FAMILIES, familiesFor } from './recall_harness.mjs';
import { readRuleMetadata, PARSER_LANGUAGE, sarifPath } from './recall_coverage.mjs';

export const RULES_PATH = 'deploy/deep-adapters/rules/semgrep-sink-coverage.yml';
export const PROFILE_PATH = 'deploy/deep-adapters/profiles/semgrep-sink-coverage.json';
export const CONTROLS_DIR = 'deploy/deep-adapters/rules/tests/sink-coverage';
export const PRIORS_PATH = 'deploy/deep-adapters/rules/sink-coverage-priors.json';
export const TIERS = Object.freeze({ 'sink-coverage': 2, lead: 0 });
const KNOWN_LANGUAGES = new Set(Object.values(PARSER_LANGUAGE));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// Rule-file contract: unique ids, one recall family per rule, a declared
// tier, LOW confidence, parser languages only, and a pinned profile hash.
export function checkRuleFile(rulesText, profile, parsed = readRuleMetadata(rulesText)) {
  if (!Array.isArray(parsed) || !parsed.length) return { problems: ['Rules are not parseable YAML'], rules: [] };
  const tiers = tierById(rulesText);
  const problems = [...profileProblems(rulesText, profile), ...parsed.flatMap(rule => ruleProblems(rule, tiers))];
  if (!/^\s*confidence: LOW\s*$/m.test(rulesText) || /^\s*confidence: (MEDIUM|HIGH)\s*$/m.test(rulesText)) {
    problems.push('Every sink-coverage rule must declare LOW confidence');
  }
  const messages = messageById(rulesText);
  return { problems, rules: parsed.map(rule => ({ ...rule, family: familiesFor(rule.cwes)[0], tier: tiers.get(rule.id),
    message: messages.get(rule.id) ?? null })) };
}

/**
 * Each rule's one-line message, read from the rule text like its tier.
 */
export function messageById(rulesText) {
  const messages = new Map();
  let current = null;
  for (const line of rulesText.split('\n')) {
    const id = line.match(/^\s*- id: (\S+)\s*$/);
    if (id) current = id[1];
    const message = line.match(/^\s+message: (.+?)\s*$/);
    if (message && current && !messages.has(current)) messages.set(current, message[1].replace(/^(['"])(.*)\1$/, '$2'));
  }
  return messages;
}

function profileProblems(rulesText, profile) {
  const problems = [];
  if (profile?.ruleset_sha256 !== sha256(rulesText)) problems.push('Profile ruleset_sha256 differs from the rules file');
  if (profile?.mode !== 'sink-coverage') problems.push('Profile mode must be sink-coverage');
  return problems;
}

function ruleProblems(rule, tiers) {
  const checks = [
    [rule.cwes.length === 1 && familiesFor(rule.cwes).length === 1, 'needs exactly one CWE in a recall family'],
    [rule.languages.length > 0 && rule.languages.every(language => KNOWN_LANGUAGES.has(language)), 'languages must be parser languages'],
    [tiers.get(rule.id) in TIERS, 'tier must be sink-coverage or lead'],
    [(tiers.get(rule.id) === 'lead') === (rule.id.split('.').at(-2) === 'lead'), 'tier lead must match a lead.* id'],
    [rule.excludes.length > 0, 'needs the shared test/vendor excludes'],
  ];
  return checks.filter(([ok]) => !ok).map(([, message]) => `${rule.id}: ${message}`);
}

// Tier is read from the rule text so the shared Python metadata reader stays unchanged.
export function tierById(rulesText) {
  const tiers = new Map();
  let current = null;
  for (const line of rulesText.split('\n')) {
    const id = line.match(/^\s*- id: (\S+)\s*$/);
    if (id) current = id[1];
    const tier = line.match(/^\s+tier: (\S+)\s*$/);
    if (tier && current) tiers.set(current, tier[1]);
  }
  return tiers;
}

// Fixture annotations: the line after "ruleid: X" must raise X, the line after
// "ok: X" must not. Comment markers are # or //.
export function parseControls(name, text) {
  const controls = [];
  const lines = text.split('\n');
  lines.forEach((line, index) => {
    const match = line.match(/(?:#|\/\/)\s*(ruleid|ok):\s*([\w.-]+)\s*$/);
    if (match) controls.push({ file: name, line: index + 2, kind: match[1], rule: match[2] });
  });
  return controls;
}

export function verifyControls(controls, results, ruleIds) {
  const fired = new Set(results.map(({ file, line, rule }) => `${file}|${line}|${rule}`));
  const known = new Set(ruleIds);
  const failures = controls.map(control => controlFailure(control, known, fired)).filter(Boolean);
  const positive = new Set(controls.filter(control => control.kind === 'ruleid').map(control => control.rule));
  return [...failures, ...ruleIds.filter(id => !positive.has(id)).map(id => `${id} has no positive control`)];
}

function controlFailure(control, known, fired) {
  const where = `${control.file}:${control.line}`;
  if (!known.has(control.rule)) return `${where} names unknown rule ${control.rule}`;
  const hit = fired.has(`${control.file}|${control.line}|${control.rule}`);
  if (control.kind === 'ruleid' && !hit) return `${where} ${control.rule} did not fire`;
  if (control.kind === 'ok' && hit) return `${where} ${control.rule} fired on a safe control`;
  return null;
}

// ---------------- Lead triage (observer) ----------------
// A lead is { rule, path, line }. Rules map to { id, family, tier }.
// Options:
//   hunks     Map(path -> Set(line)) to scope review to a change (PR review).
//   families  recall families the reviewer is checking; matching leads rank first.
//   priors    Map(ruleId -> weight) learned from labelled leads (see rulePriors).
//   budget    how many distinct lines a reviewer reads; the rest are counted as deferred.
// Malformed or unknown leads never throw: they are counted under `ignored`.
const AGREEMENT_CAP = 4;

export function normalizeLeadPath(path) {
  return String(path).replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/^\/+/, '');
}

export function ruleResolver(rules) {
  const exact = new Map(rules.map(rule => [rule.id, rule]));
  const ids = [...exact.keys()].sort((a, b) => b.length - a.length);
  // OpenGrep prefixes check ids with the config path; resolve by dotted suffix.
  return id => exact.get(id) ?? exact.get(ids.find(known => typeof id === 'string' && id.endsWith(`.${known}`)));
}

export function triageLeads(leads, rules, { hunks = null, families = null, priors = null, budget = 5, window = 3, density = 0.5 } = {}) {
  if (!Number.isInteger(budget) || budget < 1) throw new Error('budget must be a positive integer');
  const { byLine, ignored } = collectLeadLines(leads, ruleResolver(rules), priors);
  const context = { window, density, focus: families?.length ? new Set(families) : null,
    hunks: hunks ? new Map([...hunks].map(([path, lines]) => [normalizeLeadPath(path), lines])) : null };
  const scored = [...Map.groupBy([...byLine.values()], entry => entry.path)]
    .flatMap(([path, entries]) => scoreFile(path, entries, context));
  // Code-unit path order, not localeCompare: the ranking must not depend on the machine's locale.
  scored.sort((a, b) => b.score - a.score || compareCodeUnits(a.path, b.path) || a.line - b.line);
  return { review: scored.slice(0, budget), deferred: Math.max(scored.length - budget, 0), total: scored.length, ignored };
}

function compareCodeUnits(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function validLead(lead) {
  return Boolean(lead) && typeof lead.path === 'string' && lead.path.length > 0 && Number.isInteger(lead.line) && lead.line >= 1;
}

function collectLeadLines(leads, resolve, priors) {
  const ignored = { unknown_rule: 0, malformed: 0, duplicate: 0 };
  const byLine = new Map();
  for (const lead of Array.isArray(leads) ? leads : []) {
    const outcome = addLead(byLine, lead, resolve, priors);
    if (outcome) ignored[outcome] += 1;
  }
  return { byLine, ignored };
}

function addLead(byLine, lead, resolve, priors) {
  if (!validLead(lead)) return 'malformed';
  const rule = resolve(lead.rule);
  if (!rule) return 'unknown_rule';
  const path = normalizeLeadPath(lead.path);
  const key = `${path}|${lead.line}`;
  const entry = byLine.get(key) ?? { path, line: lead.line, rules: new Set(), families: new Set(), tier: 0, prior: -Infinity };
  if (entry.rules.has(rule.id)) return 'duplicate';
  entry.rules.add(rule.id);
  entry.families.add(rule.family);
  entry.tier = Math.max(entry.tier, TIERS[rule.tier] ?? 0);
  entry.prior = Math.max(entry.prior, priors?.get(rule.id) ?? 0);
  byLine.set(key, entry);
  return null;
}

function scoreFile(path, entries, context) {
  entries.sort((a, b) => a.line - b.line);
  const changed = context.hunks?.get(path) ?? null;
  const fileContext = { ...context, changed, changedLines: changed ? [...changed].sort((a, b) => a - b) : [], size: entries.length };
  let low = 0;
  return entries.map(entry => {
    while (entries[low].line < entry.line - context.window) low += 1;
    return scoreLine(path, entry, agreeingRules(entries, low, entry.line + context.window), fileContext);
  });
}

function agreeingRules(entries, low, last) {
  const agreeing = new Set();
  for (let other = low; other < entries.length && entries[other].line <= last; other += 1) {
    for (const id of entries[other].rules) agreeing.add(id);
  }
  return agreeing;
}

function scoreLine(path, entry, agreeing, context) {
  const parts = [
    entry.tier ? [entry.tier, 'ast-sink'] : null,
    agreeing.size > 1 ? [Math.min(agreeing.size - 1, AGREEMENT_CAP), `${agreeing.size}-rule-agreement`] : null,
    entry.prior ? [entry.prior, 'rule-yield'] : null,
    context.density && context.size > 1 ? [-context.density * Math.log2(context.size), 'busy-file'] : null,
    focusPart(entry, context.focus),
    diffPart(entry.line, context),
  ].filter(Boolean);
  const score = parts.reduce((sum, [value]) => sum + value, 0);
  return { path, line: entry.line, rules: [...entry.rules].sort(), families: [...entry.families].sort(),
    score: Math.round(score * 1000) / 1000, reasons: parts.map(([, reason]) => reason) };
}

function focusPart(entry, focus) {
  if (!focus) return null;
  return [...entry.families].some(family => focus.has(family)) ? [4, 'family-focus'] : [-4, 'other-family'];
}

function diffPart(line, { hunks, changed, changedLines }) {
  if (!hunks) return null;
  if (!changed) return [-2, 'outside-diff'];
  if (changed.has(line)) return [3, 'on-changed-line'];
  return nearest(changedLines, line) <= 5 ? [1, 'near-change'] : null;
}

function nearest(sorted, line) {
  let low = 0, high = sorted.length - 1, best = Infinity;
  while (low <= high) {
    const mid = (low + high) >> 1;
    best = Math.min(best, Math.abs(sorted[mid] - line));
    if (sorted[mid] < line) low = mid + 1; else high = mid - 1;
  }
  return best;
}

// Per-rule weight from labelled leads: smoothed log-odds of a lead being a
// true localization, relative to the pooled rate. Rules with little evidence
// stay near zero, so an unseen rule is neither promoted nor buried.
export function rulePriors(labelled, { strength = 20, scale = 1 } = {}) {
  const totals = new Map();
  let hits = 0, all = 0;
  for (const { rule, good } of labelled) {
    const row = totals.get(rule) ?? { hits: 0, all: 0 };
    row.hits += good ? 1 : 0; row.all += 1; totals.set(rule, row);
    hits += good ? 1 : 0; all += 1;
  }
  const base = (hits + 1) / (all + 2);
  const priors = new Map();
  for (const [rule, row] of totals) {
    const rate = (row.hits + strength * base) / (row.all + strength);
    priors.set(rule, Math.round(scale * Math.log(rate / base) * 1000) / 1000);
  }
  return priors;
}

// Priors are bound to the exact ruleset bytes. A stale, missing or malformed
// priors file degrades to unweighted triage instead of failing the review.
export function loadPriors(priorsText, rulesText, ruleIds) {
  let data;
  try { data = JSON.parse(priorsText); } catch { return { priors: null, warning: 'priors file is unreadable; triage is unweighted' }; }
  if (data?.schema !== 'factory.sink-coverage-priors.v1') return { priors: null, warning: 'priors schema differs; triage is unweighted' };
  if (data.ruleset_sha256 !== sha256(rulesText)) return { priors: null, warning: 'priors were fitted to other rules; triage is unweighted' };
  const known = new Set(ruleIds);
  const entries = Object.entries(data.priors ?? {}).filter(([id, weight]) => known.has(id) && Number.isFinite(weight));
  return { priors: new Map(entries.map(([id, weight]) => [id, Math.max(-3, Math.min(3, weight))])), warning: null };
}

// Why a family produced no lead: no in-language file in scope, no sink of that
// family anywhere in scope, or sinks exist but none inside the changed lines.
export function silenceReport(families, leads, rules, { files = [], hunks = null } = {}) {
  const resolve = ruleResolver(rules);
  const scope = {
    rules, files,
    leads: (Array.isArray(leads) ? leads : []).filter(lead => lead && typeof lead.path === 'string' && Number.isInteger(lead.line))
      .map(lead => ({ ...lead, path: normalizeLeadPath(lead.path), family: resolve(lead.rule)?.family })),
    hunks: hunks ? new Map([...hunks].map(([path, lines]) => [normalizeLeadPath(path), lines])) : null,
    covered: new Set(rules.flatMap(rule => rule.languages)),
    languages: new Set(files.map(path => PARSER_LANGUAGE[path.split('.').pop()?.toLowerCase()]).filter(Boolean)),
  };
  return families.map(family => familySilence(family, scope));
}

function familySilence(family, { rules, files, leads, hunks, covered, languages }) {
  const familyLeads = leads.filter(lead => lead.family === family);
  if (!files.length || ![...languages].some(language => covered.has(language))) return { family, reason: 'no_supported_language_in_scope' };
  if (!rules.some(rule => rule.family === family && rule.languages.some(language => languages.has(language)))) {
    return { family, reason: 'no_rule_for_family_in_scope_languages' };
  }
  if (!familyLeads.length) return { family, reason: 'no_family_sink_in_scope' };
  if (hunks && !familyLeads.some(lead => hunks.get(lead.path)?.has(lead.line))) {
    return { family, reason: 'family_sinks_outside_changed_lines', leads: familyLeads.length };
  }
  return { family, reason: 'leads_present', leads: familyLeads.length };
}

/**
 * Leads from a SARIF report. URIs are decoded exactly as the recall harness decodes them
 * (`sarifPath`), using the case's retained source paths to settle literal-versus-encoded names.
 */
export function sarifLeads(sarif, packetPaths = null) {
  const runs = sarif?.runs;
  if (!Array.isArray(runs) || !runs.length || runs.some(run => !Array.isArray(run?.results))) throw new Error('Invalid SARIF report');
  return runs.flatMap(run => run.results).map(result => {
    const location = result.locations?.[0]?.physicalLocation;
    const uri = location?.artifactLocation?.uri;
    return { rule: result.ruleId, path: typeof uri === 'string' ? sarifPath(uri, packetPaths) : null, line: location?.region?.startLine };
  }).filter(lead => typeof lead.rule === 'string' && typeof lead.path === 'string' && Number.isInteger(lead.line));
}

/** Source paths retained for a scored case's old side; settles SARIF URI decoding. */
export function rowPacketPaths(row) {
  const packets = row?.source_packets?.old;
  return Array.isArray(packets) ? new Set(packets.map(item => normalizeLeadPath(item.path))) : null;
}

// side "old" scores advisory fixes (lines the fix removed or touched);
// side "new" scopes review of a proposed change.
export function diffHunks(diff, side = 'old') {
  const hunks = new Map();
  const [marker, prefix, pattern] = side === 'new' ? ['+++ ', '+++ b/', /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? /]
    : ['--- ', '--- a/', /^@@ -(\d+)(?:,(\d+))? /];
  let current = null;
  for (const line of diff.split('\n')) {
    if (line.startsWith(marker)) current = line.startsWith(prefix) ? line.slice(prefix.length) : null;
    const match = current ? line.match(pattern) : null;
    if (match) addHunk(hunks, current, Number(match[1]), Number(match[2] ?? 1));
  }
  return hunks;
}

function addHunk(hunks, path, start, count) {
  const set = hunks.get(path) ?? new Set();
  for (let offset = 0; offset < Math.max(count, 1); offset += 1) set.add(start + offset);
  hunks.set(path, set);
}

// ---------------- Registered evaluation ----------------
export function wilson(hits, total, z = 1.959964) {
  if (!total) return [0, 0];
  const p = hits / total, d = 1 + z * z / total;
  const centre = (p + z * z / (2 * total)) / d;
  const half = z * Math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d;
  return [Math.max(0, centre - half), Math.min(1, centre + half)].map(value => Math.round(value * 10000) / 10000);
}

// Reads a recall_harness score for the sink-coverage rules (and optionally the
// baseline detector's score on the same manifest) and reports strict recall,
// the union, and how many advisories a reviewer reaches within each triage
// budget. Every registered case stays in the denominator.
export function evaluateScores(candidate, { baseline = null, rules, readSarif, budgets = [1, 3, 5, 10], priors = null } = {}) {
  const rows = candidate?.cases;
  if (!Array.isArray(rows) || !rows.length) throw new Error('Candidate score has no cases');
  if (baseline && baseline.manifest_cases_sha256 !== candidate.manifest_cases_sha256) throw new Error('Baseline scored a different manifest');
  const baseHits = new Set((baseline?.cases ?? []).filter(row => row.hunk_hit).map(row => row.ghsa));
  const scoredRows = rows.filter(row => row.status === 'scored');
  const reach = Object.fromEntries(budgets.map(budget => [budget, 0]));
  const failures = [];
  for (const row of scoredRows.filter(item => item.hunk_hit)) {
    const reached = triageReach(row, { rules, readSarif, budgets, priors });
    if (typeof reached === 'string') failures.push(`${row.ghsa}: ${reached}`);
    else for (const budget of reached) reach[budget] += 1;
  }
  const total = rows.length;
  const alerts = scoredRows.reduce((sum, row) => sum + (row.alerts_in_changed_files ?? 0), 0);
  const rate = count => ({ hits: count, of: total, rate: Math.round(count / total * 10000) / 10000, wilson95: wilson(count, total) });
  const union = rows.filter(row => row.hunk_hit || baseHits.has(row.ghsa)).length;
  return { registered: total, scored: scoredRows.length, candidate: rate(rows.filter(row => row.hunk_hit).length),
    ...(baseline ? { baseline: rate(baseHits.size), union: rate(union) } : {}),
    triage_with_family_focus: Object.fromEntries(budgets.map(budget => [`top_${budget}`, rate(reach[budget])])),
    alerts_in_changed_files: alerts, alerts_per_scored_case: scoredRows.length ? Math.round(alerts / scoredRows.length * 100) / 100 : 0,
    unreadable_reports: failures };
}

// Budgets at which a reviewer reading triaged leads reaches a fix-hunk alert,
// or the reason the retained report could not be read.
function triageReach(row, { rules, readSarif, budgets, priors }) {
  const good = new Set((row.hunk_findings ?? []).map(([, path, line]) => `${normalizeLeadPath(path)}|${line}`));
  let leads;
  try { leads = sarifLeads(readSarif(row.captures?.old?.sarif?.path, row.captures?.old?.sarif?.sha256), rowPacketPaths(row)); }
  catch (error) { return error.message; }
  return budgets.filter(budget => triageLeads(leads, rules, { budget, priors, families: row.families })
    .review.some(item => good.has(`${item.path}|${item.line}`)));
}

export { FAMILIES };
