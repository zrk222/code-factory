// Sink-coverage lane: rule-file checks, fixture controls and lead triage.
// The lane is high recall by design. Its alerts are candidate leads for the
// review/model lane, never findings on their own; triage decides what a
// reviewer reads first and says why a family produced nothing.
import { createHash } from 'node:crypto';
import { FAMILIES, familiesFor } from './recall_harness.mjs';
import { readRuleMetadata, PARSER_LANGUAGE } from './recall_coverage.mjs';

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
  const problems = [];
  if (!Array.isArray(parsed) || !parsed.length) return { problems: ['Rules are not parseable YAML'], rules: [] };
  if (profile?.ruleset_sha256 !== sha256(rulesText)) problems.push('Profile ruleset_sha256 differs from the rules file');
  if (profile?.mode !== 'sink-coverage') problems.push('Profile mode must be sink-coverage');
  const tiers = tierById(rulesText);
  for (const rule of parsed) {
    const families = familiesFor(rule.cwes);
    if (rule.cwes.length !== 1 || families.length !== 1) problems.push(`${rule.id}: needs exactly one CWE in a recall family`);
    if (!rule.languages.length || rule.languages.some(language => !KNOWN_LANGUAGES.has(language))) {
      problems.push(`${rule.id}: languages must be parser languages`);
    }
    if (!(tiers.get(rule.id) in TIERS)) problems.push(`${rule.id}: tier must be sink-coverage or lead`);
    if (!rule.excludes.length) problems.push(`${rule.id}: needs the shared test/vendor excludes`);
  }
  if (!/^\s*confidence: LOW\s*$/m.test(rulesText) || /^\s*confidence: (MEDIUM|HIGH)\s*$/m.test(rulesText)) {
    problems.push('Every sink-coverage rule must declare LOW confidence');
  }
  return { problems, rules: parsed.map(rule => ({ ...rule, family: familiesFor(rule.cwes)[0], tier: tiers.get(rule.id) })) };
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
  const failures = [];
  for (const control of controls) {
    if (!ruleIds.includes(control.rule)) { failures.push(`${control.file}:${control.line} names unknown rule ${control.rule}`); continue; }
    const hit = fired.has(`${control.file}|${control.line}|${control.rule}`);
    if (control.kind === 'ruleid' && !hit) failures.push(`${control.file}:${control.line} ${control.rule} did not fire`);
    if (control.kind === 'ok' && hit) failures.push(`${control.file}:${control.line} ${control.rule} fired on a safe control`);
  }
  const positive = new Set(controls.filter(control => control.kind === 'ruleid').map(control => control.rule));
  for (const id of ruleIds) if (!positive.has(id)) failures.push(`${id} has no positive control`);
  return failures;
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
  const resolve = ruleResolver(rules);
  const ignored = { unknown_rule: 0, malformed: 0, duplicate: 0 };
  const byLine = new Map();
  for (const lead of Array.isArray(leads) ? leads : []) {
    if (!lead || typeof lead.path !== 'string' || !lead.path || !Number.isInteger(lead.line) || lead.line < 1) { ignored.malformed += 1; continue; }
    const rule = resolve(lead.rule);
    if (!rule) { ignored.unknown_rule += 1; continue; }
    const path = normalizeLeadPath(lead.path);
    const key = `${path}|${lead.line}`;
    const entry = byLine.get(key) ?? { path, line: lead.line, rules: new Set(), families: new Set(), tier: 0, prior: -Infinity };
    if (entry.rules.has(rule.id)) { ignored.duplicate += 1; continue; }
    entry.rules.add(rule.id); entry.families.add(rule.family);
    entry.tier = Math.max(entry.tier, TIERS[rule.tier] ?? 0);
    entry.prior = Math.max(entry.prior, priors?.get(rule.id) ?? 0);
    byLine.set(key, entry);
  }
  const focus = families?.length ? new Set(families) : null;
  const scopedHunks = hunks ? new Map([...hunks].map(([path, lines]) => [normalizeLeadPath(path), lines])) : null;
  const byPath = Map.groupBy([...byLine.values()], entry => entry.path);
  const scored = [];
  for (const [path, entries] of byPath) {
    entries.sort((a, b) => a.line - b.line);
    const changed = scopedHunks?.get(path);
    const changedLines = changed ? [...changed].sort((a, b) => a - b) : [];
    let low = 0;
    for (let index = 0; index < entries.length; index += 1) {
      const entry = entries[index];
      while (entries[low].line < entry.line - window) low += 1;
      const agreeing = new Set();
      for (let other = low; other < entries.length && entries[other].line <= entry.line + window; other += 1) {
        for (const id of entries[other].rules) agreeing.add(id);
      }
      const reasons = [];
      let score = 0;
      if (entry.tier) { score += entry.tier; reasons.push('ast-sink'); }
      if (agreeing.size > 1) { score += Math.min(agreeing.size - 1, AGREEMENT_CAP); reasons.push(`${agreeing.size}-rule-agreement`); }
      if (entry.prior) { score += entry.prior; reasons.push('rule-yield'); }
      if (density && entries.length > 1) { score -= density * Math.log2(entries.length); reasons.push('busy-file'); }
      if (focus) {
        if ([...entry.families].some(family => focus.has(family))) { score += 4; reasons.push('family-focus'); }
        else { score -= 4; reasons.push('other-family'); }
      }
      if (scopedHunks) {
        if (changed?.has(entry.line)) { score += 3; reasons.push('on-changed-line'); }
        else if (changed && nearest(changedLines, entry.line) <= 5) { score += 1; reasons.push('near-change'); }
        else if (!changed) { score -= 2; reasons.push('outside-diff'); }
      }
      scored.push({ path, line: entry.line, rules: [...entry.rules].sort(), families: [...entry.families].sort(),
        score: Math.round(score * 1000) / 1000, reasons });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path) || a.line - b.line);
  return { review: scored.slice(0, budget), deferred: Math.max(scored.length - budget, 0), total: scored.length, ignored };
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
  try {
    const data = JSON.parse(priorsText);
    if (data?.schema !== 'factory.sink-coverage-priors.v1') return { priors: null, warning: 'priors schema differs; triage is unweighted' };
    if (data.ruleset_sha256 !== sha256(rulesText)) return { priors: null, warning: 'priors were fitted to other rules; triage is unweighted' };
    const known = new Set(ruleIds);
    const entries = Object.entries(data.priors ?? {}).filter(([id, weight]) => known.has(id) && Number.isFinite(weight));
    return { priors: new Map(entries.map(([id, weight]) => [id, Math.max(-3, Math.min(3, weight))])), warning: null };
  } catch {
    return { priors: null, warning: 'priors file is unreadable; triage is unweighted' };
  }
}

// Why a family produced no lead: no in-language file in scope, no sink of that
// family anywhere in scope, or sinks exist but none inside the changed lines.
export function silenceReport(families, leads, rules, { files = [], hunks = null } = {}) {
  const resolve = ruleResolver(rules);
  const meta = { get: id => resolve(id) };
  leads = (Array.isArray(leads) ? leads : []).filter(lead => lead && typeof lead.path === 'string' && Number.isInteger(lead.line))
    .map(lead => ({ ...lead, path: normalizeLeadPath(lead.path) }));
  hunks = hunks ? new Map([...hunks].map(([path, lines]) => [normalizeLeadPath(path), lines])) : null;
  const covered = new Set(rules.flatMap(rule => rule.languages));
  const languages = new Set(files.map(path => PARSER_LANGUAGE[path.split('.').pop()?.toLowerCase()]).filter(Boolean));
  return families.map(family => {
    const familyLeads = leads.filter(lead => meta.get(lead.rule)?.family === family);
    if (!files.length || ![...languages].some(language => covered.has(language))) {
      return { family, reason: 'no_supported_language_in_scope' };
    }
    if (!rules.some(rule => rule.family === family && rule.languages.some(language => languages.has(language)))) {
      return { family, reason: 'no_rule_for_family_in_scope_languages' };
    }
    if (!familyLeads.length) return { family, reason: 'no_family_sink_in_scope' };
    if (hunks && !familyLeads.some(lead => hunks.get(lead.path)?.has(lead.line))) {
      return { family, reason: 'family_sinks_outside_changed_lines', leads: familyLeads.length };
    }
    return { family, reason: 'leads_present', leads: familyLeads.length };
  });
}

export function sarifLeads(sarif) {
  const runs = sarif?.runs;
  if (!Array.isArray(runs) || !runs.length || runs.some(run => !Array.isArray(run?.results))) throw new Error('Invalid SARIF report');
  return runs.flatMap(run => run.results).map(result => {
    const location = result.locations?.[0]?.physicalLocation;
    return { rule: result.ruleId, path: location?.artifactLocation?.uri, line: location?.region?.startLine };
  }).filter(lead => typeof lead.rule === 'string' && typeof lead.path === 'string' && Number.isInteger(lead.line));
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
    const match = line.match(pattern);
    if (match && current) {
      const start = Number(match[1]), count = Math.max(Number(match[2] ?? 1), 1);
      const set = hunks.get(current) ?? new Set();
      for (let offset = 0; offset < count; offset += 1) set.add(start + offset);
      hunks.set(current, set);
    }
  }
  return hunks;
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
  const total = rows.length;
  const reach = Object.fromEntries(budgets.map(budget => [budget, 0]));
  const failures = [];
  let hits = 0, union = 0, alerts = 0, scored = 0;
  for (const row of rows) {
    if (row.hunk_hit) hits += 1;
    if (row.hunk_hit || baseHits.has(row.ghsa)) union += 1;
    if (row.status !== 'scored') continue;
    scored += 1;
    alerts += row.alerts_in_changed_files ?? 0;
    if (!row.hunk_hit) continue;
    const good = new Set((row.hunk_findings ?? []).map(([, path, line]) => `${normalizeLeadPath(path)}|${line}`));
    let leads;
    try { leads = sarifLeads(readSarif(row.captures?.old?.sarif?.path, row.captures?.old?.sarif?.sha256)); }
    catch (error) { failures.push(`${row.ghsa}: ${error.message}`); continue; }
    for (const budget of budgets) {
      const { review } = triageLeads(leads, rules, { budget, priors, families: row.families });
      if (review.some(item => good.has(`${item.path}|${item.line}`))) reach[budget] += 1;
    }
  }
  const rate = count => ({ hits: count, of: total, rate: Math.round(count / total * 10000) / 10000, wilson95: wilson(count, total) });
  return { registered: total, scored, candidate: rate(hits), ...(baseline ? { baseline: rate(baseHits.size), union: rate(union) } : {}),
    triage_with_family_focus: Object.fromEntries(budgets.map(budget => [`top_${budget}`, rate(reach[budget])])),
    alerts_in_changed_files: alerts, alerts_per_scored_case: scored ? Math.round(alerts / scored * 100) / 100 : 0, unreadable_reports: failures };
}

export { FAMILIES };
