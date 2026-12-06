// Usage:
//   One repository:
//     node scripts/lead_router_cli.mjs packets --sarif REPORT --source-root DIR --stage goldfish|elephant [--goldfish V] [--top 15] --out F
//     node scripts/lead_router_cli.mjs route --sarif REPORT --source-root DIR --goldfish V [--elephant V] [--top 15] [--budget 5]
//   A scored recall cohort (held-out runs):
//     node scripts/lead_router_cli.mjs packets --score SCORE --workdir DIR --stage goldfish|elephant [--goldfish V] [--memory M] --out F
//     node scripts/lead_router_cli.mjs evaluate --score SCORE --workdir DIR --goldfish V --elephant V [--out F]
import { createHash } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildPackets, caseLines, elephantQueue, evaluateRouter, LIMITS, parseVerdicts, routeLeads, ROUTER_VERSION } from './lead_router.mjs';
import { checkRuleFile, loadPriors, normalizeLeadPath, PRIORS_PATH, PROFILE_PATH, RULES_PATH, sarifLeads } from './sink_coverage.mjs';

export class RouterUsageError extends Error {}
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_MEMORY_EXAMPLES = 24;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const need = (value, message) => { if (value === null || value === undefined) throw new RouterUsageError(message); return value; };
const options = args => {
  const option = (name, fallback = null) => { const index = args.indexOf(`--${name}`); return index < 0 ? fallback : args[index + 1] ?? null; };
  return { option };
};

function loadPinned(root) {
  const text = readFileSync(join(root, RULES_PATH), 'utf8');
  const checked = checkRuleFile(text, JSON.parse(readFileSync(join(root, PROFILE_PATH), 'utf8')));
  if (checked.problems.length) throw new RouterUsageError(checked.problems.join('\n'));
  const { priors, warning } = loadPriors(readFileSync(join(root, PRIORS_PATH), 'utf8'), text, checked.rules.map(rule => rule.id));
  if (warning) throw new RouterUsageError(warning);
  return { rules: checked.rules, priors, rulesSha: sha256(text) };
}

// Reads a file under `base`, refusing paths that escape it, oversize files and digest drift.
export function containedReader(base, digests = null) {
  const root = resolve(base);
  return (relative, expected = digests?.get(normalizeLeadPath(relative))) => {
    const full = resolve(root, normalizeLeadPath(relative));
    if (!full.startsWith(root + sep)) throw new RouterUsageError('path leaves its root');
    if (statSync(full).size > MAX_SOURCE_BYTES) throw new RouterUsageError(`file too large: ${relative}`);
    const bytes = readFileSync(full);
    if (expected && sha256(bytes) !== expected) throw new RouterUsageError(`digest differs: ${relative}`);
    return bytes;
  };
}

function readJson(path, label) {
  try { return JSON.parse(readFileSync(need(path, `${label} is required`), 'utf8')); }
  catch (error) { throw error instanceof RouterUsageError ? error : new RouterUsageError(`${label} is not readable JSON`); }
}

function verdictsFor(path, ids, label) {
  if (!path) return { verdicts: new Map(), missing: ids };
  try { return parseVerdicts(readJson(path, label), ids); }
  catch (error) { throw new RouterUsageError(`${label}: ${error.message}`); }
}

function memoryFrom(path) {
  if (!path) return [];
  const memory = readJson(path, '--memory');
  const ok = Array.isArray(memory) && memory.length <= MAX_MEMORY_EXAMPLES && memory.every(example =>
    example && ['TP', 'FP'].includes(example.label) && typeof example.context === 'string' && example.context.length <= 8000
      && typeof example.why === 'string' && example.why.length <= 600);
  if (!ok) throw new RouterUsageError('--memory must hold at most 24 labelled examples of {label, context, why}');
  return memory;
}

// Cohort mode: every scored case with retained old-side SARIF.
function cohortLines(option, pinned) {
  const score = readJson(option('score'), '--score');
  if (score.ruleset_sha256 !== pinned.rulesSha) throw new RouterUsageError('Score was not produced by these sink-coverage rules');
  const workdir = need(option('workdir'), '--workdir is required');
  const reportReader = containedReader(workdir);
  const top = Number(option('top', '15'));
  const lines = [], sources = new Map();
  for (const row of score.cases.filter(item => item.status === 'scored')) {
    const sarif = row.captures?.old?.sarif;
    const report = JSON.parse(reportReader(need(sarif?.path, `${row.ghsa} has no SARIF`), sarif.sha256).toString('utf8'));
    const digests = new Map((row.source_packets?.old ?? []).map(item => [normalizeLeadPath(item.path), item.sha256]));
    sources.set(row.ghsa, containedReader(join(resolve(workdir), need(row.captures.old.source_root, `${row.ghsa} has no source root`)), digests));
    lines.push(...caseLines(row.ghsa, sarifLeads(report), pinned.rules, { top, priors: pinned.priors }).map(line => ({ ...line, repository: row.repository })));
  }
  return { lines, read: item => sources.get(item.case)(item.path).toString('utf8'), score, workdir };
}

function singleLines(option, pinned) {
  const report = readJson(option('sarif'), '--sarif');
  const read = containedReader(need(option('source-root'), '--source-root is required'));
  const caseId = option('case', 'local');
  const lines = caseLines(caseId, sarifLeads(report), pinned.rules, { top: Number(option('top', '15')), priors: pinned.priors });
  return { lines, read: item => read(item.path).toString('utf8') };
}

function runPackets({ option }, root) {
  const pinned = loadPinned(root);
  const { lines, read } = option('score') ? cohortLines(option, pinned) : singleLines(option, pinned);
  const stage = option('stage', 'goldfish');
  let selected = lines;
  if (stage === 'elephant') {
    const { verdicts } = verdictsFor(need(option('goldfish'), 'elephant packets need --goldfish verdicts'), lines.map(line => line.id), '--goldfish');
    selected = elephantQueue(lines, verdicts);
  }
  const packets = buildPackets(selected, pinned.rules, read, { stage, priors: pinned.priors });
  const memory = stage === 'elephant' ? memoryFrom(option('memory')) : [];
  const out = { schema: 'factory.lead-router-packets.v1', router: ROUTER_VERSION, stage, ruleset_sha256: pinned.rulesSha,
    ...(memory.length ? { memory } : {}), packets };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(out, null, 1)}\n`);
  return { stage, packets: packets.length, lines: lines.length };
}

function runRoute({ option }, root) {
  const pinned = loadPinned(root);
  const { lines } = singleLines(option, pinned);
  const ids = lines.map(line => line.id);
  const goldfish = verdictsFor(need(option('goldfish'), '--goldfish is required'), ids, '--goldfish');
  const elephant = verdictsFor(option('elephant'), elephantQueue(lines, goldfish.verdicts).map(line => line.id), '--elephant');
  const budget = Number(option('budget', '5'));
  return { kind: 'review_leads', router: ROUTER_VERSION, ...routeLeads(lines, goldfish.verdicts, elephant.verdicts, { budget }),
    missing_verdicts: { goldfish: goldfish.missing.length, elephant: elephant.missing.length } };
}

function runEvaluate({ option }, root) {
  const pinned = loadPinned(root);
  const { lines, score, workdir } = cohortLines(option, pinned);
  const ids = lines.map(line => line.id);
  const goldfish = verdictsFor(need(option('goldfish'), '--goldfish is required'), ids, '--goldfish');
  const elephant = verdictsFor(need(option('elephant'), '--elephant is required'), elephantQueue(lines, goldfish.verdicts).map(line => line.id), '--elephant');
  const reader = containedReader(workdir);
  const result = { schema: 'factory.lead-router-evaluation.v1', router: ROUTER_VERSION, ruleset_sha256: pinned.rulesSha,
    manifest_cases_sha256: score.manifest_cases_sha256, lines: lines.length,
    missing_verdicts: { goldfish: goldfish.missing.length, elephant: elephant.missing.length },
    ...evaluateRouter(score.cases, { rules: pinned.rules, priors: pinned.priors, goldfish: goldfish.verdicts, elephant: elephant.verdicts,
      top: Number(option('top', '15')), readSarif: (path, digest) => JSON.parse(reader(path, digest).toString('utf8')) }) };
  if (option('out')) writeFileSync(option('out'), `${JSON.stringify(result, null, 2)}\n`);
  return result;
}

const COMMANDS = { packets: runPackets, route: runRoute, evaluate: runEvaluate };
export const ROUTER_USAGE = 'Usage: node scripts/lead_router_cli.mjs packets|route|evaluate (see the header of scripts/lead_router_cli.mjs)';

export function routerMain(args, root = process.cwd()) {
  const [command, ...rest] = args;
  const run = COMMANDS[command];
  if (!run) throw new RouterUsageError(ROUTER_USAGE);
  return run(options(rest), root);
}

export { LIMITS };

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    console.log(JSON.stringify(routerMain(process.argv.slice(2)), null, 2));
  } catch (error) {
    console.error(error instanceof RouterUsageError ? error.message : error.stack);
    process.exit(1);
  }
}
