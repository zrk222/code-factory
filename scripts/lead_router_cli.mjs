// Usage:
//   One repository:
//     node scripts/lead_router_cli.mjs packets --sarif REPORT --source-root DIR --stage goldfish|elephant [--goldfish V] [--top 15] --out F
//     node scripts/lead_router_cli.mjs route --sarif REPORT --source-root DIR --goldfish V [--elephant V] [--top 15] [--budget 5]
//   A scored recall cohort (held-out runs):
//     node scripts/lead_router_cli.mjs packets --score SCORE --workdir DIR --stage goldfish|elephant [--goldfish V] [--memory M] --out F
//     node scripts/lead_router_cli.mjs evaluate --score SCORE --workdir DIR --goldfish V --elephant V [--subset CASES] [--allow-missing] [--out F]
//     node scripts/lead_router_cli.mjs sample --evaluation E --seed SEED [--size 200] [--confirmed 150] --out F
//   Model batches (either mode):
//     node scripts/lead_router_cli.mjs split --packets P --size 50 --out-dir DIR
//     node scripts/lead_router_cli.mjs merge --packets P --size 50 --verdicts DIR/verdicts-001.json,... --out V
import { createHash } from 'node:crypto';
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildPackets, caseLines, elephantQueue, evaluateRouter, LIMITS, mergeVerdicts, parseVerdicts, routeLeads, ROUTER_VERSION, samplePrecision,
  splitPackets } from './lead_router.mjs';
import { LEAD_NOTICE } from './sink_coverage_cli.mjs';
import { checkRuleFile, loadPriors, normalizeLeadPath, PRIORS_PATH, PROFILE_PATH, RULES_PATH, rowPacketPaths, sarifLeads } from './sink_coverage.mjs';

export class RouterUsageError extends Error {}
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_MEMORY_EXAMPLES = 24;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const need = (value, message) => { if (value === null || value === undefined) throw new RouterUsageError(message); return value; };
const options = args => {
  const option = (name, fallback = null) => { const index = args.indexOf(`--${name}`); return index < 0 ? fallback : args[index + 1] ?? null; };
  return { option, flag: name => args.includes(`--${name}`) };
};

function positiveInt(option, name, fallback) {
  const value = Number(option(name, String(fallback)));
  if (!Number.isInteger(value) || value < 1) throw new RouterUsageError(`--${name} must be a positive integer`);
  return value;
}

function loadPinned(root) {
  const text = readFileSync(join(root, RULES_PATH), 'utf8');
  const checked = checkRuleFile(text, JSON.parse(readFileSync(join(root, PROFILE_PATH), 'utf8')));
  if (checked.problems.length) throw new RouterUsageError(checked.problems.join('\n'));
  const { priors, warning } = loadPriors(readFileSync(join(root, PRIORS_PATH), 'utf8'), text, checked.rules.map(rule => rule.id));
  if (warning) throw new RouterUsageError(warning);
  return { rules: checked.rules, priors, rulesSha: sha256(text) };
}

// Size and bytes come from one open descriptor, so a swap cannot slip between them.
function readBounded(full, relative) {
  const fd = openSync(full, 'r');
  try {
    const info = fstatSync(fd);
    if (!info.isFile()) throw new RouterUsageError(`not a regular file: ${relative}`);
    if (info.size > MAX_SOURCE_BYTES) throw new RouterUsageError(`file too large: ${relative}`);
    const bytes = readFileSync(fd);
    if (bytes.length > MAX_SOURCE_BYTES) throw new RouterUsageError(`file too large: ${relative}`);
    return bytes;
  } finally {
    closeSync(fd);
  }
}

/**
 * Reader for regular files under `base` (symlinks resolved), refusing escapes, oversize files
 * and digest drift.
 */
export function containedReader(base, digests = null) {
  const root = realpathSync(resolve(base));
  const inside = full => full.startsWith(root + sep);
  return (relative, expected = digests?.get(normalizeLeadPath(relative))) => {
    const lexical = resolve(root, normalizeLeadPath(relative));
    if (!inside(lexical)) throw new RouterUsageError('path leaves its root');
    const full = realpathSync(lexical);
    if (!inside(full)) throw new RouterUsageError('path leaves its root');
    if (digests && !expected) throw new RouterUsageError(`no retained digest for ${relative}`);
    const bytes = readBounded(full, relative);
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

/** Elephant memory examples from a JSON file: at most 24 labelled {label, context, why}; none without a path. */
export function memoryFrom(path) {
  if (!path) return [];
  const memory = readJson(path, '--memory');
  const ok = Array.isArray(memory) && memory.length <= MAX_MEMORY_EXAMPLES && memory.every(example =>
    example && ['TP', 'FP'].includes(example.label) && typeof example.context === 'string' && example.context.length <= 8000
      && typeof example.why === 'string' && example.why.length <= 600);
  if (!ok) throw new RouterUsageError('--memory must hold at most 24 labelled examples of {label, context, why}');
  return memory;
}

// Cohort mode: every scored case with retained old-side SARIF. A case whose report or source
// root cannot be used is listed in `unreadable_cases` and the rest of the cohort goes on.
function cohortLines(option, pinned) {
  const score = readJson(option('score'), '--score');
  if (score.ruleset_sha256 !== pinned.rulesSha) throw new RouterUsageError('Score was not produced by these sink-coverage rules');
  const workdir = realpathSync(resolve(need(option('workdir'), '--workdir is required')));
  const reportReader = containedReader(workdir);
  const top = positiveInt(option, 'top', 15);
  const lines = [], sources = new Map(), unreadable = new Map();
  for (const row of score.cases.filter(item => item.status === 'scored')) {
    try {
      const { caseLines: found, read } = cohortCase(row, { workdir, reportReader, pinned, top });
      sources.set(row.ghsa, read);
      lines.push(...found);
    } catch (error) { unreadable.set(row.ghsa, error.message); }
  }
  return { lines, read: item => sources.get(item.case)(item.path).toString('utf8'), score, workdir, unreadable };
}

function cohortCase(row, { workdir, reportReader, pinned, top }) {
  const sarif = row.captures?.old?.sarif;
  const report = JSON.parse(reportReader(need(sarif?.path, 'no retained SARIF'), sarif.sha256).toString('utf8'));
  const digests = new Map((row.source_packets?.old ?? []).map(item => [normalizeLeadPath(item.path), item.sha256]));
  const sourceRoot = resolve(workdir, need(row.captures.old.source_root, 'no source root'));
  if (!sourceRoot.startsWith(workdir + sep)) throw new RouterUsageError('source root leaves the workdir');
  const found = caseLines(row.ghsa, sarifLeads(report, rowPacketPaths(row)), pinned.rules, { top, priors: pinned.priors });
  return { caseLines: found, read: containedReader(sourceRoot, digests) };
}

function caseErrors(unreadable) {
  return [...unreadable].map(([ghsa, reason]) => `${ghsa}: ${reason}`);
}

function singleLines(option, pinned) {
  const report = readJson(option('sarif'), '--sarif');
  const read = containedReader(need(option('source-root'), '--source-root is required'));
  const caseId = option('case', 'local');
  const lines = caseLines(caseId, sarifLeads(report), pinned.rules, { top: positiveInt(option, 'top', 15), priors: pinned.priors });
  return { lines, read: item => read(item.path).toString('utf8'), unreadable: new Map() };
}

function runPackets({ option }, root) {
  const pinned = loadPinned(root);
  const { lines, read, unreadable } = option('score') ? cohortLines(option, pinned) : singleLines(option, pinned);
  const stage = option('stage', 'goldfish');
  let selected = lines;
  if (stage === 'elephant') {
    const { verdicts } = verdictsFor(need(option('goldfish'), 'elephant packets need --goldfish verdicts'), lines.map(line => line.id), '--goldfish');
    selected = elephantQueue(lines, verdicts);
  }
  const skipped = [];
  const onError = (item, error) => skipped.push({ id: item.id, case: item.case, path: item.path, line: item.line, reason: error.message });
  const packets = buildPackets(selected, pinned.rules, read, { stage, priors: pinned.priors, onError });
  const memory = stage === 'elephant' ? memoryFrom(option('memory')) : [];
  const out = { schema: 'factory.lead-router-packets.v1', router: ROUTER_VERSION, stage, ruleset_sha256: pinned.rulesSha,
    ...(memory.length ? { memory } : {}), unreadable_cases: caseErrors(unreadable), unreadable_lines: skipped, packets };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(out, null, 1)}\n`);
  return { stage, packets: packets.length, lines: lines.length, unreadable_cases: unreadable.size, unreadable_lines: skipped.length };
}

function runRoute({ option }, root) {
  const pinned = loadPinned(root);
  const { lines } = singleLines(option, pinned);
  const ids = lines.map(line => line.id);
  const goldfish = verdictsFor(need(option('goldfish'), '--goldfish is required'), ids, '--goldfish');
  const elephant = verdictsFor(option('elephant'), elephantQueue(lines, goldfish.verdicts).map(line => line.id), '--elephant');
  return { kind: 'review_leads', notice: LEAD_NOTICE, router: ROUTER_VERSION,
    ...routeLeads(lines, goldfish.verdicts, elephant.verdicts, { budget: positiveInt(option, 'budget', 5) }),
    missing_verdicts: { goldfish: goldfish.missing.length, elephant: elephant.missing.length } };
}

// Every line whose verdict is missing must be one whose source could not be read; anything
// else means a lost or truncated verdict file, which would quietly turn routes into UNCLEAR.
function requireVerdicts(lines, read, missing, allow) {
  if (allow || !missing.length) return;
  const unreadable = new Set();
  for (const line of lines) {
    try { read(line); } catch { unreadable.add(line.id); }
  }
  const lost = missing.filter(id => !unreadable.has(id));
  if (lost.length) throw new RouterUsageError(`${lost.length} readable lines have no verdict (first ${lost[0]}); pass --allow-missing to accept`);
}

function inputDigest(path) {
  return path ? sha256(readFileSync(path)) : null;
}

function runEvaluate({ option, flag }, root) {
  const pinned = loadPinned(root);
  const { lines, read, score, workdir, unreadable } = cohortLines(option, pinned);
  const goldfish = verdictsFor(need(option('goldfish'), '--goldfish is required'), lines.map(line => line.id), '--goldfish');
  const queue = elephantQueue(lines, goldfish.verdicts);
  const elephant = verdictsFor(need(option('elephant'), '--elephant is required'), queue.map(line => line.id), '--elephant');
  requireVerdicts(lines, read, goldfish.missing, flag('allow-missing'));
  requireVerdicts(queue, read, elephant.missing, flag('allow-missing'));
  const reader = containedReader(workdir);
  const subset = option('subset') ? new Set(readJson(option('subset'), '--subset')) : null;
  const result = { schema: 'factory.lead-router-evaluation.v2', router: ROUTER_VERSION, notice: LEAD_NOTICE,
    ruleset_sha256: pinned.rulesSha, manifest_cases_sha256: score.manifest_cases_sha256,
    inputs: { score: inputDigest(option('score')), goldfish: inputDigest(option('goldfish')), elephant: inputDigest(option('elephant')),
      subset: inputDigest(option('subset')) },
    lines: lines.length,
    missing_verdicts: { goldfish: goldfish.missing.length, elephant: elephant.missing.length },
    ...evaluateRouter(score.cases, { rules: pinned.rules, priors: pinned.priors, goldfish: goldfish.verdicts, elephant: elephant.verdicts,
      top: positiveInt(option, 'top', 15), subset, unusable: unreadable, readSarif: (path, digest) => JSON.parse(reader(path, digest).toString('utf8')) }) };
  if (option('out')) writeFileSync(option('out'), `${JSON.stringify(result, null, 2)}\n`);
  return result;
}

function runSample({ option }) {
  const evaluation = readJson(option('evaluation'), '--evaluation');
  if (evaluation.schema !== 'factory.lead-router-evaluation.v2') throw new RouterUsageError('--evaluation must be a lead-router evaluation');
  const confirmed = option('confirmed') === null ? 0 : positiveInt(option, 'confirmed', 0);
  const sample = samplePrecision(evaluation.cases, { seed: need(option('seed'), '--seed is required'), size: positiveInt(option, 'size', 200), confirmed });
  const out = { schema: 'factory.lead-router-precision-sample.v1', evaluation_sha256: inputDigest(option('evaluation')), ...sample };
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(out, null, 1)}\n`);
  return { population: sample.population, size: sample.size, confirmed_population: sample.confirmed_population,
    confirmed: sample.confirmed_lines.length };
}

function packetBatches(option) {
  const file = readJson(option('packets'), '--packets');
  if (file.schema !== 'factory.lead-router-packets.v1') throw new RouterUsageError('--packets must be a lead-router packets file');
  return { file, batches: splitPackets(file.packets, positiveInt(option, 'size', 50)) };
}

function runSplit({ option }) {
  const { file, batches } = packetBatches(option);
  const dir = need(option('out-dir'), '--out-dir is required');
  mkdirSync(dir, { recursive: true });
  batches.forEach((packets, index) => {
    const name = join(dir, `batch-${String(index + 1).padStart(3, '0')}.json`);
    writeFileSync(name, `${JSON.stringify({ ...file, packets, batch: index + 1, batches: batches.length }, null, 1)}\n`);
  });
  return { batches: batches.length, packets: file.packets.length };
}

function runMerge({ option }) {
  const { batches } = packetBatches(option);
  const files = need(option('verdicts'), '--verdicts is required').split(',');
  let merged;
  try { merged = mergeVerdicts(batches, files.map(path => readJson(path, path))); }
  catch (error) { throw new RouterUsageError(`merge: ${error.message}`); }
  writeFileSync(need(option('out'), '--out is required'), `${JSON.stringify(merged, null, 1)}\n`);
  return { verdicts: merged.length, packets: batches.flat().length };
}

const COMMANDS = { packets: runPackets, route: runRoute, evaluate: runEvaluate, sample: runSample, split: runSplit, merge: runMerge };
export const ROUTER_USAGE = 'Usage: node scripts/lead_router_cli.mjs packets|route|evaluate|sample|split|merge (see the header of scripts/lead_router_cli.mjs)';

/** Runs one router command; throws RouterUsageError on bad input. */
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
