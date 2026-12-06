// Usage:
//   node scripts/sink_coverage_cli.mjs check
//   node scripts/sink_coverage_cli.mjs controls --engine BIN
//   node scripts/sink_coverage_cli.mjs triage --sarif REPORT [--diff PATCH --side old|new] [--budget 5]
//        [--focus path,xss] [--families path,xss] [--no-priors]
//   node scripts/sink_coverage_cli.mjs evaluate --score SCORE --workdir DIR [--baseline SCORE] [--out RESULT]
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { checkRuleFile, CONTROLS_DIR, diffHunks, evaluateScores, loadPriors, parseControls, PRIORS_PATH, PROFILE_PATH, RULES_PATH,
  sarifLeads, silenceReport, triageLeads, verifyControls } from './sink_coverage.mjs';

const USAGE = 'Usage: node scripts/sink_coverage_cli.mjs check | controls --engine BIN | triage --sarif REPORT [--diff PATCH --side old|new] [--budget N] [--focus a,b] [--families a,b] [--no-priors] | evaluate --score S --workdir D [--baseline S] [--out F]';

export class UsageError extends Error {}
// Every triage answer says what it is: places to read first, not confirmed vulnerabilities.
export const LEAD_NOTICE = 'Review leads, not findings: each line is a place a reviewer should read first. '
  + 'On the Q6 held-out set about one in seven top-ranked leads was a real weakness; confirm each one before reporting it.';
const need = (value, message) => { if (value === null || value === undefined) throw new UsageError(message); return value; };

export function parseOptions(args) {
  const option = (name, fallback = null) => {
    const index = args.indexOf(`--${name}`);
    return index < 0 ? fallback : args[index + 1] ?? null;
  };
  return { option, flag: name => args.includes(`--${name}`), list: name => (option(name) ?? '').split(',').filter(Boolean) };
}

function loadRules(root) {
  const text = readFileSync(join(root, RULES_PATH), 'utf8');
  const checked = checkRuleFile(text, JSON.parse(readFileSync(join(root, PROFILE_PATH), 'utf8')));
  if (checked.problems.length) throw new UsageError(checked.problems.join('\n'));
  return { rules: checked.rules, text };
}

function priorsFor(root, rules, text, disabled) {
  if (disabled) return { priors: null, warning: null };
  const path = join(root, PRIORS_PATH);
  if (!existsSync(path)) return { priors: null, warning: 'no priors file; triage is unweighted' };
  return loadPriors(readFileSync(path, 'utf8'), text, rules.map(rule => rule.id));
}

function runCheck(_options, root) {
  return { state: 'PASS', rules: loadRules(root).rules.length };
}

function runControls({ option }, root) {
  const engine = need(option('engine'), 'controls needs --engine BIN');
  const { rules } = loadRules(root);
  // Fixtures are stored as <name>.<ext>.txt so repository language budgets do not count them;
  // they are copied out of the tests/ tree so the shared test excludes do not skip them.
  const work = mkdtempSync(join(tmpdir(), 'cf-sink-controls-'));
  try {
    const controls = readdirSync(join(root, CONTROLS_DIR)).sort().flatMap(stored => {
      const name = stored.replace(/\.txt$/, '');
      copyFileSync(join(root, CONTROLS_DIR, stored), join(work, name));
      return parseControls(name, readFileSync(join(work, name), 'utf8'));
    });
    const ids = rules.map(rule => rule.id);
    const failures = verifyControls(controls, scanControls(engine, join(root, RULES_PATH), work, ids), ids);
    if (failures.length) throw new UsageError(failures.join('\n'));
    return { state: 'PASS', rules: rules.length, controls: controls.length };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function scanControls(engine, rulesPath, work, ids) {
  const run = spawnSync(engine, ['scan', '--disable-version-check', '--no-git-ignore', '--disable-nosem', '--json', '--config', rulesPath, '.'],
    { cwd: work, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, HOME: process.env.HOME ?? tmpdir() } });
  let report = null;
  try { report = JSON.parse(run.stdout); } catch { report = null; }
  if (![0, 1].includes(run.status)) {
    const errors = (report?.errors ?? []).map(error => `${error.type ?? 'error'}: ${String(error.message ?? '').slice(0, 600)}`);
    throw new UsageError(`Engine failed (${run.status}):\n${errors.join('\n') || String(run.stderr).slice(-2000)}`);
  }
  if (!report) throw new UsageError('Engine output is not JSON');
  const ruleOf = checkId => ids.find(id => checkId === id || checkId.endsWith(`.${id}`)) ?? checkId;
  return report.results.map(result => ({ file: result.path.replace(/^\.\//, ''), line: result.start.line, rule: ruleOf(result.check_id) }));
}

function runTriage({ option, flag, list }, root) {
  const { rules, text } = loadRules(root);
  const leads = sarifLeads(JSON.parse(readFileSync(need(option('sarif'), 'triage needs --sarif REPORT'), 'utf8')));
  const diff = option('diff');
  const hunks = diff ? diffHunks(readFileSync(diff, 'utf8'), option('side', 'new')) : null;
  const budget = Number(option('budget', '5'));
  if (!Number.isInteger(budget) || budget < 1) throw new UsageError('--budget must be a positive integer');
  const known = [...new Set(rules.map(rule => rule.family))].sort();
  const focus = list('focus');
  if (focus.some(family => !known.includes(family))) throw new UsageError(`--focus families must be among: ${known.join(', ')}`);
  const { priors, warning } = priorsFor(root, rules, text, flag('no-priors'));
  const files = hunks ? [...hunks.keys()] : [...new Set(leads.map(lead => lead.path))];
  const families = list('families').length ? list('families') : known;
  const triaged = triageLeads(leads, rules, { hunks, budget, priors, families: focus });
  return { kind: 'review_leads', notice: LEAD_NOTICE, ...triaged, review: triaged.review.map(item => ({ status: 'lead', ...item })),
    weighted: Boolean(priors),
    ...(warning ? { warning } : {}), silence: silenceReport(families, leads, rules, { files, hunks }) };
}

export function sarifReader(workdir) {
  const root = resolve(workdir);
  return (path, digest) => {
    if (typeof path !== 'string') throw new Error('no retained SARIF');
    const full = resolve(root, path);
    if (!full.startsWith(root + sep)) throw new Error('SARIF path leaves the workdir');
    const bytes = readFileSync(full);
    if (digest && createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('SARIF digest differs');
    return JSON.parse(bytes.toString('utf8'));
  };
}

function runEvaluate({ option }, root) {
  const { rules, text } = loadRules(root);
  const candidate = JSON.parse(readFileSync(need(option('score'), 'evaluate needs --score SCORE'), 'utf8'));
  const workdir = need(option('workdir'), 'evaluate needs --workdir DIR');
  const baseline = option('baseline') ? JSON.parse(readFileSync(option('baseline'), 'utf8')) : null;
  if (candidate.ruleset_sha256 !== createHash('sha256').update(text).digest('hex')) {
    throw new UsageError('Score was not produced by these sink-coverage rules');
  }
  const { priors, warning } = priorsFor(root, rules, text, false);
  if (warning) throw new UsageError(warning);
  const result = { schema: 'factory.sink-coverage-evaluation.v1', manifest_cases_sha256: candidate.manifest_cases_sha256,
    ruleset_sha256: candidate.ruleset_sha256, ...evaluateScores(candidate, { baseline, rules, readSarif: sarifReader(workdir), priors }) };
  if (option('out')) writeFileSync(option('out'), `${JSON.stringify(result, null, 2)}\n`);
  return result;
}

const COMMANDS = { check: runCheck, controls: runControls, triage: runTriage, evaluate: runEvaluate };

export function main(args, root = process.cwd()) {
  const [command, ...rest] = args;
  const run = COMMANDS[command];
  if (!run) throw new UsageError(USAGE);
  return run(parseOptions(rest), root);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    const result = main(process.argv.slice(2));
    if (!(process.argv[2] === 'evaluate' && process.argv.includes('--out'))) {
      console.log(JSON.stringify(result, null, process.argv[2] === 'triage' || process.argv[2] === 'evaluate' ? 2 : 0));
    }
  } catch (error) {
    console.error(error instanceof UsageError ? error.message : error.stack);
    process.exit(1);
  }
}
