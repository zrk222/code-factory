// Usage:
//   node scripts/sink_coverage_cli.mjs check
//   node scripts/sink_coverage_cli.mjs controls --engine BIN
//   node scripts/sink_coverage_cli.mjs triage --sarif REPORT [--diff PATCH --side old|new] [--budget 5]
//        [--focus path,xss] [--families path,xss] [--no-priors]
//   node scripts/sink_coverage_cli.mjs evaluate --score SCORE --workdir DIR [--baseline SCORE] [--out RESULT]
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { join, resolve, sep } from 'node:path';
import { checkRuleFile, CONTROLS_DIR, diffHunks, evaluateScores, loadPriors, parseControls, PRIORS_PATH, PROFILE_PATH, RULES_PATH, sarifLeads,
  silenceReport, triageLeads, verifyControls } from './sink_coverage.mjs';

const [command, ...rest] = process.argv.slice(2);
const option = (name, fallback = null) => {
  const index = rest.indexOf(`--${name}`);
  return index < 0 ? fallback : rest[index + 1];
};
const fail = message => { console.error(message); process.exit(1); };

function loadRules() {
  const text = readFileSync(RULES_PATH, 'utf8');
  const profile = JSON.parse(readFileSync(PROFILE_PATH, 'utf8'));
  const checked = checkRuleFile(text, profile);
  if (checked.problems.length) fail(checked.problems.join('\n'));
  return checked.rules;
}

if (command === 'check') {
  const rules = loadRules();
  console.log(JSON.stringify({ state: 'PASS', rules: rules.length }));
} else if (command === 'controls') {
  const engine = option('engine') ?? fail('controls needs --engine BIN');
  const rules = loadRules();
  // Copy fixtures out of the tests/ tree so the shared test excludes do not skip them.
  const work = mkdtempSync(join(tmpdir(), 'cf-sink-controls-'));
  try {
    const controls = [];
    // Fixtures are stored as <name>.<ext>.txt so repository language budgets do not count them.
    for (const stored of readdirSync(CONTROLS_DIR).sort()) {
      const name = stored.replace(/\.txt$/, '');
      copyFileSync(join(CONTROLS_DIR, stored), join(work, name));
      controls.push(...parseControls(name, readFileSync(join(CONTROLS_DIR, stored), 'utf8')));
    }
    const run = spawnSync(engine, ['scan', '--disable-version-check', '--no-git-ignore', '--disable-nosem', '--json',
      '--config', join(process.cwd(), RULES_PATH), '.'], { cwd: work, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, HOME: process.env.HOME ?? tmpdir() } });
    let report = null;
    try { report = JSON.parse(run.stdout); } catch { report = null; }
    if (![0, 1].includes(run.status)) {
      const errors = (report?.errors ?? []).map(error => `${error.type ?? 'error'}: ${String(error.message ?? '').slice(0, 600)}`);
      fail(`Engine failed (${run.status}):\n${errors.join('\n') || run.stderr.slice(-2000)}`);
    }
    if (!report) fail('Engine output is not JSON');
    if (report.errors?.length) fail(`Engine reported errors: ${JSON.stringify(report.errors).slice(0, 2000)}`);
    const ids = rules.map(rule => rule.id);
    const ruleOf = checkId => ids.find(id => checkId === id || checkId.endsWith(`.${id}`)) ?? checkId;
    const results = report.results.map(result => ({ file: result.path.replace(/^\.\//, ''), line: result.start.line,
      rule: ruleOf(result.check_id) }));
    const failures = verifyControls(controls, results, ids);
    if (failures.length) fail(failures.join('\n'));
    console.log(JSON.stringify({ state: 'PASS', rules: rules.length, controls: controls.length }));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
} else if (command === 'triage') {
  const rules = loadRules();
  const leads = sarifLeads(JSON.parse(readFileSync(option('sarif') ?? fail('triage needs --sarif REPORT'), 'utf8')));
  const diff = option('diff');
  const hunks = diff ? diffHunks(readFileSync(diff, 'utf8'), option('side', 'new')) : null;
  const budget = Number(option('budget', '5'));
  if (!Number.isInteger(budget) || budget < 1) fail('--budget must be a positive integer');
  const known = new Set(rules.map(rule => rule.family));
  const list = name => (option(name) ?? '').split(',').filter(Boolean);
  const focus = list('focus');
  if (focus.some(family => !known.has(family))) fail(`--focus families must be among: ${[...known].sort().join(', ')}`);
  const families = list('families').length ? list('families') : [...known].sort();
  let priors = null, warning = null;
  if (!rest.includes('--no-priors')) {
    ({ priors, warning } = existsSync(PRIORS_PATH)
      ? loadPriors(readFileSync(PRIORS_PATH, 'utf8'), readFileSync(RULES_PATH, 'utf8'), rules.map(rule => rule.id))
      : { priors: null, warning: 'no priors file; triage is unweighted' });
  }
  if (warning) console.error(`warning: ${warning}`);
  const files = hunks ? [...hunks.keys()] : [...new Set(leads.map(lead => lead.path))];
  console.log(JSON.stringify({ ...triageLeads(leads, rules, { hunks, budget, priors, families: focus }),
    weighted: Boolean(priors), silence: silenceReport(families, leads, rules, { files, hunks }) }, null, 2));
} else if (command === 'evaluate') {
  const rules = loadRules();
  const candidate = JSON.parse(readFileSync(option('score') ?? fail('evaluate needs --score SCORE'), 'utf8'));
  const workdir = resolve(option('workdir') ?? fail('evaluate needs --workdir DIR'));
  const baseline = option('baseline') ? JSON.parse(readFileSync(option('baseline'), 'utf8')) : null;
  const rulesText = readFileSync(RULES_PATH, 'utf8');
  if (candidate.ruleset_sha256 !== createHash('sha256').update(rulesText).digest('hex')) fail('Score was not produced by these sink-coverage rules');
  const { priors, warning } = loadPriors(readFileSync(PRIORS_PATH, 'utf8'), rulesText, rules.map(rule => rule.id));
  if (warning) fail(warning);
  const readSarif = (path, digest) => {
    if (typeof path !== 'string') throw new Error('no retained SARIF');
    const full = resolve(workdir, path);
    if (!full.startsWith(workdir + sep)) throw new Error('SARIF path leaves the workdir');
    const bytes = readFileSync(full);
    if (digest && createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('SARIF digest differs');
    return JSON.parse(bytes.toString('utf8'));
  };
  const result = { schema: 'factory.sink-coverage-evaluation.v1', manifest_cases_sha256: candidate.manifest_cases_sha256,
    ruleset_sha256: candidate.ruleset_sha256, ...evaluateScores(candidate, { baseline, rules, readSarif, priors }) };
  const text = `${JSON.stringify(result, null, 2)}\n`;
  if (option('out')) writeFileSync(option('out'), text); else process.stdout.write(text);
} else {
  fail('Usage: node scripts/sink_coverage_cli.mjs check | controls --engine BIN | triage --sarif REPORT [--diff PATCH --side old|new] [--budget N] [--focus a,b] [--families a,b] [--no-priors] | evaluate --score S --workdir D [--baseline S] [--out F]');
}
