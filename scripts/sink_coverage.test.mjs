import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkRuleFile, CONTROLS_DIR, diffHunks, loadPriors, normalizeLeadPath, parseControls, PRIORS_PATH, PROFILE_PATH, RULES_PATH,
  evaluateScores, messageById, rowPacketPaths, ruleResolver, rulePriors, sarifLeads, wilson, silenceReport, tierById, triageLeads, verifyControls } from './sink_coverage.mjs';
import { LEAD_NOTICE, main, parseOptions, sarifReader, UsageError } from './sink_coverage_cli.mjs';

const rulesText = readFileSync(RULES_PATH, 'utf8');
const profile = JSON.parse(readFileSync(PROFILE_PATH, 'utf8'));

test('sink-coverage rules keep their contract and pinned profile', () => {
  const { problems, rules } = checkRuleFile(rulesText, profile);
  assert.deepEqual(problems, []);
  assert.ok(rules.length >= 60);
  const families = new Set(rules.map(rule => rule.family));
  for (const family of ['path', 'cmd', 'sql', 'xss', 'code', 'deser', 'tls', 'incl']) assert.ok(families.has(family), family);
  assert.equal(profile.tool_version, '2.1.0');
  assert.ok(profile.commands[0].argv.includes('/opt/factory/rules/semgrep-sink-coverage.yml'));
  const messages = messageById(rulesText);
  assert.ok(rules.every(rule => messages.get(rule.id)?.length > 10 && rule.message === messages.get(rule.id)));
});

test('rule-file check rejects a drifted hash, a second CWE and a missing tier', () => {
  const drifted = checkRuleFile(rulesText, { ...profile, ruleset_sha256: '0'.repeat(64) });
  assert.ok(drifted.problems.some(problem => problem.includes('ruleset_sha256')));
  const parsed = [{ id: 'x', cwes: ['CWE-22', 'CWE-78'], languages: ['python'], excludes: ['**/test/**'] },
    { id: 'y', cwes: ['CWE-22'], languages: ['regex'], excludes: [] }];
  const { problems } = checkRuleFile(rulesText, profile, parsed);
  assert.ok(problems.includes('x: needs exactly one CWE in a recall family'));
  assert.ok(problems.includes('x: tier must be sink-coverage or lead'));
  assert.ok(problems.includes('y: languages must be parser languages'));
  assert.ok(problems.includes('y: needs the shared test/vendor excludes'));
  // The text tier is read from both the id and metadata; they must agree.
  const lead = rulesText.match(/- id: (lead\.[\w-]+)/)[1];
  const mislabelled = rulesText.replace(`- id: ${lead}`, `- id: ${lead.replace('lead.', 'python.')}`);
  const renamed = checkRuleFile(mislabelled, { ...profile, ruleset_sha256: createHash('sha256').update(mislabelled).digest('hex') });
  assert.ok(renamed.problems.some(problem => problem.endsWith('tier lead must match a lead.* id')));
});

test('SARIF uris decode like the recall harness and ties break by code unit, not locale', () => {
  const report = uri => ({ runs: [{ results: [{ ruleId: 'r', locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }] }] }] });
  assert.equal(sarifLeads(report('my%20file.py'))[0].path, 'my file.py');
  assert.equal(sarifLeads(report('a%2Bb.py'), new Set(['a%2Bb.py']))[0].path, 'a%2Bb.py');
  assert.deepEqual(rowPacketPaths({ source_packets: { old: [{ path: './x/y.py' }] } }), new Set(['x/y.py']));
  assert.equal(rowPacketPaths({}), null);
  const rules = [{ id: 'python.sink-param-to-path', cwes: ['CWE-22'], family: 'path', tier: 'sink-coverage' }];
  const leads = ['_x.py', 'A.PY', 'b.py', 'Z.py', 'ä.py'].map(path => ({ rule: 'python.sink-param-to-path', path, line: 1 }));
  const order = triageLeads(leads, rules, { budget: 10 }).review.map(item => item.path);
  assert.deepEqual(order, ['A.PY', 'Z.py', '_x.py', 'b.py', 'ä.py']);
});

test('every rule has a positive fixture control and every control names a real rule', () => {
  const ids = [...tierById(rulesText).keys()];
  const stored = readdirSync(CONTROLS_DIR);
  assert.ok(stored.every(name => /\.\w+\.txt$/.test(name)), 'fixtures stay out of language budgets');
  const controls = stored.flatMap(name => parseControls(name.replace(/\.txt$/, ''), readFileSync(join(CONTROLS_DIR, name), 'utf8')));
  const positives = controls.filter(control => control.kind === 'ruleid');
  const fired = positives.map(control => ({ file: control.file, line: control.line, rule: control.rule }));
  assert.deepEqual(verifyControls(controls, fired, ids), []);
  assert.ok(controls.some(control => control.kind === 'ok'));
});

test('control verification reports silent positives and noisy safe lines', () => {
  const controls = parseControls('a.py', '# ruleid: r1\nx()\n# ok: r1\ny()\n');
  assert.deepEqual(controls.map(({ line, kind }) => [line, kind]), [[2, 'ruleid'], [4, 'ok']]);
  const failures = verifyControls(controls, [{ file: 'a.py', line: 4, rule: 'r1' }], ['r1', 'r2']);
  assert.deepEqual(failures, ['a.py:2 r1 did not fire', 'a.py:4 r1 fired on a safe control', 'r2 has no positive control']);
});

const rules = [
  { id: 'python.sink-param-to-path', family: 'path', tier: 'sink-coverage', languages: ['python'] },
  { id: 'lead.path-text-join', family: 'path', tier: 'lead', languages: ['python', 'go'] },
  { id: 'lead.sql-text-interpolation', family: 'sql', tier: 'lead', languages: ['python'] },
];

test('triage ranks agreeing AST leads on changed lines first and keeps the budget', () => {
  const leads = [
    { rule: 'lead.sql-text-interpolation', path: 'a.py', line: 90 },
    { rule: 'lead.path-text-join', path: 'a.py', line: 10 },
    { rule: 'python.sink-param-to-path', path: 'a.py', line: 11 },
    { rule: 'lead.path-text-join', path: 'b.py', line: 3 },
    { rule: 'unknown.rule', path: 'a.py', line: 11 },
  ];
  const hunks = new Map([['a.py', new Set([11])]]);
  const result = triageLeads(leads, rules, { hunks, budget: 2, density: 0 });
  assert.equal(result.total, 4);
  assert.equal(result.deferred, 2);
  assert.deepEqual(result.review[0], { path: 'a.py', line: 11, rules: ['python.sink-param-to-path'], families: ['path'],
    score: 6, reasons: ['ast-sink', '2-rule-agreement', 'on-changed-line'] });
  assert.equal(result.review[1].line, 10);
  assert.ok(result.review[1].reasons.includes('near-change'));
  assert.deepEqual(result.ignored, { unknown_rule: 1, malformed: 0, duplicate: 0 });
  const unscoped = triageLeads(leads, rules, { budget: 10, density: 0 });
  assert.equal(unscoped.review.at(-1).reasons.length, 0);
});

test('silence report explains why a family produced no lead', () => {
  const leads = [{ rule: 'lead.path-text-join', path: 'a.py', line: 40 }];
  const hunks = new Map([['a.py', new Set([1, 2])]]);
  const report = silenceReport(['path', 'sql', 'cmd'], leads, rules, { files: ['a.py'], hunks });
  assert.deepEqual(report, [
    { family: 'path', reason: 'family_sinks_outside_changed_lines', leads: 1 },
    { family: 'sql', reason: 'no_family_sink_in_scope' },
    { family: 'cmd', reason: 'no_rule_for_family_in_scope_languages' },
  ]);
  assert.deepEqual(silenceReport(['path'], [], rules, { files: ['README.md'] }), [{ family: 'path', reason: 'no_supported_language_in_scope' }]);
  assert.deepEqual(silenceReport(['path'], leads, rules, { files: ['a.py'] }), [{ family: 'path', reason: 'leads_present', leads: 1 }]);
});

test('diff hunks read either side and SARIF leads drop malformed results', () => {
  const diff = '--- a/x.go\n+++ b/x.go\n@@ -10,2 +12,3 @@\n-a\n+b\n--- /dev/null\n+++ b/new.go\n@@ -0,0 +1 @@\n+c\n';
  assert.deepEqual([...diffHunks(diff).get('x.go')], [10, 11]);
  assert.equal(diffHunks(diff).has('new.go'), false);
  assert.deepEqual([...diffHunks(diff, 'new').get('x.go')], [12, 13, 14]);
  assert.deepEqual([...diffHunks(diff, 'new').get('new.go')], [1]);
  const sarif = { runs: [{ results: [
    { ruleId: 'r', locations: [{ physicalLocation: { artifactLocation: { uri: 'x.go' }, region: { startLine: 3 } } }] },
    { ruleId: 'r', locations: [] },
  ] }] };
  assert.deepEqual(sarifLeads(sarif), [{ rule: 'r', path: 'x.go', line: 3 }]);
  assert.throws(() => sarifLeads({}), /Invalid SARIF/);
});

test('triage survives malformed, duplicate, prefixed and Windows-style leads', () => {
  const leads = [null, {}, { rule: 'lead.path-text-join', path: '', line: 1 }, { rule: 'lead.path-text-join', path: 'a.py', line: 0 },
    { rule: 'lead.path-text-join', path: 'a.py', line: 2.5 },
    { rule: 'home.runner.rules.python.sink-param-to-path', path: '.\\src\\a.py', line: 4 },
    { rule: 'python.sink-param-to-path', path: './src/a.py', line: 4 },
    { rule: 'lead.path-text-join', path: 'src/a.py', line: 4 }];
  const result = triageLeads(leads, rules, { budget: 3 });
  assert.deepEqual(result.ignored, { unknown_rule: 0, malformed: 5, duplicate: 1 });
  assert.equal(result.total, 1);
  assert.deepEqual(result.review[0].rules, ['lead.path-text-join', 'python.sink-param-to-path']);
  assert.equal(result.review[0].path, 'src/a.py');
  assert.deepEqual(triageLeads(undefined, rules), { review: [], deferred: 0, total: 0, ignored: { unknown_rule: 0, malformed: 0, duplicate: 0 } });
  assert.throws(() => triageLeads([], rules, { budget: 0 }), /budget/);
  assert.equal(normalizeLeadPath('//abs/x.go'), 'abs/x.go');
  assert.equal(ruleResolver(rules)('x.python.sink-param-to-path').id, 'python.sink-param-to-path');
  assert.equal(ruleResolver(rules)(42), undefined);
});

test('family focus, rule priors and busy-file density reorder leads', () => {
  const leads = [{ rule: 'lead.sql-text-interpolation', path: 'q.py', line: 5 }, { rule: 'lead.path-text-join', path: 'p.py', line: 5 }];
  assert.equal(triageLeads(leads, rules, { families: ['sql'], budget: 1 }).review[0].path, 'q.py');
  assert.equal(triageLeads(leads, rules, { families: ['path'], budget: 1 }).review[0].path, 'p.py');
  const priors = new Map([['lead.sql-text-interpolation', 1.5]]);
  const weighted = triageLeads(leads, rules, { priors, budget: 1 }).review[0];
  assert.equal(weighted.path, 'q.py');
  assert.ok(weighted.reasons.includes('rule-yield'));
  const busy = [...Array.from({ length: 16 }, (_, index) => ({ rule: 'lead.path-text-join', path: 'busy.py', line: 10 * (index + 1) })),
    { rule: 'lead.path-text-join', path: 'quiet.py', line: 3 }];
  assert.equal(triageLeads(busy, rules, { budget: 1 }).review[0].path, 'quiet.py');
  assert.equal(triageLeads(busy, rules, { budget: 1, density: 0 }).review[0].path, 'busy.py');
});

test('rule priors are smoothed log-odds against the pooled rate', () => {
  const labelled = [...Array(10)].map(() => ({ rule: 'good', good: true }))
    .concat([...Array(90)].map(() => ({ rule: 'noisy', good: false })), [{ rule: 'rare', good: true }]);
  const priors = rulePriors(labelled, { strength: 5 });
  assert.ok(priors.get('good') > 1 && priors.get('noisy') < 0);
  assert.ok(Math.abs(priors.get('rare')) < priors.get('good'), 'one observation stays near zero');
});

test('shipped priors bind to the exact rules; stale or broken priors degrade to unweighted triage', () => {
  const ids = [...tierById(rulesText).keys()];
  const shipped = loadPriors(readFileSync(PRIORS_PATH, 'utf8'), rulesText, ids);
  assert.equal(shipped.warning, null);
  assert.ok(shipped.priors.size > 20);
  assert.ok([...shipped.priors.values()].every(weight => weight >= -3 && weight <= 3));
  assert.match(loadPriors(readFileSync(PRIORS_PATH, 'utf8'), `${rulesText}\n`, ids).warning, /other rules/);
  assert.match(loadPriors('{', rulesText, ids).warning, /unreadable/);
  assert.match(loadPriors('{"schema":"x"}', rulesText, ids).warning, /schema/);
});

test('triage stays linear enough for large reports', () => {
  const leads = Array.from({ length: 30000 }, (_, index) => ({ rule: index % 2 ? 'lead.path-text-join' : 'python.sink-param-to-path',
    path: `f${index % 50}.py`, line: index + 1 }));
  const started = performance.now();
  const result = triageLeads(leads, rules, { budget: 10 });
  assert.equal(result.total, 30000);
  assert.ok(performance.now() - started < 3000);
});

test('registered evaluation keeps every case in the denominator and measures triage reach', () => {
  const sarif = leads => ({ runs: [{ results: leads.map(([rule, uri, line]) => ({ ruleId: rule,
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }] })) }] });
  const reports = {
    a: sarif([['lead.path-text-join', 'a.py', 3], ['lead.sql-text-interpolation', 'a.py', 9]]),
    b: sarif([['lead.sql-text-interpolation', 'b.py', 1], ['python.sink-param-to-path', 'b.py', 50], ['lead.path-text-join', 'b.py', 7]]),
  };
  const row = (ghsa, extra) => ({ ghsa, status: 'scored', families: ['path'], alerts_in_changed_files: 2, ...extra });
  const candidate = { manifest_cases_sha256: 'm', cases: [
    row('A', { hunk_hit: true, hunk_findings: [['lead.path-text-join', 'a.py', 3]], captures: { old: { sarif: { path: 'a' } } } }),
    row('B', { hunk_hit: true, hunk_findings: [['lead.path-text-join', 'b.py', 7]], captures: { old: { sarif: { path: 'b' } } } }),
    row('C', { hunk_hit: false }),
    row('D', { hunk_hit: true, hunk_findings: [['lead.path-text-join', 'd.py', 1]], captures: { old: { sarif: { path: 'missing' } } } }),
    { ghsa: 'E', status: 'error', hunk_hit: false },
  ] };
  const baseline = { manifest_cases_sha256: 'm', cases: [{ ghsa: 'C', hunk_hit: true }, { ghsa: 'A', hunk_hit: true }] };
  const readSarif = path => { if (!reports[path]) throw new Error('no retained SARIF'); return reports[path]; };
  const result = evaluateScores(candidate, { baseline, rules, readSarif, budgets: [1, 2] });
  assert.equal(result.registered, 5);
  assert.equal(result.scored, 4);
  assert.deepEqual([result.candidate.hits, result.baseline.hits, result.union.hits], [3, 2, 4]);
  assert.equal(result.triage_with_family_focus.top_1.hits, 1);
  assert.equal(result.triage_with_family_focus.top_2.hits, 2);
  assert.deepEqual(result.unreadable_reports, ['D: no retained SARIF']);
  assert.throws(() => evaluateScores(candidate, { baseline: { manifest_cases_sha256: 'x', cases: [] }, rules, readSarif }), /different manifest/);
  assert.throws(() => evaluateScores({ cases: [] }, { rules, readSarif }), /no cases/);
  assert.deepEqual(wilson(0, 0), [0, 0]);
  const [low, high] = wilson(31, 329);
  assert.ok(low > 0.06 && low < 0.07 && high > 0.13 && high < 0.14);
});

test('CLI commands validate input and run check, triage and evaluate end to end', () => {
  assert.throws(() => main([]), UsageError);
  assert.throws(() => main(['controls']), /--engine/);
  assert.equal(main(['check']).state, 'PASS');
  assert.deepEqual(parseOptions(['--a', '1', '--b']).option('b'), null);
  const work = mkdtempSync(join(tmpdir(), 'cf-sink-cli-'));
  try {
    const result = (id, uri, line) => ({ ruleId: id, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }] });
    const sarif = { runs: [{ results: [result('python.sink-param-to-path', 'app.py', 4), result('lead.sql-text-interpolation', 'app.py', 30)] }] };
    writeFileSync(join(work, 'r.sarif'), JSON.stringify(sarif));
    writeFileSync(join(work, 'd.patch'), '--- a/app.py\n+++ b/app.py\n@@ -3,2 +3,2 @@\n-x\n+y\n');
    const triaged = main(['triage', '--sarif', join(work, 'r.sarif'), '--diff', join(work, 'd.patch'), '--budget', '1', '--focus', 'path']);
    assert.equal(triaged.review[0].line, 4);
    assert.equal(triaged.kind, 'review_leads');
    assert.equal(triaged.notice, LEAD_NOTICE);
    assert.ok(triaged.review.every(item => item.status === 'lead'));
    assert.equal(triaged.weighted, true);
    assert.throws(() => main(['triage', '--sarif', join(work, 'r.sarif'), '--budget', '0']), /--budget/);
    assert.throws(() => main(['triage', '--sarif', join(work, 'r.sarif'), '--focus', 'nope']), /--focus/);
    mkdirSync(join(work, 'scan'));
    writeFileSync(join(work, 'scan', 'old.sarif'), JSON.stringify(sarif));
    const ruleset = createHash('sha256').update(rulesText).digest('hex');
    const score = { manifest_cases_sha256: 'm', ruleset_sha256: ruleset, cases: [{ ghsa: 'G', status: 'scored', families: ['path'], hunk_hit: true,
      hunk_findings: [['python.sink-param-to-path', 'app.py', 4]], captures: { old: { sarif: { path: 'scan/old.sarif' } } } }] };
    writeFileSync(join(work, 'score.json'), JSON.stringify(score));
    const evaluated = main(['evaluate', '--score', join(work, 'score.json'), '--workdir', work, '--out', join(work, 'out.json')]);
    assert.equal(evaluated.triage_with_family_focus.top_1.hits, 1);
    writeFileSync(join(work, 'other.json'), JSON.stringify({ ...score, ruleset_sha256: '0' }));
    assert.throws(() => main(['evaluate', '--score', join(work, 'other.json'), '--workdir', work]), /not produced by these/);
    const read = sarifReader(work);
    assert.throws(() => read('../escape.sarif'), /leaves the workdir/);
    assert.throws(() => read('scan/old.sarif', '0'.repeat(64)), /digest differs/);
    assert.throws(() => read(undefined), /no retained SARIF/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('triage still matches the golden fixture the Python product port is checked against', () => {
  const golden = JSON.parse(readFileSync('tests/fixtures/lead_triage_golden.json', 'utf8'));
  const goldenRules = [...new Set(golden.leads.map(lead => lead.rule_id))].map(id => ({ id, family: 'path',
    tier: id.startsWith('lead.') ? 'lead' : 'sink-coverage' }));
  const leads = golden.leads.map(lead => ({ rule: lead.rule_id, path: lead.path, line: lead.line }));
  for (const [name, priors] of [['no_priors', null], ['priors', new Map(Object.entries(golden.priors))]]) {
    const review = triageLeads(leads, goldenRules, { budget: 1000, priors }).review
      .map(line => ({ path: line.path, line: line.line, score: line.score, reasons: line.reasons, rules: line.rules }));
    assert.deepEqual(review, golden.expected[name]);
  }
});
