import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildPackets, caseLines, CONFIRMED_ROUTES, elephantQueue, evaluateRouter, LABELS, packetId, parseVerdicts, routeLeads, routeOf, ROUTES,
  mergeVerdicts, samplePrecision, snippet, splitPackets } from './lead_router.mjs';
import { containedReader, memoryFrom, routerMain, RouterUsageError } from './lead_router_cli.mjs';
import { checkRuleFile, PROFILE_PATH, RULES_PATH } from './sink_coverage.mjs';

const rules = [
  { id: 'python.sink-param-to-path', cwes: ['CWE-22'], family: 'path', tier: 'sink-coverage', message: 'path sink', languages: ['python'] },
  { id: 'lead.sql-text-interpolation', cwes: ['CWE-89'], family: 'sql', tier: 'lead', message: 'sql text', languages: ['python'] },
];
const lines = (n) => Array.from({ length: n }, (_, i) => ({ id: `P${i}`, case: 'C', path: 'a.py', line: i + 1, rules: ['python.sink-param-to-path'] }));

test('packet ids are stable, versioned and path-normalized', () => {
  assert.equal(packetId('C', './a.py', 3), packetId('C', 'a.py', 3));
  assert.notEqual(packetId('C', 'a.py', 3), packetId('C', 'a.py', 4));
  assert.match(packetId('C', 'a.py', 3), /^P[0-9a-f]{16}$/);
});

test('snippets mark the lead line, clip long lines and reject lines outside the file', () => {
  const text = ['a', 'b', 'x'.repeat(500), 'd'].join('\n');
  const out = snippet(text, 3, { before: 1, after: 5 });
  assert.equal(out.split('\n').length, 3);
  assert.match(out.split('\n')[1], /^>> {5}3 \| x{240}$/);
  assert.throws(() => snippet(text, 9, { before: 1, after: 1 }), /outside the file/);
  assert.throws(() => snippet(text, 0, { before: 1, after: 1 }), /outside the file/);
});

test('packets are blind: no advisory, hunk or score fields, and elephant packets carry track records', () => {
  const items = [{ case: 'GHSA-x', repository: 'o/r', path: 'a.py', line: 2, rules: ['python.sink-param-to-path'], score: 9, families: ['path'] }];
  const read = () => 'one\ntwo\nthree';
  const [goldfish] = buildPackets(items, rules, read, { stage: 'goldfish' });
  assert.deepEqual(Object.keys(goldfish).sort(), ['context', 'id', 'line', 'path', 'rules', 'stage']);
  assert.equal(goldfish.rules[0].track_record, undefined);
  assert.ok(!JSON.stringify(goldfish).includes('GHSA'));
  assert.ok(!JSON.stringify(goldfish).includes('o/r'));
  const [elephant] = buildPackets(items, rules, read, { stage: 'elephant', priors: new Map([['python.sink-param-to-path', 0.7]]) });
  assert.equal(elephant.rules[0].track_record, 0.7);
  assert.throws(() => buildPackets([...items, ...items], rules, read), /duplicate packet/);
  assert.throws(() => buildPackets(items, rules, read, { stage: 'whale' }), /unknown router stage/);
  assert.throws(() => buildPackets([{ ...items[0], rules: ['nope'] }], rules, read), /unknown rule/);
  const failed = [];
  const past = [{ ...items[0], line: 9 }, { ...items[0], line: 3 }];
  const kept = buildPackets(past, rules, read, { onError: (item, error) => failed.push([item.line, error.message]) });
  assert.deepEqual(kept.map(packet => packet.line), [3]);
  assert.deepEqual(failed, [[9, 'lead line is outside the file']]);
  assert.throws(() => buildPackets(past, rules, read), /outside the file/);
});

test('verdict files are validated strictly', () => {
  const ids = ['A', 'B', 'C'];
  const { verdicts, missing } = parseVerdicts([{ id: 'A', label: 'TP', reason: 'ok' }, { id: 'B', label: 'FP' }], ids);
  assert.equal(verdicts.get('A'), 'TP');
  assert.deepEqual(missing, ['C']);
  assert.throws(() => parseVerdicts({}, ids), /bounded JSON array/);
  assert.throws(() => parseVerdicts([{ id: 'Z', label: 'TP' }], ids), /unknown packet/);
  assert.throws(() => parseVerdicts([{ id: 'A', label: 'TP' }, { id: 'A', label: 'FP' }], ids), /duplicate verdict/);
  assert.throws(() => parseVerdicts([{ id: 'A', label: 'maybe' }], ids), /has label/);
  assert.throws(() => parseVerdicts([{ id: 'A', label: 'TP', reason: 'x'.repeat(601) }], ids), /short string/);
  assert.throws(() => parseVerdicts([null], ids), /object/);
  assert.deepEqual(LABELS, ['TP', 'FP', 'UNCLEAR']);
});

test('routing gate: both-pass first, nothing dropped, missing verdicts fail toward review', () => {
  assert.equal(routeOf('TP', 'TP'), 'both-tp');
  assert.equal(routeOf('UNCLEAR', 'TP'), 'elephant-tp');
  assert.equal(routeOf(undefined, 'TP'), 'elephant-tp');
  assert.equal(routeOf('TP', 'UNCLEAR'), 'elephant-unclear');
  assert.equal(routeOf('TP', undefined), 'elephant-unclear');
  assert.equal(routeOf('UNCLEAR', undefined), 'goldfish-unclear');
  assert.equal(routeOf('FP', 'TP'), 'goldfish-fp');
  assert.equal(routeOf('TP', 'FP'), 'elephant-fp');
  const all = lines(6);
  const goldfish = new Map([['P0', 'FP'], ['P1', 'TP'], ['P2', 'TP'], ['P3', 'UNCLEAR'], ['P4', 'TP']]);
  assert.deepEqual(elephantQueue(all, goldfish).map(line => line.id), ['P1', 'P2', 'P3', 'P4', 'P5']);
  const elephant = new Map([['P1', 'FP'], ['P2', 'TP'], ['P3', 'TP'], ['P4', 'UNCLEAR']]);
  const routed = routeLeads(all, goldfish, elephant, { budget: 6 });
  assert.deepEqual(routed.review.map(line => line.id), ['P2', 'P3', 'P4', 'P5', 'P0', 'P1']);
  assert.ok(routed.review.every(line => line.status === 'lead'));
  assert.equal(Object.values(routed.counts).reduce((a, b) => a + b, 0), 6);
  assert.deepEqual(Object.keys(routed.counts), [...ROUTES]);
  assert.equal(routeLeads(all, goldfish, elephant, { budget: 2 }).deferred, 4);
  assert.throws(() => routeLeads(all, goldfish, elephant, { budget: 0 }), /budget/);
});

test('router evaluation counts reach over all registered cases', () => {
  const sarif = { runs: [{ results: [
    { ruleId: 'lead.sql-text-interpolation', locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py' }, region: { startLine: 1 } } }] },
    { ruleId: 'lead.sql-text-interpolation', locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py' }, region: { startLine: 9 } } }] },
    { ruleId: 'python.sink-param-to-path', locations: [{ physicalLocation: { artifactLocation: { uri: 'b.py' }, region: { startLine: 40 } } }] },
  ] }] };
  const rows = [
    { ghsa: 'G', status: 'scored', hunk_hit: true, hunk_findings: [['lead.sql-text-interpolation', 'a.py', 9]], captures: { old: { sarif: { path: 'r' } } } },
    { ghsa: 'H', status: 'error', hunk_hit: false },
  ];
  const ordered = caseLines('G', JSON.parse(JSON.stringify(sarif.runs[0].results.map(r => ({ rule: r.ruleId,
    path: r.locations[0].physicalLocation.artifactLocation.uri, line: r.locations[0].physicalLocation.region.startLine })))), rules);
  const target = ordered.find(line => line.line === 9);
  const goldfish = new Map([[target.id, 'TP']]), elephant = new Map([[target.id, 'TP']]);
  const result = evaluateRouter(rows, { rules, priors: null, readSarif: () => sarif, goldfish, elephant, budgets: [1, 3] });
  assert.equal(result.registered, 2);
  assert.equal(result.router_without_focus.top_1.hits, 1);
  assert.equal(result.triage_without_focus.top_3.hits, 1);
  assert.equal(result.triage_without_priors.top_3.hits, 1);
  assert.equal(result.cases.length, 1);
  assert.deepEqual(result.cases[0].review[0], { id: target.id, path: 'a.py', line: 9, rules: target.rules, route: 'both-tp', fix_hunk: true });
  assert.ok(result.cases[0].review.length <= 5);
  assert.deepEqual(CONFIRMED_ROUTES, ['both-tp', 'elephant-tp']);
  assert.equal(result.confirmed.lines, 1);
  assert.equal(result.confirmed.advisories_with_confirmed_fix_hunk.hits, 1);
  const subset = evaluateRouter(rows, { rules, priors: null, readSarif: () => sarif, goldfish, elephant, budgets: [1], subset: new Set(['H']) });
  assert.equal(subset.subset.registered, 1);
  assert.equal(subset.subset.router_without_focus.top_1.hits, 0);
  const broken = evaluateRouter(rows, { rules, priors: null, readSarif: () => { throw new Error('gone'); }, goldfish, elephant, budgets: [1] });
  assert.deepEqual(broken.unreadable_reports, ['G: gone']);
  // A percent-encoded SARIF uri is decoded against the case's retained source paths, as the harness does.
  const encoded = { runs: [{ results: [{ ruleId: 'lead.sql-text-interpolation',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'my%20file.py' }, region: { startLine: 9 } } }] }] }] };
  const spaced = [{ ...rows[0], hunk_findings: [['lead.sql-text-interpolation', 'my file.py', 9]], source_packets: { old: [{ path: 'my file.py' }] } }];
  const decoded = evaluateRouter(spaced, { rules, priors: null, readSarif: () => encoded, goldfish: new Map(), elephant: new Map(), budgets: [1] });
  assert.equal(decoded.cases[0].review[0].path, 'my file.py');
  assert.equal(decoded.triage_without_focus.top_1.hits, 1);
});

test('precision sample is seeded, blinded and bounded', () => {
  const cases = [{ case: 'G', review: [1, 2, 3].map(n => ({ id: `P${n}`, path: 'a.py', line: n, rules: ['r'], route: 'both-tp', fix_hunk: n === 2 })) },
    { case: 'H', review: [{ id: 'P9', path: 'b.py', line: 9, rules: ['r'], route: 'goldfish-fp', fix_hunk: false }] }];
  const first = samplePrecision(cases, { seed: 's1', size: 3 });
  assert.equal(first.population, 4);
  assert.equal(first.lines.length, 3);
  assert.deepEqual(samplePrecision(cases, { seed: 's1', size: 3 }), first);
  assert.ok(first.lines.every(line => !('route' in line) && !('fix_hunk' in line)));
  assert.equal(samplePrecision(cases, { seed: 's1', size: 99 }).size, 4);
  assert.notDeepEqual(samplePrecision(cases, { seed: 's2', size: 4 }).lines, samplePrecision(cases, { seed: 's1', size: 4 }).lines);
  assert.throws(() => samplePrecision(cases, { seed: '' }), /registered seed/);
  assert.throws(() => samplePrecision(cases, { seed: 's', size: 0 }), /positive integer/);
  const withConfirmed = cases.map(item => ({ ...item, confirmed: item.review.filter(line => line.route === 'both-tp') }));
  const both = samplePrecision(withConfirmed, { seed: 's1', size: 1, confirmed: 10 });
  assert.equal(both.confirmed_population, 3 - (both.lines[0].case === 'G' ? 1 : 0));
  assert.ok(both.confirmed_lines.every(line => line.id !== both.lines[0].id));
});

test('batches split deterministically and merge strictly', () => {
  const packets = ['A', 'B', 'C'].map(id => ({ id }));
  const batches = splitPackets(packets, 2);
  assert.deepEqual(batches.map(batch => batch.map(packet => packet.id)), [['A', 'B'], ['C']]);
  const merged = mergeVerdicts(batches, [[{ id: 'B', label: 'FP' }, { id: 'A', label: 'TP' }], [{ id: 'C', label: 'UNCLEAR' }]]);
  assert.deepEqual(merged.map(row => row.id), ['A', 'B', 'C']);
  assert.throws(() => mergeVerdicts(batches, [[{ id: 'C', label: 'TP' }], []]), /unknown packet/);
  assert.throws(() => mergeVerdicts(batches, [[]]), /expected 2 verdict files/);
  assert.throws(() => splitPackets(packets, 0), /positive batch size/);
});

test('contained reader refuses escapes, oversize files and digest drift', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-router-'));
  try {
    writeFileSync(join(work, 'a.py'), 'x = 1\n');
    const digest = createHash('sha256').update('x = 1\n').digest('hex');
    const read = containedReader(work, new Map([['a.py', digest]]));
    assert.equal(read('a.py').toString(), 'x = 1\n');
    assert.throws(() => read('../a.py'), /leaves its root/);
    assert.throws(() => containedReader(work, new Map([['a.py', '0'.repeat(64)]]))('a.py'), /digest differs/);
    const outside = mkdtempSync(join(tmpdir(), 'cf-router-outside-'));
    try {
      writeFileSync(join(outside, 'secret.py'), 'token = 1\n');
      symlinkSync(join(outside, 'secret.py'), join(work, 'link.py'));
      assert.throws(() => read('link.py'), /leaves its root/);
    } finally { rmSync(outside, { recursive: true, force: true }); }
    mkdirSync(join(work, 'dir.py'));
    const open = containedReader(work);
    assert.throws(() => open('dir.py'), /not a regular file/);
    writeFileSync(join(work, 'other.py'), 'y = 2\n');
    assert.throws(() => read('other.py'), /no retained digest/);
    writeFileSync(join(work, 'big.py'), Buffer.alloc(4 * 1024 * 1024 + 1, 0x61));
    assert.throws(() => open('big.py'), /file too large/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('CLI builds packets, routes one repository and rejects bad input', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-router-cli-'));
  try {
    const text = readFileSync(RULES_PATH, 'utf8');
    const { rules: pinned } = checkRuleFile(text, JSON.parse(readFileSync(PROFILE_PATH, 'utf8')));
    const id = pinned.find(rule => rule.id === 'python.sink-param-to-path').id;
    mkdirSync(join(work, 'src'));
    writeFileSync(join(work, 'src', 'app.py'), 'import os\ndef read(name):\n    return open(os.path.join("/srv", name)).read()\n');
    writeFileSync(join(work, 'r.sarif'), JSON.stringify({ runs: [{ results: [{ ruleId: id,
      locations: [{ physicalLocation: { artifactLocation: { uri: 'app.py' }, region: { startLine: 3 } } }] }] }] }));
    const made = routerMain(['packets', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--stage', 'goldfish', '--out', join(work, 'g.json')]);
    assert.deepEqual(made, { stage: 'goldfish', packets: 1, lines: 1, unreadable_cases: 0, unreadable_lines: 0 });
    assert.throws(() => routerMain(['packets', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--top', 'abc', '--out', join(work, 'g.json')]),
      /--top must be a positive integer/);
    const packet = JSON.parse(readFileSync(join(work, 'g.json'), 'utf8')).packets[0];
    writeFileSync(join(work, 'gv.json'), JSON.stringify([{ id: packet.id, label: 'TP' }]));
    const routed = routerMain(['route', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--goldfish', join(work, 'gv.json')]);
    assert.equal(routed.kind, 'review_leads');
    assert.match(routed.notice, /not findings/);
    assert.equal(routed.review[0].route, 'elephant-unclear');
    assert.equal(routed.missing_verdicts.elephant, 1);
    writeFileSync(join(work, 'bad.json'), JSON.stringify([{ id: 'nope', label: 'TP' }]));
    assert.throws(() => routerMain(['route', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--goldfish', join(work, 'bad.json')]), /unknown packet/);
    assert.throws(() => routerMain(['packets', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--stage', 'elephant', '--out', join(work, 'e.json')]), /--goldfish/);
    assert.throws(() => routerMain(['nope']), RouterUsageError);
    writeFileSync(join(work, 'm.json'), JSON.stringify([{ label: 'TP', context: 'x', why: 'y' }]));
    routerMain(['packets', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--stage', 'elephant', '--goldfish', join(work, 'gv.json'),
      '--memory', join(work, 'm.json'), '--out', join(work, 'e.json')]);
    const elephant = JSON.parse(readFileSync(join(work, 'e.json'), 'utf8'));
    assert.equal(elephant.memory.length, 1);
    assert.equal(typeof elephant.packets[0].rules[0].track_record, 'number');
    writeFileSync(join(work, 'm2.json'), JSON.stringify([{ label: 'MAYBE', context: 'x', why: 'y' }]));
    assert.throws(() => routerMain(['packets', '--sarif', join(work, 'r.sarif'), '--source-root', join(work, 'src'), '--stage', 'elephant', '--goldfish', join(work, 'gv.json'),
      '--memory', join(work, 'm2.json'), '--out', join(work, 'e.json')]), /--memory/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('CLI cohort mode builds packets from a scored cohort and evaluates the router', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-router-cohort-'));
  try {
    const text = readFileSync(RULES_PATH, 'utf8');
    const source = 'import os\ndef read(name):\n    return open(os.path.join("/srv", name)).read()\n';
    mkdirSync(join(work, 'cases', 'k', 'old'), { recursive: true });
    mkdirSync(join(work, 'scan', 'G'), { recursive: true });
    writeFileSync(join(work, 'cases', 'k', 'old', 'app.py'), source);
    const sarif = JSON.stringify({ runs: [{ results: [{ ruleId: 'x.python.sink-param-to-path',
      locations: [{ physicalLocation: { artifactLocation: { uri: 'app.py' }, region: { startLine: 3 } } }] }] }] });
    writeFileSync(join(work, 'scan', 'G', 'old.sarif'), sarif);
    const digest = value => createHash('sha256').update(value).digest('hex');
    const score = { ruleset_sha256: digest(text), manifest_cases_sha256: 'm', cases: [
      { ghsa: 'G', status: 'scored', repository: 'o/r', hunk_hit: true, hunk_findings: [['python.sink-param-to-path', 'app.py', 3]],
        source_packets: { old: [{ path: 'app.py', sha256: digest(source) }] },
        captures: { old: { source_root: 'cases/k/old', sarif: { path: 'scan/G/old.sarif', sha256: digest(sarif) } } } },
      { ghsa: 'H', status: 'no_old_side_source', hunk_hit: false },
      { ghsa: 'J', status: 'scored', hunk_hit: false, captures: { old: { sarif: null, source_root: 'cases/k/old' } } },
      { ghsa: 'K', status: 'scored', hunk_hit: false, captures: { old: { source_root: '../outside', sarif: { path: 'scan/G/old.sarif', sha256: digest(sarif) } } } }] };
    writeFileSync(join(work, 'score.json'), JSON.stringify(score));
    const made = routerMain(['packets', '--score', join(work, 'score.json'), '--workdir', work, '--stage', 'goldfish', '--out', join(work, 'g.json')]);
    assert.equal(made.packets, 1);
    const written = JSON.parse(readFileSync(join(work, 'g.json'), 'utf8'));
    assert.deepEqual(written.unreadable_cases, ['J: no retained SARIF', 'K: source root leaves the workdir']);
    const packet = JSON.parse(readFileSync(join(work, 'g.json'), 'utf8')).packets[0];
    assert.ok(!JSON.stringify(packet).includes('"G"'));
    writeFileSync(join(work, 'gv.json'), JSON.stringify([{ id: packet.id, label: 'TP' }]));
    writeFileSync(join(work, 'ev.json'), JSON.stringify([{ id: packet.id, label: 'TP' }]));
    const result = routerMain(['evaluate', '--score', join(work, 'score.json'), '--workdir', work, '--goldfish', join(work, 'gv.json'),
      '--elephant', join(work, 'ev.json'), '--out', join(work, 'out.json')]);
    assert.equal(result.registered, 4);
    assert.equal(result.router_without_focus.top_1.hits, 1);
    assert.deepEqual(result.missing_verdicts, { goldfish: 0, elephant: 0 });
    assert.match(result.notice, /not findings/);
    assert.deepEqual(result.unreadable_reports, ['J: no retained SARIF', 'K: source root leaves the workdir']);
    assert.equal(result.inputs.goldfish, digest(readFileSync(join(work, 'gv.json'))));
    assert.equal(result.cases[0].review[0].route, 'both-tp');
    writeFileSync(join(work, 'subset.json'), JSON.stringify(['G']));
    const scoped = routerMain(['evaluate', '--score', join(work, 'score.json'), '--workdir', work, '--goldfish', join(work, 'gv.json'),
      '--elephant', join(work, 'ev.json'), '--subset', join(work, 'subset.json')]);
    assert.equal(scoped.subset.registered, 1);
    assert.equal(scoped.subset.router_without_focus.top_1.hits, 1);
    writeFileSync(join(work, 'none.json'), '[]');
    const lost = ['evaluate', '--score', join(work, 'score.json'), '--workdir', work, '--goldfish', join(work, 'gv.json'), '--elephant', join(work, 'none.json')];
    assert.throws(() => routerMain(lost), /have no verdict/);
    assert.equal(routerMain([...lost, '--allow-missing']).missing_verdicts.elephant, 1);
    const sampled = routerMain(['sample', '--evaluation', join(work, 'out.json'), '--seed', 'q', '--confirmed', '5', '--out', join(work, 's.json')]);
    assert.deepEqual(sampled, { population: 1, size: 1, confirmed_population: 0, confirmed: 0 });
    const batches = routerMain(['split', '--packets', join(work, 'g.json'), '--size', '1', '--out-dir', join(work, 'b')]);
    assert.deepEqual(batches, { batches: 1, packets: 1 });
    assert.equal(JSON.parse(readFileSync(join(work, 'b', 'batch-001.json'), 'utf8')).packets[0].id, packet.id);
    const merged = routerMain(['merge', '--packets', join(work, 'g.json'), '--size', '1', '--verdicts', join(work, 'gv.json'), '--out', join(work, 'gm.json')]);
    assert.deepEqual(merged, { verdicts: 1, packets: 1 });
    assert.throws(() => routerMain(['merge', '--packets', join(work, 'g.json'), '--size', '1', '--verdicts', `${join(work, 'gv.json')},${join(work, 'gv.json')}`,
      '--out', join(work, 'gm.json')]), /expected 1 verdict files/);
    assert.equal(JSON.parse(readFileSync(join(work, 's.json'), 'utf8')).lines[0].id, packet.id);
    assert.throws(() => routerMain(['sample', '--evaluation', join(work, 'score.json'), '--seed', 'q', '--out', join(work, 's.json')]), /lead-router evaluation/);
    writeFileSync(join(work, 'cases', 'k', 'old', 'app.py'), `${source}# changed\n`);
    const drift = routerMain(['packets', '--score', join(work, 'score.json'), '--workdir', work, '--stage', 'goldfish', '--out', join(work, 'g.json')]);
    assert.equal(drift.packets, 0);
    assert.match(JSON.parse(readFileSync(join(work, 'g.json'), 'utf8')).unreadable_lines[0].reason, /digest differs/);
    writeFileSync(join(work, 'score.json'), JSON.stringify({ ...score, ruleset_sha256: '0' }));
    assert.throws(() => routerMain(['packets', '--score', join(work, 'score.json'), '--workdir', work, '--out', join(work, 'g.json')]), /not produced by these/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('the Q7 registration pins the exact bytes until it is scanned', () => {
  const plan = JSON.parse(readFileSync('docs/evidence/fresh-test-plan-q7.json', 'utf8'));
  if (!plan.status.endsWith('not scanned')) return;
  for (const [path, pinned] of Object.entries(plan.candidate.sha256)) {
    assert.equal(createHash('sha256').update(readFileSync(path)).digest('hex'), pinned, `${path} changed after the Q7 registration`);
  }
  const disjoint = JSON.parse(readFileSync('docs/evidence/q7-repo-disjoint-cases.json', 'utf8'));
  const cohort = new Set(JSON.parse(readFileSync(`docs/evidence/${plan.cohort.file}`, 'utf8')).cases.map(item => item.ghsa));
  assert.ok(disjoint.length > 0 && disjoint.every(ghsa => cohort.has(ghsa)));
});

test('memoryFrom loads bounded labelled examples and refuses anything else', () => {
  assert.deepEqual(memoryFrom(null), []);
  const work = mkdtempSync(join(tmpdir(), 'cf-router-memory-'));
  try {
    const path = join(work, 'm.json');
    writeFileSync(path, JSON.stringify([{ label: 'TP', context: 'run(x)', why: 'user input' }]));
    assert.equal(memoryFrom(path).length, 1);
    for (const bad of [[{ label: 'UNCLEAR', context: 'a', why: 'b' }], [{ label: 'TP', context: 'x'.repeat(8001), why: 'b' }],
      Array.from({ length: 25 }, () => ({ label: 'FP', context: 'a', why: 'b' })), { label: 'TP' }]) {
      writeFileSync(path, JSON.stringify(bad));
      assert.throws(() => memoryFrom(path), RouterUsageError);
    }
    assert.deepEqual(JSON.parse(readFileSync('deploy/deep-adapters/router/memory.json', 'utf8')).length, memoryFrom('deploy/deep-adapters/router/memory.json').length);
  } finally { rmSync(work, { recursive: true, force: true }); }
});
