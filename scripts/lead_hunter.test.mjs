import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { calledNames, calleeSnippet, chanceOfHit, definedSymbol, extractHeaderLines, extractStaticAnchors, FAMILY_TEXT, findEnclosingSymbol, findSiblingCallers, findSiblingCallees, HUNTER_FAMILIES, HUNTER_LIMITS, HUNTER_VERSION,
  huntedFiles, hunterBatches, hunterId, hunterItem, hunterItemsForFile, hunterLeads, hunterRules, normalizeFindingFamilies, parseHunterAnswer } from './lead_hunter.mjs';
import { HUNTER_USAGE, hunterMain, HunterUsageError } from './lead_hunter_cli.mjs';
import { packetId } from './lead_router.mjs';
import { parseHunks, scopeExtensions, scoreCase } from './recall_harness.mjs';

const digest = value => createHash('sha256').update(value).digest('hex');
const diffOf = (path, oldStart, oldCount, body) => `diff --git a/${path} b/${path}\n--- a/${path}\n+++ b/${path}\n@@ -${oldStart},${oldCount} +${oldStart},${oldCount} @@\n${body}\n`;
const source = 'import os\ndef read(name):\n    return open(os.path.join("/srv", name)).read()\n\ndef ok():\n    return 1\n';
const caseDiff = diffOf('app.py', 2, 2, ' def read(name):\n-    return open(os.path.join("/srv", name)).read()\n+    return safe(name)')
  + 'diff --git a/new.py b/new.py\nnew file mode 100644\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,1 @@\n+x = 1\n'
  + diffOf('tests/test_app.py', 1, 1, '-a\n+b');

test('hunter version, families and limits are pinned', () => {
  assert.equal(HUNTER_VERSION, 'hunter.v5');
  assert.deepEqual(HUNTER_FAMILIES, ['cmd', 'code', 'deser', 'incl', 'overflow', 'path', 'sql', 'tls', 'xss']);
  assert.deepEqual({ ...HUNTER_LIMITS }, {
    fileLines: 8000, chunkLines: 600, chunkOverlap: 40, chunkThreshold: 900,
    lineChars: 1200, batchLines: 6000, findings: 8, reason: 400, items: 2000, calleeLines: 30,
  });
  assert.ok(Object.isFrozen(HUNTER_LIMITS) && Object.isFrozen(HUNTER_FAMILIES) && Object.isFrozen(FAMILY_TEXT));
  assert.deepEqual(Object.keys(FAMILY_TEXT).sort(), HUNTER_FAMILIES);
});

test('hunted files keep scored old-side files only: no tests, no files the fix added', () => {
  assert.deepEqual(huntedFiles(caseDiff, 'PyPI'), ['app.py']);
  assert.deepEqual(huntedFiles(caseDiff, 'npm'), []);
});

test('items are blinded, numbered, capped and stably identified', () => {
  const item = hunterItem('GHSA-x', 'app.py', source);
  assert.equal(item.id, hunterId('GHSA-x', 'app.py'));
  assert.match(item.id, /^H[0-9a-f]{16}$/);
  assert.notEqual(item.id, hunterId('GHSA-y', 'app.py'));
  assert.equal(item.digest, digest(source));
  assert.equal(item.text[0], `===== ITEM ${item.id} | file: app.py | 7 lines =====`);
  assert.equal(item.text[3], '    3 |     return open(os.path.join("/srv", name)).read()');
  assert.equal(item.text.at(-1), `===== END ${item.id} =====`);
  assert.doesNotMatch(item.text.join('\n'), /GHSA-x/);
  const long = hunterItem('C', 'big.py', `${'y'.repeat(1500)}\n`.repeat(9000));
  assert.equal(long.lines, HUNTER_LIMITS.fileLines);
  assert.equal(long.text[1].length, 8 + HUNTER_LIMITS.lineChars);
});

test('batches stay under the line budget, keep item order and list their ids first', () => {
  const items = Array.from({ length: 5 }, (_, index) => hunterItem('C', `f${index}.py`, 'x\n'.repeat(2500)));
  const batches = hunterBatches(items);
  assert.deepEqual(batches.map(batch => batch.ids.length), [2, 2, 1]);
  assert.deepEqual(batches.flatMap(batch => batch.ids), items.map(item => item.id));
  for (const batch of batches) {
    const lines = batch.text.split('\n');
    assert.equal(lines[0], `ITEMS IN THIS FILE: ${batch.ids.join(' ')}`);
    assert.equal(lines[1], `TOTAL LINES: ${lines.length - 1}`);
  }
  assert.deepEqual(hunterBatches([]), []);
  assert.equal(hunterBatches([hunterItem('C', 'huge.py', 'x\n'.repeat(3999)), hunterItem('C', 'b.py', 'x\n'.repeat(3999))]).length, 2);
});

test('answers are checked strictly against their items', () => {
  const item = hunterItem('C', 'app.py', source);
  const other = hunterItem('C', 'b.py', 'x\n');
  const good = [{ id: item.id, findings: [{ line: 3, family: 'path', also: 'incl', reason: 'joined name' }, { line: 6, family: 'code' },
    { line: 2, family: 'incl', also: ['path', 'code'] }] }, { id: other.id }];
  const parsed = parseHunterAnswer(good, [item, other]);
  assert.deepEqual(parsed.get(item.id), [
    { line: 3, families: ['incl', 'path'], reason: 'joined name' },
    { line: 6, families: ['code'] },
    { line: 2, families: ['code', 'incl', 'path'] },
  ]);
  assert.deepEqual(parsed.get(other.id), []);
  const bad = (findings, pattern) => assert.throws(() => parseHunterAnswer([{ id: item.id, findings }, { id: other.id }], [item, other]), pattern);
  bad([{ line: 0, family: 'path' }], /outside the file/);
  bad([{ line: 8, family: 'path' }], /outside the file/);
  bad([{ line: 1.5, family: 'path' }], /outside the file/);
  bad([{ line: 1, family: 'ssrf' }], /unknown family/);
  bad([{ line: 1, family: 'path', also: 'path' }], /up to 2 other known families/);
  bad([{ line: 1, family: 'path', also: ['incl', 'incl'] }], /up to 2 other known families/);
  bad([{ line: 1, family: 'path', also: ['incl', 'code', 'xss'] }], /up to 2 other known families/);
  bad([{ line: 1, family: 'path', also: ['ssrf'] }], /up to 2 other known families/);
  bad([{ line: 1, family: 'path', also: [] }], /up to 2 other known families/);
  bad([{ line: 1, family: 'path', reason: 'r'.repeat(401) }], /short string/);
  bad([null], /must be an object/);
  bad(Array.from({ length: 9 }, () => ({ line: 1, family: 'path' })), /at most 8/);
  bad('x', /at most 8/);
  assert.throws(() => parseHunterAnswer({}, [item]), /bounded JSON array/);
  assert.throws(() => parseHunterAnswer([{ id: 'Hnope' }], [item]), /unknown item/);
  assert.throws(() => parseHunterAnswer([{ id: item.id }, { id: item.id }], [item]), /duplicate/);
  assert.throws(() => parseHunterAnswer([{ id: item.id }], [item, other]), /1 items have no answer/);
});

test('hunter leads score with the registered hit rule, including the second family', () => {
  const item = hunterItem('C', 'app.py', source);
  const answers = parseHunterAnswer([{ id: item.id, findings: [{ line: 6, family: 'code' }, { line: 3, family: 'incl', also: 'path' }] }], [item]);
  const leads = hunterLeads([item], answers);
  assert.deepEqual(leads, [{ rule: 'hunter.code', path: 'app.py', line: 6 }, { rule: 'hunter.incl-path', path: 'app.py', line: 3 }]);
  assert.deepEqual(hunterRules(leads), { 'hunter.code': ['code'], 'hunter.incl-path': ['incl', 'path'] });
  assert.deepEqual(hunterLeads([item], answers, 1), leads.slice(0, 1));
  const hunks = parseHunks(caseDiff, scopeExtensions('PyPI'));
  const hit = scoreCase({ families: ['path'], hunks, editedLines: null, oldFindings: leads, newFindings: [], rules: hunterRules(leads) });
  assert.equal(hit.hunk_hit, true);
  const top1 = leads.slice(0, 1);
  assert.equal(scoreCase({ families: ['path'], hunks, editedLines: null, oldFindings: top1, newFindings: [], rules: hunterRules(top1) }).hunk_hit, false);
});

test('chance control gives the random-placement probability of a hunk or deleted-line hit', () => {
  const editedLines = {};
  const hunks = parseHunks(caseDiff, scopeExtensions('PyPI'), editedLines);
  const fileLines = { 'app.py': 10 };
  assert.deepEqual(chanceOfHit({ hunks, editedLines, fileLines, count: 0 }), { hunk: 0, deleted: 0 });
  const one = chanceOfHit({ hunks, editedLines, fileLines, count: 1 });
  assert.ok(Math.abs(one.hunk - 0.2) < 1e-12);
  assert.ok(Math.abs(one.deleted - 0.1) < 1e-12);
  const two = chanceOfHit({ hunks, editedLines, fileLines, count: 2 });
  assert.ok(Math.abs(two.hunk - (1 - 0.8 ** 2)) < 1e-12);
  assert.deepEqual(chanceOfHit({ hunks, editedLines, fileLines: {}, count: 5 }), { hunk: 0, deleted: 0 });
  assert.equal(chanceOfHit({ hunks, editedLines: null, fileLines, count: 1 }).deleted, 0);
  assert.equal(chanceOfHit({ hunks, editedLines, fileLines: { 'app.py': 2 }, count: 1 }).hunk, 0.5);
});

function retainReport(work, path, ruleId, startLine) {
  const location = { artifactLocation: { uri: 'app.py' }, region: { startLine } };
  const results = ruleId ? [{ ruleId, locations: [{ physicalLocation: location }] }] : [];
  const bytes = JSON.stringify({ runs: [{ results }] });
  writeFileSync(join(work, path), bytes);
  return { path, sha256: digest(bytes) };
}

function cohort(work) {
  mkdirSync(join(work, 'cases', 'k', 'old'), { recursive: true });
  writeFileSync(join(work, 'cases', 'k', 'old', 'app.py'), source);
  writeFileSync(join(work, 'cases', 'k', 'diff.patch'), caseDiff);
  const row = (ghsa, extra) => ({ ghsa, ecosystem: 'PyPI', families: ['path'], status: 'scored', ...extra,
    source_packets: { old: [{ path: 'app.py', sha256: digest(source) }] }, captures: { old: { source_root: 'cases/k/old' } } });
  const sink = { manifest_cases_sha256: 'm', cases: [row('G', { hunk_hit: false, family_alerts_in_changed_files: 1 }),
    { ghsa: 'H', status: 'no_in_language_source_change', hunk_hit: false },
    { ghsa: 'K', ecosystem: 'PyPI', families: ['path'], status: 'scored', captures: { old: { source_root: '../outside/old' } } }] };
  const baseline = { manifest_cases_sha256: 'm', cases: [row('G', { hunk_hit: true, edited_lines: { deleted_line_hit: true }, family_alerts_in_changed_files: 1 })] };
  sink.cases[0].captures.old.sarif = retainReport(work, 'sink.sarif', 'prefix.python.sink-param-to-path', 7);
  baseline.cases[0].captures.old.sarif = retainReport(work, 'base.sarif', 'prefix.python.request-path-traversal', 2);
  writeFileSync(join(work, 'sink.json'), JSON.stringify(sink));
  writeFileSync(join(work, 'base.json'), JSON.stringify(baseline));
}

test('CLI runs packets, merge, evaluate and verify-packets over a scored cohort', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-'));
  try {
    cohort(work);
    const out = join(work, 'h');
    assert.deepEqual(hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out]), { items: 1, batches: 1, unreadable_cases: 1 });
    const items = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8'));
    assert.equal(items.schema, 'factory.lead-hunter-items.v1');
    assert.deepEqual(items.unreadable_cases, ['K: path leaves its root']);
    const [item] = items.items;
    assert.deepEqual({ case: item.case, path: item.path, lines: item.lines, batch: item.batch, digest: item.digest }, { case: 'G', path: 'app.py', lines: 7, batch: 1, digest: digest(source) });
    assert.match(readFileSync(join(out, 'batch-001.txt'), 'utf8'), /^ITEMS IN THIS FILE: H[0-9a-f]{16}\n/);
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{ id: item.id, findings: [{ line: 3, family: 'path', reason: 'joined name' }] }]));
    assert.deepEqual(hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]), { items: 1, findings: 1 });
    assert.throws(() => hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', `${join(out, 'a1.json')},${join(out, 'a1.json')}`, '--out', join(out, 'f2.json')]), /expected 1 answer files/);
    writeFileSync(join(out, 'bad.json'), JSON.stringify([{ id: item.id, findings: [{ line: 99, family: 'path' }] }]));
    assert.throws(() => hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'bad.json'), '--out', join(out, 'f2.json')]), /outside the file/);
    const evaluate = ['evaluate', '--score', join(work, 'sink.json'), '--baseline', join(work, 'base.json'), '--workdir', work,
      '--items', join(out, 'items.json'), '--findings', join(out, 'f.json')];
    const result = hunterMain([...evaluate, '--out', join(out, 'e.json')]);
    assert.equal(result.hunter_version, 'hunter.v5');
    assert.equal(result.registered, 3);
    assert.deepEqual([result.baseline.hits, result.sink_coverage.hits, result.hunter.hits, result.union.hits], [1, 0, 1, 1]);
    assert.deepEqual([result.hunter.deleted_line.hits, result.baseline.deleted_line.hits, result.union.deleted_line.hits], [1, 1, 1]);
    assert.ok(Math.abs(result.hunter.chance.hunk_expected - 0.3) < 1e-9);
    assert.equal(result.hunter.chance.hunk_above_chance, 0.7);
    assert.equal(result.union.chance.hunk_expected, Math.round((1 - (1 - 2 / 7) ** 3) * 10) / 10);
    assert.deepEqual(result.unreadable_cases, ['K: path leaves its root']);
    assert.equal(JSON.parse(readFileSync(join(out, 'e.json'), 'utf8')).inputs.findings, digest(readFileSync(join(out, 'f.json'))));
    writeFileSync(join(work, 'subset.json'), JSON.stringify(['G']));
    assert.equal(hunterMain([...evaluate, '--subset', join(work, 'subset.json')]).subset.registered, 1);
    assert.equal(hunterMain([...evaluate, '--top', '1']).hunter.hits, 1);
    assert.throws(() => hunterMain([...evaluate, '--top', '0']), /positive integer/);
    writeFileSync(join(work, 'other.json'), JSON.stringify({ manifest_cases_sha256: 'n', cases: [] }));
    assert.throws(() => hunterMain([...evaluate.slice(0, 4), join(work, 'other.json'), ...evaluate.slice(5)]), /different cohorts/);
    writeFileSync(join(out, 'items.json'), `${readFileSync(join(out, 'items.json'), 'utf8')} `);
    assert.throws(() => hunterMain(evaluate), /different items file/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

// A hunt-sources index over the same cohort: G's Python file and H's template (no in-language change).
function huntCohort(work) {
  const template = '<p>{{ v | safe }}</p>\nend\n';
  const templateDiff = 'diff --git a/page.html b/page.html\n--- a/page.html\n+++ b/page.html\n@@ -1,2 +1,2 @@\n-<p>{{ v | safe }}</p>\n+<p>{{ v }}</p>\n end\n';
  const files = { G: [caseDiff, 'app.py', source], H: [templateDiff, 'page.html', template] };
  const cases = Object.entries(files).map(([ghsa, [diff, path, text]]) => {
    mkdirSync(join(work, 'hunt', 'cases', ghsa, 'old'), { recursive: true });
    writeFileSync(join(work, 'hunt', 'cases', ghsa, 'diff.patch'), diff);
    writeFileSync(join(work, 'hunt', 'cases', ghsa, 'old', path), text);
    return { ghsa, status: 'ready', root: `cases/${ghsa}`, diff_sha256: digest(diff), old: [{ path, sha256: digest(text), bytes: text.length }] };
  });
  writeFileSync(join(work, 'hunt.json'), JSON.stringify({ schema: 'factory.hunt-sources.v1', manifest_cases_sha256: 'm', cases }));
  const sink = JSON.parse(readFileSync(join(work, 'sink.json'), 'utf8'));
  sink.cases[1] = { ...sink.cases[1], ecosystem: 'Go', cwes: ['CWE-79'] };
  writeFileSync(join(work, 'sink.json'), JSON.stringify(sink));
  return ['--hunt-index', join(work, 'hunt.json'), '--hunt-workdir', join(work, 'hunt')];
}

test('source scope hunts templates and reports the ecosystem scope beside it', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-source-'));
  try {
    cohort(work);
    const hunt = huntCohort(work);
    const out = join(work, 'h');
    assert.deepEqual(hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out, ...hunt]), { items: 2, batches: 1, unreadable_cases: 1 });
    const items = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8'));
    assert.equal(items.scope, 'source');
    assert.equal(items.hunt_index_sha256, digest(readFileSync(join(work, 'hunt.json'))));
    const id = path => items.items.find(item => item.path === path).id;
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{ id: id('app.py'), findings: [{ line: 3, family: 'path' }] },
      { id: id('page.html'), findings: [{ line: 1, family: 'xss', also: ['code'] }] }]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    const evaluate = ['evaluate', '--score', join(work, 'sink.json'), '--baseline', join(work, 'base.json'), '--workdir', work,
      '--items', join(out, 'items.json'), '--findings', join(out, 'f.json')];
    const result = hunterMain([...evaluate, ...hunt]);
    assert.equal(result.scope, 'source');
    assert.equal(result.registered, 3);
    assert.deepEqual([result.baseline.hits, result.hunter.hits, result.union.hits], [1, 2, 2]);
    assert.deepEqual([result.ecosystem_scope.baseline.hits, result.ecosystem_scope.hunter.hits, result.ecosystem_scope.union.hits], [1, 1, 1]);
    assert.ok(Math.abs(result.cases.find(row => row.case === 'H').hunter.chance.hunk - 2 / 3) < 1e-9);
    assert.throws(() => hunterMain(evaluate), /disagree on scope/);
    const other = JSON.parse(readFileSync(join(work, 'hunt.json'), 'utf8'));
    writeFileSync(join(work, 'hunt.json'), JSON.stringify({ ...other, manifest_cases_sha256: 'n' }));
    assert.throws(() => hunterMain([...evaluate, ...hunt]), /different cohort/);
    writeFileSync(join(work, 'hunt.json'), JSON.stringify({ ...other, schema: 'x' }));
    assert.throws(() => hunterMain([...evaluate, ...hunt]), /hunt-sources index/);
    writeFileSync(join(work, 'hunt.json'), JSON.stringify(other));
    writeFileSync(join(work, 'hunt', 'cases', 'H', 'old', 'page.html'), 'changed\n');
    assert.match(hunterMain([...evaluate, ...hunt]).unreadable_cases.join(), /H: digest differs/);
    const made = hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work,
      '--score', join(work, 'sink.json'), '--out', join(out, 'p.json'), ...hunt]);
    assert.deepEqual(made, { packets: 1, unreadable_cases: 1 });
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('verify packets give the elephant a wide window on each hunter line', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-verify-'));
  try {
    cohort(work);
    const out = join(work, 'h');
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out]);
    const [item] = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8')).items;
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{ id: item.id, findings: [{ line: 3, family: 'path', also: 'incl' }, { line: 3, family: 'path' }] }]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    const made = hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work,
      '--score', join(work, 'sink.json'), '--out', join(out, 'p.json')]);
    assert.deepEqual(made, { packets: 1, unreadable_cases: 0 });
    const packets = JSON.parse(readFileSync(join(out, 'p.json'), 'utf8'));
    assert.equal(packets.stage, 'elephant');
    const [packet] = packets.packets;
    assert.deepEqual(packet.rules.map(rule => rule.id), ['hunter.incl', 'hunter.path']);
    assert.match(packet.context, /^>> +3 \| {5}return open/m);
    assert.doesNotMatch(JSON.stringify(packet), /GHSA|o\/r/);
    assert.equal(packet.rules[0].message, 'A first reviewer flagged this line as possible unsafe file inclusion.');
    const withMemory = join(work, 'memory.json');
    writeFileSync(withMemory, JSON.stringify([{ label: 'FP', context: 'x = 1', why: 'constant' }]));
    hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work,
      '--score', join(work, 'sink.json'), '--memory', withMemory, '--out', join(out, 'pm.json')]);
    assert.equal(JSON.parse(readFileSync(join(out, 'pm.json'), 'utf8')).memory.length, 1);
    writeFileSync(withMemory, JSON.stringify([{ label: 'MAYBE' }]));
    assert.throws(() => hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work,
      '--score', join(work, 'sink.json'), '--memory', withMemory, '--out', join(out, 'pm.json')]), HunterUsageError);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('hunter v5: adaptive chunking, hybrid anchors, deterministic normalization, reason + 1-hop caller expansion', () => {
  // 1. Adaptive chunking splits >900-line monoliths with overlap & imports header, and deduplicates leads to top-8
  const bigLines = ['import os', 'import yaml', '', ...Array.from({ length: 1250 }, (_, i) => (i % 50 === 0 ? `def handler_${i}(x):\n    return x` : `    v_${i} = ${i}`)).join('\n').split('\n')];
  const chunks = hunterItemsForFile('C', 'monolith.py', bigLines.join('\n'), { includeAnchors: true });
  assert.ok(chunks.length >= 2);
  assert.equal(chunks[0].start_line, 1);
  assert.ok(chunks[1].start_line <= chunks[0].end_line, 'chunks overlap cleanly');
  assert.match(chunks[1].text.join('\n'), /FILE HEADER/);

  // 2. Hybrid static anchors detect template XSS and merge SARIF sink leads
  const tpl = '<div>\n  {{ user_bio | safe }}\n</div>\n';
  const anchors = extractStaticAnchors('page.html', tpl, { extraLeads: [{ line: 1, family: 'xss' }] });
  assert.deepEqual(anchors.map(a => [a.line, a.family]), [[1, 'xss'], [2, 'xss']]);

  // 3. Deterministic out-of-sample-safe family normalization (zero extra lines)
  assert.deepEqual(normalizeFindingFamilies(['deser'], 'data = yaml.load(raw)', 'loader.py'), ['code', 'deser']);
  assert.deepEqual(normalizeFindingFamilies(['overflow'], 'IonReader.read(stream)', 'ion.cs'), ['code', 'deser', 'overflow']);
  assert.deepEqual(normalizeFindingFamilies(['code'], '<p>{{ name | safe }}</p>', 'page.twig'), ['code', 'xss']);
  assert.deepEqual(normalizeFindingFamilies(['path'], 'include($page);', 'index.php'), ['code', 'incl', 'path']);
  assert.deepEqual(normalizeFindingFamilies(['path'], 'exec.Command("sh", "-c", p)', 'run.go'), ['cmd', 'path']);
  assert.deepEqual(normalizeFindingFamilies(['sql'], 'db.query(q)', 'db.py'), ['sql']);

  // 4. Enclosing symbol & sibling 1-hop caller discovery
  assert.equal(findEnclosingSymbol(source, 3), 'read');
  const fileMap = new Map([['app.py', source], ['routes.py', 'def endpoint(req):\n    return read(req.args["f"])\n']]);
  const callers = findSiblingCallers(fileMap, 'app.py', 'read');
  assert.equal(callers.length, 1);
  assert.equal(callers[0].path, 'routes.py');
  assert.equal(callers[0].line, 2);
  assert.ok(extractHeaderLines(source, 5).length >= 1);

  // 5. End-to-end verify-packets -> confirm (UNCLEAR -> needs_caller) -> caller-packets -> confirm --second-elephant
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-v5-'));
  try {
    cohort(work);
    const out = join(work, 'h');
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out]);
    assert.match(readFileSync(join(out, 'batch-001.txt'), 'utf8'), /ANCHORS \(unverified static leads/);
    const [item] = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8')).items;
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{
      id: item.id,
      findings: [
        { line: 3, family: 'path', reason: 'unvalidated name flows into os.path.join and open()' },
        { line: 6, family: 'code', reason: 'constant return' },
      ],
    }]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    const common = ['--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work, '--score', join(work, 'sink.json')];
    hunterMain(['verify-packets', ...common, '--out', join(out, 'p.json')]);
    const packets = JSON.parse(readFileSync(join(out, 'p.json'), 'utf8')).packets;
    const p3pkt = packets.find(p => p.line === 3);
    assert.equal(p3pkt.hunter_reason, 'unvalidated name flows into os.path.join and open()');
    assert.equal(p3pkt.enclosing_symbol, 'read');
    assert.equal(p3pkt.static_agreement, false);

    // Pass 1: line 3 marked UNCLEAR (needs caller), line 6 marked FP
    const [p3, p6] = [3, 6].map(line => packetId('G', 'app.py', line));
    writeFileSync(join(out, 'v1.json'), JSON.stringify([{ id: p3, label: 'UNCLEAR' }, { id: p6, label: 'FP' }]));
    hunterMain(['confirm', ...common, '--packets', join(out, 'p.json'), '--elephant', join(out, 'v1.json'), '--out', join(out, 'c1.json')]);
    const c1 = JSON.parse(readFileSync(join(out, 'c1.json'), 'utf8'));
    assert.equal(c1.confirmed, 0);
    assert.equal(c1.confirmed_fix_hunk_recall.of, 3); // Includes the unscored and unreadable cases.
    assert.equal(c1.needs_caller, 1);
    assert.equal(c1.needs_caller_lines[0].line, 3);

    // Build pass-2 caller-packets strictly for UNCLEAR lines
    const cp = hunterMain(['caller-packets', '--confirmed', join(out, 'c1.json'), '--packets', join(out, 'p.json'),
      '--workdir', work, '--score', join(work, 'sink.json'), '--out', join(out, 'p2.json')]);
    assert.deepEqual(cp, { packets: 1, unreadable_cases: 0 });
    const p2 = JSON.parse(readFileSync(join(out, 'p2.json'), 'utf8'));
    assert.equal(p2.pass, 2);
    assert.equal(p2.packets[0].hunter_reason, 'unvalidated name flows into os.path.join and open()');

    // A caller answer must use the expanded role's ID, and its bytes enter the receipt.
    const second = ['confirm', ...common, '--packets', join(out, 'p.json'), '--elephant', join(out, 'v1.json'),
      '--caller-packets', join(out, 'p2.json'), '--second-elephant', join(out, 'v2.json'), '--out', join(out, 'c2.json')];
    writeFileSync(join(out, 'v2.json'), JSON.stringify([{ id: p3, label: 'TP' }]));
    assert.throws(() => hunterMain(second), /unknown packet/);
    writeFileSync(join(out, 'v2.json'), JSON.stringify([{ id: p2.packets[0].id, label: 'TP' }]));
    const c2sum = hunterMain(second);
    const final = JSON.parse(readFileSync(join(out, 'c2.json'), 'utf8'));
    assert.equal(final.schema, 'factory.lead-hunter-confirmed.v2');
    assert.equal(final.inputs['caller-packets'], digest(readFileSync(join(out, 'p2.json'))));
    assert.equal(final.inputs['second-elephant'], digest(readFileSync(join(out, 'v2.json'))));
    const saved = JSON.parse(readFileSync(join(out, 'p.json')));
    saved.packets.pop();
    writeFileSync(join(out, 'cut.json'), JSON.stringify(saved));
    writeFileSync(join(out, 'cut-v.json'), JSON.stringify(saved.packets.map(({ id }) => ({ id, label: 'TP' }))));
    assert.throws(() => hunterMain(['confirm', ...common, '--packets', join(out, 'cut.json'),
      '--elephant', join(out, 'cut-v.json'), '--out', join(out, 'cut-result.json')]), /packet lines do not match/);
    assert.equal(existsSync(join(out, 'cut-result.json')), false);
    assert.deepEqual(c2sum, { verified: 2, confirmed: 1, fix_hunk_lines: 1, advisories: 1 });
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('confirm keeps elephant-TP hunter lines; precision packets and labels cover both lanes blind', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-confirm-'));
  try {
    cohort(work);
    const out = join(work, 'h');
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out]);
    const [item] = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8')).items;
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{ id: item.id, findings: [{ line: 3, family: 'path' }, { line: 6, family: 'code' }, { line: 1, family: 'cmd' }] }]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    const common = ['--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--workdir', work, '--score', join(work, 'sink.json')];
    hunterMain(['verify-packets', ...common, '--out', join(out, 'p.json')]);
    const [p3, p6, p1] = [3, 6, 1].map(line => packetId('G', 'app.py', line));
    writeFileSync(join(out, 'v.json'), JSON.stringify([{ id: p3, label: 'TP' }, { id: p6, label: 'TP' }, { id: p1, label: 'FP' }]));
    const confirm = ['confirm', ...common, '--packets', join(out, 'p.json'), '--elephant', join(out, 'v.json'), '--out', join(out, 'c.json')];
    assert.deepEqual(hunterMain(confirm), { verified: 3, confirmed: 2, fix_hunk_lines: 1, advisories: 1 });
    const confirmed = JSON.parse(readFileSync(join(out, 'c.json'), 'utf8'));
    assert.deepEqual(confirmed.labels, { TP: 2, FP: 1, UNCLEAR: 0 });
    assert.deepEqual(confirmed.advisories_with_confirmed_fix_hunk, ['G']);
    assert.deepEqual(confirmed.lines.map(line => [line.line, line.fix_hunk]), [[3, true], [6, false]]);
    writeFileSync(join(out, 'v2.json'), JSON.stringify([{ id: p3, label: 'TP' }]));
    assert.throws(() => hunterMain([...confirm.slice(0, -4), '--elephant', join(out, 'v2.json'), '--out', join(out, 'c2.json')]), /2 hunter lines have no elephant verdict/);
    writeFileSync(join(out, 'v3.json'), JSON.stringify([{ id: 'Pnope', label: 'TP' }]));
    assert.throws(() => hunterMain([...confirm.slice(0, -4), '--elephant', join(out, 'v3.json'), '--out', join(out, 'c2.json')]), /--elephant: verdict for unknown packet/);
    const router = { cases: [{ case: 'G', confirmed: [{ id: p3, path: 'app.py', line: 3, rules: ['python.sink-param-to-path'] },
      { id: packetId('G', 'app.py', 2), path: 'app.py', line: 2, rules: ['no.such-rule'] }] }] };
    writeFileSync(join(out, 're.json'), JSON.stringify(router));
    const labels = join(out, 'labels');
    const made = hunterMain(['precision-packets', '--router-evaluation', join(out, 're.json'), '--confirmed', join(out, 'c.json'), '--score', join(work, 'sink.json'),
      '--workdir', work, '--seed', 's', '--batch', '2', '--out-dir', labels]);
    assert.deepEqual(made, { population: 3, drawn: 3, batches: 2 });
    const key = JSON.parse(readFileSync(join(labels, 'key.json'), 'utf8'));
    const byLine = Object.fromEntries(key.items.map(entry => [entry.line, entry]));
    assert.deepEqual(byLine[3].lanes, ['hunter', 'sink']);
    assert.deepEqual(byLine[2].families, []);
    const batch = JSON.parse(readFileSync(join(labels, 'label-batch-001.json'), 'utf8'));
    assert.equal(batch.length, 2);
    assert.doesNotMatch(JSON.stringify(batch), /hunter|sink|GHSA|P[0-9a-f]{16}/);
    const final = Object.fromEntries(key.items.map(entry => [entry.label_id, entry.line === 6 ? 'FP' : entry.line === 2 ? 'UNCLEAR' : 'TP']));
    writeFileSync(join(out, 'final.json'), JSON.stringify({ final }));
    const precision = hunterMain(['precision', '--key', join(labels, 'key.json'), '--labels', join(out, 'final.json'), '--out', join(out, 'r.json')]);
    assert.deepEqual([precision.confirmed.hits, precision.confirmed.of, precision.confirmed.unclear], [1, 3, 1]);
    assert.deepEqual([precision.hunter.hits, precision.hunter.of, precision.sink.hits, precision.sink.of], [1, 2, 1, 2]);
    assert.equal(precision.confirmed.excluding_unclear.of, 2);
    delete final[key.items[0].label_id];
    writeFileSync(join(out, 'final.json'), JSON.stringify(final));
    assert.throws(() => hunterMain(['precision', '--key', join(labels, 'key.json'), '--labels', join(out, 'final.json'), '--out', join(out, 'r.json')]), /1 drawn lines have no final label/);
    assert.throws(() => hunterMain(['precision', '--key', join(out, 'c.json'), '--labels', join(out, 'final.json'), '--out', join(out, 'r.json')]), /lead-precision key/);
    assert.throws(() => hunterMain(['precision-packets', '--router-evaluation', join(out, 're.json'), '--confirmed', join(out, 're.json')]), /confirm output/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('CLI rejects unknown commands and malformed inputs', () => {
  assert.throws(() => hunterMain(['nope']), HunterUsageError);
  assert.throws(() => hunterMain([]), new RegExp(HUNTER_USAGE.slice(0, 20)));
  assert.throws(() => hunterMain(['packets', '--workdir', '.', '--out-dir', '.']), /--score is required/);
  assert.throws(() => hunterMain(['packets', '--score', '/nonexistent.json']), /not readable JSON/);
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-bad-'));
  try {
    writeFileSync(join(work, 'x.json'), JSON.stringify({ schema: 'other' }));
    assert.throws(() => hunterMain(['merge', '--items', join(work, 'x.json'), '--answers', 'a', '--out', 'b']), /lead-hunter items file/);
    writeFileSync(join(work, 'items.json'), JSON.stringify({ schema: 'factory.lead-hunter-items.v1', unreadable_cases: [], items: [] }));
    assert.throws(() => hunterMain(['verify-packets', '--items', join(work, 'items.json'), '--findings', join(work, 'x.json')]), /merged lead-hunter findings/);
    writeFileSync(join(work, 'nocases.json'), JSON.stringify({}));
    assert.throws(() => hunterMain(['packets', '--score', join(work, 'nocases.json'), '--workdir', work, '--out-dir', join(work, 'o')]), /score has no cases/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('the Q8 registration pins every candidate byte until the scan', () => {
  const path = 'docs/evidence/fresh-test-plan-q8.json';
  if (!existsSync(path)) return;
  const plan = JSON.parse(readFileSync(path, 'utf8'));
  if (!plan.status.endsWith('not scanned')) return;
  for (const [file, pinned] of Object.entries(plan.candidate.sha256)) {
    assert.equal(digest(readFileSync(file)), pinned, `${file} changed after the Q8 registration`);
  }
  for (const file of ['scripts/lead_hunter.mjs', 'scripts/lead_hunter_cli.mjs', 'deploy/deep-adapters/hunter/hunter.md', 'deploy/deep-adapters/hunter/labeller.md']) {
    assert.ok(Object.hasOwn(plan.candidate.sha256, file), `${file} is not pinned`);
  }
  assert.equal(digest(readFileSync(`docs/evidence/${plan.cohort.file}`)), plan.cohort.sha256);
});

test('both Q9 jobs run the original pin checks and harness at the receipted commit', () => {
  const receipt = JSON.parse(readFileSync('docs/evidence/heldout-recall-results-20261211-q9-ci.json'));
  const registered = readFileSync('docs/evidence/fresh-test-plan-q9.json');
  assert.equal(receipt.workflow_conclusion, 'success');
  assert.equal(receipt.source_commit, 'a68440f5f53d7d58ff96132d3775fe2eef23937e');
  assert.equal(digest(registered), receipt.registration_sha256);
  const plan = JSON.parse(registered);
  assert.equal(Object.keys(plan.candidate.sha256).length, 24);
  // The registered suite checks every candidate byte in the frozen checkout, before cohort access.
  const workflow = readFileSync('.github/workflows/q9-heldout-eval.yml', 'utf8');
  const refs = [...workflow.matchAll(/uses: actions\/checkout@\w+\s+with:\s+ref: (\w+)/g)];
  assert.ok(workflow.includes(receipt.registration_sha256 + '  docs/evidence/fresh-test-plan-q9.json'));
  assert.deepEqual(refs.map(match => match[1]), [receipt.source_commit, receipt.source_commit]);
  assert.match(workflow, /node --test scripts\/lead_hunter\.test\.mjs/);
  assert.match(workflow, /needs: verify-preregistration/);
  for (const file of [
    'scripts/lead_hunter.mjs', 'scripts/lead_hunter_cli.mjs', 'scripts/hunt_sources.mjs',
    'deploy/deep-adapters/hunter/hunter.md', 'deploy/deep-adapters/hunter/confirm.md', 'deploy/deep-adapters/hunter/falsify.md',
    'deploy/deep-adapters/router/elephant.md', 'deploy/deep-adapters/router/memory.json',
    'deploy/deep-adapters/hunter/labeller.md', 'deploy/deep-adapters/hunter/adjudicator.md',
    'docs/evidence/q9-repo-disjoint-cases.json',
  ]) {
    assert.ok(Object.hasOwn(plan.candidate.sha256, file), `${file} is not pinned`);
  }
  assert.equal(digest(readFileSync(`docs/evidence/${plan.cohort.file}`)), plan.cohort.sha256);
  assert.equal(digest(readFileSync(`docs/evidence/${plan.post_cutoff_cohort.file}`)), plan.post_cutoff_cohort.sha256);
});

test('evaluate deduplicates static-anchor echoes in union_chance and reports hunter_novel + confirmed Wilson CI', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-dedup-'));
  try {
    cohort(work);
    const sink = JSON.parse(readFileSync(join(work, 'sink.json')));
    sink.cases[0].captures.old.sarif = retainReport(work, 'sink.sarif', 'prefix.python.sink-param-to-path', 3);
    writeFileSync(join(work, 'sink.json'), JSON.stringify(sink));
    const base = JSON.parse(readFileSync(join(work, 'base.json'), 'utf8'));
    base.cases[0].family_alerts_in_changed_files = 0;
    base.cases[0].captures.old.sarif = retainReport(work, 'base.sarif', null);
    writeFileSync(join(work, 'base.json'), JSON.stringify(base));

    const out = join(work, 'h');
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out]);
    const [item] = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8')).items;
    writeFileSync(join(out, 'a1.json'), JSON.stringify([{ id: item.id, findings: [{ line: 3, family: 'path', also: ['code'], reason: 'echoed sink lead' }] }]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    const evalEcho = hunterMain(['evaluate', '--score', join(work, 'sink.json'), '--baseline', join(work, 'base.json'),
      '--workdir', work, '--items', join(out, 'items.json'), '--findings', join(out, 'f.json')]);
    assert.equal(evalEcho.cases[0].anchor_echo_leads, 1);
    assert.equal(evalEcho.cases[0].hunter_novel.leads, 0);
    assert.equal(evalEcho.hunter_novel.hits, 0);
    assert.equal(evalEcho.hunter.hits, 1);
    assert.equal(evalEcho.union.chance.hunk_expected, evalEcho.static_union.chance.hunk_expected);

    hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'),
      '--workdir', work, '--score', join(work, 'sink.json'), '--out', join(out, 'p.json')]);
    const pid = JSON.parse(readFileSync(join(out, 'p.json'), 'utf8')).packets[0].id;
    writeFileSync(join(out, 'e1.json'), JSON.stringify([{ id: pid, label: 'TP', reason: 'confirmed path traversal' }]));
    hunterMain(['confirm', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'),
      '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'),
      '--score', join(work, 'sink.json'), '--workdir', work, '--out', join(out, 'c.json')]);
    const conf = JSON.parse(readFileSync(join(out, 'c.json'), 'utf8'));
    assert.equal(conf.confirmed_fix_hunk_recall.hits, 1);
    assert.equal(conf.confirmed_fix_hunk_recall.wilson95.length, 2);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('both arms bind their own retained report and incomplete inputs cannot look novel', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-arm-roots-'));
  try {
    cohort(work);
    const out = join(work, 'h'), base = join(work, 'baseline');
    mkdirSync(base);
    const baseline = JSON.parse(readFileSync(join(work, 'base.json')));
    baseline.cases[0].captures.old.sarif = retainReport(base, 'sink.sarif', 'prefix.python.request-path-traversal', 3);
    writeFileSync(join(work, 'base.json'), JSON.stringify(baseline));
    const scope = ['--score', join(work, 'sink.json'), '--workdir', work];
    hunterMain(['packets', ...scope, '--out-dir', out]);
    const items = join(out, 'items.json'), answers = join(out, 'a.json'), findings = join(out, 'f.json');
    const [{ id }] = JSON.parse(readFileSync(items)).items;
    writeFileSync(answers, JSON.stringify([{ id, findings: [{ line: 3, family: 'path' }] }]));
    hunterMain(['merge', '--items', items, '--answers', answers, '--out', findings]);
    const evaluate = ['evaluate', ...scope, '--baseline', join(work, 'base.json'), '--baseline-workdir', base,
      '--items', items, '--findings', findings];
    const result = hunterMain(evaluate);
    assert.equal(result.cases[0].anchor_echo_leads, 1);
    assert.equal(result.hunter_novel.hits, 0);
    assert.equal(result.registered, 3);
    writeFileSync(join(base, 'sink.sarif'), '{}');
    const drift = hunterMain(evaluate);
    assert.equal(drift.status, 'INCOMPLETE');
    assert.equal(drift.hunter_novel.of, 3);
    assert.ok(drift.unreadable_cases.some(msg => msg.includes('digest differs')));
    assert.equal(drift.cases.length, 0);
    const merged = JSON.parse(readFileSync(findings));
    writeFileSync(findings, JSON.stringify({ ...merged, findings: {} }));
    assert.throws(() => hunterMain(evaluate), /one answer per hunter item/);
  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('verify-packets extracts sibling callees and falsify-packets + confirm --falsifier enforce dual-TP consensus', () => {
  const work = mkdtempSync(join(tmpdir(), 'cf-hunter-falsify-'));
  try {
    cohort(work);
    const calleeSrc = 'def read_helper(target):\n    return open(target).read()\n';
    const appWithCallee = `${source}\ndef run(x):\n    return read_helper(x)\n`;
    writeFileSync(join(work, 'cases', 'k', 'old', 'app.py'), appWithCallee);
    writeFileSync(join(work, 'cases', 'k', 'old', 'util.py'), calleeSrc);
    const out = join(work, 'h');
    const itemsFile = join(work, 'hunt.json');
    mkdirSync(join(work, 'hunt', 'cases', 'G', 'old'), { recursive: true });
    writeFileSync(join(work, 'hunt', 'cases', 'G', 'diff.patch'), caseDiff);
    writeFileSync(join(work, 'hunt', 'cases', 'G', 'old', 'app.py'), appWithCallee);
    writeFileSync(join(work, 'hunt', 'cases', 'G', 'old', 'util.py'), calleeSrc);
    writeFileSync(itemsFile, JSON.stringify({
      schema: 'factory.hunt-sources.v1', manifest_cases_sha256: 'm',
      cases: [{ ghsa: 'G', status: 'ready', root: 'cases/G', diff_sha256: digest(caseDiff),
        old: [{ path: 'app.py', sha256: digest(appWithCallee), bytes: appWithCallee.length },
              { path: 'util.py', sha256: digest(calleeSrc), bytes: calleeSrc.length }] }],
    }));
    const huntArgs = ['--hunt-index', itemsFile, '--hunt-workdir', join(work, 'hunt')];
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out, ...huntArgs]);
    const itemsList = JSON.parse(readFileSync(join(out, 'items.json'), 'utf8')).items;
    const appItem = itemsList.find(i => i.path === 'app.py'), utilItem = itemsList.find(i => i.path === 'util.py');
    writeFileSync(join(out, 'a1.json'), JSON.stringify([
      { id: appItem.id, findings: [
        { line: 3, family: 'path', reason: 'unvalidated path join' },
        { line: 6, family: 'code', reason: 'constant return' },
        { line: 9, family: 'path', reason: 'passes through read_helper' },
      ] },
      { id: utilItem.id, findings: [] },
    ]));
    hunterMain(['merge', '--items', join(out, 'items.json'), '--answers', join(out, 'a1.json'), '--out', join(out, 'f.json')]);
    hunterMain(['verify-packets', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'),
      '--workdir', work, '--score', join(work, 'sink.json'), '--out', join(out, 'p.json'), ...huntArgs]);
    const packets = JSON.parse(readFileSync(join(out, 'p.json'), 'utf8')).packets;
    const p9 = packets.find(p => p.line === 9);
    assert.equal(p9.callees[0].symbol, 'read_helper');
    assert.equal(p9.callees[0].path, 'util.py');

    const e1 = packets.map(p => ({ id: p.id, label: 'TP', reason: 'provisional TP' }));
    writeFileSync(join(out, 'e1.json'), JSON.stringify(e1));
    const falsifyMade = hunterMain(['falsify-packets', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'), '--out', join(out, 'pf.json')]);
    assert.equal(falsifyMade.packets, 3);

    const challenge = JSON.parse(readFileSync(join(out, 'pf.json'), 'utf8')).packets;
    assert.ok(challenge.every(p => p.stage === 'falsify' && !e1.some(e => e.id === p.id)));
    const [p3, p6, f9] = [3, 6, 9].map(line => challenge.find(p => p.line === line));
    const confirm = name => hunterMain(['confirm', '--items', join(out, 'items.json'), '--findings', join(out, 'f.json'),
      '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'), '--falsify-packets', join(out, 'pf.json'), '--falsifier', join(out, name),
      '--score', join(work, 'sink.json'), '--workdir', work, '--out', join(out, 'c.json'), ...huntArgs]);
    assert.throws(() => confirm('e1.json'), /unknown packet/);
    writeFileSync(join(out, 'f_bad.json'), JSON.stringify([{ id: p3.id, label: 'TP', reason: 'ok' }]));
    assert.throws(() => confirm('f_bad.json'), /have no falsifier verdict/);

    writeFileSync(join(out, 'f1.json'), JSON.stringify([
      { id: p3.id, label: 'TP', reason: 'verified sink + untrusted input + no guard' },
      { id: p6.id, label: 'FP', reason: 'constant literal only' },
      { id: f9.id, label: 'UNCLEAR', reason: 'caller provenance unshown' },
    ]));
    // Reject-only falsifier: FP drops line 6; UNCLEAR keeps line 9 as a disputed confirmation.
    const summary = confirm('f1.json');
    assert.deepEqual([summary.confirmed, summary.falsifier_rejected, summary.disputed], [2, 1, 1]);
    const conf = JSON.parse(readFileSync(join(out, 'c.json'), 'utf8'));
    assert.equal(conf.consensus, true);
    assert.equal(conf.falsifier_rule, 'reject-only');
    assert.deepEqual(conf.funnel, { lead_cases: 1, verified_cases: 1, confirmed_cases: 1,
      lost: { verify_fp: 0, verify_unclear: 0, falsifier_fp: 0 } });
    writeFileSync(join(out, 'f_all_fp.json'), JSON.stringify([p3, p6, f9].map(p => ({ id: p.id, label: 'FP', reason: 'guarded' }))));
    assert.deepEqual([confirm('f_all_fp.json').confirmed, JSON.parse(readFileSync(join(out, 'c.json'), 'utf8')).funnel.lost.falsifier_fp], [0, 1]);
    confirm('f1.json');
    assert.equal(conf.inputs['falsify-packets'], digest(readFileSync(join(out, 'pf.json'))));
    const saved = readFileSync(join(out, 'pf.json'));
    const modified = JSON.parse(saved);
    modified.packets[0].context = 'changed';
    writeFileSync(join(out, 'pf.json'), JSON.stringify(modified));
    assert.throws(() => confirm('f1.json'), /changed falsify evidence/);
    writeFileSync(join(out, 'pf.json'), saved);
    assert.deepEqual(conf.lines.map(l => [l.line, l.disputed ?? false]), [[3, false], [9, true]]);
    assert.deepEqual(conf.needs_caller_lines, []);
    const changed = JSON.parse(readFileSync(join(out, 'p.json'), 'utf8'));
    changed.packets[0].context = 'changed';
    writeFileSync(join(out, 'p.json'), JSON.stringify(changed));
    assert.throws(() => confirm('f1.json'), /unknown packet/);

    // Widened falsify packets: the caller pass's window and callers, still bound to the first pass.
    const original = readFileSync(join(out, 'p.json'), 'utf8');
    writeFileSync(join(out, 'p.json'), JSON.stringify({ ...JSON.parse(original), packets }));
    const scope = ['--items', join(out, 'items.json'), '--findings', join(out, 'f.json'), '--score', join(work, 'sink.json'), '--workdir', work, ...huntArgs];
    const wideMade = hunterMain(['falsify-packets', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'), '--out', join(out, 'pw.json'), ...scope]);
    assert.deepEqual([wideMade.packets, wideMade.widened], [3, true]);
    const wide = JSON.parse(readFileSync(join(out, 'pw.json'), 'utf8'));
    assert.deepEqual(wide.window, { before: 120, after: 120 });
    const w3 = wide.packets.find(p => p.line === 3), w9 = wide.packets.find(p => p.line === 9);
    assert.match(w3.context, /^ +1 \| import os/);
    assert.match(w3.context, /read_helper\(x\)/);
    assert.equal(w9.callees[0].path, 'util.py');
    assert.ok(wide.packets.every(p => p.stage === 'falsify' && packets.some(q => q.id === p.parent_id)));
    writeFileSync(join(out, 'fw.json'), JSON.stringify(wide.packets.map(p => ({ id: p.id, label: p.line === 6 ? 'FP' : 'TP', reason: 'shown' }))));
    const wideConfirm = hunterMain(['confirm', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'),
      '--falsify-packets', join(out, 'pw.json'), '--falsifier', join(out, 'fw.json'), '--out', join(out, 'cw.json'), ...scope]);
    assert.deepEqual([wideConfirm.confirmed, wideConfirm.falsifier_rejected, wideConfirm.disputed], [2, 1, 0]);

    // Double key: an independent second vote on the same packets; a rejected line is dropped only when both votes say FP.
    const doubleKey = label => {
      writeFileSync(join(out, 'f2.json'), JSON.stringify(wide.packets.map(p => ({ id: p.id, label: p.line === 6 ? label : 'TP', reason: 'second vote' }))));
      return hunterMain(['confirm', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'), '--falsify-packets', join(out, 'pw.json'),
        '--falsifier', join(out, 'fw.json'), '--second-falsifier', join(out, 'f2.json'), '--out', join(out, 'cd.json'), ...scope]);
    };
    const firstOnly = ['confirm', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'), '--falsify-packets', join(out, 'pw.json'), '--out', join(out, 'cd.json'), ...scope];
    assert.throws(() => hunterMain([...firstOnly, '--second-falsifier', join(out, 'fw.json')]), /needs --falsifier/);
    const dropped = doubleKey('FP');
    assert.deepEqual([dropped.confirmed, dropped.falsifier_rejected, JSON.parse(readFileSync(join(out, 'cd.json'), 'utf8')).second_falsifier_overruled], [2, 1, 0]);
    const kept = doubleKey('TP'), keptOut = JSON.parse(readFileSync(join(out, 'cd.json'), 'utf8'));
    assert.deepEqual([kept.confirmed, kept.falsifier_rejected, kept.disputed], [3, 0, 1]);
    assert.deepEqual([keptOut.falsifier_rule, keptOut.second_falsifier_overruled], ['reject-only, double-key', 1]);
    assert.equal(keptOut.lines.find(l => l.line === 6).disputed, true);
    assert.equal(doubleKey('UNCLEAR').confirmed, 3);
    writeFileSync(join(out, 'fw-copy.json'), readFileSync(join(out, 'fw.json')));
    assert.throws(() => hunterMain([...firstOnly, '--falsifier', join(out, 'fw.json'), '--second-falsifier', join(out, 'fw-copy.json')]), /an independent vote/);
    writeFileSync(join(out, 'f2.json'), JSON.stringify(wide.packets.slice(1).map(p => ({ id: p.id, label: 'FP', reason: 'partial' }))));
    assert.throws(() => hunterMain([...firstOnly, '--falsifier', join(out, 'fw.json'), '--second-falsifier', join(out, 'f2.json')]), /no second-falsifier verdict/);

    const wrongScope = scope.map(arg => (arg === join(out, 'f.json') ? join(out, 'a1.json') : arg));
    assert.throws(() => hunterMain(['falsify-packets', '--packets', join(out, 'p.json'), '--elephant', join(out, 'e1.json'),
      '--out', join(out, 'px.json'), ...wrongScope]));

    // --repo-callees fills free callee slots from the hunt index's repository definitions; without it packets are unchanged.
    const index = `${JSON.stringify({ schema: 'factory.hunt-callers.v1', callers: {}, callees: { read: { path: 'lib/io.py', line: 4, snippet: '    4 | def read(self):' } } })}\n`;
    writeFileSync(join(work, 'hunt', 'cases', 'G', 'callers.json'), index);
    const hunt = JSON.parse(readFileSync(itemsFile, 'utf8'));
    hunt.cases[0].callers_sha256 = digest(index);
    writeFileSync(itemsFile, JSON.stringify(hunt));
    const out2 = join(work, 'h2');
    hunterMain(['packets', '--score', join(work, 'sink.json'), '--workdir', work, '--out-dir', out2, ...huntArgs]);
    const items2 = JSON.parse(readFileSync(join(out2, 'items.json'), 'utf8')).items;
    writeFileSync(join(out2, 'a.json'), JSON.stringify(items2.map(item => ({ id: item.id,
      findings: item.path === 'app.py' ? [{ line: 3, family: 'path', reason: 'join' }, { line: 9, family: 'path', reason: 'helper' }] : [] }))));
    hunterMain(['merge', '--items', join(out2, 'items.json'), '--answers', join(out2, 'a.json'), '--out', join(out2, 'f.json')]);
    const packetsWith = flags => {
      hunterMain(['verify-packets', '--items', join(out2, 'items.json'), '--findings', join(out2, 'f.json'), '--workdir', work, '--score', join(work, 'sink.json'),
        '--out', join(out2, 'pc.json'), ...huntArgs, ...flags]);
      return JSON.parse(readFileSync(join(out2, 'pc.json'), 'utf8'));
    };
    const plainPackets = packetsWith([]), repoPackets = packetsWith(['--repo-callees']);
    assert.equal(plainPackets.packets.find(p => p.line === 3).callees, undefined);
    assert.deepEqual(repoPackets.packets.find(p => p.line === 3).callees, [{ path: 'lib/io.py', line: 4, snippet: '    4 | def read(self):', symbol: 'read' }]);
    assert.deepEqual([plainPackets.repo_callees, repoPackets.repo_callees], [undefined, true]);
    assert.equal(repoPackets.packets.find(p => p.line === 9).callees[0].path, 'util.py');

  } finally { rmSync(work, { recursive: true, force: true }); }
});

test('definedSymbol recognises definitions across languages and same-file callers skip the definition', () => {
  const defined = [['def read(path):', 'read'], ['    def render_note body', 'render_note'], ['  defp sanitize(input) do', 'sanitize'],
    ['func (s *Srv) Handle(w http.ResponseWriter, r *http.Request) {', 'Handle'], ['public function store(Request $req)', 'store'],
    ['    public String renderPage(String name) {', 'renderPage'], ['  private static List<User> findUsers(String q,', 'findUsers'],
    ['  async loadFile(name) {', 'loadFile'], ['export const parse = (raw) => {', 'parse'], ['fun handle(call: ApplicationCall) {', 'handle'],
    ['  public IActionResult Upload(IFormFile file)', 'Upload']];
  for (const [line, name] of defined) assert.equal(definedSymbol(line), name, line);
  for (const line of ['  return foo(bar);', '  if (x) {', '  } else if (y) {', '  String s = build(x);', '  foo(a, b);', '  new Thread(r).start();',
    '  for (int i = 0; i < n; i++) {', '  throw new Error(msg);', '  await save(user);', '  while (true) {', '  catch (Exception e) {', '  return new Foo(a,',
    '    raise ValueError("empty")', '    assert check(x)', '    synchronized (lock) {', '    when (state) {', '    go func() {', '    defer conn.Close(x)',
    '    puts render(x)', "    require helper('x')"]) {
    assert.equal(definedSymbol(line), null, line);
  }
  const body = ['def fetch_page(url):', '    return get(url)', ...Array(20).fill('    pass'), 'def view(req):', '    return fetch_page(req.args["u"])'].join('\n');
  const files = new Map([['app.py', body], ['other.py', 'fetch_page(x)\n']]);
  assert.equal(findEnclosingSymbol(body, 2), 'fetch_page');
  // A statement between the definition and the line does not become the enclosing symbol.
  assert.equal(findEnclosingSymbol('def load(path):\n    if not path:\n        raise ValueError("empty")\n    return open(path)', 4), 'load');
  assert.deepEqual(findSiblingCallers(files, 'app.py', 'fetch_page').map(hit => hit.path), ['other.py']);
  const self = findSiblingCallers(files, 'app.py', 'fetch_page', { self: { low: 1, high: 10 } });
  assert.deepEqual(self.map(hit => [hit.path, hit.line]), [['app.py', 24], ['other.py', 1]]);
  assert.deepEqual(findSiblingCallers(files, 'app.py', 'fetch_page', { self: { low: 1, high: 30 } }).map(hit => hit.path), ['other.py']);
});

test('findSiblingCallees preserves line identity and bound on a synthetic arithmetic fixture', () => {
  const caller = 'const answer = triple(4) + double(1) + triple(2);';
  const files = new Map([
    ['main.js', caller],
    ['tests/math.js', 'function triple(n) { return 0; }'],
    ['math.js', 'function double(n) { return n * 2; }\nfunction triple(n) { return n * 3; }'],
  ]);
  const hits = findSiblingCallees(files, 'main.js', caller, 1);
  assert.deepEqual(hits.map(({symbol, path, line}) => [symbol, path, line]),
    [['triple', 'math.js', 2], ['double', 'math.js', 1]]);
  assert.deepEqual(findSiblingCallees(files, 'main.js', caller, 1, 1), hits.slice(0, 1));
  assert.deepEqual(findSiblingCallees(files, 'main.js', caller, 2), []);
  // A callee's guard further down its body stays visible to the reviewers.
  const body = ['function load(p) {', ...Array(10).fill('  step();'), '  if (p.includes("..")) throw new Error("bad");', '}'].join('\n');
  assert.match(findSiblingCallees(new Map([['a.js', 'load(x);'], ['b.js', body]]), 'a.js', 'load(x);', 1)[0].snippet, /includes\("\.\."\)/);
});

test('calledNames keeps each distinct callee once and skips control flow and generic helpers', () => {
  assert.deepEqual(calledNames('if (check(a)) return render(load(a), check(b)) + len(x) + go(y);'), ['check', 'render', 'load']);
  assert.deepEqual(calledNames('const total = 1 + 2;'), []);
});

test('calleeSnippet numbers lines from the definition and caps their count and width', () => {
  const lines = ['skip', 'function f() {', `  ${'x'.repeat(300)}`, ...Array(HUNTER_LIMITS.calleeLines).fill('  step();')];
  const rows = calleeSnippet(lines, 1).split('\n');
  assert.equal(rows.length, HUNTER_LIMITS.calleeLines);
  assert.equal(rows[0], '    2 | function f() {');
  assert.equal(rows[1].length, '    3 | '.length + 240);
});

test('static anchors cover more sink APIs and no family crowds out a rarer one', () => {
  const sinks = [['el.insertAdjacentHTML("beforeend", row)', 'xss'], ['{% autoescape off %}', 'xss'], ['<%== @comment.body %>', 'xss'],
    ['{$title nofilter}', 'xss'], ['GroovyShell shell = new GroovyShell();', 'code'], ['find({ $where: input })', 'code'],
    ['new XMLDecoder(in).readObject()', 'deser'], ['mapper.activateDefaultTyping(ptv);', 'deser'], ['new ProcessBuilder(cmd).start()', 'cmd'],
    ['subprocess_run(args, shell=True)', 'cmd'], ['res.sendFile(req.query.p)', 'path'], ['f, _ := os.Open(name)', 'path'],
    ['Files.readAllBytes(Paths.get(dir, name))', 'path'], ['User.whereRaw(`name = ${q}`)', 'sql'], ['cur.execute(f"DELETE FROM t WHERE id={i}")', 'sql'],
    ['curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);', 'tls']];
  for (const [line, family] of sinks) assert.deepEqual(extractStaticAnchors('x', line).map(a => a.family), [family], line);
  const crowded = [...Array(30).fill('p = os.path.join(base, name)'), 'eval(code)', 'pickle.loads(blob)'].join('\n');
  const anchors = extractStaticAnchors('a.py', crowded);
  assert.equal(anchors.length, 10);
  assert.deepEqual(anchors.filter(a => a.family !== 'path').map(a => [a.line, a.family]), [[31, 'code'], [32, 'deser']]);
  const sinkFirst = extractStaticAnchors('a.py', crowded, { extraLeads: [{ line: 5, family: 'path' }], maxAnchors: 3 });
  assert.equal(sinkFirst.length, 3);
  assert.ok(sinkFirst.some(a => a.source === 'sink' && a.line === 5));
  assert.deepEqual(sinkFirst.filter(a => a.source === 'static').map(a => a.family).sort(), ['code', 'deser']);
});
