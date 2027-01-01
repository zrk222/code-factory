import test from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, existsSync, linkSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { hunkAdjudicationIdentity, hunkIdentity, loadAdjudicatedLosses } from './recall_losses.mjs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { parseHunks, ruleFamilies, selectCases, wilson, profileArgv, sarifFindings, scoreCase, summarize, gate, gainRetention, controlFindingDeltas,
  familiesFor, isTestPath, caseDigest, priorExposure, sha256, scoreManifest, validateRecallManifest, checkpointArtifactsIntact,
  publishPreparedCase, publishRecall, caseScoreReproduces, checkpointable, controlGapDelta, controlIssue, writeCheckpoint, reviewCapturePath,
  replayCaseScore, lineCoordinatesOnly, sarifTraceThreads, verifiedTraceSteps, anchoredTraceMatches, requireRuleMetadata,
  familiesByRule, verifyPatternRuleInventory } from './recall_harness.mjs';

test('exclusive publication preserves the original and malformed scores never reproduce', () => {
  const root = mkdtempSync(join(tmpdir(), 'cf-receipt-'));
  try {
    const out = join(root, 'receipt');
    publishRecall(out, 'first', true);
    assert.throws(() => publishRecall(out, 'second', true), {code: 'EEXIST'});
    assert.equal(readFileSync(out, 'utf8'), 'first');
    assert.deepEqual(readdirSync(root), ['receipt']);
    assert.equal(caseScoreReproduces(root, {}, {}, {}, {}), false);
  } finally {
    rmSync(root, {recursive: true, force: true});
  }
});
import { changedFiles, coverageGapEntries, coverageGaps, engineCoverage, fileCoverage, parseEngineCoverage, sarifPath, scannerPath, summarizeCoverage } from './recall_coverage.mjs';
import { compileScannerPathPolicy, completeFixedCoverage, engineTargetIgnores, readRuleMetadata, scannerPathPolicy } from './recall_coverage.mjs';
import { replayRegisteredCaptures } from './verify_registered_recall.mjs';

test('lineCoordinatesOnly requires positive ordered positions and a single coordinate system', () => {
  assert.equal(lineCoordinatesOnly({ startLine: 4, endLine: 5, startColumn: 8, endColumn: 2 }), true);
  for (const region of [{ startLine: 4, startColumn: 0 }, { startLine: 4, endLine: 3 },
    { startLine: 4, startColumn: 8, endColumn: 2 }, { startLine: 4, charOffset: 2 },
    { startLine: 4, endLine: '5' }, {}]) {
    assert.equal(lineCoordinatesOnly(region), false);
  }
});

test('sarifTraceThreads preserves thread boundaries and marks unavailable locations', () => {
  const physical = (uri, startLine) => ({
    location: { physicalLocation: { artifactLocation: { uri }, region: { startLine } } },
  });
  const result = { codeFlows: [
    { threadFlows: [
      { locations: [physical('values.py', 8), { location: {} }, physical('result.py', 21)] },
      { locations: [physical('values.py', 0), physical('unbound.py', 4)] },
    ] },
    { threadFlows: [{ locations: [physical('result.py', 25)] }] },
  ] };
  const packets = new Set(['values.py', 'result.py']);
  assert.deepEqual(sarifTraceThreads(result, ({ uri }) => packets.has(uri) ? uri : null), [
    [
      [{ path: 'values.py', line: 8 }, { state: 'nonphysical' }, { path: 'result.py', line: 21 }],
      [{ path: 'values.py', state: 'invalid_line' }, { path: null, line: 4 }],
    ],
    [[{ path: 'result.py', line: 25 }]],
  ]);
  assert.deepEqual(sarifTraceThreads({}, () => assert.fail('unexpected path resolution')), []);
});

test('verifiedTraceSteps keeps aligned physical steps and rejects contradictory locations', () => {
  const source = { path: 'values.py', line: 8 };
  const sink = { path: 'result.py', line: 21, span: [3, 0, 7] };
  const thread = [source, { state: 'nonphysical' }, sink];
  assert.deepEqual(verifiedTraceSteps(thread, { ...sink, span: [5, 0, 9] }), [source, sink]);
  assert.equal(verifiedTraceSteps(thread, { ...sink, span: [7, 0, 10] }), null);
  assert.equal(verifiedTraceSteps(thread, { ...sink, mixed_coordinates: true }), null);
  assert.equal(verifiedTraceSteps([source, { ...sink, mixed_coordinates: true }], sink), null);
});

test('anchoredTraceMatches keeps the reported endpoint and rejects incomplete or off-hunk threads', () => {
  const hunks = parseHunks([
    'diff --git a/values.py b/values.py', '--- a/values.py', '+++ b/values.py', '@@ -8 +8 @@', '-value = 1', '+value = 2',
    'diff --git a/result.py b/result_new.py', '--- a/result.py', '+++ b/result_new.py', '@@ -2 +2 @@', '-name = "a"', '+name = "b"',
  ].join('\n'), ['py']);
  const anchor = { path: 'values.py', line: 8 };
  const endpoint = { path: 'result.py', line: 21 };
  const inertRule = 'fixture.value';
  const input = {
    oldFindings: [{ rule: inertRule, ...endpoint, span: [2, 0, 6] }],
    newFindings: [{ rule: inertRule, path: 'result_new.py', line: 24 }],
    hunks, families: ['fixture'], rules: { [inertRule]: ['fixture'] },
  };
  const complete = [anchor, { state: 'nonphysical' }, endpoint];
  assert.deepEqual(anchoredTraceMatches({ ...input, flows: [[[complete, complete]]] }), [{
    rule: inertRule,
    sink: { ...endpoint, span: [2, 0, 6] },
    anchor,
    source_paths: ['result.py', 'values.py'],
    fixed_sink_residual: true,
  }]);
  const rejected = [
    [anchor, { ...endpoint, line: 22 }],
    [anchor, { path: null, line: 9 }, endpoint],
    [{ ...anchor, line: 7 }, endpoint],
    [endpoint],
  ];
  assert.deepEqual(anchoredTraceMatches({ ...input, flows: [[rejected]] }), []);
  assert.deepEqual(anchoredTraceMatches({ ...input, oldFindings: [{ rule: inertRule, path: 'result.py', line: 2 }],
    flows: [[[[anchor, { path: 'result.py', line: 2 }]]]] }), []);
});

test('readRuleMetadata reads byte-pinned YAML and rejects duplicate rule IDs', () => {
  const rule = '  - metadata: {cwe: [CWE-79]}\n    languages: [javascript]\n    id: fixture\n';
  assert.deepEqual(readRuleMetadata(Buffer.from('rules:\n' + rule)),
    [{ id: 'fixture', cwes: ['CWE-79'], languages: ['javascript'], excludes: [] }]);
  assert.equal(readRuleMetadata('rules:\n' + rule + rule), null);
});

test('insertion and deletion hunks keep a zero-length side empty', () => {
  const headers = '--- a/source.py\n+++ b/source.py\n';
  const insert = parseHunks(headers + '@@ -8,0 +9 @@\n+value = 1\n', ['py']);
  const remove = parseHunks(headers + '@@ -8 +7,0 @@\n-value = 1\n', ['py']);
  assert.deepEqual(insert['source.py'], { old: [], new: [9], new_path: 'source.py' });
  assert.deepEqual(remove['source.py'], { old: [8], new: [], new_path: 'source.py' });
  const finding = (line) => ({ rule: 'python.fixture', path: 'source.py', line });
  const common = { families: ['xss'], rules: { 'python.fixture': ['xss'] } };
  const addition = scoreCase({ ...common, hunks: insert, oldFindings: [finding(8)], newFindings: [finding(9)] });
  const deletion = scoreCase({ ...common, hunks: remove, oldFindings: [finding(8)], newFindings: [finding(7)] });
  assert.equal(addition.hunk_hit, false);
  assert.equal(deletion.hunk_hit, true);
  assert.deepEqual(deletion.fix_side_residual, []);
});

test('completeFixedCoverage requires unique reports of the exact scanned packets', () => {
  const packet = { path: 'file.js', bytes: 5, sha256: sha256('value') };
  const report = { ...packet, submitted: true, state: 'reported_scanned', reason: 'engine_scan_paths' };
  assert.equal(completeFixedCoverage([report], [packet]), true);
  assert.equal(completeFixedCoverage([report, report], [packet]), false);
  assert.equal(completeFixedCoverage([{ ...report, bytes: 6 }], [packet]), false);
  assert.equal(completeFixedCoverage([{ ...report, reason: 'sarif_finding' }], [packet]), false);
});

test('scanner path policy requires exclusion by every applicable YAML rule regardless of key order', () => {
  const inline = '  - id: inline\n    languages: [go]\n    paths:\n      exclude: ["**/*.pb.go"]\n';
  const block = "  - languages:\n    - go\n    paths:\n      exclude:\n      - '**/*.pb.go'\n    id: block\n";
  const applicable = "  - languages: [go]\n    id: applicable\n";
  const include = "  - id: subset\n    languages: [go]\n    paths:\n      include:\n      - '**/*.pb.go'\n";
  const compile = (...entries) => compileScannerPathPolicy('rules:\n' + entries.join(''));
  const policy = compile(inline, block);
  assert.equal(policy('src/message.pb.go'), true);
  assert.equal(policy('src/gateway.go'), false);
  assert.equal(compile(applicable, inline)('src/message.pb.go'), false);
  assert.equal(compile(inline, include)('src/message.pb.go'), false);
  assert.equal(compile(inline, block.replace('    - go', '    - generic'))('src/message.pb.go'), false);
  assert.equal(compile(inline, applicable + '    languages: [ruby]\n')('src/message.pb.go'), false);
  assert.equal(compile(inline, '  - pending\n')('src/message.pb.go'), false);
});

test('target inventory preserves native scope evidence and refuses ambiguous paths', () => {
  const root = join(tmpdir(), 'recall-target-inventory');
  const contents = [
    `ignored ${join(root, 'dist')} [semgrepignore_patterns_match]`,
    `selected ${join(root, 'dist', 'explicit.js')}`,
    `ignored ${join(root, 'big.js')} [too_big]`,
    `selected ${join(root, 'app [semgrepignore_patterns_match]')}`,
  ].join('\n');
  const confirmed = engineTargetIgnores(contents, root);
  assert.equal(confirmed('dist/generated.js'), true);
  assert.equal(confirmed('dist/explicit.js'), false);
  assert.equal(confirmed('big.js'), false);
  assert.equal(confirmed('missing.js'), false);
  assert.equal(engineTargetIgnores('warning: unsupported inventory', root), null);
  assert.equal(engineTargetIgnores('ignored ../outside [semgrepignore_patterns_match]', root), null);
});

const DIFF = `diff --git a/app/files.py b/app/files.py
--- a/app/files.py
+++ b/app/files.py
@@ -10,3 +10,4 @@ def read(name):
 a
-b
+b2
+b3
 c
diff --git a/tests/test_files.py b/tests/test_files.py
--- a/tests/test_files.py
+++ b/tests/test_files.py
@@ -1 +1 @@
-x
+y
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-x
+y
`;

test('hunks keep in-language non-test files with old and new sides', () => {
  const hunks = parseHunks(DIFF, ['py']);
  assert.deepEqual(Object.keys(hunks), ['app/files.py']);
  assert.deepEqual(hunks['app/files.py'].old, [10, 11, 12]);
  assert.deepEqual(hunks['app/files.py'].new, [10, 11, 12, 13]);
  assert.ok(isTestPath('pkg/__tests__/a.ts') && isTestPath('a_test.go') && !isTestPath('src/contest.py'));
});

test('version-assignment diagnostic applies only to paired in-language assignments', () => {
  const change = (path, removed, added) => [
    'diff --git a/' + path + ' b/' + path, '--- a/' + path, '+++ b/' + path,
    '@@ -1 +1 @@', '-' + removed, '+' + added,
  ].join('\n') + '\n';
  const release = change('lib/version.rb', 'VERSION = "1.5.0"', 'VERSION = "1.5.1"');
  const outside = change('web/tool.php', 'old()', 'fixed()');
  const behavior = change('lib/tool.rb', 'old()', 'fixed()');
  const diagnostic = patch => {
    const edits = {};
    parseHunks(patch, ['rb'], edits);
    return edits.version_assignments_only;
  };
  assert.equal(diagnostic(release + outside), true);
  assert.equal(diagnostic(release + behavior), undefined);
  assert.equal(diagnostic(release.replace('VERSION = "1.5.1"', 'OTHER = "1.5.1"')), undefined);
  assert.equal(diagnostic(release.slice(0, release.indexOf('\n+VERSION'))), undefined);
});

test('hunk content cannot overwrite paths and file headers retain spaces', () => {
  const diff = [
    'diff --git a/café file.py b/café file.py', '--- a/café file.py\t', '+++ b/café file.py\t',
    '@@ -1 +1 @@', '--- a/other.py', '+++ b/other.py', '@@ -8 +8 @@', '-a', '+b',
  ].join('\n');
  assert.deepEqual(parseHunks(diff, ['py']), { 'café file.py': {
    old: [1, 8], new: [1, 8], new_path: 'café file.py',
  } });
});

test('Git-quoted paths preserve Unicode bytes and escaped control characters', () => {
  const diff = [
    '--- "a/caf\\303\\251\\a\\v.py"', '+++ "b/caf\\303\\251\\a\\v.py"',
    '@@ -3 +3 @@', '-before', '+after',
  ].join('\n');
  const path = 'café\x07\x0b.py';
  assert.deepEqual(parseHunks(diff, ['py']), { [path]: { old: [3], new: [3], new_path: path } });
  const literal = diff.replaceAll('caf\\303\\251\\a\\v.py', 'caf\\\\303.py');
  const literalPath = 'caf\\303.py';
  assert.equal(parseHunks(literal, ['py'])[literalPath].new_path, literalPath);
  assert.throws(() => parseHunks(diff.replaceAll('\\303\\251', '\\377'), ['py']), TypeError);
});

test('edited lines distinguish deleted anchors and fixed-side context without changing hunk scoring', () => {
  const editedLines = {};
  const diff = DIFF.replace('-b', '--- content').replace('+b2', '+++ content').replace('+b3', '+b3\n\\ No newline at end of file');
  const hunks = parseHunks(diff, ['py'], editedLines);
  const alert = line => ({ rule: 'fixture.review', path: 'app/files.py', line });
  const score = oldFindings => scoreCase({ families: ['xss'], hunks, editedLines, oldFindings,
    newFindings: [alert(10), alert(11), alert(12), alert(13)], rules: { 'fixture.review': ['xss'] } });
  const context = score([alert(10), alert(12)]), deleted = score([alert(11)]);
  assert.equal(context.hunk_hit, true);
  assert.equal(context.edited_lines.deleted_line_hit, false);
  assert.equal(deleted.hunk_hit, true);
  assert.equal(deleted.edited_lines.deleted_line_hit, true);
  assert.deepEqual(context.edited_lines.added_line_residuals, [
    ['fixture.review', 'app/files.py', 11], ['fixture.review', 'app/files.py', 12],
  ]);
  assert.equal(context.fix_side_residual.length, 4);
  const report = summarize([context, deleted].map(row => ({ ...row, status: 'scored', families: ['xss'], ecosystem: 'PyPI' })));
  assert.deepEqual(report.edited_lines, { scored: 2, deleted_line_hits: 1, context_only_hunk_hits: 1,
    added_line_residual_alerts: 4, context_only_residual_alerts: 4 });
  const insertion = {};
  parseHunks('diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,0 +2 @@\n+added\n', ['py'], insertion);
  assert.equal(insertion.deleted.size, 0);
  assert.deepEqual([...insertion.added.get('a.py')], [2]);
  const truncated = {};
  const broad = parseHunks(diff.split('\\ No newline')[0].replace('+b3\n', ''), ['py'], truncated);
  assert.equal(broad['app/files.py'].old.length, 3);
  assert.deepEqual(truncated, {});
});

test('empty Git hunk context counts while a final line separator cannot fill a truncated hunk', () => {
  const diff = 'diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n-before\n+after\n';
  const valid = {}, truncated = {};
  parseHunks(diff + '\n', ['py'], valid);
  assert.deepEqual([...valid.deleted.get('a.py')], [1]);
  assert.deepEqual([...valid.added.get('a.py')], [1]);
  parseHunks(diff, ['py'], truncated);
  assert.deepEqual(truncated, {});
});

test('paired control recovery separates a watchdog kill from unrelated scan failures', () => {
  const notes = { failed_exit: true, other: 1, timeouts: 1, watchdog_timeout: true };
  assert.equal(controlIssue({ notes }), 'timeout');
  assert.equal(controlIssue({ sourceInvalid: true, notes }), 'error');
  assert.equal(controlIssue({ notes: { ...notes, watchdog_timeout: false } }), 'error');
  assert.equal(controlIssue({ notes: { failed_exit: false, timeouts: 1 } }), 'timeout');
});

test('rule families bind YAML metadata independent of key order and reject ambiguous rules', () => {
  const rules = `rules:
  - id: python.request-path-traversal
    metadata:
      cwe: ["CWE-22"]
  - languages: [ruby]
    metadata:
      cwe:
      - CWE-22
      - CWE-73
    id: ruby.request-path-traversal
  - id: c.unsafe-gets
    metadata:
      cwe: CWE-242
`;
  assert.deepEqual(ruleFamilies(rules), { 'python.request-path-traversal': ['path'],
    'ruby.request-path-traversal': ['path'], 'c.unsafe-gets': [] });
  // ruleFamilies is requireRuleMetadata (parse once, reuse) followed by familiesByRule (pure mapping).
  const records = requireRuleMetadata(rules);
  assert.deepEqual(records.map(({ id }) => id),
    ['python.request-path-traversal', 'ruby.request-path-traversal', 'c.unsafe-gets']);
  assert.deepEqual(familiesByRule(records), ruleFamilies(rules));
  assert.throws(() => requireRuleMetadata('rules: [\n'), /parseable YAML/);
  const reordered = rules.replace('id: ruby.request-path-traversal', 'id: python.request-path-traversal');
  assert.throws(() => ruleFamilies(reordered), /unique ids/);
  assert.throws(() => ruleFamilies(rules + '  - id: malformed\n    metadata: [CWE-89]\n'), /parseable YAML/);
  const shipped = ruleFamilies(readFileSync('deploy/deep-adapters/rules/semgrep-pattern-limited.yml', 'utf8'));
  const shippedRuleCount = Object.keys(shipped).length;
  assert.ok(shippedRuleCount > 0 && shippedRuleCount <= 65, `shipped rules must stay within the 65-rule ceiling (${shippedRuleCount})`);
  assert.deepEqual(shipped['php.archive-path-traversal'], ['path']);
});

test('coverageGapEntries requires native path evidence for scored files', () => {
  const findingOnly = { path: 'partial.py', state: 'reported_scanned', reason: 'sarif_finding' };
  const timeout = { path: 'late.py', state: 'not_scanned', reason: 'timeout' };
  const files = [
    findingOnly, timeout,
    { path: 'safe.py', state: 'reported_scanned', reason: 'engine_scan_paths' },
    { path: 'gone.py', state: 'absent' },
    { path: 'note.md', state: 'excluded' },
  ];
  assert.deepEqual(coverageGapEntries(files), [findingOnly, timeout]);
});

test('checkpointable requires verified coverage on both completed sides', () => {
  const covered = [{ path: 'complete.py', state: 'reported_scanned', reason: 'engine_scan_paths' }];
  const row = { status: 'scored', outcome: 'miss', file_coverage: { old: covered, fixed: covered } };
  assert.equal(checkpointable(row), true);
  assert.equal(checkpointable({ ...row, outcome: 'timeout' }), false);
  assert.equal(checkpointable({ ...row, file_coverage: { old: covered } }), false);
  const missing = [{ path: 'complete.py', state: 'reported_scanned', reason: 'sarif_finding' }];
  assert.equal(checkpointable({ ...row, file_coverage: { old: covered, fixed: missing } }), false);
});

test('controlGapDelta compares exact reasons and rejects an unverifiable report', () => {
  const digest = '1'.repeat(64);
  const side = gaps => ({ failed_exit: false, coverage_report_sha256: digest,
    reports: { native_report: { sha256: digest } }, control_coverage: { gaps } });
  const shared = { path: 'known.py', reason: 'parse' };
  const first = { path: 'other.py', reason: 'parse' };
  const second = { path: 'other.py', reason: 'timeout' };
  const before = side([shared, first]), after = side([shared, second]);
  assert.deepEqual(controlGapDelta({ before, after }), {
    state: 'COMPARED', shared: [shared], baseline_only: [first], candidate_only: [second],
  });
  assert.deepEqual(controlGapDelta({ before, after: { ...after, coverage_report_sha256: '2'.repeat(64) } }),
    { state: 'UNCOMPARABLE' });
});

test('selection excludes prior advisories, prior fix commits, duplicates and capped repositories', () => {
  const fix = n => String(n).repeat(40).slice(0, 40);
  const row = (ghsa, repo, f, published = '2026-09-10', cwes = ['CWE-22']) =>
    ({ ghsa, ecosystem: 'PyPI', cwes, published, repository: repo, fix: fix(f) });
  const candidates = [row('G-1', 'o/a', 1), row('G-2', 'o/a', 1), row('G-3', 'o/b', 2), row('G-4', 'o/c', 3),
    row('G-5', 'o/d', 4, '2026-08-01'), row('G-6', 'o/e', 5, '2026-09-11', ['CWE-400']),
    row('G-7', 'o/f', 6), row('G-8', 'o/f', 7), row('G-9', 'o/f', 8)];
  const prior = { ids: new Set(['G-3']), fixes: new Set([fix(3)]) };
  const { cases, dropped } = selectCases(candidates, { from: '2026-09-01', to: '2026-10-31', prior, perRepo: 2 });
  assert.deepEqual(cases.map(c => c.ghsa), ['G-1', 'G-7', 'G-8']);
  assert.deepEqual(dropped, { prior_id: 1, prior_fix: 1, window: 1, family: 1, duplicate_fix: 1, repository_cap: 1 });
  assert.equal(caseDigest(cases), caseDigest(JSON.parse(JSON.stringify(cases))));
});

test('wilson interval and family mapping', () => {
  assert.deepEqual(wilson(10, 85), [6.5, 20.3]);
  assert.equal(wilson(0, 0), null);
  assert.deepEqual(familiesFor(['CWE-22', 'CWE-73', 'CWE-200', 'CWE-79']), ['path', 'xss']);
});

test('profile argv substitutes only binary, ruleset and I/O', () => {
  const profile = { commands: [{ argv: ['/usr/bin/opengrep', 'scan', '--disable-nosem', '--config', '/opt/rules.yml',
    '--sarif-output', '{report}', '{source}'] }] };
  assert.deepEqual(profileArgv(profile, { bin: 'og', rules: 'r.yml', report: 'o.sarif', source: '.', extra: ['--taint-intrafile'] }),
    ['og', 'scan', '--disable-nosem', '--config', 'r.yml', '--sarif-output', 'o.sarif', '--taint-intrafile', '.']);
});

test('interfile scan binds the project root to the staged source by default', () => {
  const profile = { engine: 'semgrep', commands: [{ argv: ['opengrep', 'scan', '--enable-interfile',
    '--config', '/opt/rules.yml', '--sarif-output', '{report}', '{source}'] }] };
  const args = { bin: 'og', rules: 'r.yml', report: 'o.sarif', source: '.' };
  assert.deepEqual(profileArgv(profile, args).slice(-3), ['--project-root', '.', '.']);
  assert.deepEqual(profileArgv(profile, { ...args, extra: ['--project-root=custom'] }).slice(-2),
    ['--project-root=custom', '.']);
});

const loc = (uri, line) => ({ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } });
const sarif = { runs: [{ results: [
  { ruleId: 'python.request-path-traversal', locations: [loc('app/files.py', 40)],
    codeFlows: [{ threadFlows: [{ locations: [{ location: loc('app/files.py', 11) }] }] }] },
  { ruleId: 'python.request-sql-injection', locations: [loc('./app/files.py', 11)] },
] }] };

test('fixed residuals join every hunk at the destination while preserving alert order and spans', () => {
  const path = 'dest.py';
  const rule = 'fixture.rule';
  const span = [21, 4, 21, 9];
  const score = scoreCase({
    families: ['path'],
    hunks: {
      'old-a.py': { old: [10], new_path: path, new: [11] },
      'old-b.py': { old: [20], new_path: path, new: [21, 22] },
    },
    editedLines: { deleted: new Map(), added: new Map([[path, new Set([21])]]) },
    rules: { [rule]: ['path'], 'fixture.other': ['sql'] },
    oldFindings: [],
    newFindings: [
      { rule, path, line: 21, span },
      { rule: 'fixture.other', path, line: 22 },
      { rule, path: 'old-a.py', line: 11 },
      { rule, path, line: 12 },
      { rule, path, line: 11 },
      { rule, path, line: 21, span },
      ...Array.from({ length: 40 }, (_, offset) => ({ rule, path, line: 100 + offset })),
    ],
  });
  assert.deepEqual(score.fix_side_residual, [[rule, path, 21], [rule, path, 11], [rule, path, 21]]);
  assert.deepEqual(score.fix_side_residual_spans, [span, null, span]);
  assert.deepEqual(score.edited_lines.added_line_residuals, [[rule, path, 21], [rule, path, 21]]);
});

test('findings carry dataflow steps; hunk, trace and residual are scored separately', () => {
  const findings = sarifFindings(sarif);
  assert.deepEqual(findings[0], { rule: 'python.request-path-traversal', path: 'app/files.py', line: 40,
    trace: [['app/files.py', 11]] });
  const hunks = parseHunks(DIFF, ['py']);
  const rules = { 'python.request-path-traversal': ['path'], 'python.request-sql-injection': ['sql'] };
  const pathCase = scoreCase({ families: ['path'], hunks, oldFindings: findings, newFindings: [], rules });
  assert.equal(pathCase.hunk_hit, false);
  assert.equal(pathCase.trace_hit, true);
  assert.equal(pathCase.file_hit, true);
  const sqlCase = scoreCase({ families: ['sql'], hunks, oldFindings: findings,
    newFindings: [{ rule: 'python.request-sql-injection', path: 'app/files.py', line: 13 }], rules });
  assert.equal(sqlCase.hunk_hit, true);
  assert.deepEqual(sqlCase.fix_side_residual, [['python.request-sql-injection', 'app/files.py', 13]]);
  const summary = summarize([{ status: 'scored', fix: 'f1', families: ['sql'], ecosystem: 'PyPI', ...sqlCase },
    { status: 'scored', fix: 'f2', families: ['path'], ecosystem: 'PyPI', ...pathCase }, { status: 'unfetchable' }]);
  assert.equal(summary.hunk_hits, 1);
  assert.equal(summary.trace_hits, 2);
  assert.equal(summary.fix_side_residual_alerts, 1);
  assert.deepEqual(summary.by_family.path, { hits: 0, scored: 1 });

  const mixed = scoreCase({ families: ['sql', 'path'], hunks, oldFindings: [...findings,
    { rule: 'fixture.other', path: 'app/files.py', line: 11 },
    { rule: 'python.request-sql-injection', path: 'other.py', line: 1 }], newFindings: [], rules });
  const mixedSummary = summarize([{ status: 'scored', fix: 'f3', families: ['sql', 'path'], ecosystem: 'PyPI', ...mixed }]);
  assert.deepEqual(mixed.matched_hunk_families, ['sql']);
  assert.deepEqual(mixedSummary.by_family, { sql: { hits: 1, scored: 1 }, path: { hits: 0, scored: 1 } });
  assert.deepEqual(mixedSummary.review_budget, {
    alerts_in_changed_files: 3, family_alerts_in_changed_files: 2, per_scored_case: 3,
  });
});

test('gate rejects lost hits, more residuals and control growth', () => {
  const result = (rows, residual = 0) => ({ cases: rows,
    summary: { fix_side_residual_alerts: residual, hunk_hits: rows.filter(row => row.hunk_hit).length } });
  const before = result([{ ghsa: 'A', hunk_hit: true }, { ghsa: 'B', hunk_hit: false }]);
  const better = result([{ ghsa: 'A', hunk_hit: true }, { ghsa: 'B', hunk_hit: true }]);
  assert.equal(gate({ dev: [{ before, after: better }], controls: [{ before: 3, after: 3 }] }).decision, 'ACCEPT');
  const lostVerdict = gate({ dev: [{ before, after: result([{ ghsa: 'A', hunk_hit: false }, { ghsa: 'B', hunk_hit: true }]) }], controls: [] });
  assert.equal(lostVerdict.decision, 'REJECT');
  assert.match(lostVerdict.failures[0], /lost 1 dev hit/);
  assert.deepEqual(lostVerdict.lost_baseline_hits, ['A']);
  assert.equal(gate({ dev: [{ before, after: result(better.cases, 2) }], controls: [] }).decision, 'REJECT');
  // Twice the hits may carry twice the residuals, not more.
  assert.equal(gate({ dev: [{ before: result(before.cases, 1), after: result(better.cases, 2) }], controls: [] }).decision, 'ACCEPT');
  assert.equal(gate({ dev: [{ before: result(before.cases, 1), after: result(better.cases, 3) }], controls: [] }).decision, 'REJECT');
  const noisy = gate({ dev: [{ before, after: better }], controls: [{ before: 3, after: 9 }], maxControlIncrease: 5 });
  assert.deepEqual([noisy.decision, noisy.control_increase], ['REJECT', 6]);
});

test('paired reports expose fixed-side span replacements even at equal counts', () => {
  const packet = { path: 'sample.py', bytes: 14, sha256: 'a'.repeat(64) };
  const finding = ['fixture.review', packet.path, 3];
  const beforeSpan = [1, 0, 4], afterSpan = [6, 0, 9];
  const record = { ghsa: 'A', status: 'scored', outcome: 'hit', hunk_hit: true,
    source_packets: { old: [], fixed: [packet] },
    file_coverage: { old: [], fixed: [{ ...packet, submitted: true, state: 'reported_scanned', reason: 'engine_scan_paths' }] },
    fix_side_residual: [finding, finding], fix_side_residual_spans: [beforeSpan, beforeSpan] };
  const report = row => ({ cases: [row], summary: { fix_side_residual_alerts: 2, hunk_hits: 1 } });
  const compare = row => gate({ dev: [{ before: report(record), after: report(row) }], controls: [] });
  const verdict = compare({ ...record, fix_side_residual_spans: [beforeSpan, afterSpan] });
  assert.equal(verdict.decision, 'ACCEPT');
  assert.deepEqual(verdict.residual, [2, 2]);
  const detail = { advisory: 'A', path: packet.path, rule: 'fixture.review', line: 3, source_sha256: packet.sha256, count: 1 };
  assert.deepEqual(verdict.fixed_side_span_delta, { compared_cases: 1, unresolved_advisories: [],
    added: [{ ...detail, span: afterSpan }], removed: [{ ...detail, span: beforeSpan }] });
  assert.deepEqual(compare({ ...record, fix_side_residual_spans: undefined }).fixed_side_span_delta, {
    compared_cases: 0, added: [], removed: [], unresolved_advisories: ['A'],
  });
  const failed = { ...record, fix_side_residual: [], fix_side_residual_spans: undefined };
  for (const fixed of [{ failed_exit: true }, { blocking_parse_errors: 1 }, { timeouts: 1 }]) {
    assert.deepEqual(compare({ ...failed, scan_sides: { fixed } }).fixed_side_span_delta, {
      compared_cases: 0, added: [], removed: [], unresolved_advisories: ['A'],
    });
  }
  assert.equal(compare({ ...failed, scan_sides: { old: { failed_exit: true } } })
    .fixed_side_span_delta.removed[0].count, 2);
});

test('family transitions distinguish a lost family within a retained hit from incomplete coverage', () => {
  const cwes = ['CWE-22', 'CWE-89'];
  const source = { path: 'sample.py', submitted: true, state: 'reported_scanned', reason: 'engine_scan_paths' };
  const complete = { old: [source], fixed: [] };
  const partial = { ...complete, old: [{ ...source, state: 'partial', reason: 'engine_timeout' }] };
  const row = (ghsa, matches, file_coverage = complete) => ({
    ghsa, cwes, file_coverage, outcome: matches.length ? 'hit' : 'miss', hunk_hit: !!matches.length,
    matched_hunk_families: matches,
  });
  const result = cases => ({ cases, summary: { fix_side_residual_alerts: 0, hunk_hits: 2 } });
  const before = result([row('A', ['path', 'sql']), row('B', ['path', 'sql']), row('C', [])]);
  const after = result([row('A', ['sql']), row('B', ['sql'], partial), row('C', ['path'])]);
  const comparison = gate({ dev: [{ before, after }], controls: [] });
  assert.deepEqual(comparison.lost_baseline_hits, []);
  assert.deepEqual(comparison.family_transitions.path, {
    paired_cases: 3, before: { hit: 2, miss: 1, unresolved: 0 },
    after: { hit: 1, miss: 1, unresolved: 1 },
    gained: ['C'], lost: ['A'], unresolved: ['B'],
  });
  assert.deepEqual(comparison.family_transitions.sql, {
    paired_cases: 3, before: { hit: 2, miss: 1, unresolved: 0 },
    after: { hit: 2, miss: 1, unresolved: 0 },
    gained: [], lost: [], unresolved: [],
  });
  assert.deepEqual(comparison.new_coverage_gaps, ['B']);
  after.cases[0] = { ...after.cases[0], cwes: ['CWE-89'] };
  const drift = gate({ dev: [{ before, after }], controls: [] });
  assert.match(drift.failures[0], /registered families differ for A/);
  assert.deepEqual(drift.family_transitions.path.lost, []);
});

test('gate rejects dropped, added and duplicate case IDs and scores reordered cases by ID', () => {
  const result = cases => ({ cases, scope: 'ecosystem', summary: { fix_side_residual_alerts: 0, hunk_hits: 1 } });
  const a = { ghsa: 'A', hunk_hit: true }, b = { ghsa: 'B', hunk_hit: false };
  const before = result([a, b]);
  const compare = after => gate({ dev: [{ before, after }], controls: [] });
  assert.equal(compare(result([b, a])).decision, 'ACCEPT');
  assert.match(compare(result([b])).failures[0], /Candidate case missing for A/);
  assert.match(compare(result([a, b, { ghsa: 'C' }])).failures[0], /Baseline case missing for C/);
  assert.match(compare(result([a, a])).failures[0], /Duplicate advisory ID/);
  assert.match(gate({ dev: [{ before: result([a, a]), after: before }], controls: [] }).failures[0], /Duplicate advisory ID/);
  assert.match(compare({ ...before, scope: 'scannable' }).failures[0], /scoring scope differs/);
  const gain = { before: result([b]), after: result([{ ...b, hunk_hit: true }]) };
  const separate = { before: result([a]), after: result([a]) };
  const independent = gate({ dev: [gain, separate], controls: [] });
  assert.equal(independent.decision, 'ACCEPT');
  assert.deepEqual(independent.gained, ['B']);
  const duplicated = gate({ dev: [gain, gain], controls: [] });
  assert.equal(duplicated.decision, 'REJECT');
  assert.match(duplicated.failures[0], /Duplicate advisory ID across paired recall cohorts: B/);
  assert.deepEqual(duplicated.gained, ['B']);
});

test('gainRetention requires the archived cohort, hit and exact source packets', () => {
  const cohort = '1'.repeat(64), ghsa = 'GHSA-xxxx-yyyy-zzzz';
  const evidence = { ghsa, revisions: { old: 'a', fixed: 'b' }, source_packets: { old: [{ path: 'sample.py', sha256: 'c' }], fixed: [] } };
  const block = { manifest_cases_sha256: cohort, cases: [{ ghsa, before: 'miss', after: 'hit' }], after_evidence: { cases: [evidence] } };
  const reference = { schema: 'factory.recall-evaluation.v1', gained: [ghsa], dev: [block] };
  const pairs = (row, digest = cohort) => [{ after: { manifest_cases_sha256: digest, cases: [row] } }];
  const hit = { ...evidence, status: 'scored', hunk_hit: true };
  assert.deepEqual(gainRetention(reference, pairs(hit)), { required: 1, retained: 1, lost: [] });
  assert.deepEqual(gainRetention(reference, pairs({ ...hit, hunk_hit: false })).lost, [ghsa]);
  assert.deepEqual(gainRetention(reference, pairs({ ...hit, source_packets: { old: [], fixed: [] } })).lost, [ghsa]);
  assert.deepEqual(gainRetention(reference, pairs(hit, '2'.repeat(64))).lost, [ghsa]);
  assert.throws(() => gainRetention({ ...reference, gained: [ghsa, ghsa] }, pairs(hit)), /checkpoint membership differs/);
});

function savedAdjudication(root) {
  const pair = { manifest_cases_sha256: '1'.repeat(64), manifest_sha256: '2'.repeat(64),
    profile_sha256: '3'.repeat(64), ruleset_sha256: '4'.repeat(64) };
  const engine = '5'.repeat(64);
  const loc = ['fixture.arithmetic', 'sample.py', 1];
  const ghsa = 'GHSA-2345-6789-cfgh';
  const second = 'GHSA-2345-6789-cfgj';
  const base = { status: 'scored', hunk_hit: true, hunk_findings: [loc], revisions: { old: 'a', fixed: 'b' },
    source_packets: { old: [{ path: 'sample.py', sha256: 'c' }], fixed: [] },
    file_coverage: { old: [{ path: 'sample.py', state: 'reported_scanned' }], fixed: [] } };
  const sources = [{ ...base, ghsa }, { ...base, ghsa: second }];
  const before = { ...pair, cases: sources, summary: { hunk_hits: 2, fix_side_residual_alerts: 0 } };
  const after = { ...before, ruleset_sha256: '6'.repeat(64), cases: sources.map(row => ({ ...row, hunk_hit: false })),
    summary: { hunk_hits: 0, fix_side_residual_alerts: 0 } };
  const score = { schema: 'factory.recall-evaluation.v1', candidate_sha256: pair.ruleset_sha256,
    engine: { executable_sha256: engine }, gained: [ghsa, second],
    dev: [{ manifest_cases_sha256: pair.manifest_cases_sha256, after_evidence: before,
      cases: sources.map(row => ({ ghsa: row.ghsa, before: 'miss', after: 'hit', hunk_findings: row.hunk_findings })) }] };
  const vote = (id, final) => ({ item: id, repository_case: `example/owned ${id}`, rule: loc[0], file: loc[1],
    line: loc[2], on_fix_hunk: true, final });
  const fp = vote(ghsa, 'FP');
  const adjudication = { schema: 'factory.adjudicated-precision.v1', candidate: 'owned (ruleset 44444444)',
    cohort: 'owned (spent), changed files', rows: [fp, fp, vote(second, 'TP')] };
  const save = (path, value) => {
    const bytes = JSON.stringify(value);
    writeFileSync(join(root, path), bytes);
    return { path, sha256: sha256(bytes) };
  };
  const plan = { schema: 'factory.recall-adjudicated-losses.v1', score: save('score.json', score),
    adjudication: save('adjudication.json', adjudication), manifest_cases_sha256: pair.manifest_cases_sha256 };
  save('loss-plan.json', plan);
  return { ghsa, second, before, after, score, plan, engine, loc, path: join(root, 'loss-plan.json') };
}

test('adjudicated loss inputs reject non-files and enforce the byte cap', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-loss-file-'));
  try {
    const { engine, path } = savedAdjudication(root);
    assert.throws(() => loadAdjudicatedLosses(root, engine), /regular file|EISDIR|EPERM/);
    assert.doesNotThrow(() => loadAdjudicatedLosses(path, engine));
    truncateSync(join(root, 'score.json'), 32_000_001);
    assert.throws(() => loadAdjudicatedLosses(path, engine), /byte limit/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('hash-bound adjudicated losses exempt only complete FP-only hunk removals', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-loss-policy-'));
  try {
    const { ghsa, second, before, after, score, plan, engine, loc, path } = savedAdjudication(root);
    const policy = loadAdjudicatedLosses(path, engine);
    assert.equal(policy.receipt.score_sha256, plan.score.sha256);
    assert.equal(policy.cases.get(ghsa).identity, hunkIdentity([loc]));
    const compare = (left, right) => gate({ dev: [{ before: left, after: right }], controls: [], lossPolicy: policy });
    const reviewed = compare(before, after);
    assert.deepEqual(reviewed.raw_lost_baseline_hits, [ghsa, second]);
    assert.deepEqual(reviewed.lost_fp_only, [ghsa]);
    assert.deepEqual(reviewed.lost_baseline_hits, [second]);
    assert.equal(reviewed.decision, 'REJECT');
    assert.deepEqual(gainRetention(score, [{ after }], policy), { required: 2, retained: 0, lost: [second], lost_fp_only: [ghsa] });
    const otherScope = { manifest_cases_sha256: '9'.repeat(64) };
    assert.deepEqual(compare({ ...before, ...otherScope }, { ...after, ...otherScope }).lost_fp_only, []);
    assert.deepEqual(compare({ ...before, engine_args: ['--other-options'] }, after).lost_fp_only, []);
    const withUnreviewed = { ...before.cases[0], hunk_findings: [loc, loc] };
    assert.deepEqual(compare({ ...before, cases: [withUnreviewed, before.cases[1]] }, after).lost_fp_only, []);
    const incomplete = { ...after.cases[0], file_coverage: { old: [], fixed: [{ path: 'sample.py', state: 'partial' }] } };
    assert.deepEqual(compare(before, { ...after, cases: [incomplete, after.cases[1]] }).lost_fp_only, []);
    assert.throws(() => loadAdjudicatedLosses(path, '0'.repeat(64)), /engine differs/);
    writeFileSync(join(root, 'adjudication.json'), '{}');
    assert.throws(() => loadAdjudicatedLosses(path, engine), /source fingerprint differs/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('line-only adjudication cannot waive two alerts on the same line', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-loss-same-line-'));
  try {
    const { ghsa, score, plan, engine, loc, path } = savedAdjudication(root);
    const row = score.dev[0].cases[0];
    row.hunk_findings = [loc, loc];
    const adjudication = JSON.parse(readFileSync(join(root, plan.adjudication.path), 'utf8'));
    adjudication.rows = [adjudication.rows[0], { ...adjudication.rows[0], item: 'second-position' }];
    const persist = () => {
      for (const [reference, value] of [[plan.score, score], [plan.adjudication, adjudication]]) {
        const bytes = JSON.stringify(value);
        writeFileSync(join(root, reference.path), bytes);
        reference.sha256 = sha256(bytes);
      }
      writeFileSync(path, JSON.stringify(plan));
      return loadAdjudicatedLosses(path, engine);
    };
    assert.equal(persist().cases.has(ghsa), false);
    row.hunk_spans = [[1, 0, 4], [6, 0, 9]];
    assert.equal(hunkAdjudicationIdentity({ ...row, hunk_spans: [[1, 0, null], [6, 0, 9]] }, true), null);
    assert.equal(persist().cases.has(ghsa), false);
    adjudication.rows.forEach((vote, index) => { vote.span = row.hunk_spans[index]; });
    assert.equal(persist().cases.has(ghsa), true);
    row.hunk_findings.push(loc);
    row.hunk_spans.push(row.hunk_spans[0]);
    assert.equal(persist().cases.has(ghsa), true);
    adjudication.rows[1].span = [6, 0, 10];
    assert.equal(persist().cases.has(ghsa), false);
    adjudication.rows[1].span = row.hunk_spans[1];
    adjudication.rows[1].source_sha256 = 'b'.repeat(64);
    assert.equal(persist().cases.has(ghsa), false);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('coverage gaps never count as misses and regressions fail on either revision', () => {
  const clean = { path: 'sample.py', sha256: sha256('fixture'), state: 'reported_scanned', reason: 'engine_scan_paths' };
  const base = { ghsa: 'A', status: 'scored', hunk_hit: false, fix_side_residual: [],
    families: ['path'], ecosystem: 'PyPI', file_coverage: { old: [clean], fixed: [clean] } };
  const incomplete = { ...base, file_coverage: { ...base.file_coverage,
    old: [{ ...clean, state: 'submitted', reason: 'no_engine_coverage_report' }] } };
  const summary = summarize([base, incomplete]);
  assert.equal(summary.scored, 1);
  assert.equal(summary.outcomes.miss, 1);
  assert.equal(summary.outcomes.coverage_incomplete, 1);
  assert.deepEqual(summary.hunk_hits_over_registered_cases.cases, 2);
  assert.deepEqual(summary.diagnostics[0].old_coverage_gaps, ['sample.py']);
  assert.deepEqual(summary.paired_coverage_gaps, [{
    ghsa: 'A', outcome: 'coverage_incomplete',
    old: [{ path: 'sample.py', state: 'submitted', reason: 'no_engine_coverage_report' }], fixed: [],
  }]);
  assert.equal(Object.hasOwn(summarize([base]), 'paired_coverage_gaps'), false);
  const result = row => ({ cases: [row], summary: summarize([row]) });
  const compare = (before, after) => gate({ dev: [{ before: result(before), after: result(after) }], controls: [] });
  assert.deepEqual(compare(base, incomplete).new_coverage_gaps, ['A']);
  assert.equal(compare(incomplete, incomplete).decision, 'ACCEPT');
  const hit = { ...base, hunk_hit: true, matched_hunk_families: ['path'] };
  const partialFixed = { ...hit, file_coverage: { ...hit.file_coverage,
    fixed: [{ ...clean, state: 'partial', reason: 'parse' }] } };
  const partialSummary = result(partialFixed).summary;
  assert.equal(partialSummary.hunk_hits, 1);
  assert.deepEqual(partialSummary.paired_coverage_gaps, [{
    ghsa: 'A', outcome: 'hit', old: [], fixed: [{ path: 'sample.py', state: 'partial', reason: 'parse' }],
  }]);
  assert.equal(compare(hit, partialFixed).decision, 'REJECT');
  assert.equal(compare(partialFixed, partialFixed).decision, 'ACCEPT');
  const failedFixed = { ...partialFixed, file_coverage: { ...partialFixed.file_coverage,
    fixed: [{ ...clean, state: 'partial', reason: 'engine_error' }] },
  parser_probe: { fixed: { confirmed_limits: [clean.path] } } };
  assert.deepEqual(compare(partialFixed, failedFixed).new_coverage_gaps, ['A']);
  assert.deepEqual(compare(hit, failedFixed).new_coverage_gaps, ['A']);
  const probe = { path: clean.path, state: 'parse_limited', sha256: sha256('different source') };
  const probed = sha256 => ({ ...partialFixed, parser_probe: { fixed: { observations: [{ ...probe, sha256 }] } } });
  assert.deepEqual(compare(hit, probed(probe.sha256)).new_coverage_gaps, ['A']);
  assert.deepEqual(compare(hit, probed(clean.sha256)).new_coverage_gaps, []);
});

test('outcomes separate hits, misses, engine timeouts, unknowns and errors', async () => {
  const { outcomeOf, scanNotes } = await import('./recall_harness.mjs');
  assert.equal(outcomeOf({ status: 'scored', hunk_hit: true }), 'hit');
  assert.equal(outcomeOf({ status: 'scored', hunk_hit: false, scan_notes: { timeouts: 1 } }), 'timeout');
  assert.equal(outcomeOf({ status: 'scored', hunk_hit: false, scan_notes: { timeouts: 0 } }), 'miss');
  assert.equal(outcomeOf({ status: 'no_in_language_source_change' }), 'unknown');
  assert.equal(outcomeOf({ status: 'error' }), 'error');
  const notes = scanNotes({ runs: [{ invocations: [{ toolExecutionNotifications: [
    { descriptor: { id: 'Timeout' }, message: { text: 'Timeout when running rule x on a.py' }, level: 'warning' },
    { descriptor: { id: 'Syntax error' }, message: { text: 'Syntax error at line a.py:3' }, level: 'warning' }] }] }] });
  assert.deepEqual(notes, { timeouts: 1, parse_errors: 1, blocking_parse_errors: 0, other: 0 });
  assert.equal(outcomeOf({ status: 'scored', hunk_hit: true, scan_notes: { ...notes, timeouts: 0 } }), 'hit');
  // A parse warning quotes the target source; a word in that excerpt is not an engine timeout.
  const quoted = scanNotes({ runs: [{ invocations: [{ toolExecutionNotifications: [
    { descriptor: { id: 'Syntax error' }, level: 'warning',
      message: { text: 'Syntax error at line A.java:1:\n `class A { int connectionTimeout; }` was unexpected' } }] }] }] });
  assert.deepEqual(quoted, { timeouts: 0, parse_errors: 1, blocking_parse_errors: 0, other: 0 });
});

test('a successful exit cannot score a side with incomplete analysis', async () => {
  const { outcomeOf, scanNotes } = await import('./recall_harness.mjs');
  const report = (text, id = 'SemgrepWarning') => scanNotes({ runs: [{ invocations: [{ executionSuccessful: true,
    toolExecutionNotifications: [{ descriptor: { id }, level: 'warning',
      message: { text } }] }] }] });
  const failures = [
    report('SemgrepWarning:\n 2 Go targets under . the interfile graph could not be built:'
      + ' main.go, response.go; their interfile taint rules did not run on them'),
    report('SemgrepWarning:\n rule marker.depth: the interfile search stopped at depth 1 with calls beyond it,'
      + ' so a longer chain of calls from a source to a sink is not followed; --interfile-depth raises the depth'),
    report('Out of memory when running marker.depth:\n Exceeded memory limit of 1 MiB', 'Out of memory'),
  ];
  const ordinary = report('SemgrepWarning:\n Unclassified advisory about enabled rules');
  for (const incomplete of failures) {
    for (const side of ['old', 'fixed']) {
      const row = { status: 'scored', hunk_hit: side === 'fixed', scan_sides: { [side]: incomplete } };
      assert.equal(outcomeOf(row), 'error');
    }
  }
  assert.equal(outcomeOf({ status: 'scored', hunk_hit: false, scan_notes: ordinary }), 'miss');
});

test('observation loop queues control alerts once and gates on labels', async () => {
  const { queueLabels, checkLabels, labelKey } = await import('./recall_harness.mjs');
  const alert = { rule: 'ruby.request-path-traversal', path: 'lib/installer.rb', line: 537, snippet: 'File.join bindir, name' };
  const deltas = [{ dir: '/ctl/rubygems', added: [alert], emitted: [alert] }];
  assert.throws(() => queueLabels(null, deltas, 'invalid'), /population fingerprint/);
  const queued = queueLabels(null, deltas);
  assert.equal(queued.labels.length, 1);
  assert.equal(queueLabels(queued, deltas).labels.length, 1);
  assert.equal(queued.labels[0].key, labelKey('rubygems', alert));
  const fp = { ...queued, labels: [{ ...queued.labels[0], verdict: 'FP' }] };
  assert.deepEqual(checkLabels(fp, deltas).fp_returned, [queued.labels[0].key]);
  const shifted = [{ dir: '/ctl/rubygems', emitted: [{ ...alert, line: 540 }] }];
  assert.equal(checkLabels(fp, shifted).fp_returned.length, 1);
  const tp = { ...queued, labels: [{ ...queued.labels[0], verdict: 'TP' }] };
  assert.equal(checkLabels(tp, [{ dir: '/ctl/rubygems', emitted: [] }]).tp_dropped.length, 1);
  assert.deepEqual(checkLabels(tp, deltas).labeled_precision.tp, 1);
});

test('controlFindingDeltas keeps each same-line region and rejects duplicated evidence', () => {
  const findings = columns => sarifFindings({ runs: [{ results: columns.map(startColumn => {
    const location = loc('sample.py', 3);
    Object.assign(location.physicalLocation.region, { startColumn, endLine: 3, endColumn: startColumn + 1 });
    return { ruleId: 'fixture.review', locations: [location] };
  }) }] });
  const before = findings([2, 5]), after = findings([2, 7]);
  assert.deepEqual(controlFindingDeltas(before, after), { added: [after[1]], removed: [before[1]] });
  assert.throws(() => controlFindingDeltas(before, findings([2, 2])), /Duplicate scanner span/);
});

test('precision evidence uses current emitted decisions and reports legacy span conflicts', async () => {
  const { queueLabels, checkLabels, labelKey } = await import('./recall_harness.mjs');
  const common = { rule: 'fixture.review', path: 'sample.py', line: 3, snippet: 'review marker' };
  const first = { ...common, span: [2, 0, 4] }, second = { ...common, span: [6, 0, 8] };
  const historical = { ...common, line: 7, snippet: 'previous review' };
  const delta = { dir: '/ctl/demo', added: [first, second], emitted: [first, second] };
  const label = (repo, alert, verdict) => ({ ...alert, repo, key: labelKey(repo, alert), verdict });
  const review = checkLabels({ labels: [label('demo', first, 'TP'), label('demo', historical, 'FP'),
    label('other', historical, 'TP')] }, [delta]);
  assert.deepEqual([review.emitted, review.judged, review.unreviewed_emitted], [2, 1, 1]);
  assert.deepEqual([review.labeled_precision.tp, review.labeled_precision.fp], [1, 0]);
  assert.deepEqual(review.tp_dropped, []);
  const legacy = label('demo', common, 'FP');
  const ambiguous = checkLabels({ labels: [legacy] }, [delta]);
  assert.deepEqual(ambiguous.ambiguous_labels, [legacy.key]);
  assert.equal(ambiguous.labeled_precision, null);
  assert.equal(queueLabels({ labels: [legacy] }, [delta]).labels.length, 3);
  assert.deepEqual(checkLabels({ labels: [legacy] }, [{ ...delta, emitted: [first] }]).fp_returned, [legacy.key]);
  const swapped = { ...delta, added: [second], removed: [first], emitted: [second] };
  assert.deepEqual(checkLabels({ labels: [legacy] }, [swapped]).ambiguous_labels, [legacy.key]);
  assert.equal(queueLabels({ labels: [legacy] }, [swapped]).labels.length, 2);
  assert.equal(queueLabels({ labels: [legacy] }, [{ dir: delta.dir, added: [second] }]).labels.length, 2);
  assert.notEqual(labelKey('demo', first), labelKey('demo', second));
});


const feederRow = { ghsa: 'GHSA-xxxx-yyyy-zzzz', ecosystem: 'PyPI', cwes: ['CWE-79'],
  published: '2026-09-10', repository: 'example/label-demo', fix: '1'.repeat(40) };

test('priorExposure reads nested evidence and ignores non-JSON notes', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-prior-'));
  try {
    const nested = join(root, 'archived');
    mkdirSync(nested);
    writeFileSync(join(nested, 'exposed.json'), JSON.stringify([feederRow, feederRow]));
    writeFileSync(join(root, 'note.txt'), 'GHSA-aaaa-bbbb-cccc');
    const exposure = priorExposure([root, join(root, 'missing')]);
    assert.deepEqual([...exposure.ids], [feederRow.ghsa]);
    assert.deepEqual([...exposure.fixes], [feederRow.fix]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('freeze retains repository and external exposure and rejects missing explicit inputs', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-freeze-exposure-'));
  try {
    const repositoryEvidence = join(root, 'docs', 'evidence');
    const externalEvidence = join(root, 'external');
    mkdirSync(repositoryEvidence, { recursive: true });
    mkdirSync(externalEvidence);
    const byFix = { ...feederRow, ghsa: 'GHSA-aaaa-bbbb-cccc', fix: '2'.repeat(40) };
    const eligible = { ...feederRow, ghsa: 'GHSA-aaaa-bbbb-dddd', fix: '3'.repeat(40) };
    writeFileSync(join(repositoryEvidence, 'exposed.json'), JSON.stringify([feederRow]));
    writeFileSync(join(externalEvidence, 'exposed.json'), JSON.stringify([{ fix: byFix.fix }]));
    const candidates = join(root, 'candidates.json'), output = join(root, 'manifest.json');
    writeFileSync(candidates, JSON.stringify([feederRow, byFix, eligible]));
    const run = (...extra) => spawnSync(process.execPath, [
      realpathSync('scripts/recall_harness.mjs'), 'freeze', '--candidates', candidates,
      '--from', '2026-09-01', '--to', '2026-09-30', '--out', output, ...extra,
    ], { cwd: root, encoding: 'utf8' });
    for (const options of [['--exclude-dir', 'missing'], ['--exclude-dir', candidates], ['--exclude-dir']]) {
      const refused = run(...options);
      assert.notEqual(refused.status, 0);
      assert.match(refused.stderr, /--exclude-dir/);
      assert.equal(existsSync(output), false);
    }
    const result = run('--exclude-dir', externalEvidence);
    assert.equal(result.status, 0, result.stderr);
    const manifest = JSON.parse(readFileSync(output));
    assert.deepEqual(manifest.cases, [eligible]);
    assert.deepEqual(manifest.dropped, { prior_id: 1, prior_fix: 1 });
    const digest = manifest.exclusions.prior_set_sha256;
    assert.match(digest, /^[a-f0-9]{64}$/);
    const duplicate = run('--exclude-dir', externalEvidence, '--exclude-dir', repositoryEvidence);
    assert.equal(duplicate.status, 0, duplicate.stderr);
    assert.equal(JSON.parse(readFileSync(output)).exclusions.prior_set_sha256, digest);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
test('changedFiles and engineCoverage distinguish source loss from analysis failures', () => {
  const changes = changedFiles(Buffer.from('M\0app.py\0A\0new.py\0'));
  assert.throws(() => changedFiles(Buffer.from('M\0app.py')), /Invalid changed-file inventory/);
  assert.throws(() => engineCoverage({ paths: {} }), /Missing engine scan paths/);
  const coverage = engineCoverage({ paths: { scanned: ['./app.py'] },
    errors: [{ type: 'Syntax error', spans: [{ file: './app.py' }] }] });
  const pathError = { type: 'Timeout', path: './app.py' };
  const parseError = { type: 'Syntax error', path: './app.py' };
  const internalError = { type: 'Fatal error', path: './app.py' };
  for (const errors of [[pathError, parseError, internalError], [internalError, parseError, pathError]]) {
    const native = engineCoverage({ paths: { scanned: ['./app.py'] }, errors });
    assert.equal(native.problems.get('app.py'), 'engine_timeout');
    assert.equal(native.timeouts, 1);
  }
  const packet = { path: 'app.py', bytes: 2, sha256: sha256('ok') };
  const scan = { submitted: true, verified: true, coverage, findings: [] };
  const file_coverage = fileCoverage(changes, { packets: { old: [packet], fixed: [packet] },
    scans: { old: scan, fixed: scan }, extensions: ['py'], isTestPath });
  assert.equal(file_coverage.old[0].sha256, packet.sha256);
  assert.equal(file_coverage.old[0].state, 'partial');
  assert.deepEqual(coverageGaps(file_coverage.old), ['app.py']);
  assert.deepEqual(coverageGaps([{ path: 'only-finding.py', state: 'reported_scanned', reason: 'sarif_finding' }]),
    ['only-finding.py']);
  assert.deepEqual(summarizeCoverage([{ file_coverage }, {}]), {
    'partial:parse': 2, 'absent:added_in_fix': 1, 'excluded:no_scored_hunk': 1,
  });
});

test('native coverage accepts malformed UTF-8 only in display diagnostics', () => {
  const withBadByte = value => Buffer.concat(value.split('!').flatMap((part, index) =>
    index ? [Buffer.from([0x89]), Buffer.from(part)] : [Buffer.from(part)]));
  const report = (scanned, skipped, errors = '[]') => withBadByte(
    '{"paths":{"scanned":' + scanned + ',"skipped":' + skipped + '},"errors":' + errors + '}');
  const skipped = '[{"path":"skip.py","reason":"too_large","details":"line ! and ! end"}]';
  const errors = '[{"path":"naïve.py","type":"Syntax error","message":"diagnostic � !"}]';
  const coverage = parseEngineCoverage(report('["naïve.py","encoded\\u00e9.py"]', skipped, errors));
  assert.deepEqual([...coverage.scanned], ['naïve.py', 'encodedé.py']);
  assert.deepEqual([...coverage.skipped], [['skip.py', 'too_large']]);
  assert.deepEqual([...coverage.problems], [['naïve.py', 'parse']]);
  assert.deepEqual([...parseEngineCoverage(report('["�.py"]', '[]')).scanned], ['�.py']);

  for (const raw of [
    report('["!.py"]', skipped),
    report('["app.py"]', '[{"path":"!.py","reason":"too_large"}]'),
    report('["app.py"]', '[{"path":"skip.py","reason":"!","details":"ordinary"}]'),
    report('["app.py"]', '[{"!":"skip.py","reason":"too_large"}]'),
    report('["app.py"]', '[{"path":"skip.py","details":"!","details":"overwritten"}]'),
    report('["app.py"]', '[{"path":"skip.py","details":"!","details":"\\ufffd"}]'),
    report('["app.py"]', skipped, '[{"path":"app.py","type":"Timeout !"}]'),
  ]) assert.throws(() => parseEngineCoverage(raw), { code: 'ERR_ENCODING_INVALID_ENCODED_DATA' });
});

test('scanner paths preserve native Windows punctuation and resolve SARIF aliases through the source packets', () => {
  const path = 'nested folder/naïve% name.py';
  assert.equal(scannerPath(String.raw`.\nested folder\naïve% name.py`, true), path);
  assert.equal(scannerPath(String.raw`path\with\literal-slash.py`, false), String.raw`path\with\literal-slash.py`);
  assert.equal(sarifPath(path, new Set([path])), path);
  assert.equal(sarifPath('nested%20folder/na%C3%AFve%25%20name.py', new Set([path])), path);
  assert.throws(() => sarifPath('file://nested/% raw.py', new Set()), URIError);
  assert.throws(() => sarifPath('nested/% raw.py', new Set()), URIError);
  assert.equal(sarifPath('nested/% raw.py'), 'nested/% raw.py');
  assert.equal(sarifPath('file://nested/file%20name.py', new Set(['nested/file%20name.py'])), 'nested/file name.py');
  assert.equal(sarifPath('nested/file%20name.py', new Set(['nested/file%20name.py'])), 'nested/file%20name.py');
  assert.throws(() => sarifPath('nested/file%20name.py', new Set(['nested/file name.py', 'nested/file%20name.py'])),
    /Ambiguous SARIF source pathname/);
  const raw = path.replaceAll('/', process.platform === 'win32' ? '\\' : '/');
  assert.equal(sarifFindings({ runs: [{ results: [{ ruleId: 'fixture.review', locations: [loc(raw, 1)] }] }] },
    new Set([path]))[0].path, path);
  const coverage = engineCoverage({ paths: { scanned: [raw], skipped: [{ path: raw, reason: 'fixture' }] },
    errors: [{ path: raw, type: 'PartialParsing' }] });
  assert.ok(coverage.scanned.has(path));
  assert.equal(coverage.skipped.get(path), 'fixture');
  assert.equal(coverage.problems.get(path), 'parse');
});

test('observe preserves labels and rejects concurrent updates and corrupt input', () => {
  const root = mkdtempSync(join(tmpdir(), 'recall-labels-'));
  try {
    const controls = join(root, 'controls.json'), labels = join(root, 'labels.json');
    const lock = labels + '.lock';
    writeFileSync(controls, JSON.stringify({ deltas: [] }));
    const run = () => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'observe', '--controls', controls,
      '--labels', labels], { encoding: 'utf8', timeout: 20000 });
    assert.equal(run().status, 0);
    const initial = readFileSync(labels, 'utf8');
    writeFileSync(lock, '');
    const blocked = run();
    assert.notEqual(blocked.status, 0);
    assert.match(blocked.stderr, /EEXIST/);
    assert.equal(readFileSync(labels, 'utf8'), initial);
    assert.ok(existsSync(lock));
    rmSync(lock);
    writeFileSync(labels, 'invalid JSON');
    assert.notEqual(run().status, 0);
    assert.equal(readFileSync(labels, 'utf8'), 'invalid JSON');
    assert.equal(existsSync(lock), false);
    writeFileSync(labels, initial);
    assert.equal(run().status, 0);
    assert.equal(readFileSync(labels, 'utf8'), initial);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('the feeder coalesces repeated metadata and rejects an ambiguous fix', () => {
  const window = { from: '2026-09-01', to: '2026-10-01' };
  const same = selectCases([feederRow, { ...feederRow }], window);
  assert.equal(same.cases.length, 1);
  assert.deepEqual(same.dropped, { duplicate_case: 1 });
  assert.throws(() => selectCases([feederRow, { ...feederRow, fix: '2'.repeat(40) }], window),
    /Conflicting advisory metadata/);
});

test('manifest validation preserves old seals and refuses changed case bytes', () => {
  const cases = [feederRow];
  const sealed = { cases, cases_sha256: caseDigest(cases) };
  assert.equal(validateRecallManifest(sealed), sealed.cases_sha256);
  assert.equal(validateRecallManifest({ cases, schema: 'factory.heldout-advisory-manifest.v1',
    manifest_sha256: sealed.cases_sha256 }), sealed.cases_sha256);
  assert.throws(() => validateRecallManifest({ ...sealed, cases: [{ ...feederRow, fix: '2'.repeat(40) }] }),
    /case digest differs/);
  assert.throws(() => validateRecallManifest({ cases: [feederRow, feederRow] }), /Duplicate advisory ID/);
  assert.throws(() => validateRecallManifest({ cases }), /case digest differs/);
});

async function feederFixture(run, row = feederRow) {
  const root = mkdtempSync(join(tmpdir(), 'recall-feeder-'));
  try {
    const workdir = join(root, 'work'), caseKey = caseDigest([row]);
    const prepared = join(workdir, 'cases-v4', caseKey);
    const source = join(prepared, 'old', 'sample.py');
    const old = Buffer.from('print("before")\r\n'), fixed = Buffer.from('print("after")\n');
    const diff = Buffer.from([
      'diff --git a/sample.py b/sample.py', '--- a/sample.py', '+++ b/sample.py', '@@ -1 +1 @@',
      '-print("before")', '+print("after")', '',
    ].join('\n'));
    const fingerprints = bytes => [{ path: 'sample.py', bytes: bytes.length, sha256: sha256(bytes) }];
    mkdirSync(join(prepared, 'old'), { recursive: true });
    mkdirSync(join(prepared, 'new'), { recursive: true });
    writeFileSync(source, old);
    writeFileSync(join(prepared, 'new', 'sample.py'), fixed);
    const diffPath = join(prepared, 'diff.patch');
    writeFileSync(diffPath, diff);
    const inventory = Buffer.from('M\0sample.py\0');
    const inventoryPath = join(prepared, 'changes.z');
    writeFileSync(inventoryPath, inventory);
    writeFileSync(join(prepared, 'case.json'), JSON.stringify({ status: 'ready', case_sha256: caseKey,
      revisions: { old: '3'.repeat(40), fixed: row.fix }, diff_sha256: sha256(diff),
      changed_files_sha256: sha256(inventory),
      source_packets: { old: fingerprints(old), fixed: fingerprints(fixed) } }));

    const scanner = join(root, 'scanner.mjs');
    writeFileSync(scanner, [
      "import { appendFileSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';",
      "import { basename, dirname } from 'node:path';",
      "if (process.argv.includes('--dump-ast')) {",
      "  const mode = process.env.FIXTURE_PARSER_LIMIT;",
      "  if (mode === 'partial') { console.error('node type: ERROR'); process.exit(3); }",
      "  if (mode === 'fatal' || mode === 'wrong-file') {",
      "    const target = mode === 'fatal' ? process.argv.at(-1) : 'unrelated.py';",
      "    console.error('[00.13][ERROR]: Error: exception Parsing_error.Syntax_error (' + target + ':1:0)');",
      "    process.exit(2);",
      "  }",
      "  if (mode === 'io') { console.error('cannot open source for parsing'); process.exit(2); }",
      "  process.exit(0);",
      "}",
      "const rules = process.argv[process.argv.indexOf('--config') + 1];",
      "const report = process.argv[process.argv.indexOf('--sarif-output') + 1];",
      "const coverageArgs = process.argv.indexOf('--json-output');",
      "const files = (await import('node:fs')).readdirSync('.');",
      "const old = basename(process.cwd()) === 'old';",
      "const control = basename(process.cwd()) === 'control';",
      "const ruleText = readFileSync(rules, 'utf8');",
      "const ignore = process.argv.find(arg => arg.startsWith('--semgrepignore-filename='));",
      "const ignoreAll = process.argv.includes('--x-ignore-semgrepignore-files');",
      "const plannedIgnores = ignore && !ignoreAll && !ruleText.includes('# plan-ignore-asymmetric') ?",
      "  readFileSync(ignore.split('=')[1], 'utf8').trim().split('\\n').map(path => path.slice(1)) : [];",
      "if (ruleText.includes('# assert-control-plan')) {",
      "  const planned = ignore && process.argv.includes('./unreported.py') && process.argv.includes('--timeout=31');",
      "  if (Boolean(planned) !== control || ignoreAll === control || process.argv.at(-1) !== '.') throw Error('Invalid control plan argv');",
      "  if (control && basename(report).includes('-retry') && !process.argv.includes('--jobs=1')) throw Error('Unbounded retry');",
      "}",
      "if (old && ruleText.includes('# rules-drift')) appendFileSync(rules, '# drifted during scan\\n');",
      "const driftMarker = dirname(rules) + '/group-drift';",
      "if (old && ruleText.includes('# group-drift ' + basename(dirname(process.cwd()))) && !existsSync(driftMarker)) {",
      "  writeFileSync(driftMarker, '');",
      "  appendFileSync(rules, '# drifted during scan\\n');",
      "}",
      "if (old && ruleText.includes('# manifest-drift')) appendFileSync(dirname(rules) + '/manifest.json', ' ');",
      "if (control && ruleText.includes('# control-source-drift')) appendFileSync('sample.py', '# drifted during scan\\n');",
      "if (control && existsSync(dirname(rules) + '/change-registered-peer')) {",
      "  writeFileSync(dirname(rules) + '/registered-peer/sample.py', 'VALUE = 2\\n');",
      "}",
      "if (control && ruleText.includes('# control-rules-drift')) appendFileSync(rules, '# drifted during scan\\n');",
      "if (control && ruleText.includes('# require-parallel-controls')) {",
      "  const arm = basename(report).startsWith('before') ? 'before' : 'after';",
      "  const other = dirname(rules) + '/parallel-' + (arm === 'before' ? 'after' : 'before');",
      "  if (!process.argv.includes('--jobs=1')) throw Error('Unbounded control worker arguments');",
      "  writeFileSync(dirname(rules) + '/parallel-' + arm, '');",
      "  const deadline = Date.now() + 5000;",
      "  while (!existsSync(other) && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));",
      "  if (!existsSync(other)) throw Error('The second control arm did not start');",
      "}",
      "if (control && ruleText.includes('# assert-directory-excludes')) {",
      "  const exclusions = process.argv.flatMap((arg, index) => arg === '--exclude' ? [process.argv[index + 1]] : []);",
      "  if (JSON.stringify(exclusions) !== JSON.stringify(['build/', 'fixture.py/', 'test/'])) throw Error('Wrong scanner directory exclusions');",
      "}",
      "const incomplete = !old && ruleText.includes('# incomplete');",
      "const devTimeout = old && (ruleText.includes('# persistent-case-timeout') || (ruleText.includes('# retry') && basename(dirname(dirname(report))) !== 'serial'));",
      "const recoveredControl = process.argv.includes('--timeout=15') && process.argv.includes('--jobs=1');",
      "const boundedControl = process.argv.includes('--timeout=15');",
      "if (!control && boundedControl && ruleText.includes('# control-first-pass')) throw Error('Control timeout leaked to development scan');",
      "const controlTimeout = control && (ruleText.includes('# persistent-timeout') || (ruleText.includes('# control-timeout') && !recoveredControl) || (ruleText.includes('# control-first-pass') && !boundedControl));",
      "const missingCoverage = old && ruleText.includes('# missing-coverage');",
      "const disputedParse = ruleText.includes(old ? '# candidate-parse' : '# fixed-parse');",
      "const nativeTimeout = old && ruleText.includes('# native-timeout-only');",
      "const results = old && !missingCoverage && !ruleText.includes('# clean-miss') ? [{ ruleId: 'fixture.review', locations: [{ physicalLocation: { artifactLocation: { uri: 'sample.py' }, region: { startLine: 1 } } }] }] : [];",
      "if (results.length && ruleText.includes('# hunk-spans')) {",
      "  const span = (startColumn, endColumn) => ({ ruleId: 'fixture.review', locations: [{ physicalLocation: { artifactLocation: { uri: 'sample.py' }, region: { startLine: 1, startColumn, endColumn } } }] });",
      "  results.splice(0, 1, span(1, 4), span(6, 9));",
      "}",
      "if (control && ruleText.includes('# control-missing-path')) results.push({ ruleId: 'fixture.review', locations: [{ physicalLocation: { artifactLocation: { uri: 'missing.py' }, region: { startLine: 1 } } }] });",
      "if (control && ruleText.includes('# reviewed-control')) results.push({ ruleId: 'fixture.review', locations: [{ physicalLocation: { artifactLocation: { uri: 'sample.py' }, region: { startLine: 1, startColumn: 1 } } }] });",
      "const issues = incomplete ? [{ descriptor: { id: 'ParseError' }, level: 'error' }] : [];",
      "const planRetry = control && ruleText.includes('# assert-control-plan') && !basename(report).includes('-retry');",
      "if (devTimeout || controlTimeout || planRetry) issues.push({ descriptor: { id: 'Timeout' }, level: 'warning' });",
      "const defaultIgnored = files.filter(path => plannedIgnores.includes(path) || path === 'ignored.py' || (path === 'candidate-only.py' && ruleText.includes('# candidate-default-ignore')));",
      "const sizeLimit = Number(process.argv.find(arg => arg.startsWith('--max-target-bytes='))?.split('=')[1] ?? 1000000);",
      "const oversized = files.filter(path => path.startsWith('large-') && statSync(path).size > sizeLimit);",
      "const skipped = [...defaultIgnored.map(path => ({ path, reason: 'semgrepignore_patterns_match' })), ...[...(files.includes('skipped.py') ? ['skipped.py'] : []), ...oversized].map(path => ({ path, reason: 'exceeded_size_limit' }))];",
      "const nativeErrors = [...(files.includes('partial.py') ? [{ type: 'Syntax error', path: 'partial.py' }] : []), ...(disputedParse ? [{ type: 'Syntax error', path: 'sample.py' }] : [])];",
      "if (nativeTimeout) nativeErrors.push({ type: 'Timeout', path: 'sample.py' });",
      "if (coverageArgs >= 0 && !missingCoverage) writeFileSync(process.argv[coverageArgs + 1], JSON.stringify({ paths: { scanned: files.filter(path => (path !== 'unreported.py' || process.argv.includes('./unreported.py')) && !skipped.some(item => item.path === path)), skipped }, errors: nativeErrors }));",
      "const rulesReport = [...ruleText.matchAll(/^\\s*- id:\\s*(\\S+)/gm)].map(([, id]) => ({ id }));",
      "if (ruleText.includes('# dropped-rule')) rulesReport.pop();",
      "writeFileSync(report, JSON.stringify({ runs: [{ tool: { driver: { rules: rulesReport } }, results, invocations: [{ executionSuccessful: !incomplete, toolExecutionNotifications: issues }] }] }));",
      "process.exitCode = incomplete ? 2 : 0;",
    ].join('\n'));
    const profile = join(root, 'profile.json');
    writeFileSync(profile, JSON.stringify({ engine: 'semgrep', commands: [{ argv: ['scanner', scanner, '--config', '{rules}',
      '--sarif-output', '{report}', '{source}'] }] }));
    const rowText = JSON.stringify({ cases: [row], cases_sha256: caseKey }, null, 2) + '\n';
    const manifest = join(root, 'manifest.json');
    writeFileSync(manifest, rowText);
    const baseline = join(root, 'baseline.yml'), candidate = join(root, 'candidate.yml');
    const rules = 'rules:\n  - id: fixture.review\n    metadata:\n      cwe: ["CWE-79"]\n';
    writeFileSync(baseline, rules);
    writeFileSync(candidate, rules + '# incomplete\n');
    await run({ root, workdir, source, manifest, profile, baseline, candidate, diffPath, inventoryPath, old, diff,
      opts: { workdir, profile, opengrep: process.execPath, jobs: 1 } });
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('live scoring and replay require rule proof for generic engine skips', () => feederFixture(async fixture => {
  const { root, workdir, manifest, profile, baseline, opts } = fixture;
  const scanner = join(root, 'scanner.mjs');
  const stub = readFileSync(scanner, 'utf8');
  const marker = 'const nativeErrors =';
  assert.ok(stub.includes(marker));
  writeFileSync(scanner, stub.replace(marker, `skipped.push({ path: 'sample.py', reason: ruleText.includes('# size') ? 'exceeded_size_limit' : 'always_skipped' });\n${marker}`));
  writeFileSync(profile, JSON.stringify({ ...JSON.parse(readFileSync(profile, 'utf8')), tool_version: '2.1.0' }));
  const input = JSON.parse(readFileSync(manifest, 'utf8')).cases[0];
  for (const [ruleExcludes, sizeSkip, outcome] of [
    [true, false, 'miss'], [false, false, 'coverage_incomplete'], [true, true, 'coverage_incomplete'],
  ]) {
    const rules = 'rules:\n  - id: fixture.review\n    languages: [python]\n    metadata: {cwe: [CWE-79]}\n# clean-miss\n'
      + (ruleExcludes ? '    paths: {exclude: ["**/*.py"]}\n' : '') + (sizeSkip ? '# size\n' : '');
    writeFileSync(baseline, rules);
    const scored = await scoreManifest(manifest, baseline, { ...opts, 'scanner-path-policy': 'true' });
    const row = scored.cases[0];
    assert.equal(row.outcome, outcome);
    assert.equal(row.file_coverage.old[0].reason, outcome === 'miss' ? 'scanner_path_policy'
      : sizeSkip ? 'exceeded_size_limit' : 'always_skipped');
    const retained = {};
    assert.equal(checkpointArtifactsIntact(workdir, row, retained), true);
    const replayed = replayCaseScore(realpathSync(workdir), input, row, retained, ruleFamilies(rules),
      scored.scope, scannerPathPolicy({ engine: 'semgrep', tool_version: '2.1.0' }, rules));
    assert.equal(replayed.outcome, outcome);
    assert.deepEqual(replayed.file_coverage, row.file_coverage);
  }
}));

test('OpenGrep 1.15 scoring and replay use explicit skips from the retained coverage report', () => feederFixture(async fixture => {
  const { root, workdir, manifest, profile, baseline, opts } = fixture;
  const scanner = join(root, 'scanner.mjs');
  const stub = readFileSync(scanner, 'utf8');
  const marker = 'const nativeErrors =';
  assert.ok(stub.includes(marker));
  writeFileSync(scanner, stub.replace(marker, [
    "if (process.argv.includes('--x-ls-long')) throw Error('Legacy scanner has no usable inventory');",
    "if (ruleText.includes('# typed-ignore')) skipped.push({ path: 'sample.py', reason: 'semgrepignore_patterns_match' });",
    "if (ruleText.includes('# conflicting-skip')) skipped.unshift({ path: 'sample.py', reason: 'exceeded_size_limit' });",
    marker,
  ].join('\n')));
  const legacy = { ...JSON.parse(readFileSync(profile, 'utf8')), tool_version: '1.15.0' };
  writeFileSync(profile, JSON.stringify(legacy));
  const input = JSON.parse(readFileSync(manifest, 'utf8')).cases[0];
  for (const [scenario, outcome] of [
    ['', 'miss'],
    ['# conflicting-skip', 'coverage_incomplete'],
    ['# candidate-parse', 'coverage_incomplete'],
  ]) {
    const rules = 'rules:\n  - id: fixture.review\n    languages: [python]\n    metadata: {cwe: [CWE-79]}\n# clean-miss\n# typed-ignore\n'
      + scenario + '\n';
    writeFileSync(baseline, rules);
    const scored = await scoreManifest(manifest, baseline, { ...opts, 'scanner-path-policy': 'true' });
    const row = scored.cases[0];
    assert.equal(scored.scanner_path_policy, 'opengrep-1.15.0-coverage-report-v1');
    assert.equal(row.outcome, outcome);
    assert.equal(row.file_coverage.old[0].policy, outcome === 'miss' ? 'engine_coverage_ignore' : undefined);
    assert.equal(row.captures.old.target_inventory, undefined);
    const retained = {};
    assert.equal(checkpointArtifactsIntact(workdir, row, retained), true);
    assert.ok(retained.old.native_report);
    const replayed = replayCaseScore(realpathSync(workdir), input, row, retained, ruleFamilies(rules),
      scored.scope, scannerPathPolicy(legacy, rules));
    assert.equal(replayed.outcome, outcome);
    assert.deepEqual(replayed.file_coverage, row.file_coverage);
  }
}));

test('score rejects invalid options before reading a manifest or invoking the engine', () => {
  const args = ['scripts/recall_harness.mjs', 'score', '--manifest', 'absent-fixture.json',
    '--rules', 'absent-rules.yml', '--out', 'unused-score.json'];
  for (const [extra, diagnostic] of [
    [['--workers', '2'], /Unknown score option --workers; use --jobs/],
    [['--jobs', ''], /Expected a value for --jobs/],
    [['--jobs', '2', '--jobs', '1'], /Expected a value for --jobs/],
    [['--jobs', '0'], /--jobs must be one positive integer/],
    [['--profile'], /Expected a value for --profile/],
    [['--scannable-follow-up-out', 'unused-score.json'], /separate output paths/],
    [['--scope', 'scannable', '--scannable-follow-up-out', 'second.json'], /requires an ecosystem score/],
    [['stray'], /Unexpected positional arguments/],
  ]) {
    const run = spawnSync(process.execPath, [...args, ...extra], { encoding: 'utf8' });
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, diagnostic);
    assert.doesNotMatch(run.stderr, /ENOENT/);
  }
});

test('all replay commands reject an invalid scanner path policy before loading inputs', () => {
  for (const command of ['score', 'evaluate', 'controls']) {
    for (const extra of [
      ['--scanner-path-policy', 'opengrep-2.1.0-target-inventory-v1'],
      ['--scanner-path-policy', 'true', '--scanner-path-policy', 'false'],
      ['--scanner-path-policy'],
    ]) {
      const args = ['scripts/recall_harness.mjs', command, '--manifest', 'absent-fixture.json',
        '--rules', 'absent-rules.yml', '--profile', 'absent-profile.json', '--out', 'unused-score.json'];
      const run = spawnSync(process.execPath, [...args, ...extra], { encoding: 'utf8' });
      assert.notEqual(run.status, 0);
      assert.match(run.stderr, /--scanner-path-policy/);
      assert.doesNotMatch(run.stderr, /ENOENT/);
    }
  }
});

test('scanner proof rejects omitted, extra, duplicate and skipped rules even with zero findings', () => {
  const ids = ['fixture.alpha', 'fixture.beta'];
  const inventory = { ids, sha256: caseDigest(ids) };
  const report = names => ({ runs: [{ tool: { driver: { rules: names.map(id => ({ id })) } }, results: [] }] });
  assert.equal(verifyPatternRuleInventory(report(['prefix.fixture.alpha', ids[1]]), inventory), inventory.sha256);
  assert.equal(verifyPatternRuleInventory(report([]), inventory, undefined, true), undefined);
  for (const set of [[], ids.slice(0, 1), [ids[0], ids[0]], [...ids, 'fixture.extra']]) {
    assert.throws(() => verifyPatternRuleInventory(report(set), inventory), /inventory differs/);
  }
  assert.throws(() => verifyPatternRuleInventory(report(ids), inventory, { skippedRules: 1 }), /skipped rules/);
});

test('a successful scanner exit with a dropped rule aborts scoring', () => feederFixture(async fixture => {
  const { baseline, manifest, opts } = fixture;
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# dropped-rule\n');
  await assert.rejects(scoreManifest(manifest, baseline, opts), /inventory differs/);
  for (const arg of ['--config=other.yml', '--exclude-rule=fixture.review', '--severity=ERROR']) {
    await assert.rejects(scoreManifest(manifest, baseline, { ...opts, 'extra-arg': arg }), /pinned rule selection/);
  }
}));

test('score and evaluation carry exact bytes and fixed-side diagnostics', () => feederFixture(async fixture => {
  const { root, workdir, manifest, profile, baseline, candidate, old, diff, opts } = fixture;
  const before = await scoreManifest(manifest, baseline, opts);
  assert.equal(before.summary.hunk_hits, 1);
  assert.deepEqual(before.pattern_rule_inventory.ids, ['fixture.review']);
  assert.equal(before.cases[0].scan_sides.fixed.rule_inventory_sha256, before.pattern_rule_inventory.sha256);
  assert.equal(before.summary.edited_lines.deleted_line_hits, 1);
  assert.equal(before.manifest_sha256, sha256(readFileSync(manifest)));
  assert.equal(before.profile_sha256, sha256(readFileSync(profile)));
  assert.equal(before.ruleset_sha256, sha256(readFileSync(baseline)));
  assert.equal(before.cases[0].source_packets.old[0].sha256, sha256(old));
  assert.equal(before.cases[0].diff_sha256, sha256(diff));
  assert.equal(before.cases[0].scan_sides.old.report_sha256,
    sha256(readFileSync(join(workdir, before.scan_directory, feederRow.ghsa, 'old.sarif'))));
  assert.equal(before.cases[0].scan_sides.old.coverage_report_sha256,
    sha256(readFileSync(join(workdir, before.scan_directory, feederRow.ghsa, 'old.sarif.coverage.json'))));
  assert.equal(before.cases[0].file_coverage.fixed[0].reason, 'engine_scan_paths');

  const expectedEngine = {
    executable: basename(process.execPath), executable_sha256: sha256(readFileSync(process.execPath)), version: process.version,
  };
  const scoreOutput = join(root, 'score.json');
  const scoreArgs = ['scripts/recall_harness.mjs', 'score', '--manifest', manifest,
    '--rules', baseline, '--workdir', workdir, '--opengrep', process.execPath, '--jobs', '1'];
  const score = spawnSync(process.execPath, [...scoreArgs, '--profile', profile, '--out', scoreOutput,
    '--extra-arg', '--timeout=15', '--extra-arg', '--jobs=1'], { encoding: 'utf8' });
  assert.equal(score.status, 0, score.stderr);
  const savedScore = JSON.parse(readFileSync(scoreOutput, 'utf8'));
  assert.deepEqual(savedScore.engine, expectedEngine);
  assert.equal(savedScore.case_workers, 1);
  assert.deepEqual(savedScore.engine_args, ['--timeout=15', '--jobs=1']);
  assert.ok(savedScore.argv.includes('--timeout=15') && savedScore.argv.includes('--jobs=1'));
  assert.deepEqual(savedScore.cases[0].source_packets, before.cases[0].source_packets);
  const invalidProfile = join(root, 'invalid-engine-profile.json');
  const rejectedOutput = join(root, 'rejected-score.json');
  writeFileSync(invalidProfile, JSON.stringify({ ...JSON.parse(readFileSync(profile, 'utf8')), tool_version: 'wrong-version' }));
  const rejected = spawnSync(process.execPath, [...scoreArgs, '--profile', invalidProfile, '--out', rejectedOutput], { encoding: 'utf8' });
  assert.notEqual(rejected.status, 0);
  assert.match(rejected.stderr, /engine version differs from profile/);
  assert.equal(existsSync(rejectedOutput), false);

  const output = join(root, 'evaluation.json');
  const engine = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--manifest', manifest,
    '--baseline', baseline, '--candidate', candidate, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--jobs', '1', '--out', output], { encoding: 'utf8' });
  assert.equal(engine.status, 2, engine.stderr);
  const evaluation = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(evaluation.engine, expectedEngine);
  assert.equal(evaluation.profile_sha256, sha256(readFileSync(profile)));
  assert.equal(evaluation.baseline_sha256, sha256(readFileSync(baseline)));
  assert.equal(evaluation.candidate_sha256, sha256(readFileSync(candidate)));
  const dev = evaluation.dev[0];
  const observed = dev.after_evidence.cases[0];
  assert.equal(evaluation.decision, 'REJECT');
  assert.deepEqual(evaluation.precision_evidence, { state: 'not_run', emitted: 0, adjudicated: 0, unreviewed: 0,
    population_bound: false, review_independence: 'unestablished' });
  assert.deepEqual(evaluation.new_errors, [feederRow.ghsa]);
  assert.deepEqual(evaluation.new_coverage_gaps, []);
  assert.deepEqual(dev.cases[0].matched_hunk_families, ['xss']);
  assert.deepEqual(dev.cases[0].before_edited_lines, { deleted_line_hit: true, added_line_residuals: [] });
  assert.equal(dev.cases[0].after_edited_lines, undefined);
  assert.equal(dev.after.edited_lines, undefined);
  assert.equal(dev.after.scored, 0);
  assert.equal(dev.after.outcomes.error, 1);
  assert.equal(observed.status, 'incomplete');
  assert.equal(observed.scan_sides.fixed.parse_errors, 1);
  assert.equal(observed.scan_sides.fixed.exit_code, 2);
  assert.equal(observed.file_coverage.fixed[0].sha256, before.cases[0].file_coverage.fixed[0].sha256);
  assert.equal(observed.scan_sides.fixed.report_sha256,
    sha256(readFileSync(join(workdir, dev.after_evidence.scan_directory, feederRow.ghsa, 'new.sarif'))));

  const drifted = structuredClone(before);
  drifted.cases[0].source_packets.old[0].sha256 = '0'.repeat(64);
  assert.match(gate({ dev: [{ before, after: drifted }], controls: [] }).failures[0], /source byte fingerprints differ/);
}));

test('review-alerts exports pinned old-side reports with distinct spans on one line', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline, old } = fixture;
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# hunk-spans\n# candidate-parse\n');
  const saved = join(root, 'score.json');
  const output = join(root, 'review-alerts.json');
  const script = 'scripts/recall_harness.mjs';
  const scored = spawnSync(process.execPath, [script, 'score', '--manifest', manifest,
    '--rules', baseline, '--profile', profile, '--opengrep', process.execPath, '--workdir', workdir, '--out', saved], { encoding: 'utf8' });
  assert.equal(scored.status, 0, scored.stderr);
  const raw = readFileSync(saved);
  assert.equal(JSON.parse(raw).cases[0].file_coverage.old[0].state, 'partial');
  const digest = sha256(raw);
  const run = (pin = digest) => spawnSync(process.execPath, [script, 'review-alerts', '--score', saved,
    '--score-sha256', pin, '--workdir', workdir, '--out', output], { encoding: 'utf8' });
  const exported = run();
  assert.equal(exported.status, 0, exported.stderr);
  assert.deepEqual(JSON.parse(exported.stdout), { alerts: 2, scored_cases: 1, omitted_cases: 0 });
  const records = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(records.map(({ span }) => span), [[1, 0, 4], [6, 0, 9]]);
  for (const alert of records) {
    assert.equal(alert.case, feederRow.ghsa);
    assert.equal(alert.path, 'sample.py');
    assert.equal(alert.rule, 'fixture.review');
    assert.equal(alert.source_sha256, sha256(old));
    assert.equal(alert.rules_sha256, sha256(readFileSync(baseline)));
    assert.equal(alert.on_fix_hunk, true);
  }

  rmSync(output);
  assert.match(run('0'.repeat(64)).stderr, /Review score digest mismatch/);
  const report = join(workdir, JSON.parse(raw).cases[0].captures.old.sarif.path);
  writeFileSync(report, ' ', { flag: 'a' });
  assert.match(run().stderr, /Review SARIF digest differs/);
  assert.equal(existsSync(output), false);
}));

test('replayCaseScore and fixed review recompute exact same-line residual spans from pinned packets, rules and diff', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline } = fixture;
  const scanner = join(root, 'scanner.mjs');
  const stub = readFileSync(scanner, 'utf8');
  assert.ok(stub.includes('const results = old &&'));
  writeFileSync(scanner, stub.replace('const results = old &&', "const results = (old || basename(process.cwd()) === 'new') &&")
    .replace('results.splice(0, 1, span(1, 4), span(6, 9));', `results.splice(0, 1, span(1, 4), span(6, 9));
      if (!old) {
        const offHunk = span(2, 5);
        offHunk.locations[0].physicalLocation.region.startLine = 2;
        results.push(offHunk);
      }`));
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# hunk-spans\n');
  const inputs = JSON.parse(readFileSync(manifest, 'utf8'));
  const prepared = join(workdir, 'cases-v4', caseDigest(inputs.cases));
  const preparedRecord = join(prepared, 'case.json');
  const record = JSON.parse(readFileSync(preparedRecord, 'utf8'));
  for (const [side, dir] of [['old', 'old'], ['fixed', 'new']]) {
    const source = join(prepared, dir, 'sample.py');
    writeFileSync(source, 'value = 1\n', { flag: 'a' });
    const bytes = readFileSync(source);
    record.source_packets[side][0] = { path: 'sample.py', bytes: bytes.length, sha256: sha256(bytes) };
  }
  writeFileSync(preparedRecord, JSON.stringify(record));
  const saved = join(root, 'score.json'), output = join(root, 'fixed-alerts.json');
  const script = 'scripts/recall_harness.mjs';
  const scored = spawnSync(process.execPath, [script, 'score', '--manifest', manifest, '--rules', baseline,
    '--profile', profile, '--opengrep', process.execPath, '--workdir', workdir, '--out', saved], { encoding: 'utf8' });
  assert.equal(scored.status, 0, scored.stderr);
  const pinned = readFileSync(saved), score = JSON.parse(pinned);
  const [row] = score.cases;
  const expected = [[1, 0, 4], [6, 0, 9]];
  assert.deepEqual(row.fix_side_residual_spans, expected);
  const retained = {};
  assert.equal(checkpointArtifactsIntact(workdir, row, retained), true);
  const recomputed = replayCaseScore(realpathSync(workdir), inputs.cases[0], row, retained,
    ruleFamilies(readFileSync(baseline, 'utf8')), score.scope);
  assert.deepEqual(recomputed.fix_side_residual_spans, expected);
  const replay = () => replayRegisteredCaptures(score, workdir, inputs, readFileSync(baseline, 'utf8'));
  assert.deepEqual(replay(), { verified_capture_cases: 1, replayed_case_scores: 1, invalid: [], unreproduced: [] });
  row.anchored_trace_matches = [{ rule: 'python.demo', anchor: { path: 'sample.py', line: 1, on_deleted_line: true },
    sink: { path: 'sample.py', line: 2 }, source_paths: ['sample.py'], fixed_sink_residual: false }];
  assert.deepEqual(replay().unreproduced, [row.ghsa]);
  delete row.anchored_trace_matches;
  const oldCoverage = row.file_coverage.old[0].state;
  row.file_coverage.old[0].state = 'unreported';
  assert.deepEqual(replay().unreproduced, [row.ghsa]);
  row.file_coverage.old[0].state = oldCoverage;
  const run = (rules = baseline, destination = output, ...extra) => spawnSync(process.execPath, [script, 'review-alerts', '--score', saved,
    '--score-sha256', sha256(readFileSync(saved)), '--workdir', workdir, '--out', destination,
    '--side', 'fixed', '--rules', rules, ...extra], { encoding: 'utf8' });
  const exported = run();
  assert.equal(exported.status, 0, exported.stderr);
  assert.deepEqual(JSON.parse(exported.stdout), { alerts: 2, scored_cases: 1, omitted_cases: 0 });
  const records = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(records.map(alert => alert.span), expected);
  assert.ok(records.every(alert => alert.side === 'fixed' && alert.on_fix_hunk
    && alert.source_sha256 === row.source_packets.fixed[0].sha256));
  const expanded = run(baseline, output, '--include-off-hunk', 'true');
  assert.equal(expanded.status, 0, expanded.stderr);
  const all = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(all.slice(0, 2), records);
  assert.equal(all.length, 3);
  assert.deepEqual(all[2], { ...records[0], line: 2, span: [2, 0, 5], on_fix_hunk: false });
  rmSync(output);
  const pinnedRules = readFileSync(baseline);
  const rulesAlias = join(root, 'rules-alias.yml');
  linkSync(baseline, rulesAlias);
  for (const destination of [baseline, rulesAlias]) {
    const guarded = run(baseline, destination);
    assert.notEqual(guarded.status, 0, guarded.stderr);
    assert.match(guarded.stderr, /output is the ruleset/);
    assert.deepEqual(readFileSync(baseline), pinnedRules);
  }

  row.fix_side_residual_spans[1] = [7, 0, 9];
  assert.deepEqual(replay().unreproduced, [row.ghsa]);
  writeFileSync(saved, JSON.stringify(score));
  assert.match(run().stderr, /positions or spans differ/);
  assert.match(run(baseline, output, '--include-off-hunk', 'true').stderr, /positions or spans differ/);
  writeFileSync(saved, pinned);
  const wrong = join(root, 'wrong.yml');
  writeFileSync(wrong, '# different rules\n');
  assert.match(run(wrong).stderr, /Review rules digest differs/);
  row.fix_side_residual_spans[1] = expected[1];
  const diff = join(workdir, row.captures.fixed.source_root, '..', 'diff.patch');
  writeFileSync(diff, ' ', { flag: 'a' });
  assert.deepEqual(replay().unreproduced, [row.ghsa]);
  assert.match(run().stderr, /Review diff digest differs/);
  assert.equal(existsSync(output), false);
}));

test('evaluation refuses a missing or mismatched engine and ruleset drift without writing a new receipt', () =>
  feederFixture(({ root, workdir, manifest, baseline, candidate, profile }) => {
    const output = join(root, 'unqualified.json');
    const evaluate = (opengrep, ...extra) => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--manifest', manifest,
      '--baseline', baseline, '--candidate', candidate, '--profile', profile, '--workdir', workdir,
      '--opengrep', opengrep, '--jobs', '1', '--out', output, ...extra], { encoding: 'utf8' });
    const missingLabels = evaluate(process.execPath, '--dir', root, '--labels', join(root, 'missing-labels.json'));
    assert.notEqual(missingLabels.status, 0);
    assert.match(missingLabels.stderr, /ENOENT.*missing-labels/);
    const missing = evaluate(join(root, 'unavailable-engine'));
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /engine executable could not be resolved/);
    const pinned = JSON.parse(readFileSync(profile, 'utf8'));
    pinned.version_argv = ['scanner', '--version'];
    writeFileSync(profile, JSON.stringify({ ...pinned, tool_version: 'unavailable-version' }));
    const mismatch = evaluate(process.execPath);
    assert.notEqual(mismatch.status, 0);
    assert.match(mismatch.stderr, /engine version differs from profile/);
    writeFileSync(profile, JSON.stringify({ ...pinned, tool_version: process.version }));
    writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# rules-drift\n');
    const drift = evaluate(process.execPath);
    assert.notEqual(drift.status, 0);
    assert.match(drift.stderr, /Scan ruleset byte fingerprint differs/);
    assert.equal(existsSync(output), false);
  }));

test('an empty successful scanner result needs old-side coverage to count as a miss', () => feederFixture(async fixture => {
  const { root, workdir, manifest, profile, baseline, candidate, opts } = fixture;
  const before = await scoreManifest(manifest, baseline, opts);
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# missing-coverage\n');
  const after = await scoreManifest(manifest, candidate, opts);
  assert.equal(after.cases[0].outcome, 'coverage_incomplete');
  assert.equal(after.cases[0].status, 'incomplete');
  assert.equal(after.summary.outcomes.miss, 0);
  assert.equal(after.summary.hunk_hits_over_registered_cases.cases, 1);
  const verdict = gate({ dev: [{ before, after }], controls: [] });
  assert.deepEqual(verdict.new_coverage_gaps, [feederRow.ghsa]);
  assert.deepEqual(verdict.lost_baseline_hits, [feederRow.ghsa]);
  assert.equal(verdict.decision, 'REJECT');

  const checkpoint = join(root, 'checkpoint.json');
  writeFileSync(checkpoint, JSON.stringify({ schema: 'factory.recall-evaluation.v1', engine: { executable_sha256: sha256(readFileSync(process.execPath)) }, gained: [feederRow.ghsa], dev: [{
    manifest_cases_sha256: before.manifest_cases_sha256, after_evidence: { cases: before.cases },
    cases: [{ ghsa: feederRow.ghsa, before: 'miss', after: 'hit' }],
  }] }));
  const output = join(root, 'checkpoint-evaluation.json');
  const evaluation = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--manifest', manifest,
    '--baseline', candidate, '--candidate', candidate, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--jobs', '1', '--out', output, '--retain-gains-from', checkpoint], { encoding: 'utf8' });
  assert.equal(evaluation.status, 2, evaluation.stderr);
  const replay = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(replay.lost_baseline_hits, []);
  assert.deepEqual(replay.gain_retention, { checkpoint_sha256: sha256(readFileSync(checkpoint)),
    required: 1, retained: 0, lost: [feederRow.ghsa] });
  assert.match(replay.failures[0], /lost 1 checkpoint hit/);
}));

test('evaluation retries both control arms once with a bounded timeout and one scanner worker', () =>
  feederFixture(({ root, workdir, manifest, profile, baseline, candidate }) => {
    const control = join(root, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'sample.py'), '# benign input\n');
    const rules = readFileSync(baseline, 'utf8');
    const output = join(root, 'paired-control.json');
    const evaluate = (...extra) => {
      const run = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--manifest', manifest,
        '--baseline', baseline, '--candidate', candidate, '--profile', profile, '--workdir', workdir,
        '--opengrep', process.execPath, '--jobs', '1', '--dir', control, '--out', output, ...extra],
      { encoding: 'utf8' });
      return { status: run.status, result: JSON.parse(readFileSync(output, 'utf8')) };
    };
    writeFileSync(candidate, rules + '# control-timeout\n');
    const recovered = evaluate();
    assert.equal(recovered.status, 0);
    assert.equal(recovered.result.decision, 'ACCEPT');
    const [delta] = recovered.result.controls;
    assert.equal(delta.initial_scan_sides.after.timeouts, 1);
    assert.equal(delta.initial_scan_sides.before.timeouts, 0);
    assert.deepEqual(delta.retry_extra_args, ['--timeout=15', '--jobs=1']);
    assert.equal(delta.scan_sides.before.timeouts, 0);
    assert.equal(delta.scan_sides.after.timeouts, 0);
    assert.ok(delta.scan_sides.after.duration_ms >= 0);
    const explicit = evaluate('--extra-arg', '--timeout=5');
    assert.equal(explicit.status, 2);
    assert.deepEqual(explicit.result.controls[0].retry_extra_args, ['--jobs=1']);
    const explicitWorkers = evaluate('--extra-arg', '--jobs=3');
    assert.equal(explicitWorkers.status, 2);
    assert.deepEqual(explicitWorkers.result.controls[0].retry_extra_args, ['--timeout=15']);
    writeFileSync(join(control, 'partial.py'), '# benign parser fixture\n');
    const mixed = evaluate();
    assert.equal(mixed.status, 2);
    const [mixedDelta] = mixed.result.controls;
    assert.equal(mixedDelta.initial_scan_sides?.after.timeouts, 1);
    assert.equal(mixedDelta.scan_sides.after.timeouts, 0);
    assert.equal(mixedDelta.scan_sides.before.other, 0);
    assert.deepEqual(mixedDelta.coverage_gap_delta.shared, [{ path: 'partial.py', reason: 'parse' }]);
    writeFileSync(candidate, rules + '# incomplete\n# control-timeout\n');
    const fatal = evaluate();
    assert.equal(fatal.status, 2);
    assert.equal(fatal.result.controls[0].initial_scan_sides, undefined);
    assert.equal(fatal.result.controls[0].scan_sides.after.failed_exit, true);
    assert.equal(fatal.result.controls[0].scan_sides.after.timeouts, 1);
    writeFileSync(baseline, rules + '# persistent-timeout\n');
    writeFileSync(candidate, rules + '# persistent-timeout\n');
    const persistent = evaluate();
    assert.equal(persistent.status, 2);
    assert.equal(persistent.result.decision, 'REJECT');
    assert.equal(persistent.result.controls[0].scan_sides.before.timeouts, 1);
    assert.equal(persistent.result.controls[0].scan_sides.after.timeouts, 1);
  }));

test('an explicit first-pass timeout covers both control arms and leaves development scans unchanged', () =>
  feederFixture(({ root, workdir, manifest, profile, baseline, candidate }) => {
    const control = join(root, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'sample.py'), '# benign input\n');
    const rules = readFileSync(baseline, 'utf8') + '# control-first-pass\n';
    writeFileSync(baseline, rules);
    writeFileSync(candidate, rules);
    const output = join(root, 'bounded-control.json');
    const run = (command, args, ...extra) => spawnSync(process.execPath, [
      'scripts/recall_harness.mjs', command, ...args, '--profile', profile, '--workdir', workdir,
      '--opengrep', process.execPath, '--dir', control, '--out', output, ...extra,
    ], { encoding: 'utf8' });
    const evaluation = ['--manifest', manifest, '--baseline', baseline, '--candidate', candidate];
    const result = run('evaluate', evaluation, '--control-timeout', '15');
    assert.equal(result.status, 0, result.stderr);
    const receipt = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(receipt.control_timeout_seconds, 15);
    assert.equal(receipt.dev[0].after.hunk_hits, 1);
    assert.deepEqual(receipt.extra_args, []);
    assert.equal(receipt.controls[0].initial_scan_sides, undefined);
    for (const side of Object.values(receipt.controls[0].scan_sides)) {
      assert.equal(side.timeouts, 0);
      assert.equal(side.control_coverage.complete, true);
    }
    const standalone = run('controls', ['--rules', baseline, '--rules', candidate], '--control-timeout', '15');
    assert.equal(standalone.status, 0, standalone.stderr);
    const controlReceipt = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(controlReceipt.control_timeout_seconds, 15);
    assert.equal(controlReceipt.deltas[0].initial_scan_sides, undefined);
    writeFileSync(baseline, readFileSync(baseline, 'utf8').replace('# control-first-pass', ''));
    writeFileSync(candidate, readFileSync(baseline, 'utf8'));
    const longer = run('evaluate', evaluation, '--control-timeout', '60');
    assert.equal(longer.status, 0, longer.stderr);
    const longerReceipt = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(longerReceipt.control_timeout_seconds, 60);
    assert.deepEqual(longerReceipt.extra_args, []);
    assert.equal(longerReceipt.dev[0].after.hunk_hits, 1);
    rmSync(output);
    for (const extra of [
      ['--control-timeout', '1800'],
      ['--control-timeout', '15', '--candidate-extra-arg', '--timeout=5'],
      ['--control-timeout', '15', '--control-timeout', '5'],
    ]) {
      const invalid = run('evaluate', evaluation, ...extra);
      assert.equal(invalid.status, 1);
      assert.match(invalid.stderr, /--control-timeout/);
      assert.equal(existsSync(output), false);
    }
  }));

test('parallel control arms share a bounded worker setting and complete the same source scope', () =>
  feederFixture(({ root, workdir, profile, baseline, candidate }) => {
    const control = join(root, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'sample.py'), '# benign input\n');
    const rules = readFileSync(baseline, 'utf8') + '# require-parallel-controls\n';
    writeFileSync(baseline, rules);
    writeFileSync(candidate, rules);
    const output = join(root, 'parallel-controls.json');
    const run = (workers, ...extra) => spawnSync(process.execPath, [
      'scripts/recall_harness.mjs', 'controls', '--rules', baseline, '--rules', candidate,
      '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath, '--dir', control,
      '--out', output, '--parallel-controls', workers, ...extra,
    ], { encoding: 'utf8', timeout: 20000 });
    const result = run('1');
    assert.equal(result.status, 0, result.stderr);
    const receipt = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(receipt.control_parallel_workers_per_arm, 1);
    assert.equal(receipt.deltas[0].initial_scan_sides, undefined);
    for (const side of Object.values(receipt.deltas[0].scan_sides)) {
      assert.equal(side.control_coverage.complete, true);
      assert.equal(side.control_coverage.reported, 1);
    }
    rmSync(output);
    for (const [workers, ...extra] of [
      ['1', '--candidate-extra-arg', '--jobs=1'],
      ['0'],
      [String(Number.MAX_SAFE_INTEGER)],
      ['1', '--parallel-controls', '1'],
    ]) {
      const invalid = run(workers, ...extra);
      assert.equal(invalid.status, 1);
      assert.match(invalid.stderr, /--parallel-controls/);
      assert.equal(existsSync(output), false);
    }
  }));

test('evaluation rejects overlapping manifests before resolving the scanner', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline, candidate } = fixture;
  const overlap = join(root, 'another-cohort.json');
  const output = join(root, 'overlap-evaluation.json');
  writeFileSync(overlap, readFileSync(manifest));
  const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate',
    '--manifest', manifest, '--manifest', overlap, '--baseline', baseline, '--candidate', candidate,
    '--profile', profile, '--workdir', workdir, '--opengrep', join(root, 'missing-scanner'), '--out', output],
  { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Duplicate advisory ID across paired recall cohorts/);
  assert.equal(existsSync(output), false);
  assert.equal(readdirSync(workdir).some(path => path.startsWith('scan-')), false);
}));

test('evaluation refuses a manifest changed during the paired scan', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline, candidate } = fixture;
  const output = join(root, 'drifted-evaluation.json');
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# manifest-drift\n');
  const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate',
    '--manifest', manifest, '--baseline', baseline, '--candidate', candidate,
    '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath, '--out', output],
  { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Evaluation manifest bytes changed during scoring/);
  assert.equal(existsSync(output), false);
}));

test('standalone score refuses to publish after manifest drift', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline } = fixture;
  const output = join(root, 'drifted-score.json');
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# manifest-drift\n');
  const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'score',
    '--manifest', manifest, '--rules', baseline, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--out', output], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Score manifest bytes changed during scoring/);
  assert.equal(existsSync(output), false);
}));

test('same-size source rewrites and changed diff or inventory bytes cannot yield a measured case', () => feederFixture(async fixture => {
  const { source, manifest, baseline, diffPath, inventoryPath, opts, old, diff } = fixture;
  const rewritten = Buffer.from('print("bEfore")\r\n');
  assert.equal(rewritten.length, old.length);
  assert.notDeepEqual(rewritten, old);
  writeFileSync(source, rewritten);
  const sourceDrift = await scoreManifest(manifest, baseline, opts);
  assert.equal(sourceDrift.summary.scored, 0);
  assert.match(sourceDrift.cases[0].scan_sides.old.detail, /source byte fingerprints differ/);
  assert.equal(sourceDrift.cases[0].file_coverage.old[0].state, 'not_submitted');
  writeFileSync(source, old);
  writeFileSync(diffPath, 'changed\n');
  const diffDrift = await scoreManifest(manifest, baseline, opts);
  assert.equal(diffDrift.summary.scored, 0);
  assert.match(diffDrift.cases[0].detail, /diff byte fingerprint differs/);
  writeFileSync(diffPath, diff);
  writeFileSync(inventoryPath, 'changed\n');
  const inventoryDrift = await scoreManifest(manifest, baseline, opts);
  assert.equal(inventoryDrift.summary.scored, 0);
  assert.match(inventoryDrift.cases[0].detail, /inventory fingerprint differs/);
}));

test('paired controls bind source bytes and stop when input changes or leaves the tree', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline, candidate } = fixture;
  const control = join(root, 'control'), output = join(root, 'controls.json');
  mkdirSync(join(control, '.git'), { recursive: true });
  writeFileSync(join(control, '.git', 'HEAD'), 'ignored checkout metadata\n');
  const original = Buffer.from('# benign café input\r\n');
  writeFileSync(join(control, 'sample.py'), original);
  const stableRules = readFileSync(baseline, 'utf8');
  writeFileSync(candidate, stableRules);

  const controls = () => {
    const run = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls', '--rules', baseline,
      '--rules', candidate, '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath,
      '--dir', control, '--out', output], { encoding: 'utf8', timeout: 20000 });
    assert.ok(existsSync(output), run.stderr);
    return { status: run.status, result: JSON.parse(readFileSync(output, 'utf8')).deltas[0] };
  };
  const stable = controls();
  assert.equal(stable.status, 0);
  const sourceTree = { sha256: caseDigest([{ path: 'sample.py', sha256: sha256(original) }]), entries: 1 };
  assert.deepEqual(stable.result.source_tree, sourceTree);
  assert.deepEqual(stable.result.scan_sides.after.control_coverage, {
    complete: true, expected: 1, reported: 1, gaps: [],
  });

  for (const path of ['skipped.py', 'partial.py', 'unreported.py']) {
    writeFileSync(join(control, path), '# owned coverage test');
  }
  const incomplete = controls();
  assert.equal(incomplete.status, 2);
  for (const side of ['before', 'after']) {
    assert.deepEqual(incomplete.result.scan_sides[side].control_coverage, {
      complete: false, expected: 4, reported: 1, gaps: [
        { path: 'partial.py', reason: 'parse' },
        { path: 'skipped.py', reason: 'exceeded_size_limit' },
        { path: 'unreported.py', reason: 'absent_from_engine_paths' },
      ],
    });
  }
  for (const path of ['skipped.py', 'partial.py', 'unreported.py']) rmSync(join(control, path));

  writeFileSync(baseline, stableRules + '# control-source-drift\n');
  const drift = controls();
  assert.equal(drift.status, 2);
  assert.deepEqual(drift.result.source_tree, sourceTree);
  assert.match(drift.result.scan_sides.before.source_error, /source byte fingerprints differ/);
  assert.equal(drift.result.scan_sides.after, null);
  assert.equal(drift.result.initial_scan_sides, undefined);

  writeFileSync(baseline, stableRules);
  writeFileSync(candidate, stableRules + '# control-missing-path\n');
  const missing = controls();
  assert.equal(missing.status, 2);
  assert.match(missing.result.scan_sides.after.detail, /finding path is absent/);

  writeFileSync(candidate, stableRules);
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  mkdirSync(join(control, 'target'));
  symlinkSync(join(control, 'target'), join(control, 'inside'), linkType);
  const linked = controls();
  assert.equal(linked.status, 0);
  assert.deepEqual(linked.result.source_tree, { sha256: caseDigest([
    { path: 'inside', link_target: 'target' },
    { path: 'sample.py', sha256: sha256(readFileSync(join(control, 'sample.py'))) },
  ]), entries: 2 });

  symlinkSync(join(control, 'not-built'), join(control, 'generated'), linkType);
  const dangling = controls();
  assert.equal(dangling.status, 0, dangling.result.error);
  assert.deepEqual(dangling.result.source_tree, { sha256: caseDigest([
    { path: 'generated', link_target: 'not-built', link_state: 'dangling' },
    { path: 'inside', link_target: 'target' },
    { path: 'sample.py', sha256: sha256(readFileSync(join(control, 'sample.py'))) },
  ]), entries: 3 });

  const missingSource = join(control, 'missing.py');
  symlinkSync(join(control, 'not-built'), missingSource, linkType);
  const eligible = controls();
  assert.equal(eligible.status, 2);
  assert.match(eligible.result.error, /dangling control link occupies an eligible source path/i);
  rmSync(missingSource);

  const outside = join(root, 'outside');
  mkdirSync(outside);
  symlinkSync(outside, join(control, 'outside'), linkType);
  const escaped = controls();
  assert.equal(escaped.status, 2);
  assert.match(escaped.result.error, /link leaves the source tree/);
  rmSync(join(control, 'outside'));
  symlinkSync(join(outside, 'missing'), join(control, 'broken-external'), linkType);
  const escapedDangling = controls();
  assert.equal(escapedDangling.status, 2);
  assert.match(escapedDangling.result.error, /link leaves the source tree/);
}));

test('reviewed control gate requires a complete, source-bound population', () => feederFixture(fixture => {
  const { root, workdir, profile, manifest, baseline, candidate } = fixture;
  const control = join(root, 'control'), output = join(root, 'reviewed.json'), labels = join(root, 'labels.json');
  mkdirSync(control);
  writeFileSync(join(control, 'sample.py'), '# owned review control');
  const stableRules = readFileSync(baseline, 'utf8') + '# reviewed-control\n';
  for (const rule of [baseline, candidate]) writeFileSync(rule, stableRules);
  const invoke = (command, ...args) => spawnSync(process.execPath,
    ['scripts/recall_harness.mjs', command, ...args], { encoding: 'utf8', timeout: 20000 });
  const evaluate = (...args) => {
    const run = invoke('evaluate', '--manifest', manifest, '--baseline', baseline, '--candidate', candidate,
      '--profile', profile, '--opengrep', process.execPath, '--workdir', workdir, '--jobs', '1',
      '--dir', control, '--out', output, '--require-reviewed-controls', 'true', ...args);
    assert.equal(run.stderr, '');
    return [run.status, JSON.parse(readFileSync(output, 'utf8'))];
  };
  const [initial, pending] = evaluate();
  assert.equal(initial, 2);
  assert.equal(pending.precision_evidence.state, 'unreviewed', JSON.stringify(pending.controls[0]));
  assert.equal(pending.controls[0].added.length, 0);
  assert.equal(pending.controls[0].emitted.length, 1);
  assert.equal(pending.controls[0].emitted[0].snippet, undefined);
  assert.equal(invoke('observe', '--controls', output, '--labels', labels).status, 0);
  const sheet = JSON.parse(readFileSync(labels, 'utf8'));
  assert.equal(sheet.control_population_sha256, pending.control_population_sha256);
  assert.equal(sheet.labels.length, 1);
  sheet.labels[0].verdict = 'TP';
  writeFileSync(labels, JSON.stringify(sheet));
  const [qualified, accepted] = evaluate('--labels', labels);
  assert.equal(qualified, 0);
  assert.equal(accepted.precision_evidence.adjudicated, 1);
  assert.equal(accepted.precision_evidence.review_independence, 'unestablished');

  writeFileSync(join(control, 'sample.py'), '# revised owned review control');
  const [stale, rejected] = evaluate('--labels', labels);
  assert.equal(stale, 2);
  assert.equal(rejected.precision_evidence.population_bound, false);
  assert.equal(invoke('observe', '--controls', output, '--labels', labels).status, 0);
  const refreshed = JSON.parse(readFileSync(labels, 'utf8'));
  assert.equal(refreshed.labels.length, 1);
  assert.equal(refreshed.labels[0].verdict, null);
  assert.equal(refreshed.archived_labels[sheet.control_population_sha256][0].verdict, 'TP');
}));

test('a successful serial retry keeps the original timed-out report fingerprint', () => feederFixture(async fixture => {
  const { workdir, manifest, baseline, opts } = fixture;
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# retry\n');
  const result = await scoreManifest(manifest, baseline, opts);
  const row = result.cases[0];
  const root = join(workdir, result.scan_directory);
  assert.equal(row.outcome, 'hit');
  assert.equal(row.retried_serially, true);
  assert.equal(row.initial_scan_sides.old.timeouts, 1);
  assert.equal(row.scan_sides.old.timeouts, 0);
  assert.equal(row.initial_scan_sides.old.report_sha256, sha256(readFileSync(join(root, feederRow.ghsa, 'old.sarif'))));
  assert.equal(row.scan_sides.old.report_sha256, sha256(readFileSync(join(root, 'serial', feederRow.ghsa, 'old.sarif'))));
  assert.notEqual(row.initial_captures.old.sarif.path, row.captures.old.sarif.path);
  assert.equal(row.initial_captures.old.source_root, row.captures.old.source_root);
  for (const capture of [row.initial_captures.old, row.captures.old, row.captures.fixed]) {
    assert.equal(existsSync(join(workdir, capture.source_root)), true);
    for (const report of [capture.sarif, capture.native_report]) {
      assert.doesNotMatch(report.path, /\\/);
      assert.equal(sha256(readFileSync(join(workdir, report.path))), report.sha256);
    }
  }
}));

test('native-only timeouts veto hits and trigger serial retry despite a zero scanner exit', () => feederFixture(async fixture => {
  const { manifest, baseline, candidate, opts } = fixture;
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# native-timeout-only\n');
  const result = await scoreManifest(manifest, candidate, opts);
  const row = result.cases[0];
  assert.equal(row.scan_sides.old.exit_code, 0);
  assert.equal(row.scan_sides.old.timeouts, 1);
  assert.equal(row.file_coverage.old[0].state, 'partial');
  assert.equal(row.file_coverage.old[0].reason, 'engine_timeout');
  assert.equal(row.retried_serially, true);
  assert.equal(row.outcome, 'timeout');
  assert.equal(result.summary.hunk_hits, 0);
}));

test('a fixed parser probe classifies only reproduced engine limits', () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline, candidate } = fixture;
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# candidate-parse\n');
  const output = join(root, 'probe-evaluation.json');
  for (const [mode, state] of [['parsed', 'parsed'], ['partial', 'parse_limited'],
    ['fatal', 'syntax_error'], ['io', 'unresolved'], ['wrong-file', 'unresolved']]) {
    const reproduced = state === 'parse_limited';
    const run = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--baseline', baseline,
      '--candidate', candidate, '--manifest', manifest, '--profile', profile, '--workdir', workdir,
      '--opengrep', process.execPath, '--out', output, '--probe-coverage', 'true'],
    { encoding: 'utf8', timeout: 20000, env: { ...process.env, FIXTURE_PARSER_LIMIT: mode } });
    assert.ok(existsSync(output), run.stderr);
    const verdict = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(verdict.decision, reproduced ? 'ACCEPT' : 'REJECT');
    assert.deepEqual(verdict.new_coverage_gaps, reproduced ? [] : [feederRow.ghsa]);
    const evidence = verdict.dev[0].after_evidence.cases[0];
    assert.deepEqual(evidence.parser_probe.old.confirmed_limits, reproduced ? ['sample.py'] : []);
    assert.equal(evidence.file_coverage.old[0].state, 'partial');
    const observation = evidence.parser_probe.old.observations[0];
    assert.equal(observation.state, state, mode);
    assert.equal(observation.sha256, evidence.source_packets.old[0].sha256);
  }
}));

test('evaluate preserves a raw lost hit with two pinned all-FP spans on the same line', () => feederFixture(async fixture => {
  const { root, workdir, manifest, profile, baseline, candidate, opts } = fixture;
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# hunk-spans\n');
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# clean-miss\n');
  const before = await scoreManifest(manifest, baseline, opts);
  const prior = before.cases[0], expected = prior.ghsa;
  assert.deepEqual(prior.hunk_spans, [[1, 0, 4], [6, 0, 9]]);
  const score = { schema: 'factory.recall-evaluation.v1', candidate_sha256: before.ruleset_sha256,
    engine: { executable_sha256: sha256(readFileSync(process.execPath)) }, gained: [expected],
    dev: [{ manifest_cases_sha256: before.manifest_cases_sha256, after_evidence: before,
      cases: [{ ghsa: expected, before: 'miss', after: 'hit',
        hunk_findings: prior.hunk_findings, hunk_spans: prior.hunk_spans }] }] };
  const adjudication = { schema: 'factory.adjudicated-precision.v1', cohort: 'owned (spent)',
    candidate: `owned (ruleset ${before.ruleset_sha256.slice(0, 8)})`,
    rows: prior.hunk_findings.map(([rule, file, line], index) => ({ item: `owned-${index}`,
      repository_case: `example/label-demo ${expected}`, rule, file, line, on_fix_hunk: true, final: 'FP',
      span: prior.hunk_spans[index], source_sha256: prior.source_packets.old[0].sha256 })) };
  const save = (name, value) => {
    const bytes = JSON.stringify(value);
    writeFileSync(join(root, name), bytes);
    return { path: name, sha256: sha256(bytes) };
  };
  const scoreRef = save('score.json', score);
  const plan = save('loss-plan.json', { schema: 'factory.recall-adjudicated-losses.v1', score: scoreRef,
    adjudication: save('adjudication.json', adjudication), manifest_cases_sha256: before.manifest_cases_sha256 });
  const output = join(root, 'adjudicated-evaluation.json');
  const run = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--baseline', baseline,
    '--candidate', candidate, '--manifest', manifest, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--out', output, '--adjudicated-losses', join(root, plan.path),
    '--retain-gains-from', join(root, scoreRef.path)], { encoding: 'utf8', timeout: 20000 });
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(report.raw_lost_baseline_hits, [expected]);
  assert.deepEqual(report.lost_fp_only, [expected]);
  assert.deepEqual(report.lost_baseline_hits, []);
  assert.deepEqual(report.dev[0].cases[0].baseline_hunk_findings, prior.hunk_findings);
  assert.deepEqual(report.dev[0].cases[0].baseline_hunk_spans, prior.hunk_spans);
  assert.deepEqual(report.gain_retention.lost_fp_only, [expected]);
  assert.equal(report.gain_retention.retained, 0);
  const retentionRules = join(root, 'retention.yml');
  writeFileSync(retentionRules, readFileSync(baseline, 'utf8') + '# distinct checkpoint rules\n');
  const retentionScore = await scoreManifest(manifest, retentionRules, opts);
  assert.notEqual(retentionScore.ruleset_sha256, before.ruleset_sha256);
  assert.deepEqual(retentionScore.cases[0].hunk_spans, prior.hunk_spans);
  const checkpoint = save('retention-score.json', {
    ...score, candidate_sha256: retentionScore.ruleset_sha256,
    dev: [{ ...score.dev[0], after_evidence: retentionScore }],
  });
  const gainAdjudication = { ...adjudication, candidate: `owned (ruleset ${retentionScore.ruleset_sha256.slice(0, 8)})` };
  const gainPlan = name => save(`gain-plan-${name}.json`, {
    schema: 'factory.recall-adjudicated-losses.v1', score: checkpoint,
    adjudication: save(`gain-adjudication-${name}.json`, gainAdjudication),
    manifest_cases_sha256: retentionScore.manifest_cases_sha256,
  });
  const args = ['scripts/recall_harness.mjs', 'evaluate', '--baseline', baseline,
    '--candidate', candidate, '--manifest', manifest, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--out', output, '--adjudicated-losses', join(root, plan.path),
    '--retain-gains-from', join(root, checkpoint.path)];
  const evaluate = (selected) => spawnSync(process.execPath,
    [...args, '--gain-adjudicated-losses', join(root, selected.path)], { encoding: 'utf8', timeout: 20000 });

  const mismatch = evaluate(plan);
  assert.notEqual(mismatch.status, 0);
  assert.match(mismatch.stderr, /exact retention checkpoint/);
  const independent = evaluate(gainPlan('exact'));
  assert.equal(independent.status, 0, independent.stderr);
  const separate = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(separate.max_control_increase, 0);
  assert.deepEqual(separate.lost_fp_only, [expected]);
  assert.deepEqual(separate.gain_retention.lost_fp_only, [expected]);
  assert.equal(separate.adjudicated_loss_basis.score_sha256, scoreRef.sha256);
  assert.equal(separate.gain_retention.adjudicated_loss_basis.score_sha256, checkpoint.sha256);
  assert.equal(separate.gain_retention.adjudicated_loss_basis.exact_spans_and_source, true);
  gainAdjudication.rows = adjudication.rows.map(({ source_sha256, ...row }) => row);
  const unbound = evaluate(gainPlan('unpinned'));
  assert.equal(unbound.status, 2, unbound.stderr);
  const blocked = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(blocked.lost_fp_only, [expected]);
  assert.deepEqual(blocked.gain_retention.lost, [expected]);
  const invalidLimit = spawnSync(process.execPath, [...args, '--max-control-increase', 'NaN'],
    { encoding: 'utf8', timeout: 20000 });
  assert.notEqual(invalidLimit.status, 0);
  assert.match(invalidLimit.stderr, /one safe integer/);
}, { ...feederRow, ghsa: 'GHSA-2345-6789-cfgh' }));

test('declared control directories are excluded and unrelated missing paths remain coverage gaps', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline } = fixture;
  const control = join(root, 'control'), output = join(root, 'controls.json');
  const run = () => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls', '--rules', baseline,
    '--rules', baseline, '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath,
    '--dir', control, '--out', output, '--control-exclude', 'test', '--control-exclude', 'build',
    '--control-exclude', 'fixture.py'],
  { encoding: 'utf8', timeout: 20000 });
  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# assert-directory-excludes\n');
  for (const dir of ['build', 'test']) {
    mkdirSync(join(control, dir), { recursive: true });
    writeFileSync(join(control, dir, 'sample.py'), '# owned excluded control');
  }
  writeFileSync(join(control, 'sample.py'), '# owned in-scope control');
  writeFileSync(join(control, 'fixture.py'), '# a file of the same name is still eligible');
  const success = run();
  assert.equal(success.status, 0, success.stderr);
  const receipt = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(receipt.control_excluded_directories, ['build', 'fixture.py', 'test']);
  for (const side of Object.values(receipt.deltas[0].scan_sides)) {
    assert.equal(side.control_coverage.expected, 2);
    assert.deepEqual(side.control_coverage.excluded.map(item => item.path), ['build/sample.py', 'test/sample.py']);
  }
  writeFileSync(join(control, 'unreported.py'), '# missing coverage outside exclusions');
  assert.equal(run().status, 2);
  const failed = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(failed.deltas[0].scan_sides.after.control_coverage.gaps, [
    { path: 'unreported.py', reason: 'absent_from_engine_paths' },
  ]);
}));

test('registered control options preserve per-repo scope and retry and fail closed on drift', () => feederFixture(fixture => {
  const { root, workdir, profile, manifest, baseline, candidate } = fixture;
  const inventoryProfile = JSON.parse(readFileSync(profile, 'utf8'));
  inventoryProfile.commands[0].argv.splice(-1, 0, '--x-ignore-semgrepignore-files');
  writeFileSync(profile, JSON.stringify(inventoryProfile));
  const control = join(root, 'control'), unaffected = join(root, 'unaffected');
  const out = join(root, 'planned.json'), plan = join(root, 'control-plan.json');
  const names = ['omitted.py', 'sample.py', 'unreported.py'];
  const body = 'print("benign")\n';
  for (const dir of [control, unaffected]) mkdirSync(dir);
  for (const name of names) writeFileSync(join(control, name), body);
  writeFileSync(join(unaffected, 'sample.py'), body);
  const rules = readFileSync(baseline, 'utf8') + '# assert-control-plan\n';
  writeFileSync(baseline, rules);
  writeFileSync(candidate, rules);
  const entry = { directory: control, source_sha256: caseDigest(names.map(path => ({ path, sha256: sha256(body) }))),
    targets: ['unreported.py'], exclude_paths: ['omitted.py'], timeout_seconds: 31 };
  const sharedIgnore = join(workdir, `control-${sha256('/omitted.py\n')}.ignore`);
  writeFileSync(sharedIgnore, '# stale shared file');
  const save = (controls = [entry]) => writeFileSync(plan, JSON.stringify({ schema: 'factory.recall-control-plan.v1',
    baseline_sha256: sha256(readFileSync(baseline)), candidate_sha256: sha256(readFileSync(candidate)),
    profile_sha256: sha256(readFileSync(profile)), controls }));
  const run = (command = 'controls') => {
    const rulesArgs = command === 'controls' ? ['--rules', baseline, '--rules', candidate]
      : ['--baseline', baseline, '--candidate', candidate, '--manifest', manifest, '--jobs', '1'];
    return spawnSync(process.execPath, ['scripts/recall_harness.mjs', command, ...rulesArgs, '--profile', profile,
      '--workdir', workdir, '--opengrep', process.execPath, '--dir', control, '--dir', unaffected,
      '--candidate-extra-arg', '--x-ignore-semgrepignore-files',
      '--control-timeout', '15', '--control-plan', plan, '--checkpoint-dir', join(root, 'checkpoints'), '--out', out],
    { encoding: 'utf8', timeout: 20000 });
  };
  save();
  const first = run();
  assert.equal(first.status, 0, first.stderr + first.stdout);
  assert.equal(readFileSync(sharedIgnore, 'utf8'), '# stale shared file');
  const receipt = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(receipt.control_plan_sha256, sha256(readFileSync(plan)));
  const [planned, ordinary] = receipt.deltas;
  assert.equal(planned.original_expected, 3);
  assert.deepEqual(planned.retry_extra_args, ['--jobs=1']);
  for (const arm of Object.values(planned.scan_sides)) {
    assert.deepEqual(arm.control_coverage, { complete: true, expected: 2, reported: 2, gaps: [],
      excluded: [{ path: 'omitted.py', reason: 'shared_semgrepignore_patterns_match' }] });
  }
  assert.equal(ordinary.control_plan_entry, undefined);
  assert.equal(ordinary.scan_sides.before.control_coverage.reported, 1);
  assert.equal(run().status, 0);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).deltas[0].resumed_from_checkpoint, true);
  const evaluated = run('evaluate');
  assert.equal(evaluated.status, 0, evaluated.stderr + evaluated.stdout);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).control_plan_sha256, receipt.control_plan_sha256);
  writeFileSync(candidate, rules + '# plan-ignore-asymmetric\n');
  save();
  assert.equal(run().status, 2);
  const bad = JSON.parse(readFileSync(out, 'utf8')).deltas[0];
  assert.deepEqual(bad.scan_sides.after.control_coverage.unapplied_exclusions, ['omitted.py']);
  save([{ ...entry, targets: ['../outside.py'] }]);
  assert.match(run().stderr, /distinct exact relative files/);
  save([{ ...entry, directory: join(root, 'unknown') }]);
  assert.match(run().stderr, /unrequested/);
  save();
  writeFileSync(join(control, 'sample.py'), body + '# drift');
  assert.match(run().stderr, /source fingerprint differs/);
}));

test('paired controls record only shared scanner ignores and keep candidate skips visible', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline, candidate } = fixture;
  const control = join(root, 'control'), output = join(root, 'control-scope.json');
  mkdirSync(control);
  for (const file of ['sample.py', 'ignored.py', 'candidate-only.py', 'helper_spec.rb', 'arithmetic_test.go']) {
    writeFileSync(join(control, file), '# owned control fixture\n');
  }
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# candidate-default-ignore\n');
  const run = rules => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls', '--rules', baseline,
    '--rules', rules, '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath,
    '--dir', control, '--out', output], { encoding: 'utf8', timeout: 20000 });
  const stable = run(baseline);
  assert.equal(stable.status, 0, stable.stderr);
  const { deltas: [original] } = JSON.parse(readFileSync(output, 'utf8'));
  const exclusions = [
    { path: 'arithmetic_test.go', reason: 'test_path' },
    { path: 'helper_spec.rb', reason: 'test_path' },
    { path: 'ignored.py', reason: 'shared_semgrepignore_patterns_match' },
  ];
  for (const side of Object.values(original.scan_sides)) {
    assert.deepEqual(side.control_coverage, { complete: true, expected: 2, reported: 2, gaps: [], excluded: exclusions });
  }
  assert.match(original.control_scope_sha256, /^[0-9a-f]{64}$/);
  assert.equal(run(candidate).status, 2);
  const { deltas: [rejected] } = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(rejected.control_scope_sha256, original.control_scope_sha256);
  assert.deepEqual(rejected.scan_sides.before.control_coverage.gaps, []);
  assert.deepEqual(rejected.scan_sides.after.control_coverage.gaps, [
    { path: 'candidate-only.py', reason: 'semgrepignore_patterns_match' },
  ]);
  assert.deepEqual(rejected.scan_sides.after.control_coverage.excluded, exclusions);
  assert.deepEqual(rejected.coverage_gap_delta, { state: 'COMPARED', shared: [], baseline_only: [],
    candidate_only: [{ path: 'candidate-only.py', reason: 'semgrepignore_patterns_match' }] });

  writeFileSync(join(control, 'partial.py'), '# owned parser control\n');
  assert.equal(run(baseline).status, 2);
  const { deltas: [shared] } = JSON.parse(readFileSync(output, 'utf8'));
  assert.deepEqual(shared.coverage_gap_delta, { state: 'COMPARED',
    shared: [{ path: 'partial.py', reason: 'parse' }], baseline_only: [], candidate_only: [] });

  writeFileSync(baseline, readFileSync(baseline, 'utf8') + '# persistent-timeout\n');
  assert.equal(run(baseline).status, 2);
  const { deltas: [timeout] } = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(timeout.scan_sides.before.timeouts, 1);
  assert.equal(timeout.scan_sides.after.timeouts, 1);
  for (const side of Object.values(timeout.scan_sides)) {
    assert.deepEqual(side.control_coverage.excluded, exclusions);
    assert.deepEqual(side.control_coverage.gaps, [{ path: 'partial.py', reason: 'parse' }]);
  }
}));

test('controls scan bounded larger files on both arms and preserve explicit size limits', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline } = fixture;
  const control = join(root, 'control'), output = join(root, 'sizes.json');
  mkdirSync(control);
  writeFileSync(join(control, 'sample.py'), 'VALUE = 1\n');
  writeFileSync(join(control, 'large-table.py'), Buffer.alloc(1_428_813, 32));
  const run = (...extra) => {
    const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls',
      '--rules', baseline, '--rules', baseline, '--profile', profile, '--workdir', workdir,
      '--opengrep', process.execPath, '--dir', control, '--out', output, ...extra],
    { encoding: 'utf8', timeout: 30000 });
    return { status: result.status, delta: JSON.parse(readFileSync(output, 'utf8')).deltas[0] };
  };
  const recovered = run();
  assert.equal(recovered.status, 0);
  assert.equal(recovered.delta.max_target_bytes, 1_428_813);
  for (const side of Object.values(recovered.delta.scan_sides)) {
    assert.deepEqual(side.control_coverage, { complete: true, expected: 2, reported: 2, gaps: [] });
  }
  const explicit = run('--extra-arg', '--max-target-bytes=1000000');
  assert.equal(explicit.status, 2);
  assert.equal(explicit.delta.max_target_bytes, undefined);
  writeFileSync(join(control, 'large-over-budget.py'), Buffer.alloc(2_097_153, 32));
  const beyond = run();
  assert.equal(beyond.status, 2);
  for (const side of Object.values(beyond.delta.scan_sides)) {
    assert.deepEqual(side.control_coverage.gaps, [{ path: 'large-over-budget.py', reason: 'exceeded_size_limit' }]);
  }
}));

test('control checkpoints resume only while the final and retry reports still match', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline, candidate } = fixture;
  const control = join(root, 'control'), output = join(root, 'controls.json');
  const checkpoint = join(root, 'control-checkpoints');
  mkdirSync(control);
  writeFileSync(join(control, 'sample.py'), 'VALUE = 1\n');
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# control-timeout\n');
  const run = () => {
    const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls',
      '--rules', baseline, '--rules', candidate, '--profile', profile, '--workdir', workdir,
      '--opengrep', process.execPath, '--dir', control, '--out', output, '--checkpoint-dir', checkpoint],
    { encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(readFileSync(output, 'utf8')).deltas[0];
  };
  const fresh = run();
  assert.equal(fresh.initial_scan_sides.after.timeouts, 1);
  assert.equal(run().resumed_from_checkpoint, true);
  const reports = readdirSync(workdir, { recursive: true });
  const coverage = reports.find(path => path.endsWith('after-retry.sarif.coverage.json'));
  assert.ok(coverage);
  writeFileSync(join(workdir, coverage), '{}');
  const rescanned = run();
  assert.equal(rescanned.resumed_from_checkpoint, undefined);
  assert.equal(rescanned.control_scope_sha256, fresh.control_scope_sha256);
  const firstReport = rescanned.initial_scan_sides.after.reports.sarif.path;
  rmSync(join(workdir, firstReport));
  assert.equal(run().resumed_from_checkpoint, undefined);
  assert.equal(run().resumed_from_checkpoint, true);
}));

test('registered control checkpoints reject checkout drift during an earlier scan', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline, candidate } = fixture;
  const first = join(root, 'control'), later = join(root, 'registered-peer');
  const checkpoint = join(root, 'checkpoints'), plan = join(root, 'control-plan.json');
  const original = 'VALUE = 1\n';
  for (const dir of [first, later]) {
    mkdirSync(dir);
    writeFileSync(join(dir, 'sample.py'), original);
  }
  writeFileSync(candidate, readFileSync(baseline));
  const digest = path => sha256(readFileSync(path));
  writeFileSync(plan, JSON.stringify({ schema: 'factory.recall-control-plan.v1',
    baseline_sha256: digest(baseline), candidate_sha256: digest(candidate), profile_sha256: digest(profile),
    controls: [first, later].map(directory => ({ directory,
      source_sha256: caseDigest([{ path: 'sample.py', sha256: sha256(original) }]) })) }));
  const run = out => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls',
    '--rules', baseline, '--rules', candidate, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--dir', first, '--dir', later,
    '--control-plan', plan, '--checkpoint-dir', checkpoint, '--out', out], { encoding: 'utf8', timeout: 30000 });
  const seeded = run(join(root, 'seeded.json'));
  assert.equal(seeded.status, 0, seeded.stderr);
  const warm = join(root, 'warm.json');
  assert.equal(run(warm).status, 0);
  assert.ok(JSON.parse(readFileSync(warm, 'utf8')).deltas.every(delta => delta.resumed_from_checkpoint));
  const records = readdirSync(checkpoint).map(name => join(checkpoint, name));
  assert.equal(records.length, 2);
  const firstCheckpoint = records.find(path => JSON.parse(readFileSync(path, 'utf8')).inputs.dir === first);
  assert.ok(firstCheckpoint);
  rmSync(firstCheckpoint);
  writeFileSync(join(root, 'change-registered-peer'), '');
  const rejected = join(root, 'rejected.json');
  const stale = run(rejected);
  assert.equal(readFileSync(join(later, 'sample.py'), 'utf8'), 'VALUE = 2\n');
  assert.notEqual(stale.status, 0);
  assert.match(stale.stderr, /Registered control source fingerprint differs/);
  assert.equal(existsSync(rejected), false);
}));

test('standalone controls bind the scanner and reject rules changed during scanning', () => feederFixture(fixture => {
  const { root, workdir, profile, baseline, candidate, manifest } = fixture;
  const control = join(root, 'control'), output = join(root, 'controls.json');
  const checkpoint = join(root, 'control-checkpoints');
  mkdirSync(control);
  writeFileSync(join(control, 'sample.py'), 'VALUE = 1\n');
  writeFileSync(profile, JSON.stringify(JSON.parse(readFileSync(profile, 'utf8')), null, 2) + '\n');
  const run = () => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'controls', '--rules', baseline,
    '--rules', candidate, '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath,
    '--dir', control, '--out', output, '--checkpoint-dir', checkpoint], { encoding: 'utf8', timeout: 30000 });

  const original = readFileSync(baseline);
  const drifting = Buffer.concat([original, Buffer.from('# control-rules-drift\n')]);
  writeFileSync(candidate, drifting);
  const drift = run();
  assert.notEqual(drift.status, 0, 'changed rules were accepted');
  assert.match(drift.stderr, /ruleset byte fingerprint differs/);
  assert.equal(existsSync(output), false);
  assert.equal(existsSync(checkpoint) ? readdirSync(checkpoint).length : 0, 0);

  writeFileSync(candidate, drifting);
  const evaluationOutput = join(root, 'evaluation.json');
  const evaluation = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'evaluate', '--manifest', manifest,
    '--baseline', baseline, '--candidate', candidate, '--profile', profile, '--workdir', workdir,
    '--opengrep', process.execPath, '--jobs', '1', '--dir', control, '--out', evaluationOutput],
  { encoding: 'utf8', timeout: 30000 });
  assert.notEqual(evaluation.status, 0);
  assert.match(evaluation.stderr, /ruleset byte fingerprint differs/);
  assert.equal(existsSync(evaluationOutput), false);

  writeFileSync(candidate, original);
  const stable = run();
  assert.equal(stable.status, 0, stable.stderr);
  const receipt = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(receipt.engine.version, process.version);
  assert.equal(receipt.engine.executable_sha256, sha256(readFileSync(process.execPath)));
  assert.equal(receipt.profile_sha256, sha256(readFileSync(profile)));
  assert.equal(receipt.before_sha256, sha256(readFileSync(baseline)));
  assert.equal(receipt.after_sha256, sha256(original));

  rmSync(output);
  writeFileSync(profile, JSON.stringify({ ...JSON.parse(readFileSync(profile, 'utf8')), tool_version: 'wrong-version' }));
  const mismatchedVersion = run();
  assert.notEqual(mismatchedVersion.status, 0);
  assert.match(mismatchedVersion.stderr, /engine version differs from profile/);
  assert.equal(existsSync(output), false);
}));


test('case publication retries transient Windows locks and preserves a competing receipt', async t => {
  const root = mkdtempSync(join(tmpdir(), 'recall-publish-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stage = join(root, 'staged'), destination = join(root, 'committed');
  mkdirSync(stage);
  writeFileSync(join(stage, 'case.json'), 'staged');
  const failed = code => Object.assign(new Error(code), { code });
  let attempts = 0;
  const rename = (source, target) => {
    if (++attempts === 1) throw failed('EPERM');
    renameSync(source, target);
  };
  await publishPreparedCase(stage, destination, { rename, platform: 'win32' });
  assert.equal(attempts, 2);
  assert.equal(readFileSync(join(destination, 'case.json'), 'utf8'), 'staged');

  let competitors = 0;
  await publishPreparedCase(stage, destination, { platform: 'win32', rename: () => {
    competitors++;
    throw failed('EEXIST');
  } });
  assert.equal(competitors, 1);
  assert.equal(readFileSync(join(destination, 'case.json'), 'utf8'), 'staged');

  for (const [platform, code] of [['linux', 'EPERM'], ['win32', 'EXDEV']]) {
    let errors = 0;
    await assert.rejects(publishPreparedCase(stage, join(root, 'missing'), { platform, rename: () => {
      errors++;
      throw failed(code);
    } }), { code });
    assert.equal(errors, 1);
  }

  let locks = 0;
  await assert.rejects(publishPreparedCase(stage, join(root, 'missing'), { platform: 'win32', rename: () => {
    locks++;
    throw failed('EACCES');
  } }), { code: 'EACCES' });
  assert.equal(locks, 4);
});

test('local Git source bytes survive preparation, scanning, and the reported packet inventory', () =>
  feederFixture(async ({ root, workdir, manifest, baseline, profile }) => {
    const scanWorkdir = process.platform === 'win32'
      ? join(root, 'w'.repeat(Math.max(1, 170 - root.length - 1))) : workdir;
    const repository = join(root, 'local-repo');
    mkdirSync(repository);
    const git = (...args) => execFileSync('git', ['-C', repository, ...args], { encoding: 'utf8' }).trim();
    const commit = message => git('-c', 'user.name=Factory Test', '-c', 'user.email=test@example.invalid',
      '-c', 'commit.gpgsign=false', 'commit', '-qm', message);
    git('init', '-q');
    git('config', 'core.autocrlf', 'false');
    const beforeBytes = Buffer.from('print("before")\r\n');
    const afterBytes = Buffer.from('print("after")\n');
    const longBefore = Buffer.from('# café\r\n'.repeat(40000));
    const longAfter = Buffer.concat([longBefore, Buffer.from('# updated\n')]);
    const source = join(repository, 'sample.py');
    writeFileSync(source, beforeBytes);
    writeFileSync(join(repository, 'long file.py'), longBefore);
    const renamed = Array.from({ length: 30 }, (_, i) => `line_${i} = ${i}\n`);
    writeFileSync(join(repository, 'rename before.py'), renamed.join(''));
    writeFileSync(join(repository, 'empty after.py'), 'before\n');
    for (const file of ['retired.py', 'clean file.py', 'View.vue', 'skipped.py', 'partial.py', 'unreported.py']) {
      writeFileSync(join(repository, file), 'before\n');
    }
    git('add', '.');
    commit('old label');
    const parent = git('rev-parse', 'HEAD');
    writeFileSync(source, afterBytes);
    writeFileSync(join(repository, 'long file.py'), longAfter);
    git('mv', 'rename before.py', 'rename after.py');
    renamed[1] = 'line_1 = 101\n';
    renamed[22] = 'line_22 = 122\n';
    writeFileSync(join(repository, 'rename after.py'), renamed.join(''));
    writeFileSync(join(repository, 'empty after.py'), '');
    for (const file of ['new.py', 'clean file.py', 'View.vue', 'skipped.py', 'partial.py', 'unreported.py']) {
      writeFileSync(join(repository, file), 'after\n');
    }
    git('rm', 'retired.py');
    git('add', '.');
    commit('new label');
    const fix = git('rev-parse', 'HEAD');
    const current = { ...feederRow, fix };
    writeFileSync(manifest, JSON.stringify({ cases: [current], cases_sha256: caseDigest([current]) }));
    const out = join(root, 'score.json');
    const override = 'url.' + pathToFileURL(repository).href + '.insteadOf';
    const score = (workdir, output, config, overrides = {}) => {
      const entries = Object.entries({ [override]: 'https://github.com/example/label-demo.git', ...config });
      const env = { ...process.env, GIT_CONFIG_COUNT: String(entries.length),
        GIT_ALLOW_PROTOCOL: 'file', GIT_DIFF_OPTS: '', ...overrides };
      for (const [index, [key, value]] of entries.entries()) {
        env[`GIT_CONFIG_KEY_${index}`] = key;
        env[`GIT_CONFIG_VALUE_${index}`] = value;
      }
      const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'score', '--manifest', manifest,
        '--rules', baseline, '--profile', profile, '--workdir', workdir, '--opengrep', process.execPath,
        '--jobs', '1', '--out', output], { encoding: 'utf8', timeout: 20000, env });
      assert.equal(result.status, 0, result.stderr);
    };
    score(scanWorkdir, out, {});
    const scored = JSON.parse(readFileSync(out, 'utf8'));
    const captured = scored.cases[0];
    const directory = join(scanWorkdir, 'cases-v4', caseDigest([current]));
    assert.equal(captured.status, 'scored', captured.detail);
    assert.equal(scored.summary.scored, 1);
    assert.equal(scored.summary.hunk_hits, 1);
    assert.deepEqual(captured.revisions, { old: parent, fixed: fix });
    if (process.platform === 'win32') assert.equal(captured.scan_sides.old.windows_source_alias, true);
    assert.deepEqual(readFileSync(join(directory, 'old', 'sample.py')), beforeBytes);
    assert.deepEqual(readFileSync(join(directory, 'new', 'sample.py')), afterBytes);
    assert.deepEqual(readFileSync(join(directory, 'old', 'long file.py')), longBefore);
    assert.deepEqual(readFileSync(join(directory, 'new', 'long file.py')), longAfter);
    assert.equal(readFileSync(join(directory, 'new', 'empty after.py')).length, 0);
    const coverage = (side, path) => captured.file_coverage[side].find(row => row.path === path);
    assert.equal(coverage('old', 'sample.py').sha256, sha256(beforeBytes));
    assert.equal(coverage('fixed', 'sample.py').sha256, sha256(afterBytes));
    assert.equal(coverage('fixed', 'long file.py').sha256, sha256(longAfter));
    assert.equal(coverage('fixed', 'empty after.py').sha256, sha256(''));
    assert.equal(captured.diff_sha256, sha256(readFileSync(join(directory, 'diff.patch'))));
    assert.equal(captured.changed_files_sha256, sha256(readFileSync(join(directory, 'changes.z'))));
    assert.equal(coverage('old', 'new.py').reason, 'added_in_fix');
    assert.equal(coverage('fixed', 'retired.py').reason, 'deleted_in_fix');
    assert.equal(coverage('old', 'View.vue').reason, 'outside_ecosystem_language');
    assert.equal(coverage('old', 'clean file.py').reason, 'engine_scan_paths');
    assert.equal(coverage('old', 'skipped.py').reason, 'exceeded_size_limit');
    assert.equal(coverage('old', 'partial.py').state, 'partial');
    assert.equal(coverage('old', 'unreported.py').state, 'unreported');
    const alternate = join(root, 'alternate');
    const alternateOut = join(root, 'alternate-score.json');
    score(alternate, alternateOut, { 'diff.noprefix': 'true', 'diff.renames': 'false',
      'diff.algorithm': 'histogram', 'diff.indentHeuristic': 'false', 'diff.interHunkContext': '40',
      'diff.suppressBlankEmpty': 'true', 'color.ui': 'always' }, {
      GIT_DIFF_OPTS: '--unified=0', GIT_LITERAL_PATHSPECS: '1',
    });
    const [alternateCase] = JSON.parse(readFileSync(alternateOut, 'utf8')).cases;
    const alternateDirectory = join(alternate, 'cases-v4', caseDigest([current]));
    assert.equal(alternateCase.hunk_hit, captured.hunk_hit);
    assert.deepEqual(alternateCase.source_packets, captured.source_packets);
    for (const artifact of ['diff.patch', 'changes.z']) {
      assert.deepEqual(readFileSync(join(alternateDirectory, artifact)), readFileSync(join(directory, artifact)));
    }
  }));

test('parse warnings stay diagnostics; timeouts and failed scans make a case incomplete', async () => {
  const { outcomeOf } = await import('./recall_harness.mjs');
  const side = notes => ({ status: 'scored', hunk_hit: true, scan_sides: { old: notes, fixed: { timeouts: 0 } } });
  assert.equal(outcomeOf(side({ timeouts: 0, parse_errors: 2, other: 0 })), 'hit');
  assert.equal(outcomeOf(side({ timeouts: 1, parse_errors: 0, other: 0 })), 'timeout');
  assert.equal(outcomeOf(side({ timeouts: 0, parse_errors: 0, other: 1 })), 'error');
  assert.equal(outcomeOf(side({ timeouts: 0, failed_exit: true })), 'error');
});

test('scannable scope widens file types; the primary scope stays the ecosystem language', async () => {
  const { scopeExtensions, SCANNABLE_EXTENSIONS } = await import('./recall_harness.mjs');
  assert.deepEqual(scopeExtensions('PyPI'), ['py']);
  assert.deepEqual(scopeExtensions('Packagist'), ['php']);
  assert.deepEqual(scopeExtensions('NuGet'), ['cs']);
  assert.deepEqual(scopeExtensions('crates.io'), ['rs']);
  assert.equal(scopeExtensions('PyPI', 'scannable'), SCANNABLE_EXTENSIONS);
  assert.ok(SCANNABLE_EXTENSIONS.includes('ts') && SCANNABLE_EXTENSIONS.includes('rs') && !SCANNABLE_EXTENSIONS.includes('svelte'));
  assert.ok(SCANNABLE_EXTENSIONS.includes('phtml'));
});

for (const extraPath of ['extra.ts', 'extra.phtml']) {
test(`ecosystem scoring re-scans unresolved ${extraPath} with the same pins`, () => feederFixture(fixture => {
  const { root, workdir, manifest, profile, baseline, diffPath, inventoryPath, diff } = fixture;
  const caseKey = caseDigest([feederRow]);
  const primary = join(workdir, 'cases-v4', caseKey);
  const secondary = join(workdir, 'cases-v4-scannable', caseKey);
  const unionDiff = Buffer.concat([diff, Buffer.from(diff.toString().replaceAll('sample.py', extraPath))]);
  const inventory = Buffer.from(`M\0sample.py\0M\0${extraPath}\0`);
  const update = directory => {
    const path = join(directory, 'case.json');
    const record = JSON.parse(readFileSync(path));
    writeFileSync(path, JSON.stringify({ ...record, diff_sha256: sha256(unionDiff), changed_files_sha256: sha256(inventory) }));
  };
  writeFileSync(diffPath, unionDiff);
  writeFileSync(inventoryPath, inventory);
  update(primary);
  cpSync(primary, secondary, { recursive: true });
  const record = JSON.parse(readFileSync(join(secondary, 'case.json')));
  for (const [side, dir] of [['old', 'old'], ['fixed', 'new']]) {
    const bytes = readFileSync(join(secondary, dir, 'sample.py'));
    writeFileSync(join(secondary, dir, extraPath), bytes);
    record.source_packets[side].unshift({ path: extraPath, bytes: bytes.length, sha256: sha256(bytes) });
  }
  writeFileSync(join(secondary, 'case.json'), JSON.stringify(record));
  writeFileSync(baseline, readFileSync(baseline, 'utf8')
    + '  - id: fixture.other-family\n    metadata:\n      cwe: ["CWE-22"]\n# clean-miss\n');
  const scanner = join(root, 'scanner.mjs');
  const mock = readFileSync(scanner, 'utf8').replace('const issues =', `if (old && files.includes(${JSON.stringify(extraPath)})) {
    for (const ruleId of ['fixture.review', 'fixture.other-family']) results.push({
      ruleId, locations: [{ physicalLocation: { artifactLocation: { uri: ${JSON.stringify(extraPath)} }, region: { startLine: 1 } } }],
    });
  }\nconst issues =`);
  writeFileSync(scanner, mock);
  const out = join(root, 'primary.json'), followUp = join(root, 'follow-up.json');
  const result = spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'score', '--manifest', manifest,
    '--profile', profile, '--rules', baseline, '--workdir', workdir, '--opengrep', process.execPath,
    '--out', out, '--scannable-follow-up-out', followUp], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const first = JSON.parse(readFileSync(out)), second = JSON.parse(readFileSync(followUp));
  const proof = JSON.parse(readFileSync(followUp + '.manifest.json'));
  assert.equal(first.summary.hunk_hits, 0);
  assert.equal(second.summary.cases, 1);
  assert.equal(second.scope, 'scannable');
  assert.equal(proof.parent_manifest_sha256, first.manifest_sha256);
  assert.deepEqual(second.engine, first.engine);
  assert.equal(second.ruleset_sha256, first.ruleset_sha256);
  assert.ok(second.cases[0].source_packets.old.some(packet => packet.path === extraPath));
  assert.equal(second.cases[0].alerts_in_changed_files, 2);
  assert.deepEqual(second.cases[0].hunk_findings, [['fixture.review', extraPath, 1]]);
  assert.deepEqual(second.cases[0].fix_side_residual, []);
}));
}

test('a control incomplete on both rulesets is rejected even with matching counts', async () => {
  const { gate } = await import('./recall_harness.mjs');
  const result = rows => ({ cases: rows, summary: { fix_side_residual_alerts: 0, hunk_hits: 0 } });
  const pair = { before: result([]), after: result([]) };
  assert.equal(gate({ dev: [pair], controls: [{ dir: 'control', before: 4, after: 4, incomplete_on_both: 'timeout' }] }).decision, 'REJECT');
  assert.equal(gate({ dev: [pair], controls: [{ dir: 'pdf.js', error: 'Control scan incomplete' }] }).decision, 'REJECT');
});

test('a resumed score reuses only exactly matching completed cases', () => feederFixture(async fixture => {
  const { root, workdir, manifest, baseline, opts } = fixture;
  const checkpointDir = join(root, 'checkpoints');
  const resumable = { ...opts, 'checkpoint-dir': checkpointDir };
  const fresh = await scoreManifest(manifest, baseline, resumable);
  assert.deepEqual(fresh.resumed_cases, []);
  assert.equal(readdirSync(checkpointDir).length, 1);
  // A second run after an interruption reuses the completed case and reports the same outcome.
  const resumed = await scoreManifest(manifest, baseline, resumable);
  assert.deepEqual(resumed.resumed_cases, [feederRow.ghsa]);
  assert.deepEqual(resumed.summary, fresh.summary);
  assert.deepEqual(resumed.cases.map(row => [row.ghsa, row.outcome, row.hunk_hit]),
    fresh.cases.map(row => [row.ghsa, row.outcome, row.hunk_hit]));
  const revisedWorkers = await scoreManifest(manifest, baseline, { ...resumable, jobs: 2 });
  assert.equal(revisedWorkers.case_workers, 2);
  assert.deepEqual(revisedWorkers.resumed_cases, []);
  assert.deepEqual(revisedWorkers.summary, fresh.summary);
  // Any change to the ruleset bytes misses the checkpoint.
  const revised = join(root, 'revised.yml');
  writeFileSync(revised, readFileSync(baseline, 'utf8') + '# clean-miss\n');
  const changed = await scoreManifest(manifest, revised, resumable);
  assert.deepEqual(changed.resumed_cases, []);
  assert.equal(changed.summary.hunk_hits, 0);
  const timeouts = join(root, 'retry.yml');
  writeFileSync(timeouts, readFileSync(baseline, 'utf8') + '# retry\n');
  const before = readdirSync(checkpointDir).length;
  const retrySettings = { ...resumable, jobs: 1 };
  const recovered = await scoreManifest(manifest, timeouts, retrySettings);
  const [recoveredCase] = recovered.cases;
  assert.equal(recoveredCase.retried_serially, true);
  assert.equal(recoveredCase.outcome, 'hit');
  assert.equal(recoveredCase.initial_scan_sides.old.timeouts, 1);
  assert.equal(readdirSync(checkpointDir).length, before + 1);
  const existingScanDirectories = readdirSync(workdir).filter(name => name.startsWith('scan-')).sort();
  const resumedRetry = await scoreManifest(manifest, timeouts, retrySettings);
  assert.deepEqual(resumedRetry.resumed_cases, [feederRow.ghsa]);
  assert.deepEqual(resumedRetry.cases, recovered.cases);
  assert.equal(resumedRetry.scan_directory, null);
  assert.deepEqual(readdirSync(workdir).filter(name => name.startsWith('scan-')).sort(), existingScanDirectories);
  const noReports = structuredClone(recoveredCase);
  const watchdog = { watchdog_timeout: true, failed_exit: true, timeouts: 1 };
  noReports.initial_captures.old = null;
  noReports.initial_scan_sides.old = watchdog;
  assert.equal(checkpointArtifactsIntact(fixture.workdir, noReports), true);
  for (const field of ['report_sha256', 'coverage_report_sha256', 'target_inventory_sha256']) {
    noReports.initial_scan_sides.old = { ...watchdog, [field]: 'a'.repeat(64) };
    assert.equal(checkpointArtifactsIntact(fixture.workdir, noReports), false);
  }
  noReports.initial_scan_sides.old = { ...watchdog, watchdog_timeout: false };
  assert.equal(checkpointArtifactsIntact(fixture.workdir, noReports), false);
  noReports.initial_scan_sides.old = watchdog;
  assert.equal(checkpointArtifactsIntact(fixture.workdir, { ...noReports, captures: { ...noReports.captures, old: null } }), false);
  const checkpoints = readdirSync(checkpointDir).map(name => JSON.parse(readFileSync(join(checkpointDir, name), 'utf8')));
  const { inputs } = checkpoints.find(({ result }) => result.retried_serially);
  writeCheckpoint(checkpointDir, inputs, noReports);
  const resumedWatchdog = await scoreManifest(manifest, timeouts, retrySettings);
  assert.deepEqual(resumedWatchdog.resumed_cases, [feederRow.ghsa]);
  assert.deepEqual(resumedWatchdog.cases, [noReports]);
  assert.equal(resumedWatchdog.scan_directory, null);
  assert.deepEqual(readdirSync(workdir).filter(name => name.startsWith('scan-')).sort(), existingScanDirectories);
  writeCheckpoint(checkpointDir, inputs, recoveredCase);
  const initialReport = join(fixture.workdir, recoveredCase.initial_captures.old.native_report.path);
  writeFileSync(initialReport, '{}');
  assert.equal(checkpointArtifactsIntact(fixture.workdir, recoveredCase), false);
  const reacquired = await scoreManifest(manifest, timeouts, retrySettings);
  assert.deepEqual(reacquired.resumed_cases, []);
  assert.notEqual(reacquired.cases[0].initial_captures.old.native_report.path,
    recoveredCase.initial_captures.old.native_report.path);
  writeFileSync(timeouts, readFileSync(baseline, 'utf8') + '# persistent-case-timeout\n');
  const persistent = await scoreManifest(manifest, timeouts, retrySettings);
  assert.equal(persistent.cases[0].outcome, 'timeout');
  assert.equal(readdirSync(checkpointDir).length, before + 1);
}));

test('checkpoint records are bound to their full input fingerprint', async () => {
  const { checkpointKey, readCheckpoint, writeCheckpoint } = await import('./recall_harness.mjs');
  const root = mkdtempSync(join(tmpdir(), 'cf-checkpoint-'));
  try {
    const inputs = { case_sha256: 'a', ruleset_sha256: 'b' };
    writeCheckpoint(root, inputs, { outcome: 'hit' });
    assert.deepEqual(readCheckpoint(root, inputs), { outcome: 'hit' });
    assert.equal(readCheckpoint(root, { ...inputs, ruleset_sha256: 'c' }), null);
    const recordPath = join(root, `${checkpointKey(inputs)}.json`);
    const record = JSON.parse(readFileSync(recordPath, 'utf8'));
    record.result.outcome = 'miss';
    writeFileSync(recordPath, JSON.stringify(record));
    assert.equal(readCheckpoint(root, inputs), null);
    // A record whose stored inputs do not match its name is ignored.
    writeFileSync(recordPath, JSON.stringify({ ...record, inputs: { other: 1 } }));
    assert.equal(readCheckpoint(root, inputs), null);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('scored cases reach the checkpoint directory only under the verified executable pin', () => feederFixture(async fixture => {
  const { root, workdir, manifest, baseline, profile, opts } = fixture;
  const checkpoints = join(root, 'case-engine-checkpoints');
  const settings = { ...opts, 'checkpoint-dir': checkpoints };
  const rulesBytes = readFileSync(baseline), profileBytes = readFileSync(profile);
  const stale = '1'.repeat(64);
  const engine = { path: process.execPath, receipt: { executable: basename(process.execPath),
    executable_sha256: stale, version: process.version } };
  const context = { profile: JSON.parse(profileBytes), profileSha256: sha256(profileBytes),
    bin: engine.path, engine, rules: baseline, rulesSha256: sha256(rulesBytes),
    ruleMap: ruleFamilies(rulesBytes.toString('utf8')), extra: [], workdir, scope: 'ecosystem' };
  await assert.rejects(scoreManifest(manifest, baseline, settings, context), /engine executable bytes changed during case scoring/);
  assert.equal(existsSync(checkpoints), false);

  const actual = sha256(readFileSync(engine.path));
  const verified = { ...context, engine: { ...engine, receipt: { ...engine.receipt, executable_sha256: actual } } };
  const fresh = await scoreManifest(manifest, baseline, settings, verified);
  assert.equal(fresh.cases[0].status, 'scored');
  const records = readdirSync(checkpoints);
  assert.equal(records.length, 1);
  assert.equal(JSON.parse(readFileSync(join(checkpoints, records[0]), 'utf8')).inputs.engine_sha256, actual);
  const warm = await scoreManifest(manifest, baseline, settings, verified);
  assert.deepEqual(warm.resumed_cases, [fresh.cases[0].ghsa]);
  await assert.rejects(scoreManifest(manifest, baseline, settings, { ...verified, engine: { ...verified.engine, path: profile } }),
    /engine executable bytes changed during case scoring/);
  assert.deepEqual(readdirSync(checkpoints), records);
}));

test('checkpoint batches keep workers active and preserve only verified results on interruption', () => feederFixture(async fixture => {
  const { root, workdir, manifest, baseline, opts } = fixture;
  const checkpoints = join(root, 'group-checkpoints');
  const casesRoot = join(workdir, 'cases-v4');
  const original = join(casesRoot, caseDigest([feederRow]));
  const record = JSON.parse(readFileSync(join(original, 'case.json'), 'utf8'));
  const cases = Array.from({ length: 18 }, (_, index) => ({ ...feederRow, ghsa: `GHSA-test-bulk-${String(index).padStart(4, '0')}` }));
  for (const row of cases) {
    const key = caseDigest([row]);
    const folder = join(casesRoot, key);
    cpSync(original, folder, { recursive: true });
    writeFileSync(join(folder, 'case.json'), JSON.stringify({ ...record, case_sha256: key }));
  }
  writeFileSync(manifest, JSON.stringify({ cases, cases_sha256: caseDigest(cases) }));
  const rules = readFileSync(baseline, 'utf8') + `# group-drift ${caseDigest([cases.at(-1)])}\n`;
  writeFileSync(baseline, rules);
  const settings = { ...opts, jobs: 1, 'checkpoint-dir': checkpoints };
  await assert.rejects(scoreManifest(manifest, baseline, settings), /Scan ruleset byte fingerprint differs/);
  assert.equal(existsSync(join(root, 'group-drift')), true);
  assert.equal(readdirSync(checkpoints).length, 16);
  const scanRoots = () => readdirSync(workdir).filter(name => name.startsWith('scan-'));
  assert.equal(scanRoots().length, 1);
  const [interruptedRoot] = scanRoots();
  const priorCapture = join(workdir, interruptedRoot, cases[16].ghsa, 'old.sarif');
  const priorBytes = readFileSync(priorCapture);

  writeFileSync(baseline, rules);
  const resumed = await scoreManifest(manifest, baseline, settings);
  assert.deepEqual(resumed.resumed_cases, cases.slice(0, 16).map(row => row.ghsa));
  assert.equal(resumed.cases.filter(row => row.outcome === 'hit').length, cases.length);
  assert.equal(readdirSync(checkpoints).length, cases.length);
  assert.deepEqual(scanRoots(), [interruptedRoot]);
  assert.equal(resumed.scan_directory, interruptedRoot);
  assert.deepEqual(readFileSync(priorCapture), priorBytes);
  assert.notEqual(join(workdir, resumed.cases[16].captures.old.sarif.path), priorCapture);
  assert.ok(resumed.cases.every(row => checkpointArtifactsIntact(workdir, row)));

  const scanner = join(root, 'scanner.mjs');
  const marker = join(root, 'next-group-started');
  const slow = caseDigest([cases[0]]), next = caseDigest([cases[16]]);
  const inject = [
    "const key = basename(dirname(process.cwd()));",
    "const marker = " + JSON.stringify(marker) + ";",
    "if (old && key === " + JSON.stringify(next) + ") writeFileSync(marker, '');",
    "if (old && key === " + JSON.stringify(slow) + ") {",
    "  const deadline = Date.now() + 25000;",
    "  while (!existsSync(marker) && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));",
    "  if (!existsSync(marker)) throw Error('Checkpoint boundary held an idle worker');",
    "}",
  ].join('\n');
  const script = readFileSync(scanner, 'utf8');
  const before = "const control = basename(process.cwd()) === 'control';";
  assert.ok(script.includes(before));
  writeFileSync(scanner, script.replace(before, inject + '\n' + before));
  const rollingDir = join(root, 'rolling-checkpoints');
  const rolling = await scoreManifest(manifest, baseline, { ...settings, jobs: 2, 'checkpoint-dir': rollingDir });
  assert.deepEqual(rolling.cases.map(row => row.ghsa), cases.map(row => row.ghsa));
  assert.equal(rolling.cases[0].outcome, 'hit');
  assert.deepEqual(rolling.summary, resumed.summary);
  assert.equal(readdirSync(rollingDir).length, cases.length);
}));

test('the scorer repairs a missing pinned empty diff and rejects ambiguous cache damage', () => feederFixture(async fixture => {
  const { workdir, manifest, baseline, opts } = fixture;
  const prepared = join(workdir, 'cases-v4', caseDigest([feederRow]));
  const path = join(prepared, 'case.json');
  const patch = join(prepared, 'diff.patch');
  const inventory = join(prepared, 'changes.z');
  const original = JSON.parse(readFileSync(path));
  const change = Buffer.from('M\0CHANGELOG.md\0');
  const empty = { ...original, diff_sha256: sha256(Buffer.alloc(0)), changed_files_sha256: sha256(change),
    source_packets: { old: [], fixed: [] } };
  rmSync(patch);
  writeFileSync(inventory, change);
  const score = async () => (await scoreManifest(manifest, baseline, opts)).cases[0];
  for (const record of [
    { ...empty, diff_sha256: original.diff_sha256 },
    { ...empty, source_packets: original.source_packets },
    { ...empty, changed_files_sha256: original.changed_files_sha256 },
    { ...empty, case_sha256: '0'.repeat(64) },
  ]) {
    writeFileSync(path, JSON.stringify(record));
    assert.equal((await score()).status, 'error');
    assert.equal(existsSync(patch), false);
  }
  writeFileSync(path, JSON.stringify(empty));
  const restored = await score();
  assert.equal(restored.status, 'no_in_language_source_change');
  assert.equal(restored.outcome, 'unknown');
  assert.equal(sha256(readFileSync(patch)), empty.diff_sha256);
  assert.deepEqual(await score(), restored);
  writeFileSync(patch, 'changed');
  assert.equal((await score()).status, 'error');
  assert.equal(readFileSync(patch, 'utf8'), 'changed');
}));

test('incomplete cases and rows with missing artifacts are rescanned, never resumed', () => feederFixture(async fixture => {
  const { root, workdir, manifest, baseline, candidate, opts } = fixture;
  const checkpointDir = join(root, 'checkpoints');
  const resumable = { ...opts, 'checkpoint-dir': checkpointDir };
  // The candidate fixture is incomplete (parse error), so it is never checkpointed.
  const incomplete = await scoreManifest(manifest, candidate, resumable);
  assert.equal(incomplete.cases[0].status, 'incomplete');
  assert.equal(existsSync(checkpointDir) ? readdirSync(checkpointDir).length : 0, 0);
  const again = await scoreManifest(manifest, candidate, resumable);
  assert.deepEqual(again.resumed_cases, []);
  // A strict hit remains reportable even when one revision has a coverage gap.
  for (const [side, marker] of [['old', '# candidate-parse'], ['fixed', '# fixed-parse']]) {
    writeFileSync(candidate, readFileSync(baseline, 'utf8') + marker + '\n');
    const partial = await scoreManifest(manifest, candidate, resumable);
    assert.equal(partial.cases[0].outcome, 'hit');
    assert.equal(partial.cases[0].file_coverage[side][0].state, 'partial');
    assert.equal(existsSync(checkpointDir) ? readdirSync(checkpointDir).length : 0, 0, side);
    const partialReplay = await scoreManifest(manifest, candidate, resumable);
    assert.deepEqual(partialReplay.resumed_cases, []);
  }
  // A completed case resumes only while the SARIF it cites is intact.
  const fresh = await scoreManifest(manifest, baseline, resumable);
  assert.equal(readdirSync(checkpointDir).length, 1);
  assert.equal(checkpointArtifactsIntact(workdir, fresh.cases[0]), true);
  const prepared = join(workdir, 'cases-v4', caseDigest([feederRow]));
  const recordPath = join(prepared, 'case.json');
  const recordBytes = readFileSync(recordPath);
  const changedRecord = JSON.parse(recordBytes);
  changedRecord.revisions.old = '4'.repeat(40);
  writeFileSync(recordPath, JSON.stringify(changedRecord));
  const rebound = await scoreManifest(manifest, baseline, resumable);
  assert.deepEqual(rebound.resumed_cases, []);
  assert.equal(rebound.cases[0].revisions.old, changedRecord.revisions.old);
  writeFileSync(recordPath, recordBytes);
  for (const name of ['case.json', 'diff.patch', 'changes.z']) {
    const path = join(prepared, name);
    const original = readFileSync(path);
    const changed = name === 'case.json' ? JSON.stringify({ ...JSON.parse(original), case_sha256: 'a'.repeat(64) })
      : Buffer.concat([original, Buffer.from('changed')]);
    writeFileSync(path, changed);
    const rejected = await scoreManifest(manifest, baseline, resumable);
    assert.deepEqual(rejected.resumed_cases, [], name);
    assert.match(rejected.cases[0].detail, /fingerprint differs/);
    writeFileSync(path, original);
  }
  const sarif = join(workdir, fresh.cases[0].captures.old.sarif.path);
  writeFileSync(sarif, '{}');
  assert.equal(checkpointArtifactsIntact(workdir, fresh.cases[0]), false);
  const rescanned = await scoreManifest(manifest, baseline, resumable);
  assert.deepEqual(rescanned.resumed_cases, []);
  assert.deepEqual(rescanned.summary, fresh.summary);
  const { checkpointable, scorerSha256 } = await import('./recall_harness.mjs');
  assert.equal(checkpointable({ status: 'unfetchable', outcome: 'unknown' }), false);
  assert.equal(checkpointable({ status: 'incomplete', outcome: 'coverage_incomplete' }), false);
  assert.equal(checkpointable({ status: 'scored', outcome: 'miss' }), false);
  assert.equal(checkpointable(fresh.cases[0]), true);
  assert.match(scorerSha256(), /^[a-f0-9]{64}$/);
}));

test('assertReviewOutput refuses the score receipt, its aliases and the capture workdir', async () => {
  const { assertReviewOutput } = await import('./recall_harness.mjs');
  const root = mkdtempSync(join(tmpdir(), 'review-out-'));
  const work = join(root, 'work');
  mkdirSync(work);
  const score = join(root, 'score.json');
  writeFileSync(score, '{}');
  symlinkSync(score, join(root, 'alias.json'));
  assert.throws(() => assertReviewOutput(score, score, realpathSync(work)), /score receipt/);
  assert.throws(() => assertReviewOutput(join(root, 'alias.json'), score, realpathSync(work)), /score receipt/);
  assert.throws(() => assertReviewOutput(join(work, 'alerts.json'), score, realpathSync(work)), /capture workdir/);
  assertReviewOutput(join(root, 'alerts.json'), score, realpathSync(work));
  assert.equal(readFileSync(score, 'utf8'), '{}');
});

test('assertPinnedRetention requires the bound engine on every retention checkpoint', async () => {
  const { assertPinnedRetention } = await import('./recall_harness.mjs');
  const pin = 'a'.repeat(64);
  const receipt = engine => Buffer.from(JSON.stringify({ schema: 'factory.recall-evaluation.v1', ...(engine ? { engine } : {}) }));
  assert.throws(() => assertPinnedRetention(receipt(null), pin), /not engine-pinned/);
  assert.throws(() => assertPinnedRetention(receipt({ executable_sha256: 'b'.repeat(64) }), pin), /engine differs/);
  assertPinnedRetention(receipt({ executable_sha256: pin }), pin);
});

test('reviewCapturePath verifies that both literal and resolved files stay within the capture root', t => {
  const root = mkdtempSync(join(tmpdir(), 'review-capture-path-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const work = join(root, 'work');
  mkdirSync(work);
  const capture = join(work, 'capture.json');
  const outside = join(root, 'outside.json');
  writeFileSync(capture, '{}');
  writeFileSync(outside, '{}');
  symlinkSync(outside, join(work, 'alias.json'));
  assert.equal(reviewCapturePath(realpathSync(work), 'capture.json'), realpathSync(capture));
  assert.throws(() => reviewCapturePath(realpathSync(work), '../outside.json'), /leaves the work directory/);
  assert.throws(() => reviewCapturePath(realpathSync(work), 'alias.json'), /leaves the work directory/);
});

test('captured OpenGrep traces preserve precise off-hunk matches across source files', () => {
  const anchor = 'src/controller.ts', sink = 'src/operation.ts';
  const eligibleFiles = new Set([anchor, sink]);
  const position = (path, line, fields = {}) => ({ location: { physicalLocation: {
    artifactLocation: { uri: path }, region: { startLine: line, ...fields },
  } } });
  const make = (threads, primary) => ({ runs: [{ results: [{
    ruleId: 'test.javascript.fixture',
    locations: [primary.location],
    codeFlows: [{ threadFlows: threads.map(locations => ({ locations })) }],
  }] }] });
  const hunks = {
    [anchor]: { old: [2, 3], new: [2, 3], new_path: anchor },
    [sink]: { old: [1], new: [1], new_path: 'src/moved.ts' },
  };
  const score = (threads, newFindings = [], families = ['sql'], editedLines, primary = position(sink, 9), scoreHunks = hunks) => scoreCase({
    hunks: scoreHunks, families, oldFindings: sarifFindings(make(threads, primary), eligibleFiles, undefined, undefined, true),
    newFindings, editedLines, rules: { 'javascript.fixture': ['sql'] },
  });
  const source = position(anchor, 3), endpoint = position(sink, 9);
  const positive = score([[source, endpoint], [source, endpoint]]);
  assert.equal(positive.hunk_hit, false);
  assert.deepEqual(positive.anchored_trace_matches, [{
    rule: 'javascript.fixture', sink: { path: sink, line: 9 }, anchor: { path: anchor, line: 3 },
    source_paths: [anchor, sink], fixed_sink_residual: false,
  }]);
  const sourceHunk = { [anchor]: hunks[anchor] };
  const offFile = threads => score(threads, [], ['sql'], undefined, undefined, sourceHunk);
  const verified = offFile([[source, endpoint]]);
  assert.equal(verified.anchored_trace_matches.length, 1);
  assert.equal(verified.trace_hit, true);
  assert.equal(verified.hunk_hit, false);
  assert.equal(verified.file_hit, false);
  assert.equal(verified.alerts_in_changed_files, 0);
  assert.equal(offFile([[source], [endpoint]]).trace_hit, false);
  assert.equal(offFile([[source, position('src/unbound.ts', 4), endpoint]]).trace_hit, false);
  const columns = (path, startColumn, endColumn) => position(path, 9, { startColumn, endColumn });
  const primary = columns(sink, 9, 13);
  const at = (locations, result = primary) => score([locations], [], ['sql'], undefined, result);
  assert.equal(at([source, columns(sink, 8, 12)]).anchored_trace_matches.length, 1);
  assert.equal(at([source, columns(sink, 2, 9)]).anchored_trace_matches, undefined);
  assert.equal(at([source, columns(sink, 13, 20)]).anchored_trace_matches, undefined);
  assert.equal(at([source, columns(sink, 13, 2)]).anchored_trace_matches, undefined);
  assert.equal(at([source, position(sink, 9, { charOffset: 8 })]).anchored_trace_matches, undefined);
  assert.equal(at([position(anchor, 3, { byteOffset: 8 }), endpoint]).anchored_trace_matches, undefined);
  assert.equal(at([source, endpoint], position(sink, 9, { byteLength: 1 })).anchored_trace_matches, undefined);
  const context = position(anchor, 2);
  const editedLines = { deleted: new Map([[anchor, new Set([3])]]), added: new Map() };
  const withEdit = score([[context, source, endpoint]], [], ['sql'], editedLines);
  assert.equal(withEdit.hunk_hit, false);
  assert.deepEqual(withEdit.anchored_trace_matches[0].anchor, { path: anchor, line: 3, on_deleted_line: true });
  assert.deepEqual(score([[context, endpoint]], [], ['sql'], editedLines).anchored_trace_matches[0].anchor,
    { path: anchor, line: 2, on_deleted_line: false });
  const fixed = [{ rule: 'javascript.fixture', path: 'src/moved.ts', line: 15 }];
  assert.equal(score([[source, endpoint]], fixed).anchored_trace_matches[0].fixed_sink_residual, true);
  assert.equal(score([[source, endpoint]], [], ['cmd']).anchored_trace_matches, undefined);
  for (const threads of [[[source], [endpoint]], [[endpoint, source]], [[source, position(sink, 10)]],
    [[source, position('src/unbound.ts', 4), endpoint]], [[source, position(anchor, 0), endpoint]]]) {
    assert.equal(score(threads).anchored_trace_matches, undefined);
  }
});

test('score persistence keeps distinct runs and separates execution failures from coverage gaps', async t => {
  const { persistScore } = await import('./recall_harness.mjs');
  const root = mkdtempSync(join(tmpdir(), 'recall-persist-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const out = join(root, 'score.json');
  const run = outcome => ({ summary: { outcomes: { [outcome]: 1 } }, cases: [{ outcome }] });
  const bytes = outcome => JSON.stringify(run(outcome), null, 1) + '\n';
  const snapshot = outcome => out + '.' + sha256(bytes(outcome)) + '.json';
  for (const outcome of ['coverage_incomplete', 'hit', 'miss', 'miss']) {
    persistScore(out, run(outcome));
    assert.equal(readFileSync(out, 'utf8'), bytes(outcome));
  }
  for (const outcome of ['timeout', 'error']) {
    assert.throws(() => persistScore(out, run(outcome)), /execution failed/);
    assert.equal(readFileSync(out, 'utf8'), bytes('miss'));
  }
  for (const outcome of ['coverage_incomplete', 'hit', 'miss', 'timeout', 'error']) {
    assert.equal(readFileSync(snapshot(outcome), 'utf8'), bytes(outcome));
  }
  writeFileSync(snapshot('hit'), 'damaged');
  assert.throws(() => persistScore(out, run('hit')), /archive/);
  assert.equal(readFileSync(out, 'utf8'), bytes('miss'));
  assert.equal(readFileSync(snapshot('hit'), 'utf8'), 'damaged');
});

test('score persistence survives publication failure and recovers corrupt checkpoints', async t => {
  const { persistScore, readCheckpoint } = await import('./recall_harness.mjs');
  const root = mkdtempSync(join(tmpdir(), 'recall-atomic-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const out = join(root, 'score.json');
  const value = { summary: { outcomes: { hit: 1 } }, cases: [{ outcome: 'hit' }] };
  const archive = out + '.' + sha256(JSON.stringify(value, null, 1) + '\n') + '.json';
  mkdirSync(out);
  assert.throws(() => persistScore(out, value));
  assert.deepEqual(JSON.parse(readFileSync(archive)), value);
  assert.equal(readdirSync(root).length, 2);
  const dir = join(root, 'resume');
  const inputs = { key: 'pin' };
  writeCheckpoint(dir, inputs, value);
  const check = join(dir, readdirSync(dir)[0]);
  truncateSync(check, 10);
  assert.equal(readCheckpoint(dir, inputs), null);
  writeCheckpoint(dir, inputs, value);
  assert.deepEqual(readCheckpoint(dir, inputs), value);
  assert.equal(readCheckpoint(dir, { key: 'different' }), null);
});

test('score persistence replays cached verdicts even if the row digest was recomputed', () => feederFixture(async fixture => {
  const { root, manifest, baseline, opts } = fixture;
  const checkpoints = join(root, 'resume');
  const settings = { ...opts, 'checkpoint-dir': checkpoints };
  const fresh = await scoreManifest(manifest, baseline, settings);
  const checkpoint = join(checkpoints, readdirSync(checkpoints)[0]);
  const record = JSON.parse(readFileSync(checkpoint));
  record.result.hunk_hit = false;
  record.result.hunk_findings = [];
  record.result.outcome = 'miss';
  writeCheckpoint(checkpoints, record.inputs, record.result);
  const repaired = await scoreManifest(manifest, baseline, settings);
  assert.deepEqual(repaired.resumed_cases, []);
  assert.deepEqual(repaired.summary, fresh.summary);
  assert.notEqual(repaired.cases[0].captures.old.sarif.path, fresh.cases[0].captures.old.sarif.path);
  assert.equal(checkpointArtifactsIntact(opts.workdir, fresh.cases[0]), true);
  assert.equal(repaired.summary.hunk_hits, 1);
  const resumed = await scoreManifest(manifest, baseline, settings);
  assert.deepEqual(resumed.resumed_cases, [feederRow.ghsa]);
  assert.deepEqual(resumed.summary, fresh.summary);
}));

test('score persistence CLI preserves the last good score through engine and I/O errors', () => feederFixture(fixture => {
  const { root, manifest, workdir, profile, baseline, candidate, diffPath } = fixture;
  const out = join(root, 'score.json');
  const run = rules => spawnSync(process.execPath, ['scripts/recall_harness.mjs', 'score',
    '--manifest', manifest, '--rules', rules, '--workdir', workdir, '--profile', profile,
    '--opengrep', process.execPath, '--out', out, '--jobs', '1'], { encoding: 'utf8' });
  const good = run(baseline);
  assert.equal(good.status, 0, good.stderr);
  const original = readFileSync(out);
  assert.deepEqual(readFileSync(out + '.' + sha256(original) + '.json'), original);
  writeFileSync(candidate, readFileSync(baseline, 'utf8') + '# native-timeout-only\n');
  for (const failure of ['timeout', 'error']) {
    if (failure === 'error') writeFileSync(diffPath, 'broken local evidence');
    const result = run(failure === 'timeout' ? candidate : baseline);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /execution failed/);
    assert.deepEqual(readFileSync(out), original);
    const digest = result.stderr.match(/score\.json\.([0-9a-f]{64})\.json/)[1];
    const archived = readFileSync(out + '.' + digest + '.json');
    assert.equal(sha256(archived), digest);
    const { cases, summary } = JSON.parse(archived);
    assert.equal(cases[0].outcome, failure);
    assert.equal(summary.outcomes[failure], 1);
    assert.equal(summary.outcomes.coverage_incomplete, 0);
    assert.equal(summary.scored, 0);
    if (failure === 'timeout') assert.equal(cases[0].retried_serially, true);
  }
}));

test('score persistence keeps concurrent captures replayable with one checkpoint directory', () => feederFixture(async fixture => {
  const { root, manifest, baseline, opts } = fixture;
  const settings = { ...opts, 'checkpoint-dir': join(root, 'shared') };
  const run = () => scoreManifest(manifest, baseline, settings);
  const [a, b] = await Promise.all([run(), run()]);
  assert.deepEqual(a.summary, b.summary);
  for (const result of [a, b]) assert.equal(checkpointArtifactsIntact(opts.workdir, result.cases[0]), true);
  if (!a.resumed_cases.length && !b.resumed_cases.length) {
    assert.notEqual(a.cases[0].captures.old.sarif.path, b.cases[0].captures.old.sarif.path);
  }
  const resumed = await run();
  assert.deepEqual(resumed.resumed_cases, [feederRow.ghsa]);
  assert.deepEqual(resumed.summary, a.summary);
}));
