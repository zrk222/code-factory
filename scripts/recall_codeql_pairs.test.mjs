import assert from 'node:assert/strict';
import childProcess, { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { caseDigest, scannableFollowUpPath, sha256, sortKeys } from './recall_harness.mjs';
import { scoreCodeqlPairs, scoreVerifiedPhpFindings } from './recall_codeql_pairs.mjs';
import { investigateRecall } from './recall_observer.mjs';

test('PHP paired scoring keeps family localization and fixed-side residuals separate', () => {
  const diff = Buffer.from('diff --git a/sample.php b/sample.php\n--- a/sample.php\n+++ b/sample.php\n@@ -2 +2 @@\n-old\n+new\n');
  const row = { ecosystem: 'Packagist', cwes: ['CWE-89'], diff_sha256: sha256(diff) };
  const hit = { rule: 'test.sql', path: 'sample.php', line: 2 };
  const offHunk = { ...hit, line: 5 };
  const wrongFamily = { ...hit, rule: 'test.tls' };
  const rules = { 'test.sql': ['sql'], 'test.tls': ['tls'] };
  const detected = scoreVerifiedPhpFindings(row, diff, [hit, wrongFamily], [hit], rules);
  assert.deepEqual(detected.hunk_findings, [['test.sql', 'sample.php', 2]]);
  assert.deepEqual(detected.fixed_hunk_residuals, detected.hunk_findings);
  assert.deepEqual(detected.matched_hunk_families, ['sql']);
  const offHunkOnly = scoreVerifiedPhpFindings(row, diff, [offHunk, wrongFamily], [], rules);
  assert.equal(offHunkOnly.file_hit, true);
  assert.equal(offHunkOnly.hunk_hit, false);
  assert.deepEqual(offHunkOnly.changed_file_alerts, { old: [offHunk], fixed: [] });
  const covered = { 'test.sql': ['sample.php'] };
  for (const [peer, expected] of [[{}, undefined], [covered, true]]) {
    const paired = scoreVerifiedPhpFindings(row, diff, [hit], [], rules, undefined, { old: covered, fixed: peer });
    assert.equal(paired.hunk_hit, true);
    assert.equal(paired.paired_hunk_coverage, expected);
  }
  assert.throws(() => scoreVerifiedPhpFindings(row, Buffer.from('wrong'), [], [], rules), /diff digest/);
});

test('extended PHP folds inclusion variants to one public rule per full span', () => {
  const diff = Buffer.from('diff --git a/sample.php b/sample.php\n--- a/sample.php\n+++ b/sample.php\n@@ -2 +2 @@\n-old\n+new\n');
  const row = { ecosystem: 'Packagist', cwes: ['CWE-98'], diff_sha256: sha256(diff) };
  const parent = 'php.request-file-inclusion';
  const request = parent + '-request', parameter = parent + '-parameter';
  const rules = { [request]: ['incl'], [parameter]: ['incl'] };
  const location = { path: 'sample.php', line: 2, span: [1, 0, 7] };
  const old = [{ ...location, rule: request }, { ...location, rule: parameter },
    { ...location, rule: parameter, span: [8, 0, 12] }];
  const fixed = [{ ...location, rule: request }, { ...location, rule: parameter }];
  const mode = 'pattern-php-interfile-extended';
  const score = scoreVerifiedPhpFindings(row, diff, old, fixed, rules, mode);
  assert.deepEqual(score.hunk_findings, [[parent, 'sample.php', 2], [parent, 'sample.php', 2]]);
  assert.deepEqual(score.hunk_spans, [[1, 0, 7], [8, 0, 12]]);
  assert.deepEqual(score.fixed_hunk_residuals, [[parent, 'sample.php', 2]]);
  assert.deepEqual(score.fixed_hunk_residual_spans, [[1, 0, 7]]);
  assert.deepEqual(score.matched_hunk_families, ['incl']);
  assert.equal(scoreVerifiedPhpFindings(row, diff, old, fixed, rules).hunk_findings[0][0], request);
  assert.throws(() => scoreVerifiedPhpFindings(row, diff, old, fixed, { ...rules, [request]: ['sql'] }, mode),
    /inclusion variant families differ/);
});

const nativeFixtures = {
  Go: ['sample.go', 'go/diagnostics/successfully-extracted-files'],
  Maven: ['Sample.java', 'java/diagnostics/successfully-extracted-files'],
  NuGet: ['Sample.cs', 'cs/diagnostics/successfully-extracted-files'],
  npm: ['sample.js', 'factory/js/diagnostics/parsed-source-files'],
  PyPI: ['sample.py', 'py/diagnostics/successfully-extracted-files'],
  RubyGems: ['sample.rb', 'rb/diagnostics/successfully-extracted-files'],
  'crates.io': ['sample.rs', 'rust/diagnostics/successfully-extracted-files'],
};

const scannedCoverage = packets => Object.fromEntries(Object.entries(packets).map(([side, files]) =>
  [side, files.map(packet => ({ ...packet, submitted: true, state: 'reported_scanned', reason: 'engine_scan_paths' }))]));

function patternCapturePins(packets) {
  const captures = {}, scan_sides = {};
  for (const [side, files] of Object.entries(packets)) {
    if (!files.length) continue;
    const report = sha256(side + ':report'), coverage = sha256(side + ':coverage');
    captures[side] = { source_root: side, sarif: { path: side + '.sarif', sha256: report },
      native_report: { path: side + '.coverage.json', sha256: coverage } };
    scan_sides[side] = { failed_exit: false, exit_code: 0, timeouts: 0, other: 0, blocking_parse_errors: 0,
      report_sha256: report, coverage_report_sha256: coverage };
  }
  return { captures, scan_sides };
}

function stagedPair(t, archivePrefix = 'src', ecosystem = 'PyPI', trailingSource = '', prefixes = {}) {
  const { sourcePrefix = '', archiveTextPrefix = sourcePrefix, archiveExtras = {}, extraChanges = [],
    cwe = 'CWE-89', queryTag = 'external/cwe/cwe-089' } = prefixes;
  const root = mkdtempSync(join(tmpdir(), 'cf-codeql-pair-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const write = (path, bytes) => {
    writeFileSync(join(root, path), bytes);
    return { path, sha256: sha256(bytes) };
  };
  const json = (path, value) => write(path, JSON.stringify(value));
  const [sample, extractionId] = nativeFixtures[ecosystem];
  const row = { ghsa: 'GHSA-2222-3333-4444', repository: 'example/project', ecosystem,
    fix: 'b'.repeat(40), cwes: [cwe] };
  const manifest = json('manifest.json', { cases: [row], cases_sha256: caseDigest([row]) });
  const diff = write('diff.patch', `diff --git a/${sample} b/${sample}\n--- a/${sample}\n+++ b/${sample}\n@@ -1 +1 @@\n-VALUE = 1\n+VALUE = 2\n`);
  const changes = write('changes.z', [[ 'M', sample ], ...extraChanges].flat().join('\0') + '\0');
  const source = { old: sourcePrefix + 'VALUE = 1\n' + trailingSource, fixed: sourcePrefix + 'VALUE = 2\n' + trailingSource };
  const archiveText = Object.fromEntries(Object.entries(source).map(([side, text]) =>
    [side, archiveTextPrefix + text.slice(sourcePrefix.length)]));
  const revisions = { old: 'a'.repeat(40), fixed: row.fix };
  const source_packets = Object.fromEntries(Object.entries(source).map(([side, bytes]) => [
    side, [{ path: sample, bytes: Buffer.byteLength(bytes), sha256: sha256(bytes) }],
  ]));
  const binding = { ghsa: row.ghsa, revisions, source_packets, diff_sha256: diff.sha256, changed_files_sha256: changes.sha256 };
  const prepared = json('case.json', { ...binding, status: 'ready', case_sha256: caseDigest([row]) });
  const inputSha256 = sha256(JSON.stringify(sortKeys(binding)));
  const reference = json('reference.json', { schema: 'factory.recall-exposed-run-readback.v1',
    manifest_sha256: manifest.sha256, manifest_cases_sha256: caseDigest([row]),
    candidate: { registered: 1, hunk_hits: 0 }, cases: [{ advisory: row.ghsa, after: 'miss',
      input_sha256: inputSha256 }] });
  const id = 'test/fixture.scope.detail';
  const query = write('query.ql', '/**\n * @id ' + id + '\n * @tags ' + queryTag + '\n */\n');
  const archiveFiles = Object.fromEntries(Object.entries(archiveText).map(([side, text]) =>
    [side, { [sample]: text, 'helper.py': 'VALUE = 0\n', ...archiveExtras[side] }]));
  const zip = spawnSync(process.env.CF_RECALL_PYTHON ?? 'python', ['-I', '-c',
    'import json, sys, zipfile\nfor side, files in json.load(sys.stdin.buffer).items():\n with zipfile.ZipFile(side + ".zip", "w") as a:\n  for path, text in files.items(): a.writestr(sys.argv[1] + "/" + path, text)',
    archivePrefix],
  { cwd: root, input: JSON.stringify(archiveFiles), encoding: 'utf8', windowsHide: true });
  assert.equal(zip.status, 0, zip.stderr ?? zip.error?.message);
  const capture = (side, invocations = [{ executionSuccessful: true, toolExecutionNotifications: [{
    descriptor: { id: extractionId }, level: 'none',
    locations: [{ physicalLocation: { artifactLocation: { uri: sample } } }],
  }] }], located = true,
    regions = side === 'old' ? [{ startLine: 1 }] : []) => {
    const results = regions.map(region => ({ ruleId: id, locations: located ? [
      { physicalLocation: { artifactLocation: { uri: sample }, region } },
    ] : [] }));
    const sarif = json(side + '.sarif', { version: '2.1.0', runs: [{ tool: { driver: { name: 'CodeQL',
      semanticVersion: '2.27.1', rules: [{ id, properties: { tags: [queryTag] } }] } }, results, invocations }] });
    const observation = json(side + '.json', { case: row.ghsa, side, query: id, revision: revisions[side],
      query_sha256: query.sha256, native_sha256: sarif.sha256, reported_alerts: results.length });
    const path = side + '.zip';
    return { sarif, observation, archive: { path, sha256: sha256(readFileSync(join(root, path))) }, archive_prefix: archivePrefix };
  };
  const value = { schema: 'factory.recall-codeql-pairs.v1', engine_version: '2.27.1', manifest, reference,
    cases: [{ advisory: row.ghsa, prepared, query, query_id: id, old: capture('old'), fixed: capture('fixed') }] };
  return { root, row, value, capture, binding, inputSha256, json, write,
    run: (input, pattern) => scoreCodeqlPairs(join(root, json('bundle.json', input).path), pattern) };
}

test('C# archive proof reconstructs only an omitted UTF-8 BOM and binds both byte digests', t => {
  const { value, run, binding, capture } = stagedPair(t, 'src', 'NuGet', '',
    { sourcePrefix: '\uFEFF', archiveTextPrefix: '' });
  const [scored] = run(value).cases;
  for (const side of ['old', 'fixed']) {
    const [packet] = binding.source_packets[side];
    assert.equal(scored.native_coverage[side].complete, true);
    assert.deepEqual(scored.fingerprints[side].csharp_utf8_bom_reconstructions, [{
      path: 'Sample.cs', source_sha256: packet.sha256,
      archive_member_sha256: sha256(side === 'old' ? 'VALUE = 1\n' : 'VALUE = 2\n'),
    }]);
  }
  const old = capture('old', [{ executionSuccessful: true, toolExecutionNotifications: [{
    descriptor: { id: 'cs/diagnostics/extraction-errors' }, level: 'error',
  }] }]);
  const [incomplete] = run({ ...value, cases: [{ ...value.cases[0], old }] }).cases;
  assert.equal(incomplete.native_coverage.old.unlocated_extraction_errors, 1);
  assert.equal(incomplete.native_coverage.old.complete, false);
});

test('held-out native evidence requires the same frozen pattern score for the observer handoff', t => {
  const { value, run, row, binding, root, json } = stagedPair(t);
  const unavailable = { ...row, ghsa: 'GHSA-2223-3333-4444', fix: 'f'.repeat(40) };
  const cases = [row, unavailable];
  const manifest = json('heldout.json', { schema: 'factory.recall-heldout.v1', cases, cases_sha256: caseDigest(cases) });
  const ids = ['fixture.pattern'];
  const data = {
    schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: manifest.sha256,
    manifest_cases_sha256: caseDigest(cases), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, pattern_rule_inventory: { ids, sha256: caseDigest(ids) },
    summary: { cases: 2, hunk_hits: 0, file_hits: 0 }, cases: [{ ...row, ...binding, status: 'scored', outcome: 'miss',
      hunk_hit: false, file_hit: false, hunk_findings: [], fix_side_residual: [],
      file_coverage: scannedCoverage(binding.source_packets) }, { ...unavailable, status: 'unfetchable' }],
  };
  const reference = json('frozen-pattern.json', data);
  const bundle = { ...value, manifest, reference };
  const pin = { ...reference, path: join(root, reference.path) };
  assert.throws(() => run(bundle), /requires the exact reference pattern score and observer handoff/);
  assert.throws(() => run(bundle, { ...pin, sha256: 'f'.repeat(64) }), /requires the exact reference pattern score/);
  const scored = run(bundle, pin);
  assert.equal(scored.pattern_join.verified_pattern_cases, 2);
  assert.equal(scored.pattern_join.case_evidence[1].layers.at(-1).counted_in_strict_recall, false);
  const output = join(root, 'heldout-paired.json');
  const cli = spawnSync(process.execPath, [fileURLToPath(new URL('./recall_codeql_pairs.mjs', import.meta.url)),
    join(root, 'bundle.json'), output, '--pattern-score', pin.path, '--pattern-score-sha256', pin.sha256], { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  const observer = JSON.parse(readFileSync(output + '.observations.json'));
  assert.equal(observer.source_score_sha256, sha256(readFileSync(output)));
  assert.equal(observer.review_coverage.verified_cases, 2);
});

test('archive proof rejects BOM-sized differences outside the pinned C# normalization', t => {
  for (const [ecosystem, sourcePrefix] of [['NuGet', '\uFEFE'], ['PyPI', '\uFEFF']]) {
    const { value, run } = stagedPair(t, 'src', ecosystem, '', { sourcePrefix, archiveTextPrefix: '' });
    assert.throws(() => run(value), /Source archive packet bytes differ/);
  }
});

test('JavaScript needs parsed content evidence in addition to archive membership', t => {
  const { value, capture, run } = stagedPair(t, 'src', 'npm');
  const qualified = run(value).cases[0];
  assert.equal(qualified.native_coverage.old.complete, true);
  assert.equal(qualified.native_coverage.fixed.complete, true);
  const fixed = capture('fixed', [{ executionSuccessful: true, toolExecutionNotifications: [{
    descriptor: { id: 'js/diagnostics/successfully-extracted-files' },
    locations: [{ physicalLocation: { artifactLocation: { uri: 'sample.js' } } }],
  }] }]);
  const recorded = run({ ...value, cases: [{ ...value.cases[0], fixed }] }).cases[0];
  assert.equal(recorded.hunk_hit, true);
  assert.equal(recorded.native_coverage.fixed.complete, false);
  assert.deepEqual(recorded.native_coverage.fixed.missing, ['sample.js']);
});

test('each registered native lane accepts its own exact extraction diagnostic', t => {
  for (const ecosystem of ['Go', 'Maven', 'NuGet', 'RubyGems', 'crates.io']) {
    const { value, run } = stagedPair(t, 'src', ecosystem);
    const [scored] = run(value).cases;
    assert.equal(scored.native_coverage.old.complete, true, ecosystem);
    assert.equal(scored.native_coverage.fixed.complete, true, ecosystem);
  }
});

test('paired evidence preserves pattern traces and rejects an unbound source path', t => {
  const { root, row, binding, value, capture, run, json } = stagedPair(t, 'src', 'PyPI', 'render(VALUE)\n');
  const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
  const source = binding.source_packets.old[0];
  const trace = { rule: 'python.parameter-sql-text', anchor: { path: source.path, line: 1 },
    sink: { path: source.path, line: 2 }, source_paths: [source.path], fixed_sink_residual: false };
  const patternCase = { ...row, ...binding, status: 'scored', outcome: 'miss', trace_hit: true,
    hunk_hit: false, file_hit: true, hunk_findings: [], fix_side_residual: [],
    ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) };
  const evaluate = (traces, details, traceRules) => {
    const pin = json('pattern.json', {
      schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
      manifest_cases_sha256: caseDigest([row]), ruleset_sha256: details?.ruleset_sha256 ?? 'c'.repeat(64),
      profile_sha256: 'd'.repeat(64),
      engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 1 },
      cases: [{ ...patternCase, anchored_trace_matches: traces, ...details }],
    });
    return run({ ...value, cases: [pair] }, { ...pin, path: join(root, pin.path), traceRules }).pattern_join;
  };
  const joined = evaluate([trace]);
  const evidence = joined.case_evidence[0].layers[2].pattern_trace_evidence;
  assert.equal(joined.combined_hunk_hits, 0);
  assert.equal(joined.follow_up[0].next, 'review_bound_path');
  assert.deepEqual(joined.follow_up[0].pattern_trace_evidence, evidence);
  assert.deepEqual(evidence, { trace_sha256: caseDigest([trace]),
    old_sarif_sha256: patternCase.captures.old.sarif.sha256,
    fixed_sarif_sha256: patternCase.captures.fixed.sarif.sha256,
    candidates: [{ ...trace, old_sources: [{ path: source.path, sha256: source.sha256 }] }],
  });
  assert.equal(joined.pattern_trace_replay, undefined);
  const rules = 'rules:\n- id: python.parameter-sql-text\n  metadata:\n    cwe: ["CWE-89"]\n';
  const traceRules = join(root, 'trace-rules.yml');
  writeFileSync(traceRules, rules);
  assert.throws(() => evaluate([trace], {}, traceRules), /Pattern trace rules digest mismatch/);
  assert.throws(() => evaluate([trace], { ruleset_sha256: sha256(rules) }, traceRules),
    /Pattern traces did not replay/);
  const versionOnly = evaluate([], { version_assignments_only: true });
  assert.equal(versionOnly.combined_hunk_hits, 0);
  assert.equal(versionOnly.follow_up[0].next, 'review_registered_fix');
  assert.equal(versionOnly.case_evidence[0].layers[1].version_assignments_only, true);
  assert.throws(() => evaluate([{ ...trace, source_paths: [source.path, 'not-captured.py'] }]),
    /Pattern trace has no bound source packet/);
});

test('registered missing source is routed separately from an incomplete scanner capture', t => {
  const { root, row, binding, value, run, json } = stagedPair(t);
  const empty = (index, fixed, coverageGap) => {
    const ghsa = 'GHSA-3333-4444-555' + index;
    const source_packets = { old: [], fixed: fixed ? binding.source_packets.fixed : [] };
    const input = { ...binding, ghsa, source_packets };
    const file_coverage = scannedCoverage(source_packets);
    if (coverageGap) file_coverage.fixed[0].state = 'unreported';
    return { metadata: { ...row, ghsa }, input, evidence: {
      status: fixed ? 'no_old_side_source' : 'no_in_language_source_change',
      outcome: 'unknown', hunk_hit: false, file_hit: false, fix_side_residual: [],
      ...patternCapturePins(source_packets), file_coverage,
    } };
  };
  const missing = [empty(1, false, false), empty(2, true, false), empty(3, true, true)];
  const registered = [row, ...missing.map(entry => entry.metadata)];
  const casesHash = caseDigest(registered);
  const manifest = json('routing-manifest.json', { cases: registered, cases_sha256: casesHash });
  const reference = json('routing-reference.json', { schema: 'factory.recall-exposed-run-readback.v1',
    manifest_sha256: manifest.sha256, manifest_cases_sha256: casesHash, candidate: { registered: 4, hunk_hits: 0 },
    cases: [binding, ...missing.map(entry => entry.input)].map((input, index) => ({
      advisory: input.ghsa, after: index ? 'unknown' : 'miss', input_sha256: sha256(JSON.stringify(sortKeys(input))),
    })) });
  const pin = json('routing-score.json', { schema: 'factory.recall-result.v1', scope: 'ecosystem',
    manifest_sha256: manifest.sha256, manifest_cases_sha256: casesHash, ruleset_sha256: 'c'.repeat(64),
    profile_sha256: 'd'.repeat(64), engine: { executable_sha256: 'e'.repeat(64) },
    summary: { cases: 4, hunk_hits: 0, file_hits: 0 }, cases: [
      { ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false, file_hit: false,
        fix_side_residual: [], ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) },
      ...missing.map(({ metadata, input, evidence }) => ({ ...metadata, ...input, ...evidence })),
    ] });
  const score = run({ ...value, manifest, reference }, { ...pin, path: join(root, pin.path) }).pattern_join;
  assert.deepEqual(score.follow_up.filter(entry => entry.pattern_outcome === 'unknown').map(entry => entry.next),
    ['review_registered_fix', 'review_registered_fix', 'resolve_pattern_coverage']);
  assert.ok(score.case_evidence.slice(1).every(entry => !entry.layers.at(-1).counted_in_strict_recall));
});

test('archive-bound MyBatis bindings reach review without changing strict hunk recall', t => {
  const source = [
    'package sample;',
    'import org.apache.ibatis.annotations.Param;',
    'interface Sample { int selectIds(@Param("ids") java.util.List<String> ids); }',
  ].join('\n');
  const xml = (namespace, body) =>
    '<mapper namespace="' + namespace + '"><select id="selectIds">SELECT id FROM items WHERE id IN '
    + body + '</select></mapper>';
  const mapper = 'resources/Sample.xml';
  const oldXml = xml('sample.Sample', '(${ids})');
  const fixedXml = xml('sample.Sample', '<foreach collection="ids" item="id">#{id}</foreach>');
  for (const [fixedMapper, route, bindingKind] of [
    [fixedXml, 'review_bound_path', 'bound_collection'],
    [oldXml, 'review_fixed_side_path', 'raw_in_list'],
    [xml('other.Sample', '(1)'), 'review_bound_path', null],
  ]) {
    const { root, row, binding, value, capture, run, json } = stagedPair(t, 'src', 'Maven', source, {
      archiveExtras: {
        old: { [mapper]: oldXml, 'unrelated/Sample.xml': xml('other.Sample', '(${ids})') },
        fixed: { [mapper]: fixedMapper },
      },
    });
    const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
    const patternCase = { ...row, ...binding, status: 'scored', outcome: 'miss',
      hunk_hit: false, file_hit: false, hunk_findings: [], fix_side_residual: [],
      ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) };
    const unrelated = 'unrelated/Sample.xml';
    for (const side of ['old', 'fixed']) {
      for (const path of [mapper, unrelated]) {
        patternCase.file_coverage[side].push({ path, submitted: false, state: 'excluded',
          reason: 'outside_ecosystem_language' });
      }
    }
    const pins = json('pattern.json', {
      schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
      manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
      engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 0 },
      cases: [patternCase],
    });
    const joined = run({ ...value, cases: [pair] }, { ...pins, path: join(root, pins.path) }).pattern_join;
    assert.equal(joined.combined_hunk_hits, 0);
    assert.equal(joined.follow_up[0].next, route);
    const [evidence] = joined.follow_up[0].sql_mapper_handoffs;
    assert.deepEqual(joined.case_evidence[0].layers[2].sql_mapper_handoffs, [evidence]);
    assert.equal(evidence.old.namespace, 'sample.Sample');
    assert.equal(evidence.old.parameter, 'ids');
    assert.equal(evidence.old.binding, 'raw_in_list');
    assert.equal(evidence.fixed?.binding ?? null, bindingKind);
    const mapperLocation = text => ({ path: mapper, sha256: sha256(text), line: 1, byte_offset: text.indexOf('<select') });
    assert.deepEqual(evidence.old.mapper, mapperLocation(oldXml));
    assert.deepEqual(evidence.fixed?.mapper ?? null, bindingKind ? mapperLocation(fixedMapper) : null);
    const caseEvidence = joined.case_evidence[0];
    const { source_routing } = caseEvidence.layers[1];
    assert.deepEqual(source_routing.old.routes.find(row => row.path === mapper),
      { path: mapper, state: 'context_verified', sha256: sha256(oldXml) });
    assert.deepEqual(source_routing.fixed.routes.find(row => row.path === mapper), bindingKind
      ? { path: mapper, state: 'context_verified', sha256: sha256(fixedMapper) }
      : { path: mapper, state: 'context_required' });
    assert.deepEqual(caseEvidence.layers.at(-1).source_follow_up, [
      { side: 'old', path: unrelated, state: 'context_required' },
      ...(!bindingKind ? [{ side: 'fixed', path: mapper, state: 'context_required' }] : []),
      { side: 'fixed', path: unrelated, state: 'context_required' },
    ]);
    assert.deepEqual(evidence.old.interface, { path: binding.source_packets.old[0].path,
      sha256: binding.source_packets.old[0].sha256, line: 4, on_edited_line: false });
    if (bindingKind) assert.equal(evidence.fixed.interface.on_edited_line, false);
    assert.equal(evidence.bundle_sha256, joined.case_evidence[0].cohort_sha256);
  }
});


test('MyBatis archive evidence requires one live annotated interface declaration', t => {
  const xml = '<mapper namespace="sample.Sample"><select id="selectIds">SELECT id FROM example WHERE id IN (${ids})</select></mapper>';
  const sources = [
    'interface Sample { /* int selectIds(@Param("ids") String ids); */ int selectIds(String ids); }',
    'interface Sample { int selectIds(@Param("ids") String ids); int selectIds(int count); }',
    'interface Sample { String EXAMPLE = """\nint selectIds(@Param("ids") String ids);\n"""; int selectIds(String ids); }',
  ];
  for (const declaration of sources) {
    const source = ['package sample;', 'import org.apache.ibatis.annotations.Param;', declaration].join('\n');
    const extras = { 'resources/Sample.xml': xml };
    const { value, capture, run } = stagedPair(t, 'src', 'Maven', source,
      { archiveExtras: { old: extras, fixed: extras } });
    const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
    assert.equal(run({ ...value, cases: [pair] }).cases[0].sql_mapper_handoffs, undefined);
  }
});

test('MyBatis binds qualified parameters and renamed XML without crediting comments or ambiguous namespaces', t => {
  const java = ['package sample;',
    'interface Sample { int selectIds(@org.apache.ibatis.annotations.Param("ids") String ids); }'].join('\n');
  const renamed = 'resources/read-model.xml';
  const conventional = 'resources/Sample.xml';
  const mapper = body => '<mapper namespace="sample.Sample">\r\n'
    + '<!-- café <select id="selectIds">example</select> -->\r\n<select id="selectIds">'
    + body + '</select></mapper>';
  const marker = '${ids}';
  const raw = mapper('SELECT id FROM example /* café: ${ids} */ WHERE id IN (${ids})');
  const fixed = mapper('SELECT id FROM example WHERE id IN <foreach collection="ids" item="value" open="(" close=")">'
    + '#{value, jdbcType=INTEGER}</foreach>');
  const observe = (oldXml, fixedXml, alternate = false) => {
    const { value, capture, run } = stagedPair(t, 'src', 'Maven', java, {
      extraChanges: [['M', renamed]],
      archiveExtras: {
        old: { [renamed]: oldXml, ...(alternate ? { [conventional]: raw } : {}) },
        fixed: { [renamed]: fixedXml },
      },
    });
    const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
    const result = run({ ...value, cases: [pair] }).cases[0];
    assert.equal(result.hunk_hit, false);
    return result.sql_mapper_handoffs;
  };
  const [scored] = observe(raw, fixed);
  assert.equal(scored.old.binding, 'raw_in_list');
  assert.equal(scored.fixed.binding, 'bound_collection');
  assert.deepEqual(scored.old.mapper, { path: renamed, sha256: sha256(raw), line: 3,
    byte_offset: Buffer.byteLength(raw.slice(0, raw.lastIndexOf('<select'))) });
  assert.deepEqual(scored.old.substitution, { line: 3,
    byte_offset: Buffer.byteLength(raw.slice(0, raw.lastIndexOf(marker))),
    bytes: Buffer.byteLength(marker), sha256: sha256(marker) });
  assert.equal(scored.fixed.substitution, undefined);
  assert.equal(observe(raw, fixed, true), undefined);
  assert.equal(observe(raw.replaceAll(marker, '${IDS}'), fixed), undefined);
  assert.equal(observe(mapper('SELECT id FROM example /* WHERE id IN (${ids}) */'), fixed), undefined);
  assert.equal(observe(mapper("SELECT 'WHERE id IN (${ids})' FROM example"), fixed), undefined);
  const [uncertain] = observe(raw, fixed.replace('</select></mapper>', ' /* remaining ${ids} */</select></mapper>'));
  assert.equal(uncertain.fixed, null);
  const [mixed] = observe(raw, fixed.replace('</foreach>', ' ${value}</foreach>'));
  assert.equal(mixed.fixed, null);
  const [encoded] = observe(mapper('SELECT id FROM example WHERE id IN (&#36;{ids})'), fixed);
  assert.equal(encoded.old.binding, 'raw_in_list');
  assert.equal(encoded.old.substitution, undefined);
});


test('changed archive context reaches review without pretending it was parsed', t => {
  const compose = 'compose.yml', removed = 'removed.toml', unrelated = 'unrelated.yml';
  const old = 'services:\n  app:\n    image: fixture:1\n', fixed = old.replace(':1', ':2');
  const extras = { [removed]: 'name = "fixture"\n', [unrelated]: 'value: fixture\n' };
  const { root, row, binding, value, capture, run, json, write } = stagedPair(t, 'src', 'PyPI', '', {
    extraChanges: [['M', compose], ['D', removed]],
    archiveExtras: { old: { ...extras, [compose]: old }, fixed: { ...extras, [compose]: fixed } },
  });
  const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
  const patternCase = { ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false,
    file_hit: false, hunk_findings: [], fix_side_residual: [],
    ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) };
  const source = path => ({ path, state: 'excluded', submitted: false, reason: 'outside_ecosystem_language' });
  patternCase.file_coverage.old.push(source(compose), source(removed));
  patternCase.file_coverage.fixed.push(source(compose));
  const pin = json('pattern.json', {
    schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
    manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 0 },
    cases: [patternCase],
  });
  const result = run({ ...value, cases: [pair] }, { ...pin, path: join(root, pin.path) });
  const joined = result.pattern_join;
  assert.equal(joined.combined_hunk_hits, 0);
  assert.equal(joined.follow_up[0].next, 'resolve_source_routes');
  assert.equal(joined.case_evidence[0].layers.at(-1).counted_in_strict_recall, false);
  const routes = joined.follow_up[0].source_follow_up;
  for (const [side, data] of [['old', old], ['fixed', fixed]]) {
    assert.deepEqual(routes.find(item => item.side === side && item.path === compose), {
      side, path: compose, state: 'context_required', context_archives: [{
        sha256: sha256(data), archive_sha256: pair[side].archive.sha256, bundle_sha256: result.input_sha256,
      }],
    });
  }
  assert.deepEqual(result.cases[0].fingerprints.fixed.context_sources, [{ path: compose, sha256: sha256(fixed) }]);
  assert.equal(routes.some(item => item.path === unrelated || (item.path === removed && item.side === 'fixed')), false);

  const rows = routes.map(({ side, path, context_archives: [archive] }, index) => {
    const data = path === removed ? extras[removed] : side === 'old' ? old : fixed;
    const local = write(`context-${index}.txt`, data);
    return { advisory: row.ghsa, case_input_sha256: joined.case_evidence[0].input_sha256,
      side, path, local_path: local.path, bytes: Buffer.byteLength(data), ...archive };
  });
  const context = json('archive-context.json', { schema: 'factory.recall-archive-context.v1',
    pattern_score_sha256: pin.sha256, requested: rows.length, rows });
  const invoke = (name, digest) => spawnSync(process.execPath,
    [fileURLToPath(new URL('./recall_codeql_pairs.mjs', import.meta.url)), join(root, 'bundle.json'),
      join(root, name), '--pattern-score', join(root, pin.path), '--pattern-score-sha256', pin.sha256,
      '--observations-out', join(root, 'context-observer.json'),
      '--archive-context', join(root, context.path), digest], { encoding: 'utf8' });
  const invalid = invoke('rejected.json', '0'.repeat(64));
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /Recall evidence file digest differs/);
  assert.throws(() => readFileSync(join(root, 'rejected.json')), { code: 'ENOENT' });
  const cli = invoke('paired.json', context.sha256);
  assert.equal(cli.status, 0, cli.stderr);
  const paired = readFileSync(join(root, 'paired.json'));
  const observed = JSON.parse(readFileSync(join(root, 'context-observer.json')));
  assert.deepEqual(JSON.parse(paired), result);
  assert.equal(observed.archive_context_sha256, context.sha256);
  assert.equal(observed.source_score_sha256, sha256(paired));
  assert.equal(observed.strict_hits, 0);
  assert.deepEqual(observed.observations[0].evidence.source_gaps, []);
  const attached = observed.observations[0].evidence.review_sources
    .filter(source => source.state === 'archive_context');
  assert.deepEqual(attached.map(source => source.local_path).sort(), rows.map(source => source.local_path).sort());
});

test('scannable proof resolves exact cross-language routes without awarding strict hits', t => {
  const { root, row, binding, value, capture, run, json, write } = stagedPair(t);
  const sideFile = { path: 'frontend/index.ts', bytes: 4, sha256: sha256('x();') };
  assert.equal(scannableFollowUpPath(sideFile.path), true);
  assert.equal(scannableFollowUpPath('tests/frontend/index.ts'), false);
  assert.equal(scannableFollowUpPath('frontend/project.xml'), false);
  const pair = { ...value.cases[0], old: capture('old', undefined, true, []) };
  const bundle = { ...value, cases: [pair] };
  const primary = { ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false,
    file_hit: false, hunk_findings: [], fix_side_residual: [], version_assignments_only: true,
    ...patternCapturePins(binding.source_packets),
    file_coverage: scannedCoverage(binding.source_packets) };
  for (const side of ['old', 'fixed']) {
    for (const path of [sideFile.path, 'tests/frontend/index.ts']) {
      primary.file_coverage[side].push({ path, state: 'excluded', submitted: false,
        reason: 'outside_ecosystem_language' });
    }
  }
  const base = { schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
    manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 0 }, cases: [primary] };
  const pinned = (name, data) => { const pin = json(name, data); return { ...pin, path: join(root, pin.path) }; };
  const baseline = pinned('pattern.json', base);
  const supplemental = structuredClone(primary);
  mkdirSync(join(root, 'scannable'));
  const patch = write('scannable/diff.patch', `diff --git a/${sideFile.path} b/${sideFile.path}\n--- a/${sideFile.path}\n+++ b/${sideFile.path}\n@@ -1 +1 @@\n-x();\n+x();\n`);
  supplemental.diff_sha256 = patch.sha256;
  supplemental.hunk_hit = true;
  for (const side of ['old', 'fixed']) supplemental.source_packets[side].unshift(sideFile);
  supplemental.file_coverage = scannedCoverage(supplemental.source_packets);
  for (const side of ['old', 'fixed']) {
    const source_root = 'scannable/' + side;
    mkdirSync(join(root, source_root, 'frontend'), { recursive: true });
    const [primaryFile] = binding.source_packets[side];
    write(source_root + '/' + primaryFile.path, side === 'old' ? 'VALUE = 1\n' : 'VALUE = 2\n');
    write(source_root + '/' + sideFile.path, 'x();');
    const scanned = side === 'old' ? [primaryFile.path, sideFile.path] : [primaryFile.path];
    const results = [sideFile.path, primaryFile.path].map(uri => ({
      ruleId: 'fixture.javascript.review',
      locations: [{ physicalLocation: { artifactLocation: { uri },
        region: { startLine: 1, startColumn: 1, endColumn: 4 } } }],
    }));
    const sarif = json(source_root + '.sarif', { runs: [{ results }] });
    const native_report = json(source_root + '.coverage.json', { paths: { scanned } });
    supplemental.captures[side] = { source_root, sarif, native_report };
    Object.assign(supplemental.scan_sides[side],
      { report_sha256: sarif.sha256, coverage_report_sha256: native_report.sha256 });
  }
  const score = { ...base, scope: 'scannable', cases: [supplemental] };
  const scannable = pinned('scannable.json', score);
  const missing = run(bundle, baseline).pattern_join;
  assert.equal(missing.follow_up[0].next, 'resolve_source_routes');
  assert.equal(missing.follow_up[0].source_follow_up.length, 2);
  const result = run(bundle, { ...baseline, scannable }).pattern_join;
  const [evidence] = result.case_evidence;
  const routing = evidence.layers[1].source_routing;
  const verdict = evidence.layers.at(-1);
  assert.equal(result.combined_hunk_hits, 0);
  assert.equal(verdict.next, 'resolve_source_routes');
  assert.equal(evidence.scannable_score_sha256, scannable.sha256);
  assert.equal(routing.old.scannable_capture.sarif_sha256, supplemental.captures.old.sarif.sha256);
  for (const side of ['old', 'fixed']) {
    assert.deepEqual(routing[side].routes.find(r => r.path === 'tests/frontend/index.ts'), {
      path: 'tests/frontend/index.ts', state: 'pattern_policy_excluded', pattern_reason: 'test_path',
    });
  }
  assert.deepEqual(routing.old.routes.find(r => r.path === sideFile.path),
    { ...sideFile, state: 'pattern_parsed', scope: 'scannable' });
  const supplementalAlerts = { old: { sarif_sha256: supplemental.captures.old.sarif.sha256,
    alerts: [{ rule: 'javascript.review', path: sideFile.path, line: 1, span: [1, 0, 4],
      source_sha256: sideFile.sha256, on_registered_hunk: true, on_deleted_line: true,
      localization_diff_sha256: patch.sha256 }] } };
  assert.deepEqual(evidence.layers[2].cross_language_pattern_alerts, supplementalAlerts);
  assert.deepEqual(result.follow_up[0].cross_language_pattern_alerts, supplementalAlerts);
  assert.deepEqual(verdict.source_follow_up, [{ side: 'fixed', path: sideFile.path, state: 'cross_language' }]);
  const pairedPath = join(root, 'paired-output.json'), observationsPath = join(root, 'observations.json');
  const cli = spawnSync(process.execPath, [fileURLToPath(new URL('./recall_codeql_pairs.mjs', import.meta.url)),
    join(root, 'bundle.json'), pairedPath, '--pattern-score', baseline.path, '--pattern-score-sha256', baseline.sha256,
    '--scannable-score', scannable.path, '--scannable-score-sha256', scannable.sha256,
    '--observations-out', observationsPath], { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  const observed = JSON.parse(readFileSync(observationsPath));
  assert.equal(observed.source_score_sha256, sha256(readFileSync(pairedPath)));
  assert.equal(observed.strict_hits, 0);
  assert.deepEqual(observed.observations[0].evidence.scannable_follow_up, verdict.source_follow_up);
  assert.equal(observed.observations[0].evidence.scannable_detector_gaps, undefined);
  const defaultPair = (out, ...observerArgs) => spawnSync(process.execPath, [
    fileURLToPath(new URL('./recall_codeql_pairs.mjs', import.meta.url)), join(root, 'bundle.json'), out,
    '--pattern-score', baseline.path, '--pattern-score-sha256', baseline.sha256,
    '--scannable-score', scannable.path, '--scannable-score-sha256', scannable.sha256, ...observerArgs,
  ], { encoding: 'utf8' });
  const nextScore = join(root, 'follow-up.json');
  const replay = defaultPair(nextScore, '--prior-observations', observationsPath,
    '--prior-observations-sha256', sha256(readFileSync(observationsPath)));
  assert.equal(replay.status, 0, replay.stderr);
  const nextObservation = JSON.parse(readFileSync(nextScore + '.observations.json'));
  assert.equal(nextObservation.source_score_sha256, sha256(readFileSync(nextScore)));
  assert.equal(nextObservation.strict_hits, observed.strict_hits);
  assert.equal(nextObservation.reused_observations, 1);
  const invalidPrior = join(root, 'bad-observations.json');
  writeFileSync(invalidPrior, '{}');
  const refusedScore = join(root, 'refused.json');
  const refused = defaultPair(refusedScore, '--prior-observations', invalidPrior,
    '--prior-observations-sha256', sha256('{}'));
  assert.equal(refused.status, 2, refused.stderr);
  assert.match(refused.stderr, /Invalid prior observations/);
  assert.equal(existsSync(refusedScore), false);
  assert.equal(existsSync(refusedScore + '.observations.json'), false);
  assert.throws(() => run(bundle, { ...baseline, scannable: { ...scannable, sha256: '0'.repeat(64) } }),
    /Scannable score digest mismatch/);
  assert.throws(() => run(bundle, { ...baseline, scannable: pinned('wrong-engine.json',
    { ...score, engine: { executable_sha256: '0'.repeat(64) } }) }), /does not match the registered scanner/);
  const validPatch = readFileSync(join(root, patch.path));
  write(patch.path, 'changed diff');
  assert.throws(() => run(bundle, { ...baseline, scannable }), /Pattern review diff differs/);
  write(patch.path, validPatch);
  write('scannable/old/' + sideFile.path, 'y();');
  assert.throws(() => run(bundle, { ...baseline, scannable }),
    /report or source bytes differ from the pinned captures/);
  write('scannable/old/' + sideFile.path, 'x();');
  const fixedCoverage = json('scannable/fixed.coverage.json', { paths: { scanned:
    [binding.source_packets.fixed[0].path, sideFile.path] } });
  supplemental.captures.fixed.native_report = fixedCoverage;
  supplemental.scan_sides.fixed.coverage_report_sha256 = fixedCoverage.sha256;
  const complete = run(bundle, { ...baseline, scannable: pinned('complete-scannable.json', score) }).pattern_join;
  assert.equal(complete.follow_up[0].next, 'review_cross_language_change');
  assert.deepEqual(complete.follow_up[0].source_follow_up, []);
  assert.equal(complete.combined_hunk_hits, 0);

  const qualify = (rules, name) => {
    const traceRules = join(root, name + '.yml');
    writeFileSync(traceRules, rules);
    const ruleset_sha256 = sha256(rules);
    return run(bundle, {
      ...pinned(name + '-primary.json', { ...base, ruleset_sha256 }),
      scannable: pinned(name + '-scannable.json', { ...score, ruleset_sha256 }),
      traceRules,
    });
  };
  const rule = (cwe, language = 'javascript') => `rules:\n- id: javascript.review\n  languages: [${language}]\n  metadata:\n    cwe: ["${cwe}"]\n`;
  for (const [cwe, families, match] of [['CWE-89', ['sql'], true], ['CWE-78', ['cmd'], false],
    ['CWE-000', [], null]]) {
    const verified = qualify(rule(cwe), cwe);
    const labeled = verified.pattern_join;
    const proof = labeled.follow_up[0].cross_language_pattern_alerts;
    for (const side of ['old', 'fixed']) {
      const alert = proof[side].alerts[0];
      assert.deepEqual(alert.families, families);
      assert.equal(alert.registered_family_match, match);
      assert.equal(alert.source_sha256, sideFile.sha256);
    }
    const observed = investigateRecall(verified, scannable.sha256).observations[0].evidence;
    assert.deepEqual(observed.scannable_detector_gaps, match ? undefined : ['old', 'fixed'].map(side => ({
      side, path: sideFile.path, source_sha256: sideFile.sha256, missing_configured_families: ['sql'],
    })));
    if (!match) assert.equal(observed.follow_up, 'detector_evidence_needed');
    assert.equal(labeled.combined_hunk_hits, 0);
  }
  const generic = qualify(rule('CWE-89', 'generic'), 'generic');
  assert.equal(investigateRecall(generic, scannable.sha256).observations[0].evidence.scannable_detector_gaps, undefined);
});

test('unlocated extraction or parse errors block complete coverage', t => {
  for (const ecosystem of ['Go', 'NuGet', 'crates.io', 'PyPI']) {
    const [uri, success] = nativeFixtures[ecosystem];
    const { value, capture, run } = stagedPair(t, 'src', ecosystem);
    const fixed = capture('fixed', [{ executionSuccessful: true, toolExecutionNotifications: [
      { descriptor: { id: success }, locations: [{ physicalLocation: { artifactLocation: { uri } } }] },
      { descriptor: { id: ecosystem === 'PyPI' ? 'py/diagnostics/parse-error'
        : success.replace('successfully-extracted-files', 'extraction-errors') }, level: 'warning' },
    ] }]);
    const [scored] = run({ ...value, cases: [{ ...value.cases[0], fixed }] }).cases;
    assert.deepEqual(scored.native_coverage.fixed.extracted, [uri], ecosystem);
    assert.equal(scored.native_coverage.fixed.unlocated_extraction_errors, 1, ecosystem);
    assert.equal(scored.native_coverage.fixed.complete, false, ecosystem);
  }
});

test('C# compiler errors are scoped to bound files and unknown engine errors stay fatal', t => {
  const { value, capture, run } = stagedPair(t, 'src', 'NuGet');
  const [uri, extractionId] = nativeFixtures.NuGet;
  const at = path => [{ physicalLocation: { artifactLocation: { uri: path, uriBaseId: '%SRCROOT%' } } }];
  const error = 'cs/diagnostics/extraction-errors';
  const score = (id, path, executionSuccessful = true) => {
    const fixed = capture('fixed', [{ executionSuccessful, toolExecutionNotifications: [
      { descriptor: { id: extractionId }, locations: at(uri) },
      { descriptor: { id }, level: 'error', ...(path ? { locations: at(path) } : {}) },
    ] }]);
    return run({ ...value, cases: [{ ...value.cases[0], fixed }] }).cases[0].native_coverage.fixed;
  };
  assert.deepEqual(score(error, uri).parse_failed, [uri]);
  assert.equal(score(error, uri).complete, false);
  assert.equal(score(error, 'other.cs').complete, true);
  assert.equal(score(error).unlocated_extraction_errors, 1);
  assert.equal(score(error).complete, false);
  assert.throws(() => score('cli/query-failed', uri), /Unqualified CodeQL report/);
  assert.throws(() => score(error, 'other.cs', false), /Unqualified CodeQL report/);
});

test('Rust semantic extraction warnings block coverage even when both sides report extracted files', t => {
  for (const ecosystem of ['crates.io', 'PyPI']) {
    const [uri, extractionId] = nativeFixtures[ecosystem];
    const { value, capture, run } = stagedPair(t, 'src', ecosystem);
    const file = uri => [{ physicalLocation: { artifactLocation: { uri, uriBaseId: '%SRCROOT%' } } }];
    for (const warningPath of [uri, 'unrelated.rs', null]) {
      const fixed = capture('fixed', [{ executionSuccessful: true, toolExecutionNotifications: [
        { descriptor: { id: extractionId }, level: 'none', locations: file(uri) },
        { descriptor: { id: 'rust/diagnostics/extraction-warnings' },
          message: { text: 'Extraction warning with message semantic analyzer unavailable (no manifest found)' },
          ...(warningPath && { locations: file(warningPath) }) },
      ] }]);
      const [scored] = run({ ...value, cases: [{ ...value.cases[0], fixed }] }).cases;
      const coverage = scored.native_coverage.fixed;
      assert.deepEqual(coverage.extracted, [uri]);
      assert.equal(coverage.complete, ecosystem !== 'crates.io' || warningPath === 'unrelated.rs');
      assert.deepEqual(coverage.parse_failed, ecosystem === 'crates.io' && warningPath === uri ? [uri] : []);
      assert.equal(coverage.unlocated_extraction_errors, ecosystem === 'crates.io' && !warningPath ? 1 : undefined);
    }
  }
});

test('paired CodeQL scoring requires both revisions and verifies actual source archive bytes', t => {
  const { value, capture, inputSha256, run } = stagedPair(t);
  const receipt = run(value);
  assert.equal(receipt.scope, 'supplemental');
  assert.equal(receipt.reference_hunk_hits, 0);
  assert.equal(receipt.scored_pairs, 1);
  assert.equal(receipt.strict_hits_on_reference_misses, 1);
  assert.equal(receipt.deleted_line_hits, 1);
  assert.equal(receipt.fixed_hunk_residuals, 0);
  assert.equal(receipt.cases[0].input_sha256, inputSha256);
  assert.deepEqual(receipt.cases[0].hunk_matches, [['test/fixture.scope.detail', 'sample.py', 1]]);
  assert.equal(Object.hasOwn(receipt.cases[0], 'hunk_spans'), false);
  const pair = value.cases[0];
  const withPair = changed => ({ ...value, cases: [{ ...pair, ...changed }] });
  assert.throws(() => run(withPair({ old: pair.fixed })), /Native case or revision differs/);
  assert.throws(() => run(withPair({ old: { ...pair.old, archive: pair.fixed.archive } })), /Source archive packet bytes differ/);
  assert.throws(() => run(withPair({ old: { ...pair.old, archive_prefix: 'other' } })), /Source archive entry is missing/);
  assert.throws(() => run({ ...value, cases: [pair, pair] }), /Duplicate CodeQL advisory pair/);
  assert.throws(() => run({ ...value, manifest: { ...value.manifest, path: '../manifest.json' } }), /leaves the work directory/);
  assert.throws(() => run(withPair({ old: capture('old', []) })), /Unqualified CodeQL report/);
  assert.throws(() => run(withPair({ old: capture('old', [{ executionSuccessful: true,
    toolExecutionNotifications: [{ level: 'error' }] }]) })), /Unqualified CodeQL report/);
  assert.throws(() => run(withPair({ old: capture('old', undefined, false) })), /Native alert location is missing/);
});

test('native arithmetic findings require a pinned CWE-190 case label', t => {
  const queryTag = 'external/cwe/cwe-190';
  const { root, row, value, binding, json, run, capture } =
    stagedPair(t, 'src', 'NuGet', '', { cwe: 'CWE-190', queryTag });
  const pin = json('arithmetic-pattern.json', {
    schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
    manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 0 },
    cases: [{ ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false, file_hit: false,
      hunk_findings: [], fix_side_residual: [], ...patternCapturePins(binding.source_packets),
      file_coverage: scannedCoverage(binding.source_packets) }],
  });
  const pattern = { ...pin, path: join(root, pin.path) };
  const qualified = run(value, pattern).pattern_join;
  assert.equal(qualified.combined_hunk_hits, 1);
  assert.equal(qualified.eligible_native_additions, 1);
  assert.deepEqual(qualified.cases[0].arm_dispositions[0].case_family_queries,
    { overflow: [value.cases[0].query_id] });
  const fixed = capture('fixed', undefined, true, [{ startLine: 1 }]);
  const residual = run({ ...value, cases: [{ ...value.cases[0], fixed }] }, pattern).pattern_join;
  assert.equal(residual.combined_hunk_hits, 0);
  assert.equal(residual.cases[0].disposition, 'fixed_side_residual');
  assert.equal(residual.rule_evidence[0].strict_cases, 0);
  assert.equal(residual.rule_evidence[0].fixed_hunk_residual_cases, 1);
  const sql = stagedPair(t, 'src', 'NuGet', '', { queryTag });
  assert.throws(() => sql.run(sql.value), /CodeQL query family differs/);
});

test('native receipts keep old and fixed finding spans aligned with same-line matches', t => {
  const { value, capture, run } = stagedPair(t);
  const [pair] = value.cases;
  const left = { startLine: 1, startColumn: 1, endColumn: 4 };
  const right = { startLine: 1, startColumn: 7, endColumn: 9 };
  const unbounded = { startLine: 1 };
  const old = capture('old', undefined, true, [left, unbounded, right]);
  const fixed = capture('fixed', undefined, true, [right, left]);
  const [result] = run({ ...value, cases: [{ ...pair, old, fixed }] }).cases;
  const match = ['test/fixture.scope.detail', 'sample.py', 1];
  assert.deepEqual(result.hunk_matches, [match, match, match]);
  assert.deepEqual(result.hunk_spans, [[1, 0, 4], null, [7, 0, 9]]);
  assert.deepEqual(result.fixed_hunk_matches, [match, match]);
  assert.deepEqual(result.fix_side_residual_spans, [[7, 0, 9], [1, 0, 4]]);
});

test('CodeQL Java scoring requires complete classpath resolution on both revisions', t => {
  const { root, value, capture, run } = stagedPair(t, 'src', 'Maven');
  const [pair] = value.cases;
  const replay = (old = capture('old'), fixed = capture('fixed')) => run({ ...value, cases: [{ ...pair, old, fixed }] });
  const note = id => {
    const invocations = JSON.parse(readFileSync(join(root, pair.old.sarif.path), 'utf8')).runs[0].invocations;
    invocations[0].toolExecutionNotifications.push({ level: 'note', descriptor: { id } });
    return invocations;
  };
  const failed = note('java/autobuilder/buildless/classpath-from-tool-failed');
  assert.throws(() => replay(capture('old', failed)), /Unqualified CodeQL Java classpath for old/);
  assert.throws(() => replay(undefined, capture('fixed', failed)), /Unqualified CodeQL Java classpath for fixed/);
  const download = note('java/autobuilder/buildless/maven-download-failed');
  assert.equal(replay(capture('old', download)).scored_pairs, 1);
  const diagnostic = 'java/extractor/buildless/supplied-classpath-insufficient';
  const qualifiedFiles = replay(capture('old', note(diagnostic))).cases[0];
  assert.deepEqual(qualifiedFiles.fingerprints.old.java_classpath_diagnostics, [diagnostic]);
  assert.equal(qualifiedFiles.fingerprints.fixed.java_classpath_diagnostics, undefined);
  assert.equal(qualifiedFiles.native_coverage.old.complete, true);
  assert.equal(qualifiedFiles.native_coverage.fixed.complete, true);
});

test('CodeQL uses the same source-root resolution for indexed endpoints and trace steps', t => {
  const { root, value, json, run } = stagedPair(t, 'D_/workspace archive/src');
  const pair = value.cases[0];
  const raw = JSON.parse(readFileSync(join(root, pair.old.sarif.path), 'utf8'));
  const observation = JSON.parse(readFileSync(join(root, pair.old.observation.path), 'utf8'));
  const native = raw.runs[0];
  native.originalUriBaseIds = { '%SRCROOT%': { uri: 'file:///src/' } };
  native.artifacts = [{ location: { uri: 'file:///src/sample.py' } }];
  const result = native.results[0];
  const physical = result.locations[0].physicalLocation;
  physical.artifactLocation = { index: 0 };
  const review = () => {
    const sarif = json('locations.sarif', raw);
    const observed = json('locations.json', { ...observation, native_sha256: sarif.sha256 });
    return run({ ...value, cases: [{ ...pair, old: { ...pair.old, sarif, observation: observed } }] }).cases[0];
  };
  const direct = review();
  assert.equal(direct.hunk_hit, true);
  assert.equal(direct.fingerprints.old.archive_sha256, pair.old.archive.sha256);
  assert.equal(direct.fingerprints.fixed.sarif_sha256, pair.fixed.sarif.sha256);
  native.originalUriBaseIds['%SRCROOT%'].uri = 'file:///D:/workspace%20archive/src/';
  native.artifacts[0].location.uri = 'file:///D:/workspace%20archive/src/sample.py';
  assert.equal(review().hunk_hit, true);
  physical.artifactLocation = { uri: 'd:\\workspace archive\\src\\sample.py', index: 0 };
  assert.equal(review().hunk_hit, true);
  physical.artifactLocation = { uri: 'sample.py', uriBaseId: '%SRCROOT%', index: 0 };
  physical.region.startLine = 4;
  const step = (artifactLocation, startLine) => ({ location: { physicalLocation: {
    artifactLocation, region: { startLine },
  } } });
  result.codeFlows = [{ threadFlows: [{ locations: [
    step({ index: 0 }, 1), step({ uri: 'helper.py' }, 1), step({ uri: 'missing.py' }, 1),
    step({ uri: 'helper.py' }, 0), { location: { logicalLocations: [{ name: 'fixture' }] } },
  ] }] }];
  const traced = review();
  assert.equal(traced.hunk_hit, false);
  assert.equal(traced.trace_hit, true);
  assert.equal(traced.file_hit, true);
  assert.equal(traced.fingerprints.old.packet_list_sha256, direct.fingerprints.old.packet_list_sha256);
  assert.notEqual(traced.fingerprints.old.sarif_sha256, direct.fingerprints.old.sarif_sha256);
  assert.notEqual(traced.fingerprints.old.location_trace_sha256, direct.fingerprints.old.location_trace_sha256);
  assert.notEqual(traced.fingerprints.old.flow_trace_sha256, direct.fingerprints.old.flow_trace_sha256);
  assert.notEqual(traced.fingerprints.old.trace_sources_sha256, direct.fingerprints.old.trace_sources_sha256);
  assert.deepEqual(traced.fingerprints.old.trace_source_states, { archive_verified: 1, missing: 1, packet_verified: 1 });
  assert.equal(traced.fingerprints.old.trace_steps, 5);
  assert.equal(traced.fingerprints.old.nonphysical_trace_steps, 1);
  assert.equal(traced.fingerprints.old.invalid_trace_steps, 1);
  assert.equal(traced.fingerprints.old.traced_findings, 1);
  assert.deepEqual(traced.fingerprints.fixed, direct.fingerprints.fixed);
  physical.region.startLine = 1;
  result.codeFlows[0].threadFlows[0].locations.unshift(step({ uri: 'file:///external/dependency.py' }, 1));
  const directWithExternalTrace = review();
  assert.equal(directWithExternalTrace.hunk_hit, true);
  assert.deepEqual(directWithExternalTrace.hunk_matches, direct.hunk_matches);
  assert.equal(directWithExternalTrace.native_coverage.old.complete, true);
  assert.equal(directWithExternalTrace.fingerprints.old.unbound_trace_steps, 1);
  assert.notEqual(directWithExternalTrace.fingerprints.old.flow_trace_sha256, traced.fingerprints.old.flow_trace_sha256);
  assert.equal(directWithExternalTrace.fingerprints.old.trace_sources_sha256, traced.fingerprints.old.trace_sources_sha256);
  native.originalUriBaseIds['%DEPENDENCY%'] = { uri: 'file:///external/' };
  result.codeFlows[0].threadFlows[0].locations[0] = step({ uri: 'dependency.py', uriBaseId: '%DEPENDENCY%' }, 1);
  assert.equal(review().fingerprints.old.unbound_trace_steps, 1);
  result.codeFlows[0].threadFlows[0].locations[0] = step({ index: 1 }, 1);
  assert.equal(review().fingerprints.old.unbound_trace_steps, 1);
  physical.artifactLocation.uri = 'other.py';
  assert.throws(review, /inline and indexed artifacts disagree/);
  physical.artifactLocation = { index: 1 };
  assert.throws(review, /artifact index is absent/);
  physical.artifactLocation = { uri: 'file:///other/sample.py' };
  assert.throws(review, /Untrusted native source root/);
  physical.artifactLocation = { uri: 'file:///D:/workspace%20archive/src-sibling/sample.py' };
  assert.throws(review, /Untrusted native source root/);
  physical.artifactLocation = { uri: 'file:///src/%2e%2e/sample.py' };
  assert.throws(review, /Invalid native source path/);
  physical.artifactLocation = { uri: 'file:///src/sub%5Csample.py' };
  assert.throws(review, /Invalid native source path/);
});

test('cross-file evidence requires one ordered, archive-verified thread to the reported sink', t => {
  const { root, value, json, run } = stagedPair(t);
  const pair = value.cases[0];
  const position = (uri, startLine = 1) => ({ physicalLocation: { artifactLocation: { uri }, region: { startLine } } });
  const finding = (...threads) => ({ ruleId: pair.query_id, locations: [position('helper.py')],
    codeFlows: [{ threadFlows: threads.map(thread => ({ locations: thread.map(location => ({ location })) })) }] });
  const captured = (side, results) => {
    const capture = pair[side];
    const report = JSON.parse(readFileSync(join(root, capture.sarif.path), 'utf8'));
    const binding = JSON.parse(readFileSync(join(root, capture.observation.path), 'utf8'));
    report.runs[0].results = results;
    const sarif = json(side + '.cross-file.sarif', report);
    const observation = json(side + '.cross-file.json', { ...binding, native_sha256: sarif.sha256,
      reported_alerts: results.length });
    return { ...capture, sarif, observation };
  };
  const score = (old, fixed = []) => run({ ...value, cases: [{ ...pair,
    old: captured('old', [old]), fixed: captured('fixed', fixed) }] });
  const anchor = position('sample.py');
  const sink = position('helper.py');
  const receipt = score(finding([anchor, sink]));
  assert.equal(receipt.strict_hunk_hits, 0);
  assert.equal(receipt.changed_file_hits, 0);
  assert.equal(receipt.cross_file_trace_hits, 1);
  assert.deepEqual(receipt.cases[0].anchored_trace_matches, receipt.cases[0].cross_file_trace_matches);
  assert.deepEqual(receipt.cases[0].cross_file_trace_matches, [{
    rule: pair.query_id, sink: { path: 'helper.py', line: 1 }, anchor: { path: 'sample.py', line: 1, on_deleted_line: true },
    source_paths: ['helper.py', 'sample.py'], fixed_sink_residual: false,
  }]);
  assert.equal(score(finding([anchor, sink]), [finding()]).cases[0].cross_file_trace_matches[0].fixed_sink_residual, true);
  const mixedAnchor = position('sample.py');
  mixedAnchor.physicalLocation.region.charOffset = 0;
  const mixed = score(finding([mixedAnchor, sink]));
  assert.equal(mixed.cases[0].fingerprints.old.invalid_trace_steps, 1);
  assert.equal(mixed.cross_file_trace_hits, 0);
  assert.equal(Object.hasOwn(mixed.cases[0], 'anchored_trace_matches'), false);
  for (const trace of [finding([anchor], [sink]), finding([sink, anchor]),
    finding([position('sample.py', 2), sink]), finding([anchor, position('missing.py'), sink]),
    finding([anchor, position('file:///external/dependency.py'), sink])]) {
    const invalid = score(trace);
    assert.equal(invalid.cross_file_trace_hits, 0);
    assert.equal(Object.hasOwn(invalid.cases[0], 'anchored_trace_matches'), false);
  }
});

test('native and pattern hits join only on identical evidence and are counted once', t => {
  const { root, row, value, binding, capture, json, run } = stagedPair(t);
  const base = { ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false, file_hit: false, hunk_findings: [],
    ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets), fix_side_residual: [] };
  const score = (candidate, summary = {}) => {
    const pins = json('pattern-score.json', {
      schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
      manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
      engine: { executable_sha256: 'e'.repeat(64) },
      summary: { cases: 1, hunk_hits: Number(candidate.hunk_hit), file_hits: Number(candidate.file_hit), ...summary },
      cases: [candidate],
    });
    return { ...pins, path: join(root, pins.path) };
  };
  const joined = (candidate, bundle = value) => run(bundle, score(candidate)).pattern_join;
  const detected = joined(base);
  assert.equal(detected.eligible_native_additions, 1);
  assert.equal(detected.native_extraction_complete_pairs, 1);
  assert.equal(detected.observed_union_hunk_hits, 1);
  assert.equal(detected.observed_union_file_hits, 1);
  assert.equal(detected.case_evidence.length, 1);
  assert.deepEqual(detected.case_evidence[0].layers[1].pattern_captures, { old: 'report_pinned', fixed: 'report_pinned' });
  assert.equal(detected.case_evidence[0].native_bundles[0], detected.case_evidence[0].cohort_sha256);
  const lost = joined({ ...base, captures: { old: base.captures.old } });
  assert.equal(lost.eligible_native_additions, 0);
  assert.equal(lost.case_evidence[0].layers[1].pattern_captures.fixed, 'missing_capture');
  assert.equal(lost.follow_up[0].next, 'resolve_pattern_coverage');
  const mismatched = joined({ ...base, captures: { ...base.captures, fixed: {
    ...base.captures.fixed, sarif: { ...base.captures.fixed.sarif, sha256: '0'.repeat(64) },
  } } });
  assert.equal(mismatched.eligible_native_additions, 0);
  assert.equal(mismatched.case_evidence[0].layers[1].pattern_captures.fixed, 'unverified_capture');
  const found = joined({ ...base, outcome: 'hit', hunk_hit: true, file_hit: true,
    hunk_findings: [['test/rule', 'sample.py', 1], ['test/other-rule', 'sample.py', 1],
      ['test/rule', 'sample.py', 2]] });
  assert.equal(found.cases[0].disposition, 'overlap');
  assert.equal(found.combined_hunk_hits, 1);
  assert.equal(found.observed_union_file_hits, 1);
  assert.equal(found.eligible_native_additions, 0);
  assert.deepEqual(found.rule_evidence, ['test/other-rule', 'test/rule'].map(rule => ({
    lane: 'pattern', rule, strict_cases: 1, review_cases: 0, fixed_hunk_residual_cases: 0,
  })));
  assert.equal(joined({ ...base, fix_side_residual: [['test/rule', 'sample.py', 1]] }).cases[0].disposition,
    'fixed_side_residual');
  for (const old of [undefined, [], [{ ...base.file_coverage.old[0], sha256: '0'.repeat(64) }]]) {
    const unresolvedOld = joined({ ...base, file_coverage: { ...base.file_coverage, old } });
    assert.equal(unresolvedOld.cases[0].disposition, 'old_coverage_unresolved');
    assert.equal(unresolvedOld.eligible_native_additions, 0);
  }
  assert.equal(joined({ ...base, file_coverage: { ...base.file_coverage, fixed: [] } }).cases[0].disposition,
    'fixed_coverage_unresolved');
  const [fixed] = base.file_coverage.fixed;
  assert.equal(joined({ ...base, file_coverage: { ...base.file_coverage, fixed: [fixed, fixed] } }).cases[0].disposition,
    'fixed_coverage_unresolved');
  assert.throws(() => joined({ ...base, diff_sha256: '0'.repeat(64) }), /Pattern case input differs/);
  assert.throws(() => run(value, { ...score(base), sha256: '0'.repeat(64) }), /Pattern score digest mismatch/);
  assert.throws(() => run(value, score(base, { file_hits: 1 })), /Pattern hit count differs/);

  const pair = value.cases[0];
  const note = (id, uri = 'sample.py') => ({ descriptor: { id },
    locations: [{ physicalLocation: { artifactLocation: { uri } } }] });
  for (const notifications of [
    [note('py/baseline/expected-extracted-files')],
    [note('rb/diagnostics/successfully-extracted-files')],
    [note('unexpected/py/diagnostics/successfully-extracted-files')],
    [note('py/diagnostics/successfully-extracted-files', 'other.py')],
    [note('py/diagnostics/successfully-extracted-files'), note('py/extractor/parse-error')],
  ]) {
    const fixed = capture('fixed', [{ executionSuccessful: true, toolExecutionNotifications: notifications }]);
    const observed = joined(base, { ...value, cases: [{ ...pair, fixed }] });
    assert.equal(observed.cases[0].disposition, 'native_extraction_unresolved');
    assert.equal(observed.native_extraction_complete_pairs, 0);
    assert.deepEqual(observed.case_evidence[0].layers[2].native_detector_pairing,
      { paired_families: [], missing_families: ['sql'] });
    assert.equal(observed.observed_union_hunk_hits, 1);
    assert.equal(observed.combined_hunk_hits, 0);
  }
  capture('fixed');
  const nativeReport = JSON.parse(readFileSync(join(root, pair.old.sarif.path), 'utf8'));
  nativeReport.runs[0].results[0].locations[0].physicalLocation.region.startLine = 4;
  const sarif = json('file-only.sarif', nativeReport);
  const originalObservation = JSON.parse(readFileSync(join(root, pair.old.observation.path), 'utf8'));
  const observation = json('file-only.json', { ...originalObservation, native_sha256: sarif.sha256 });
  const fileOnly = { ...value, cases: [{ ...pair, old: { ...pair.old, sarif, observation } }] };
  const fileMatch = joined(base, fileOnly);
  assert.equal(fileMatch.observed_union_hunk_hits, 0);
  assert.equal(fileMatch.observed_union_file_hits, 1);
  assert.equal(fileMatch.eligible_native_additions, 0);
  assert.equal(fileMatch.cases[0].disposition, 'native_miss');
  const incompleteFixed = capture('fixed', [{ executionSuccessful: true, toolExecutionNotifications: [] }]);
  const unfinishedFileOnly = { ...fileOnly, cases: [{ ...fileOnly.cases[0], fixed: incompleteFixed }] };
  const unresolvedFileOnly = joined(base, unfinishedFileOnly);
  assert.equal(unresolvedFileOnly.cases[0].disposition, 'native_extraction_unresolved');
  assert.equal(unresolvedFileOnly.native_extraction_complete_pairs, 0);
  assert.equal(unresolvedFileOnly.eligible_native_additions, 0);
  assert.equal(unresolvedFileOnly.combined_hunk_hits, 0);
  assert.equal(joined({ ...base, fix_side_residual: [['test/rule', 'sample.py', 1]] },
    { ...value, cases: [{ ...pair, fixed: incompleteFixed }] }).cases[0].disposition, 'fixed_side_residual');
  capture('fixed');
  assert.equal(joined({ ...base, file_hit: true }, fileOnly).observed_union_file_hits, 1);

  const result = nativeReport.runs[0].results[0];
  result.locations[0].physicalLocation.region.startLine = 1;
  result.codeFlows = [{ threadFlows: [{ locations: [{ location: { physicalLocation: {
    artifactLocation: { uri: 'missing.py' }, region: { startLine: 1 },
  } } }] }] }];
  const missingSarif = json('missing-source.sarif', nativeReport);
  const missingObservation = json('missing-source.json', { ...originalObservation, native_sha256: missingSarif.sha256 });
  const missingSource = { ...value, cases: [{ ...pair, old: {
    ...pair.old, sarif: missingSarif, observation: missingObservation,
  } }] };
  const unresolved = joined(base, missingSource);
  assert.equal(unresolved.observed_union_hunk_hits, 1);
  assert.equal(unresolved.eligible_native_additions, 0);
  assert.equal(unresolved.cases[0].disposition, 'native_trace_source_unresolved');
});

test('paired strict evidence groups shared findings and preserves distinct spans', t => {
  const { root, row, value, binding, capture, json, run } = stagedPair(t);
  const alias = { ...row, ghsa: 'GHSA-5555-6666-7777' };
  const manifestCases = [row, alias];
  const cases = manifestCases.map(entry => ({ ...binding, ...entry, status: 'scored', outcome: 'hit', hunk_hit: true,
    file_hit: true, hunk_findings: [['fixture.sql', 'sample.py', 1]], hunk_spans: [[1, 0, 2]], fix_side_residual: [],
    ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) }));
  const manifest = json('registry.json', { cases: manifestCases, cases_sha256: caseDigest(manifestCases) });
  const reference = json('paired-reference.json', {
    schema: 'factory.recall-exposed-run-readback.v1', manifest_sha256: manifest.sha256,
    manifest_cases_sha256: caseDigest(manifestCases), candidate: { registered: 2, hunk_hits: 0 },
    cases: cases.map(({ ghsa, revisions, source_packets, diff_sha256, changed_files_sha256 }) => ({
      advisory: ghsa, after: 'miss', input_sha256: sha256(JSON.stringify(sortKeys({
        ghsa, revisions, source_packets, diff_sha256, changed_files_sha256,
      }))),
    })),
  });
  const bundle = { ...value, manifest, reference, cases: [{ ...value.cases[0], old: capture('old', undefined, true, []) }] };
  const score = () => {
    const pin = json('pattern.json', { schema: 'factory.recall-result.v1', scope: 'ecosystem',
      manifest_sha256: manifest.sha256, manifest_cases_sha256: caseDigest(manifestCases),
      ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64), engine: { executable_sha256: 'e'.repeat(64) },
      summary: { cases: 2, file_hits: 2, hunk_hits: 2 }, cases });
    return run(bundle, { ...pin, path: join(root, pin.path) }).pattern_join;
  };
  const shared = score();
  assert.equal(shared.combined_hunk_hits, 2);
  assert.equal(shared.distinct_strict_evidence_hits, 1);
  assert.deepEqual(shared.shared_strict_evidence[0].advisories.map(entry => entry.advisory), [row.ghsa, alias.ghsa]);
  for (const span of [[2, 0, 4], null]) {
    cases[1].hunk_spans = [span];
    const separate = score();
    assert.equal(separate.combined_hunk_hits, 2);
    assert.equal(separate.distinct_strict_evidence_hits, 2);
    assert.deepEqual(separate.shared_strict_evidence, []);
  }
});

test('paired join credits a PHP finding only with same-rule coverage and a clean fixed side', t => {
  const { root, row, binding, value, capture, json, write, run } = stagedPair(t);
  const php = { ...row, ghsa: 'GHSA-5555-6666-7777', ecosystem: 'Packagist' };
  const sample = 'example.php', rule = 'php.request-sql-injection';
  mkdirSync(join(root, 'php', 'old'), { recursive: true });
  const diff = write('php/diff.patch', 'diff --git a/example.php b/example.php\n--- a/example.php\n+++ b/example.php\n@@ -1 +1 @@\n-old\n+new\n');
  const changes = write('php/changes.z', `M\0${sample}\0`);
  const packets = { old: [{ path: sample, bytes: 4, sha256: sha256('old\n') }],
    fixed: [{ path: sample, bytes: 4, sha256: sha256('new\n') }] };
  const phpBinding = { ...binding, ghsa: php.ghsa, source_packets: packets, diff_sha256: diff.sha256,
    changed_files_sha256: changes.sha256 };
  const input = sha256(JSON.stringify(sortKeys(phpBinding)));
  const manifestCases = [row, php];
  const casesSha = caseDigest(manifestCases);
  const manifest = json('php-registry.json', { cases: manifestCases, cases_sha256: casesSha });
  const prior = JSON.parse(readFileSync(join(root, value.reference.path), 'utf8'));
  const reference = json('php-reference.json', { ...prior, manifest_sha256: manifest.sha256,
    manifest_cases_sha256: casesSha, candidate: { registered: 2, hunk_hits: 0 },
    cases: [...prior.cases, { advisory: php.ghsa, after: 'miss', input_sha256: input }] });
  const bundle = { ...value, manifest, reference, cases: [{ ...value.cases[0], old: capture('old', undefined, true, []) }] };
  const profilePath = fileURLToPath(new URL('../deploy/deep-adapters/profiles/semgrep-php-interfile-extended.json', import.meta.url));
  const profileBytes = readFileSync(profilePath);
  const profile = JSON.parse(profileBytes);
  const rulesPath = join(root, 'php-rules.json');
  const baseline = fileURLToPath(new URL('../deploy/deep-adapters/rules/semgrep-pattern-limited.yml', import.meta.url));
  const build = spawnSync(process.env.CF_RECALL_PYTHON ?? 'python', ['-c',
    'import sys; from factoryline.deep_audit_attestation import _build_php_interfile_rules; _build_php_interfile_rules(*sys.argv[1:])',
    baseline, profilePath, rulesPath], { encoding: 'utf8' });
  assert.equal(build.status, 0, build.stderr ?? build.error?.message);
  const profileSha = sha256(profileBytes), imageId = 'sha256:' + 'a'.repeat(64);
  const worker = json('php-worker.json', { schema: 'factory.php-interfile-verification.v1', state: 'PASS',
    profile_sha256: profileSha, image_id: imageId });
  const planCase = { advisory: php.ghsa, input_sha256: input, revisions: binding.revisions, cwes: php.cwes,
    diff_sha256: diff.sha256, prepared_sha256: 'b'.repeat(64) };
  const absolute = pin => ({ ...pin, path: join(root, pin.path) });
  const plan = absolute(json('php-plan.json', { schema: 'factory.recall-php-interfile-plan.v1', manifest_sha256: manifest.sha256,
    image_id: imageId, profile_sha256: profileSha, worker_qualification_sha256: worker.sha256,
    ruleset_sha256: profile.ruleset_sha256, tool_version: profile.tool_version, cases: [planCase] }));
  const adapter = json('php-adapter.json', { artifacts: { 'native.json': { version: '2.1.0',
    runs: [{ invocations: [{ executionSuccessful: true }] }] }, 'coverage.json': {
    semgrep_rule_execution: { ruleset_base64: readFileSync(rulesPath).toString('base64') },
  } } });
  const contract = json('php-contract.json', {});
  const extractionCase = { advisory: php.ghsa, input_sha256: input,
    ...Object.fromEntries(Object.entries(binding.revisions).map(([side, revision]) => [side, { revision, adapter, contract }])) };
  const patternRows = manifestCases.map((registration, index) => {
    const source = index ? phpBinding : binding;
    const proof = patternCapturePins(source.source_packets);
    if (index) proof.captures.old.source_root = 'php/old';
    return { ...source, ...registration, status: 'scored', outcome: 'miss', hunk_hit: false, file_hit: false,
      hunk_findings: [], fix_side_residual: [], ...proof,
      file_coverage: scannedCoverage(source.source_packets) };
  });
  const patternPin = absolute(json('php-pattern.json', { schema: 'factory.recall-result.v1', scope: 'ecosystem',
    manifest_sha256: manifest.sha256, manifest_cases_sha256: casesSha, ruleset_sha256: 'c'.repeat(64),
    profile_sha256: 'd'.repeat(64), engine: { executable_sha256: 'e'.repeat(64) },
    summary: { cases: 2, file_hits: 0, hunk_hits: 0 }, cases: patternRows }));
  const extraction = absolute(json('php-extraction.json', { schema: 'factory.recall-php-extraction.v1',
    score_sha256: patternPin.sha256, worker, cases: [extractionCase] }));
  const original = childProcess.spawnSync;
  const finding = [rule, sample, 1, 1, 1, 3];
  const oldRules = [rule];
  const sources = { [rule]: [sample] };
  for (const [fixed, fixedSources, fixedRules, expected] of [
    [[], sources, oldRules, 1], [[finding], sources, oldRules, 0], [[], {}, oldRules, 0], [[], {}, ['other'], null],
  ]) {
    childProcess.spawnSync = (command, args, options) => args[2]?.includes('PHP adapter identity differs')
      ? { status: 0, stdout: JSON.stringify([{ advisory: php.ghsa, sides: { old: { sarif_sha256: 'a'.repeat(64) }, fixed: { sarif_sha256: 'b'.repeat(64) } },
        findings: { old: [finding], fixed },
        rule_ids: { old: oldRules, fixed: fixedRules }, rule_sources: { old: sources, fixed: fixedSources } }]) }
      : original(command, args, options);
    syncBuiltinESMExports();
    try {
      const score = () => run(bundle, { ...patternPin, phpNativePlan: plan, phpExtraction: extraction }).pattern_join;
      if (expected === null) {
        assert.throws(score, /PHP detector inventory differs/);
        continue;
      }
      const joined = score();
      assert.equal(joined.eligible_php_additions, expected);
      assert.equal(joined.combined_hunk_hits, expected);
      assert.equal(joined.distinct_strict_evidence_hits, expected);
      const verdict = joined.case_evidence.find(entry => entry.advisory === php.ghsa).layers.at(-1);
      assert.equal(verdict.counted_in_strict_recall, Boolean(expected));
      assert.equal(joined.rule_evidence.find(entry => entry.rule === rule)?.strict_cases ?? 0, expected);
      if (expected) {
        assert.equal(verdict.next, null);
        const relative = ({ path, sha256 }) => ({ path: basename(path), sha256 });
        const member = { plan: relative(plan), capture: relative(extraction) };
        const phpCohort = bundles => absolute(json('php-cohort.json',
          { schema: 'factory.recall-php-extraction-cohort.v1', bundles }));
        const grouped = bundles => run(bundle, { ...patternPin, phpExtraction: phpCohort(bundles) }).pattern_join;
        const aggregated = grouped([member]);
        assert.equal(aggregated.eligible_php_additions, expected);
        assert.equal(aggregated.php_source_extraction.verified_pairs, 1);
        assert.deepEqual(aggregated.case_evidence, joined.case_evidence);
        assert.throws(() => grouped([member, member]), /Duplicate PHP extraction case/);
        assert.throws(() => grouped([{ ...member, plan: { ...member.plan, sha256: 'f'.repeat(64) } }]),
          /Artifact fingerprint differs/);
      }
    } finally {
      childProcess.spawnSync = original;
      syncBuiltinESMExports();
    }
  }
});

test('registered CodeQL plans reconcile the exact query set and keep absent cases visible', t => {
  const { root, row, value, binding, inputSha256, json, write, run } = stagedPair(t);
  const pair = value.cases[0];
  const unobserved = { ...row, ghsa: 'GHSA-3333-4444-5555', cwes: ['CWE-295'] };
  const unsupported = { ...row, ghsa: 'GHSA-4444-5555-6666', ecosystem: 'npm' };
  const alias = { ...row, ghsa: 'GHSA-5555-6666-7777' };
  const divergent = { ...row, ghsa: 'GHSA-6666-7777-8888' };
  const reuse = (registration, packets = binding.source_packets) => {
    const input = { ...binding, ghsa: registration.ghsa, source_packets: packets };
    const prepared = json(registration.ghsa + '.json',
      { ...input, status: 'ready', case_sha256: caseDigest([registration]) });
    return { observation: { advisory: registration.ghsa, after: 'miss', input_sha256: sha256(JSON.stringify(sortKeys(input))) },
      row: { advisory: registration.ghsa, prepared, capture_reused_from: row.ghsa } };
  };
  const linked = reuse(alias);
  const wrongFamily = reuse(unobserved);
  const noWorker = reuse(unsupported);
  const wrongSource = reuse(divergent, { ...binding.source_packets,
    old: [{ ...binding.source_packets.old[0], sha256: 'f'.repeat(64) }] });
  const cases = [row, unobserved, unsupported, alias, divergent];
  const manifest = json('registry.json', { cases, cases_sha256: caseDigest(cases) });
  const previous = JSON.parse(readFileSync(join(root, value.reference.path), 'utf8'));
  const reference = json('registered-reference.json', { ...previous, candidate: { registered: 5, hunk_hits: 0 },
    manifest_sha256: manifest.sha256, manifest_cases_sha256: caseDigest(cases),
    cases: [...previous.cases, ...[noWorker, wrongFamily, linked, wrongSource].map(item => item.observation)] });
  const extra = { id: 'test/other-family',
    source: write('extra.ql', '/**\n * @id test/other-family\n * @tags external/cwe/cwe-079\n */\n') };
  const queries = [{ id: pair.query_id, source: pair.query }, extra];
  const plan = json('plan.json', { schema: 'factory.recall-codeql-plan.v1', engine_version: value.engine_version,
    manifest_sha256: manifest.sha256, reference_sha256: reference.sha256, policies: [{ ecosystem: 'PyPI', queries }],
    advisory_schedule: [row, unobserved, alias, divergent].map(item => item.ghsa) });
  const queries_sha256 = caseDigest(queries.map(({ id, source }) => ({ id, sha256: source.sha256 })));
  const addOldSpan = scan => Object.assign(scan.runs[0].results[0].locations[0].physicalLocation.region,
    { startColumn: 1, endColumn: 2 });
  const capture = (side, complete = true, alternateFixedPath = '') => {
    const raw = JSON.parse(readFileSync(join(root, pair[side].sarif.path), 'utf8'));
    if (side === 'old') addOldSpan(raw);
    const run = raw.runs[0];
    if (complete) {
      run.tool.driver.rules.push({ id: extra.id, properties: { tags: ['external/cwe/cwe-079'] } });
      if (side === 'old' && alternateFixedPath) run.results[0].ruleId = extra.id;
      if (side === 'fixed') run.results = [{ ruleId: extra.id, locations: [
        { physicalLocation: { artifactLocation: { uri: alternateFixedPath || 'sample.py' }, region: { startLine: 1 } } },
      ] }];
    }
    const name = (complete ? 'plan-' : 'incomplete-plan-') + side + alternateFixedPath;
    const sarif = json(name + '.sarif', raw);
    const prior = JSON.parse(readFileSync(join(root, pair[side].observation.path), 'utf8'));
    const observation = json(name + '.json', { ...prior, plan_sha256: plan.sha256,
      queries_sha256, native_sha256: sarif.sha256, reported_alerts: run.results.length });
    return { ...pair[side], sarif, observation };
  };
  const bundle = { ...value, schema: 'factory.recall-codeql-pairs.v2', manifest, reference, plan,
    cases: [{ ...pair, old: capture('old'), fixed: capture('fixed') }] };
  const scored = run(bundle);
  assert.equal(scored.scope, 'registered-codeql-plan');
  assert.equal(scored.planned_cases, 4);
  assert.deepEqual(scored.unobserved_advisories, [unobserved.ghsa, alias.ghsa, divergent.ghsa]);
  assert.deepEqual(scored.unsupported_advisories, [unsupported.ghsa]);
  assert.deepEqual(scored.uncovered_advisory_families, [{ advisory: unobserved.ghsa, families: ['tls'] }]);
  assert.equal(scored.strict_hunk_hits, 1);
  assert.equal(scored.fixed_hunk_residuals, 0);
  assert.equal(scored.cases[0].native_alerts.fixed, 1);
  assert.equal(scored.cases[0].input_sha256, inputSha256);
  const alternate = path => run({ ...bundle, cases: [{ ...pair,
    old: capture('old', true, path), fixed: capture('fixed', true, path) }] });
  const unrelatedFixed = alternate('helper.py');
  const [candidate] = unrelatedFixed.cases[0].native_family_alerts.alternate_family_changed_files;
  assert.equal(candidate.path, 'sample.py');
  assert.equal(candidate.fixed_rule_path_absent, true);
  assert.equal(unrelatedFixed.strict_hunk_hits, 0);
  assert.equal(alternate('sample.py').cases[0].native_family_alerts.alternate_family_changed_files, undefined);
  const withReuse = run({ ...bundle, cases: [linked.row, ...bundle.cases] });
  assert.equal(withReuse.scored_pairs, 2);
  assert.equal(withReuse.captured_pairs, 1);
  assert.equal(withReuse.reused_capture_pairs, 1);
  assert.equal(withReuse.strict_hunk_hits, 2);
  assert.equal(withReuse.cases[0].capture_reused_from, row.ghsa);
  assert.equal(withReuse.cases[0].input_sha256, linked.observation.input_sha256);
  assert.deepEqual(withReuse.cases[0].fingerprints, withReuse.cases[1].fingerprints);
  for (const item of [{ ...linked.row, old: pair.old }, { ...linked.row, capture_reused_from: alias.ghsa }]) {
    assert.throws(() => run({ ...bundle, cases: [...bundle.cases, item] }), /directly captured pair/);
  }
  assert.throws(() => run({ ...bundle, cases: [...bundle.cases, wrongFamily.row] }), /scored families differ/);
  assert.throws(() => run({ ...bundle, cases: [...bundle.cases, wrongSource.row] }), /source inputs differ/);
  const frozenPlan = JSON.parse(readFileSync(join(root, plan.path), 'utf8'));
  const truncated = json('truncated.json', { ...frozenPlan, advisory_schedule: [row.ghsa] });
  assert.throws(() => run({ ...bundle, plan: truncated }), /schedule omits or adds registered cases/);
  assert.throws(() => run({ ...bundle, cases: [{ ...bundle.cases[0], fixed: capture('fixed', false) }] }),
    /CodeQL query inventory or alert count differs/);

  const aliasCapture = side => {
    const observed = JSON.parse(readFileSync(join(root, pair[side].observation.path), 'utf8'));
    const raw = JSON.parse(readFileSync(join(root, pair[side].sarif.path), 'utf8'));
    if (side === 'old') addOldSpan(raw);
    const sarif = json('supplemental-' + side + '.sarif', raw);
    return { ...pair[side], sarif, observation: json('supplemental-' + side + '.json',
      { ...observed, case: alias.ghsa, native_sha256: sarif.sha256 }) };
  };
  const supplemental = json('supplemental.json', { ...value, manifest, reference,
    cases: [{ ...pair, advisory: alias.ghsa, prepared: linked.row.prepared,
      old: aliasCapture('old'), fixed: aliasCapture('fixed') }] });
  const registered = json('registered.json', bundle);
  const cohort = { schema: 'factory.recall-codeql-cohort.v1', bundles: [registered, supplemental] };
  const runWithProcessCount = (overflow = false) => {
    const originalSpawn = childProcess.spawnSync;
    const launches = [];
    childProcess.spawnSync = (command, argv, options) => {
      const groups = JSON.parse(options.input);
      const size = Array.isArray(groups[0]) ? groups.length : 1;
      launches.push(size);
      if (overflow && size > 1) return originalSpawn(command, argv, { ...options, maxBuffer: 1 });
      return originalSpawn(command, argv, options);
    };
    syncBuiltinESMExports();
    try {
      return { score: run(cohort), launches };
    } finally {
      childProcess.spawnSync = originalSpawn;
      syncBuiltinESMExports();
    }
  };
  const { score: combined, launches } = runWithProcessCount();
  assert.deepEqual(launches, [2]);
  const fallback = runWithProcessCount(true);
  assert.deepEqual(fallback.launches, [2, 1, 1]);
  assert.deepEqual(fallback.score, combined);
  assert.equal(combined.schema, 'factory.recall-codeql-cohort-score.v1');
  assert.equal(combined.registered_cases, 5);
  assert.equal(combined.captured_pairs, 2);
  assert.equal(combined.strict_hunk_hits, 2);
  assert.deepEqual(combined.unscored_advisories, [unobserved.ghsa, unsupported.ghsa, divergent.ghsa]);
  assert.deepEqual(combined.cases.map(row => row.native_bundle_sha256), [registered.sha256, supplemental.sha256]);
  assert.equal(combined.bundles[0].plan_sha256, plan.sha256);
  const supplied = new Map([[row.ghsa, binding], ...[noWorker, wrongFamily, linked, wrongSource].map(item =>
    [item.observation.advisory, JSON.parse(readFileSync(join(root, item.row.prepared.path), 'utf8'))])]);
  const pattern = json('routing-pattern.json', {
    schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: manifest.sha256,
    manifest_cases_sha256: caseDigest(cases), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 5, hunk_hits: 0, file_hits: 0 },
    cases: cases.map(entry => {
      const input = supplied.get(entry.ghsa);
      return { ...input, ...entry, status: 'scored', outcome: 'miss', hunk_hit: false, file_hit: false,
        hunk_findings: [], fix_side_residual: [], ...patternCapturePins(input.source_packets), file_coverage: scannedCoverage(input.source_packets) };
    }),
  });
  const routed = run({ ...cohort, schema: 'factory.recall-codeql-cohort.v2' }, { ...pattern, path: join(root, pattern.path) });
  const observation = investigateRecall(routed, sha256(JSON.stringify(routed)));
  assert.equal(observation.strict_hits, 2);
  assert.equal(observation.distinct_strict_evidence_hits, 1);
  assert.equal(routed.pattern_join.combined_hunk_hits, 2);
  assert.equal(routed.pattern_join.distinct_strict_evidence_hits, 1);
  assert.deepEqual(routed.pattern_join.shared_strict_evidence[0].advisories.map(entry => entry.advisory), [row.ghsa, alias.ghsa]);
  assert.equal(routed.pattern_join.observed_union_hunk_hits, 2);
  assert.deepEqual(routed.cases[0].arms[0].detector_arm.case_family_queries, { sql: [pair.query_id] });
  assert.deepEqual(routed.pattern_join.follow_up.map(({ advisory, next, plan_sha256s }) => [advisory, next, plan_sha256s]), [
    [unobserved.ghsa, 'native_family_unmapped', []],
    [unsupported.ghsa, 'no_registered_native_plan', []],
    [divergent.ghsa, 'capture_registered_pair', [plan.sha256]],
  ]);
  assert.equal(routed.pattern_join.follow_up.at(-1).input_sha256, wrongSource.observation.input_sha256);
  const blockedPattern = JSON.parse(readFileSync(join(root, pattern.path), 'utf8'));
  const blockedCase = blockedPattern.cases.find(entry => entry.ghsa === divergent.ghsa);
  blockedCase.captures = { old: blockedCase.captures.old };
  const blockedPin = json('routing-blocked.json', blockedPattern);
  const blocked = run({ ...cohort, schema: 'factory.recall-codeql-cohort.v2' },
    { ...blockedPin, path: join(root, blockedPin.path) }).pattern_join;
  const deferred = blocked.follow_up.find(entry => entry.advisory === divergent.ghsa);
  assert.equal(deferred.next, 'resolve_pattern_coverage');
  assert.deepEqual(deferred.plan_sha256s, []);
  assert.deepEqual(deferred.deferred_plan_sha256s, [plan.sha256]);
  const verdict = blocked.case_evidence.find(entry => entry.advisory === divergent.ghsa).layers.at(-1);
  assert.deepEqual(verdict.deferred_plan_sha256s, deferred.deferred_plan_sha256s);
  assert.equal(blocked.combined_hunk_hits, routed.pattern_join.combined_hunk_hits);
  const unreplayed = JSON.parse(readFileSync(join(root, pattern.path), 'utf8'));
  unreplayed.scanner_path_policy = 'opengrep-2.1.0-target-inventory-v1';
  const excluded = unreplayed.cases.find(entry => entry.ghsa === divergent.ghsa);
  for (const file of Object.values(excluded.file_coverage).flat()) {
    Object.assign(file, { state: 'excluded', reason: 'scanner_path_policy', policy: 'rule_path_exclusions' });
  }
  const excludedPin = json('routing-excluded.json', unreplayed);
  const excludedJoin = run({ ...cohort, schema: 'factory.recall-codeql-cohort.v2' },
    { ...excludedPin, path: join(root, excludedPin.path) }).pattern_join;
  assert.deepEqual(excludedJoin.follow_up.find(entry => entry.advisory === divergent.ghsa).plan_sha256s, []);
  const unrelatedCapture = side => {
    const captured = capture(side);
    const observation = JSON.parse(readFileSync(join(root, captured.observation.path), 'utf8'));
    return { ...captured, observation: json('unrelated-' + side + '.json', { ...observation, case: unobserved.ghsa }) };
  };
  const unrelated = json('unrelated-bundle.json', { ...bundle, cases: [{
    ...bundle.cases[0], advisory: unobserved.ghsa, prepared: wrongFamily.row.prepared,
    old: unrelatedCapture('old'), fixed: unrelatedCapture('fixed'),
  }] });
  const noPairing = run({ ...cohort, schema: 'factory.recall-codeql-cohort.v2', bundles: [unrelated] },
    { ...pattern, path: join(root, pattern.path) }).pattern_join;
  const extractionWithoutDetector = noPairing.case_evidence.find(evidence => evidence.advisory === unobserved.ghsa);
  assert.equal(noPairing.native_extraction_complete_pairs, 1);
  assert.equal(noPairing.combined_hunk_hits, 0);
  assert.deepEqual(extractionWithoutDetector.layers[2].native_detector_pairing,
    { paired_families: [], missing_families: ['tls'] });
  assert.equal(extractionWithoutDetector.layers.at(-1).next, 'native_family_unmapped');
  assert.equal(noPairing.cases[0].disposition, 'native_family_unmapped');
  assert.equal(noPairing.cases[0].arm_dispositions[0].disposition, 'native_family_unmapped');
  assert.deepEqual(extractionWithoutDetector.layers[2].native_detector_inputs[0].family_queries, {});
  assert.throws(() => run({ ...cohort, bundles: [registered, { ...supplemental, sha256: 'a'.repeat(64) }] }),
    /Artifact fingerprint differs/);
  assert.throws(() => run({ ...cohort, bundles: [registered, json('other-cohort.json', value)] }),
    /different registry, reference or engine pins/);
  const badFixed = { ...aliasCapture('fixed'), archive: { ...pair.fixed.archive, sha256: 'a'.repeat(64) } };
  const badLane = json('bad-lane.json', { ...value, manifest, reference,
    cases: [{ ...pair, advisory: alias.ghsa, prepared: linked.row.prepared,
      old: aliasCapture('old'), fixed: badFixed }] });
  assert.throws(() => run({ ...cohort, bundles: [registered, badLane] }),
    /Source archive hash differs for GHSA-5555-6666-7777\/fixed/);
  const overlap = json('registered-overlap.json', { ...bundle, cases: [...bundle.cases, linked.row] });
  assert.throws(() => run({ ...cohort, bundles: [overlap, supplemental] }), /Duplicate CodeQL advisory across/);
});

test('native detector arms retain their own extraction and count one shared case', t => {
  const { root, row, value, binding, json, write, run } = stagedPair(t, 'src', 'PyPI', 'KEEP = 3\n');
  const single = value.cases[0];
  const read = pin => JSON.parse(readFileSync(join(root, pin.path), 'utf8'));
  const arm = (name, { hit, parsed, offHunk = false, offFile = '', fixedHunk = false, ambiguousFixed = false,
    mixedTrace = false }) => {
    const id = 'test/' + name;
    const query = write(name + '.ql', '/**\n * @id ' + id + '\n * @tags external/cwe/cwe-089\n */\n');
    const capture = side => {
      const prior = single[side];
      const report = read(prior.sarif), scan = report.runs[0];
      scan.tool.driver.rules[0].id = id;
      if (ambiguousFixed && side === 'fixed') {
        scan.results = [{ ruleId: id, locations: ['helper.py', 'sample.py'].map(uri => ({
          physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } },
        })) }];
      } else if (fixedHunk && side === 'fixed') {
        scan.results = [{ ruleId: id, locations: [{ physicalLocation: {
          artifactLocation: { uri: 'sample.py' }, region: { startLine: 1 },
        } }] }];
      } else if (offFile && (offFile !== 'fixed-only' || side === 'fixed')) {
        const column = side === 'fixed' && offFile === 'changed-span' ? 2 : 1;
        const position = (uri, line, startColumn) => ({ physicalLocation: {
          artifactLocation: { uri }, region: { startLine: line, startColumn },
        } });
        const sink = position(offFile === 'missing-source' ? 'missing.py' : 'helper.py', 1, column);
        if (offFile === 'invalid-region') sink.physicalLocation.region.startColumn = 0;
        if (offFile === 'offset') {
          sink.physicalLocation.region.charOffset = side === 'old' ? 1 : 2;
          sink.physicalLocation.region.charLength = 1;
        }
        const result = { ruleId: id, locations: [sink] };
        if (offFile === 'logical-step') {
          result.codeFlows = [{ threadFlows: [{ locations: [
            { location: { logicalLocations: [{ name: side }] } }, { location: sink },
          ] }] }];
        }
        if (offFile === 'secondary') result.locations.push(position('helper.py', 1, side === 'old' ? 3 : 4));
        if (['changed-trace', 'partial-trace', 'wrong-trace-sink'].includes(offFile)) {
          const source = side === 'old' ? position('helper.py', 1, 2) : position('sample.py', 2, 1);
          const steps = offFile === 'partial-trace' ? [source] : [source,
            offFile === 'wrong-trace-sink' ? position('sample.py', 2, 1) : sink];
          result.codeFlows = [{ threadFlows: [{ locations: steps.map(location => ({ location })) }] }];
        }
        scan.results = offFile === 'repeated' && side === 'old' ? [result, result] : [result];
      } else if (offHunk && (side === 'old' || offHunk === 'retained')) {
        const position = line => ({ physicalLocation: {
          artifactLocation: { uri: 'sample.py' }, region: { startLine: line },
        } });
        scan.results = [{ ruleId: id, locations: [position(2)], codeFlows: [{
          threadFlows: [{ locations: [1, 2].map(line => ({ location: position(line) })) }],
        }] }];
      } else if (side === 'old' && hit) {
        const [result] = scan.results;
        result.ruleId = id;
        if (mixedTrace) {
          result.codeFlows = [{ threadFlows: [{ locations: [{ location: { physicalLocation: {
            artifactLocation: { uri: 'sample.py' }, region: { startLine: 1, charOffset: 0 },
          } } }] }] }];
        }
      } else scan.results = [];
      if (side === 'fixed' && !parsed) scan.invocations[0].toolExecutionNotifications = [];
      const sarif = json(name + '-' + side + '.sarif', report);
      const observation = json(name + '-' + side + '.json', { ...read(prior.observation),
        query: id, query_sha256: query.sha256, native_sha256: sarif.sha256, reported_alerts: scan.results.length });
      return { ...prior, sarif, observation };
    };
    return json(name + '-bundle.json', { ...value, cases: [{ ...single, query, query_id: id,
      old: capture('old'), fixed: capture('fixed') }] });
  };
  const patternCase = { ...row, ...binding, status: 'scored', outcome: 'miss', hunk_hit: false,
    file_hit: false, hunk_findings: [], fix_side_residual: [],
    ...patternCapturePins(binding.source_packets), file_coverage: scannedCoverage(binding.source_packets) };
  for (const side of ['old', 'fixed']) patternCase.file_coverage[side].push(
    { path: 'nested/bridge.ts', submitted: false, state: 'excluded', reason: 'outside_ecosystem_language' },
    { path: 'resources/mapper.xml', submitted: false, state: 'excluded', reason: 'outside_ecosystem_language' },
    { path: 'readme.md', submitted: false, state: 'excluded', reason: 'outside_ecosystem_language' },
  );
  const pattern = json('pattern-score.json', {
    schema: 'factory.recall-result.v1', scope: 'ecosystem', manifest_sha256: value.manifest.sha256,
    manifest_cases_sha256: caseDigest([row]), ruleset_sha256: 'c'.repeat(64), profile_sha256: 'd'.repeat(64),
    engine: { executable_sha256: 'e'.repeat(64) }, summary: { cases: 1, hunk_hits: 0, file_hits: 0 },
    cases: [patternCase],
  });
  const evaluate = bundles => run({ schema: 'factory.recall-codeql-cohort.v2', bundles },
    { ...pattern, path: join(root, pattern.path) });
  const incomplete = arm('incomplete', { hit: true, parsed: false });
  const negative = arm('negative', { hit: false, parsed: true });
  const complete = arm('complete', { hit: true, parsed: true });
  const twoSignals = evaluate([incomplete, negative]);
  assert.equal(twoSignals.scored_pairs, 1);
  assert.equal(twoSignals.scored_arm_pairs, 2);
  assert.equal(twoSignals.pattern_join.eligible_native_additions, 0);
  assert.equal(twoSignals.pattern_join.native_extraction_complete_pairs, 1);
  assert.equal(twoSignals.pattern_join.cases[0].selected_native_bundle_sha256, incomplete.sha256);
  assert.equal(twoSignals.pattern_join.case_evidence[0].layers.at(-1).complete_native_bundle_sha256, negative.sha256);
  assert.equal(twoSignals.pattern_join.follow_up[0].next, 'resolve_native_extraction');
  assert.deepEqual(twoSignals.cases[0].arms[1].detector_arm.case_family_queries, { sql: ['test/negative'] });
  assert.deepEqual(twoSignals.pattern_join.case_evidence[0].layers[2].native_detector_pairing,
    { paired_families: ['sql'], missing_families: [] });
  const [twoArmEvidence] = twoSignals.pattern_join.case_evidence;
  const [receipt] = twoArmEvidence.layers[2].native_detector_inputs;
  const completeNegative = twoSignals.cases[0].arms[1];
  assert.equal(twoArmEvidence.layers[2].native_detector_inputs.length, 1);
  assert.equal(receipt.bundle_sha256, negative.sha256);
  assert.deepEqual(receipt.family_queries, { sql: ['test/negative'] });
  for (const side of ['old', 'fixed']) {
    const proof = completeNegative.fingerprints[side];
    assert.deepEqual(receipt.sides[side], {
      packet_list_sha256: proof.packet_list_sha256,
      extraction_coverage_sha256: proof.extraction_coverage_sha256,
      sarif_sha256: proof.sarif_sha256,
      query_sha256: proof.query_sha256,
      archive_sha256: proof.archive_sha256,
    });
  }
  assert.deepEqual(twoArmEvidence.native_arm_proofs, twoSignals.cases[0].arms.map(arm => ({
    bundle_sha256: arm.native_bundle_sha256, arm_sha256: caseDigest([arm]),
  })));
  const unobservedFamily = evaluate([negative]);
  assert.equal(unobservedFamily.pattern_join.follow_up[0].next, 'resolve_source_routes');
  const [assessment] = unobservedFamily.pattern_join.case_evidence;
  assert.equal(assessment.input_sha256, unobservedFamily.cases[0].input_sha256);
  assert.deepEqual(assessment.native_arm_proofs, [{
    bundle_sha256: negative.sha256, arm_sha256: caseDigest([unobservedFamily.cases[0].arms[0]]),
  }]);
  assert.equal(assessment.cohort_sha256, unobservedFamily.input_sha256);
  assert.equal(assessment.manifest_sha256, value.manifest.sha256);
  assert.equal(assessment.reference_sha256, value.reference.sha256);
  assert.deepEqual(assessment.layers.map(layer => layer.stage),
    ['sink_collection', 'parser_coverage', 'source_to_sink', 'fixed_side', 'verdict']);
  assert.equal(assessment.layers[4].state, 'unresolved');
  assert.equal(assessment.layers[4].counted_in_strict_recall, false);
  assert.equal(assessment.layers[4].complete_native_bundle_sha256, negative.sha256);
  assert.equal(assessment.layers[4].next_after_source_routes, 'enhance_native_family_model');
  assert.equal(unobservedFamily.pattern_join.follow_up[0].next_after_source_routes,
    assessment.layers[4].next_after_source_routes);
  const { routes, inventoried_paths } = assessment.layers[1].source_routing.old;
  assert.equal(inventoried_paths, 4);
  assert.equal(routes.find(x => x.path === 'sample.py').sha256, binding.source_packets.old[0].sha256);
  assert.equal(routes.find(x => x.path === 'sample.py').state, 'pattern_parsed');
  assert.deepEqual(routes.filter(x => !x.sha256), [
    { path: 'nested/bridge.ts', state: 'cross_language' },
    { path: 'resources/mapper.xml', state: 'context_required' },
  ]);
  assert.deepEqual(unobservedFamily.pattern_join.follow_up[0].source_follow_up, assessment.layers[4].source_follow_up);
  assert.equal(assessment.layers[4].source_follow_up.length, 4);
  const { layers, evidence_sha256: evidenceSha, ...pins } = assessment;
  let prior = caseDigest([pins]);
  for (const { output_sha256: output, ...packet } of layers) {
    assert.equal(packet.input_sha256, prior);
    assert.equal(caseDigest([packet]), output);
    prior = output;
  }
  const modified = { ...layers[1], native_captures: 99 };
  delete modified.output_sha256;
  assert.notEqual(caseDigest([modified]), layers[2].input_sha256);
  assert.equal(evidenceSha, caseDigest([{ ...pins, layers }]));
  assert.equal(unobservedFamily.pattern_join.follow_up[0].evidence_sha256, assessment.evidence_sha256);
  assert.equal(assessment.evidence_sha256, caseDigest([Object.fromEntries(
    Object.entries(assessment).filter(([key]) => key !== 'evidence_sha256'),
  )]));
  assert.equal(unobservedFamily.cases[0].arms[0].native_family_alerts.matching_query_count, 1);
  assert.equal(unobservedFamily.cases[0].arms[0].native_family_alerts.old.total, 0);
  const [searched] = assessment.layers[2].native_detector_inputs;
  assert.deepEqual(searched.raw_alert_counts, { old: 0, fixed: 0 });
  assert.equal(searched.family_alert_counts.old.total, 0);
  assert.equal(searched.family_alert_counts.fixed.total, 0);
  assert.equal(searched.family_alert_counts.retained_outside, 0);
  const persistent = evaluate([arm('retained', { parsed: true, offFile: 'retained' })]);
  const family = persistent.cases[0].arms[0].native_family_alerts;
  assert.equal(family.old.byte_verified_outside, 1);
  assert.equal(family.retained_outside, 1);
  assert.equal(family.outside_fingerprint_deltas, undefined);
  const [retained] = persistent.pattern_join.case_evidence[0].layers[2].native_detector_inputs;
  assert.deepEqual(retained.raw_alert_counts, { old: 1, fixed: 1 });
  assert.deepEqual(retained.family_alert_counts, { old: family.old, fixed: family.fixed, retained_outside: 1 });
  assert.equal(persistent.pattern_join.follow_up[0].next, 'resolve_source_routes');
  for (const shape of ['changed-span', 'fixed-only', 'changed-trace', 'partial-trace', 'wrong-trace-sink',
    'secondary', 'offset', 'logical-step', 'invalid-region', 'missing-source']) {
    const changedShape = evaluate([arm(shape, { parsed: true, offFile: shape })]);
    assert.equal(changedShape.cases[0].arms[0].native_family_alerts.retained_outside, 0);
    assert.equal(changedShape.pattern_join.eligible_native_additions, 0);
    const proof = changedShape.pattern_join.case_evidence[0].layers[2].outside_family_alert_changes;
    if (['secondary', 'offset', 'logical-step', 'invalid-region', 'missing-source'].includes(shape)) {
      assert.equal(changedShape.pattern_join.follow_up[0].next, 'review_native_alert_locations');
      assert.equal(proof, undefined);
      continue;
    }
    assert.equal(changedShape.pattern_join.follow_up[0].next, 'review_nonlocal_family_alerts');
    assert.deepEqual(changedShape.pattern_join.follow_up[0].outside_family_alert_changes, proof);
    assert.equal(proof[0].fixed[0].path, 'helper.py');
    assert.equal(proof[0].fixed[0].source_sha256, sha256('VALUE = 0\n'));
    assert.match(proof[0].fixed[0].trace_sha256, /^[0-9a-f]{64}$/);
    assert.equal(proof[0].fixed[0].occurrences, 1);
    if (shape === 'changed-trace') {
      assert.deepEqual(proof[0].old[0].trace_threads[0][0].map(([path, line]) => [path, line]),
        [['helper.py', 1], ['helper.py', 1]]);
      assert.deepEqual(proof[0].fixed[0].trace_threads[0][0].map(([path, line]) => [path, line]),
        [['sample.py', 2], ['helper.py', 1]]);
      assert.equal(caseDigest(proof[0].fixed[0].trace_threads), proof[0].fixed[0].trace_sha256);
    } else assert.equal(proof[0].fixed[0].trace_threads, undefined);
    if (shape === 'fixed-only') assert.deepEqual(proof[0].old, []);
    else assert.notEqual(proof[0].old[0].alert_sha256, proof[0].fixed[0].alert_sha256);
  }
  const repeated = evaluate([arm('repeated', { parsed: true, offFile: 'repeated' })]);
  const [extra] = repeated.pattern_join.follow_up[0].outside_family_alert_changes;
  assert.equal(extra.old[0].occurrences, 1);
  assert.deepEqual(extra.fixed, []);
  assert.equal(repeated.pattern_join.eligible_native_additions, 0);
  assert.deepEqual(repeated.pattern_join.rule_evidence, [{
    lane: 'codeql', rule: 'test/repeated', strict_cases: 0, review_cases: 1, fixed_hunk_residual_cases: 0,
  }]);
  const residual = evaluate([negative, arm('fixed-hunk', { parsed: true, fixedHunk: true })]);
  assert.equal(residual.pattern_join.follow_up[0].next, 'review_fixed_side_path');
  assert.equal(residual.pattern_join.case_evidence[0].layers[4].next, 'review_fixed_side_path');
  assert.equal(residual.pattern_join.eligible_native_additions, 0);
  const unresolvedTrace = arm('mixed-trace', { hit: true, parsed: true, mixedTrace: true });
  for (const bundles of [[incomplete, unresolvedTrace], [unresolvedTrace, incomplete]]) {
    const joined = evaluate(bundles).pattern_join;
    assert.equal(joined.native_extraction_complete_pairs, 1);
    assert.equal(joined.cases[0].disposition, 'native_trace_source_unresolved');
    assert.equal(joined.case_evidence[0].layers.at(-1).complete_native_bundle_sha256, unresolvedTrace.sha256);
    assert.equal(joined.combined_hunk_hits, 0);
  }
  const mixedTraceOnly = evaluate([unresolvedTrace]);
  assert.equal(mixedTraceOnly.strict_hunk_hits, 1);
  assert.equal(mixedTraceOnly.pattern_join.eligible_native_additions, 0);
  assert.equal(mixedTraceOnly.pattern_join.cases[0].disposition, 'native_trace_source_unresolved');
  const splitResidual = evaluate([unresolvedTrace, arm('split-fixed', { parsed: true, fixedHunk: true })]);
  assert.equal(splitResidual.pattern_join.cases[0].disposition, 'fixed_side_residual');
  assert.deepEqual(splitResidual.pattern_join.cases[0].arm_dispositions.map(arm => arm.disposition).sort(),
    ['fixed_side_residual', 'native_trace_source_unresolved']);
  assert.equal(splitResidual.pattern_join.follow_up[0].next, 'review_fixed_side_path');
  assert.equal(splitResidual.pattern_join.eligible_native_additions, 0);
  const uncertain = evaluate([arm('ambiguous-fixed', { hit: true, parsed: true, ambiguousFixed: true })]);
  assert.equal(uncertain.pattern_join.follow_up[0].next, 'review_native_alert_locations');
  assert.equal(uncertain.pattern_join.eligible_native_additions, 0);
  const splitUncertainty = evaluate([complete, arm('other-fixed', { parsed: true, ambiguousFixed: true })]);
  assert.equal(splitUncertainty.pattern_join.follow_up[0].next, 'review_native_alert_locations');
  assert.equal(splitUncertainty.pattern_join.eligible_native_additions, 0);
  const twoHits = evaluate([incomplete, complete]);
  assert.equal(twoHits.strict_hunk_hits, 1);
  assert.equal(twoHits.pattern_join.case_evidence[0].layers[4].state, 'verified_native_addition');
  assert.equal(twoHits.pattern_join.case_evidence[0].layers[4].next, 'resolve_source_routes');
  assert.equal(twoHits.pattern_join.case_evidence[0].layers[4].historical_hunk_hit, false);
  assert.equal(twoHits.pattern_join.case_evidence[0].layers[4].counted_in_strict_recall, true);
  assert.equal(twoHits.pattern_join.follow_up.length, 1);
  assert.equal(twoHits.pattern_join.eligible_native_additions, 1);
  assert.equal(twoHits.pattern_join.eligible_native_additions, 1);
  assert.equal(twoHits.cases[0].arms.length, 2);
  const anchored = evaluate([arm('off-hunk', { parsed: true, offHunk: true }), negative]);
  assert.equal(anchored.strict_hunk_hits, 0);
  assert.equal(anchored.cross_file_trace_hits, 0);
  assert.equal(anchored.pattern_join.eligible_native_additions, 0);
  assert.equal(anchored.pattern_join.follow_up[0].next, 'review_bound_path');
  const [changedFile] = anchored.pattern_join.follow_up[0].changed_file_family_alerts;
  assert.deepEqual(anchored.pattern_join.case_evidence[0].layers[2].changed_file_family_alerts, [changedFile]);
  assert.deepEqual(changedFile.fixed, { alerts: [], unverified: 0 });
  assert.equal(changedFile.old.unverified, 0);
  assert.equal(changedFile.old.alerts.length, 1);
  assert.equal(changedFile.old.alerts[0].path, 'sample.py');
  assert.equal(changedFile.old.alerts[0].line, 2);
  assert.equal(changedFile.old.alerts[0].source_sha256, binding.source_packets.old[0].sha256);
  assert.deepEqual(anchored.cases[0].anchored_trace_matches, [{
    rule: 'test/off-hunk', sink: { path: 'sample.py', line: 2 }, anchor: { path: 'sample.py', line: 1, on_deleted_line: true },
    source_paths: ['sample.py'], fixed_sink_residual: false,
  }]);
  const [traceEvidence] = anchored.pattern_join.follow_up[0].bound_native_traces;
  const [caseEvidence] = anchored.pattern_join.case_evidence;
  assert.deepEqual(caseEvidence.layers[2].bound_native_traces, [traceEvidence]);
  assert.equal(traceEvidence.trace_sha256, caseDigest(anchored.cases[0].anchored_trace_matches));
  const { old, fixed } = anchored.cases[0].arms.find(arm => arm.anchored_trace_matches).fingerprints;
  assert.equal(traceEvidence.old_flow_sha256, old.flow_trace_sha256);
  assert.equal(traceEvidence.fixed_sarif_sha256, fixed.sarif_sha256);
  assert.equal(traceEvidence.fixed_sources_sha256, fixed.trace_sources_sha256);
  assert.deepEqual(traceEvidence.candidates, [{
    ...anchored.cases[0].anchored_trace_matches[0],
    old_sources: [{ path: 'sample.py', sha256: binding.source_packets.old[0].sha256 }],
    fixed_sinks: [],
  }]);

  const continued = evaluate([arm('retained-sink', { parsed: true, offHunk: 'retained' })]);
  const [followUp] = continued.pattern_join.follow_up;
  assert.equal(followUp.next, 'review_fixed_side_path');
  const [candidate] = followUp.bound_native_traces[0].candidates;
  assert.equal(candidate.fixed_sink_residual, true);
  assert.deepEqual(candidate.fixed_sinks, [{
    path: 'sample.py', line: 2, span: null, sha256: binding.source_packets.fixed[0].sha256,
    location_verified: true,
  }]);
  assert.equal(continued.pattern_join.eligible_native_additions, 0);
  const sameQuery = json('same-query.json', { ...read(complete), label: 'duplicate-query-attempt' });
  assert.throws(() => evaluate([complete, sameQuery]), /overlapping query IDs/);
});
