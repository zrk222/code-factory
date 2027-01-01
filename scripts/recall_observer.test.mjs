import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { caseDigest, inputFingerprint as patternInputFingerprint, sha256 } from './recall_harness.mjs';
import { bindArchiveReviewContext, bindGitReviewContext, compareScannableRepairs, completeNativeAlertTrace, investigateRecall,
  bindAdvisoryReviewContext, bindPatternReviewContext, bindScannableReviewContext,
  loadRecallReviewContext, writeRecallObservations } from './recall_observer.mjs';
import { inputFingerprint } from './verify_registered_recall.mjs';

const manifest = 'a'.repeat(64), investigator = 'b'.repeat(64);
const alert = { rule: 'fixture.rule', path: 'sample.ts', line: 2, source_sha256: 'c'.repeat(64) };
const sourceReport = 'd'.repeat(64), reference = '1'.repeat(64);
const caseReceipt = ({ advisory = 'case-a', strict = false, input = 'e'.repeat(64), manifestSha = manifest, phpResiduals,
  plans = [], deferredPlans, sourceGaps = [], nativeBundles, nativeArmProofs, patternAlerts, traceFlow, coverage,
  scannableScore, phpPlan, phpBundle, next = 'review_bound_path', nextAfterSource, state, patternHit, scoringPins = {} } = {}) => {
  const pins = { advisory, manifest_sha256: manifestSha, input_sha256: input,
    reference_sha256: reference, ...scoringPins,
    ...(nativeBundles ? { native_bundles: nativeBundles } : {}),
    ...(nativeArmProofs ? { native_arm_proofs: nativeArmProofs } : {}),
    ...(scannableScore ? { scannable_score_sha256: scannableScore } : {}),
    ...(phpPlan ? { php_native_plan_sha256: phpPlan, php_extraction_bundle_sha256: phpBundle } : {}) };
  let prior = caseDigest([pins]);
  const layers = [
    { stage: 'sink_collection' },
    { stage: 'parser_coverage', pattern: 'miss', complete_native_captures: 1, ...coverage },
    { stage: 'source_to_sink', native_detector_pairing: { missing_families: [] },
      changed_file_family_alerts: [{
        old: { alerts: [{ ...alert, path: 'other.ts' }, alert] }, old_sarif_sha256: sourceReport,
        fixed: { alerts: [alert] }, fixed_sarif_sha256: sourceReport,
      }], cross_language_pattern_alerts: { old: { sarif_sha256: sourceReport,
        alerts: [{ ...alert, rule: 'fixture.other', registered_family_match: false }] } },
      ...(patternAlerts ? { pattern_review_alerts: patternAlerts } : {}), ...traceFlow },
    { stage: 'fixed_side', pattern_hunk_residuals: 0, native_hunk_residuals: 1,
      ...(phpResiduals === undefined ? {} : { php_hunk_residuals: phpResiduals }) },
    { stage: 'verdict', counted_in_strict_recall: strict, next: strict ? null : next,
      ...(patternHit === undefined ? {} : { historical_hunk_hit: patternHit }),
      ...(state ? { state } : {}), next_plan_sha256s: plans, source_follow_up: sourceGaps,
      ...(nextAfterSource ? { next_after_source_routes: nextAfterSource } : {}),
      ...(deferredPlans ? { deferred_plan_sha256s: deferredPlans } : {}) },
  ].map(layer => {
    const packet = { ...layer, input_sha256: prior };
    prior = caseDigest([packet]);
    return { ...packet, output_sha256: prior };
  });
  return { ...pins, layers, evidence_sha256: caseDigest([{ ...pins, layers }]) };
};
const receipt = (miss = caseReceipt()) => ({
  schema: 'factory.recall-codeql-cohort-score.v2', manifest_sha256: manifest, reference_sha256: reference,
  pattern_join: { verified_pattern_cases: 2, combined_hunk_hits: 1,
    case_evidence: [miss, caseReceipt({ advisory: 'case-b', strict: true })] },
});

const exposedManifest = 'bb7a28c66c7062256851933a1e746c1fb33327021e53294d3a2e6e10d04deb60';

test('observer detects a dropped pattern hit even when the combined count balances', () => {
  const checked = row => {
    const input = receipt(row);
    input.pattern_join.pattern_hunk_hits = 1;
    return input;
  };
  const valid = checked(caseReceipt({ patternHit: true, strict: true, state: 'registered_hunk_hit' }));
  valid.pattern_join.combined_hunk_hits = 2;
  assert.equal(investigateRecall(valid, investigator).verified_pattern_hunk_hits, 1);
  assert.throws(() => investigateRecall(checked(caseReceipt({ patternHit: true })), investigator), /pattern hit was dropped/);
  assert.throws(() => investigateRecall(checked(caseReceipt()), investigator), /pattern case total differs/);
});

function combinedReceipt() {
  const rows = ['case-a', 'case-b', 'case-c'].map((advisory, i) => caseReceipt({
    advisory, strict: true, input: String(i + 1).repeat(64), patternHit: i !== 2,
    state: i === 2 ? 'verified_native_addition' : 'registered_hunk_hit',
  }));
  const advisories = rows.slice(0, 2).map(({ advisory, input_sha256 }) => ({ advisory, input_sha256 }));
  return { ...receipt(), registered_cases: 4, pattern_join: {
    verified_pattern_cases: 4, case_evidence: [...rows, caseReceipt({ advisory: 'case-d', state: 'unresolved', patternHit: false })],
    combined_hunk_hits: 3, pattern_hunk_hits: 2, eligible_native_additions: 1, distinct_strict_evidence_hits: 2,
    shared_strict_evidence: [{ evidence_sha256: sourceReport, advisories }],
  } };
}

test('observer checks distinct evidence counts and disjoint, input-bound shared groups', () => {
  const source = combinedReceipt();
  assert.equal(investigateRecall(source, investigator).strict_hits, 3);
  for (const alter of [
    j => { j.distinct_strict_evidence_hits = 3; },
    j => { delete j.shared_strict_evidence; },
    j => { delete j.shared_strict_evidence; delete j.distinct_strict_evidence_hits; },
    j => { j.shared_strict_evidence[0].advisories[0].input_sha256 = '9'.repeat(64); },
    j => { j.shared_strict_evidence[0].advisories[1] = j.shared_strict_evidence[0].advisories[0]; },
    j => { j.shared_strict_evidence[0].advisories[0] = { advisory: 'case-d', input_sha256: 'e'.repeat(64) }; },
    j => { j.shared_strict_evidence.push({ ...j.shared_strict_evidence[0], evidence_sha256: reference });
      j.distinct_strict_evidence_hits = 1; },
  ]) {
    const input = structuredClone(source);
    alter(input.pattern_join);
    assert.throws(() => investigateRecall(input, investigator), /[Ss]hared|[Dd]istinct/);
  }
});

test('observer rejects swapped attribution, contradictory verdicts and changed scoring references', () => {
  const input = combinedReceipt();
  input.pattern_join.eligible_native_additions = 0;
  input.pattern_join.eligible_php_additions = 1;
  assert.throws(() => investigateRecall(input, investigator), /addition/);
  const stale = combinedReceipt();
  stale.reference_sha256 = '9'.repeat(64);
  assert.throws(() => investigateRecall(stale, investigator), /reference/);
  delete stale.reference_sha256;
  assert.throws(() => investigateRecall(stale, investigator), /reference/);
  const forged = combinedReceipt();
  forged.pattern_join.case_evidence[2] = caseReceipt({ advisory: 'case-c', strict: true, state: 'unresolved', patternHit: false });
  assert.throws(() => investigateRecall(forged, investigator), /verdict/);
});

test('exposed development coverage uses the registered denominator and exact case bindings', () => {
  const referenceSha = '0e77620476c68c5de799c7b95e357667ad3bd48a9f16fd1c2cdfc6e575b8dcaf';
  // Only identities and input pins are reused. These verdicts are synthetic.
  const roster = JSON.parse(readFileSync(new URL('../docs/evidence/recall-exposed-161-fable-99f1fa88.json', import.meta.url)));
  const makeRow = ({ advisory, input_sha256 }) => caseReceipt({ advisory, input: input_sha256,
    manifestSha: exposedManifest, scoringPins: { reference_sha256: referenceSha }, strict: true });
  const rows = roster.cases.map(makeRow).reverse();
  const observe = (cases, registered) => investigateRecall({ ...receipt(), manifest_sha256: exposedManifest,
    reference_sha256: referenceSha, registered_cases: registered, pattern_join: { verified_pattern_cases: cases.length,
      case_evidence: cases, combined_hunk_hits: cases.length } }, investigator).review_coverage;
  assert.equal(observe(rows, 161).status, 'complete');
  assert.equal(observe(rows.slice(1)).missing_case_evidence, 1);
  assert.throws(() => observe(rows.slice(1), 160), /Registered case total/);
  assert.throws(() => observe([...rows.slice(1), makeRow({ ...roster.cases.at(-1), input_sha256: sourceReport })], 161),
    /case bindings/);
  assert.throws(() => observe([...rows.slice(1), makeRow({ ...roster.cases.at(-1), advisory: 'other' })], 161),
    /case bindings/);
});

test('observer accounts for all verified cases and exposes gaps without adding score credit', () => {
  const input = { ...receipt(), registered_cases: 2 };
  const result = investigateRecall(input, investigator);
  const coverage = result.review_coverage;
  assert.equal(coverage.status, 'complete');
  assert.equal(coverage.authority, 'review_only');
  assert.equal(coverage.verified_cases, 2);
  assert.equal(coverage.missing_case_evidence, 0);
  assert.equal(result.strict_hits, 1);
  assert.deepEqual(coverage.judgments.map(({ advisory, status, evidence_sha256, route }) =>
    [advisory, status, evidence_sha256, route]), [
    ['case-a', result.observations[0].evidence.follow_up, input.pattern_join.case_evidence[0].evidence_sha256,
      result.observations[0].evidence.next],
    ['case-b', 'scored_hit', input.pattern_join.case_evidence[1].evidence_sha256, null],
  ]);
  assert.equal(coverage.judgments[0].observation_sha256, result.observations[0].observation_sha256);

  const partial = investigateRecall({ ...input, registered_cases: 3 }, investigator).review_coverage;
  assert.equal(partial.status, 'incomplete');
  assert.equal(partial.missing_case_evidence, 1);
  const legacy = investigateRecall(receipt(), investigator).review_coverage;
  assert.equal(legacy.status, 'denominator_unknown');
  assert.equal(legacy.missing_case_evidence, null);
  assert.throws(() => investigateRecall({ ...input, registered_cases: 1 }, investigator), /Registered case total differs/);
});

function writePatternCaptures(t) {
  const root = mkdtempSync(join(tmpdir(), 'cf-pattern-review-context-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const row = { ghsa: 'case-a', revisions: { old: '1'.repeat(40), fixed: '2'.repeat(40) },
    diff_sha256: '3'.repeat(64), changed_files_sha256: '4'.repeat(64),
    source_packets: {}, captures: {}, scan_sides: {} };
  for (const side of ['old', 'fixed']) {
    const body = Buffer.from(`export const example = '${side}';\n`);
    const report = Buffer.from('{"runs":[]}');
    mkdirSync(join(root, side));
    writeFileSync(join(root, side, 'sample.ts'), body);
    writeFileSync(join(root, side + '.sarif'), report);
    writeFileSync(join(root, side + '.coverage.json'), report);
    row.source_packets[side] = [{ path: 'sample.ts', bytes: body.length, sha256: sha256(body) }];
    row.captures[side] = { source_root: side, sarif: { path: side + '.sarif', sha256: sha256(report) },
      native_report: { path: side + '.coverage.json', sha256: sha256(report) } };
    row.scan_sides[side] = { report_sha256: sha256(report), coverage_report_sha256: sha256(report) };
  }
  return { root, row };
}

test('pattern context exposes both pinned source revisions and refuses altered captures', t => {
  const { root, row } = writePatternCaptures(t);
  const manifestSha = exposedManifest;
  const evidence = caseReceipt({ manifestSha, input: patternInputFingerprint(row) });
  const paired = { ...receipt(), manifest_sha256: manifestSha, pattern_join: {
    verified_pattern_cases: 1, combined_hunk_hits: 0, case_evidence: [evidence],
  } };
  const pattern = { schema: 'factory.recall-result.v1', manifest_sha256: manifestSha, scope: 'ecosystem', cases: [row] };
  const context = bindPatternReviewContext(paired, pattern, root);
  assert.deepEqual(context.missingOld, []);
  const result = investigateRecall(paired, investigator, null, context.bound);
  assert.equal(result.strict_hits, 0);
  const patternFile = join(root, 'patterns.json'), output = join(root, 'observer.json');
  writeFileSync(patternFile, JSON.stringify(pattern));
  paired.pattern_join.pattern_score_sha256 = sha256(readFileSync(patternFile));
  const verified = loadRecallReviewContext(paired, { pattern: patternFile });
  writeRecallObservations(output, paired, sha256(JSON.stringify(paired)), verified);
  const digest = sha256(readFileSync(output));
  const review = side => JSON.parse(execFileSync(process.platform === 'win32' ? 'python' : 'python3',
    ['-B', '-m', 'factoryline.security_sensors', join(root, side), '--observer', output, digest],
    { encoding: 'utf8', stdio: 'pipe' }));
  const checked = review('old');
  assert.equal(checked.authority, 'review_only');
  assert.equal(checked.state, 'OK');
  assert.deepEqual(checked.by_language.ts_js, { eligible: 1, checked: 1, leads: 0 });
  assert.throws(() => review('fixed'), error => error.status === 2 && !error.stdout.includes('sample.ts'));
  assert.equal(sha256(readFileSync(output)), digest);
  assert.deepEqual(result.observations[0].evidence.review_sources.map(({ side, local_path, state, revision }) =>
    [side, state, local_path, revision]), [
    ['old', 'pattern_capture', 'old/sample.ts', row.revisions.old],
    ['fixed', 'pattern_capture', 'fixed/sample.ts', row.revisions.fixed],
  ]);
  assert.throws(() => bindPatternReviewContext({ ...paired, manifest_sha256: manifest }, pattern, root),
    /requires the registered exposed development score/);
  assert.throws(() => bindPatternReviewContext(paired, { ...pattern, cases: [{ ...row, diff_sha256: reference }] }, root),
    /case input differs/);
  const [old] = context.bound.get(row.ghsa);
  const overlap = value => new Map([[row.ghsa, [value]]]);
  assert.equal(bindPatternReviewContext(paired, pattern, root, overlap(old)).bound.get(row.ghsa).length, 2);
  assert.throws(() => bindPatternReviewContext(paired, pattern, root, overlap({ ...old, sha256: reference })),
    /Conflicting review context bytes/);
  const fixedOnly = { ...row, status: 'no_old_side_source', source_packets: { old: [], fixed: row.source_packets.fixed } };
  const fixedOnlyReceipt = { ...paired, pattern_join: { ...paired.pattern_join,
    case_evidence: [caseReceipt({ manifestSha, input: patternInputFingerprint(fixedOnly) })],
  } };
  const unavailable = bindPatternReviewContext(fixedOnlyReceipt, { ...pattern, cases: [fixedOnly] }, root);
  assert.equal(unavailable.bound.size, 0);
  assert.deepEqual(unavailable.missingOld, [{ advisory: row.ghsa, input_sha256: patternInputFingerprint(fixedOnly),
    status: fixedOnly.status, fixed_packet_count: 1, fixed_packet_list_sha256: caseDigest(fixedOnly.source_packets.fixed) }]);
  writeFileSync(join(root, 'fixed', 'sample.ts'), 'changed evidence');
  assert.throws(() => bindPatternReviewContext(paired, pattern, root), /capture bytes differ/);
});

test('scannable review context attaches only source routed by the bound supplemental score', t => {
  const { root, row } = writePatternCaptures(t);
  const scannableScore = '5'.repeat(64);
  const pins = { changed_files_sha256: row.changed_files_sha256, pattern_rules_sha256: '6'.repeat(64),
    pattern_profile_sha256: '7'.repeat(64), pattern_executable_sha256: '8'.repeat(64) };
  const score = { schema: 'factory.recall-result.v1', scope: 'scannable', cases: [row],
    ruleset_sha256: pins.pattern_rules_sha256, profile_sha256: pins.pattern_profile_sha256,
    engine: { executable_sha256: pins.pattern_executable_sha256 } };
  const source_routing = Object.fromEntries(['old', 'fixed'].map(side => [side, {
    scannable_capture: { sarif_sha256: row.captures[side].sarif.sha256,
      coverage_sha256: row.captures[side].native_report.sha256 },
    routes: [{ ...row.source_packets[side][0], scope: 'scannable', state: 'pattern_parsed' }],
  }]));
  const paired = coverage => {
    const evidence = caseReceipt({ manifestSha: exposedManifest, scannableScore, scoringPins: pins, coverage });
    return { ...receipt(evidence), manifest_sha256: exposedManifest, pattern_join: {
      verified_pattern_cases: 1, combined_hunk_hits: 0, case_evidence: [evidence],
    } };
  };
  const before = paired({ source_routing });
  const context = bindScannableReviewContext(before, score, scannableScore, root);
  const result = investigateRecall(before, investigator, null, context);
  assert.equal(result.strict_hits, 0);
  assert.deepEqual(result.observations[0].evidence.review_sources.map(({ state, local_path }) => [state, local_path]),
    [['scannable_capture', 'old/sample.ts'], ['scannable_capture', 'fixed/sample.ts']]);
  assert.throws(() => bindScannableReviewContext(before, score, reference, root), /pins differ/);
  const mismatch = structuredClone(source_routing);
  mismatch.fixed.scannable_capture.coverage_sha256 = reference;
  assert.throws(() => bindScannableReviewContext(paired({ source_routing: mismatch }), score, scannableScore, root),
    /review report differs/);
  mismatch.fixed.scannable_capture = source_routing.fixed.scannable_capture;
  mismatch.fixed.routes[0].sha256 = reference;
  assert.throws(() => bindScannableReviewContext(paired({ source_routing: mismatch }), score, scannableScore, root),
    /review source differs/);
  writeFileSync(join(root, 'fixed', 'sample.ts'), 'changed replay source');
  assert.throws(() => bindScannableReviewContext(before, score, scannableScore, root), /capture bytes differ/);
});

test('investigator preserves strict score and prioritizes exact evidence for unresolved review', () => {
  const input = receipt();
  const copy = structuredClone(input);
  const result = investigateRecall(input, investigator);
  assert.deepEqual(input, copy);
  assert.equal(result.strict_hits, 1);
  assert.equal(result.unresolved_cases, 1);
  assert.deepEqual(result.observations[0].native_alert_diagnostics, [{
    bundle_sha256: null, status: 'unknown', other_family_alert_counts: { old: null, fixed: null },
  }]);
  assert.equal(result.manifest.authority, 'review_only');
  const { candidates, fixed_side_alerts } = result.observations[0].evidence;
  assert.deepEqual(candidates.map(row => [row.path, row.fixed_side_alert_on_same_path]),
    [['other.ts', false], ['sample.ts', true]]);
  assert.equal(fixed_side_alerts[0].report_sha256, sourceReport);
  assert.deepEqual(candidates.map(row => row.fixed_side_match), ['no_same_path_alert', 'same_path_unresolved']);
  assert.deepEqual(result.reflection, [{ route: 'review_bound_path', cases: 1, with_review_candidates: 1 }]);
});

test('different-family pattern alerts are reviewable only after the matching fixed path is parsed', () => {
  const alternate = { ...alert, span: [2, 1, 11], registered_family_match: false,
    on_registered_hunk: true, on_deleted_line: true, localization_diff_sha256: reference };
  const path = alternate.path, fixedSha = '8'.repeat(64);
  const source = (sha256, state) => ({ path, sha256, bytes: 20, state });
  const review = (fixedAlerts = [], fixedState = 'pattern_parsed', oldAlert = alternate) => {
    const patternAlerts = { old: { sarif_sha256: sourceReport, alerts: [oldAlert] },
      fixed: { sarif_sha256: 'f'.repeat(64), alerts: fixedAlerts } };
    const coverage = { source_routing: { old: { routes: [source(alternate.source_sha256, 'pattern_parsed')] },
      fixed: { routes: [source(fixedSha, fixedState)] } } };
    return investigateRecall(receipt(caseReceipt({ coverage, patternAlerts, next: 'enhance_native_family_model',
      traceFlow: { changed_file_family_alerts: [] } })), investigator);
  };
  const observed = review();
  const evidence = observed.observations[0].evidence;
  assert.equal(observed.strict_hits, 1);
  assert.equal(evidence.next, 'review_pattern_family_attribution');
  assert.equal(evidence.alternate_pattern_candidates[0].fixed_source_sha256, fixedSha);
  assert.equal(evidence.alternate_pattern_candidates[0].on_deleted_line, true);
  assert.throws(() => review([], 'pattern_parsed', { ...alternate, on_registered_hunk: false }),
    /Invalid review localization/);
  assert.equal(review([{ ...alternate, line: 3 }]).observations[0].evidence.alternate_pattern_candidates, undefined);
  assert.equal(review([], 'parser_recheck').observations[0].evidence.alternate_pattern_candidates, undefined);
  assert.throws(() => review([], 'pattern_parsed', { ...alternate, source_sha256: fixedSha }),
    /Unbound alternate pattern alert/);
});

test('a fixed-side alert matches only its own bound location within a file', () => {
  const survivor = { ...alert, line: 20, span: [1, 0, 9] };
  const otherLine = { ...survivor, line: 2 };
  const differentBytes = { ...survivor, source_sha256: '7'.repeat(64) };
  const spanless = { ...survivor, span: undefined };
  const review = fixed => investigateRecall(receipt(caseReceipt({ traceFlow: {
    changed_file_family_alerts: [{ old: { alerts: [survivor, otherLine, differentBytes, spanless] },
      fixed: { alerts: [fixed] }, old_sarif_sha256: sourceReport, fixed_sarif_sha256: sourceReport }],
  } })), investigator);
  const result = review(survivor);
  assert.equal(result.strict_hits, 1);
  assert.deepEqual(result.observations[0].evidence.candidates.map(row =>
    [row.line, row.fixed_side_alert_on_same_path, row.fixed_side_match]), [
    [2, true, 'same_path_unresolved'], [20, true, 'same_path_unresolved'],
    [20, true, 'same_path_unresolved'], [20, true, 'same_bound_location'],
  ]);
  assert.ok(review(spanless).observations[0].evidence.candidates.every(row => row.fixed_side_match === 'same_path_unresolved'));
});

test('deleted lines lead within the same fixed-side evidence class', () => {
  const context = { ...alert, on_registered_hunk: true, on_deleted_line: false };
  const deleted = { ...context, line: 3, on_deleted_line: true };
  const readback = investigateRecall(receipt(caseReceipt({ traceFlow: {
    changed_file_family_alerts: [{ old: { alerts: [context, deleted] }, fixed: { alerts: [] },
      old_sarif_sha256: sourceReport, fixed_sarif_sha256: sourceReport }],
  } })), investigator);
  assert.deepEqual(readback.observations[0].evidence.candidates.map(row =>
    [row.line, row.on_deleted_line, row.fixed_side_match]), [
    [3, true, 'no_same_path_alert'], [2, false, 'no_same_path_alert'],
  ]);
});

test('unverified fixed evidence keeps absences uncertain only for its own native bundle', () => {
  const bundle = '1'.repeat(64), independent = '2'.repeat(64), report = '3'.repeat(64);
  const finding = { ...alert, span: [1, 0, 9] };
  const pair = (bundle_sha256, fixed) => ({ bundle_sha256, old_sarif_sha256: sourceReport,
    fixed_sarif_sha256: report, old: { alerts: [finding] }, fixed });
  const review = (fixed, nativeBundles = [bundle, independent]) => investigateRecall(receipt(caseReceipt({
    nativeBundles, traceFlow: { changed_file_family_alerts: [pair(bundle, fixed), pair(independent, { alerts: [], unverified: 0 })] },
  })), investigator);
  const results = review({ alerts: [], unverified: 1 });
  assert.equal(results.strict_hits, 1);
  const [first, second] = results.observations[0].evidence.candidates;
  assert.deepEqual([first.bundle_sha256, first.fixed_side_match], [independent, 'no_same_path_alert']);
  assert.deepEqual([second.bundle_sha256, second.fixed_side_match, second.fixed_side_unverified_alerts],
    [bundle, 'fixed_evidence_incomplete', 1]);
  assert.equal(review({ alerts: [finding], unverified: 1 }).observations[0].evidence.candidates.at(-1).fixed_side_match,
    'same_bound_location');
  assert.throws(() => review({ alerts: [], unverified: -1 }), /Invalid unverified fixed alert count/);
  assert.throws(() => review({ alerts: [], unverified: 1 }, [independent]), /Unbound unverified fixed alerts/);
});

test('trace thread order does not affect matches and verified source steps lead review', () => {
  const sourceHash = '5'.repeat(64), wrongHash = '6'.repeat(64), secondHash = '7'.repeat(64);
  const threads = [[{ path: 'alpha.ts', line: 4, source_sha256: sourceHash }, alert],
    [{ path: 'beta.ts', line: 5, source_sha256: secondHash }, alert]];
  const finding = { ...alert, registered_family_match: true, traces: threads };
  const source = (path, sha256, state = 'pattern_parsed') => ({ path, sha256, state, bytes: 10 });
  const routes = [source('control.ts', sourceHash, 'parser_recheck'), source('alpha.ts', sourceHash),
    source('alpha.ts', wrongHash), source('beta.ts', secondHash)];
  const compare = fixed => investigateRecall(receipt(caseReceipt({
    patternAlerts: { old: { alerts: [finding], sarif_sha256: sourceReport },
      fixed: { alerts: [{ ...finding, traces: fixed }], sarif_sha256: sourceReport } },
    coverage: { source_routing: { old: { routes } } },
  })), investigator);
  const reviewed = compare(threads.toReversed());
  assert.equal(reviewed.strict_hits, 1);
  assert.equal(reviewed.observations[0].evidence.candidates.find(row => row.lane === 'pattern').fixed_side_match,
    'same_bound_location');
  assert.deepEqual(reviewed.observations[0].evidence.review_sources.map(({ path, sha256 }) => [path, sha256]),
    [['alpha.ts', sourceHash], ['beta.ts', secondHash], ['control.ts', sourceHash], ['alpha.ts', wrongHash]]);
  assert.equal(compare([threads[0]]).observations[0].evidence.candidates.find(row => row.lane === 'pattern').fixed_side_match,
    'same_path_unresolved');
});

test('investigator routes complete unmatched CodeQL pairs to attribution review without credit', () => {
  const bundle = 'f'.repeat(64);
  const side = { packet_list_sha256: manifest, extraction_coverage_sha256: manifest, sarif_sha256: sourceReport,
    query_sha256: manifest, archive_sha256: manifest };
  const alternate = { ...alert, detector_families: ['overflow'], on_registered_hunk: true, span: [1, 0, 4], occurrences: 1,
    alert_sha256: manifest, trace_sha256: reference };
  const paired = { bundle_sha256: bundle, raw_alert_counts: { old: 2, fixed: 0 },
    alternate_family_changed_files: [alternate], family_alert_counts: { old: { total: 0 }, fixed: { total: 0 } },
    sides: { old: side, fixed: { ...side, sarif_sha256: reference } } };
  const source = (input, nativeBundles = [bundle]) => receipt(caseReceipt({
    next: 'enhance_native_family_model', nativeBundles, traceFlow: {
      native_detector_pairing: { paired_families: ['sql'], missing_families: [] },
      changed_file_family_alerts: [], native_detector_inputs: [input],
    }, coverage: { source_routing: { old: { routes: [{ path: alert.path, sha256: alert.source_sha256 }] },
      fixed: { routes: [{ path: alert.path, sha256: reference }] } } },
  }));
  const result = investigateRecall(source(paired), investigator);
  assert.equal(result.strict_hits, 1);
  assert.equal(result.unresolved_cases, 1);
  const { evidence } = result.observations[0];
  assert.equal(evidence.next, 'review_native_family_attribution');
  assert.equal(evidence.follow_up, 'family_attribution_review_needed');
  assert.deepEqual(evidence.family_attribution_bundles, [bundle]);
  assert.deepEqual(evidence.candidates, []);
  assert.deepEqual(evidence.family_attribution_candidates, [{ ...alternate, registered_families: ['sql'],
    bundle_sha256: bundle, query_sha256: manifest, old_sarif_sha256: sourceReport, fixed_sarif_sha256: reference,
    fixed_source_sha256: reference }]);
  assert.equal(result.reflection[0].with_review_candidates, 1);
  const memory = result.family_attribution_patterns[0];
  assert.deepEqual(memory.cases, [{ advisory: 'case-a', observation_sha256: result.observations[0].observation_sha256 }]);
  assert.equal(memory.distinct_alerts, 1);
  assert.equal(memory.distinct_hunk_alerts, 1);
  const unrelatedFixed = { ...paired, raw_alert_counts: { old: 2, fixed: 1 },
    alternate_family_changed_files: [{ ...alternate, fixed_rule_path_absent: true }] };
  const withFixed = investigateRecall(source(unrelatedFixed), investigator);
  assert.equal(withFixed.strict_hits, result.strict_hits);
  assert.equal(withFixed.observations[0].evidence.next, 'review_native_family_attribution');
  assert.equal(withFixed.observations[0].evidence.family_attribution_candidates[0].fixed_rule_path_absent, true);
  const reconsidered = investigateRecall(source(paired), investigator, result);
  assert.equal(reconsidered.reused_observations, 1);
  assert.deepEqual(reconsidered.family_attribution_patterns, result.family_attribution_patterns);
  assert.throws(() => investigateRecall(source({ ...paired, alternate_family_changed_files:
    [{ ...alternate, detector_families: ['sql'] }] }), investigator), /Unbound alternate family alert/);
  for (const input of [
    source({ ...paired, raw_alert_counts: { old: 2, fixed: 1 } }),
    source({ ...paired, raw_alert_counts: { old: 2 } }),
    source({ ...paired, sides: { old: side } }),
    source({ ...paired, sides: { old: side, fixed: { ...side, archive_sha256: undefined } } }),
    source({ ...paired, sides: { old: side, fixed: { ...side, query_sha256: sourceReport } } }),
    source({ ...paired, sides: { old: side, fixed: { ...side, java_classpath_diagnostics: ['missing'] } } }),
    source({ ...paired, bundle_sha256: 'bad-digest' }, ['bad-digest']),
    source(paired, []),
  ]) {
    const { evidence: fallback } = investigateRecall(input, investigator).observations[0];
    assert.equal(fallback.next, 'enhance_native_family_model');
    assert.equal(fallback.family_attribution_bundles, undefined);
    assert.equal(fallback.family_attribution_candidates, undefined);
  }
});

test('advisory context adds review resources only for the exact exposed observation', () => {
  const result = investigateRecall(receipt(), investigator);
  const exposed = { ...result, manifest_sha256: 'bb7a28c66c7062256851933a1e746c1fb33327021e53294d3a2e6e10d04deb60' };
  const { advisory, input_sha256, observation_sha256 } = exposed.observations[0];
  const row = { advisory, input_sha256, observation_sha256, metadata_response_sha256: reference,
    registered_cwes: ['CWE-295'], provider_cwes: ['CWE-295', 'CWE-79', 'CWE-613'],
    state: 'verified_public_metadata', withdrawn_at: null };
  const context = { schema: 'factory.recall-advisory-review-context.v1', manifest_sha256: exposed.manifest_sha256,
    score_sha256: reference, rows: [row] };
  const pattern = { manifest_sha256: exposed.manifest_sha256, cases: [{ ghsa: advisory, cwes: ['CWE-295'] }] };
  const [bound] = bindAdvisoryReviewContext(exposed, reference, context, pattern);
  assert.deepEqual(bound.additional_detector_families, ['xss']);
  assert.deepEqual(bound.unmodeled_cwes, ['CWE-613']);
  assert.equal(exposed.strict_hits, 1);
  assert.throws(() => bindAdvisoryReviewContext(result, reference, context, pattern), /exposed development score/);
  assert.throws(() => bindAdvisoryReviewContext(exposed, investigator, context, pattern), /exposed development score/);
  assert.throws(() => bindAdvisoryReviewContext(exposed, reference,
    { ...context, rows: [{ ...row, observation_sha256: manifest }] }, pattern), /case or source differs/);
  assert.throws(() => bindAdvisoryReviewContext(exposed, reference,
    { ...context, rows: [{ ...row, registered_cwes: ['CWE-79'] }] }, pattern), /registered weaknesses differ/);
});

test('investigator preserves raw native alerts, zero alerts and unknown legacy counts', () => {
  const rawCounts = [{ old: 2, fixed: 3 }, { old: 0, fixed: 0 }, undefined, { old: 1, fixed: 0 }];
  const inputs = rawCounts.map((counts, index) => ({
    bundle_sha256: String(index + 1).repeat(64),
    sides: { old: { sarif_sha256: sourceReport }, fixed: { sarif_sha256: manifest } },
    family_alert_counts: { old: { total: index === 3 ? 1 : 0, changed_file: index === 3 ? 1 : 0 },
      fixed: { total: index === 0 ? 1 : 0 } },
    ...(counts ? { raw_alert_counts: counts } : {}),
  }));
  const inputFor = native_detector_inputs => receipt(caseReceipt({ traceFlow: {
    changed_file_family_alerts: [], native_detector_inputs,
  } }));
  const input = inputFor(inputs);
  const result = investigateRecall(input, investigator);
  assert.equal(result.strict_hits, 1);
  const [observation] = result.observations;
  assert.deepEqual(observation.evidence.native_detector_inputs,
    inputs.map((input, index) => ({ ...input, raw_alert_counts: rawCounts[index] ?? null })));
  assert.deepEqual(observation.evidence.candidates, []);
  assert.deepEqual(observation.native_alert_diagnostics, [
    'raw_alerts_without_registered_family', 'zero_raw_alerts', 'unknown', 'registered_family_alerts',
  ].map((status, index) => ({ bundle_sha256: inputs[index].bundle_sha256, status,
    other_family_alert_counts: [{ old: 2, fixed: 2 }, { old: 0, fixed: 0 }, { old: null, fixed: null },
      { old: 0, fixed: 0 }][index] })));
  assert.deepEqual(observation.detector_evidence.map(arm => arm.next_check), [
    'verify_query_family_attribution', 'check_detector_model_and_scope', 'verify_capture_accounting',
    'compare_registered_alert_spans',
  ]);
  assert.deepEqual(observation.detector_evidence[0].sides.fixed, {
    raw_alerts: 3, registered_family_alerts: 1, changed_file_family_alerts: null,
    unresolved_family_alert_locations: null, other_family_alerts: 2,
    sarif_sha256: manifest, query_sha256: null, extraction_coverage_sha256: null,
  });
  const outside = { ...inputs[3], family_alert_counts: { ...inputs[3].family_alert_counts,
    old: { total: 1, changed_file: 0 } } };
  assert.equal(investigateRecall(inputFor([outside]), investigator).observations[0].detector_evidence[0].next_check,
    'verify_registered_alert_locations');
  const invalidLocation = { ...outside, family_alert_counts: { ...outside.family_alert_counts,
    old: { total: 1, changed_file: 1, unresolved_locations: 2 } } };
  assert.throws(() => investigateRecall(inputFor([invalidLocation]), investigator), /locations exceed family/);
  const overlapping = { ...outside, family_alert_counts: { ...outside.family_alert_counts,
    old: { total: 1, changed_file: 1, unresolved_locations: 1 } } };
  assert.equal(investigateRecall(inputFor([overlapping]), investigator).observations[0].detector_evidence[0].next_check,
    'compare_registered_alert_spans');
  const retainedSide = { total: 1, changed_file: 0, unresolved_locations: 0 };
  const retained = { ...inputs[3], raw_alert_counts: { old: 1, fixed: 1 },
    family_alert_counts: { old: retainedSide, fixed: retainedSide, retained_outside: 1 } };
  assert.equal(investigateRecall(inputFor([retained]), investigator).observations[0].detector_evidence[0].next_check,
    'extend_detector_evidence_after_retained_alerts');
  assert.equal(investigateRecall(inputFor([{ ...inputs[1], family_queries: {} }]), investigator)
    .observations[0].detector_evidence[0].next_check, 'verify_query_family_registration');
  const partial = { ...inputs[0], family_alert_counts: { fixed: { total: 1 } } };
  const [unknown] = investigateRecall(inputFor([partial]), investigator).observations[0].native_alert_diagnostics;
  assert.deepEqual(unknown, { bundle_sha256: partial.bundle_sha256, status: 'unknown',
    other_family_alert_counts: { old: null, fixed: 2 } });
  for (const side of ['old', 'fixed']) {
    for (const total of [-1, 0.5, '1', 4]) {
      const malformed = { ...inputs[0], family_alert_counts: { ...inputs[0].family_alert_counts, [side]: { total } } };
      assert.throws(() => investigateRecall(inputFor([malformed]), investigator), /native alert count|exceed raw/i);
    }
    const malformed = { ...inputs[0], raw_alert_counts: { ...inputs[0].raw_alert_counts, [side]: -1 } };
    assert.throws(() => investigateRecall(inputFor([malformed]), investigator), /Invalid native alert count/);
  }
  const prior = structuredClone(result);
  delete prior.observations[0].native_alert_diagnostics;
  const resumed = investigateRecall(input, investigator, prior);
  assert.equal(resumed.reused_observations, 1);
  assert.deepEqual(resumed.observations, result.observations);
});

test('scannable repair reconciles exact side and source coverage without changing credit', () => {
  const path = 'cross.ts';
  const gap = side => ({ side, path, state: 'cross_language' });
  const capture = { sarif_sha256: sourceReport, coverage_sha256: investigator };
  const prepared = (recovered, proof) => ({ inventoried_paths: 1, inventory_sha256: manifest,
    routes: [recovered ? { path, state: 'pattern_parsed', scope: 'scannable', sha256: alert.source_sha256, bytes: 8 }
      : { path, state: 'cross_language' }], ...(proof ? { scannable_capture: proof } : {}) });
  const pair = ({ old = false, fixed = false, proof = capture, gaps, strict } = {}) => {
    const coverage = { source_routing: { old: prepared(old, old && proof), fixed: prepared(fixed, fixed && proof) } };
    const baseline = receipt(caseReceipt({ coverage, strict, sourceGaps: gaps ?? [gap('old'), gap('fixed')].filter(
      item => !(item.side === 'old' ? old : fixed)), scannableScore: old || fixed ? sourceReport : null }));
    return { ...baseline, input_sha256: sourceReport, reference_sha256: manifest,
      pattern_join: { ...baseline.pattern_join, pattern_score_sha256: investigator } };
  };
  const before = pair();
  const after = pair({ old: true });
  const expected = compareScannableRepairs(before, after, investigator);
  assert.deepEqual([expected.requested_paths, expected.verified_paths, expected.pending_paths,
    expected.incidental_paths, expected.strict_before, expected.strict_after], [2, 1, 1, 0, 1, 1]);
  assert.deepEqual(expected.resolved[0], { advisory: 'case-a', input_sha256: 'e'.repeat(64), side: 'old', path,
    source_sha256: alert.source_sha256, bytes: 8, scannable_score_sha256: sourceReport, ...capture });
  assert.equal(compareScannableRepairs(after, after, investigator).verified_paths, 0);
  const stillOpen = compareScannableRepairs(before, pair({ old: true, gaps: [gap('old'), gap('fixed')] }), investigator);
  assert.deepEqual([stillOpen.requested_paths, stillOpen.verified_paths, stillOpen.pending_paths, stillOpen.incidental_paths],
    [2, 0, 2, 1]);
  assert.throws(() => compareScannableRepairs(pair({ gaps: [gap('unknown')] }), after, investigator), /Invalid or repeated/);
  const incidental = compareScannableRepairs(pair({ gaps: [gap('old')] }), pair({ fixed: true }), investigator);
  assert.deepEqual([incidental.verified_paths, incidental.incidental_paths], [0, 1]);
  assert.throws(() => compareScannableRepairs(before, pair({ old: true, proof: null }), investigator), /Unbound scannable repair/);
  assert.throws(() => compareScannableRepairs(after, before, investigator), /existing capture/);
  assert.throws(() => compareScannableRepairs(pair({ gaps: [gap('old'), gap('old')] }), after, investigator), /repeated/);
  const swapped = pair({ old: true, strict: true });
  swapped.pattern_join.case_evidence[1] = caseReceipt({ advisory: 'case-b' });
  assert.throws(() => compareScannableRepairs(before, swapped, investigator), /strict verdict/);
  const stale = pair({ old: true });
  stale.pattern_join.pattern_score_sha256 = manifest;
  assert.throws(() => compareScannableRepairs(before, stale, investigator), /primary scoring inputs/);
});

test('paired traces reach review with both reports and the exact old input paths', () => {
  const candidate = { rule: alert.rule, anchor: { path: 'guard.ts', line: 8 }, sink: { path: alert.path, line: 10 },
    source_paths: ['guard.ts', alert.path], fixed_sink_residual: true,
    old_sources: ['guard.ts', alert.path].map(path => ({ path, sha256: alert.source_sha256 })) };
  const bundle = '1'.repeat(64);
  const fixed = '2'.repeat(64);
  const pair = { trace_sha256: '3'.repeat(64), candidates: [candidate], fixed_sarif_sha256: fixed };
  const native = { ...pair, bundle_sha256: bundle, old_flow_sha256: '4'.repeat(64), fixed_sources_sha256: '5'.repeat(64) };
  const counts = { old: { total: 1, byte_verified_outside: 1 }, fixed: { total: 1, byte_verified_outside: 1 },
    retained_outside: 1 };
  const flow = { native_detector_inputs: [{ bundle_sha256: bundle, family_alert_counts: counts,
    sides: { old: { sarif_sha256: sourceReport }, fixed: { sarif_sha256: fixed } } }], bound_native_traces: [native],
    pattern_trace_evidence: { ...pair, paired_replay_verified: true, old_sarif_sha256: sourceReport } };
  const review = traceFlow => investigateRecall(receipt(caseReceipt({ traceFlow })), investigator);
  const reviewed = review(flow);
  assert.equal(reviewed.strict_hits, 1);
  assert.deepEqual(reviewed.observations[0].evidence.native_detector_inputs,
    [{ ...flow.native_detector_inputs[0], raw_alert_counts: null }]);
  const traces = reviewed.observations[0].evidence.trace_reviews;
  assert.deepEqual(traces.map(item => item.engine), ['pattern', 'codeql']);
  for (const item of traces) {
    assert.equal(item.fixed_sarif_sha256, fixed);
    assert.equal(item.old_sarif_sha256, sourceReport);
    assert.deepEqual(item.candidates, [candidate]);
  }
  assert.equal(traces[1].old_flow_sha256, native.old_flow_sha256);
  assert.throws(() => review({ ...flow, bound_native_traces: [{ ...native, fixed_sarif_sha256: sourceReport }] }),
    /Native trace fixed report differs/);
  const partialFlow = { bound_native_traces: [{ ...native, old_sarif_sha256: sourceReport }] };
  const partial = investigateRecall(receipt(caseReceipt({ nativeBundles: [bundle], traceFlow: partialFlow })),
    investigator);
  assert.equal(partial.strict_hits, 1);
  assert.equal(partial.observations[0].evidence.trace_reviews[0].incomplete_native_pair, true);
  assert.deepEqual(partial.observations[0].evidence.trace_reviews[0].candidates, [candidate]);
  assert.throws(() => review(partialFlow), /Unbound native trace bundle/);
  const missingPath = { ...candidate, source_paths: [...candidate.source_paths, 'intermediate.ts'] };
  assert.throws(() => review({ pattern_trace_evidence: { ...flow.pattern_trace_evidence, candidates: [missingPath] } }),
    /Unbound trace review path/);
});

test('same-location native alerts keep their distinct traces and occurrence counts', () => {
  const first = { ...alert, alert_sha256: '1'.repeat(64), trace_sha256: '2'.repeat(64), occurrences: 2 };
  const second = { ...first, alert_sha256: '3'.repeat(64), trace_sha256: '4'.repeat(64), occurrences: 1 };
  const withAlerts = alerts => investigateRecall(receipt(caseReceipt({
    traceFlow: { changed_file_family_alerts: [{ old: { alerts }, old_sarif_sha256: sourceReport }] },
  })), investigator);
  const result = withAlerts([first, second]);
  assert.equal(result.strict_hits, 1);
  assert.deepEqual(result.observations[0].evidence.candidates.map(({ alert_sha256, trace_sha256, occurrences }) =>
    [alert_sha256, trace_sha256, occurrences]), [
    [first.alert_sha256, first.trace_sha256, 2], [second.alert_sha256, second.trace_sha256, 1],
  ]);
  assert.throws(() => withAlerts([{ ...first, trace_sha256: undefined }]), /Unbound native alert fingerprint/);
});

test('only a bound old-side nonlocal alert enters the review queue', () => {
  const bundle = '1'.repeat(64), fixed = '2'.repeat(64);
  const outside = { ...alert, alert_sha256: '3'.repeat(64), trace_sha256: '4'.repeat(64), occurrences: 1 };
  const pair = { bundle_sha256: bundle, old_sarif_sha256: sourceReport, fixed_sarif_sha256: fixed,
    old: [outside], fixed: [{ ...outside, trace_sha256: '5'.repeat(64) }] };
  const arm = { bundle_sha256: bundle, family_queries: { path: [alert.rule] },
    sides: { old: { sarif_sha256: sourceReport }, fixed: { sarif_sha256: fixed } } };
  const candidates = (changes, ...inputs) => investigateRecall(receipt(caseReceipt({
    next: 'review_nonlocal_family_alerts',
    traceFlow: { changed_file_family_alerts: [], outside_family_alert_changes: [changes],
      native_detector_inputs: inputs },
  })), investigator);
  const accepted = candidates(pair, arm);
  assert.equal(accepted.strict_hits, 1);
  assert.deepEqual(accepted.observations[0].evidence.outside_family_alert_changes, [pair]);
  assert.equal(accepted.observations[0].evidence.follow_up, 'candidate_ready_for_review');
  assert.equal(accepted.reflection[0].with_review_candidates, 1);
  const bindTrace = trace_threads => ({
    ...outside, span: null, trace_threads, trace_sha256: caseDigest(trace_threads),
    alert_sha256: sha256(JSON.stringify([outside.rule, outside.path, outside.line, null,
      outside.source_sha256, trace_threads])),
  });
  const source = ['adapter.js', 2, '6'.repeat(64), null, null];
  const sink = [outside.path, outside.line, outside.source_sha256, null, null];
  const trace = [[[source, sink]]];
  assert.equal(completeNativeAlertTrace({ ...outside, span: null }, trace), true);
  assert.equal(completeNativeAlertTrace({ ...outside, span: null, source_sha256: '0'.repeat(64) }, trace), false);
  const traced = { ...pair, old: [bindTrace(trace)], fixed: [bindTrace([[[['adapter.js', 3, ...source.slice(2)], sink]]])] };
  assert.deepEqual(candidates(traced, arm).observations[0].evidence.outside_family_alert_changes, [traced]);
  for (const changes of [
    { ...traced, fixed_sarif_sha256: sourceReport },
    { ...traced, old: [{ ...bindTrace(trace), trace_sha256: outside.trace_sha256 }] },
    { ...traced, old: [bindTrace([[[source]]])] },
    { ...traced, old: [bindTrace([[[source, [outside.path, outside.line + 1, ...sink.slice(2)]]]])] },
    { ...traced, old: [bindTrace([[[['adapter.js', 2, null, null, null], sink]]])] },
  ]) assert.throws(() => candidates(changes, arm), /Unbound native alert delta trace/);
  for (const declined of [
    candidates(pair),
    candidates({ ...pair, fixed_sarif_sha256: sourceReport }, arm),
    candidates({ ...pair, old_sarif_sha256: fixed }, arm),
    candidates({ ...pair, old: [] }, arm),
    candidates({ ...pair, fixed: undefined }, arm),
    candidates({ ...pair, old: [{ ...outside, occurrences: 0 }] }, arm),
    candidates({ ...pair, old: [{ ...outside, trace_sha256: 'unbound' }] }, arm),
    candidates(pair, { ...arm, family_queries: { path: ['unrelated.rule'] } }),
    candidates(pair, { ...arm, family_queries: { path: 'other fixture.rule' } }),
  ]) {
    assert.equal(declined.strict_hits, 1);
    assert.equal(declined.observations[0].evidence.follow_up, 'investigation_needed');
    assert.equal(declined.reflection[0].with_review_candidates, 0);
  }
});

test('paired coverage and route evidence reach review without changing the verdict', () => {
  const route = { path: alert.path, sha256: alert.source_sha256, state: 'pattern_parsed' };
  const fixed = { ...route, state: 'parser_recheck', sha256: '1'.repeat(64) };
  const source_routing = { old: { routes: [route], scannable_capture: { sarif_sha256: sourceReport } },
    fixed: { routes: [fixed] } };
  const coverage = { source_routing, php_source_accounting: { fixed: { eligible: 1 } } };
  const traceFlow = { changed_file_family_alerts: [], php_detector_replay: { file_hit: false },
    sql_mapper_handoffs: [{ old: { mapper: route }, fixed: { mapper: fixed } }],
    outside_family_alert_changes: [{ bundle_sha256: '2'.repeat(64) }] };
  const result = investigateRecall(receipt(caseReceipt({ coverage, traceFlow })), investigator);
  const { evidence } = result.observations[0];
  assert.equal(result.strict_hits, 1);
  assert.deepEqual(evidence.coverage.source_routing, source_routing);
  assert.deepEqual(evidence.coverage.php_source_accounting, coverage.php_source_accounting);
  assert.deepEqual(evidence.php_detector_replay, traceFlow.php_detector_replay);
  assert.deepEqual(evidence.sql_mapper_handoffs, traceFlow.sql_mapper_handoffs);
  assert.deepEqual(evidence.outside_family_alert_changes, traceFlow.outside_family_alert_changes);
  assert.equal(evidence.follow_up, 'candidate_ready_for_review');
  assert.equal(result.reflection[0].with_review_candidates, 1);
});

test('verified PHP fixed-side evidence reaches the observer, including a measured zero', () => {
  const residuals = options => investigateRecall(receipt(caseReceipt(options)), investigator)
    .observations[0].evidence.fixed_hunk_residuals;
  assert.deepEqual(residuals(), { pattern: 0, native: 1 });
  assert.deepEqual(residuals({ phpResiduals: 0 }), { pattern: 0, native: 1, php: 0 });
  assert.deepEqual(residuals({ phpResiduals: 2 }), { pattern: 0, native: 1, php: 2 });
});

test('memory revalidates an exact observation and rejects stale or altered observations', () => {
  const cold = investigateRecall(receipt(), investigator);
  const warm = investigateRecall(receipt(), investigator, cold);
  assert.equal(warm.reused_observations, 1);
  assert.deepEqual(warm.observations, cold.observations);
  assert.equal(investigateRecall(receipt(caseReceipt({ input: 'f'.repeat(64) })),
    investigator, cold).reused_observations, 0);
  assert.equal(investigateRecall(receipt(), 'f'.repeat(64), cold).reused_observations, 0);
  cold.observations[0].evidence.next = 'tampered';
  assert.equal(investigateRecall(receipt(), investigator, cold).reused_observations, 0);
  cold.observations[0].observation_sha256 = 'f'.repeat(64);
  assert.equal(investigateRecall(receipt(), investigator, cold).reused_observations, 0);
});

test('deferred capture plans remain visible without populating the next action', () => {
  const deferred = ['f'.repeat(64)];
  const { evidence } = investigateRecall(receipt(caseReceipt({ deferredPlans: deferred })), investigator).observations[0];
  assert.equal(evidence.next, 'review_bound_path');
  assert.deepEqual(evidence.plans, []);
  assert.deepEqual(evidence.deferred_plan_sha256s, deferred);
});

test('receipt tampering and a changed strict total fail closed', () => {
  const input = receipt();
  input.pattern_join.case_evidence[0].layers[2].native_detector_pairing.missing_families.push('sql');
  assert.throws(() => investigateRecall(input, investigator), /chain differs/);
  const tamperedDigest = receipt();
  tamperedDigest.pattern_join.case_evidence[0].evidence_sha256 = '0'.repeat(64);
  assert.throws(() => investigateRecall(tamperedDigest, investigator), /Case evidence digest differs/);
  const reordered = receipt();
  const rows = reordered.pattern_join.case_evidence;
  rows[0] = Object.fromEntries(Object.entries(rows[0]).reverse());
  rows[0].layers = rows[0].layers.map(layer => Object.fromEntries(Object.entries(layer).reverse()));
  assert.deepEqual(investigateRecall(reordered, investigator), investigateRecall(receipt(), investigator));
  const count = receipt();
  count.pattern_join.combined_hunk_hits = 2;
  assert.throws(() => investigateRecall(count, investigator), /Strict case total differs/);
  const duplicate = receipt();
  duplicate.pattern_join.case_evidence[1] = duplicate.pattern_join.case_evidence[0];
  assert.throws(() => investigateRecall(duplicate, investigator), /roster or verdict differs/);
});

test('the observer publishes a pinned receipt once without overwriting a review packet', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-write-recall-observations-'));
  const path = join(root, 'observations.json');
  t.after(() => {
    unlinkSync(path);
    rmdirSync(root);
  });
  const input = receipt();
  const digest = sha256(JSON.stringify(input));
  writeRecallObservations(path, input, digest);
  const original = readFileSync(path);
  const observed = JSON.parse(original);
  assert.equal(observed.source_score_sha256, digest);
  assert.equal(observed.strict_hits, 1);
  assert.throws(() => writeRecallObservations(path, input, digest), { code: 'EEXIST' });
  assert.deepEqual(readFileSync(path), original);
});

test('the opt-in review queue ranks distinct unresolved cases and preserves observation evidence', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-recall-review-queue-'));
  t.after(() => rmSync(root, { recursive: true }));
  const makeCase = (advisory, missing_families, paired_families, options = {}) => caseReceipt({
    advisory, manifestSha: exposedManifest,
    traceFlow: { native_detector_pairing: { missing_families, paired_families } }, ...options,
  });
  const cases = [
    makeCase('miss-a', ['sql', 'sql'], ['xss']),
    makeCase('miss-b', [], ['sql']),
    makeCase('miss-c', [], []),
    makeCase('miss-d', ['sql', 'xss'], [], { next: 'native_family_unmapped' }),
    makeCase('strict', [], ['sql'], { strict: true }),
  ];
  const input = { ...receipt(), manifest_sha256: exposedManifest,
    pattern_join: { verified_pattern_cases: cases.length, combined_hunk_hits: 1, case_evidence: cases } };
  const source = join(root, 'score.json');
  const out = join(root, 'observations.json');
  const baseline = join(root, 'baseline.json');
  const bytes = JSON.stringify(input);
  writeFileSync(source, bytes);
  execFileSync(process.execPath, ['scripts/recall_observer.mjs', source, sha256(bytes), out, '--review-queue']);
  writeRecallObservations(baseline, input, sha256(bytes));
  const { review_queue: queue, ...legacy } = JSON.parse(readFileSync(out));
  assert.deepEqual(legacy, JSON.parse(readFileSync(baseline)));
  assert.equal(legacy.strict_hits, 1);
  assert.equal(legacy.unresolved_cases, 4);
  assert.equal(queue.measured_recall_gain, null);
  assert.equal(queue.authority, 'review_only');
  assert.equal(queue.source_score_sha256, legacy.source_score_sha256);
  assert.equal(queue.distinct_unresolved_cases, 4);
  assert.equal(queue.unresolved_roster_sha256, caseDigest(legacy.observations.map(
    ({ advisory, input_sha256, observation_sha256 }) => [advisory, input_sha256, observation_sha256])));
  assert.deepEqual(queue.items.map(item => item.distinct_unresolved_cases), [2, 1, 1, 1]);
  assert.deepEqual(queue.items.map(item => item.rank), [1, 2, 3, 4]);
  const first = queue.items[0];
  assert.equal(first.detector_family, 'sql');
  assert.equal(first.route, 'review_bound_path');
  assert.equal(first.owner_role, 'recall_evidence_reviewer');
  assert.ok(queue.items.filter(item => item.route === 'native_family_unmapped')
    .every(item => item.owner_role === 'detector_reviewer'));
  assert.deepEqual(queue.items.slice(1).map(item => item.id), queue.items.slice(1).map(item => item.id).sort());
  assert.equal(queue.items.find(item => item.detector_family === null).cases[0].advisory, 'miss-c');
  assert.deepEqual(first.cases, legacy.observations.slice(0, 2).map(
    ({ advisory, evidence_sha256, observation_sha256, detector_evidence }) => ({
      advisory, evidence_sha256, observation_sha256, detector_evidence_sha256: caseDigest([detector_evidence]),
      detector_checks: ['verify_capture_accounting'], review_ready: true, deleted_line_candidate: false,
    })));
  const { queue_sha256, ...payload } = queue;
  assert.equal(queue_sha256, caseDigest([payload]));
  assert.deepEqual(queue.rank_basis, ['deleted_line_candidate_cases', 'review_ready_cases', 'distinct_unresolved_cases']);
  assert.ok(queue.items.every(item => item.review_ready_cases === item.distinct_unresolved_cases && item.deleted_line_candidate_cases === 0));
});

test('the review queue ranks groups with a deleted-line candidate before larger groups', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-recall-review-deleted-'));
  t.after(() => rmSync(root, { recursive: true }));
  const onDeleted = { ...alert, path: 'deleted.ts', on_registered_hunk: true, on_deleted_line: true };
  const located = { changed_file_family_alerts: [{ old: { alerts: [onDeleted] }, old_sarif_sha256: sourceReport,
    fixed: { alerts: [] }, fixed_sarif_sha256: sourceReport }] };
  const cases = [
    caseReceipt({ advisory: 'miss-a', manifestSha: exposedManifest, traceFlow: { native_detector_pairing: { missing_families: ['sql'], paired_families: [] } } }),
    caseReceipt({ advisory: 'miss-b', manifestSha: exposedManifest, traceFlow: { native_detector_pairing: { missing_families: ['sql'], paired_families: [] } } }),
    caseReceipt({ advisory: 'miss-c', manifestSha: exposedManifest,
      traceFlow: { native_detector_pairing: { missing_families: ['xss'], paired_families: [] }, ...located } }),
  ];
  const input = { ...receipt(), manifest_sha256: exposedManifest,
    pattern_join: { verified_pattern_cases: cases.length, combined_hunk_hits: 0, case_evidence: cases } };
  const bytes = JSON.stringify(input), out = join(root, 'observations.json');
  writeRecallObservations(out, input, sha256(bytes), { includeReviewQueue: true });
  const { review_queue: queue } = JSON.parse(readFileSync(out));
  assert.deepEqual(queue.items.map(item => [item.detector_family, item.distinct_unresolved_cases, item.deleted_line_candidate_cases]),
    [['xss', 1, 1], ['sql', 2, 0]]);
  assert.deepEqual(queue.items.map(item => item.rank), [1, 2]);
  assert.equal(queue.items[0].cases[0].deleted_line_candidate, true);
});

test('the review queue refuses an unregistered manifest and a broken observation chain', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-recall-review-rejected-'));
  t.after(() => rmSync(root, { recursive: true }));
  const out = join(root, 'observations.json');
  assert.throws(() => writeRecallObservations(out, { ...receipt(), scope: 'exposed_development' }, reference,
    { includeReviewQueue: true }), /registered exposed development manifest/);
  const input = { ...receipt(), manifest_sha256: exposedManifest };
  input.pattern_join.case_evidence[0].layers[2].native_detector_pairing.missing_families.push('sql');
  assert.throws(() => writeRecallObservations(out, input, reference, { includeReviewQueue: true }), /chain differs/);
  assert.throws(() => readFileSync(out), { code: 'ENOENT' });
});

test('observer links prior misses to verified score changes without claiming detector credit', t => {
  const directory = mkdtempSync(join(tmpdir(), 'cf-recall-follow-up-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const scoringPins = { reference_sha256: reference, diff_sha256: '2'.repeat(64), changed_files_sha256: '3'.repeat(64) };
  const pair = (strict, other = true, overrides = {}) => ({
    ...receipt(),
    reference_sha256: reference,
    pattern_join: { verified_pattern_cases: 2, combined_hunk_hits: Number(strict) + Number(other),
      case_evidence: [caseReceipt({ strict, scoringPins, ...overrides }),
        caseReceipt({ advisory: 'case-b', strict: other, scoringPins })] },
  });
  const before = pair(false);
  const after = pair(true);
  const beforeSha = sha256(JSON.stringify(before)), afterSha = sha256(JSON.stringify(after));
  const previousPath = join(directory, 'before.json');
  const output = join(directory, 'after.json');
  writeRecallObservations(previousPath, before, beforeSha);
  const prior = JSON.parse(readFileSync(previousPath));
  writeRecallObservations(output, after, afterSha, { prior, followUpFrom: { receipt: before, sha256: beforeSha } });
  const followUp = JSON.parse(readFileSync(output)).detector_follow_up;
  assert.equal(followUp.strict_before, 1);
  assert.equal(followUp.strict_after, 2);
  assert.deepEqual(followUp.lost, []);
  assert.deepEqual(followUp.recovered.map(row => [row.advisory, row.prior_route, row.observation_sha256]),
    [['case-a', 'review_bound_path', prior.observations[0].observation_sha256]]);
  assert.equal(before.pattern_join.combined_hunk_hits, 1);
  const changed = pair(false, true, { input: 'f'.repeat(64) });
  assert.throws(() => writeRecallObservations(join(directory, 'invalid.json'), after, afterSha,
    { followUpFrom: { receipt: changed, sha256: sha256(JSON.stringify(changed)) } }), /case inputs differ/);
  const corrupt = structuredClone(before);
  corrupt.pattern_join.case_evidence[0].layers[0].stage = 'verdict';
  assert.throws(() => writeRecallObservations(join(directory, 'corrupt.json'), after, afterSha,
    { followUpFrom: { receipt: corrupt, sha256: sha256(JSON.stringify(corrupt)) } }), /evidence chain differs/);
  for (const unbound of [
    { ...before, reference_sha256: '4'.repeat(64) },
    pair(false, true, { scoringPins: { ...scoringPins, diff_sha256: undefined } }),
  ]) assert.throws(() => writeRecallObservations(join(directory, 'unbound.json'), after, afterSha,
    { followUpFrom: { receipt: unbound, sha256: sha256(JSON.stringify(unbound)) } }), /reference differs|case inputs differ/);
  const exchanged = pair(true, false);
  const exchangedPath = join(directory, 'exchanged.json');
  writeRecallObservations(exchangedPath, exchanged, sha256(JSON.stringify(exchanged)),
    { followUpFrom: { receipt: before, sha256: beforeSha } });
  const exchange = JSON.parse(readFileSync(exchangedPath)).detector_follow_up;
  assert.deepEqual(exchange.recovered.map(row => row.advisory), ['case-a']);
  assert.deepEqual(exchange.lost.map(row => row.advisory), ['case-b']);
  assert.equal(exchange.strict_before, exchange.strict_after);
  assert.equal(exchange.attribution_changes, undefined);

  const fromPattern = pair(true, true, { state: 'registered_hunk_hit' });
  const toNative = pair(true, true, { state: 'verified_native_addition' });
  const readTransfer = (name, previous, current) => {
    const path = join(directory, name + '.json');
    writeRecallObservations(path, current, sha256(JSON.stringify(current)),
      { followUpFrom: { receipt: previous, sha256: sha256(JSON.stringify(previous)) } });
    return JSON.parse(readFileSync(path)).detector_follow_up;
  };
  const transfer = readTransfer('pattern-to-native', fromPattern, toNative);
  assert.deepEqual([transfer.strict_before, transfer.strict_after, transfer.recovered, transfer.lost], [2, 2, [], []]);
  assert.deepEqual(transfer.attribution_changes, [{ advisory: 'case-a',
    input_sha256: fromPattern.pattern_join.case_evidence[0].input_sha256,
    evidence_sha256: fromPattern.pattern_join.case_evidence[0].evidence_sha256,
    current_evidence_sha256: toNative.pattern_join.case_evidence[0].evidence_sha256,
    previous_state: 'registered_hunk_hit', state: 'verified_native_addition' }]);
  assert.equal(readTransfer('native-to-pattern', toNative, fromPattern).attribution_changes[0].state, 'registered_hunk_hit');
  assert.equal(readTransfer('same', toNative, toNative).attribution_changes, undefined);
  assert.equal(readTransfer('legacy', after, toNative).attribution_changes, undefined);
});

test('detector requests preserve their origin and close only on a complete pinned native arm', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-detector-requests-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let index = 0;
  const readback = (input, prior) => {
    const path = join(root, 'observer-' + index++ + '.json');
    writeRecallObservations(path, input, sha256(JSON.stringify(input)), { prior });
    return JSON.parse(readFileSync(path));
  };
  const plan = '6'.repeat(64), bundle = '7'.repeat(64);
  const queued = receipt(caseReceipt({ next: 'capture_registered_pair', plans: [plan, plan, 'missing'] }));
  const prior = readback(queued);
  const [original] = prior.detector_requests;
  assert.equal(prior.detector_requests.length, 1);
  assert.equal(original.status, 'pending');
  assert.equal(original.pins.source_score_sha256, prior.source_score_sha256);
  assert.equal(original.pins.reference_sha256, reference);
  assert.equal(original.pins.observation_sha256, prior.observations[0].observation_sha256);
  assert.deepEqual(readback(queued, prior).detector_requests, [original]);
  assert.equal(readback(receipt(caseReceipt({ deferredPlans: [plan] }))).detector_requests, undefined);

  const arm = { input_sha256: original.pins.input_sha256, native_bundle_sha256: bundle,
    detector_arm: { engine: 'codeql', plan_sha256: plan },
    native_coverage: { old: { complete: true }, fixed: { complete: true } } };
  const answeredBy = (candidate, { input, proof = caseDigest([candidate]), completePacket = true } = {}) => ({
    ...receipt(caseReceipt({ input, nativeBundles: [bundle], nativeArmProofs: [{ bundle_sha256: bundle, arm_sha256: proof }],
      traceFlow: { native_detector_inputs: completePacket ? [{ bundle_sha256: bundle }] : [] } })),
    cases: [{ advisory: original.pins.advisory, input_sha256: candidate.input_sha256, arms: [candidate] }],
  });
  const matching = answeredBy(arm);
  const [answer] = readback(matching, prior).detector_requests;
  assert.equal(answer.status, 'answered');
  assert.deepEqual(answer.pins, original.pins);
  assert.equal(answer.answer.arm_sha256, caseDigest([arm]));
  assert.equal(answer.answer.evidence_sha256, matching.pattern_join.case_evidence[0].evidence_sha256);
  for (const mismatch of [
    answeredBy({ ...arm, detector_arm: { ...arm.detector_arm, plan_sha256: '8'.repeat(64) } }),
    answeredBy({ ...arm, native_coverage: { old: { complete: true }, fixed: { complete: false } } }),
    answeredBy(arm, { input: '8'.repeat(64) }),
    answeredBy(arm, { proof: '8'.repeat(64) }),
    answeredBy(arm, { completePacket: false }),
  ]) assert.deepEqual(readback(mismatch, prior).detector_requests, [original]);
  const stale = structuredClone(prior);
  stale.observations[0].evidence.plans = [];
  const [pending] = readback(matching, stale).detector_requests;
  assert.equal(pending.status, 'pending');
  assert.equal(pending.origin_verified, false);

  const phpRoute = 'capture_registered_php_pair';
  const phpPrior = readback(receipt(caseReceipt({ next: phpRoute, plans: [plan] })));
  const [phpRequest] = phpPrior.detector_requests;
  assert.equal(phpRequest.pins.route, phpRoute);
  assert.equal(phpRequest.status, 'pending');
  const side = { registered_packets: 1, packet_list_sha256: sourceReport,
    sarif_sha256: bundle, rule_execution_sha256: plan };
  const phpReceipt = (phpPlan, fixed, replay = { file_hit: false }) => receipt(caseReceipt({
    phpPlan, phpBundle: bundle, coverage: { php_source_accounting: { old: side, fixed } },
    traceFlow: { php_detector_replay: replay },
  }));
  const phpCompleted = phpReceipt(plan, side);
  const phpReadback = readback(phpCompleted, phpPrior);
  assert.equal(phpReadback.strict_hits, phpPrior.strict_hits);
  assert.equal(phpReadback.detector_requests[0].status, 'answered');
  assert.deepEqual(phpReadback.detector_requests[0].answer, {
    source_score_sha256: phpReadback.source_score_sha256,
    evidence_sha256: phpCompleted.pattern_join.case_evidence[0].evidence_sha256,
    bundle_sha256: bundle,
  });
  assert.throws(() => readback({ ...phpCompleted, reference_sha256: '8'.repeat(64) }, phpPrior), /reference/);
  for (const mismatch of [matching,
    phpReceipt('8'.repeat(64), side), phpReceipt(plan, null),
    phpReceipt(plan, side, null)]) assert.deepEqual(readback(mismatch, phpPrior).detector_requests, [phpRequest]);
});

test('both revision-scoped archive members reach review and unbound context stays pending', () => {
  const binding = { sha256: 'a'.repeat(64), archive_sha256: 'b'.repeat(64), bundle_sha256: 'c'.repeat(64) };
  const sourceGaps = ['old', 'fixed'].map(side => ({ side, path: 'config.yml', state: 'context_required',
    context_archives: [binding] }));
  sourceGaps.push({ side: 'old', path: 'unbound.yml', state: 'context_required' });
  const input = receipt(caseReceipt({ sourceGaps, nativeBundles: [binding.bundle_sha256] }));
  const { evidence } = investigateRecall(input, investigator).observations[0];
  assert.deepEqual(evidence.review_sources, ['old', 'fixed'].map(side => ({
    side, path: 'config.yml', state: 'archive_context', ...binding,
  })));
  assert.deepEqual(evidence.source_gaps, sourceGaps);
  const unbound = receipt(caseReceipt({ sourceGaps, nativeBundles: [] }));
  assert.throws(() => investigateRecall(unbound, investigator), /Unbound archive review source/);
});

test('archive context closes only exact verified old and fixed paths', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-archive-context-'));
  const bundle_sha256 = 'a'.repeat(64), path = 'config.yml', input = 'e'.repeat(64);
  const rows = ['old', 'fixed'].map((side, index) => {
    const content = Buffer.from('profile: example-' + index + '\n');
    const local_path = side + '.yml', target = join(root, local_path);
    writeFileSync(target, content);
    t.after(() => unlinkSync(target));
    return { advisory: 'case-a', case_input_sha256: input, side, path, local_path,
      bytes: content.length, sha256: sha256(content), archive_sha256: String(index + 1).repeat(64), bundle_sha256 };
  });
  const receiptPath = join(root, 'archive-context.json');
  t.after(() => unlinkSync(receiptPath));
  t.after(() => rmdirSync(root));
  const sourceGaps = rows.map(({ side, sha256, archive_sha256 }) => ({
    side, path, state: 'context_required', context_archives: [{ sha256, archive_sha256, bundle_sha256 }],
  }));
  const side = { packet_list_sha256: manifest, extraction_coverage_sha256: manifest,
    sarif_sha256: sourceReport, query_sha256: manifest, archive_sha256: manifest };
  const paired = receipt(caseReceipt({ input, sourceGaps, nativeBundles: [bundle_sha256], next: 'resolve_source_routes',
    nextAfterSource: 'enhance_native_family_model', traceFlow: {
      changed_file_family_alerts: [], native_detector_inputs: [{ bundle_sha256, raw_alert_counts: { old: 2, fixed: 0 },
        family_alert_counts: { old: { total: 0 }, fixed: { total: 0 } }, sides: { old: side, fixed: side } }],
    } }));
  const joinScore = paired.pattern_join;
  const pattern_score_sha256 = joinScore.pattern_score_sha256 = 'f'.repeat(64);
  const archiveReceipt = (...contextRows) => ({ schema: 'factory.recall-archive-context.v1',
    pattern_score_sha256, requested: contextRows.length, rows: contextRows });
  const bind = (...contextRows) => {
    const content = JSON.stringify(archiveReceipt(...contextRows));
    writeFileSync(receiptPath, content);
    const archive = { path: receiptPath, sha256: sha256(content) };
    const bound = loadRecallReviewContext(paired, { archive });
    assert.deepEqual(bound.contextPins, { archive_context_sha256: archive.sha256 });
    return bound.verifiedContext;
  };
  const review = context => investigateRecall(paired, investigator, null, context);
  assert.equal(review().observations[0].evidence.next, 'resolve_source_routes');
  const partial = review(bindArchiveReviewContext(joinScore, archiveReceipt(rows[0]), root))
    .observations[0].evidence;
  assert.equal(partial.next, 'resolve_source_routes');
  assert.equal(partial.follow_up, 'source_evidence_needed');
  assert.equal(partial.next_after_source_routes, 'enhance_native_family_model');
  assert.equal(partial.family_attribution_bundles, undefined);
  assert.deepEqual(partial.source_gaps, [sourceGaps[1]]);
  const ready = review(bind(...rows));
  assert.throws(() => loadRecallReviewContext(paired, { archive: { path: receiptPath, sha256: '0'.repeat(64) } }),
    /Recall evidence file digest differs/);
  assert.equal(ready.strict_hits, 1);
  assert.equal(ready.observations[0].evidence.next, 'review_native_family_attribution');
  assert.equal(ready.observations[0].evidence.follow_up, 'family_attribution_review_needed');
  assert.deepEqual(ready.observations[0].evidence.family_attribution_bundles, [bundle_sha256]);
  assert.deepEqual(ready.observations[0].evidence.source_gaps, []);
  assert.deepEqual(ready.observations[0].evidence.review_sources.map(source => source.local_path),
    rows.map(source => source.local_path));
  const invalid = receipt(caseReceipt({ sourceGaps, next: 'review_bound_path',
    nextAfterSource: 'enhance_native_family_model' }));
  assert.throws(() => investigateRecall(invalid, investigator), /Unbound deferred source route/);
  const [old, fixed] = rows;
  assert.throws(() => bind({ ...old, archive_sha256: fixed.archive_sha256 }), /Unbound archive context/);
  assert.throws(() => bind({ ...old, side: 'fixed' }), /Unbound archive context/);
  assert.throws(() => bind({ ...old, path: 'different.yml' }), /Unbound archive context/);
  assert.throws(() => bind({ ...old, bytes: 1048577 }), /Unbound archive context/);
  assert.throws(() => bind({ ...old, bytes: old.bytes - 1 }), /Archive context size differs/);
  assert.throws(() => bind({ ...old, case_input_sha256: '0'.repeat(64) }), /Archive context case differs/);
  assert.throws(() => bind(old, old), /Archive context case differs/);
  assert.throws(() => bind({ ...old, local_path: '../old.yml' }), /leaves the work directory/);
  writeFileSync(join(root, old.local_path), Buffer.alloc(old.bytes, 65));
  assert.throws(() => bind(old), /Archive context bytes differ/);
});

test('Git context rechecks the case revision, file bytes and duplicate source identity', t => {
  const root = mkdtempSync(join(tmpdir(), 'cf-review-context-'));
  const path = 'config.yml', target = join(root, path);
  const worktree = join(root, 'case-a');
  const bytes = Buffer.from('profile: sample\n');
  writeFileSync(target, bytes);
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(worktree);
  const config = join(root, 'gitconfig'), hooks = join(root, 'hooks');
  writeFileSync(config, '');
  mkdirSync(hooks);
  const git = (...args) => execFileSync('git', ['-c', 'core.autocrlf=false', '-c', `core.hooksPath=${hooks}`,
    '-C', worktree, ...args], { encoding: 'utf8', env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: config } }).trim();
  const commit = content => {
    writeFileSync(join(worktree, path), content);
    git('add', '--', path);
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '--quiet', '-m', 'Update fixture');
    return git('rev-parse', 'HEAD');
  };
  git('init', '--quiet');
  const repo = { ghsa: 'case-a', repository: 'fixture/config',
    revisions: { old: commit('profile: previous\n'), fixed: commit(bytes) } };
  const input = inputFingerprint(repo);
  const sourceGaps = [{ state: 'context_required', side: 'fixed', path }];
  const traceFlow = { changed_file_family_alerts: [] };
  const paired = receipt(caseReceipt({ input, sourceGaps, traceFlow, next: 'resolve_source_routes' }));
  paired.pattern_join.pattern_score_sha256 = 'e'.repeat(64);
  const row = { advisory: repo.ghsa, case_input_sha256: input, side: 'fixed', path,
    repository: repo.repository, revision: repo.revisions.fixed, local_path: path,
    git_store: 'case-a/.git',
    state: 'git_context_verified', bytes: bytes.length, sha256: sha256(bytes),
    git_blob_oid: createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex') };
  const bind = (...rows) => bindGitReviewContext(paired.pattern_join, {
    schema: 'factory.recall-git-context.v1', requested: rows.length,
    pattern_score_sha256: paired.pattern_join.pattern_score_sha256, rows,
  }, { cases: [repo] }, root);
  const result = investigateRecall(paired, investigator, null, bind(row));
  assert.equal(result.strict_hits, 1);
  assert.equal(result.observations[0].evidence.next, 'review_bound_path');
  assert.equal(result.observations[0].evidence.follow_up, 'detector_evidence_needed');
  assert.deepEqual(result.observations[0].evidence.source_gaps, []);
  assert.deepEqual(result.observations[0].evidence.review_sources.map(({ side, state, sha256 }) => [side, state, sha256]),
    [['fixed', 'git_context', row.sha256]]);
  const outstanding = { state: 'context_required', side: 'old', path };
  const partial = receipt(caseReceipt({ input, sourceGaps: [...sourceGaps, outstanding], next: 'resolve_source_routes' }));
  const partialResult = investigateRecall(partial, investigator, null, bind(row));
  assert.equal(partialResult.observations[0].evidence.next, 'resolve_source_routes');
  assert.deepEqual(partialResult.observations[0].evidence.source_gaps, [outstanding]);
  assert.throws(() => bind({ ...row, revision: repo.revisions.old }), /unresolved case revision/);
  assert.throws(() => bind(row, row), /unresolved case revision/);
  writeFileSync(target, Buffer.alloc(bytes.length + 1, 65));
  assert.throws(() => bind(row), /Git context size differs/);
  const substituted = Buffer.alloc(bytes.length, 65);
  writeFileSync(target, substituted);
  assert.throws(() => bind(row), /Git context bytes differ/);
  assert.throws(() => bind({ ...row, sha256: sha256(substituted),
    git_blob_oid: createHash('sha1').update(`blob ${substituted.length}\0`).update(substituted).digest('hex') }),
  /blob does not match the revision tree/);
  writeFileSync(target, bytes);
  assert.throws(() => bind({ ...row, git_store: '../other.git' }), /leaves the work directory/);
});

test('primary pattern leads reach review without changing strict recall', () => {
  const rule = 'fixture.pattern';
  const sink = { path: alert.path, line: alert.line, source_sha256: alert.source_sha256 };
  const traces = [[{ ...sink, line: 1 }, sink], [{ ...sink, path: 'secondary.ts', line: 1 }, sink]];
  const finding = { ...alert, rule, traces, registered_family_match: true };
  const patternAlerts = {
    old: { sarif_sha256: sourceReport, alerts: [finding, { ...finding, rule: 'fixture.irrelevant', registered_family_match: false }] },
    fixed: { sarif_sha256: sourceReport, alerts: [finding] },
  };
  const result = investigateRecall(receipt(caseReceipt({ patternAlerts })), investigator);
  const { evidence } = result.observations[0];
  assert.equal(result.strict_hits, 1);
  assert.deepEqual(evidence.candidates.filter(x => x.rule === rule), [
    { ...alert, rule, traces, lane: 'pattern', report_sha256: sourceReport, fixed_side_alert_on_same_path: true,
      fixed_side_match: 'same_bound_location' },
  ]);
  assert.ok(evidence.candidates.every(x => x.rule !== 'fixture.irrelevant'));
  finding.traces = [[{ path: alert.path, line: 1 }, sink]];
  assert.throws(() => investigateRecall(receipt(caseReceipt({ patternAlerts })), investigator), /Unbound alert trace/);
});

