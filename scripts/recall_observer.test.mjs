import test from 'node:test';
import assert from 'node:assert/strict';
import { caseDigest } from './recall_harness.mjs';
import { investigateRecall } from './recall_observer.mjs';

const manifest = 'a'.repeat(64), investigator = 'b'.repeat(64);
const alert = { rule: 'fixture.rule', path: 'sample.ts', line: 2, source_sha256: 'c'.repeat(64) };
const sourceReport = 'd'.repeat(64);
const caseReceipt = ({ advisory = 'case-a', strict = false, input = 'e'.repeat(64), phpResiduals,
  deferredPlans, sourceGaps = [], nativeBundles } = {}) => {
  const pins = { advisory, manifest_sha256: manifest, input_sha256: input,
    ...(nativeBundles ? { native_bundles: nativeBundles } : {}) };
  let prior = caseDigest([pins]);
  const layers = [
    { stage: 'sink_collection' },
    { stage: 'parser_coverage', pattern: 'miss', complete_native_captures: 1 },
    { stage: 'source_to_sink', native_detector_pairing: { missing_families: [] },
      changed_file_family_alerts: [{
        old: { alerts: [{ ...alert, path: 'other.ts' }, alert] }, old_sarif_sha256: sourceReport,
        fixed: { alerts: [alert] }, fixed_sarif_sha256: sourceReport,
      }], cross_language_pattern_alerts: { old: { sarif_sha256: sourceReport,
        alerts: [{ ...alert, rule: 'fixture.other', registered_family_match: false }] } } },
    { stage: 'fixed_side', pattern_hunk_residuals: 0, native_hunk_residuals: 1,
      ...(phpResiduals === undefined ? {} : { php_hunk_residuals: phpResiduals }) },
    { stage: 'verdict', counted_in_strict_recall: strict, next: strict ? null : 'review_bound_path',
      next_plan_sha256s: [], source_follow_up: sourceGaps,
      ...(deferredPlans ? { deferred_plan_sha256s: deferredPlans } : {}) },
  ].map(layer => {
    const packet = { ...layer, input_sha256: prior };
    prior = caseDigest([packet]);
    return { ...packet, output_sha256: prior };
  });
  return { ...pins, layers, evidence_sha256: caseDigest([{ ...pins, layers }]) };
};
const receipt = (miss = caseReceipt()) => ({
  schema: 'factory.recall-codeql-cohort-score.v2', manifest_sha256: manifest,
  pattern_join: { verified_pattern_cases: 2, combined_hunk_hits: 1,
    case_evidence: [miss, caseReceipt({ advisory: 'case-b', strict: true })] },
});

test('investigator preserves strict score and prioritizes exact evidence for unresolved review', () => {
  const input = receipt();
  const copy = structuredClone(input);
  const result = investigateRecall(input, investigator);
  assert.deepEqual(input, copy);
  assert.equal(result.strict_hits, 1);
  assert.equal(result.unresolved_cases, 1);
  assert.equal(result.manifest.authority, 'review_only');
  const { candidates, fixed_side_alerts } = result.observations[0].evidence;
  assert.deepEqual(candidates.map(row => [row.path, row.fixed_side_alert_on_same_path]),
    [['other.ts', false], ['sample.ts', true]]);
  assert.equal(fixed_side_alerts[0].report_sha256, sourceReport);
  assert.deepEqual(result.reflection, [{ route: 'review_bound_path', cases: 1, with_review_candidates: 1 }]);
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
  const count = receipt();
  count.pattern_join.combined_hunk_hits = 2;
  assert.throws(() => investigateRecall(count, investigator), /Strict case total differs/);
  const duplicate = receipt();
  duplicate.pattern_join.case_evidence[1] = duplicate.pattern_join.case_evidence[0];
  assert.throws(() => investigateRecall(duplicate, investigator), /roster or verdict differs/);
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

