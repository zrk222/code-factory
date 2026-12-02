import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { caseDigest, sha256 } from './recall_harness.mjs';

const schema = 'factory.recall-observations.v1';
const hex = /^[a-f0-9]{64}$/;
const stages = ['sink_collection', 'parser_coverage', 'source_to_sink', 'fixed_side', 'verdict'];
const manifest = Object.freeze({
  version: 1,
  purpose: 'collect and prioritize verified evidence for unresolved defensive scan cases',
  permissions: ['read_pinned_recall_receipt', 'write_local_review_packet'],
  authority: 'review_only',
  reuse: 'identical case input and evidence under the identical investigator',
});

function requireProof(ok, error) {
  if (!ok) throw new Error(error);
}

function verifyCase(row) {
  const { layers, evidence_sha256, ...pins } = row;
  requireProof(hex.test(row.input_sha256) && layers?.length === stages.length, 'Invalid case evidence');
  let prior = caseDigest([pins]);
  for (const [index, layer] of layers.entries()) {
    const { output_sha256, ...packet } = layer;
    requireProof(packet.stage === stages[index] && packet.input_sha256 === prior
      && caseDigest([packet]) === output_sha256, 'Case evidence chain differs');
    prior = output_sha256;
  }
  requireProof(caseDigest([{ ...pins, layers }]) === evidence_sha256, 'Case evidence digest differs');
}

function evidenceAlerts(layer) {
  const paired = layer.changed_file_family_alerts ?? [];
  const crossLanguage = layer.cross_language_pattern_alerts ?? {};
  return Object.fromEntries(['old', 'fixed'].map(side => {
    const alerts = paired.flatMap(pair => (pair[side]?.alerts ?? []).map(alert =>
      ({ ...alert, report_sha256: pair[side + '_sarif_sha256'] })));
    alerts.push(...(crossLanguage[side]?.alerts ?? []).filter(alert => alert.registered_family_match === true)
      .map(alert => ({ ...alert, report_sha256: crossLanguage[side].sarif_sha256 })));
    const observations = alerts.map(({ rule, path, line, span, source_sha256, report_sha256 }) => {
      requireProof(typeof rule === 'string' && typeof path === 'string'
        && Number.isSafeInteger(line) && line > 0 && hex.test(source_sha256)
        && hex.test(report_sha256), 'Unbound alert in review packet');
      return { rule, path, line, ...(span ? { span } : {}), source_sha256, report_sha256 };
    });
    return [side, [...new Map(observations.map(alert => [caseDigest([alert]), alert])).values()]];
  }));
}

function observe(row) {
  const [, coverage, flow, fixedSide, verdict] = row.layers;
  const alerts = evidenceAlerts(flow);
  const fixedKeys = new Set(alerts.fixed.map(({ rule, path }) => JSON.stringify([rule, path])));
  const candidates = alerts.old.map(alert => ({
    ...alert, fixed_side_alert_on_same_path: fixedKeys.has(JSON.stringify([alert.rule, alert.path])),
  })).sort((a, b) => Number(a.fixed_side_alert_on_same_path) - Number(b.fixed_side_alert_on_same_path));
  const anchors = new Set(candidates.map(alert => alert.path));
  const sources = (coverage.source_routing?.old?.routes ?? []).filter(source => hex.test(source.sha256))
    .map(({ path, sha256, bytes, state }) => ({ path, sha256, bytes, state }))
    .sort((a, b) => Number(anchors.has(b.path)) - Number(anchors.has(a.path))
      || Number(b.state === 'parser_recheck') - Number(a.state === 'parser_recheck')
      || a.bytes - b.bytes || a.path.localeCompare(b.path, 'en'));
  for (const { side, path, state, context_archives = [] } of verdict.source_follow_up ?? []) {
    if (state !== 'context_required') continue;
    for (const { sha256, archive_sha256, bundle_sha256 } of context_archives) {
      requireProof(['old', 'fixed'].includes(side) && typeof path === 'string' && path.length > 0
        && hex.test(sha256) && hex.test(archive_sha256) && hex.test(bundle_sha256)
        && row.native_bundles?.includes(bundle_sha256), 'Unbound archive review source');
      sources.push({ side, path, state: 'archive_context', sha256, archive_sha256, bundle_sha256 });
    }
  }
  return { next: verdict.next, plans: verdict.next_plan_sha256s, source_gaps: verdict.source_follow_up,
    ...(verdict.deferred_plan_sha256s ? { deferred_plan_sha256s: verdict.deferred_plan_sha256s } : {}),
    review_sources: sources,
    missing_families: flow.native_detector_pairing.missing_families,
    coverage: { pattern: coverage.pattern, complete_native_captures: coverage.complete_native_captures },
    fixed_hunk_residuals: { pattern: fixedSide.pattern_hunk_residuals, native: fixedSide.native_hunk_residuals,
      ...(fixedSide.php_hunk_residuals === undefined ? {} : { php: fixedSide.php_hunk_residuals }) },
    candidates, fixed_side_alerts: alerts.fixed };
}

function verifyRecallReceipt(receipt, investigatorSha) {
  const join = receipt.pattern_join;
  requireProof(['factory.recall-codeql-cohort-score.v1', 'factory.recall-codeql-cohort-score.v2',
    'factory.recall-codeql-pair-score.v1'].includes(receipt.schema) && hex.test(receipt.manifest_sha256)
    && hex.test(investigatorSha) && Number.isSafeInteger(join?.verified_pattern_cases)
    && join?.case_evidence?.length === join?.verified_pattern_cases, 'Expected a pinned paired recall receipt');
  return join;
}

function observationCache(prior, manifestSha, policy) {
  if (!prior) return new Map();
  requireProof(prior.schema === schema && Array.isArray(prior.observations), 'Invalid prior observations');
  const sameScope = prior.manifest_sha256 === manifestSha && prior.policy_sha256 === policy;
  return new Map(sameScope ? prior.observations.map(row => [row.advisory, row]) : []);
}

function sameObservation(previous, pin, observationSha) {
  return previous && previous.input_sha256 === pin.input_sha256
    && previous.evidence_sha256 === pin.evidence_sha256
    && previous.observation_sha256 === observationSha
    && caseDigest([pin, previous.evidence ?? null]) === observationSha;
}

function collectObservations(rows, manifestSha, cache) {
  const seen = new Set();
  const observations = [];
  let strict = 0, reused = 0;
  for (const row of rows) {
    verifyCase(row);
    const verdict = row.layers.at(-1);
    requireProof(row.manifest_sha256 === manifestSha && !seen.has(row.advisory)
      && typeof verdict.counted_in_strict_recall === 'boolean', 'Case roster or verdict differs');
    seen.add(row.advisory);
    if (verdict.counted_in_strict_recall) {
      strict++;
      continue;
    }
    requireProof(typeof verdict.next === 'string' && verdict.next, 'Unresolved case lacks a route');
    const pin = { advisory: row.advisory, input_sha256: row.input_sha256, evidence_sha256: row.evidence_sha256 };
    // Recompute the observation from verified case evidence before revalidating memory.
    const evidence = observe(row);
    const observationSha = caseDigest([pin, evidence]);
    if (sameObservation(cache.get(row.advisory), pin, observationSha)) reused++;
    observations.push({ ...pin, evidence, observation_sha256: observationSha });
  }
  return { observations, strict, reused };
}

export function investigateRecall(receipt, investigatorSha, prior = null) {
  const join = verifyRecallReceipt(receipt, investigatorSha);
  const policy = caseDigest([manifest, investigatorSha]);
  const cache = observationCache(prior, receipt.manifest_sha256, policy);
  const { observations, strict, reused } = collectObservations(join.case_evidence, receipt.manifest_sha256, cache);
  requireProof(strict === join.combined_hunk_hits, 'Strict case total differs');
  const routes = Map.groupBy(observations, row => row.evidence.next);
  const reflection = [...routes].map(([route, rows]) => ({ route, cases: rows.length,
    with_review_candidates: rows.filter(row => row.evidence.candidates.length > 0).length }));
  return { schema, manifest, policy_sha256: policy, manifest_sha256: receipt.manifest_sha256,
    strict_hits: strict, unresolved_cases: observations.length, reused_observations: reused,
    reflection, observations };
}

function pinned(path, expected) {
  const bytes = readFileSync(path);
  requireProof(hex.test(expected) && sha256(bytes) === expected, 'Recall evidence file digest differs');
  return JSON.parse(bytes);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [input, inputSha, out, prior, priorSha] = process.argv.slice(2);
    requireProof([3, 5].includes(process.argv.length - 2), 'Usage: recall_observer.mjs SCORE SHA256 OUT [PRIOR PRIOR_SHA256]');
    const result = investigateRecall(pinned(input, inputSha), sha256(readFileSync(new URL(import.meta.url))),
      prior ? pinned(prior, priorSha) : null);
    writeFileSync(out, JSON.stringify({ ...result, source_score_sha256: inputSha }, null, 2) + '\n', { flag: 'wx' });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}

