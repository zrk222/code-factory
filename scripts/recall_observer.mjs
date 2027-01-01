import { closeSync, fstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, posix, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { caseDigest, checkpointArtifactsIntact, familiesFor, inputFingerprint, publishRecall, reviewCapturePath, sha256, sortKeys, verifiedTraceSteps } from './recall_harness.mjs';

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

function reviewLocalization({ on_registered_hunk, on_deleted_line, localization_diff_sha256 }) {
  requireProof((on_registered_hunk === undefined || typeof on_registered_hunk === 'boolean')
    && (on_deleted_line === undefined || typeof on_deleted_line === 'boolean')
    && (on_deleted_line !== true || on_registered_hunk === true)
    && (localization_diff_sha256 === undefined || hex.test(localization_diff_sha256)), 'Invalid review localization');
  return { ...(on_registered_hunk === undefined ? {} : { on_registered_hunk }),
    ...(on_deleted_line === undefined ? {} : { on_deleted_line }),
    ...(localization_diff_sha256 === undefined ? {} : { localization_diff_sha256 }) };
}

function hashSortedCase(value) {
  return sha256(JSON.stringify([value]));
}

function verifyCase(row) {
  const { evidence_sha256, ...evidence } = row;
  requireProof(hex.test(row.input_sha256) && evidence.layers?.length === stages.length, 'Invalid case evidence');
  // Pins and stage packets are subsets of the same canonical evidence object.
  const sorted = sortKeys(evidence);
  const { layers, ...pins } = sorted;
  let prior = hashSortedCase(pins);
  for (const [index, layer] of layers.entries()) {
    const { output_sha256, ...packet } = layer;
    requireProof(packet.stage === stages[index] && packet.input_sha256 === prior
      && hashSortedCase(packet) === output_sha256, 'Case evidence chain differs');
    prior = output_sha256;
  }
  requireProof(hashSortedCase(sorted) === evidence_sha256, 'Case evidence digest differs');
}

function evidenceAlerts(layer) {
  const paired = layer.changed_file_family_alerts ?? [];
  return Object.fromEntries(['old', 'fixed'].map(side => {
    const alerts = paired.flatMap(pair => (pair[side]?.alerts ?? []).map(alert =>
      ({ ...alert, lane: 'codeql', ...(pair.bundle_sha256 ? { bundle_sha256: pair.bundle_sha256 } : {}),
        report_sha256: pair[side + '_sarif_sha256'] })));
    for (const [lane, reports] of [['scannable', layer.cross_language_pattern_alerts],
      ['pattern', layer.pattern_review_alerts], ['php', layer.php_detector_replay?.review_alerts]]) {
      const report = reports?.[side];
      alerts.push(...(report?.alerts ?? []).filter(alert => alert.registered_family_match === true)
        .map(alert => ({ ...alert, lane, report_sha256: report.sarif_sha256 })));
    }
    const observations = alerts.map(alert => {
      const { rule, path, line, span, source_sha256, report_sha256, traces, lane,
        bundle_sha256, alert_sha256, trace_sha256, occurrences } = alert;
      requireProof(typeof rule === 'string' && typeof path === 'string'
        && Number.isSafeInteger(line) && line > 0 && hex.test(source_sha256)
        && hex.test(report_sha256), 'Unbound alert in review packet');
      if (traces) requireProof(Array.isArray(traces) && traces.length && traces.every(thread =>
        Array.isArray(thread) && thread.length >= 2 && thread.at(-1).path === path && thread.at(-1).line === line
          && thread.every(step => typeof step.path === 'string' && Number.isSafeInteger(step.line)
            && step.line > 0 && hex.test(step.source_sha256))), 'Unbound alert trace in review packet');
      const nativeFingerprint = lane === 'codeql' && [alert_sha256, trace_sha256, occurrences].some(v => v !== undefined);
      if (nativeFingerprint) requireProof(hex.test(alert_sha256) && hex.test(trace_sha256)
        && Number.isSafeInteger(occurrences) && occurrences > 0, 'Unbound native alert fingerprint');
      return { rule, path, line, ...(span ? { span } : {}), lane, ...(bundle_sha256 ? { bundle_sha256 } : {}),
        source_sha256, report_sha256, ...reviewLocalization(alert), ...(traces ? { traces } : {}),
        ...(nativeFingerprint ? { alert_sha256, trace_sha256, occurrences } : {}) };
    });
    return [side, [...new Map(observations.map(alert => [caseDigest([alert]), alert])).values()]];
  }));
}

function verifyTraceReviewCandidate(candidate) {
  const { rule, anchor, sink, old_sources: sources, fixed_sink_residual: residual } = candidate;
  const validLocation = ({ path, line }) => typeof path === 'string'
    && Number.isSafeInteger(line) && line > 0;
  requireProof(typeof rule === 'string' && validLocation(anchor) && validLocation(sink)
    && Array.isArray(sources) && typeof residual === 'boolean', 'Unbound trace review candidate');
  const bound = new Map(sources.map(({ path, sha256 }) => {
    requireProof(typeof path === 'string' && hex.test(sha256), 'Unbound trace review source');
    return [path, sha256];
  }));
  requireProof(bound.size === sources.length && bound.has(anchor.path) && bound.has(sink.path),
    'Unbound trace review endpoint');
  requireProof(Array.isArray(candidate.source_paths), 'Unbound trace review path');
  const paths = new Set(candidate.source_paths);
  requireProof(paths.size === bound.size && [...paths].every(path => bound.has(path)), 'Unbound trace review path');
  return candidate;
}

function traceReviewPacket({ candidates, trace_sha256, old_sarif_sha256, fixed_sarif_sha256 }) {
  requireProof(hex.test(trace_sha256) && hex.test(old_sarif_sha256) && hex.test(fixed_sarif_sha256)
    && Array.isArray(candidates), 'Unbound trace review report');
  return { trace_sha256, old_sarif_sha256, fixed_sarif_sha256,
    candidates: candidates.map(verifyTraceReviewCandidate) };
}

function traceReviews(flow, nativeBundles) {
  const packets = [];
  if (flow.pattern_trace_evidence?.paired_replay_verified) {
    packets.push({ engine: 'pattern', ...traceReviewPacket(flow.pattern_trace_evidence) });
  }
  const inputs = new Map((flow.native_detector_inputs ?? []).map(input => [input.bundle_sha256, input.sides]));
  for (const bound of flow.bound_native_traces ?? []) {
    const sides = inputs.get(bound.bundle_sha256);
    if (sides) {
      requireProof(sides.fixed.sarif_sha256 === bound.fixed_sarif_sha256, 'Native trace fixed report differs');
      requireProof(!bound.old_sarif_sha256 || sides.old.sarif_sha256 === bound.old_sarif_sha256,
        'Native trace old report differs');
    } else if (!bound.old_sarif_sha256) continue; // Older receipts did not bind this report independently.
    else requireProof(nativeBundles?.includes(bound.bundle_sha256), 'Unbound native trace bundle');
    requireProof(hex.test(bound.old_flow_sha256) && hex.test(bound.fixed_sources_sha256), 'Unbound native trace data');
    packets.push({ engine: 'codeql', bundle_sha256: bound.bundle_sha256, old_flow_sha256: bound.old_flow_sha256,
      fixed_sources_sha256: bound.fixed_sources_sha256,
      ...(sides ? {} : { incomplete_native_pair: true }),
      ...traceReviewPacket({ ...bound, old_sarif_sha256: bound.old_sarif_sha256 ?? sides.old.sarif_sha256 }) });
  }
  return packets.filter(packet => packet.candidates.length);
}

export function completeNativeAlertTrace(alert, flows) {
  const column = value => value === null || (Number.isSafeInteger(value) && value > 0);
  const validSpan = span => span === null || (Array.isArray(span) && span.length === 3
    && column(span[0]) && Number.isSafeInteger(span[1]) && span[1] >= 0 && column(span[2])
    && (span[1] > 0 || span[2] === null || span[2] >= (span[0] ?? 1)));
  return Array.isArray(flows) && flows.length > 0 && flows.every(flow =>
    Array.isArray(flow) && flow.length > 0 && flow.every(thread => {
      if (!Array.isArray(thread) || thread.length < 2 || !thread.every(step =>
        Array.isArray(step) && step.length === 5 && typeof step[0] === 'string' && step[0].length > 0
        && hex.test(step[2]) && step[3] === null && validSpan(step[4]))) return false;
      const steps = thread.map(([path, line, , , span]) => ({ path, line, span }));
      return thread.at(-1)[2] === alert.source_sha256 && verifiedTraceSteps(steps, alert);
    }));
}

function pairedAlertInput(pair, native_detector_inputs) {
  return native_detector_inputs?.find(input =>
    hex.test(pair.bundle_sha256) && input.bundle_sha256 === pair.bundle_sha256
    && hex.test(pair.old_sarif_sha256) && input.sides?.old?.sarif_sha256 === pair.old_sarif_sha256
    && hex.test(pair.fixed_sarif_sha256) && input.sides?.fixed?.sarif_sha256 === pair.fixed_sarif_sha256
    && Array.isArray(pair.old) && Array.isArray(pair.fixed));
}

function registeredFamilyAlert(alert, input) {
  return Object.values(input.family_queries ?? {}).some(rules => Array.isArray(rules) && rules.includes(alert.rule));
}

function hasNonlocalCandidate({ native_detector_inputs, outside_family_alert_changes }) {
  return outside_family_alert_changes?.some(pair => {
    const input = pairedAlertInput(pair, native_detector_inputs);
    return input && pair.old.some(alert => hex.test(alert.alert_sha256) && hex.test(alert.trace_sha256)
      && hex.test(alert.source_sha256) && typeof alert.path === 'string' && alert.path.length > 0
      && Number.isSafeInteger(alert.line) && alert.line > 0
      && Number.isSafeInteger(alert.occurrences) && alert.occurrences > 0
      && registeredFamilyAlert(alert, input));
  });
}

function verifyNonlocalTraces(pairs, inputs) {
  for (const pair of pairs ?? []) {
    const alerts = [...(pair.old ?? []), ...(pair.fixed ?? [])];
    for (const { trace_threads, ...alert } of alerts) {
      if (trace_threads === undefined) continue;
      const input = pairedAlertInput(pair, inputs);
      const { rule, path, line, span, source_sha256, alert_sha256, trace_sha256 } = alert;
      requireProof(input && registeredFamilyAlert(alert, input) && completeNativeAlertTrace(alert, trace_threads)
        && Number.isSafeInteger(alert.occurrences) && alert.occurrences > 0
        && caseDigest(trace_threads) === trace_sha256
        && sha256(JSON.stringify([rule, path, line, span, source_sha256, trace_threads])) === alert_sha256,
      'Unbound native alert delta trace');
    }
  }
}

function hasReviewCandidate(evidence) {
  const { candidates, trace_reviews, sql_mapper_handoffs, php_detector_replay } = evidence;
  return Boolean(candidates.length || trace_reviews?.length || sql_mapper_handoffs?.length
    || php_detector_replay?.file_hit || hasNonlocalCandidate(evidence));
}

function scannableDetectorGaps(row, sourceRouting) {
  return ['old', 'fixed'].flatMap(side => {
    const { routes = [], scannable_capture: capture } = sourceRouting?.[side] ?? {};
    return routes.filter(route => route.missing_configured_families?.length).map(route => {
      requireProof(route.state === 'pattern_parsed' && route.scope === 'scannable'
        && typeof route.path === 'string' && route.path && Array.isArray(route.missing_configured_families)
        && hex.test(row.pattern_rules_sha256) && hex.test(row.scannable_score_sha256) && hex.test(route.sha256)
        && hex.test(capture?.sarif_sha256) && hex.test(capture.coverage_sha256), 'Unbound supplemental detector gap');
      return { side, path: route.path, source_sha256: route.sha256,
        missing_configured_families: route.missing_configured_families };
    });
  });
}

function unverifiedFixedBundles(pairs, nativeBundles) {
  const pending = new Map();
  for (const { bundle_sha256, fixed_sarif_sha256, fixed } of pairs) {
    if (fixed?.unverified === undefined) continue;
    requireProof(Number.isSafeInteger(fixed.unverified) && fixed.unverified >= 0, 'Invalid unverified fixed alert count');
    if (fixed.unverified === 0) continue;
    requireProof(hex.test(bundle_sha256) && hex.test(fixed_sarif_sha256)
      && nativeBundles?.includes(bundle_sha256) && !pending.has(bundle_sha256), 'Unbound unverified fixed alerts');
    pending.set(bundle_sha256, fixed.unverified);
  }
  return pending;
}

function alertPathKey({ rule, path, lane, bundle_sha256 }) {
  return JSON.stringify([rule, path, lane, bundle_sha256]);
}

function alertLocationKey(alert) {
  if (!alert.span && !alert.traces) return null;
  const threads = alert.traces?.map(thread => caseDigest([thread])).sort();
  return caseDigest([alertPathKey(alert), alert.source_sha256, alert.line, alert.span, threads, alert.trace_sha256]);
}

const fixedSideOrder = ['no_same_path_alert', 'fixed_evidence_incomplete', 'same_path_unresolved', 'same_bound_location'];

function rankReviewLocalization(a, b) {
  return Number(b.on_deleted_line === true) - Number(a.on_deleted_line === true)
    || Number(b.on_registered_hunk === true) - Number(a.on_registered_hunk === true);
}

function reviewCandidates({ old, fixed }, incomplete) {
  const paths = new Set(fixed.map(alertPathKey));
  const locations = new Set(fixed.map(alertLocationKey).filter(Boolean));
  return old.map(alert => {
    const samePath = paths.has(alertPathKey(alert));
    const unverified = alert.lane === 'codeql' ? incomplete.get(alert.bundle_sha256) : undefined;
    const match = locations.has(alertLocationKey(alert)) ? 'same_bound_location'
      : samePath ? 'same_path_unresolved' : unverified ? 'fixed_evidence_incomplete' : 'no_same_path_alert';
    return { ...alert, fixed_side_alert_on_same_path: samePath, fixed_side_match: match,
      ...(unverified ? { fixed_side_unverified_alerts: unverified } : {}) };
  }).sort((a, b) => fixedSideOrder.indexOf(a.fixed_side_match) - fixedSideOrder.indexOf(b.fixed_side_match)
    || rankReviewLocalization(a, b));
}

function sourceReviewPriority(candidates, traceReviews) {
  const paths = new Set(candidates.map(alert => alert.path));
  const bound = new Set();
  for (const { traces = [] } of candidates) {
    for (const thread of traces) for (const { path, source_sha256 } of thread) {
      bound.add(JSON.stringify([path, source_sha256]));
    }
  }
  for (const { candidates: traces } of traceReviews) {
    for (const { anchor, sink } of traces) { paths.add(anchor.path); paths.add(sink.path); }
  }
  return source => Number(paths.has(source.path) || bound.has(JSON.stringify([source.path, source.sha256])));
}

function pairedAlternate(input, alert, fixedSources) {
  return input.raw_alert_counts.fixed === 0 || (input.raw_alert_counts.fixed > 0
    && alert.fixed_rule_path_absent === true && hex.test(fixedSources.get(alert.path)));
}

function attributionReviewCandidates(inputs, admitted, registeredFamilies, fixedSources) {
  return inputs.filter(input => admitted.includes(input.bundle_sha256)).flatMap(input => {
    const candidates = (input.alternate_family_changed_files ?? []).filter(alert => pairedAlternate(input, alert, fixedSources));
    return candidates.map(alert => {
      const { rule, path, line, span, source_sha256, trace_sha256, alert_sha256, detector_families, occurrences } = alert;
      requireProof(typeof rule === 'string' && typeof path === 'string' && Number.isSafeInteger(line) && line > 0
        && [source_sha256, trace_sha256, alert_sha256].every(value => hex.test(value))
        && Number.isSafeInteger(occurrences) && occurrences > 0 && typeof alert.on_registered_hunk === 'boolean'
        && Array.isArray(detector_families) && detector_families.length && detector_families.every(family =>
          typeof family === 'string' && family && !registeredFamilies.includes(family)), 'Unbound alternate family alert');
      if (alert.trace_threads) requireProof(completeNativeAlertTrace(alert, alert.trace_threads)
        && caseDigest(alert.trace_threads) === trace_sha256
        && sha256(JSON.stringify([rule, path, line, span, source_sha256, alert.trace_threads])) === alert_sha256,
        'Unbound alternate family trace');
      const fixed_source_sha256 = fixedSources.get(path);
      return { ...alert, ...reviewLocalization(alert), registered_families: registeredFamilies, bundle_sha256: input.bundle_sha256,
        query_sha256: input.sides.old.query_sha256, old_sarif_sha256: input.sides.old.sarif_sha256,
        fixed_sarif_sha256: input.sides.fixed.sarif_sha256,
        ...(hex.test(fixed_source_sha256) ? { fixed_source_sha256 } : {}) };
    });
  }).sort(rankReviewLocalization);
}

function alternatePatternReviews(flow, routing) {
  const routes = Object.fromEntries(['old', 'fixed'].map(side =>
    [side, new Map((routing?.[side]?.routes ?? []).filter(row => row.state === 'pattern_parsed')
      .map(row => [row.path, row]))]));
  return [['pattern', flow.pattern_review_alerts], ['scannable', flow.cross_language_pattern_alerts]]
    .flatMap(([lane, reports]) => {
      if (![reports?.old?.sarif_sha256, reports?.fixed?.sarif_sha256].every(hash => hex.test(hash))) return [];
      const fixed = new Set(reports.fixed.alerts.map(({ rule, path }) => caseDigest([rule, path])));
      return reports.old.alerts.filter(alert => alert.registered_family_match === false
        && !fixed.has(caseDigest([alert.rule, alert.path]))).flatMap(alert => {
        const oldSource = routes.old.get(alert.path), fixedSource = routes.fixed.get(alert.path);
        if (!oldSource || !fixedSource || (oldSource.scope === 'scannable') !== (lane === 'scannable')
          || oldSource.scope !== fixedSource.scope || !hex.test(fixedSource.sha256)) return [];
        requireProof(typeof alert.rule === 'string' && Number.isSafeInteger(alert.line) && alert.line > 0
          && hex.test(alert.source_sha256) && alert.source_sha256 === oldSource.sha256,
        'Unbound alternate pattern alert');
        return [{ ...alert, ...reviewLocalization(alert), lane, fixed_source_sha256: fixedSource.sha256,
          old_sarif_sha256: reports.old.sarif_sha256, fixed_sarif_sha256: reports.fixed.sarif_sha256 }];
      });
    }).sort(rankReviewLocalization);
}

function observe(row, verifiedSources) {
  const [, coverage, flow, fixedSide, verdict] = row.layers;
  const alerts = evidenceAlerts(flow);
  const candidates = reviewCandidates(alerts,
    unverifiedFixedBundles(flow.changed_file_family_alerts ?? [], row.native_bundles));
  const trace_reviews = traceReviews(flow, row.native_bundles);
  const { native_detector_inputs, sql_mapper_handoffs, php_detector_replay, outside_family_alert_changes } = flow;
  verifyNonlocalTraces(outside_family_alert_changes, native_detector_inputs);
  const { source_routing, pattern_captures, php_source_accounting } = coverage;
  const alternatePattern = alternatePatternReviews(flow, source_routing);
  const sourcePriority = sourceReviewPriority([...candidates, ...alternatePattern], trace_reviews);
  const bound = new Map(verifiedSources.map(source => [contextKey(source.side, source.path), source]));
  const sources = (coverage.source_routing?.old?.routes ?? [])
    .filter(source => hex.test(source.sha256) && !bound.has(contextKey('old', source.path)))
    .map(({ path, sha256, bytes, state }) => ({ path, sha256, bytes, state }))
    .sort((a, b) => sourcePriority(b) - sourcePriority(a)
      || Number(b.state === 'parser_recheck') - Number(a.state === 'parser_recheck')
      || a.bytes - b.bytes || a.path.localeCompare(b.path, 'en'));
  for (const { side, path, state, context_archives = [] } of verdict.source_follow_up ?? []) {
    if (state !== 'context_required') continue;
    for (const { sha256, archive_sha256, bundle_sha256 } of context_archives) {
      requireProof(['old', 'fixed'].includes(side) && typeof path === 'string' && path.length > 0
        && hex.test(sha256) && hex.test(archive_sha256) && hex.test(bundle_sha256)
        && row.native_bundles?.includes(bundle_sha256), 'Unbound archive review source');
      const verified = bound.get(contextKey(side, path));
      if (verified?.state !== 'archive_context' || verified.sha256 !== sha256
        || verified.archive_sha256 !== archive_sha256 || verified.bundle_sha256 !== bundle_sha256) {
        sources.push({ side, path, state: 'archive_context', sha256, archive_sha256, bundle_sha256 });
      }
    }
  }
  const sourceGaps = bound.size ? verdict.source_follow_up.filter(({ side, path, state }) =>
    state !== 'context_required' || !bound.has(contextKey(side, path))) : verdict.source_follow_up;
  const scannableInputs = sourceGaps.filter(({ state }) => state === 'cross_language');
  const detectorGaps = scannableDetectorGaps(row, source_routing);
  const fixedSources = new Map((source_routing?.fixed?.routes ?? []).map(source => [source.path, source.sha256]));
  const resumeSourceRoute = verdict.next === 'resolve_source_routes' && bound.size > 0 && !sourceGaps.length;
  const sourceRoute = resumeSourceRoute ? verdict.next_after_source_routes ?? 'review_bound_path' : verdict.next;
  const attributionBundles = sourceRoute === 'enhance_native_family_model' && !sourceGaps.length
    ? (native_detector_inputs ?? []).filter(input => input.raw_alert_counts?.old > 0
      && (input.raw_alert_counts.fixed === 0
        || input.alternate_family_changed_files?.some(alert => pairedAlternate(input, alert, fixedSources)))
      && input.family_alert_counts?.old?.total === 0
      && input.family_alert_counts?.fixed?.total === 0 && hex.test(input.bundle_sha256)
      && row.native_bundles?.includes(input.bundle_sha256)
      && input.sides?.old?.query_sha256 === input.sides?.fixed?.query_sha256
      && ['old', 'fixed'].every(side => {
        const proof = input.sides?.[side];
        return ['packet_list_sha256', 'extraction_coverage_sha256', 'sarif_sha256', 'query_sha256', 'archive_sha256']
          .every(key => hex.test(proof?.[key]))
          && !proof.java_classpath_diagnostics?.length;
      })).map(input => input.bundle_sha256) : [];
  const next = attributionBundles.length ? 'review_native_family_attribution'
    : alternatePattern.length && !sourceGaps.length ? 'review_pattern_family_attribution' : sourceRoute;
  sources.push(...verifiedSources);
  const { paired_families = [], missing_families = [] } = flow.native_detector_pairing;
  const attribution = attributionReviewCandidates(native_detector_inputs ?? [], attributionBundles,
    [...paired_families, ...missing_families].sort(), fixedSources);
  if (attribution.length) {
    const paths = new Set(attribution.map(alert => alert.path));
    sources.sort((a, b) => Number(paths.has(b.path)) - Number(paths.has(a.path)));
  }
  const hasCandidate = attribution.length > 0 || alternatePattern.length > 0
    || hasReviewCandidate({ candidates, trace_reviews, sql_mapper_handoffs, php_detector_replay,
    native_detector_inputs, outside_family_alert_changes });
  const follow_up = sourceGaps.length ? 'source_evidence_needed'
    : attributionBundles.length ? 'family_attribution_review_needed' : hasCandidate ? 'candidate_ready_for_review'
      : bound.size || detectorGaps.length || next === 'enhance_native_family_model'
        ? 'detector_evidence_needed' : 'investigation_needed';
  const evidence = { next, plans: verdict.next_plan_sha256s, source_gaps: sourceGaps,
    ...(sourceGaps.length && verdict.next_after_source_routes ? { next_after_source_routes: verdict.next_after_source_routes } : {}),
    ...(verdict.deferred_plan_sha256s ? { deferred_plan_sha256s: verdict.deferred_plan_sha256s } : {}),
    review_sources: sources,
    ...(attributionBundles.length ? { family_attribution_bundles: attributionBundles } : {}),
    ...(attribution.length ? { family_attribution_candidates: attribution } : {}),
    ...(alternatePattern.length ? { alternate_pattern_candidates: alternatePattern } : {}),
    missing_families: flow.native_detector_pairing.missing_families,
    coverage: { pattern: coverage.pattern, complete_native_captures: coverage.complete_native_captures,
      ...(source_routing ? { source_routing } : {}), ...(pattern_captures ? { pattern_captures } : {}),
      ...(php_source_accounting ? { php_source_accounting } : {}) },
    fixed_hunk_residuals: { pattern: fixedSide.pattern_hunk_residuals, native: fixedSide.native_hunk_residuals,
      ...(fixedSide.php_hunk_residuals === undefined ? {} : { php: fixedSide.php_hunk_residuals }) },
    follow_up, candidates, fixed_side_alerts: alerts.fixed,
    ...(scannableInputs.length ? { scannable_follow_up: scannableInputs } : {}),
    ...(detectorGaps.length ? { scannable_detector_gaps: detectorGaps } : {}),
    ...(native_detector_inputs?.length ? { native_detector_inputs: native_detector_inputs.map(input =>
      ({ ...input, raw_alert_counts: input.raw_alert_counts ?? null })) } : {}),
    ...(sql_mapper_handoffs?.length ? { sql_mapper_handoffs } : {}),
    ...(php_detector_replay ? { php_detector_replay } : {}),
    ...(outside_family_alert_changes?.length ? { outside_family_alert_changes } : {}),
    ...(trace_reviews.length ? { trace_reviews } : {}) };
  return { evidence, hasCandidate };
}

function verifyRecallReceipt(receipt, investigatorSha) {
  const join = receipt.pattern_join;
  requireProof(['factory.recall-codeql-cohort-score.v1', 'factory.recall-codeql-cohort-score.v2',
    'factory.recall-codeql-pair-score.v1'].includes(receipt.schema) && hex.test(receipt.manifest_sha256)
    && hex.test(investigatorSha) && Array.isArray(join?.case_evidence)
    && join.case_evidence.length > 0 && join.case_evidence.length === join.verified_pattern_cases, 'Expected a pinned paired recall receipt');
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

function verifyGitContextIdentity(source, row, input) {
  requireProof(row && input && row.input_sha256 === source.case_input_sha256
    && inputFingerprint(input) === row.input_sha256, 'Git context does not match an unresolved case revision');
  const { side, revision, repository } = source;
  requireProof(input.repository === repository && ['old', 'fixed'].includes(side) && /^[0-9a-f]{40}$/.test(revision)
    && input.revisions[side] === revision, 'Git context does not match an unresolved case revision');
}

function verifyGitContextRoute(source, verdict) {
  const { side, path, state, bytes } = source;
  requireProof(!verdict.counted_in_strict_recall
    && verdict.source_follow_up.some(gap => gap.state === 'context_required' && gap.side === side && gap.path === path)
    && state === 'git_context_verified' && Number.isSafeInteger(bytes) && bytes >= 0 && bytes <= 1048576,
  'Git context does not match an unresolved case revision');
}

function contextKey(side, path) {
  return JSON.stringify([side, path]);
}

function readReviewContext(target, bytes, label) {
  const fd = openSync(target, 'r');
  try {
    const stat = fstatSync(fd);
    requireProof(stat.isFile() && stat.size === bytes, label + ' context size differs');
    const buffer = Buffer.alloc(bytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const count = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (!count) break;
      offset += count;
    }
    return buffer.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

function verifyGitTree(root, sources) {
  const { advisory, revision, git_store } = sources[0];
  const store = reviewCapturePath(root, git_store ?? `${advisory}/repository.git`);
  const paths = [...new Set(sources.map(source => source.path))];
  const result = spawnSync('git', ['--git-dir=.', '--no-replace-objects', '--literal-pathspecs',
    'ls-tree', '-rz', '--full-tree', revision, '--', ...paths], {
    cwd: store, encoding: 'utf8', timeout: 10000, maxBuffer: 1024 * 1024, windowsHide: true,
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
  });
  requireProof(result.status === 0, 'Git context revision tree is unavailable');
  const entries = new Map(result.stdout.split('\0').filter(Boolean).map(entry => {
    const member = entry.match(/^100(?:644|755) blob ([0-9a-f]{40})\t(.+)$/s);
    requireProof(member, 'Git context tree member is not a regular file');
    return [member[2], member[1]];
  }));
  requireProof(entries.size === paths.length && sources.every(({ path, git_blob_oid }) =>
    entries.get(path) === git_blob_oid), 'Git context blob does not match the revision tree');
}

export function bindGitReviewContext(join, context, pattern, root) {
  requireProof(context.schema === 'factory.recall-git-context.v1'
    && context.pattern_score_sha256 === join.pattern_score_sha256
    && Array.isArray(context.rows) && context.requested === context.rows.length, 'Git context receipt differs');
  const cases = new Map(join.case_evidence.map(row => [row.advisory, row]));
  const revisions = new Map(pattern.cases.map(row => [row.ghsa, row]));
  const bound = new Map(), seen = new Set();
  for (const source of context.rows) {
    const { advisory, side, path, repository, revision, git_blob_oid, local_path, bytes, sha256: sourceSha } = source;
    const row = cases.get(advisory);
    const key = JSON.stringify([advisory, side, path]);
    requireProof(!seen.has(key), 'Git context does not match an unresolved case revision');
    verifyGitContextIdentity(source, row, revisions.get(advisory));
    verifyGitContextRoute(source, row.layers.at(-1));
    const data = readReviewContext(reviewCapturePath(root, local_path), bytes, 'Git');
    const oid = createHash('sha1').update(`blob ${data.length}\0`).update(data).digest('hex');
    requireProof(data.length === bytes && sha256(data) === sourceSha && oid === git_blob_oid, 'Git context bytes differ');
    seen.add(key);
    const record = { side, path, state: 'git_context', repository, revision, git_blob_oid, sha256: sourceSha, bytes, local_path };
    if (!bound.has(advisory)) bound.set(advisory, []);
    bound.get(advisory).push(record);
  }
  const trees = Map.groupBy(context.rows, ({ advisory, revision, git_store }) => JSON.stringify([advisory, revision, git_store]));
  for (const sources of trees.values()) verifyGitTree(root, sources);
  return bound;
}

function patternCaptureReferences(row, current, state = 'pattern_capture') {
  const present = new Map(current.map(source => [contextKey(source.side, source.path), source]));
  return ['old', 'fixed'].flatMap(side => row.source_packets[side].flatMap(packet => {
    const prior = present.get(contextKey(side, packet.path));
    requireProof(!prior || (prior.sha256 === packet.sha256 && prior.bytes === packet.bytes),
      'Conflicting review context bytes');
    if (prior) return [];
    const capture = row.captures[side];
    return [{ ...packet, side, state, revision: row.revisions[side],
      local_path: posix.join(capture.source_root.replaceAll('\\', '/'), packet.path),
      sarif_sha256: capture.sarif.sha256 }];
  }));
}

export function bindPatternReviewContext(receipt, pattern, root, existing = new Map()) {
  requireProof(receipt.manifest_sha256 === exposedReviewManifest && pattern.manifest_sha256 === exposedReviewManifest
    && pattern.schema === 'factory.recall-result.v1' && pattern.scope === 'ecosystem'
    && Array.isArray(pattern.cases), 'Pattern context requires the registered exposed development score');
  const cases = new Map(pattern.cases.map(row => [row.ghsa, row]));
  requireProof(cases.size === pattern.cases.length && cases.size === receipt.pattern_join?.verified_pattern_cases,
    'Pattern context case roster differs');
  const bound = new Map(existing);
  const missingOld = [];
  for (const row of receipt.pattern_join.case_evidence) {
    if (row.layers.at(-1).counted_in_strict_recall) continue;
    const source = cases.get(row.advisory);
    requireProof(source && inputFingerprint(source) === row.input_sha256, 'Pattern context case input differs');
    if (!source.source_packets.old.length) {
      const fixed = source.source_packets.fixed;
      missingOld.push({ advisory: row.advisory, input_sha256: row.input_sha256, status: source.status,
        fixed_packet_count: fixed.length, fixed_packet_list_sha256: caseDigest(fixed) });
      continue;
    }
    requireProof(checkpointArtifactsIntact(root, source), 'Pattern context capture bytes differ');
    const current = bound.get(row.advisory) ?? [];
    bound.set(row.advisory, [...current, ...patternCaptureReferences(source, current)]);
  }
  return { bound, missingOld };
}

function scannableReviewPackets(coverage, source, side) {
  const reviewed = coverage?.routes?.filter(route => route.scope === 'scannable' && route.state === 'pattern_parsed') ?? [];
  if (!reviewed.length) return [];
  const capture = source.captures?.[side], proof = coverage.scannable_capture;
  requireProof(hex.test(proof?.sarif_sha256) && hex.test(proof?.coverage_sha256)
    && proof.sarif_sha256 === capture?.sarif?.sha256
    && proof.coverage_sha256 === capture?.native_report?.sha256, 'Scannable review report differs');
  const packets = new Map(source.source_packets[side].map(packet => [packet.path, packet]));
  return reviewed.map(route => {
    const packet = packets.get(route.path);
    requireProof(packet && packet.sha256 === route.sha256 && packet.bytes === route.bytes, 'Scannable review source differs');
    return packet;
  });
}

export function bindScannableReviewContext(receipt, score, scoreSha, root, existing = new Map()) {
  requireProof(receipt.manifest_sha256 === exposedReviewManifest && score.schema === 'factory.recall-result.v1'
    && score.scope === 'scannable' && Array.isArray(score.cases) && hex.test(scoreSha),
  'Scannable context requires the registered exposed development score');
  const cases = new Map(score.cases.map(row => [row.ghsa, row]));
  requireProof(cases.size === score.cases.length, 'Scannable context case roster differs');
  const bound = new Map(existing);
  for (const row of receipt.pattern_join.case_evidence) {
    if (!row.scannable_score_sha256 || row.layers.at(-1).counted_in_strict_recall) continue;
    const source = cases.get(row.advisory);
    const expected = [row.scannable_score_sha256, row.changed_files_sha256, row.pattern_rules_sha256,
      row.pattern_profile_sha256, row.pattern_executable_sha256];
    const captured = [scoreSha, source?.changed_files_sha256, score.ruleset_sha256,
      score.profile_sha256, score.engine?.executable_sha256];
    requireProof(expected.every((hash, index) => hex.test(hash) && hash === captured[index]),
      'Scannable context pins differ');
    requireProof(checkpointArtifactsIntact(root, source), 'Scannable context capture bytes differ');
    const routing = row.layers[1].source_routing, current = bound.get(row.advisory) ?? [];
    const source_packets = Object.fromEntries(['old', 'fixed'].map(side =>
      [side, scannableReviewPackets(routing?.[side], source, side)]));
    bound.set(row.advisory, [...current, ...patternCaptureReferences({ ...source, source_packets }, current, 'scannable_capture')]);
  }
  return bound;
}

function hasArchiveBinding(row, { side, path, sha256, archive_sha256, bundle_sha256 }) {
  return row.native_bundles?.includes(bundle_sha256)
    && row.layers.at(-1).source_follow_up.some(gap => gap.state === 'context_required'
      && gap.side === side && gap.path === path && gap.context_archives?.some(pin =>
        pin.sha256 === sha256 && pin.archive_sha256 === archive_sha256 && pin.bundle_sha256 === bundle_sha256));
}

function verifyArchiveContextSource(row, source, root) {
  const { side, path, local_path, bytes, sha256: memberSha, archive_sha256, bundle_sha256 } = source;
  requireProof(!row.layers.at(-1).counted_in_strict_recall && ['old', 'fixed'].includes(side)
    && typeof path === 'string' && path.length > 0
    && Number.isSafeInteger(bytes) && bytes >= 0 && bytes <= 1048576
    && [memberSha, archive_sha256, bundle_sha256].every(pin => hex.test(pin))
    && hasArchiveBinding(row, source), 'Unbound archive context');
  requireProof(sha256(readReviewContext(reviewCapturePath(root, local_path), bytes, 'Archive')) === memberSha,
    'Archive context bytes differ');
}

function verifyArchiveContextReceipt(join, context) {
  requireProof(context.schema === 'factory.recall-archive-context.v1'
    && hex.test(join.pattern_score_sha256) && context.pattern_score_sha256 === join.pattern_score_sha256
    && Array.isArray(context.rows) && context.requested === context.rows.length, 'Archive context receipt differs');
}

export function bindArchiveReviewContext(join, context, root, existing = new Map()) {
  verifyArchiveContextReceipt(join, context);
  const cases = new Map(join.case_evidence.map(row => [row.advisory, row]));
  const bound = new Map(existing), seen = new Set(), verified = new Set();
  for (const source of context.rows) {
    const { advisory, case_input_sha256, side, path, local_path, bytes, sha256: memberSha,
      archive_sha256, bundle_sha256 } = source;
    const row = cases.get(advisory), key = JSON.stringify([advisory, side, path]);
    requireProof(row && row.input_sha256 === case_input_sha256 && !seen.has(key), 'Archive context case differs');
    if (!verified.has(row)) {
      verifyCase(row);
      verified.add(row);
    }
    verifyArchiveContextSource(row, source, root);
    seen.add(key);
    const current = bound.get(advisory) ?? [];
    const prior = current.find(item => item.side === side && item.path === path);
    requireProof(!prior || prior.sha256 === memberSha, 'Conflicting review context bytes');
    if (!prior) bound.set(advisory, [...current, { side, path, state: 'archive_context', sha256: memberSha,
      bytes, local_path, archive_sha256, bundle_sha256 }]);
  }
  return bound;
}

function detectorCheck(status, input) {
  if (status === 'unknown') return 'verify_capture_accounting';
  if (input.family_queries && !Object.keys(input.family_queries).length) return 'verify_query_family_registration';
  if (status === 'raw_alerts_without_registered_family') return 'verify_query_family_attribution';
  if (status === 'zero_raw_alerts') return 'check_detector_model_and_scope';
  const { old, fixed, retained_outside } = input.family_alert_counts;
  if (old.changed_file > 0) return 'compare_registered_alert_spans';
  if (old.changed_file === 0 && fixed?.changed_file === 0 && fixed?.total === old.total
    && retained_outside === old.total && old.unresolved_locations === 0 && fixed.unresolved_locations === 0) {
    return 'extend_detector_evidence_after_retained_alerts';
  }
  return 'verify_registered_alert_locations';
}

function detectorEvidence(inputs, diagnostics) {
  return diagnostics.map(({ bundle_sha256, status, other_family_alert_counts }, index) => {
    const input = inputs[index];
    return {
      bundle_sha256, status, next_check: detectorCheck(status, input),
      retained_outside_family_alerts: input?.family_alert_counts?.retained_outside ?? null,
      sides: Object.fromEntries(['old', 'fixed'].map(side => {
        const family = input?.family_alert_counts?.[side];
        const proof = input?.sides?.[side];
        return [side, {
          raw_alerts: input?.raw_alert_counts?.[side] ?? null,
          registered_family_alerts: family?.total ?? null,
          changed_file_family_alerts: family?.changed_file ?? null,
          unresolved_family_alert_locations: family?.unresolved_locations ?? null,
          other_family_alerts: other_family_alert_counts[side],
          sarif_sha256: proof?.sarif_sha256 ?? null,
          query_sha256: proof?.query_sha256 ?? null,
          extraction_coverage_sha256: proof?.extraction_coverage_sha256 ?? null,
        }];
      })),
    };
  });
}

function collectObservations(rows, manifestSha, cache, verifiedContext, verify) {
  const seen = new Set();
  const observations = [];
  const judgments = [];
  const routes = new Map();
  let strict = 0, patternStrict = 0, reused = 0;
  for (const row of rows) {
    verify(row);
    const verdict = row.layers.at(-1);
    requireProof(row.manifest_sha256 === manifestSha && !seen.has(row.advisory)
      && typeof verdict.counted_in_strict_recall === 'boolean', 'Case roster or verdict differs');
    if (verdict.historical_hunk_hit === true) {
      requireProof(verdict.counted_in_strict_recall && verdict.state === 'registered_hunk_hit',
        'Strict pattern hit was dropped by the paired scorer');
      patternStrict++;
    }
    seen.add(row.advisory);
    const pin = { advisory: row.advisory, input_sha256: row.input_sha256, evidence_sha256: row.evidence_sha256 };
    if (verdict.counted_in_strict_recall) {
      strict++;
      judgments.push({ ...pin, status: 'scored_hit', route: null });
      continue;
    }
    requireProof(typeof verdict.next === 'string' && verdict.next, 'Unresolved case lacks a route');
    if (verdict.next_after_source_routes !== undefined) requireProof(verdict.next === 'resolve_source_routes'
      && verdict.next_after_source_routes === 'enhance_native_family_model' && verdict.source_follow_up?.length > 0,
      'Unbound deferred source route');
    // Recompute the observation from verified case evidence before revalidating memory.
    const { evidence, hasCandidate } = observe(row, verifiedContext?.get(row.advisory) ?? []);
    if (!routes.has(evidence.next)) routes.set(evidence.next, { route: evidence.next, cases: 0, with_review_candidates: 0 });
    const totals = routes.get(evidence.next);
    totals.cases++;
    totals.with_review_candidates += Number(hasCandidate);
    const observationSha = caseDigest([pin, evidence]);
    if (sameObservation(cache.get(row.advisory), pin, observationSha)) reused++;
    // Derive review diagnostics separately so older observation hashes remain reusable.
    const inputs = evidence.native_detector_inputs ?? [];
    const native_alert_diagnostics = inputs.map(input => {
      const counts = input.family_alert_counts;
      const retained = counts?.retained_outside;
      requireProof(retained == null || (Number.isSafeInteger(retained) && retained >= 0
        && ['old', 'fixed'].every(side => counts[side]?.total == null || retained <= counts[side].total)),
      'Invalid retained native alert count');
      const other_family_alert_counts = Object.fromEntries(['old', 'fixed'].map(side => {
        const raw = input.raw_alert_counts?.[side];
        const family = input.family_alert_counts?.[side]?.total;
        const { changed_file, unresolved_locations } = input.family_alert_counts?.[side] ?? {};
        requireProof([raw, family, changed_file, unresolved_locations]
          .every(count => count == null || (Number.isSafeInteger(count) && count >= 0)),
          'Invalid native alert count');
        // Location status can be unresolved even when the primary file is known.
        requireProof(family == null || [changed_file, unresolved_locations].every(count => count == null || count <= family),
          'Native alert locations exceed family alert count');
        if (raw == null || family == null) return [side, null];
        requireProof(family <= raw, 'Native family alerts exceed raw alert count');
        return [side, raw - family];
      }));
      const { old } = other_family_alert_counts;
      const raw = input.raw_alert_counts?.old;
      let status = 'unknown';
      if (old !== null) status = raw === 0 ? 'zero_raw_alerts'
        : old === raw ? 'raw_alerts_without_registered_family' : 'registered_family_alerts';
      return { bundle_sha256: input.bundle_sha256, status, other_family_alert_counts };
    });
    if (!native_alert_diagnostics.length) native_alert_diagnostics.push({
      bundle_sha256: null, status: 'unknown', other_family_alert_counts: { old: null, fixed: null },
    });
    observations.push({ ...pin, evidence, observation_sha256: observationSha, native_alert_diagnostics,
      detector_evidence: detectorEvidence(inputs, native_alert_diagnostics) });
    judgments.push({ ...pin, status: evidence.follow_up, route: evidence.next, observation_sha256: observationSha });
  }
  return { observations, judgments, strict, patternStrict, reused, reflection: [...routes.values()] };
}

export function investigateRecall(receipt, investigatorSha, prior = null, verifiedContext = null) {
  return recallObservations(receipt, investigatorSha, prior, verifiedContext, verifyCase);
}

function familyAttributionPatterns(observations) {
  const patterns = new Map();
  for (const { advisory, evidence, observation_sha256 } of observations) {
    for (const alert of evidence.family_attribution_candidates ?? []) {
      const { rule, query_sha256 } = alert;
      const detector_families = [...new Set(alert.detector_families)].sort();
      const registered_families = alert.registered_families;
      const pattern_sha256 = caseDigest([rule, query_sha256, detector_families, registered_families]);
      if (!patterns.has(pattern_sha256)) patterns.set(pattern_sha256,
        { pattern_sha256, rule, query_sha256, detector_families, registered_families,
          cases: new Map(), alerts: new Set(), hunkAlerts: new Set() });
      const pattern = patterns.get(pattern_sha256);
      pattern.cases.set(advisory, { advisory, observation_sha256 });
      pattern.alerts.add(alert.alert_sha256);
      if (alert.on_registered_hunk) pattern.hunkAlerts.add(alert.alert_sha256);
    }
  }
  return [...patterns.values()].map(({ cases, alerts, hunkAlerts, ...pattern }) =>
    ({ ...pattern, distinct_alerts: alerts.size, distinct_hunk_alerts: hunkAlerts.size,
      cases: [...cases.values()].sort((a, b) => a.advisory.localeCompare(b.advisory)) }))
    .sort((a, b) => b.distinct_hunk_alerts - a.distinct_hunk_alerts || b.distinct_alerts - a.distinct_alerts
      || a.pattern_sha256.localeCompare(b.pattern_sha256));
}

// A shared proof reduces the distinct count only once per additional, bound hit.
function verifySharedGroups(join, judgments, strict) {
  const groups = join.shared_strict_evidence;
  if (groups === undefined && join.distinct_strict_evidence_hits === undefined
    && join.eligible_native_additions === undefined) return;
  requireProof(Array.isArray(groups), 'Shared evidence groups missing');
  const available = new Map(judgments.filter(row => row.status === 'scored_hit')
    .map(row => [row.advisory, row.input_sha256]));
  const digests = new Set();
  for (const group of groups) {
    requireProof(hex.test(group?.evidence_sha256) && !digests.has(group.evidence_sha256)
      && Array.isArray(group.advisories) && group.advisories.length >= 2, 'Invalid shared evidence group');
    digests.add(group.evidence_sha256);
    for (const member of group.advisories) {
      requireProof(available.has(member?.advisory) && available.get(member.advisory) === member.input_sha256,
        'Shared evidence member is repeated, unbound or not a strict hit');
      available.delete(member.advisory);
    }
  }
  requireProof(available.size + groups.length === join.distinct_strict_evidence_hits
    && join.distinct_strict_evidence_hits <= strict, 'Distinct evidence total differs');
}

function verifyAttribution(receipt, join, strict, patternStrict) {
  requireProof(hex.test(receipt.reference_sha256), 'Missing scoring reference');
  let native = 0, php = 0;
  for (const row of join.case_evidence) {
    requireProof(row.reference_sha256 === receipt.reference_sha256,
      'Case scoring reference differs');
    const verdict = row.layers.at(-1);
    if (verdict.state === undefined) continue; // Historical unlabelled verdicts.
    requireProof(strictAttributions.has(verdict.state) === verdict.counted_in_strict_recall
      && (verdict.historical_hunk_hit === undefined
        || verdict.historical_hunk_hit === (verdict.state === 'registered_hunk_hit')), 'Contradictory strict verdict');
    native += Number(verdict.state === 'verified_native_addition');
    php += Number(verdict.state === 'verified_php_addition');
  }
  if (join.eligible_native_additions !== undefined || join.eligible_php_additions !== undefined) {
    requireProof(join.pattern_hunk_hits === patternStrict && join.eligible_native_additions === native
      && (join.eligible_php_additions === undefined ? 0 : join.eligible_php_additions) === php
      && patternStrict + native + php === strict, 'Strict addition totals differ');
  }
}

// Pin the exposed roster even in the installed observer, which has no evidence directory.
function registeredTotal(receipt) {
  if (receipt.manifest_sha256 !== exposedReviewManifest) return receipt.registered_cases;
  requireProof(receipt.registered_cases === undefined || receipt.registered_cases === 161,
    'Registered case total differs');
  const rows = receipt.pattern_join.case_evidence;
  if (rows.length === 161) {
    const ids = rows.map(row => row.advisory).sort();
    requireProof(caseDigest(ids) === 'b8a6d70d5b788a35b024c16b0819de4f4a9793a8ed8ca6e6c123493b41c4ecde',
      'Registered case bindings differ');
    // Historical references can use a different fingerprint format for the same roster.
    if (receipt.reference_sha256 === '0e77620476c68c5de799c7b95e357667ad3bd48a9f16fd1c2cdfc6e575b8dcaf') {
      const pins = rows.map(row => [row.advisory, row.input_sha256]).sort();
      requireProof(caseDigest(pins) === 'ca08075f0fb82da74b14d2693b9d2a5c9e017bc1ff32f19106f19ffc3d9b8cd4',
        'Registered case bindings differ');
    }
  }
  return 161;
}

function recallObservations(receipt, investigatorSha, prior, verifiedContext, verify) {
  const join = verifyRecallReceipt(receipt, investigatorSha);
  const policy = caseDigest([manifest, investigatorSha]);
  const cache = observationCache(prior, receipt.manifest_sha256, policy);
  const registered = registeredTotal(receipt);
  requireProof(registered === undefined || (Number.isSafeInteger(registered)
    && registered >= join.case_evidence.length), 'Registered case total differs');
  const { observations, judgments, strict, patternStrict, reused, reflection } =
    collectObservations(join.case_evidence, receipt.manifest_sha256, cache, verifiedContext, verify);
  requireProof(strict === join.combined_hunk_hits, 'Strict case total differs');
  requireProof(join.pattern_hunk_hits === undefined || patternStrict === join.pattern_hunk_hits,
    'Strict pattern case total differs');
  verifyAttribution(receipt, join, strict, patternStrict);
  verifySharedGroups(join, judgments, strict);
  const missing = registered === undefined ? null : registered - judgments.length;
  const review_coverage = { authority: 'review_only', registered_cases: registered ?? null,
    verified_cases: judgments.length, missing_case_evidence: missing,
    status: missing === null ? 'denominator_unknown' : missing === 0 ? 'complete' : 'incomplete',
    judgments };
  const patterns = familyAttributionPatterns(observations);
  return { schema, manifest, policy_sha256: policy, manifest_sha256: receipt.manifest_sha256,
    strict_hits: strict, ...(join.pattern_hunk_hits === undefined ? {} : { verified_pattern_hunk_hits: patternStrict }),
    ...(join.distinct_strict_evidence_hits === undefined ? {} : { distinct_strict_evidence_hits: join.distinct_strict_evidence_hits }),
    unresolved_cases: observations.length, reused_observations: reused,
    reflection, observations, review_coverage, ...(patterns.length ? { family_attribution_patterns: patterns } : {}) };
}

function primaryCasePins(row) {
  const { layers, evidence_sha256, scannable_score_sha256, ...pins } = row;
  return pins;
}

function repairedSource(row, side, source, capture) {
  requireProof(hex.test(row.scannable_score_sha256) && hex.test(source.sha256)
    && Number.isSafeInteger(source.bytes) && source.bytes >= 0
    && hex.test(capture?.sarif_sha256) && hex.test(capture.coverage_sha256), 'Unbound scannable repair');
  return { advisory: row.advisory, input_sha256: row.input_sha256, side, path: source.path,
    source_sha256: source.sha256, bytes: source.bytes, scannable_score_sha256: row.scannable_score_sha256,
    sarif_sha256: capture.sarif_sha256, coverage_sha256: capture.coverage_sha256 };
}

function primaryLayerEvidence(row) {
  const supplemental = new Set(['input_sha256', 'output_sha256', 'source_routing',
    'cross_language_pattern_alerts', 'next', 'source_follow_up']);
  return row.layers.map(layer => Object.fromEntries(Object.entries(layer).filter(([key]) => !supplemental.has(key))));
}

function scannableTransitions(before, after) {
  const repaired = new Map();
  for (const side of ['old', 'fixed']) {
    const { routes: previous = [], scannable_capture: existing, ...inventory } = before.layers[1].source_routing?.[side] ?? {};
    const { routes: current = [], scannable_capture: capture, ...newInventory } = after.layers[1].source_routing?.[side] ?? {};
    const paths = new Map(current.map(route => [route.path, route]));
    requireProof(paths.size === previous.length && paths.size === current.length
      && caseDigest([inventory]) === caseDigest([newInventory])
      && (!existing || caseDigest([existing]) === caseDigest([capture])), 'Scannable repair changed the source inventory or existing capture');
    for (const prior of previous) {
      const source = paths.get(prior.path);
      requireProof(source, 'Scannable repair changed the source inventory');
      paths.delete(prior.path);
      if (caseDigest([source]) === caseDigest([prior])) continue;
      requireProof(prior.state === 'cross_language' && source.state === 'pattern_parsed'
        && source.scope === 'scannable', 'Unexpected scannable source transition');
      repaired.set(contextKey(side, prior.path), repairedSource(after, side, source, capture));
    }
  }
  return repaired;
}

function verifyPrimaryScannableScore(before, after, first, second) {
  requireProof([before.input_sha256, before.manifest_sha256, before.reference_sha256,
    first.pattern_score_sha256].every(pin => hex.test(pin))
    && before.input_sha256 === after.input_sha256 && before.manifest_sha256 === after.manifest_sha256
    && before.reference_sha256 === after.reference_sha256 && first.pattern_score_sha256 === second.pattern_score_sha256
    && first.verified_pattern_cases === second.verified_pattern_cases
    && first.combined_hunk_hits === second.combined_hunk_hits
    && caseDigest([first.cases, first.php_source_extraction]) === caseDigest([second.cases, second.php_source_extraction]),
  'Scannable repair changed primary scoring inputs or dispositions');
}

function collectResolvedScannableRequests(verdict, current, transitions, resolved) {
  const seen = new Set();
  for (const gap of verdict.source_follow_up.filter(({ state }) => state === 'cross_language')) {
    const key = contextKey(gap.side, gap.path);
    requireProof(['old', 'fixed'].includes(gap.side) && typeof gap.path === 'string'
      && gap.path && !seen.has(key), 'Invalid or repeated scannable repair request');
    seen.add(key);
    if (current.source_follow_up.some(({ side, path }) => side === gap.side && path === gap.path)) continue;
    const proof = transitions.get(key);
    if (proof) { resolved.push(proof); transitions.delete(key); }
  }
  return seen.size;
}

export function compareScannableRepairs(before, after, investigatorSha) {
  return scannableRepairs(before, after, investigatorSha, verifyCase);
}

function scannableRepairs(before, after, investigatorSha, verify) {
  const first = verifyRecallReceipt(before, investigatorSha);
  const second = verifyRecallReceipt(after, investigatorSha);
  verifyPrimaryScannableScore(before, after, first, second);
  const rows = new Map(second.case_evidence.map(row => [row.advisory, row]));
  const resolved = [];
  let requested = 0, strict = 0, incidental = 0;
  for (const beforeRow of first.case_evidence) {
    const afterRow = rows.get(beforeRow.advisory);
    requireProof(afterRow && beforeRow.manifest_sha256 === before.manifest_sha256
      && caseDigest([primaryCasePins(beforeRow)]) === caseDigest([primaryCasePins(afterRow)]), 'Scannable repair case identity differs');
    rows.delete(beforeRow.advisory);
    verify(beforeRow);
    verify(afterRow);
    const verdict = beforeRow.layers.at(-1), current = afterRow.layers.at(-1);
    requireProof(typeof verdict.counted_in_strict_recall === 'boolean'
      && verdict.counted_in_strict_recall === current.counted_in_strict_recall, 'Scannable repair changed a strict verdict');
    requireProof(caseDigest([primaryLayerEvidence(beforeRow)]) === caseDigest([primaryLayerEvidence(afterRow)]),
      'Scannable repair changed primary detector evidence');
    const transitions = scannableTransitions(beforeRow, afterRow);
    if (verdict.counted_in_strict_recall) { strict++; incidental += transitions.size; continue; }
    requested += collectResolvedScannableRequests(verdict, current, transitions, resolved);
    incidental += transitions.size;
  }
  requireProof(!rows.size && strict === first.combined_hunk_hits, 'Scannable repair roster or total differs');
  return { requested_paths: requested, verified_paths: resolved.length, pending_paths: requested - resolved.length,
    incidental_paths: incidental, strict_before: strict, strict_after: strict, resolved };
}

const strictAttributions = new Set(['registered_hunk_hit', 'verified_native_addition', 'verified_php_addition']);

// Compare already-scored receipts. Follow-up reports evidence, never changes a verdict.
function detectorFollowUp(before, after, previous, investigatorSha, result, verify) {
  const first = verifyRecallReceipt(before, investigatorSha);
  const second = verifyRecallReceipt(after, investigatorSha);
  requireProof(before.manifest_sha256 === after.manifest_sha256
    && first.verified_pattern_cases === second.verified_pattern_cases
    && hex.test(before.reference_sha256) && before.reference_sha256 === after.reference_sha256,
  'Detector follow-up cohort or scoring reference differs');
  const origin = new Map(first.case_evidence.map(row => [row.advisory, row]));
  const observations = observationCache(previous, before.manifest_sha256, result.policy_sha256);
  const recovered = [], lost = [], attributionChanges = [];
  let strictBefore = 0;
  for (const row of second.case_evidence) {
    const old = origin.get(row.advisory);
    requireProof(old?.manifest_sha256 === row.manifest_sha256 && old.input_sha256 === row.input_sha256
      && old.reference_sha256 === before.reference_sha256 && row.reference_sha256 === after.reference_sha256
      && hex.test(row.diff_sha256) && old.diff_sha256 === row.diff_sha256
      && hex.test(row.changed_files_sha256) && old.changed_files_sha256 === row.changed_files_sha256,
    'Detector follow-up case inputs differ');
    origin.delete(row.advisory);
    verify(old);
    const former = old.layers.at(-1), current = row.layers.at(-1);
    requireProof(typeof former.counted_in_strict_recall === 'boolean', 'Invalid prior scoring verdict');
    strictBefore += Number(former.counted_in_strict_recall);
    const pin = { advisory: row.advisory, input_sha256: row.input_sha256, evidence_sha256: old.evidence_sha256 };
    if (former.counted_in_strict_recall === current.counted_in_strict_recall) {
      if (current.counted_in_strict_recall && former.state !== current.state
        && strictAttributions.has(former.state) && strictAttributions.has(current.state)) {
        attributionChanges.push({ ...pin, current_evidence_sha256: row.evidence_sha256,
          previous_state: former.state, state: current.state });
      }
      continue;
    }
    const prior = observations.get(row.advisory);
    const observed = sameObservation(prior, pin, prior?.observation_sha256);
    const change = { ...pin, current_evidence_sha256: row.evidence_sha256, state: current.state ?? null };
    if (!current.counted_in_strict_recall) { lost.push(change); continue; }
    recovered.push({ ...change, prior_route: observed ? prior.evidence.next : former.next,
      ...(observed ? { observation_sha256: prior.observation_sha256 } : {}) });
  }
  requireProof(!origin.size && strictBefore === first.combined_hunk_hits
    && strictBefore + recovered.length - lost.length === result.strict_hits, 'Detector follow-up totals differ');
  return { strict_before: strictBefore, strict_after: result.strict_hits, recovered, lost,
    ...(attributionChanges.length ? { attribution_changes: attributionChanges } : {}) };
}

const captureRoutes = new Set(['capture_registered_pair', 'capture_registered_php_pair']);

function phpDetectorAnswer(row, plan) {
  const bundle_sha256 = row.php_extraction_bundle_sha256;
  const accounting = row.layers[1].php_source_accounting;
  if (row.php_native_plan_sha256 !== plan || !hex.test(bundle_sha256) || !row.layers[2].php_detector_replay) return null;
  if (!['old', 'fixed'].every(side => accounting?.[side]?.registered_packets > 0
    && hex.test(accounting[side].packet_list_sha256) && hex.test(accounting[side].sarif_sha256)
    && hex.test(accounting[side].rule_execution_sha256))) return null;
  return { bundle_sha256 };
}

function detectorRequests(receipt, result, sourceScoreSha, prior) {
  const requests = new Map();
  const routeFor = pins => pins.route ?? 'capture_registered_pair';
  const key = pins => JSON.stringify([pins.advisory, pins.input_sha256, routeFor(pins), pins.plan_sha256,
    pins.reference_sha256 ?? null]);
  if (prior?.manifest_sha256 === result.manifest_sha256 && prior.schema === schema) {
    const observations = new Map(prior.observations.map(row => [row.advisory, row]));
    for (const { pins, request_sha256, origin_verified } of prior.detector_requests ?? []) {
      requireProof(pins?.manifest_sha256 === result.manifest_sha256 && captureRoutes.has(routeFor(pins))
        && caseDigest([pins]) === request_sha256,
        'Detector request digest differs');
      const { advisory, input_sha256, evidence_sha256, observation_sha256 } = pins;
      const observed = observations.get(advisory);
      const verified = hex.test(pins.reference_sha256)
        && (prior.source_score_sha256 === pins.source_score_sha256
          ? sameObservation(observed, { advisory, input_sha256, evidence_sha256 }, observation_sha256)
            && observed.evidence.next === routeFor(pins) && observed.evidence.plans.includes(pins.plan_sha256)
          : origin_verified === true);
      requests.set(key(pins), { pins, request_sha256, origin_verified: Boolean(verified) });
    }
  }
  const rows = new Map(receipt.pattern_join.case_evidence.map(row => [row.advisory, row]));
  for (const { advisory, input_sha256, evidence_sha256, observation_sha256, evidence } of result.observations) {
    if (!captureRoutes.has(evidence.next)) continue;
    const row = rows.get(advisory);
    const verdict = row.layers.at(-1);
    if (verdict.next !== evidence.next || !hex.test(input_sha256)
      || !hex.test(receipt.reference_sha256) || row.reference_sha256 !== receipt.reference_sha256) continue;
    for (const plan_sha256 of verdict.next_plan_sha256s ?? []) {
      if (!hex.test(plan_sha256)) continue;
      const pins = { advisory, input_sha256, route: evidence.next, plan_sha256, evidence_sha256, observation_sha256,
        manifest_sha256: result.manifest_sha256, reference_sha256: receipt.reference_sha256,
        policy_sha256: result.policy_sha256, source_score_sha256: sourceScoreSha };
      const id = key(pins);
      if (!requests.has(id)) requests.set(id, { pins, request_sha256: caseDigest([pins]), origin_verified: true });
    }
  }

  const scored = new Map((receipt.cases ?? []).map(row => [row.advisory, row]));
  return [...requests.values()].map(request => {
    const { pins } = request;
    const row = rows.get(pins.advisory), native = scored.get(pins.advisory);
    // Only an exact subsequent receipt can answer a request. A new scope or
    // unrelated arm keeps the earlier request available for another readback.
    if (request.origin_verified && pins.policy_sha256 === result.policy_sha256 && prior?.policy_sha256 === result.policy_sha256
      && pins.source_score_sha256 !== sourceScoreSha
      && row?.input_sha256 === pins.input_sha256 && pins.reference_sha256 === receipt.reference_sha256
      && row?.reference_sha256 === pins.reference_sha256) {
      if (routeFor(pins) === 'capture_registered_php_pair') {
        const proof = phpDetectorAnswer(row, pins.plan_sha256);
        if (proof) return { ...request, status: 'answered', answer: { source_score_sha256: sourceScoreSha,
          evidence_sha256: row.evidence_sha256, ...proof } };
        return { ...request, status: 'pending' };
      }
      if (native?.input_sha256 !== pins.input_sha256) return { ...request, status: 'pending' };
      for (const arm of native.arms ?? [native]) {
        if (arm.input_sha256 !== pins.input_sha256 || arm.detector_arm?.engine !== 'codeql'
          || arm.detector_arm.plan_sha256 !== pins.plan_sha256 || !hex.test(arm.native_bundle_sha256)
          || arm.native_coverage?.old?.complete !== true || arm.native_coverage?.fixed?.complete !== true) continue;
        const bundle_sha256 = arm.native_bundle_sha256;
        const arm_sha256 = caseDigest([arm]);
        if (row.native_arm_proofs?.some(proof => proof.bundle_sha256 === bundle_sha256 && proof.arm_sha256 === arm_sha256)
          && row.layers[2].native_detector_inputs?.some(input => input.bundle_sha256 === bundle_sha256)) {
          return { ...request, status: 'answered', answer: { source_score_sha256: sourceScoreSha,
            evidence_sha256: row.evidence_sha256, bundle_sha256, arm_sha256 } };
        }
      }
    }
    return { ...request, status: 'pending' };
  });
}

function detectorReviewResources(previous, current) {
  const covered = new Set(familiesFor(previous));
  const missing = current.filter(cwe => !previous.includes(cwe));
  const modeled = familiesFor(missing).filter(family => !covered.has(family));
  const unmodeled = missing.filter(cwe => !familiesFor([cwe]).length);
  return { additional_detector_families: modeled.sort(), unmodeled_cwes: unmodeled.sort() };
}

const exposedReviewManifest = 'bb7a28c66c7062256851933a1e746c1fb33327021e53294d3a2e6e10d04deb60';

export function bindAdvisoryReviewContext(result, sourceScoreSha, context, pattern) {
  requireProof(result.manifest_sha256 === exposedReviewManifest && context.manifest_sha256 === result.manifest_sha256
    && context.schema === 'factory.recall-advisory-review-context.v1' && context.score_sha256 === sourceScoreSha
    && Array.isArray(context.rows) && context.rows.length <= result.observations.length,
  'Advisory context requires this exact exposed development score');
  requireProof(pattern?.manifest_sha256 === result.manifest_sha256 && Array.isArray(pattern.cases),
    'Advisory context lacks the registered pattern inputs');
  const registered = new Map(pattern.cases.map(row => [row.ghsa, row.cwes]));
  const observed = new Map(result.observations.map(row => [row.advisory, row]));
  const seen = new Set();
  return context.rows.map(row => {
    const { advisory, input_sha256, observation_sha256, registered_cwes, provider_cwes, metadata_response_sha256 } = row;
    const proof = observed.get(advisory);
    requireProof(proof && !seen.has(advisory) && input_sha256 === proof.input_sha256
      && observation_sha256 === proof.observation_sha256 && hex.test(metadata_response_sha256),
    'Advisory context case or source differs');
    requireProof(row.state === 'verified_public_metadata' && row.withdrawn_at === null
      && [registered_cwes, provider_cwes].every(list => Array.isArray(list) && list.length <= 32
        && list.every(cwe => typeof cwe === 'string' && /^CWE-[1-9][0-9]{0,4}$/.test(cwe))),
    'Invalid or withdrawn advisory context metadata');
    const frozen = registered.get(advisory);
    requireProof(Array.isArray(frozen) && caseDigest([...frozen].sort()) === caseDigest([...registered_cwes].sort()),
      'Advisory context registered weaknesses differ');
    seen.add(advisory);
    return { advisory, input_sha256, observation_sha256, metadata_response_sha256,
      registered_cwes, provider_cwes, ...detectorReviewResources(registered_cwes, provider_cwes) };
  });
}

function advisoryReviewSection(context, result, sourceScoreSha) {
  if (!context) return {};
  return { advisory_review_context: { context_sha256: context.sha256,
    cases: bindAdvisoryReviewContext(result, sourceScoreSha, context.receipt, context.pattern) } };
}

// Cheapest recall first: groups with a bound candidate on a deleted line, then any ready candidate, then the most cases.
const REVIEW_RANK_BASIS = Object.freeze(['deleted_line_candidate_cases', 'review_ready_cases', 'distinct_unresolved_cases']);
const reviewReadiness = ({ follow_up, candidates = [], alternate_pattern_candidates = [], family_attribution_candidates = [] }) => ({
  review_ready: ['candidate_ready_for_review', 'family_attribution_review_needed'].includes(follow_up),
  deleted_line_candidate: [...candidates, ...alternate_pattern_candidates, ...family_attribution_candidates].some(alert => alert.on_deleted_line === true) });

function reviewQueue(receipt, result, sourceScoreSha) {
  const roles = new Map(Object.entries({
    source_coverage_reviewer: ['resolve_source_routes', 'resolve_pattern_coverage', 'resolve_native_extraction', 'resolve_native_classpath',
      'capture_registered_pair', 'capture_registered_php_pair', 'refresh_registered_php_plan'],
    detector_reviewer: ['enhance_native_family_model', 'native_family_unmapped', 'no_registered_native_plan'],
    attribution_reviewer: ['review_native_alert_locations', 'review_native_family_attribution', 'review_pattern_family_attribution',
      'review_registered_fix', 'review_cross_language_change'],
  }).flatMap(([role, routes]) => routes.map(route => [route, role])));
  const pairings = new Map(receipt.pattern_join.case_evidence.map(row =>
    [row.advisory, row.layers[2].native_detector_pairing]));
  const groups = new Map();
  for (const { advisory, evidence, evidence_sha256, observation_sha256, detector_evidence } of result.observations) {
    const { next: route, missing_families = [] } = evidence;
    const { paired_families = [] } = pairings.get(advisory);
    const families = missing_families.length ? missing_families : paired_families;
    const entry = { advisory, evidence_sha256, observation_sha256,
      detector_evidence_sha256: caseDigest([detector_evidence]),
      detector_checks: [...new Set(detector_evidence.map(arm => arm.next_check))],
      ...reviewReadiness(evidence) };
    for (const detector_family of new Set(families.length ? families : [null])) {
      const id = caseDigest([result.manifest_sha256, route, detector_family]);
      if (!groups.has(id)) groups.set(id, { id, route, detector_family, cases: [] });
      groups.get(id).cases.push(entry);
    }
  }
  const items = [...groups.values()].map(({ cases, ...item }) => ({
    ...item, owner_role: roles.get(item.route) ?? 'recall_evidence_reviewer', distinct_unresolved_cases: cases.length,
    review_ready_cases: cases.filter(entry => entry.review_ready).length,
    deleted_line_candidate_cases: cases.filter(entry => entry.deleted_line_candidate).length,
    cases: cases.sort((a, b) => a.advisory.localeCompare(b.advisory, 'en')),
  })).sort((a, b) => REVIEW_RANK_BASIS.reduce((order, key) => order || b[key] - a[key], 0) || a.id.localeCompare(b.id, 'en'));
  const queue = { schema: 'factory.recall-review-queue.v1', authority: 'review_only',
    manifest_sha256: result.manifest_sha256, source_score_sha256: sourceScoreSha,
    distinct_unresolved_cases: result.observations.length,
    unresolved_roster_sha256: caseDigest(result.observations
      .map(({ advisory, input_sha256, observation_sha256 }) => [advisory, input_sha256, observation_sha256])
      .sort(([a], [b]) => a.localeCompare(b, 'en'))),
    rank_basis: REVIEW_RANK_BASIS, measured_recall_gain: null,
    items: items.map((item, index) => ({ ...item, rank: index + 1 })) };
  return { ...queue, queue_sha256: caseDigest([queue]) };
}

function reuseVerifiedRows() {
  const verifiedRows = new WeakSet();
  return row => {
    if (!verifiedRows.has(row)) {
      verifyCase(row);
      verifiedRows.add(row);
    }
  };
}

function requireReviewQueueScope(receipt, enabled) {
  requireProof(!enabled || receipt.manifest_sha256 === exposedReviewManifest,
    'Review queue requires the registered exposed development manifest');
}

export function writeRecallObservations(out, receipt, sourceScoreSha, options = {}) {
  const { prior, verifiedContext, contextPins, repairFrom, followUpFrom, advisoryContext, includeReviewQueue } = options;
  requireReviewQueueScope(receipt, includeReviewQueue);
  const investigatorSha = sha256(readFileSync(new URL(import.meta.url)));
  // A row reference can be reused only inside this synchronous write.
  const verify = repairFrom ? reuseVerifiedRows() : verifyCase;
  const result = recallObservations(receipt, investigatorSha, prior, verifiedContext, verify);
  requireProof(hex.test(sourceScoreSha), 'Invalid paired score digest');
  const detector_requests = detectorRequests(receipt, result, sourceScoreSha, prior);
  const repair = repairFrom && { before_score_sha256: repairFrom.sha256,
    ...scannableRepairs(repairFrom.receipt, receipt, investigatorSha, verify) };
  requireProof(!followUpFrom || hex.test(followUpFrom.sha256), 'Invalid detector follow-up digest');
  const followUp = followUpFrom && {
    before_score_sha256: followUpFrom.sha256,
    ...detectorFollowUp(followUpFrom.receipt, receipt,
      prior?.source_score_sha256 === followUpFrom.sha256 ? prior : null, investigatorSha, result, verify),
  };
  publishRecall(out, JSON.stringify({ ...result, source_score_sha256: sourceScoreSha, ...contextPins,
    ...advisoryReviewSection(advisoryContext, result, sourceScoreSha),
    ...(includeReviewQueue ? { review_queue: reviewQueue(receipt, result, sourceScoreSha) } : {}),
    ...(followUp ? { detector_follow_up: followUp } : {}),
    ...(detector_requests.length ? { detector_requests } : {}),
    ...(repair ? { scannable_repair: repair } : {}) }, null, 2) + '\n',
    true);
}

function pinned(path, expected) {
  const bytes = readFileSync(path);
  requireProof(hex.test(expected) && sha256(bytes) === expected, 'Recall evidence file digest differs');
  return JSON.parse(bytes);
}

export function loadRecallReviewContext(receipt, { git, archive, pattern, scannable }) {
  const joined = receipt.pattern_join;
  const gitContext = git && bindGitReviewContext(joined, pinned(git.path, git.sha256),
    pinned(git.patternPath, joined.pattern_score_sha256), dirname(resolve(git.path)));
  const archiveContext = archive ? bindArchiveReviewContext(joined,
    pinned(archive.path, archive.sha256), dirname(resolve(archive.path)), gitContext ?? undefined) : gitContext;
  const patternContext = pattern && bindPatternReviewContext(receipt,
    pinned(pattern, joined.pattern_score_sha256), dirname(resolve(pattern)), archiveContext ?? undefined);
  const existing = patternContext?.bound ?? archiveContext;
  const verifiedContext = scannable ? bindScannableReviewContext(receipt,
    pinned(scannable.path, scannable.sha256), scannable.sha256, dirname(resolve(scannable.path)), existing) : existing;
  return { verifiedContext, contextPins: { ...(git ? { git_context_sha256: git.sha256 } : {}),
    ...(archive ? { archive_context_sha256: archive.sha256 } : {}),
    ...(scannable ? { scannable_context_sha256: scannable.sha256 } : {}),
    ...(patternContext ? { pattern_context_sha256: joined.pattern_score_sha256,
      pattern_context_missing_old: patternContext.missingOld } : {}) } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const args = process.argv.slice(2);
    const includeReviewQueue = args.at(-1) === '--review-queue';
    if (includeReviewQueue) args.pop();
    const advisoryArgs = args.at(-4) === '--advisory-context' ? args.splice(-4) : null;
    const scannableArgs = args.at(-3) === '--scannable-context' ? args.splice(-3) : null;
    const patternArgs = args.at(-2) === '--pattern-context' ? args.splice(-2) : null;
    const archiveArgs = args.at(-3) === '--archive-context' ? args.splice(-3) : null;
    const contextArgs = args.at(-4) === '--git-context' ? args.splice(-4) : null;
    const followUpArgs = args.at(-3) === '--detector-follow-up' ? args.splice(-3) : null;
    const repairArgs = args.at(-3) === '--repair-from' ? args.splice(-3) : null;
    const [input, inputSha, out, prior, priorSha] = args;
    requireProof([3, 5].includes(args.length), 'Usage: recall_observer.mjs SCORE SHA256 OUT [PRIOR PRIOR_SHA256]'
      + ' [--repair-from SCORE SHA256] [--detector-follow-up SCORE SHA256] [--git-context RECEIPT SHA256 PATTERN_SCORE] [--archive-context RECEIPT SHA256] [--pattern-context PATTERN_SCORE] [--scannable-context SCORE SHA256] [--advisory-context RECEIPT SHA256 PATTERN_SCORE] [--review-queue]');
    const receipt = pinned(input, inputSha);
    requireReviewQueueScope(receipt, includeReviewQueue);
    if (advisoryArgs) requireProof(receipt.manifest_sha256 === exposedReviewManifest,
      'Advisory context requires the registered exposed development manifest');
    const context = loadRecallReviewContext(receipt, {
      git: contextArgs && { path: contextArgs[1], sha256: contextArgs[2], patternPath: contextArgs[3] },
      archive: archiveArgs && { path: archiveArgs[1], sha256: archiveArgs[2] },
      pattern: patternArgs?.[1],
      scannable: scannableArgs && { path: scannableArgs[1], sha256: scannableArgs[2] },
    });
    const repairFrom = repairArgs ? { receipt: pinned(repairArgs[1], repairArgs[2]), sha256: repairArgs[2] } : null;
    const followUpFrom = followUpArgs
      ? repairFrom?.sha256 === followUpArgs[2] && resolve(repairArgs[1]) === resolve(followUpArgs[1])
        ? repairFrom : { receipt: pinned(followUpArgs[1], followUpArgs[2]), sha256: followUpArgs[2] }
      : null;
    const advisoryContext = advisoryArgs && { receipt: pinned(advisoryArgs[1], advisoryArgs[2]), sha256: advisoryArgs[2],
      pattern: pinned(advisoryArgs[3], receipt.pattern_join.pattern_score_sha256) };
    writeRecallObservations(out, receipt, inputSha,
      { ...context, prior: prior ? pinned(prior, priorSha) : null, repairFrom, followUpFrom, advisoryContext, includeReviewQueue });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}

