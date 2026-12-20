#!/usr/bin/env node

// Public aggregate consumer of the standalone registered recall verifier.
import { pathToFileURL } from 'node:url';
import { publishRecall, wilson } from '../../scripts/recall_harness.mjs';
import { evidenceFrom, normalizedPath, reportedSummaryMatches, referenceSha256, protectedSha256,
  regressionSha256, engineSha256, engineVersion, pathPolicyProof, engineArgs, scoringPins,
  receiptSchema, registeredCases, hexDigest } from '../../scripts/verify_registered_recall.mjs';

function ruleCounts(evidence) {
  const rules = new Map();
  for (const result of evidence) {
    if (result.decision !== 'ACCEPT') continue;
    const digest = result.candidate_rules_sha256;
    rules.set(digest, (rules.get(digest) ?? 0) + 1);
  }
  return rules;
}

function protocolMatches(result) {
  return result.schema === receiptSchema && result.reference_sha256 === referenceSha256
    && result.protected_hits_sha256 === protectedSha256 && result.regression_baseline_sha256 === regressionSha256
    && hexDigest.test(result.candidate_score_sha256) && hexDigest.test(result.candidate_rules_sha256);
}

function rejectionReasons(result) {
  const reasons = (result.failures ?? []).map(({ code }) => code);
  if (result.decision !== 'ACCEPT') return reasons.length ? reasons : ['LEADERBOARD_EVIDENCE_REJECTED'];
  if (!protocolMatches(result)) reasons.push('LEADERBOARD_PROTOCOL_MISMATCH');
  if (result.replayed_case_scores !== registeredCases || result.summary?.verified_bindings !== registeredCases)
    reasons.push('LEADERBOARD_REPLAY_INCOMPLETE');
  const metrics = result.public_metrics;
  if (!reportedSummaryMatches(metrics, result.summary ?? {})
      || Object.values(metrics.outcomes).reduce((total, count) => total + count, 0) !== registeredCases)
    reasons.push('LEADERBOARD_METRICS_MISMATCH');
  return reasons;
}

// The CLI supplies freshly verified captures, never user-authored acceptance receipts.
export function registeredLeaderboard(evidence) {
  const entries = [], ranked = [], rules = ruleCounts(evidence);
  for (const result of evidence) {
    const row = { candidate_score_sha256: result.candidate_score_sha256 ?? null,
      candidate_rules_sha256: result.candidate_rules_sha256 ?? null, rank: null };
    const reasons = rejectionReasons(result);
    const summary = result.public_metrics;
    if (rules.get(row.candidate_rules_sha256) > 1) reasons.push('LEADERBOARD_DUPLICATE_RULESET');
    if (reasons.length) {
      entries.push({ ...row, status: 'REJECTED', reasons });
      continue;
    }
    ranked.push({ ...row, status: 'VERIFIED', metrics: {
      registered_recall: { hits: summary.hunk_hits, cases: registeredCases, wilson95: wilson(summary.hunk_hits, registeredCases) },
      scored_recall: { hits: summary.hunk_hits, cases: summary.scored, wilson95: wilson(summary.hunk_hits, summary.scored) },
      outcomes: summary.outcomes, fixed_side_residual_alerts: summary.fix_side_residual_alerts,
      labeled_precision: null, review_budget: summary.review_budget,
      coverage: summary.file_coverage, by_ecosystem_scored: summary.by_ecosystem,
    } });
  }
  ranked.sort((a, b) => b.metrics.registered_recall.hits - a.metrics.registered_recall.hits
    || a.candidate_rules_sha256.localeCompare(b.candidate_rules_sha256));
  for (const [index, row] of ranked.entries()) {
    row.rank = index > 0 && row.metrics.registered_recall.hits === ranked[index - 1].metrics.registered_recall.hits
      ? ranked[index - 1].rank : index + 1;
  }
  return {
    schema: 'factory.registered-recall-leaderboard.v1',
    cohort: { visibility: 'exposed', registered_cases: registeredCases, ...scoringPins,
      reference_sha256: referenceSha256, protected_hits_sha256: protectedSha256,
      regression_baseline_sha256: regressionSha256, engine_sha256: engineSha256, engine_version: engineVersion,
      engine_args: engineArgs, scope: 'ecosystem', scanner_path_policy: pathPolicyProof, ranking_metric: 'family_matching_old_side_fix_hunk_hits_over_registered_cases',
      precision_note: 'Fixed-side residual alerts and review budget are proxies; labeled precision is unmeasured.' },
    submitted_runs: evidence.length, verified_runs: ranked.length, rejected_runs: entries.length,
    entries: [...ranked, ...entries],
  };
}

function leaderboardMain(args) {
  const [reference, output, ...runs] = args;
  if (runs.length === 0 || runs.length % 3 !== 0
    || [reference, ...runs].some(path => normalizedPath(path) === normalizedPath(output))) {
    console.error('Usage: node examples/registered-recall/leaderboard.mjs REFERENCE_JSON LEADERBOARD_JSON (CANDIDATE_SCORE_JSON CANDIDATE_RULES_YML CAPTURES_DIR)...');
    return 2;
  }
  const evidence = [];
  for (let index = 0; index < runs.length; index += 3) {
    const [candidate, rules, captures] = runs.slice(index, index + 3);
    evidence.push(evidenceFrom([reference, candidate, rules], captures, true));
  }
  const table = registeredLeaderboard(evidence);
  try { publishRecall(output, `${JSON.stringify(table, null, 2)}\n`, true); }
  catch { console.error('Unable to write the registered recall leaderboard.'); return 2; }
  return table.rejected_runs === 0 ? 0 : 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = leaderboardMain(process.argv.slice(2));
}
