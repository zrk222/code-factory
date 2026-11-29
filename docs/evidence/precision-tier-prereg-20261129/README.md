# Precision-tier protocol, re-registered 2026-11-29

This record supersedes [precision-tier-prereg-20261127](../precision-tier-prereg-20261127/README.md), which stays unchanged as the earlier record. It was written before any scoring of the 323-case reserve or the 10-case Q4 cohort.

## What changed

| Item | 2026-11-27 | 2026-11-29 |
| --- | --- | --- |
| Candidate | draft c9efbaf4 + lock | Codex's frozen detector and extraction commit + this record (`run-lock.json` → `candidate`) |
| Pattern rules | 64 rules, `d96bc134` | 65 rules (adds `go.disabled-default-execution-policy`), pinned in `run-lock.json` |
| Scorer | recall_harness `e06ec30f`, recall_coverage `643ff35f`, recall_losses `b5a62296` | the candidate's scorer files, pinned in `run-lock.json` |
| Weakness labels | 8 families; three rules fell back to a rule-id fragment | every rule labeled; packet building refuses an unlabeled rule |
| Native (CodeQL) lane | not pinned | one digest over `deploy/deep-adapters`, `recall_codeql_pairs.mjs` and `precision_native_capture.py` (`native_lane`) |
| Endpoints | finding-tier precision and recall (primary) | unchanged, plus a secondary combined-recall endpoint (pattern ∪ verified native pairs) |

Unchanged: Arm G's definition (Haiku ≥ 2 of 3 verified REPORT votes, then Sonnet 3 of 3), the decision rule and the 6× / 8× thresholds, the models, all four prompts (byte-identical copies), the labeling and adjudication protocol, the blinding, and the population (the recall harness `review-alerts` export of pattern alerts).

## Why native alerts are secondary

Most of the detection and extraction work since 2026-11-27 is in the native CodeQL lane. Native alerts have no labeled review export yet, so putting them in the confirmatory population would need new tooling before sealing. They are measured instead as combined recall over the same reserve, pinned by the native-lane digest, and reported beside the primary endpoints. They cannot rescue a failed primary.

## Run

`python scripts/precision_cohort_preflight.py arm-g verify-lock REPO OPENGREP` must print `LOCK VERIFIED` from the clean candidate checkout before either cohort is opened. It now also checks the native-lane digest. The steps are in `run-lock.json`; step 2b is the secondary native join and never feeds the packet.
