# Checkpoint progress report, 2026-11-30

**Work in progress.** Every number here comes from development cohorts. None is a confirmatory result. The registered run (Arm G, [precision-tier-prereg-20261129](../precision-tier-prereg-20261129/README.md)) on the sealed 323-case reserve has not been scored, and nothing here changes it.

Rules: main at 3485ca29 (after PR #467), `semgrep-pattern-limited.yml` sha256 prefix `981ebc13`. Data: [recall.csv](recall.csv), [precision.csv](precision.csv), [router.csv](router.csv).

## Detection

| Cohort | Role | Fix-hunk hits | Cases |
|---|---|---|---|
| Exposed | development | 114 | 161 |
| Sep–Oct + overflow | fitted | 37 | 185 |
| Q2 | fitted | 29 | 282 |
| 20261123 | check | 22 | 113 |

A hit is a case with an old-side pattern alert on the fix hunk (recall harness `score`).

## Precision after PRs #465–#467

All alerts in changed files, with fresh blinded labels. "Before" is main before #465.

| Cohort | Before | Now | 95% interval (now) | Hits before → now |
|---|---|---|---|---|
| Exposed | 47.8% | 48.0% | 42.7–53.2% | 114 → 114 |
| Sep–Oct + overflow | 44.8% | 52.6% | 42.7–62.2% | 39 → 37 |
| Q2 | 37.7% | 44.9% | 38.3–51.7% | 30 → 29 |
| 20261123 (check) | 36.9% | 38.1% | 29.9–47.1% | 23 → 22 |

No hit backed by a true-positive label was lost. In each case that lost a hit, every alert on the fix hunk was labeled a false positive.

## Haiku promotion router (offline simulation)

The finding tier holds alerts from MEDIUM/HIGH rules, plus LOW-rule alerts that a Claude Haiku verifier labels TP. Every other alert stays listed as a lead, so nothing is suppressed. The verifier saw the same blinded items as the labelers and used the [labeler prompt](../precision-tier-prereg-20261129/labeler_prompt.txt) with two additions: a confidence field and an item-specific reason. It ran twice over the 797 labeled alerts that current main raises.

| Policy | Set | Finding alerts | Precision (95%) | Confirmed fix cases in finding tier |
|---|---|---|---|---|
| Rule tier only (today) | Fitted | 131 | 74.2% (65.7–81.2) | 47 / 134 |
| Rule tier only (today) | Check | 24 | 56.5% (36.8–74.4) | 4 / 15 |
| Router, Haiku pass 1 | Fitted | 294 | 69.1% (63.5–74.3) | 99 / 134 |
| Router, Haiku pass 1 | Check | 61 | 58.6% (45.8–70.4) | 12 / 15 |
| Router, Haiku pass 2 | Fitted | 327 | 66.6% (61.2–71.6) | 99 / 134 |
| Router, Haiku pass 2 | Check | 46 | 72.7% (58.2–83.7) | 12 / 15 |
| Router, TP in both passes | Fitted | 269 | 70.8% (65.0–76.0) | 92 / 134 |
| Router, TP in both passes | Check | 43 | 70.7% (55.5–82.4) | 12 / 15 |

The fitted sets are exposed, Sep–Oct + overflow and Q2. A confirmed fix case is a case with a labeled true positive on the fix hunk.

Using the verifier to demote alerts worked worse. Demoting every alert Haiku labels FP took 49 true positives and 25 of 134 fitted fix cases out of the finding tier.

## Limits

- The labels come from blinded model reviewers (Opus and Sonnet, with Fable adjudicating) reading short code context, not from maintainers. The router numbers measure agreement with those labels. Sonnet labeled every item, so no unbiased Sonnet escalation stage could be measured.
- The 20261123 check set is small: 129 alerts and 15 confirmed fix cases. Its labels have now been seen, so it no longer counts as a hold-out.
- The two Haiku passes agree on 71% of verdicts. They give the same fix-case coverage, but their precision differs.
- Precision in the rule-change table covers all alerts. The registered endpoint is finding-tier precision.
- The router is not a registered arm.
