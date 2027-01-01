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

## Model review lane (exploratory)

A Sonnet reviewer reads source files with no advisory, CWE or rule output, and reports at most 5 findings per review. A hit is a finding inside an old-side fix hunk. Findings were labeled by blinded Opus and Fable reviewers; a verdict counts only when both agree, otherwise it is UNCLEAR. Data: [model-review.csv](model-review.csv).

| Scope | Cases | Fixed file reviewed | Fix-hunk hits | Findings | Precision |
|---|---|---|---|---|---|
| Changed files (20261123 check set) | 106 | 106 | 68 (rules: 22) | — | 67.4% |
| Full repository, 10,000 lines | 20 | 10 | 6 (rules: 5, changed files: 11) | 99 | 68.6% (57–78%) |
| Full repository, 50,000 lines | 20 | 16 | 9 | 381 | 48.6% |

At full repository scope, choosing which files to review is the bottleneck, not the review. When the fixed file was reviewed, the model found the fix as often as in the changed-files run (6 of 10 versus 5 of 10). Rule-alert seeding and five lexical ranking variants did not pick the fixed file more often on a 40-case tuning set or the 50-case check set. Only a larger budget did: 10 to 16 of 20 at 50,000 lines, at about five times the cost.

Precision falls with the larger budget because each extra 10,000-line chunk still yields up to 5 findings, and code lower in the ranking has fewer real bugs. Precision of extra-chunk findings by within-chunk rank was 61%, 46%, 28%, 35% and 27%. All 3 new hits were rank 1. Keeping every finding from the first 10,000 lines and only the top finding of each extra chunk would give 65.1% precision with all 9 hits; this rule was chosen after seeing the data.

**Fresh-case test (written down before running).** On 20 other cases from the same cohort, the rule gained 2 hit cases over the 10,000-line baseline (3 to 5; 1 to 3 backed by a TP label), which met the recall bar. Precision was 36.7% (28–47%) against a bar of 55%, so the test did not pass. The extra top findings were not the cause: they scored 43.2%, above the 10,000-line findings on the same cases (32.8%). Precision of the first 10,000 lines did not replicate from the first 20 cases (68.6%). One confound: the reviewer prompt for these runs was rewritten, because the prompt used for the first 10,000-line run was not saved.

**Haiku confirmation pass (written down before running).** Haiku, using the Arm R verifier prompt, read the same blinded items as the labelers, and only findings it called TP were kept. On the fresh 128 findings, kept precision rose from 36.7% to 64.1% (48–77%), but none of the 3 TP-backed fix-hunk findings survived: Haiku labeled one FP and two UNCLEAR, because the shown code did not reveal where the data came from. The test failed on the pre-registered rule of keeping at least 2 of 3. Exploratory softer rules make the trade-off plain: dropping only high-confidence FPs keeps all 3 at 40.0% precision; dropping every FP keeps 2 at 47.1%. A verifier that sees only a short snippet cannot both raise precision and keep the real fixes.

**Haiku confirmation pass with function and caller context (written down before running).** The same 128 fresh findings were rerun with the whole enclosing function and up to 3 call sites found by name search (found for 84 of 128). Keeping only findings Haiku calls TP gave 59.5% precision (44–73%, 58 kept) and kept all 3 TP-backed fix findings, so the test passed. With the short snippet the same rule reached 64.1% but kept none of the 3. Caveats: only 3 fix findings decide the recall bar, and the reference labels came from labelers who saw the short snippet, not the extra context.

**Fresh replication with full-context labels (pre-registered in [fresh2-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-fresh2-prereg-md)).** On 20 more unused cases from the check cohort, the same pipeline ran end to end: full-repository review (all findings from the first 10,000 lines, the top finding of each later chunk up to 50,000), Haiku confirmation with the enclosing function and call sites, and Opus and Fable labels on that same context (agreement 102/124).

| On the 20 new cases | Findings | Precision | TP-backed fix findings (cases) |
|---|---|---|---|
| All kept findings | 124 | 57.0% (47–66%) | 10 (6) |
| Haiku-confirmed | 57 | **87.2%** (75–94%) | **8 (5)** |

The test passed: precision ≥ 55% and at least 7 of 10 TP-backed fix findings kept. The one case lost had a fix finding Haiku marked UNCLEAR. Fix-hunk hit cases were 7 of 20 for the model review (13 for the changed-files review, 2 for the rules); the chunks past 10,000 lines added none on this set.

**Haiku file-selection skim (pre-registered in [skim-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-skim-prereg-md)).** Haiku read a compressed outline of each repository (up to 400 candidate files, each with its path, length and up to 6 lines touching risky operations; about 18,000 tokens per repository) and ranked up to 40 files. Its picks fill the 10,000-line review budget first, then the lexical order. No advisory, fix or rule output was shown, and case ids were neutral.

| Fixed file inside the review budget | Lexical | Haiku skim |
|---|---|---|
| 40 tuning cases, 10,000 lines | 21 | 24 |
| **50 check cases, 10,000 lines (confirmation)** | **24** | **33** |
| 50 check cases, 20,000 lines | 31 | 36 |
| 20 full-repository review cases, 10,000 lines | 10 | 13 |

The confirmation passed (+9 against a bar of +5). On the check cases, a 10,000-line review after the skim covers more fixed files than a 20,000-line lexical review (33 against 31), for one cheap Haiku call per repository. Not yet measured: whether the review then finds the fix in those extra files.

**Step router, end to end (pre-registered in [router-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-router-prereg-md)).** The router chooses a model and setting per step:
1. Skim with Haiku only when a repository has more than 10,000 in-scope lines.
2. Run one Sonnet review.
3. Confirm with Haiku using the enclosing function and its call sites.
4. Keep Haiku-TP findings as confirmed; everything else stays a lead.

A fourth step would have sent Haiku-UNCLEAR findings to Sonnet. On the fresh2 items it was tuned on, 10 of the 23 Sonnet confirmed were TP (43.5%), short of the 50% gate, so it was switched off before any e2e result existed. On 20 more unused cases, both arms were reviewed and all 147 findings were labeled on one context packet (Opus and Fable agreement 123/147).

| On the 20 e2e cases | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | TP-backed fix findings (cases) |
|---|---|---|---|---|
| Lexical review, all findings (baseline) | 86 | 59.5% (48–70%) | 51.2% | 7 (4) |
| Skim review, all findings | 92 | 70.5% (60–80%) | 59.8% | 7 (4) |
| **Router: skim + Haiku-confirmed** | **45** | **92.3%** (80–97%) | **80.0%** (66–89%) | **3 (3)** |

The router check failed. It passed three gates:
- recall not worse: 5 hit cases against 5;
- confirmed precision at least 70%: 80.0%;
- at least 15 points above the baseline: +28.8.

It failed the fourth: it kept 3 of the 7 TP-backed fix findings, and the bar was 5. All four dropped findings were Haiku UNCLEAR. The skim reached the fixed file in 11 of 20 cases, the same as lexical order, so the end-to-end skim gate (+2 hit cases) also failed on this set. Measured after the fact, so not a result: Haiku FP findings were 16 FP, 0 TP and 4 UNCLEAR here, and no TP-backed fix finding was Haiku FP on fresh2 or here. Demoting only Haiku-FP findings would have kept all 7 at 88.7% (76.4% counting UNCLEAR as not TP). That rule is pre-registered for the 16 cases left in the cohort in [router-v2-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-router-v2-prereg-md). For rule alerts with a short snippet, the same demotion lost fix cases (see the router section above), so the result may not carry over.

**Router v2: demote only Haiku false alarms (pre-registered in [router-v2-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-router-v2-prereg-md)).**
- **What changed:** steps 1–3 stay the same. Findings Haiku calls TP or UNCLEAR form the main tier. Findings Haiku calls FP are demoted to leads and kept.
- **Cases:** the 16 cases left in the cohort, none reviewed before. The skim put the fixed file in the budget for 15 of them, against 12 for lexical order.
- **Labels:** blind Opus and Fable labels on the same context, agreeing on 60 of 72.

| On the 16 fresh cases | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | TP-backed fix findings kept |
|---|---|---|---|---|
| All findings | 72 | 81.0% (69–89%) | 65.3% (54–75%) | 6 of 6 (4 cases) |
| **Main tier (Haiku TP or UNCLEAR)** | **59** | **91.7%** (80–97%) | **74.6%** (62–84%) | **6 of 6** |
| Confirmed sub-tier (Haiku TP) | 43 | 92.3% (80–97%) | 83.7% (70–92%) | 6 of 6 |
| Demoted leads (Haiku FP) | 13 | 30.0% | 23.1% | 0 |

All three gates passed:
- the main tier kept every TP-backed fix finding;
- it beat all findings by 9.3 points, against a bar of 8;
- 3 of the 13 demoted leads were TP, against a ceiling of 25%.

The second and third margins are thin, and the set is small: 16 cases, 72 findings and 6 fix findings. Fix-hunk hit cases were 5 of 16. Across the three context-labeled sets (fresh2, e2e, these 16), 9 of 80 Haiku-FP findings were TP by agreed labels, and none was a TP-backed fix finding.

**Router v2 replication on 40 Sep–Oct and overflow cases (pre-registered in [router-v2-sepoct-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-router-v2-sepoct-prereg-md); exploratory).** The rule lane was fitted on this pool, but no case in it had been model-reviewed. Cohort A is the first 40 usable cases in a seeded order. Cohort B, the next 40, is reserved for a later held-out Jev test. The pipeline was unchanged. The gates were the same, except that the fix-retention allowance scales with the number of fix findings. Opus and Fable agreed on 141 of 165 findings.

| On 40 Sep–Oct/overflow cases | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | TP-backed fix findings kept |
|---|---|---|---|---|
| All findings | 165 | 74.3% (67–81%) | 63.0% (55–70%) | 9 of 9 (9 cases) |
| Main tier (Haiku TP or UNCLEAR) | 145 | 81.1% (73–87%) | 68.3% (60–75%) | 9 of 9 |
| Confirmed sub-tier (Haiku TP) | 88 | 85.9% (77–92%) | 76.1% (66–84%) | 7 of 9 |
| Demoted leads (Haiku FP) | 20 | 27.8% | 25.0% | 0 |

The replication failed. The main tier again kept every TP-backed fix finding, and the demoted leads stayed at the 25% TP ceiling. The precision gain was 5.3 points, short of the 8-point bar. On both sets, demoting only Haiku false alarms never lost a fix finding, but it bought only 5 to 9 points of precision. The confirmed sub-tier is more precise (76.1% here, 83.7% on the 16 fresh cases) but kept 7 of 9 fix findings here. The skim put the fixed file in the budget for 28 of 40 cases, against 25 for lexical order. Fix-hunk hit cases were 10 of 40.

**Second review pass in reversed file order (pre-registered in [second-pass-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-second-pass-prereg-md); development evidence).**
- **Where the misses were:** on the 56 cases above (16 fresh, plus Sep–Oct cohort A), the fixed file was in the review set in 43 cases, but the review hit the fix in only 15. In hits, the fixed file sat at a median position of 2.5 in the review set. In misses, it sat at a median of 9, only about 2,700 lines in.
- **The second pass:** one more Sonnet review over the same files, in reversed order, so the files the first pass read last are read first.
- **Labels:** findings at a new line got the same context, Haiku confirmation and blind Opus and Fable labels, which agreed on 128 of 150.

| On the 56 cases | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | Hit cases | Cases with a TP-backed fix finding |
|---|---|---|---|---|---|
| First pass, all findings | 237 | 76.3% | 63.7% (57–70%) | 15 | 13 |
| Second pass, new findings | 150 | 74.2% | 63.3% (55–71%) | | |
| **Both passes, all findings** | **387** | 75.5% | 63.6% (59–68%) | **22** | **17** |
| Both passes, main tier (Haiku TP or UNCLEAR) | 320 | 84.8% | 71.2% (66–76%) | | 22 of 23 fix findings kept |
| Both passes, confirmed sub-tier (Haiku TP) | 211 | 89.5% | 81.0% (75–86%) | | 20 of 23 kept |

All three gates passed:
- hit cases rose by 7, against a bar of 4;
- new findings were 63.3% TP, against a bar of 50%;
- the main tier kept 22 of 23 fix findings at 71.2%, against a floor of 60.7%.

The second pass found 95 more true positives at the first pass's precision, for one extra Sonnet review per case. It is the first change in this checkpoint that raised recall without lowering precision. One TP-backed fix finding was Haiku FP here, the first in any set, so the demoted leads are not fix-free. These labels have been seen; the held-out test is cohort B.

**Why the model lane misses: one record per case ([model-lane-misses.csv](model-lane-misses.csv)).** Each of the 56 cases is placed at the furthest stage it reached. This is the model-lane half of a shared miss record. The rule lane can add its own stages (missing family, parser coverage) keyed by the same advisory.

| Furthest stage reached | First pass | Both passes |
|---|---|---|
| Fixed file never selected for review | 13 | 13 |
| Fixed file reviewed, no finding in it | 22 | 13 |
| Finding in the fixed file, off the fix lines | 6 | 8 |
| Fix-line finding, not an agreed TP | 2 | 5 |
| TP fix-line finding demoted (Haiku FP) | 0 | 1 |
| TP fix-line finding in the main tier (Haiku UNCLEAR) | 2 | 2 |
| TP fix-line finding confirmed (Haiku TP) | 11 | 14 |

The second pass mostly converted "reviewed, no finding" cases: 22 fell to 13. The largest remaining group is selection. In 13 cases, the fixed file never entered the 10,000-line budget, and those repositories have a median of about 236,000 in-scope lines. In the 13 reviewed-but-missed cases, the fixed file sat at a median position of 5 of 35 files. The next recall work is selection in very large repositories and depth on files already reviewed.

**Held-out check of the second pass: Sep–Oct cohort B (pre-registered in [cohortB-prereg.md](cohortB-prereg.md)).** These are 40 reserved cases that no model had reviewed. The full pipeline was frozen before they were run: selection, first pass, reversed second pass, Haiku confirmation, and blind Opus and Fable labels. Opus and Fable agreed on 207 of 257 items.

| On cohort B (40 cases) | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | Hit cases | Cases with a TP-backed fix finding |
|---|---|---|---|---|---|
| First pass, all findings | 162 | 83.8% | 67.3% (60–74%) | 14 | 10 |
| Second pass, new findings | 95 | 81.1% | 63.2% (53–72%) | | |
| **Both passes, all findings** | **257** | 82.8% | 65.8% (60–71%) | **15** | **11** |
| Both passes, main tier (Haiku TP or UNCLEAR) | 214 | 92.4% | 73.4% (67–79%) | | 15 of 16 fix findings kept |
| Both passes, confirmed sub-tier (Haiku TP) | 148 | 93.8% | 81.8% (75–87%) | | 12 of 16 kept |

Gates:
- **Recall gate (B1) failed.** Hit cases rose only from 14 to 15, against a bar of +3. On the development cases, the gain was +7.
- **New-finding precision (B2) passed:** 63.2% TP, against a bar of 50%.
- **Main-tier gate (B3) passed:** the main tier kept 15 of 16 fix findings at 73.4%, against a floor of 64.3%.

The second pass held its precision on new data, but its recall gain did not replicate. It finds more real issues (60 new agreed TPs), but rarely the advisory's own bug. It should not be counted as a recall lever. The router held up again: demoting Haiku FP raised strict precision by 7.6 points and lost 1 of 16 fix findings.

| Furthest stage reached, cohort B ([model-lane-misses-cohortB.csv](model-lane-misses-cohortB.csv)) | First pass | Both passes |
|---|---|---|
| Fixed file never selected for review | 11 | 11 |
| Fixed file reviewed, no finding in it | 10 | 6 |
| Finding in the fixed file, off the fix lines | 5 | 8 |
| Fix-line finding, not an agreed TP | 4 | 4 |
| TP fix-line finding demoted (Haiku FP) | 0 | 1 |
| TP fix-line finding in the main tier (Haiku UNCLEAR) | 2 | 2 |
| TP fix-line finding confirmed (Haiku TP) | 8 | 8 |

The second pass moved 4 cases into the fixed file, but 3 of those 4 landed off the fix lines. Selection remains the largest group: in 11 of 40 cases, the fixed file never entered the 10,000-line budget.

**Jev on model-lane findings (pre-registered in [cohortB-prereg.md](cohortB-prereg.md)).** Jev was called directly through the Vercel connector, with main's `security_actionability` rubric and 0.9/0.1 thresholds. Earlier hand-off results never came back, and neither shell can reach the Gateway. Every call answered.
- It abstained on all 92 development items and all 66 cohort B items: the evidence probability never reached 0.9 (maximum 0.86).
- Its finding probability ranked true findings below false ones: AUC 0.38 on the development items and 0.18 on cohort B.
- Gates J2 and J3 are inconclusive with no decided items, and router v3 is not adopted. In this form, Jev should not be wired into the model lane.

**Fresh4: a new hold-out from advisories published 2026-11-25 to 2026-12-04 (pre-registered in [fresh4-prereg.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-fresh4-prereg-md); cases in [fresh4-cases.csv](fresh4-cases.csv)).** These are 40 cases absent from every earlier pool. The test gives repositories over 10,000 lines two more 10,000-line Sonnet reviews over the next files in the same order. Opus and Fable agreed on 213 of 264 labels.

| On fresh4 (40 cases) | Findings | Precision, agreed labels | Precision, UNCLEAR as not TP | Hit cases |
|---|---|---|---|---|
| Base review (10,000 lines) | 133 | 62.6% | 50.4% (42–59%) | 5 |
| Extension reviews, new findings | 131 | 50.0% | 38.2% (30–47%) | |
| Both, main tier | 188 | 70.0% | 52.1% (45–59%) | 5 (keeps 5 of 5 fix findings) |
| Both, confirmed tier | 106 | 79.3% | 61.3% (52–70%) | 5 |

- **Recall gate (S1) failed:** hit cases stayed at 5.
- **New-finding precision (S2) failed:** 38.2%, under the 50% bar.
- **Main tier (S3) passed.**
- **Selection improved, detection did not:** the fixed file entered review in 31 of 40 cases instead of 25, but none of the 6 newly covered cases gained a fix-line finding. The extended budget is not adopted.
- **Recall on fresh advisories is much lower** than on the earlier sets: 5 of 40 against 14–15 of 40 on cohort B.

**Advisory match: does any finding describe the advisory's own bug? ([advisory-match.md](PREREGISTRATIONS.md#docs-evidence-checkpoint-20261130-advisory-match-md), exploratory).** Opus and Fable read the advisory text and each case's findings, blind to the fix and to pass. They agreed on every case.

| Set | Fix-hunk hit cases (first → with add-on pass) | Advisory-match cases (first → with add-on pass) |
|---|---|---|
| Cohort B | 14 → 15 | 16 → 18 |
| Fresh4 | 5 → 5 | 6 → 8 |

The fix-hunk metric undercounts by about 2 or 3 cases per 40. Each add-on pass found the advisory's bug in 2 more cases, still short of the +3 bar. On fresh advisories, the model lane finds the advisory's bug in 6 to 8 of 40 cases.

The selector, skim and review-input sources are pinned in [model-lane-src/](model-lane-src/README.md).

## Limits

- The labels come from blinded model reviewers (Opus and Sonnet, with Fable adjudicating) reading short code context, not from maintainers. The router numbers measure agreement with those labels. Sonnet labeled every item, so no unbiased Sonnet escalation stage could be measured.
- The 20261123 check set is small: 129 alerts and 15 confirmed fix cases. Its labels have now been seen, so it no longer counts as a hold-out.
- The two Haiku passes agree on 71% of verdicts. They give the same fix-case coverage, but their precision differs.
- Precision in the rule-change table covers all alerts. The registered endpoint is finding-tier precision.
- The router is not a registered arm (Arm R was registered in PR #469, after the reserve packet was built, so it is exploratory there).
- The model review lane needs an API key at scan time; the pipeline is keyless today. Full-repository numbers come from 20 cases.
