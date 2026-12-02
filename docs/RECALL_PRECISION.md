# Recall and precision evidence

## 0.51.0 development results

The paired scanner replay recorded **116/161 strict fix-hunk matches** on the
exposed development cohort. The pattern lane matched 114/161 with zero
timeouts. Two additional matches came from verified native evidence and
are outside the alert adjudication below. The observer added zero strict
hits on this replay. [Hosted pattern replay](https://github.com/zrk222/code-factory/actions/runs/46684512014/job/142774782798) ·
[Aggregate receipt and source digests](evidence/recall-precision-0510.json).

The fixes in these development cases were available during tuning. The
[previous frozen Sep–Oct run](evidence/heldout-recall-results-20261125-sepoct-candidate-07ebe50.json)
measured 14/124 (11.3%) on its pinned ruleset, with 14 unknown outcomes.
The current release candidate has no fresh held-out recall measurement.

## Claude precision reviews

The 4a8beaf9 review covers pattern alerts in changed files. Blinded AI reviewers
supplied the labels. The exposed panel carries forward 337 exactly matched
labels and includes 16 new DOM judgments (7 true, 9 false).

| Cohort or tier | True / decided (precision) | Unclear | Wilson 95% |
| --- | ---: | ---: | --- |
| Exposed, all alerts | 164/350 (46.9%) | 3 | 41.7–52.1% |
| Exposed, finding tier | 57/72 (79.2%) | 0 | 68.4–86.9% |
| Exposed, lead tier | 107/278 (38.5%) | 3 | 33.0–44.3% |
| Sep–Oct + overflow, tuning | 58/122 (47.5%) | 3 | 38.9–56.3% |
| 20261123, previously reviewed check | 45/122 (36.9%) | 11 | 28.8–45.7% |

| Cohort | On the fix hunk | Off the fix hunk |
| --- | ---: | ---: |
| Exposed | 120/158 (75.9%) | 44/192 (22.9%) |
| Sep–Oct + overflow | 48/78 (61.5%) | 10/44 (22.7%) |
| 20261123 | 32/50 (64.0%) | 13/72 (18.1%) |

Of the 114 exposed pattern matches, 87 cases (of 161 registered) had an
AI-labeled true positive on the fix hunk. Another 26 matched only on false
positives and one remained unclear. Both the alert denominator above and
the case denominator matter when reading the result.

Claude's [later checkpoint at 3485ca29](evidence/checkpoint-20261130/README.md#precision-after-prs-465467)
reported 48.0% exposed precision (95% CI 42.7–53.2%), 52.6% on the fitted
Sep–Oct + overflow cohort, 44.9% on fitted Q2, and 38.1% on the previously
reviewed 20261123 check cohort. Its separate model-review experiment measured
15 → 22 strict hit cases and 13 → 17 TP-backed hit cases across 56 development
cases after a second pass. The model-review main tier measured 71.2%
precision, with unclear labels counted in its denominator, and kept 22 of
23 TP-backed fix findings. [Checkpoint table](evidence/checkpoint-20261130/precision.csv) ·
[Model review and controls](evidence/checkpoint-20261130/README.md#model-review-lane-exploratory).

## Detection rule

Strict recall credits a same-family alert anchored in an eligible file on
the old side of a registered fix hunk with five lines of diff context. Case
totals use the registered cohort. Changed-file alerts outside the hunk and
trace overlap are diagnostics. An AI-reviewed hit also needs a true-positive
label on an eligible alert.

[Archived 21–25 November benchmarks and scoring history](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/RECALL_PRECISION.md)
retain the original snapshots, denominators, control runs and rejected candidates.

## Recall harness (`scripts/recall_harness.mjs`)

Held-out numbers are produced by one committed tool instead of scratch scripts.

| Command | What it does |
|---|---|
| `freeze` | Selects cases from advisory metadata only. It excludes every earlier advisory ID and every earlier fix commit found under `docs/evidence`, keeps one case per fix commit and at most `--per-repo` per repository, and records a case digest. |
| `score` | Runs the production profile argv (`deploy/deep-adapters/profiles/semgrep-pattern-limited.json`) with only the binary, ruleset and I/O paths substituted. It reports strict hunk recall (primary), trace overlap (an alert endpoint or dataflow step within the old hunk; diagnostic only), file recall, fix-side residuals, and outcomes split into hit, miss, engine timeout, unknown and error. Alerts in changed files are reported as a review budget. |
| `evaluate` | The gate for one candidate ruleset against a baseline: every dev manifest plus benign control repositories. It rejects lost baseline hits, new engine errors or timeouts, more fix-side residuals, control growth beyond `--max-control-increase`, and, with `--labels`, labeled false positives that return or labeled true positives that disappear. A flag on trial (for example `--taint-intrafile`) can apply to the candidate only. |
| `observe` | Adds new control alerts to a label file (`TP`, `FP`, `UNCLEAR`, or pending). Labels are keyed by rule, repository, path and snippet digest, so line shifts do not orphan them. |

Each arm reports an edited-line diagnostic from the verified unified diff. It
counts old alert anchors on lines removed by the patch and fixed-side residual
anchors on lines it adds. It also gives context-only counts and the number of
scored cases with usable diff bodies. Paired case rows record both arms when the
case was scored and its edited lines could be verified. The primary hunk score
and qualification gate continue to use the registered five lines of diff context.

Evaluation receipts record the control alert limit and the original alert spans
for lost baseline hits. Use `--adjudicated-losses` for the baseline and
`--gain-adjudicated-losses` for a separate `--retain-gains-from` checkpoint.
The checkpoint plan requires the exact score digest, span and source hash for
each reviewed alert. A candidate coverage gap still blocks qualification.

The paired `family_transitions` records gains and losses for each registered
family, including changes within a case that retains its overall hit. Absent
family hits count as misses only with complete old-side coverage and available
attribution. Unresolved pairs stay visible. This report uses rule attribution
and does not change the case-level qualification gate.

A held-out manifest is scored once per ruleset; any later scoring of it is a
development run and is reported as such.

### Retaining larger receipts

Write new full replay outputs under the ignored `output/` directory or to CI
temporary storage. CI rejects new or enlarged evidence blobs over 1 MiB.
Retain published run evidence as a durable release asset
and record its source commit, artifact link, byte count and SHA-256 here
or in a compact index. Keep existing receipts available at their pinned
revisions. Before freezing a new cohort, include exposure identities from
off-tree studies with the harness's `--exclude-dir` option.

## Observation-guided recall review

Run the local investigator on an exact paired scoring receipt. The optional
prior receipt is scoped to the same policy, input and case evidence. The
investigator independently checks the evidence chain before reusing an
observation.

```text
node scripts/recall_observer.mjs SCORE SHA256 OUT [PRIOR PRIOR_SHA256]
```

The Python wheel also installs this command under the active interpreter's data
directory. With Node.js 22, resolve it using the interpreter where Code Factory
is installed.

```powershell
$observer = python -c "import sysconfig; from pathlib import Path; print(Path(sysconfig.get_path('data')) / 'share/code-factory/recall/recall_observer.mjs')"
node $observer SCORE SHA256 OUT
```

Each unresolved case retains its next route, ranked byte-bound source
references, changed-file candidates and fixed-side evidence. The output
records strict hits from the input score without recomputing or adding hits.
The reflection groups unresolved cases by next route so they can be worked
in batches. Jev's existing actionability review can check a candidate after
its full source and excerpts have been bound to the same revision. When the
operation being reviewed is separate from the alert, set `state.evidence.operation`
with the operation's `path`, `start_line`, `end_line`, and the `sha256` of the source
artifact containing both spans. `state.evidence.location` remains the original
alert location. An abstention leaves the case open for additional context or
manual review. The `missing_local_resolved_path_guard` criterion requires an
operation reference. It can refute a missing local guard when the supplied
source shows the containment check controls that exact operation. Otherwise
the result remains open. This test does not establish caller, deployment, or
runtime filesystem behavior.

## What a release claim needs

1. **A new frozen advisory set.** The 113 set has been used to design rules,
   so the next fresh set must be frozen before any rule changes and scored once.
2. **Adjudicated precision.** Labels from two blind reviewers and an
   adjudicator, on a fixed sample of emitted alerts from frozen repositories,
   reported with Wilson intervals per rule family.
3. **Unchanged scoring rule.** Pre-register any change to the hunk rule (for
   example, crediting an alert anywhere in the changed function) before seeing
   results.
