# Recall and precision evidence

The advisory verifier preserves strict hunk recall as the primary historical
measurement. It credits an old-side detection inside a fix hunk. This measures
localization to a maintainer's change. A related detection can instead point to
a call site, dataflow step, or library sink elsewhere.

Use the separate advisory-linked result for those findings. Keep its lane,
scan scope, ecosystem, and denominator visible. A configured language worker
shows availability. Claims about detection accuracy need measured evidence
for that lane and ecosystem.

For a control that repeatedly finishes only after the bounded timeout retry,
pass `--control-timeout 15` to the OpenGrep `controls` or `evaluate` command.
Both control arms use that budget from their first scan. Advisory scans keep
their configured budget, and the receipt records the control timeout.

## Paired recall and precision results

Read across each row. Recall credits a case when a confirmed location falls
inside a reference fix hunk. Model-labelled recall also requires the reviewers
to accept the location. Precision counts individual lines. On Q15, two model
labellers and an adjudicator assessed the lines. The registered human audit
remains at **0/60** and Q16 remains **unscored**.

| Cohort and scoring policy | Detector and ruleset | Recall (registered cases) | Precision (emitted or confirmed lines) |
| --- | --- | --- | --- |
| Exposed development, strict fix-hunk, combined | Candidate `37bcd299`, OpenGrep 2.1.0 plus verified CodeQL evidence, rules SHA-256 `4deb62605ff70fc38d6a91c80983606f8929e3fb83ba7fdb0c31bb03414d40fe` | 137/161 (85.1%), denominator includes two unscored cases | Combined precision unmeasured |
| Exposed development, strict pattern fix-hunk | Candidate `a9a3d1d4`, OpenGrep 2.1.0, rules SHA-256 `ac237cd4252b78c82648f841686e7fd862ab98a34fff62d036ae22fa8097b2aa` | 130/161 (80.7%), denominator includes two unscored cases | 58 TP and 37 FP carried exact labels, 270/365 alerts pending independent labels. Overall precision unresolved |
| Held-out Q13 + Q14, 2024 Q1 and 2023 Q4, reject-only | Verifier/falsifier v2 at `95e51a06` and `59c82142` | Confirmed 25/60 (41.7%) | Model-labelled 72/77 (93.5%) |
| Held-out Q15, 2023 Q2/Q3, shared Hunter, reject-only | Verifier/falsifier v2 at `40911fce` | Confirmed and model-labelled 24/60 (40.0%) | Model-labelled 124/124 (100%) |
| Held-out Q15, 2023 Q2/Q3, shared Hunter, reject-only | Verifier/falsifier v4 at `40911fce`, confirm prompt `543117ea` | Confirmed 33/60 (55.0%), model-labelled 31/60 (51.7%) | Model-labelled 172/180 (95.6%), 7 FP, 1 unclear |

Check the [combined development readback](evidence/recall-exposed-137-20261204.json), [paired pattern evaluation](evidence/recall-exposed-paired-20261204.json), [pattern precision review status](evidence/recall-exposed-precision-review-status-20261204.json), [Q13 result](evidence/heldout-recall-result-q13-2024q1.json), [Q14 result](evidence/heldout-recall-result-q14-2023q4.json), [Q15 registration](evidence/fresh-test-plan-q15-2023q23.json), [Q15 result](evidence/heldout-recall-result-q15-2023q23.json).

The Q13 and Q14 totals pool 10/30 and 15/30 confirmed cases, with 35/39
and 37/38 model-labelled lines. Q15 compares two detector versions on the
same 60 cases. The exposed replay uses different inputs, detectors and
scoring rules. Its gap from Q15 cannot isolate the effect of tuning.
None of these figures measures false positives on a clean workspace.

## Registered retention baseline

The OpenGrep retention check pins the advisory identities and source hashes
from the development replay at `dc0f75a2`. The latest development totals,
Claude's precision reviews, and the frozen benchmark history are in the
[recall and precision evidence](RECALL_PRECISION.md).

[Protected hit set and input hashes](evidence/recall-protected-exposed-161-63.json) ·
[GitHub retention check](https://github.com/zrk222/code-factory/actions/runs/45925314417/job/140265186499)

## Parser coverage

Score only the original pinned source bytes. Equal length and stable character
positions do not preserve program behavior. Keep parser failures visible in the
coverage evidence and evaluate a parser upgrade against the same source, rules,
and scan settings.

OpenGrep 2.1.0 scanned the original Hugo KaTeX bundle without errors or skips.
OpenGrep 2.0.0 reported five partial-parse locations on those same bytes. This
[parser canary](evidence/controls/hugo-61e3122e-opengrep-2.1.0.json) covers one
file. Engine adoption requires paired development and control qualification.

## Signer and execution evidence

The precision scorer accepts an optional provenance bundle for a frozen
single-arm sample. The bundle holds one execution envelope and two label
envelopes. Supply a trust root and its SHA-256 from an independently approved
source.

```powershell
python scripts/verify_precision_gain.py sample.json --out receipt.json --summary `
  --provenance statements.json --trust-root trust.json --trust-root-sha256 $approvedPin
```

The bundle uses schema `factory.benchmark-provenance.v1` with an
`execution` envelope and two ordered `reviewers` envelopes. Use the
existing Code Factory DSSE format with payload type
`application/vnd.factory.benchmark-evidence-statement.v1+json`. The execution
statement for a precision sample binds the selected observation bytes.

```json
{
  "schema": "factory.benchmark-evidence-statement.v1",
  "purpose": "precision-execution",
  "subject_sha256": "<SHA-256 of the exact selection document bytes>"
}
```

The execution signer needs the `benchmark-execution` role. Each
`precision-labels` statement covers the exact bytes of one reviewer document
in contract order. Its signer needs `benchmark-review` and an identity matching
that document. All three signers need distinct identities and key material.

The verifier authenticates who made each claim and checks the attached bytes.
Execution honesty, reviewer independence, blindness, and the quality of a
review require evidence from the collection and review procedures. Model
reviewers can share biases even when their signatures authenticate separately.
Legacy scores report `UNATTESTED`. Signed scores keep review independence
`UNESTABLISHED` and confer no publication approval.

## Held-out benchmark methodology

For each refresh, assign a custodian and freeze the eligibility criteria,
language and domain strata, exclusions, cohort membership, runner versions,
budgets, metrics, and decision rules before scoring. Keep restricted source,
case membership, blind-ID mappings, and label-level evidence in
access-controlled storage. Record permitted uses, authorized access, and
transfers. Give the scoring team blind packets and keep the answer key under
separate custody. Retire exposed or tuned-on cohorts from future holdout claims.
Retain the dated registration and evidence hashes so authorized reviewers can
reconcile a public aggregate with the private record.

A public claim must cite the scored cohort revision and registration or receipt
digest. Report scope, observed numerator and registered denominator, misses,
failed or missing observations, exclusions, and uncertainty for each reported
metric. For precision, also give sample coverage and TP, FP, and unclear counts
and state how unclear outcomes enter the denominator. Publish negative and
inconclusive comparisons under the same reporting rules. An absent denominator
or incomplete reconciliation blocks a qualified result. Keep headline metrics
at aggregate level and apply disclosure review before releasing a breakdown.

Label model-reviewed results as such, including when reviewer signatures verify.
Human calibration requires a separately trusted reviewer role, an independently
approved trust-root digest, a bound complete response, and evidence that
reviewers were blinded and independent of development and model labels. Record
the human calibration sample and denominator separately from the primary
benchmark. Independent audit requires evidence of the auditor's remit, access
and findings. Signatures establish attribution within the approved trust root.
Qualify each claim only to the extent supported by its own evidence.

## Advisory-linked results

Package saved OpenGrep outputs before review. Run the collector against a local
plan containing paths relative to the plan directory.

```sh
python scripts/verify_precision_gain.py prepare-linked-captures capture-plan.json
```

Use schema `factory.advisory-capture-plan.v1` with `record`, `opengrep`, and
`ruleset` paths, plus `registered_scopes` and `rows` as described below. A
complete pattern row supplies `source_root`, `native_report`, and `sarif` paths.
For the native report and SARIF, pass the scanner's `{path, sha256}` reference
when available so preparation verifies the fingerprints recorded during scanning.
For harness captures with work-directory-relative paths, place the plan in that
work directory or make each path relative to the plan.
To collect a saved `score` or `evaluate` result, place it in the same work
directory and set `score_result` to its `{path, sha256}` reference in the plan.
For complete pattern rows, supply the advisory ID, source revision, and
`changed_files` scope. The collector takes the candidate's saved old-side path
and report references, verifies the scan diagnostics and source packets, and
binds the exact score receipt in the prepared observations.
The scan must record the SHA-256 of its OpenGrep executable. Regenerate saved
receipts that lack this fingerprint.
Saved score receipts have a 32 MB byte budget.
Declare CodeQL scopes that still await capture and use `unknown` for any row
without a complete observation. The collector reads local files, verifies the
candidate pins and source snapshot, and writes a content-addressed observations
file beside the plan. Its SHA-256 is the execution statement subject. Reviewers
use that same hash for their labels. Preparation leaves the capture unattested.

Run the advisory scorer with the legacy record and a separate signed capture.
The strict summary stays keyed to the existing fix hunks.

```powershell
python scripts/verify_precision_gain.py advisory-recall recall.json `
  --linked-observations captures.json --link-review reviewer-one.json `
  --link-review reviewer-two.json --provenance statements.json `
  --trust-root trust.json --trust-root-sha256 $approvedPin
```

- The capture document uses schema `factory.advisory-link-observations.v1`.
  Include `record_sha256` for the exact legacy document and
  `candidate_sha256` for the canonical JSON of its candidate object. Declare
  `registered_scopes` as the list of lane and scope pairs. Each pair contains
  `lane` (`pattern` or `codeql`) and `scope` (`changed_files` or `repository`).
  Keep unexecuted pairs in that declaration.
- Include `rows` keyed by `ghsa`, `lane`, `scope`, and `source_revision`.
  Use a registered pre-fix commit and a `state` of `complete` or `unknown`.
  A complete row has a local `source_root` relative to the capture document.
  Set `source_tree_sha256` to the SHA-256 of the canonical JSON object mapping
  each repository-relative file path to its SHA-256. The verifier enumerates
  the snapshot, hashes its files, and checks the legacy pre-fix file pins.
- Include the `capture` and `coverage` references as objects with `path` and
  `sha256`. The capture is a SARIF 2.1.0 report with successful invocations
  and repository-relative finding URIs. The coverage document uses schema
  `factory.advisory-engine-coverage.v1` and binds `source_revision`,
  `source_tree_sha256`, `sarif_sha256`, `engine_sha256`, and
  `configuration_sha256` to the same row and candidate. It reports
  `expected_paths`, `scanned_paths`, `skipped`, and `errors`. For complete
  observations, the expected and scanned path lists equal the local
  snapshot and both diagnostic lists are empty. For the pattern lane,
  `native_report` references the original engine JSON by `path` and `sha256`.
  Emit JSON and SARIF from the same invocation with scanned and skipped paths
  enabled. The verifier checks the original path inventory and diagnostics
  against the snapshot and the exact rule IDs, spans, and multiplicities against
  SARIF. The execution collector supplies these files from its scanner run. Its
  `advisory-execution` statement covers the exact capture document bytes.
- Each reviewer uses schema `factory.advisory-link-labels.v1` with
  `reviewer_id`, `observations_sha256`, and `labels` for every complete row.
  Use the same four row keys and a `verdict` of `linked`, `no_link`, or
  `unclear`. A linked verdict cites a unique emitted `finding` by
  `path`, `rule`, `line`, and any emitted `column`, `end_line`, and
  `end_column`. Each `advisory-link-labels` statement covers its exact
  reviewer document bytes.

Both authenticated reviewers must identify the same finding to credit a link.
The result counts links outside the hunk and outside changed files separately.
An unresolved review, a missing capture, and a reviewed no-link verdict remain
separate outcomes. A no-link verdict requires all registered revisions for that
case and scope. Each lane and scope reports the registered advisory families
and ecosystems. An advisory can appear in multiple families, while cases with
no mapped family appear under `unclassified`. The result retains all registered
advisories in each declared lane and scope, counts each linked advisory once in
the combined result, and
reports overlap between lanes. Legacy records report `NOT_MEASURED` for
advisory-linked recall.


## Blinded alert review

Run `python scripts/verify_precision_gain.py review --help` for the `packet`,
`judge`, `adjudicate`, `ledger`, and `check` commands. Keep the packet key
private until both reviewers have submitted their labels. Each label file
records its reviewer identity, the exact `packet_sha256`, and verdicts in
packet order. The judge file records the same `packet_sha256` and a position,
item, and verdict for each assigned disagreement. Use the original packet
bytes when hashing and reviewing the packet.

The confidence ledger reports rule-level results on the reviewed alert
population. Distinct reviewer IDs record the participants. They do not
establish independence of judgment.
