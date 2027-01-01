# Recall and precision evidence

## Local SWE-bench functional review

We selected 100 distinct base commits from the public
[Verified split](https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified/tree/c104f840cc67f8b6eec6f759ebc8b2693d585d4a)
and paired the first 40 with their reference repairs. The panel covers 11
repositories. A repaired control tests only the reported behavior.

Two same-family Codex reviews per snapshot saw the issue and selected Python
files. Each packet omitted the reference diff, counterpart and answer key.
The reviewers had separate assignments in a shared workspace. Isolation
was not enforced by filesystem permissions. A positive
requires both reviews to identify the reported problem. Exact localization
also requires a shared file and line deleted in the fix. Reviewers could name
up to three lines. The 10-case pilot is included once. We corrected a list
of filenames to the single file containing the two cited lines in one record,
preserving the line numbers, verdict and reason.

| Local observation | Originals | Reference repairs |
| --- | ---: | ---: |
| Both reviewers reported the problem | 93/100 | 2/40 |
| Shared exact deleted line | 83/100 | Inapplicable |
| At least one unclear judgment | 5/100 | 1/40 |

All denominators include unclear cases. The raw flag rate on repairs was
5.0%, missing the strict below-5% target. Without a reproduction, neither flag
establishes a residual defect. The [context audit](../evals/results/v1.0.0/context_audit.json)
found Python files with additions but no deletions omitted from nine originals
and five controls. For Matplotlib 14623 the reviewer saw sorting in the locator
but missed the caller restoring direction. For pytest 5840 the reviewers
inferred an issue with Windows path casing without testing it. The Pylint
4551 control was unclear because a helper was missing.

Ruff emitted diagnostics on 34/40 matched originals and 35/40 repairs.
These are lint counts. The [lint receipt](../evals/results/v1.0.0/local_benchmark_receipt.json)
leaves confirmation and false-positive rates null. Project lint policies still apply.

To reproduce the [first functional receipt](../evals/results/v1.0.0/functional_receipt.json)
from the saved votes, run from the repository root with Python 3.11 or later.

```sh
d=evals/results/v1.0.0
python evals/score_benchmark.py --outcomes "$d/functional-join.jsonl" \
  --join-sha256 aac29f74ed3f17f8afc8562dd6a1a675222726156a729ac6dd1ea9b5013872ce \
  --reviews "$d/functional-A.jsonl" "$d/functional-B.jsonl" --out replay.json
```

This replays the scoring arithmetic. It cannot recreate the reviewers.
No target code ran. Public issue text and fix-selected files make this an
easier task than blind repository discovery. The models could have seen
these examples before. This gives no independent, Hunter v4, Q16, CVE,
mutation survival or release credit. The [independent receipt](../evals/results/v1.0.0/benchmark_receipt.json)
remains unscored.

### Check coordinates before a new blind review

The custodian runs `python evals/build_dataset.py --align private/inputs.jsonl
--input-sha256 DIGEST --out private/targets.json` **before** dispatch. Each row
contains only `case_id`, the unified diff in `patch`, and `sources` mapping paths
to SHA-256 digests. Store original files beside the manifest under their digest.
Keep all inputs and targets outside reviewer mounts. Record the output digest
in the protocol. This command prints counts only and refuses overwrites.

Check the complete original hunk at its declared position. If it differs, accept
only a unique full match elsewhere. Missing, ambiguous, overlapping or reordered
matches stop preparation. Report additions separately when no deleted Python
line can represent the fix. Keep the frozen score and report any retrospective
coordinate correction as a separate sensitivity check.

### Reproduce one functional claim locally

After review, use `factory counterexample reproduce private/plan.json
--plan-sha256 DIGEST --out private/result.json --json` in a trusted workspace.
Inspect the probe and both snapshots before approving the digest. Only use
reviewed, non-adversarial functional examples. A digest binds bytes, it cannot
identify who approved them. The default review command never runs a probe.

Store the following beside the plan.

- `original.py` and `repair.py` contain one source file before and after the fix.
- `probe.py` loads `subject.py` and prints the observation. Keep stdout under
  4 KiB. Both snapshots run twice in reverse order in fresh, network-disabled
  containers with a read-only source mount and a ten-second limit per run.
- `outcome.json` holds the paired BLOCK record including both location lists.
  `binding.json` binds the same packet to the original source digest and the
  reviewed snapshot's canonical path-to-digest map.

The plan names `case_id`, `scope` (`non-security-functional`), `reviewed_arm`
(`original` or `repair`) and `image` (a local Python image ID with the
`sha256:` prefix). Supply `original_sha256`, `repair_sha256`, `probe_sha256`,
`outcome_sha256`, `binding_sha256`, and the two distinct stdout digests
`failure_sha256` and `expected_sha256`, including the final newline.

Read `reviewed_claim` alongside `decision`. A repeatable failure followed by
the expected repair output earns `REPRODUCED` and exit 0. On a reviewed
repair this is evidence **against** the predicted failure. `PERSISTS` means
both versions failed. `OFF_TARGET` means the probe missed the agreed sites.
Other outcomes include `NOT_REPRODUCED`, `UNSTABLE`, `INCONCLUSIVE` and
`INCOMPLETE`. These return exit 2. Execution evidence is local to the probe.
It cannot award independent credit or change a benchmark score.

For reported-issue admission, prepare `reported-contract.json` independently of
the reviewed finding and retain its digest separately. Include the schema
`factory.reported-failure-contract.v1`, `issue_sha256` for `issue.txt`, verbatim
`trigger_excerpt` and `failure_excerpt` from the issue, a plain-text `predicate`
describing the original failure, and `probe_sha256`. The contract's typed
`expected` and `failure` values must be JSON `false` and `true` respectively.
The approved probe prints the original reported failure predicate as a JSON
boolean with a final newline; use those digests in the plan. Run the same
command with `--reported-contract-sha256 CONTRACT_DIGEST`. The digest is a
separate approval input, and does not establish reviewer independence by itself.
For admission, `outcome.json` needs two `reported_failure_witnesses`, one per
reviewer, with the contract digest in `contract_sha256`, the exact agreed `site`
as `[relative_file, line]`, and the typed boolean `reported_failure`. Both must
predict the reported failure and bind the same exact site in their location lists.

Only `reported_issue.admission == REPORTED_FAILURE_OBSERVED` on the reviewed
arm supports the reported failure. Exact shared review sites must execute.
`REPORTED_BEHAVIOR_SATISFIED` retains the review as `RESIDUAL_LEAD` when the
approved original predicate fails on the original and passes on the repair.
Unstable, off-target, or unreproduced baseline failures remain `UNCLEAR`, with
the review retained as `UNVERIFIED_LEAD`. Ordinary reproduction receipts without
the contract carry no reported-issue admission. These results do not revise a
previously frozen benchmark's labels or denominators.

### Sensitivity to missing context and stricter review

The [second receipt](../evals/results/v1.0.0/witness_receipt.json) keeps the
same 140 examples and expands source context from 117 to 129 Python files.
Reviewers had to name an input, expected behavior and predicted failure.
The field `actual` is the reviewer's prediction. No upstream test was run.
Both the prompt and context changed, so this comparison cannot isolate the
effect of either change. One invalid filename was corrected to the sole
file containing its original line number without changing the vote.

| Scope | Both flagged original | Shared deleted line | Both flagged repair | Unclear original / repair |
| --- | ---: | ---: | ---: | ---: |
| Full rerun | 81/100 | 72/100 | 0/40 | 16 / 2 |
| Excluding one exposed batch | 61/75 | 54/75 | 0/30 | 11 / 2 |

One reviewer reported a search that included other packets' source text.
No access to labels was reported. All 35 judgments in that batch carry
`possible_cross_packet_read`. The second row excludes those cases from
both reviewer sets. The full rerun remains primary for this comparison.
Neither run meets both strict targets. Zero joint flags in 40 controls
does not establish a population false-positive rate below 5%.

Replay the stricter review from the saved votes.

```sh
d=evals/results/v1.0.0
python evals/paired_review.py --key "$d/witness-join.jsonl" \
  --key-sha256 e961e0b331affde4ca1bf5dc4d5e5f19dc78186740f5630423ff84d5b4e46ffd \
  --reviews "$d/witness-A.jsonl" "$d/witness-B.jsonl" --out replay-expanded.json
```

For a new evaluation, keep the join key with the custodian. Deliver one
packet at a time to an isolated reviewer with no sibling directory access.
Require a reproduced failing input before treating a prediction as a defect
that can block delivery.

### Compare changes against the original 83 hits

Use the frozen functional receipt as the reference for all development
comparisons. The scorer checks the receipt digest and both vote files,
replays the original arithmetic, then joins randomized packets by case
identity and checks issue hashes. It reports expanded source sets separately.
The original result is 83 shared exact lines and two flagged repairs.
Changing the review rubric or supplying more context changes the experiment.

The comparison reports retained, lost and added hits. Any lost hit means
`REGRESSION`, even when the total increases. The local target also requires
88 or more exact hits and at most one flagged repair. The comparison records
`required_hits` and `hits_short`. A zero shortfall alone cannot qualify a run.
These checks describe
the exposed panel. They grant no independent benchmark or release credit.
The `functional-v4` and `functional-refine` replay commands save the receipt
and exit 1 on a regression, an incomplete score or any missed target. Exit 0
on a scored replay means only that the local comparison met its thresholds.

### Test a challenger before spending a blind review

Start with the original pair. The offline replay verifies the saved receipt
and both vote tables, then fills unused locations from the witness pair.

```sh
python evals/run_detector_outcomes.py --lane baseline-first --out baseline-replay.json
```

The replay retains 83 original hits and adds two, with one flagged repair
and five unclear originals and one unclear repair. Fourteen packets had
expanded sources. This is development evidence with the witness review's
cross-packet exposure caveat. It cannot start a blind run. Supplying the
pinned refinement key and two historical refinement tables makes the
additional comparison explicitly guided.

### Conditional development replay

The two archived review rounds found 85 of 100 original defects on the
exact reference line. A third pair reviewed 28 cases selected by prior
agreement and remaining location space. It retained all 85 hits and added
four, for **89/100**. The combined decision flagged **1/40** repaired
controls. One original and one repair remained unclear. All 140 cases
were accounted for.

An operator with the original frozen predictions can verify the result locally.

```sh
python -m evals.run_detector_outcomes --lane baseline-first --conditional-replay /path/to/prediction-freeze.json --out conditional-replay.json
```

The replay checks the pinned capture, the routing decisions and each
witness. It rejects guided inputs and any missing or extra review pair.
The private capture is excluded from the distribution. Reviewers may
have seen other packets. This exposed development result cannot authorize
a blind run or establish independent recall or false-positive rates.


## Qualify conditional review on fresh responses

Use this path to test whether new reviewers can reproduce the conditional
strategy on the exposed development panel. The original 83 hits are a
retention check after prediction. No historical vote enters the new decision.

The trusted coordinator calls
`collect_conditional(join, pin, adapter, journal, review, cap=840)` from
`evals.run_detector_outcomes`. It requires a fresh randomized assignment and
a verified packet inventory. Reserve up to 840 individual requests before
starting. Two pairs review all 140 packets. A third pair reviews only the
routed packets, so the total is 560 plus two requests per routed packet.
A numerical cap cannot guarantee provider capacity.

The callback `review(phase, arm, token, prompt)` runs one isolated request.
Deliver only the prompt bytes, issue and numbered source to the model.
Return the packet token, unique `request_id` and `session_id`, model,
`prompt_sha256` and original `response` object. The adapter must enforce
isolation, prevent repeat claims and disable internal retries. It must
record provider usage separately. The coordinator writes an attempt before
calling the adapter. Any failure leaves an incomplete journal. Preserve it.

The collector and scorer share `_needs_followup`. The third pair reviews
a case only when fewer than three exact locations were retained, the verdict
is not ABSENT, and either the verdict is UNCLEAR or the first two pairs lack
the same agreed top location. A unanimous ABSENT pair vetoes promotion.
A follow-up can add only exact locations shared by both reviewers.

Freeze the SHA-256 returned by the collector separately before scoring.
It covers the ordered canonical JSON lines, including the profile, prompt
digests, inventory, join, request order, raw responses and completion record.
The scorer rechecks all bindings and derives the route again.

```sh
python -m evals.run_detector_outcomes --lane qualify-conditional \
  --key run/join.jsonl --key-sha256 "$JOIN_SHA256" --adapter adapter.py \
  --journal run/events.jsonl --capture-sha256 "$CAPTURE_SHA256" --out score.json
```

Registration requires at least 88/100 exact hits retaining all 83 original
hits. At most one of the 40 controls may receive any PRESENT vote across
all rounds. Count distinct cases with any UNCLEAR vote or final abstention,
up to five originals and one control. The report separates these conservative
counts from the combined verdict. A successful exit permits consideration
for registration only. This command cannot launch an adapter, sign a protocol
or issue a held-out score. A two-review authorization cannot cover this design.

## Qualify a single pair separately

For a new candidate, generate fresh packet IDs and use the issue and source
only. Keep prior votes, navigation hints, fixes and the join key away from
the reviewers. Each of two reviewers must return a complete table with a
stable reviewer and model, `guided: false`, the packet, verdict, locations,
reason, issue and source hashes, `prompt_sha256`, and `rubric_sha256` from
`qualification_profile(adapter)`. Every PRESENT vote needs a concrete
`input` and distinct `actual` and `expected` results.

The reviewer prompt must contain these instructions word for word. Line
wrapping may differ. The text is `WITNESS_FORMAT` in
`evals/run_detector_outcomes.py`, and a prompt without it stops qualification.

```text
For every PRESENT verdict, give input, actual and expected.
Leave all three fields out of ABSENT and UNCLEAR verdicts.
Prefer one call or plain assignment with literal values as the input, such as
fn(x=0) or args={'limit': 0}. A call to a name or attribute without arguments,
such as fn(), is accepted. Any other single statement needs at least one
literal number, string, True, False or None. Write Field(size=1), not
Field(size=Size). Empty containers do not count, as in fn([]).
Never use ... as a value.
Write a command as quoted arguments, such as main(['--all']), not tool all.
Write a path as a whole string, such as load('C:/a/b.py'), not /a/b.py.
Never put a space before a drive letter, as in run('cd C:/a; ls').
Only when one statement is not enough, use a fixture such as a=1; run(a).
A fixture has two to six statements, separated by semicolons or new lines,
without imports. It has at most 20 values, counting every literal, container
and variable use. Every step before the last assigns one new plain name,
without annotations. Write b=put(a, 'k'), not put(a, 'k') on its own.
Use every variable. Give each setup call an argument. End with one plain call
on its own, without a comparison, assignment or wrapping call.
Fixture calls use plain names without dots. Write norm(q), not Quat.norm(q).
Write array([1]), not np.array([1]). Write get(c, 'a') instead of c.get('a').
Do not call a variable. Write call(f, 2), not f(2). Do not call eval, exec,
open, compile, input, system or __import__ in a fixture.
Fixture arguments and assigned values are numbers, plain strings, True, False,
None, your variables, or lists, tuples and dicts of these. An assigned value
may also be one call. Nested calls, sets, operators, indexing, attributes,
class names and * or ** unpacking are rejected. Give a nested value its own
step. Write h=Half(2); e=Eq(1, h); run(e), not e=Eq(1, Half(2)); run(e).
A single statement has none of these fixture limits, so np.sum(np.array([1]))
is accepted on its own.
Keep the input within 2,048 characters and put explanations in the reason.
Use only printable characters and new lines between steps. Inside strings,
write escapes such as \t, \n or \xa0, never the character itself.
Outside quotes, never use the words todo, tbd, placeholder, hypothetical or
assuming, even as real names. Never use a string that is only 'placeholder' or
a stand-in such as '<value>', '<name>' or '<string>', even as real data.
The actual and expected results must differ. Quote both results when they
differ only in case or whitespace. Use a quote mark that the result does not
contain, such as "Symbol('X')".
Each location contains only file and line.
```

Quoted arguments are data, so markup and version ranges such as
`escape('<b>')` are accepted. Quoting also applies to string results inside
lists and dictionaries.
The validator checks structure only.
An invalid vote stops qualification. Keep the raw response intact.

Keep the following files beside the private join key.

- `packets/<packet>/` contains only `issue.txt` and the pinned source files
  suffixed with `.txt`. A navigation map or extra file invalidates the run.
- `prompt.txt` holds the exact prompt. The trusted adapter pins the model,
  prompt and settings in its source.
- `raw-A.jsonl` and `raw-B.jsonl` record each provider's `request_id`,
  `packet`, `model`, `prompt_sha256` and unaltered `response` object with
  verdict, reason, locations and any witness. Request IDs must be unique.

The collecting operator pins the canonical capture digest with
`_capture_pin` over the join, review profile, packet inventory, prompt,
vote files and raw replies. Supply that pin separately from the candidate.
Run the preflight with a new output path.

```sh
python evals/run_detector_outcomes.py --lane qualify-blind --adapter private/adapter.py \
  --capture-sha256 "$CAPTURE_SHA256" \
  --key private/join.jsonl --key-sha256 "$JOIN_SHA256" \
  --reviews fresh-A.jsonl fresh-B.jsonl --out qualification.json
```

The candidate must independently retain **every one of the 83** case IDs
and reach at least **88/100** shared exact lines with at most **1/40**
repairs flagged by either reviewer. At most five originals and one repair may have an unclear
vote. Even one lost hit stops the launch. Totals alone cannot qualify.
Two tables are rejected as copies when their reasons share most of their
words on more than a third of the packets. Word order and added sentences do
not matter, and a few identical reasons are allowed. Heavier rewording is not detected.
Independence has to come from how the votes are collected.

Preflight alone runs no adapter. For an authorized draw, repeat with a
new output path and `--launch-sha256` set to the separately reviewed
Python adapter's digest. Only the custodian runs this step. Pass
`--alignment-receipt /private/targets.json` and the separately pinned
`--alignment-sha256` for that file. The launcher recomputes the receipt
from its sibling `inputs.jsonl` and original source blobs before dispatch.
No targets or patches enter the request.

The launcher reserves the capture and every original file with a scored
deletion once under `~/.factory/blind-launches/`, shared by worktrees for
that user. Patch edits, row order, new task IDs and smaller or larger panels
do not authorize a second attempt. Any panel that shares one of those file
versions is refused, even for a different task. The ledger keeps source
digests without deleted lines.
The request records the reviewers, models, prompt digest, panel identity
and alignment digest. The supervisor streams the verified adapter bytes
through standard input to an isolated Python process. It writes only
`request.json` to the temporary directory. The adapter must be self-contained
and read the request from that directory.
The adapter receives `--run-frozen <request_sha256>`. It must check the
digest of `request.json`, the authorized panel binding and prior submission
state across hosts before enqueueing work. It must verify that its model
and prompt agree with the request. It must acknowledge with a JSON object
containing `status` equal to `ACCEPTED` and the same `request_sha256`.
Only this handoff has a 30-second default deadline (`--budget`, 1–60).
A timeout preserves the attempt. An unexpected error or Ctrl+C is recorded
as `INTERRUPTED`, which means the submission is unknown. Treat an attempt
with no `result.json` the same way. An `ACCEPTED` launch with
`cleanup_confirmed: false` was submitted but may have left a local process
or temporary files. Reconcile it with the queue before any
retry. Only the scored receipt can establish study results.

Never launch the adapter directly. Python isolated mode does not sandbox a script. Verify the
adapter and custody requirements separately. Hashes bind local files and
cannot establish reviewer independence or prove what a reviewer saw.

For the causal localization experiment, use the expanded key and two fresh
review tables. Each row has the functional verdict, reason and ranked
locations, plus the packet, reviewer ID, issue, source and rubric digests.

```sh
python evals/run_detector_outcomes.py --lane functional-refine \
  --key private/join.jsonl --key-sha256 "$JOIN_SHA256" \
  --reviews fresh-A.jsonl fresh-B.jsonl --out local/refinement.json
```

The two fresh reviewers see the issue, expanded source and navigation
excerpts informed by earlier coordinates. The scorer keeps the first
pair's shared locations. It fills unused slots with locations both new
reviewers select, ranked by summed position then path and line. The cap
stays at three. Opposing unanimous verdicts remain unclear and are
counted as conflicts. Each pair's results remain available separately.
These are localization leads. They cannot be converted into blocking
counterexamples without the required evidence.

### Review a reported functional bug in your own Python project

Save the expected behavior in `issue.txt`. Supply the relevant source and
optional locations from your own investigation. Run from the workspace root.

```sh
factory counterexample review issue.txt price.py --anchor price.py:12 --json
factory counterexample review issue.txt price.py --anchor price.py:12 --reviews a.json b.json --json
```

The first command ranks up to six sites and returns a rubric and packet
digest. Give each reviewer the same issue, source, sites and rubric, keeping
their answers separate. Each saves one object with this structure.

```json
{"reviewer":"alice","packet_sha256":"<digest from the first command>","judgment":{"verdict":"PASS","findings":[]}}
```

Use different reviewer IDs. Repeat the file and anchor arguments exactly.
Changes to the issue, source, review engine or anchors invalidate prior votes.
The command reads up to twelve Python files totaling 4 MiB. It makes no
model calls and runs no project code. The receipt shows locations and vote
status, omitting source and reviewer prose. Only a matching pair with
supported traces can produce an advisory `BLOCK`. Check the predictions
against the actual behavior before acting. Exit 0 means packet prepared
or both reviewers passed. Exit 1 means review needed. Exit 2 means invalid
input. The command uses no benchmark history.

When a helper or base class defines the behavior, add `--import-context` to
both commands. For example, start with
`factory counterexample review issue.txt shop/price.py --import-context --json`.
Give each reviewer the same primary sources and the files listed in
`context_sha256`. Check those file hashes before review. Changing a selected
dependency invalidates the votes. A reviewer may quote a helper in a trace.
Only primary files can receive findings, anchors or follow-up locations.

This option checks up to 32 directly referenced module names inside the
same Python package, preferring base classes. It reads up to five complete
source files totaling 160,000 bytes and never imports them. Nested
dependencies, external packages and tests are outside this search. An
empty list of hashes means no supporting file was selected. Use
`UNCLEAR` if the missing contract prevents a judgment.

For an experimental local review, add `--single-witness` to both commands.
Two reviewers must still identify a failure in the same file within eight
lines. One of those two locations must have a concrete example. A nearby
match never earns exact-line credit. With no example, the pair stays at
`WARN`. The default still requires two supported traces.

The example needs `input` and `actual_vs_expected`. For instance, a command
like `tool example.py -v` or a fixture path like `C:\pkg\MyApp\config.py`
can describe the input. Write the contrast as `actual: exits 2; expected: exits 0`.
Code Factory treats both fields as text. It never runs the supplied command
or opens the example path. This advisory mode has no release authority.

If `second_look_recommended` is true, ask two different reviewers to check
the same packet without sharing the first answers. Repeat the second command
with `--second-look c.json d.json` appended. Code Factory keeps the first
decision unless both new reviewers supply supported examples at the exact
same location. It never pairs votes from different rounds. A two-reviewer
pass or an exact match in the first round ends the review. The receipt
reports both rounds' status, four file hashes and the selected pair.

### Paired counterexamples on the public panel

Use `functional-v4` for the reported functional issue only. Prepare all 140
packets with the pinned SWE-bench Verified parquet. Keep the printed join
digest and the private key file outside the reviewer directories.

```sh
python evals/run_detector_outcomes.py --lane functional-v4 \
  --dataset verified.parquet --packets packets --out private/join.jsonl
python evals/run_detector_outcomes.py --lane functional-v4 \
  --packets packets --key private/join.jsonl --key-sha256 "$JOIN_SHA256" \
  --reviews A.jsonl B.jsonl --out local/benchmark_receipt.json
```

Give each reviewer only the issue, source text and `rubric.txt`. Keep originals
and their repairs in separate reviewer sessions. The custodian records one
JSON line per vote with `packet`, `source_sha256` from the key, the SHA-256 of
the supplied rubric as `rubric_sha256`, a distinct `reviewer` and the returned
`judgment` object. The judgment contains `verdict` and `findings`. Freeze both
tables before scoring. Legacy votes lack the required traces.

Both reviewers must predict a concrete failure in the same file within three
lines. Only identical responsible lines in the reference deletion count toward
exact localization. Each location can match once. An unverified caller
contract stays unclear. Missing or malformed rows withhold rates. The receipt
counts every unclear case in its original denominator. Local predictions on
this exposed panel cannot establish independent recall or a production
false-positive rate. The scorer checks locations and format. Reproducing the
failure and authenticating reviewer independence are separate checks.

For a development comparison, add `--context-map` to **both** commands.
Use a new output directory. The map shows up to six short source excerpts
using issue identifiers and coordinates from the frozen witness reviews.
It omits prior review text and verdicts. Those coordinates still come from
the exposed panel, including the batch with possible cross-packet reads.
Use the full source to verify a claim. A line appearing on the map earns
no credit. Each review row must also include `map_sha256` for its delivered
`map.txt`. Scoring rebuilds every map from the pinned inputs and rejects any
mismatch. This mode cannot establish held-out performance.

To replay the second look, use the same join file and source packets. Pass
the original plain tables with `--reviews A.jsonl B.jsonl`, then append
`--context-map --second-look mapped-A.jsonl mapped-B.jsonl`. Only the second
pair consumes the map. Missing requested votes or invalid judgments withhold
the score. The receipt marks this retrospective comparison as `post_hoc`.
The count of second looks describes routing on replay. All four sets of
judgments were collected in full for development.

## Q9 hosted static results · 2026-12-11

[Run 48727934050](https://github.com/zrk222/code-factory/actions/runs/48727934050) reproduced the frozen static lanes and prepared blinded packets at source commit a68440f5. Gemini Neon prepared Q9. Codex and Claude performed testing per maintainer attribution. Codex dispatched the hosted run.

Strict fix-hunk recall uses all registered cases. Intervals are Wilson 95%.

| Cohort | Scored / registered | Baseline | Sink coverage | Static union |
| --- | --- | --- | --- | --- |
| Q9 | 95/102 | 10/102 (9.8%, 5.4–17.1%) | 57/102 (55.9%, 46.2–65.1%) | 57/102 (55.9%, 46.2–65.1%) |
| Q9 repository-disjoint | 50/53 | 5/53 (9.4%, 4.1–20.3%) | 28/53 (52.8%, 39.7–65.6%) | 28/53 (52.8%, 39.7–65.6%) |
| Post-cutoff | 27/29 | 3/29 (10.3%, 3.6–26.4%) | 15/29 (51.7%, 34.4–68.6%) | 17/29 (58.6%, 40.7–74.5%) |

The sink lane emitted 2,718 changed-file alerts in Q9 and 767 in the post-cutoff cohort. Both cohorts had zero unreadable reports. [The result receipt](evidence/heldout-recall-results-20261211-q9-ci.json) includes deleted-line recall, score digests, and execution details.

The hosted run stops at static scoring and blinded packet preparation. The local model follow-up below has its own evidence and qualification limits.

A separate 40-case Q9 model subsample was prepared after registration, capped
at 300 items per lane. The Goldfish, Hunter v4 and Hunter v5 packet counts
were reduced from 890 to 294, 449 to 117 and 523 to 143, respectively. The
receipt binds the staged packet hashes. These are preparation counts. The
registered static results above retain their full cohort denominators.

### Full Q9 local model follow-up · 2026-12-12

The local December 11 run covered the full 102 registered Q9 cases. Union lead
recall reached **85/102 (83.3%, Wilson 95% CI 74.9–89.3%)**. Hunter consensus
fix-hunk recall was **24/102 (23.5%, 16.4–32.6%)**, below the 80% target.
After the caller pass, the Hunter single tier reached 38/102 (37.3%, 28.5–46.9%).

The Hunter review started with 995 lines and retained 200 after the caller pass
and 88 after consensus. The router added 12 confirmed lines, seven already in
the Hunter set. The combined precision review covered all **93 unique lines**,
or **0.91 per registered case**. These counts measure review workload at
different stages. Billed cost and time savings are unknown.

Model-adjudicated precision was **92/93 (98.9%, 94.2–99.8%)**. The point
estimate cleared 98%, while the lower bound fell below it. Both labellers
called 66 of 93 lines true positives. The adjudicator resolved 26 labels and
shared the Opus family with one labeller. The 60-label human audit remains at
zero and the precision target remains unverified.

The run used Claude Opus and Sonnet roles with unpinned model versions. The
router's first-stage model is undocumented, the identical-scope v4 control is
missing, and the precision seed was chosen after registration. The original
confirmation receipts omitted the caller verdict digest. The addendum records
the retained digest and preserves the original evidence boundary.
[Aggregate model addendum](evidence/heldout-recall-results-20261212-q9-model.json)

### Q9 offline aggregate · 2026-12-12

A derived [offline aggregate](evidence/q9-offline-aggregate-20261212.json)
recomputes every rate and Wilson 95% interval from the three committed
receipts, which it binds by digest. It ran no scans or models and is not part
of the registered result. Registered denominators stay primary. Scored-case
rates (95, 27 and 50) are recorded as a sensitivity view. Model-arm
scored-case rates are illustrative only, because the receipts do not show
that the model arms dropped the same cases.

### Q9 model rebuild · 2026-12-12 (development evidence)

A [rebuild of the model stages](evidence/q9-rebuild-20261212.json) reran the
Hunter, Goldfish, verifier, caller pass, router review and falsifier from the
hosted static artifact with current models. Union lead recall was 82/102
(published 85/102). Confirmed Hunter lines covered 40/102 advisories after the
caller pass (published 38/102). The falsifier ran on a smaller model and kept
fewer lines, so consensus recall was 9/102 (published 24/102). Precision is
not yet measured: the 70-line set is drawn with a seed fixed in advance, and
model and human labels are pending. The rebuild does not calibrate the
published result; its deviations are listed in the file.

The 40-case capped subsample feeds no registered metric. Hunter v5 answered
all 523 items. Sink coverage's 2,718 changed-file alerts became 93 unique
review lines, about 29 times fewer. Counting only lines that both labellers
called true positives gives a lower bound of 66/93 (71.0%, 61.1–79.2%). This
bound comes from the same labels and is not an independent precision estimate.
All 26 adjudicated labels were ruled true positives. Cost, the v4 control and
the human audit remain missing. The lead chance control is reported below.

### Retained Q9 evidence check · 2026-12-13

An [offline reconciliation](evidence/q9-independent-accounting-20261213.json)
matched 24 expected digests and reproduced 52 rate and interval calculations.
The 88 Hunter lines and 12 router lines share seven IDs, giving 93 unique
lines. The published adjudicator counted 92 as true positives. On those
same IDs, a retained alternate adjudication changed 11 to false positives
and two to unclear. Counting unclear as non-TP gives 79/93 (84.9%, Wilson
95% interval 76.3–90.8%). The alternate file has no registered digest.
This sensitivity check does not replace the original result.

Lead recall was 85/102. Dual-confirmed Hunter recall was 24/102.
The blind human audit remains at 0/60. The checks reproduce accounting
only and cannot validate real-world accuracy or qualify the model lane.

### Q9 lead chance control · 2026-12-13

A [chance control](evidence/q9-chance-control-20261213.json) reads the retained
Hunter evaluation, whose digest the model addendum registers. It counts the hits
expected if each lane's family-matching leads were placed at random over the
same files. No scans, model calls or source checkouts were needed.

| Lane | Hunk-rule hits | Expected by chance | Deleted-line hits | Expected by chance |
| --- | --- | --- | --- | --- |
| Baseline | 10/102 | 4.4 | 8/102 | 1.4 |
| Sink coverage | 57/102 | 36.7 | 42/102 | 11.7 |
| Hunter leads | 79/102 | 38.1 | 64/102 | 10.6 |
| Union leads | 85/102 | 55.9 | 70/102 | 19.6 |

Every lane beats chance (one-sided p below 0.001). Chance explains about
two-thirds of the union lead hits under the registered hunk rule. The
chance-corrected union rate, (hits − expected) / (102 − expected), is about 63%
(bootstrap 95% interval 49–77%) on the hunk rule and 61% (51–71%) on the
deleted-line rule. The Hunter reads only the files a fix changed, so these are
localization rates within those files, not repository or pull-request recall.
The random-placement null ignores code structure. Confirmed recall is not
chance-corrected.

### Reject-only falsifier · 2026-12-14 (in-sample development evidence)

On the registered Q11 and Q12b held-out tests, the falsifier left 23 verified lines
`UNCLEAR`, most often because it could not see the caller that supplies attacker
input. `confirm` now keeps such lines, marked `disputed`, and drops only falsifier
`FP` lines. Two blind labellers and an adjudicator labelled every disputed line of
the shipped v2 falsifier on Q10, Q11 and Q12b
([labels](evidence/falsifier-reject-only-labels-20261214.json)): 35 of 39 were
real (89.7%, Wilson 95% interval 76.4–95.9%), including all 10 in fix hunks.

| Shipped v2, Q11 + Q12b | Before | Reject-only |
| --- | --- | --- |
| Confirmed fix-hunk recall | 19/60 (31.7%) | 22/60 (36.7%) |
| Labelled precision | 55/57 (96.5%) | 74/80 (92.5%) |
| F1 | 0.477 | 0.525 |

Replaying the retained verdicts also lifts Q10 from 10/30 to 13/30 and the
rejected Q12b v3 arm from 9/30 to 15/30. The rule was chosen after these cohorts
were seen, so the gain is not held-out evidence until a fresh registered cohort
repeats it.

### Held-out Q13 test of the reject-only rule · 2026-12-13

Q13 was [registered](evidence/fresh-test-plan-q13-2024q1.json) before any model
call on 30 unseen 2024-Q1 cases. Models answered once; the same answers were
scored with the old rule (falsifier `UNCLEAR` drops a line) and the reject-only
rule ([result](evidence/heldout-recall-result-q13-2024q1.json)).

| Q13, held out | Old rule | Reject-only |
| --- | --- | --- |
| Confirmed fix-hunk recall | 9/30 (30.0%) | 10/30 (33.3%, 19.2–51.2%) |
| Labelled precision | 33/37 (89.2%) | 35/39 (89.7%, 76.4–95.9%) |
| F1 | 0.449 | 0.486 |

The registered decision is **INCONCLUSIVE**: the rule added one fix-hunk case
where keeping it needed two. Both lines it added were real, so the precision
guard passes. The decision does not change without two flagged cases: a verifier
named the CVE of an aiohttp case, and the pgx case's own source links its
advisory. One hunter answer cited a line outside its window and was re-asked
once, as registered.

Across the three held-out cohorts run with the old rule (Q11, Q12b and Q13, 90
cases), confirmed fix-hunk recall is **28/90 (31.1%, 22.5–41.3%)** and labelled
precision is **88/94 (93.6%, 86.8–97.0%)**. On Q13 the Hunter reached 21 of 30
fixes (13 expected by chance). Verification lost 11 of those 21 cases, so most
remaining misses happen after detection.

### Held-out Q14 paired test of verifier v3 · 2026-12-14

Q14 was [registered](evidence/fresh-test-plan-q14-2023q4.json) before any model
call on 30 unseen 2023-Q4 cases. One Hunter run fed both arms. The shipped v2
verifier and falsifier and the v3 prompts judged the same verify packets once
each, and both arms were scored with the shipped reject-only rule. Two blind
labellers and an adjudicator labelled the union of both arms' lines without
seeing which arm produced them ([result](evidence/heldout-recall-result-q14-2023q4.json)).

| Q14, held out | v2 (shipped) | v3 |
| --- | --- | --- |
| Confirmed fix-hunk recall | 15/30 (50.0%, 33.2–66.9%) | 14/30 (46.7%, 30.2–63.9%) |
| Labelled precision | 37/38 (97.4%, 86.5–99.5%) | 43/44 (97.7%, 88.2–99.6%) |
| F1 | 0.661 | 0.632 |

The registered decision is **REJECT**: v3 confirmed one case that v2 missed and
missed two that v2 confirmed, where adopting it needed a net gain of at least one.
Its extra lines were all real (8/8), so the precision guard passes. The
relative-recall target (+25%) is not met (−6.7%). The +4-case gain seen when
the Q12b answers were replayed was in-sample and did not repeat. v3 confirmed
fewer cases at verification (14 against 16); v2 lost one more at the falsifier.
v2 stays shipped.

No runner output named a cohort advisory, CVE, fix commit or repository, and no
answer was re-asked. The Hunter reached 25 of 30 fixes on this cohort (12 expected
by chance), more than on Q13, so the higher recall of both arms reflects an
easier cohort as well as the reject-only rule. With the shipped configuration
(v2 prompts, reject-only rule), the two held-out cohorts Q13 and Q14 give
confirmed fix-hunk recall of **25/60 (41.7%, 30.1–54.3%)** and labelled
precision of **72/77 (93.5%, 85.7–97.2%)**.

### Held-out Q15 test of verifier and falsifier v4 · 2026-12-14

Q15 was [registered](evidence/fresh-test-plan-q15-2023q23.json) as the final run,
before any model call, on 60 unseen 2023-Q2/Q3 cases. One Hunter pass fed both
arms under the reject-only rule: the shipped v2 verifier and falsifier, and the v4
candidate pinned at commit `543117ea`. Two blind labellers and an adjudicator
labelled every confirmed line without its arm or case
([result](evidence/heldout-recall-result-q15-2023q23.json)).

| Q15, held out | Shipped v2 | v4 |
| --- | --- | --- |
| Confirmed fix-hunk recall | 24/60 (40.0%, 28.6–52.6%) | 33/60 (55.0%, 42.5–66.9%) |
| Labelled fix-hunk recall | 24/60 (40.0%) | 31/60 (51.7%, 39.3–63.8%) |
| Labelled precision | 124/124 (100%, 97.0–100%) | 172/180 (95.6%, 91.5–97.7%) |
| Composite using confirmed case recall and labelled line precision | 0.571 | 0.698 |
| Composite using labelled case recall and labelled line precision | 0.571 | 0.671 |

Both composites are harmonic means across **different units**. Neither is
a conventional single-population F1 score. The intervals for line precision
treat lines as independent and do not account for clustering within cases.

The registered decision is **ADOPT_CLEAR**. v4 confirmed a fix-hunk line in 9
cases where v2 did not, and v2 in none where v4 did not (one-sided McNemar
p = 0.002). The 25% target is met on both registered measures: +37.5% confirmed
and +29.2% labelled recall. The precision guard passes: 50 of the 58 lines only v4
confirmed were real (86.2%, 75.1–92.8%), with 7 false and 1 unclear. Decision and
target hold without the one flagged case, whose CVE a verifier named. Against the
pooled shipped v2 comparator of 43/120 (35.8%), v4 is **IMPROVED**.

The Hunter reached 45 of 60 fixes (21 expected by chance). Verification lost 21 of
those cases with v2 and 12 with v4. One labeller answer was missing and was
re-asked once, as registered. v4 was written on earlier cohorts; Q15 is its only
held-out test, from a single run of one model family. Following the registered
decision, v4 is now the shipped verifier and falsifier.

### Q16 status at 0.53.1

**Unscored.** No blinded pairs were scored. Q15 results and synthetic checks do not count toward Q16. There is no new held-out recall or precision estimate.

### Q15 label sensitivity

The [16 December recount](https://github.com/zrk222/code-factory/pull/715#issuecomment-7766618277)
matched the 60 registered cases and all 26 artifact digests. In an exploratory
check, a case counted only if both initial model labellers independently marked
the **same** line in the fix as true. That left 24/60 cases for v2 and 30/60
for v4, with six gains and no losses. The final labels after adjudication
gave 24/60 and 31/60. This checks sensitivity to model disagreement on the
original run. Human calibration remains open.

### Reconcile the public Q15 counts

```sh
python scripts/verify_precision_gain.py study funnel docs/evidence/heldout-recall-result-q15-2023q23.json docs/evidence --receipt-sha256 6c085d778b4b177c44e15f593988f54df561ebf498580c07bf819e3890009fad
```

The observer checks the published receipt, registration and cohort hashes,
then reconciles the stage counts. It has no scoring authority. The baseline
reached 6 cases, the sink lane 25, and Hunter 45. Their union covered 51 of
60 at the lead stage. The two verification arms shared the Hunter pass.
Of its 45 cases, v4 lost 12 before confirmation and another two after
labelling. The nine additional confirmed cases are relative to v2 on the
same inputs. Neither the static lanes nor the observer can add confirmed
credit here.

The two arms retained 124 and 180 lines, with 122 in common, for 182
unique labels. Both labellers independently marked 149 of the 180 v4
lines TP before adjudication (82.8%). They used the same model family.
Aggregate consistency cannot verify individual labels or replace the
private replay or human calibration. Use a fresh checkout if Windows
converted the receipt's final newline. The digest above pins the Git bytes.

The public output compares labelled case recall and line precision with
a strict 80% threshold. It also reports the separate 95% precision goal.
A threshold result is descriptive. It cannot change a registered decision.

The private `study audit` output includes a read-only `observer` trace for
every registered case. Use the receipt hash and `case_ref` to compare
replays. Each reference is a deterministic pseudonym, so keep traces local.
A missing evaluation has null outcomes. An observed case with zero matching
lines has explicit zero counts. The trace binds both arms, second-pass
survivor counts and label support without copying file paths or source.
Unreconciled records stop the audit. Only the aggregate receipt can be
checked without the private evidence.

**Read evidence.** Historical runs without a recorded handoff report
`hunter_reads.status=UNVERIFIED`. The private audit accepts
`--read-evidence DISPATCH DISPATCH_SHA READS READS_SHA` with an independently
pinned result. It never generates acknowledgements. The custodian freezes
one opaque ticket per case bundle, independent of the final study outcomes.
Keep the mapping and all retrospective traces away from blind reviewers.

The dispatch uses `factory.blind-dispatch.v1`, role `hunter`, the ordered
case digest in `cohort_sha256`, the registered packet runner digest in
`runner_sha256`, and UTC epoch milliseconds `start_ms` and `deadline_ms`.
Each entry in `items` has a unique random 64-hex `id`, an `input_sha256`
and a private `case_ref` computed as SHA-256 of the compact UTF-8 JSON
array of the cohort digest and registered ID. The separate
`factory.blind-read-log.v1` binds `dispatch_sha256`, `runner_sha256` and
`output_sha256` for the saved Hunter findings. Its `items` return the
ticket `id`, `input_sha256` and `read_ms` in the half-open time window.
Missing, repeated, extra or late returns fail the check. A match verifies
record consistency only. Provider identity, comprehension and detection
accuracy require separate evidence.

### Would an additional reviewer help?

Q15 compared two verification policies on **one shared Hunter pass**. It cannot
estimate the benefit of independent Hunters. A different question is whether
a second or third set of saved predictions adds enough unique correct cases
to justify extra review and compute. Compare already blinded, labelled
outputs offline with this command.

```sh
python scripts/verify_precision_gain.py study overlap blind.json --packet-sha256 "$PIN"
```

Use a separately supplied digest. A minimal packet with opaque IDs looks like this.

```json
{
  "schema": "factory.blind-overlap.v1",
  "cases": ["c1", "c2"],
  "arms": [
    {"id": "A", "cases": ["c1", "c2"], "items": ["x"], "tokens": 20},
    {"id": "B", "cases": ["c1", "c2"], "items": ["x", "y"], "tokens": 30}
  ],
  "labels": [
    {"id": "x", "case": "c1", "hit": true, "label": "TP"},
    {"id": "y", "case": "c2", "hit": true, "label": "UNCLEAR"}
  ]
}
```

The first arm is the reference. Assign the same item ID to the same observation
in every arm before labelling. Include all registered cases, even empty ones.
Record total tokens including retries per arm. Each union counts shared items
once, sums reported tokens, and credits a case once only for a TP on a matching
line. The paired counts show gained, lost, retained and missed cases
relative to the first arm. The same-volume precision floor rounds the
permitted error count down to a whole number. FP and UNCLEAR count against precision. No predictions means precision
is undefined. Reported combinations are descriptive. They carry no scoring
authority, proof of independent labels, timing measurement or cost advantage.

**Proposed prospective test, not a registration.** Halving the two error rates
from 31/60 labelled cases and 172/180 true lines would require at least 46/60
cases and at most four non-TPs at 180 lines. With different volumes compare
rates. Freeze a single primary comparison, model revisions, scope, exclusions,
item mapping and equal total budgets before sampling. Count parallel overhead
and record total cost and p95 wall time. Use an independent pilot to size the
study for paired differences. Blind reviewers to arm and outcome. Resample
repositories as paired clusters, preserving all cases and labels. Require the
one-sided 95% upper bounds on both candidate/reference error ratios to clear
0.5, with no cost or latency regression. Treat missing labels, zero reference
errors or inadequate independent clusters as inconclusive. Keep exploratory
combinations separate from the primary test. An observer can reconcile coverage
and receipt gaps but cannot award credit.

### Q15 review order experiment · retrospective

A second review touched 155 items across 38 cases in v4. Of 180 lines retained
after falsification, 167 came from the first pass and 13 from the second.
The second pass added one distinct labelled fix case, taking the count from
30 to 31. Removing it would also lose 11 true lines under the study labels.

A replay with a fixed order gives each case one review before a second review
of any case. It uses only the existing packet order and case membership.
At 39 items the original order reached 9 cases and round-robin reached 38.
Counting retained first-pass lines plus survivors from those 39 items gives
30/60 versus 31/60 labelled cases and 161/167 versus 166/173 true lines.
All 155 items remain required. With the full queue, both orders give 31/60
and 172/180. This reuses existing answers. It establishes neither a gain in
final recall nor savings in tokens or time.

**How much did the order matter?** Only one additional case gained labelled
credit. Two of its four queued items supplied that credit. The table holds
all answers fixed and calculates the probability of reaching at least one
of those items. A uniform shuffle samples packets without replacement.
Balanced ordering randomizes the case order and the order within each case,
then takes one packet per active case per round.

| Second-pass reviews | Uniform shuffle | Balanced order |
| ---: | ---: | ---: |
| 39 | 44.1% | 51.4% |
| 78 | 75.5% | 98.2% |
| 117 | 94.1% | 100% |
| 155 | 100% | 100% |

These are exact order calculations rounded to one decimal place. They
describe this one case. The v2 comparison goes the other way at 42 reviews
(83.4% uniform, 77.6% balanced). Use the midpoint for a progress check
and finish every review. Compare policies prospectively before changing
the default. The audit reports expected labelled case counts, including
the first-pass survivors, alongside the two observed replay orders.

The stricter two-labeller check yields 149/180 lines and 30/60 cases.
Dropping the case flagged for identity leakage as a sensitivity check gives
31/59 cases and 171/178 lines under final labels. Neither is human calibration.

**Prospective validation.** Use `factory.recall-heldout-plan.v2` and freeze
`registered_roles` for both `v2` and `v4` before sampling. Each arm names
`hunter`, `verify`, `caller`, `falsify`, `labeller_a`, `labeller_b` and
`adjudicator`. Each role pins `provider`, `model`, `revision` (date or commit
digest) and `prompt_sha256`. The receipt's `observed_roles` must match.
For a date pin the model ID must end in that exact snapshot date, including
its separators. Matching aliases in both records still fail.
This checks recorded declarations. It cannot authenticate a model provider
or retroactively pin historical v1 studies.

**Launch Check regression.** Run `python -m factoryline.benchmark_lab --launch`
for the pinned public synthetic corpus. The receipt reports case counts, false
positive rate and Wilson intervals. Any unexpected rule or missing expected
rule fails the gate. The fixtures informed a configuration fix, so treat the
results as regression evidence only. They provide no Q16 or human credit.

**Human calibration.** Use `python scripts/verify_precision_gain.py study prepare-calibration "$PACKET_DIR" --seal-sha256 "$SEAL_SHA"`
to verify the signed blank queue and return the 60 opaque IDs. No score is
available at this stage. Only a custodian should link IDs to review context.
The point target and its confidence interval are reported separately.

Preserve the sealed blank queue and return a separate CSV
with all 60 original IDs. Each row needs TP, FP or UNCLEAR, a reason, reviewer
and UTC timestamp. A custodian verifies the mapping separately. Do not send the
mapping or prior verdicts to reviewers. Pin both trust digests outside the packet.

```sh
python scripts/verify_precision_gain.py study calibrate "$PACKET_DIR" "$CUSTODIAN" "$LABELS" "$ATTESTATIONS" "$TRUST" --seal-sha256 "$SEAL_SHA" --trust-sha256 "$TRUST_SHA"
```

`ATTESTATIONS` contains a `reviewers` array of DSSE envelopes signed by
trusted `human-calibration-reviewer` keys. Each payload has schema
`factory.human-calibration-attestation.v1`, purpose `independent-human-calibration`,
origin `human`, the signer's `reviewer` identity and `queue_sha256`,
`labels_sha256` and `custodian_sha256` over the exact files. The media type is
`application/vnd.factory.human-calibration-attestation.v1+json`. The seal key
cannot act as a reviewer. Precision uses all 60 rows. A signed review still
requires independent human work and does not guarantee any Wilson bound.

To reproduce with the archived run files, run these commands from the repo root.
The archive stays private. The order file contains packet IDs and digests only.
Verify the result digest against an independently retained copy. The audit checks
label consensus, adjudication coverage, paired wins and losses, the exact one-sided
test, the precision guards, missing rows and the decision with flagged cases removed.
It cannot establish reviewer independence, human correctness or pre-run chronology.

```sh
python scripts/verify_precision_gain.py study audit docs/evidence/heldout-recall-result-q15-2023q23.json docs/evidence "$WORK" --receipt-sha256 6c085d778b4b177c44e15f593988f54df561ebf498580c07bf819e3890009fad
python scripts/verify_precision_gain.py study order "$WORK/confirm-pass1-v4.json" "$WORK/caller-packets-v4.json" > order.json
```

Before any second-pass calls, record the SHA-256 of the saved order bytes in
the run record. Supply that previously saved digest when checking or resuming
the queue. Generating and checking the order require no labels or second-pass
answers. The check rejects changed inputs, missing reviews in the schedule,
unreadable records and reordered packets. It grants no execution authority.

```sh
python scripts/verify_precision_gain.py study check-order "$WORK/confirm-pass1-v4.json" "$WORK/caller-packets-v4.json" order.json --order-sha256 "$PINNED_ORDER_SHA256"
```

For a future study, save a role map before review and compare the run record
with `python scripts/verify_precision_gain.py study verify-roles registered.json observed.json`.
Both JSON maps use hunter, verify, caller, falsify, labeller_a, labeller_b and
adjudicator as keys. Each entry contains provider, model, revision (snapshot
date or 40/64-character lowercase hex digest) and prompt_sha256. This checks
the declarations only. Keep the provider records and original registration
hash independently. Never retroactively pin an earlier study.

### Reproducing Q9 and registering the next run

Both Q9 workflow jobs use the original [source commit](https://github.com/zrk222/code-factory/commit/a68440f5f53d7d58ff96132d3775fe2eef23937e).
Keep **verify only** selected to check the registration, all 24 candidate files
and both manifests without opening cohort sources. The historical workflow and
its outputs cannot establish a result for later Hunter changes.

For a new study, freeze the updated runner and both rulesets before opening the
cohort. Follow the [review handoff](../deploy/deep-adapters/hunter/README.md#review-handoff).
Record the provider, model and reviewer for each role. Distinct packet IDs
prevent accidental reuse of answers, but cannot establish reviewer independence.
Report missing cases and human labels explicitly. Withhold novelty and chance
comparisons for an incomplete evaluation until the retained inputs reconcile.

## Current exposed development replay

The exposed development replay at candidate `37bcd299` recovered **137/161 strict fix-hunk matches (85.1%)**, including
**136 distinct evidence sets**. OpenGrep contributed 130 and verified CodeQL
evidence contributed seven more. The replay gained seven cases over the pinned
130-hit baseline, with zero lost hits, zero timeouts and two unscored cases.
Both arms emitted 13 fixed-side residual alerts.

The observer linked all seven recoveries to earlier miss records. Comparing the
two fingerprinted scorer receipts took 161 ms median across eight local trials.
The observer leaves credit with the paired scorer. Both pinned OpenGrep versions
matched all 526 annotated findings. This replay measures a known development
cohort. Held-out Q15 used a different detector and cohort. Its v4 reject-only rule reached 33/60 cases with 172/180 model-labelled lines correct. Combined development precision remains unmeasured for this candidate (ruleset SHA-256 `4deb62605ff70fc38d6a91c80983606f8929e3fb83ba7fdb0c31bb03414d40fe`). See the [paired metrics](RECALL_EVIDENCE.md#paired-recall-and-precision-results) and [readback and fingerprints](evidence/recall-exposed-137-20261204.json).

A separate paired OpenGrep evaluation passed on the same exposed cohort. Strict
pattern matches rose from **123 to 130 of 161** against the rules from PR #520,
with seven gains, zero baseline losses, zero new coverage gaps or engine errors,
and 13 fixed-side residual alerts in each arm. The 18 registered repository
controls each completed on both arms and emitted 40 alerts per arm in aggregate.
Four additional pinned Python, C#, and Rust repositories completed both arms
with one alert per arm across 694 eligible files, with the alert span unchanged.
[Paired evaluation, source pins and receipt fingerprints](evidence/recall-exposed-paired-20261204.json).

The registered pattern retention gate also checks the 130 strict pattern
matches by advisory identity. It rejects new fixed-side alerts compared with the
13 alerts in the verified development replay. It compares advisory, rule, file,
line, and multiplicity so a removal cannot offset an addition elsewhere. The
[baseline](evidence/recall-exposed-regression-baseline.json) binds the exact local
score and both replay receipts. The hosted receipt confirms the hit identities,
the residual total, and all 161 case replays.

The pattern score records the configured rule IDs and their digest. Successful
scanner captures must report the same inventory. The paired observer then
recounts strict pattern hits from the verified case records and rejects any
count mismatch or lost strict pattern hit. File coverage and fix-hunk scoring
still depend on the language, captured source and registered scoring policy.

Use `node scripts/recall_observer.mjs SCORE SHA256 OUT --review-queue` to turn
the registered exposed paired score into a local review queue. Queue groups
rank routes and detector families first by cases with a bound candidate on a
deleted line, then by cases with any ready candidate, then by distinct
unresolved cases, and link each case to its verified observation. A case may belong to more than one group.
The observer canonicalizes each case once and verifies every stage digest.
Across 30 paired local trials on the same 161-case receipt, median observation
analysis took 42.5 ms, down from 55.0 ms, with byte-identical analysis output.

## 0.51.0 development results

A fresh December 2 OpenGrep run on the registered exposed cohort measured
**114/161 strict fix-hunk matches** (70.8%, Wilson 95% 63.4–77.3%), 45 misses,
two unscored cases and zero timeouts. The retention verifier replayed all
161 case scores and accepted all 63 protected matches. The local public
seeded Python regression matched six positive and two negative controls.
[Run scopes, counts and fingerprints](evidence/recall-precision-0510.json).

The paired scanner replay recorded **116/161 strict fix-hunk matches** on the
exposed development cohort. The pattern lane matched 114/161 with zero
timeouts. Two additional matches came from verified native evidence and
are outside the alert adjudication below. The observer added zero strict
hits on this replay. [Hosted pattern replay](https://github.com/zrk222/code-factory/actions/runs/46684512014/job/142774782798) ·
[Aggregate receipt and source digests](evidence/recall-precision-0510.json).

The fixes in these development cases were available during tuning. The
[previous frozen Sep–Oct run](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence/heldout-recall-results-20261125-sepoct-candidate-07ebe50.json)
measured 14/124 (11.3%) on its pinned ruleset, with 14 unknown outcomes.
The 0.52.0 candidate was measured once on a fresh held-out set (Q5): **31 of
329 registered advisories (9.4%, Wilson 95% 6.7–13.1%)** had a CWE-family
alert on the vulnerable lines; 300 cases were scored, 26 had no in-language
source change, 1 was unfetchable and 2 had incomplete coverage, all kept in the
denominator. Precision was not measured. [Q5 receipt](evidence/heldout-recall-results-20261205-q5.json) ·
[pre-registration](evidence/fresh-test-plan-q5.json)

### Sink-coverage lane (held-out Q6)

Most Q5 misses were silent: no rule covered the sink at all. A separate
high-recall lane, `semgrep-sink-coverage.yml` (73 LOW-confidence rules: AST
sinks fed by function parameters or request data, plus cross-language text
leads), produces review leads rather than findings. Lead triage ranks them by
AST tier, rule agreement, per-rule yield and file busyness, scopes them to a
diff, and explains silent families.

It was measured once on a fresh cohort of 132 advisories published
October–December 2025, frozen from metadata and pinned before any scan, with
OpenGrep 2.1.0 on MSI. 119 cases were scored; the 13 without eligible
old-side source stayed in the denominator.

| Strict fix-hunk recall (of 132) | Hits | Recall | Wilson 95% |
| --- | ---: | ---: | --- |
| Current detector | 19 | 14.4% | 9.4–21.4% |
| Sink-coverage lane | 56 | 42.4% | 34.3–51.0% |
| **Either** | **58** | **43.9%** | **35.8–52.5%** |
| Top 5 triaged leads per case, family focus | 50 | 37.9% | 30.1–46.4% |

The gain came mostly from XSS (1 → 16 of 51) and path traversal (3 → 19 of
29). The cost is review load: 4,508 alerts in changed files against 133, or
38 per scored case against 1.1. On the spent Q5
cases (development data) the union had reached 158 of 300 scored cases.
**Lead precision.** Two blind reviewers (Claude Opus and Sonnet, Fable
adjudicating 36 disagreements or unclear calls) labeled 200 lines sampled by a
registered hash order from the 462 top-5 triaged lines of the scored Q6 cases,
with no family focus. **28 were real weaknesses: 14.0% (Wilson 95% 9.9–19.5%).**
AST-sink lines reached 17.6% (23 of 131), text leads 7.2% (5 of 69). Of the 41
sampled lines that sat on a fix hunk, reviewers marked 17 true, so these labels
are conservative. [Precision result](evidence/lead-precision-results-q6.json) ·
[plan](evidence/lead-precision-plan-q6.json)

**Q7: the lead router on a second unseen set.** A two-pass verifier sits behind
triage. A fast model judges each of the top 15 lines per case blind from a short
snippet (the goldfish); a stronger model re-judges what survives with about 80
lines around the lead, per-rule track records and labelled examples (the
elephant); confirmed lines are read first and nothing is dropped. Sink coverage
v2 and the router were pinned in the [Q7 plan](evidence/fresh-test-plan-q7.json)
and run once:

| Q7, 119 advisories | Result | Wilson 95% |
|---|---|---|
| Union recall (baseline or sink coverage) | 50 (42.0%) | 33.5–51.0% |
| Baseline alone / sink coverage alone | 17 (14.3%) / 47 (39.5%) | |
| Router top-5 reach, no focus | 35 (29.4%) | 22.0–38.1% |
| Router top-1 reach (triage top-1) | 25 (18) | |
| Precision of the router's first 5 lines | 50 of 200 (25.0%) | 19.5–31.4% |
| Precision of confirmed lines (all 70 labelled) | 65 of 70 (92.9%) | 84.3–96.9% |

The router puts real lines first (top-1 reach 25 against 18 for triage alone)
and nearly doubles top-5 precision over Q6's 14%, but it does not raise top-5
reach. On the 72 advisories whose repository appears in no earlier evidence,
router top-1 reach is 15 of 72 and confirmed fix-hunk advisories 12 of 72.
The goldfish ruled out 10 lines that labellers judged real (6.6% of the sampled
goldfish-fp lines); they stay in the list, read last. Verifiers and labellers
are all Claude models (labels: Opus and Sonnet blind, Fable adjudicating 41
disagreements), so precision here is model-judged.
[Q7 receipt](evidence/heldout-recall-results-20261206-q7.json) ·
[Development record](evidence/lead-router-development-20261206.json)

**Q8: the lead hunter on a third unseen set.** A model (Claude Opus) reads each
changed old-side file blind and names up to 8 lines per file where a fix would
go; a second model (Claude Sonnet) confirms each line before it is reported.
Two targets were set before the scan: union recall of at least 80% and
precision of confirmed lines of at least 80%. Everything was pinned in the
[Q8 plan](evidence/fresh-test-plan-q8.json) and run once:

| Q8, 120 advisories | Fix-hunk rule | Chance at that density | Deleted-line rule |
|---|---|---|---|
| Baseline | 10 (8.3%) | 6.8 | 9 |
| Sink coverage | 50 (41.7%) | 37.3 | 42 |
| Hunter | 78 (65.0%) | 38.7 | 62 |
| **Union (target 80%)** | **81 (67.5%, 58.7–75.2%)** | 53.8 | 64 |

| Confirmed lines, all 310 model-labelled | Model-judged true positives | Wilson 95% |
|---|---|---|
| **All confirmed lines (target 80%)** | **277 (89.4%)** | 85.4–92.3% |
| Router-confirmed sink lines | 70 of 76 (92.1%) | 83.8–96.3% |
| Hunter lines the elephant confirmed | 239 of 268 (89.2%) | 84.9–92.4% |

The recall target was missed and the precision target met. Fifteen advisories
change no in-language file and three were not scorable, so no arm can reach
them: on the 102 scorable advisories the union reached 81 (79.4%). The hunter
carries the result and stays far above chance under the deleted-line rule;
sink coverage adds 3 advisories the hunter missed, and its hunk-rule hits are
mostly what randomly placed alerts at its density would score. On the 63
advisories from repositories seen in no earlier evidence, the union reached 41
(65.1%). The Q8 advisories predate the models' training cutoff, so the hunter
may partly recall public fixes; a cohort published after the cutoff is frozen
as the clean check. Labels are by models (Opus and Sonnet blind, Fable
adjudicating 110 disagreements and unclear cases), so precision is
model-judged. The confirmation pass checked 866 hunter lines and confirmed
268. At least one confirmed hunter line overlapped the fix hunk in 30 of 120
registered advisories. Human-labelled validation is pending. The three-case
post-cutoff check remains unopened.
[Hunter confirmation](evidence/q8-lead-hunter/hunter-confirmed.json)

The v4 hunter prompt was tuned on Q8. On Q7, hunter-only reach fell from
84 to 83 of 119 and combined reach stayed at 87 of 119. On Q8, the tuning
cohort, combined reach rose from 81 to 88 of 120.
[Hunter prompt comparison](evidence/hunter-v4-ab-20261206.json)

[Q8 receipt](evidence/heldout-recall-results-20261206-q8.json) ·
[Development record](evidence/lead-hunter-development-20261206.json)

[Q6 receipt](evidence/heldout-recall-results-20261206-q6.json) ·
[pre-registration](evidence/fresh-test-plan-q6.json) ·
[development record](evidence/sink-coverage-development-20261205.json)

## Native detection gap

An earlier local registered exposed-161 replay measured **125 combined strict
matches** (77.6%). OpenGrep matched 123 cases and verified CodeQL evidence added
two. Counting shared evidence once gives **124 distinct matches**. This is
development evidence from a candidate branch.
[Paired replay and observer fingerprints](evidence/recall-exposed-php-import-localization.json).

| CodeQL extraction | Combined strict match | No strict credit | Total |
| --- | ---: | ---: | ---: |
| Verified | 97 | 28 | 125 |
| Unverified | 28 | 8 | 36 |
| Total | 125 | 36 | 161 |

The observer routed 12 of the 28 extracted misses to detector review, seven
to source routing, and five to review of a bound finding or trace. The other
four require family, location, or fix-scope review. The follow-up verified 15
supplemental file revisions and 44 Git context files. The strict total stayed at
125. The pattern and CodeQL comparison was then rerun with an independently
verified hosted PHP pair. The PHP worker covered 247 old and 247 fixed files
with the configured deserialization detector. It returned no findings in
either revision, and all 161 strict verdicts remained unchanged.
[Hosted PHP replay](https://github.com/zrk222/code-factory/actions/runs/47022934442).

The [registered PHP capture plan](evidence/recall-exposed-php-interfile-plan.json)
pins 12 case pairs to the current worker. All 24 source snapshots were verified.
Three unresolved cases are now routed to paired capture by default. In local
diagnostic scans, two pairs returned zero alerts and reported a six-call depth
limit. A depth-eight diagnostic on the same files cleared both warnings
and returned zero alerts. Both sides of the largest pair exceeded the
120-second local deadline.
The paired scorer and registered worker verifier reject captures with engine
diagnostics that indicate incomplete analysis, even when source-file accounting
is complete.

A local SQL-only diagnostic cleared memory and time warnings on the largest
fixed revision at 3.5 GiB and a 105-second analysis budget. It still reported
call-depth truncation. Raising only the depth from eight to twelve increased
wall time from 116 to 183 seconds and hit the analysis timeout. Both runs
reported 5,423 scanned files. These diagnostics carry zero strict credit.

## Recall harness verification

Run `node scripts/recall_harness.mjs` with one of these commands.

```text
  freeze   --candidates rows.json --from YYYY-MM-DD --to YYYY-MM-DD --out manifest.json
           [--exclude-dir ADDITIONAL_EVIDENCE_DIR]... [--per-repo 3] [--per-ecosystem N]
  score    --manifest manifest.json --rules ruleset.yml --out results.json
           [--opengrep BIN] [--profile profile.json] [--workdir DIR] [--jobs 6] [--extra-arg ARG]...
           [--scanner-path-policy true|false] [--scannable-follow-up-out FILE]
  controls --rules old.yml --rules new.yml --dir DIR [--dir DIR]... [--control-timeout SECONDS]
           [--parallel-controls WORKERS_PER_ARM] [--control-plan plan.json] --out deltas.json
  evaluate --baseline base.yml --candidate new.yml --manifest dev.json [--manifest ...] [--dir CONTROL]...
           [--max-control-increase N] [--extra-arg ARG]... [--candidate-extra-arg ARG]... --out verdict.json
           [--probe-coverage true] [--control-exclude DIRECTORY]... [--control-timeout SECONDS]
           [--parallel-controls WORKERS_PER_ARM] [--control-plan plan.json]
           [--adjudicated-losses plan.json] [--checkpoint-dir DIR]
           [--retain-gains-from verdict.json [--gain-adjudicated-losses plan.json]]
           [--labels labels.json] [--require-reviewed-controls true]
  observe  --controls deltas.json --labels labels.json   (queue emitted control alerts for review)
  review-alerts --score result.json --score-sha256 HEX --workdir DIR --out alerts.json
                [--side fixed --rules ruleset.yml [--include-off-hunk true]]
  compare  before.json after.json
```

**Recovering a score.** After checking the engine and manifest pins, `score`
saves the exact result bytes beside the requested file as
`<out>.<sha256>.json`. It then replaces `<out>` atomically. Keep these files
local with the matching captures. They can include paths and scanner diagnostics.
The digest checks integrity only. A retry with the same bytes reuses the archive.

If the engine fails or a timeout persists after serial retry, the command exits
nonzero and reports the diagnostic archive. A prior score at `<out>` stays
unchanged. Always check the exit code before reading that path. If publication
fails after archival, verify the archive hash and the pinned inputs before
recovery. With `--checkpoint-dir`, the harness replays cached verdicts against
their captures before reuse. It commits checkpoint batches after verifying the
input pins. An interruption can require repeating the uncommitted batch
(batch size is the greater of 16 and the worker count).
Missing source coverage still counts as a gap. A successful write alone never
qualifies a run. Use a fresh output path for each independent verification receipt.

The registered CI replay saves `execution.json` after score execution. It binds
the commit and run attempt to the scorer exit code and, when available, the
score digest and outcome counts. The artifact omits case data and raw captures.
The retention decision comes from the verifier receipt and its binding. A
confirmed hit on one file cannot satisfy the retention gate when another
old-side file has a recorded coverage gap. The verifier recomputes the
reported summary, including intervals, ecosystem totals and review burden.

A local Node 22 run at merge commit `024509ea` passed **128 tests** across recall
scoring, paired CodeQL evidence, observation, retention and benchmarking. The
freeze regression checks that external evidence
adds to repository history and that a missing exclusion directory stops the
run before it writes a manifest.

A separate local Windows Git fixture exercised 240 source packets in each of
three trials. Batch and per-file extraction produced identical bytes, packet
hashes, diffs and inventories. Median preparation time was 316 ms batched
and 10.116 s with one Git process per file. These timings cover local Git
preparation on the fixture.
[Commands, scope and fingerprints](evidence/recall-precision-0510.json).

Path normalization produced identical results across 96,732 captured SARIF
URIs and 42 edge-case comparisons. The Windows Node 22 benchmark processed
580,392 paths per trial, with a median of 691 ms before and 91 ms after.
Three full paired replays per arm had medians of 13.51 and 12.81 seconds.
All six emitted byte-identical score and observer receipts.
[Local timing and output fingerprints](evidence/recall-exposed-php-import-localization.json).

## Claude precision reviews

The current exposed development panel has 365 pattern alerts in changed
files. Of these, 95 carry earlier blinded AI labels matched by exact case,
source bytes, span, and rule semantics (58 true positives and 37 false
positives). The remaining 270 await independent review.

Of the 130 strict pattern matches, 34 have a carried true-positive label on
the fix hunk, 11 have only carried false-positive labels on the hunk, and
85 have unresolved hunk evidence. The first reviewer returned all 270 fresh
labels; the second review and adjudication are pending.
[Carried label counts](evidence/recall-exposed-precision-review-status-20261204.json) ·
[Fresh review progress](evidence/recall-exposed-paired-20261204.json).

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

## Historical Python evidence

[Study225](evidence/STUDY_NOTES.md#docs-evidence-fresh-heldout-study225-md) preserves the October 22
held-out assessment of a frozen full-repository Python scanner. The study
used its own snapshot, cohort, alert endpoint and incomplete coverage. It
does not measure 0.51.0. The exploratory model-review results above cover
a separate lane that requires an API key.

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
| `freeze` | Selects cases from advisory metadata only. It excludes earlier advisory IDs and commits found in `docs/evidence` and any additional `--exclude-dir` inputs. It keeps one case per fix commit and at most `--per-repo` per repository, and records digests of the case list and the exclusion set. |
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

The [archive index](evidence/archived-recall-evidence.json) records the byte
count and SHA-256 of the oversized historical reports moved out of the
current tree. All original bytes and relative replay references are in the
[pinned evidence tree](https://github.com/zrk222/code-factory/tree/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence).
Restore the whole tree into a separate directory to follow those references.
The November 2026 adjudications retain their original filenames and hashes.
Their archived inputs include the [judge assignment](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence/judge-packet-exposed-20261125.json)
and the [context supplement](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence/precision-exposed-67456bde/context.json).

```text
git -c core.autocrlf=false -c core.eol=lf archive --format=zip --output=recall-evidence.zip 61b078c4fac057a160f904439fd9d616f7f955f7 docs/evidence
```

The compact index carries the exact advisory and commit identities from the
archived reports. The freezer includes them in its normal exclusions.

Write new full replay outputs under the ignored `output/` directory or to CI
temporary storage. CI rejects new or enlarged evidence blobs over 1 MiB.
Retain published run evidence as a durable release asset
and record its source commit, artifact link, byte count and SHA-256 here
or in a compact index. Keep existing receipts available at their pinned
revisions. Before freezing a new cohort, include exposure identities from
off-tree studies with repeatable `--exclude-dir` options. Each supplied
directory must exist before a manifest can be written.

## Observation-guided recall review

Run the local investigator on an exact paired scoring receipt. The optional
prior receipt is scoped to the same policy, input and case evidence. The
investigator independently checks the evidence chain before reusing an
observation. The paired scorer writes the digest-bound observer packet to
`<score file>.observations.json` before writing the score. Use
`--observations-out FILE` to choose a different path. On a follow-up paired
run, add `--prior-observations FILE --prior-observations-sha256 HEX` to
reconcile earlier detector requests against the new capture evidence. Pending
requests remain visible until a matching capture arrives.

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

For an already extracted archive member, append
`--archive-context RECEIPT RECEIPT_SHA256`. The
`factory.recall-archive-context.v1` receipt supplies the current
`pattern_score_sha256`, a `requested` row count, and `rows`. Each row supplies
`advisory`, `case_input_sha256`, `side`, `path`, `bundle_sha256`,
`archive_sha256`, member `sha256` and `bytes`, and a `local_path` relative to
the receipt directory. The investigator checks the full tuple against the paired
score and rehashes the local file before clearing that side's context gap.
For Git context, keep each case's local object store at `ADVISORY/repository.git`
beside the context receipt or set the row's relative `git_store` path. The
investigator checks the blob against the exact revision tree with fetching
disabled before clearing the path. It accepts only regular files in that tree.
When supplying both kinds of context, pass `--git-context` first and
`--archive-context` last. A pending path stays open until its bytes are available.

Each unresolved case retains its next route, ranked byte-bound source
references, changed-file candidates, and both revisions' coverage and report
pins. The packet carries SQL mapper, PHP replay, and native trace evidence when
present. An incomplete native pair can supply a trace for local review when
both report digests are bound. The fixed-side alert hint matches a path within
the same detector lane and native bundle. The output
records strict hits from the input score without recomputing or adding hits.
The `follow_up` field distinguishes missing source evidence, a candidate ready
for review, and a case that needs a detector to produce new evidence. For
eligible cross-language source, use the same scorer with
`--scannable-follow-up-out` and rejoin its paired capture. That workflow excludes
test paths and retains supplemental alerts for review.
After rejoining, append `--repair-from BEFORE_SCORE BEFORE_SHA256` to the observer
command and pass the new paired score as `SCORE`. The observer checks both evidence
chains and records how many requested paths the supplemental scan accounted for.
It reports remaining paths and incidental coverage separately and rejects changes
to any strict case verdict.
In the local exposed-161 comparison, this verified all 15 requested file revisions
across three cases. The additional coverage produced zero new strict hits.
The observer reports `scannable_detector_gaps` when a verified supplemental file
was parsed and the pinned rule inventory declares no detector for its registered
family and language. This calls for detector evidence and keeps source coverage
and strict scoring independent.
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

## Evidence retention

Keep the registered plan, case manifest, exclusion digest, final score receipt,
and the commands needed to reproduce each published figure in the repository.
A spent cohort's large intermediate packets can move to a verified release
asset. Keep the archive SHA-256, an index of member hashes, and its immutable
release and source references beside the score receipt. Verify the archive
and recompute the published totals before replacing working-tree packet links
with the archive reference. Keep label and source restrictions on every export.

Architecture health caps the normalized evidence tree at 9,000,000 bytes.
A release asset frees space in future checkouts while Git retains historical
blobs. Candidate quality requires exact parsing for every tracked production
script and applies the complexity ceiling of 10. Architecture health caps
production scripts at 14,000 lines across the tree and 3,000 lines per script.
Test scripts have their own evidence obligations and are outside these size caps.

At commit `21c41fbb`, the largest internal import cycle covers 140 of 273
top-level package modules when function-local imports are included. The
same inventory contains 756 distinct internal function-local import edges
and 24 modules above 5,000 lines. The size target remains at most 20 modules
above 5,000 lines.

### Separate file selection from localization

Freeze the opaque case roster and role versions before evaluation. Store the
plan digest independently. Seal the selector outputs before revealing the
answer key. Run the comparison with those two externally retained digests.

```sh
python scripts/verify_precision_gain.py study score-selections PLAN PACKETS OUTPUTS ANSWER_KEY --plan-sha256 REGISTERED_DIGEST --outputs-sha256 PRE_UNBLINDING_OUTPUT_DIGEST
```

Report selection coverage over the registered roster, including failures
and omissions. Selection does not establish localization, consensus precision
or human calibration. A historical comparison on disclosed cases cannot
supply a new blind estimate.

### Check a frozen runner declaration

Before sampling, the registrar freezes both arms against an externally pinned
protocol. Keep the two SHA-256 values outside the files being checked.

```sh
python scripts/verify_precision_gain.py study verify-runners runner-manifest.json protocol.json --manifest-sha256 "$RUNNERS_SHA" --protocol-sha256 "$PROTOCOL_SHA"
```

The check compares the shared Hunter and both sets of six blinded roles.
Each slot binds its packet runner, prompt, provider, model revision, cutoff,
decoding and per-request and total token limits. For an observed run, compare
the registered and observed role objects using `study verify-roles` for each
arm. Do not use the declaration as an observation. Treat provider attestation,
spending authority, independent registration, cohort eligibility and human
calibration as separate evidence. A changed runner requires a new registration.
