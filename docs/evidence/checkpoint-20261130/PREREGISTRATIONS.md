# Checkpoint 2026-11-30: preregistrations and advisory match

Historical record. Each section below was a separate file; its original path is the section heading and its text is unchanged apart from heading levels and relative links. Git history keeps the original files.

The progress report is [README.md](README.md). `cohortB-prereg.md` stays separate because the changelog links to it.

Contents:

- [docs/evidence/checkpoint-20261130/advisory-match.md](#docs-evidence-checkpoint-20261130-advisory-match-md)
- [docs/evidence/checkpoint-20261130/fresh2-prereg.md](#docs-evidence-checkpoint-20261130-fresh2-prereg-md)
- [docs/evidence/checkpoint-20261130/fresh4-prereg.md](#docs-evidence-checkpoint-20261130-fresh4-prereg-md)
- [docs/evidence/checkpoint-20261130/router-prereg.md](#docs-evidence-checkpoint-20261130-router-prereg-md)
- [docs/evidence/checkpoint-20261130/router-v2-prereg.md](#docs-evidence-checkpoint-20261130-router-v2-prereg-md)
- [docs/evidence/checkpoint-20261130/router-v2-sepoct-prereg.md](#docs-evidence-checkpoint-20261130-router-v2-sepoct-prereg-md)
- [docs/evidence/checkpoint-20261130/second-pass-prereg.md](#docs-evidence-checkpoint-20261130-second-pass-prereg-md)
- [docs/evidence/checkpoint-20261130/skim-prereg.md](#docs-evidence-checkpoint-20261130-skim-prereg-md)

<a id="docs-evidence-checkpoint-20261130-advisory-match-md"></a>

## docs/evidence/checkpoint-20261130/advisory-match.md

### Advisory match: does any finding describe the advisory's own vulnerability? (pre-registered measurement)
Written 2026-12-04 23:00 EST, before any judge sees an item. Exploratory measurement, no gate; nothing is tuned on it.

Why: the fix-hunk metric counts a hit only when a finding's line falls inside the fix diff's old-side span. On cohort B (8 of 40) and fresh4 (12 of 40), the furthest stage reached was "finding in the fixed file, off the fix lines". That stage mixes two situations: a different bug in the same file, or the advisory's bug reported at its sink while the fix landed elsewhere (for example a new check at the entry point).

Items: one per case, for the 40 cohort B and 40 fresh4 cases. Each item holds the advisory summary and details (GitHub advisory database text, first 3,000 characters), its CWE ids and package, and every union finding for the case: id, path, line, weakness and the reviewer's one-sentence reason. Items do not include the fix commit, the changed files or lines, the pass a finding came from, or any label. Cases with no finding are left out (they cannot match). Order shuffled with seed 20261204; 4 parts.
Judges: Opus and Fable, blind and independent. Each names the finding ids that describe the advisory's vulnerability (the same flaw in the same component; a different line or a related sink still counts; a different flaw in the same file does not), or none.
Measures, per set, for the first pass and for the union:
 - advisory-match cases: cases where both judges name at least one common finding;
 - the same, restricted to findings whose agreed precision label is TP;
 - compared with fix-hunk hit cases, and the overlap between the two.

#### Result 2026-12-04 (advmatch/score.py). Opus and Fable agreed on whether a case had any match in 40/40 cohort B and 39/39 fresh4 cases (one fresh4 case had no finding).
| Set | Pass | Fix-hunk hit cases | Advisory-match cases | of which TP-labelled | Both | Match, no hunk hit | Hunk hit, no match |
|---|---|---|---|---|---|---|---|
| cohortB | first pass | 14 | 16 | 14 | 14 | 2 | 0 |
| cohortB | with second pass | 15 | 18 | 15 | 15 | 3 | 0 |
| fresh4 | first pass | 5 | 6 | 6 | 4 | 2 | 1 |
| fresh4 | with extension | 5 | 8 | 8 | 4 | 4 | 1 |
Reading: the fix-hunk metric slightly undercounts. Under advisory match, cohort B is 16 -> 18 of 40 and fresh4 6 -> 8 of 40, so each add-on pass gained 2 cases, short of the +3 bar either way (this measure is exploratory and does not change the gates). Fresh4 recall stays low, 6-8 of 40, on either measure.

<a id="docs-evidence-checkpoint-20261130-fresh2-prereg-md"></a>

## docs/evidence/checkpoint-20261130/fresh2-prereg.md

### Fresh replication: full-repository review + context-rich confirmation, full-context labels
Written 2026-11-30 19:15 EST, before any review of these cases ran.

Cases: 20 cases from the 20261123 check cohort (model-lane/key.json) never used in any real-scope run, chosen with random.Random(20261201) (fresh2/cases.json).
Review: Sonnet, review50/reviewer_prompt.txt; lexical whole-file selection; chunk 1 = first 10,000 lines, then chunks of <=10,000 lines up to 50,000; <=5 findings per chunk.
Kept findings (policy P): all chunk-1 findings plus the first finding of each later chunk.
Context: whole enclosing function plus up to 3 call sites by name search (verify2/build.py logic, control keywords excluded).
Verifier: Claude Haiku, Arm R verifier prompt, blinded, context packet. Rule V: keep a finding only if Haiku says TP.
Labels: blinded Opus and Fable on the same context packet (not the short snippet); verdict = agreed label, else UNCLEAR.
Endpoints: precision of V-kept findings (Wilson 95%); TP-backed fix findings (in an old-side fix hunk and labeled TP) kept by V.
Success: V-kept precision >= 55% AND V keeps at least two-thirds (rounded up) of TP-backed fix findings.
Inconclusive: fewer than 2 TP-backed fix findings under P.
Also reported: precision of all P findings, hit cases under P and under chunk 1 alone.

<a id="docs-evidence-checkpoint-20261130-fresh4-prereg-md"></a>

## docs/evidence/checkpoint-20261130/fresh4-prereg.md

### Fresh4: held-out test of an extended review budget for large repositories (pre-registered)
Written 2026-12-04 21:30 EST, before any fresh4 case is fetched, outlined, reviewed or labeled.

Why: on cohort B, in 11 of 40 cases the fixed file never entered the 10,000-line review budget (repositories of 52k–1.8M in-scope lines). In the existing skim-then-lexical order, the fixed file of 4 of those 11 sits within the first 20,000 lines and 6 within the first 25,000 (development observation on cohort B, whose results are already seen). The reversed second pass did not raise recall on cohort B and is not used here.

#### Cases
Pool: fresh4/pool.json (sha256 f1cfc0e7…): GitHub-reviewed advisories published 2026-11-25 or later (advisory-database snapshot of 2026-12-04 17:19 UTC), in a selector ecosystem, citing at least one full fix-commit URL on one GitHub repository, and absent from every advisory id in report/ and on cf main (known-ghsa.txt).
Order: sorted by GHSA, shuffled with random.Random(20261205). Walk the list; at most 2 advisories per repository. An advisory is usable when, for the first of its fix commits (sorted) that qualifies: the commit and its first parent fetch, the parent has at least one in-scope candidate file (selector.candidates), and `git diff -U5 parent commit` has an old-side span in a changed in-scope file. Old revision = that parent. Spans as in model-lane/key.json. Take the first 40 usable.

#### Pipeline (frozen; the same prompts as cohort B)
1. Selection order: <=10,000 in-scope lines -> every file, one review. Else Haiku outline skim (skim/prompt.txt), then lexical order (score_lex), deduplicated: the skim-then-lexical order.
2. Base (B0): one Sonnet review (review50/reviewer_prompt.txt, <=5 findings) of the first 10,000 lines of that order (whole files, as before).
3. Extension (S): for repositories over 10,000 lines only, two more Sonnet reviews with the same prompt, over the next whole files of the same order up to 10,000 lines each (positions ~10k-20k and ~20k-30k). Union = B0 plus extension findings at a new (path, line).
4. Haiku confirmation with enclosing function + up to 3 call sites; router v2 tiers (MAIN = Haiku TP or UNCLEAR; CONFIRMED = Haiku TP).
Labels: blinded Opus and Fable on one context packet with all union findings; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

#### Success (all required)
 (S1) recall: union fix-hunk hit cases >= B0 hit cases + 3.
 (S2) extension findings strict precision >= 50%.
 (S3) union MAIN strict precision >= B0 ALL strict precision - 3 points, and union MAIN keeps all but max(1, floor(10%)) TP-backed fix findings.
Reported, not gated: fixed file in budget at 10k vs 30k; combined with a rule-lane scan if one exists; CONFIRMED tier; Opus/Fable agreement; reviews per case.

Addendum 2026-12-04 (before any label): 80 reviews done (40 base, 21 first extension, 19 second extension; two extension chunks were empty because the repository ended). Fixed file in budget: 25 of 40 at 10k, 31 of 40 at 30k. Union context packet fresh4/ctx/packet.json sha c1ed583d6124e7e168e9a2a47e2db480870dc50c8f5f8abec33ceda4f0a5ade3: 264 items (133 base, 131 extension), 9 parts, shuffled seed 20261204. Haiku, Opus and Fable each label every part blind to pass and fix location.

#### Result 2026-12-04 (fresh4/score.py after all 27 label files; Haiku parts 4 and 8 were rerun once because each repeated a reason, as the label rules require; the rejected files are kept in fresh4/ctx/rejected/). Opus/Fable agree 213/264.
 S1 FAIL: fix-hunk hit cases 5 at base, 5 with the extension (needed 8). TP-backed fix cases 5 -> 5.
 S2 FAIL: extension findings strict precision 38.2% (50/131, 95% CI 30.3-46.7), under the 50% bar.
 S3 PASS: union MAIN keeps 5/5 TP fix findings; MAIN strict 52.1% vs base ALL 50.4%.
 Reported: base ALL 50.4% strict (67 TP / 40 FP / 26 UNCLEAR of 133); union CONFIRMED 61.3% (n=106, keeps 5/5); Haiku demoted 76 items, 19 of them final-TP.
 Fixed file in budget went from 25 to 31 of 40, but none of the 6 newly covered cases gained a fix-line finding: 3 got no finding in the fixed file and 3 got findings in it off the fix lines.
 Miss stages (first pass -> with extension): never selected 15 -> 9; reviewed, no finding 11 -> 14; in fixed file, off fix lines 9 -> 12; fix-line TP confirmed 5 -> 5.
 Reading: on advisories published after every earlier pool, the model lane hits the fix in 5 of 40 cases (12.5%), far below the 35-38% seen on the development and cohort B sets. A larger review budget brings the fixed file into review but does not find the bug, and its extra findings are mostly false. The extended budget is not adopted.

<a id="docs-evidence-checkpoint-20261130-router-prereg-md"></a>

## docs/evidence/checkpoint-20261130/router-prereg.md

### Router addendum (pre-registered)
Written 2026-11-30 20:20 EST, before any e2e review, confirmation or label exists, and before the fresh2 escalation tune runs.
Adds to e2e/PREREG.md; that test still runs and is scored as written.

#### Router policy (rule-based, frozen here)
Sweep mode, per case:
1. Selection: if in-scope lines (in-language, non-test, files <=3000 lines) <= 10,000, review every file; otherwise Haiku outline skim (skim/prompt.txt), its picks then lexical order filling 10,000 lines.
   Basis: tune+check cohorts, 90 cases at 10k: skim found the fix file where lexical did not in 13 cases, the reverse in 1.
2. Review: one Sonnet review (review50/reviewer_prompt.txt), <=5 findings. Basis: 50k budget added 1 hit of 20 at 42% extra-finding precision.
3. Confirm: Haiku, Arm R verifier prompt, enclosing function + up to 3 call sites. Haiku TP -> CONFIRMED.
4. Escalate: Haiku UNCLEAR -> Sonnet, same prompt and context. Sonnet TP -> CONFIRMED.
   Basis: in fresh2 both TP-backed fix findings that Haiku dropped were Haiku UNCLEAR; Haiku UNCLEAR items were 11 TP / 15 FP / 10 UNCLEAR by full-context labels.
5. Everything not CONFIRMED stays a lead (no suppression). The rule lane is unaffected.

#### Escalation gate (tune on fresh2, decided before e2e labels exist)
Run step 4 on the 36 fresh2 items Haiku called UNCLEAR. Keep step 4 in the router only if Sonnet-TP items are >= 50% TP by the existing fresh2 final labels AND Sonnet keeps >= 1 of the 2 dropped TP-backed fix findings. Otherwise the router is steps 1-3 and 5.

#### Check on the 20 e2e cases
Baseline = LEX arm, all findings, no confirmation. Router = SKIM-arm selection (identical to rule 1 on these cases: only case 16 is <=10k lines, and its LEX and SKIM selections are equal).
Success (all required):
 (R1) recall not worse: Router hit cases >= LEX hit cases.
 (R2) confirmed tier: Router CONFIRMED precision >= 70% (point estimate; Wilson interval reported, not gated).
 (R3) Router CONFIRMED keeps >= two-thirds (rounded up) of the Router arm's TP-backed fix findings. Inconclusive if fewer than 2.
 (R4) precision gain: Router CONFIRMED precision exceeds Baseline all-findings precision by >= 15 points.
Reported, not gated: escalation additions; tokens and wall time per step; per-step cost per case.
Labels: blinded Opus and Fable on one context packet covering all findings of both arms; verdict = agreed label, else UNCLEAR; UNCLEAR counts as not TP in precision.

#### Escalation gate result (recorded 2026-11-30, before any e2e confirmation or label)
Sonnet on the 36 fresh2 Haiku-UNCLEAR items: 23 called TP, of which 10 TP / 5 FP / 8 UNCLEAR by final labels = 43.5% TP (< 50%). It kept both dropped TP-backed fixes. Gate FAILED: the router runs without step 4.

#### Result (scored 2026-12-01 ~00:15 EST; e2e/score_router.py, packet sha bc113d39…; Opus/Fable agree 123/147)
Router (SKIM selection, Haiku confirm, no escalation) vs Baseline (LEX, all findings):
- Hit cases 5 vs 5 (R1 pass). Fixed file reviewed 11 vs 11.
- Router CONFIRMED 45 findings: 36 TP / 3 FP / 6 UNCLEAR = 80.0% strict (Wilson 66.2-89.1), 92.3% of decided (R2 pass).
- Baseline all findings 86: 44 TP / 30 FP / 12 UNCLEAR = 51.2% strict (R4 pass: +28.8 pts).
- TP-backed fix findings in the Router arm: 7; CONFIRMED keeps 3 (needs 5): R3 FAIL. The 4 dropped were all Haiku UNCLEAR.
Router check: FAILED (R3). Original e2e prereg: (1) FAIL (5 vs 5), (2) FAIL (keeps 3/7).
Post hoc only (not a pass): Haiku FP items were 16 FP / 0 TP / 4 UNCLEAR here and 22 FP / 5 TP / 4 UNCLEAR on fresh2; no TP-backed fix was ever Haiku FP.

<a id="docs-evidence-checkpoint-20261130-router-v2-prereg-md"></a>

## docs/evidence/checkpoint-20261130/router-v2-prereg.md

### Router v2 fresh test: demote only Haiku false alarms (pre-registered)
Written 2026-12-01 00:10 EST, before any outline, skim, review, confirmation or label exists for these cases.

Why: the router v1 check (e2e/ROUTER-PREREG.md) failed because every dropped TP-backed fix finding was Haiku UNCLEAR. Seen after the fact: no TP-backed fix finding was ever Haiku FP (fresh2 and e2e). This test checks that observation on cases neither run touched.

Cases: all 16 cases of the 20261123 check cohort (model-lane/key.json) never reviewed in any real-scope run (fresh3/cases.json). No sampling; 16 is every case left.

Pipeline (router v1 steps 1-3, frozen):
1. Selection: in-scope lines <= 10,000 -> every file; else Haiku outline skim (skim/prompt.txt) then lexical fill to 10,000 lines.
2. One Sonnet review (review50/reviewer_prompt.txt), <=5 findings.
3. Haiku confirmation, Arm R verifier prompt, enclosing function + up to 3 call sites (fresh2/e2e context logic).
Tiers (router v2): MAIN = Haiku TP or UNCLEAR; DEMOTED = Haiku FP (kept as a lead, never deleted). CONFIRMED = Haiku TP is reported as a sub-tier of MAIN.
Labels: blinded Opus and Fable on the same context packet; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

Success (all required):
 (D1) MAIN keeps every TP-backed fix finding except at most one. Inconclusive if fewer than 2 TP-backed fix findings.
 (D2) MAIN strict precision >= ALL-findings strict precision + 8 points.
 (D3) DEMOTED is mostly not real: TP share of DEMOTED items <= 25% (strict). Inconclusive if fewer than 5 DEMOTED items.
Reported, not gated: CONFIRMED precision and fix retention; hit cases; fixed file in budget; Wilson intervals; Opus/Fable agreement.

<a id="docs-evidence-checkpoint-20261130-router-v2-sepoct-prereg-md"></a>

## docs/evidence/checkpoint-20261130/router-v2-sepoct-prereg.md

### Router v2 replication and Jev split on Sep–Oct + overflow (pre-registered)
Written 2026-12-01 00:25 EST, before any case is sampled, cloned, reviewed or labeled.
User approved using these cohorts (2026-12-01 00:18).

#### Pool and split
Pool: every case in ho298/20261124-sepoct.score.json (124) and ho298/20261124-overflow.score.json (61) whose GHSA is not in model-lane/key.json, sorted by GHSA, shuffled with random.Random(20261201).
Walk the shuffled list; a case is usable if its old and fixed revisions fetch, it has at least one in-scope candidate file (selector.candidates), and `git diff -U5 old fixed` gives at least one old-side span in a changed in-scope file. Spans: old-side start..start+len-1 of each U5 hunk (same convention as model-lane/key.json).
Cohort A = the first 40 usable cases (router v2 replication). Cohort B = the next 40 usable cases, reserved for a later pre-registered Jev held-out test; B is not reviewed or labeled before that test is written down.

#### Cohort A pipeline (router v2, frozen as in fresh3/PREREG.md)
Selection: in-scope lines <= 10,000 -> all files; else Haiku skim (skim/prompt.txt) then lexical fill to 10,000. One Sonnet review (review50/reviewer_prompt.txt), <=5 findings. Haiku confirmation with enclosing function + up to 3 call sites. Tiers: MAIN = Haiku TP or UNCLEAR, DEMOTED = Haiku FP (kept as leads), CONFIRMED = Haiku TP.
Labels: blinded Opus and Fable on the same context packet; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

#### Success for cohort A (all required)
 (A1) MAIN loses at most max(1, floor(10% of TP-backed fix findings)) TP-backed fix findings. Inconclusive under 2.
 (A2) MAIN strict precision >= ALL strict precision + 8 points.
 (A3) DEMOTED TP share <= 25% (strict). Inconclusive under 5 DEMOTED items.
Reported, not gated: CONFIRMED tier; hit cases; fixed file in budget (skim vs lexical); Wilson intervals; Opus/Fable agreement.

#### Jev development check (exposed labels; no held-out claim)
Items: every finding Haiku called UNCLEAR in fresh2/ctx, e2e/ctx and fresh3/ctx, with their existing agreed labels. Codex runs Jev (security_actionability, via the Gateway with the budget policy); this file fixes only the scoring:
 - ACTIONABLE precision and TP retention against agreed labels, NOT_ACTIONABLE TP share, abstention and error rates, each with its denominator.
 - For INSUFFICIENT_EVIDENCE items, whether the first named unknown is retrievable from the repository at the same revision.
No router change is made from this check alone; a change needs the cohort B test.

#### Addendum (2026-12-01 00:30 EST, before any case is reviewed)
Reporting: the rule lane was fitted on this pool, so cohort A and B results are reported as an exploratory full-funnel result on previously model-unreviewed cases, not as a held-out claim. Gates A1-A3 are unchanged.
Jev development check: Jev receives items without any label; agreed labels stay in a separate file that only the scorer reads.

#### Cohort A result (scored 2026-12-01; sepoct/score.py, packet sha 7da48137…; Opus/Fable agree 141/165). Exploratory (fitted pool).
40 cases, 165 findings, 12 in-hunk in 10 hit cases, 9 TP-backed fix findings (9 cases). Fixed file in budget: skim 28, lexical 25.
- ALL 165: 104 TP / 36 FP / 25 UNCLEAR = 63.0% strict (55.4-70.0), 74.3% decided.
- MAIN 145: 99/23/23 = 68.3% strict (60.3-75.3), 81.1% decided; keeps 9/9 fix findings. A1 PASS. A2 FAIL (+5.3 < 8).
- DEMOTED 20: 5/13/2 = 25.0% TP (<= 25%). A3 PASS (at the limit).
- CONFIRMED 88: 67/11/10 = 76.1% strict, 85.9% decided; keeps 7/9.
Replication FAILED on A2: demoting Haiku-FP findings kept every fix but raised precision by 5.3 points, not 8.

<a id="docs-evidence-checkpoint-20261130-second-pass-prereg-md"></a>

## docs/evidence/checkpoint-20261130/second-pass-prereg.md

### Lever 1 development test: reversed-order second review pass (pre-registered, exploratory)
Written 2026-12-01 00:55 EST, before any second-pass review exists.

Why: on fresh3 and sepoct cohort A, the fixed file was in the review set in 43 of 56 cases, but the review hit the fix in only 15. Hits had the fixed file at median position 2.5 in the review set, misses at median 9 (median 2,662 lines into the set). The reviewer appears to spend its 5 findings on the first files it reads.

Cases: the 56 already-reviewed cases (fresh3 16 + sepoct cohort A 40). These labels have been seen, so this is development evidence only; cohort B stays reserved.

Second pass: the same files as the first-pass review part (SKIM{n}.json), in reversed order, one Sonnet review with review50/reviewer_prompt.txt, <=5 findings. Union = first-pass findings plus second-pass findings at a (path, line) not already found.
New findings get the same context build (enclosing function + up to 3 call sites), Haiku confirmation, and blinded Opus + Fable labels on a new packet. Findings at the same (path, line) as a first-pass finding keep their existing labels.

Success (all required):
 (L1) recall: union fix-hunk hit cases >= first-pass hit cases + 4 (first pass: 15).
 (L2) new findings strict precision >= 50%.
 (L3) router v2 MAIN tier of the union loses at most max(1, floor(10%)) TP-backed fix findings, and its strict precision is >= first-pass ALL strict precision - 3 points.
Reported: per-cohort numbers, second-pass hits by fixed-file position, cost (one extra review per case).

#### Result (scored 2026-12-01; lever1/score.py, new-findings packet sha c7858029…; Opus/Fable agree 128/150 on new findings). Development evidence.
- L1 PASS: fix-hunk hit cases 15 -> 22 (+7); cases with a TP-backed fix finding 13 -> 17.
- L2 PASS: 150 new findings, 95 TP / 33 FP / 22 UNCLEAR = 63.3% strict (55.4-70.6), same as the first pass (63.7%).
- L3 PASS: union MAIN (Haiku TP or UNCLEAR) 320 findings at 71.2% strict (66.1-75.9) vs first-pass ALL 63.7%; keeps 22 of 23 TP-backed fix findings (one was Haiku FP, the first in any set).
- Union CONFIRMED (Haiku TP): 211 at 81.0% strict, 89.5% decided; keeps 20/23.
Real findings found: 151 -> 246 for one extra Sonnet review per case.

<a id="docs-evidence-checkpoint-20261130-skim-prereg-md"></a>

## docs/evidence/checkpoint-20261130/skim-prereg.md

### Haiku file-selection skim (written 2026-11-30 19:40 EST, before any skim ran)

Question: can a cheap Haiku pass over a compressed outline of the repository pick files so that the fixed file falls inside a 10,000-line review budget more often than the lexical ranking?

Outline: candidate files (same filter as before) ordered by the lexical score; at most 400 files; for each file its path, line count and up to 6 risk lines (lines matching the sink pattern, preferring those that also match the source pattern), each cut to 140 characters. No advisory, CWE, fix or rule output.
Haiku task: return up to 40 paths ranked by likelihood of containing an exploitable vulnerability.
Selection S_skim: Haiku's paths in order, then the lexical order, filling 10,000 lines (same greedy fill).
Baseline S_lex: lexical order filling 10,000 lines.
Stage 1 (tuning, 40 tuning cases): exploratory; prompt may be adjusted once.
Stage 2 (confirmation, the 50-case check cohort, prompt frozen): success if S_skim covers the fixed file in at least 5 more cases than S_lex (lexical: 24/50).
Cost reported as outline tokens per case.
