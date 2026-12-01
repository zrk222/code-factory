# Router v2 replication and Jev split on Sep–Oct + overflow (pre-registered)
Written 2026-12-01 00:25 EST, before any case is sampled, cloned, reviewed or labeled.
User approved using these cohorts (2026-12-01 00:18).

## Pool and split
Pool: every case in ho298/20261124-sepoct.score.json (124) and ho298/20261124-overflow.score.json (61) whose GHSA is not in model-lane/key.json, sorted by GHSA, shuffled with random.Random(20261201).
Walk the shuffled list; a case is usable if its old and fixed revisions fetch, it has at least one in-scope candidate file (selector.candidates), and `git diff -U5 old fixed` gives at least one old-side span in a changed in-scope file. Spans: old-side start..start+len-1 of each U5 hunk (same convention as model-lane/key.json).
Cohort A = the first 40 usable cases (router v2 replication). Cohort B = the next 40 usable cases, reserved for a later pre-registered Jev held-out test; B is not reviewed or labeled before that test is written down.

## Cohort A pipeline (router v2, frozen as in fresh3/PREREG.md)
Selection: in-scope lines <= 10,000 -> all files; else Haiku skim (skim/prompt.txt) then lexical fill to 10,000. One Sonnet review (review50/reviewer_prompt.txt), <=5 findings. Haiku confirmation with enclosing function + up to 3 call sites. Tiers: MAIN = Haiku TP or UNCLEAR, DEMOTED = Haiku FP (kept as leads), CONFIRMED = Haiku TP.
Labels: blinded Opus and Fable on the same context packet; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

## Success for cohort A (all required)
 (A1) MAIN loses at most max(1, floor(10% of TP-backed fix findings)) TP-backed fix findings. Inconclusive under 2.
 (A2) MAIN strict precision >= ALL strict precision + 8 points.
 (A3) DEMOTED TP share <= 25% (strict). Inconclusive under 5 DEMOTED items.
Reported, not gated: CONFIRMED tier; hit cases; fixed file in budget (skim vs lexical); Wilson intervals; Opus/Fable agreement.

## Jev development check (exposed labels; no held-out claim)
Items: every finding Haiku called UNCLEAR in fresh2/ctx, e2e/ctx and fresh3/ctx, with their existing agreed labels. Codex runs Jev (security_actionability, via the Gateway with the budget policy); this file fixes only the scoring:
 - ACTIONABLE precision and TP retention against agreed labels, NOT_ACTIONABLE TP share, abstention and error rates, each with its denominator.
 - For INSUFFICIENT_EVIDENCE items, whether the first named unknown is retrievable from the repository at the same revision.
No router change is made from this check alone; a change needs the cohort B test.

## Addendum (2026-12-01 00:30 EST, before any case is reviewed)
Reporting: the rule lane was fitted on this pool, so cohort A and B results are reported as an exploratory full-funnel result on previously model-unreviewed cases, not as a held-out claim. Gates A1-A3 are unchanged.
Jev development check: Jev receives items without any label; agreed labels stay in a separate file that only the scorer reads.

## Cohort A result (scored 2026-12-01; sepoct/score.py, packet sha 7da48137…; Opus/Fable agree 141/165). Exploratory (fitted pool).
40 cases, 165 findings, 12 in-hunk in 10 hit cases, 9 TP-backed fix findings (9 cases). Fixed file in budget: skim 28, lexical 25.
- ALL 165: 104 TP / 36 FP / 25 UNCLEAR = 63.0% strict (55.4-70.0), 74.3% decided.
- MAIN 145: 99/23/23 = 68.3% strict (60.3-75.3), 81.1% decided; keeps 9/9 fix findings. A1 PASS. A2 FAIL (+5.3 < 8).
- DEMOTED 20: 5/13/2 = 25.0% TP (<= 25%). A3 PASS (at the limit).
- CONFIRMED 88: 67/11/10 = 76.1% strict, 85.9% decided; keeps 7/9.
Replication FAILED on A2: demoting Haiku-FP findings kept every fix but raised precision by 5.3 points, not 8.
