# Lever 1 development test: reversed-order second review pass (pre-registered, exploratory)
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

## Result (scored 2026-12-01; lever1/score.py, new-findings packet sha c7858029…; Opus/Fable agree 128/150 on new findings). Development evidence.
- L1 PASS: fix-hunk hit cases 15 -> 22 (+7); cases with a TP-backed fix finding 13 -> 17.
- L2 PASS: 150 new findings, 95 TP / 33 FP / 22 UNCLEAR = 63.3% strict (55.4-70.6), same as the first pass (63.7%).
- L3 PASS: union MAIN (Haiku TP or UNCLEAR) 320 findings at 71.2% strict (66.1-75.9) vs first-pass ALL 63.7%; keeps 22 of 23 TP-backed fix findings (one was Haiku FP, the first in any set).
- Union CONFIRMED (Haiku TP): 211 at 81.0% strict, 89.5% decided; keeps 20/23.
Real findings found: 151 -> 246 for one extra Sonnet review per case.
