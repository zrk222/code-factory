# Fresh4: held-out test of an extended review budget for large repositories (pre-registered)
Written 2026-12-04 21:30 EST, before any fresh4 case is fetched, outlined, reviewed or labeled.

Why: on cohort B, in 11 of 40 cases the fixed file never entered the 10,000-line review budget (repositories of 52k–1.8M in-scope lines). In the existing skim-then-lexical order, the fixed file of 4 of those 11 sits within the first 20,000 lines and 6 within the first 25,000 (development observation on cohort B, whose results are already seen). The reversed second pass did not raise recall on cohort B and is not used here.

## Cases
Pool: fresh4/pool.json (sha256 f1cfc0e7…): GitHub-reviewed advisories published 2026-11-25 or later (advisory-database snapshot of 2026-12-04 17:19 UTC), in a selector ecosystem, citing at least one full fix-commit URL on one GitHub repository, and absent from every advisory id in report/ and on cf main (known-ghsa.txt).
Order: sorted by GHSA, shuffled with random.Random(20261205). Walk the list; at most 2 advisories per repository. An advisory is usable when, for the first of its fix commits (sorted) that qualifies: the commit and its first parent fetch, the parent has at least one in-scope candidate file (selector.candidates), and `git diff -U5 parent commit` has an old-side span in a changed in-scope file. Old revision = that parent. Spans as in model-lane/key.json. Take the first 40 usable.

## Pipeline (frozen; the same prompts as cohort B)
1. Selection order: <=10,000 in-scope lines -> every file, one review. Else Haiku outline skim (skim/prompt.txt), then lexical order (score_lex), deduplicated: the skim-then-lexical order.
2. Base (B0): one Sonnet review (review50/reviewer_prompt.txt, <=5 findings) of the first 10,000 lines of that order (whole files, as before).
3. Extension (S): for repositories over 10,000 lines only, two more Sonnet reviews with the same prompt, over the next whole files of the same order up to 10,000 lines each (positions ~10k-20k and ~20k-30k). Union = B0 plus extension findings at a new (path, line).
4. Haiku confirmation with enclosing function + up to 3 call sites; router v2 tiers (MAIN = Haiku TP or UNCLEAR; CONFIRMED = Haiku TP).
Labels: blinded Opus and Fable on one context packet with all union findings; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

## Success (all required)
 (S1) recall: union fix-hunk hit cases >= B0 hit cases + 3.
 (S2) extension findings strict precision >= 50%.
 (S3) union MAIN strict precision >= B0 ALL strict precision - 3 points, and union MAIN keeps all but max(1, floor(10%)) TP-backed fix findings.
Reported, not gated: fixed file in budget at 10k vs 30k; combined with a rule-lane scan if one exists; CONFIRMED tier; Opus/Fable agreement; reviews per case.

Addendum 2026-12-04 (before any label): 80 reviews done (40 base, 21 first extension, 19 second extension; two extension chunks were empty because the repository ended). Fixed file in budget: 25 of 40 at 10k, 31 of 40 at 30k. Union context packet fresh4/ctx/packet.json sha c1ed583d6124e7e168e9a2a47e2db480870dc50c8f5f8abec33ceda4f0a5ade3: 264 items (133 base, 131 extension), 9 parts, shuffled seed 20261204. Haiku, Opus and Fable each label every part blind to pass and fix location.

## Result 2026-12-04 (fresh4/score.py after all 27 label files; Haiku parts 4 and 8 were rerun once because each repeated a reason, as the label rules require; the rejected files are kept in fresh4/ctx/rejected/). Opus/Fable agree 213/264.
 S1 FAIL: fix-hunk hit cases 5 at base, 5 with the extension (needed 8). TP-backed fix cases 5 -> 5.
 S2 FAIL: extension findings strict precision 38.2% (50/131, 95% CI 30.3-46.7), under the 50% bar.
 S3 PASS: union MAIN keeps 5/5 TP fix findings; MAIN strict 52.1% vs base ALL 50.4%.
 Reported: base ALL 50.4% strict (67 TP / 40 FP / 26 UNCLEAR of 133); union CONFIRMED 61.3% (n=106, keeps 5/5); Haiku demoted 76 items, 19 of them final-TP.
 Fixed file in budget went from 25 to 31 of 40, but none of the 6 newly covered cases gained a fix-line finding: 3 got no finding in the fixed file and 3 got findings in it off the fix lines.
 Miss stages (first pass -> with extension): never selected 15 -> 9; reviewed, no finding 11 -> 14; in fixed file, off fix lines 9 -> 12; fix-line TP confirmed 5 -> 5.
 Reading: on advisories published after every earlier pool, the model lane hits the fix in 5 of 40 cases (12.5%), far below the 35-38% seen on the development and cohort B sets. A larger review budget brings the fixed file into review but does not find the bug, and its extra findings are mostly false. The extended budget is not adopted.
