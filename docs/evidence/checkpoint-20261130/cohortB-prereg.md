# Cohort B: full pipeline on 40 reserved Sep–Oct/overflow cases (pre-registered)
Written 2026-12-01 07:35 EST. No cohort B case has an outline, skim, review, confirmation or label yet; only fetch metadata exists (sepoct/meta.json, cohort B).
Reporting: exploratory full-funnel result on model-unreviewed cases (the rule lane was fitted on this pool). This is the held-out check for the second pass (lever1/PREREG.md) and router v2.

Pipeline (frozen):
1. Selection: <=10,000 in-scope lines -> every file; else Haiku outline skim (skim/prompt.txt), skim picks then lexical fill to 10,000.
2. First pass: one Sonnet review (review50/reviewer_prompt.txt), <=5 findings.
3. Second pass: one Sonnet review over the same files in reversed order, <=5 findings. Union = first pass plus second-pass findings at a new (path, line).
4. Haiku confirmation with enclosing function + up to 3 call sites. Router v2 tiers: MAIN = Haiku TP or UNCLEAR, DEMOTED = Haiku FP (kept as leads), CONFIRMED = Haiku TP.
Labels: blinded Opus and Fable on one context packet holding all union findings; verdict = agreed label, else UNCLEAR. Strict precision counts UNCLEAR as not TP.

Success (all required):
 (B1) recall: union fix-hunk hit cases >= first-pass hit cases + 3.
 (B2) second-pass new findings strict precision >= 50%.
 (B3) union MAIN loses at most max(1, floor(10%)) TP-backed fix findings, and MAIN strict precision >= first-pass ALL strict precision - 3 points.
Reported, not gated: union CONFIRMED tier; fixed file in budget (skim vs lexical); cost per case; Opus/Fable agreement.
Jev: once Codex returns development results, a Jev layer on the union's Haiku-UNCLEAR findings gets its own addendum, written before Jev sees any cohort B item.

Addendum 2026-12-04 (before any label): second-pass reviews finished for all 40 cases (11 ran Dec 1-2, 29 rerun Dec 4 after the weekly limit; same frozen prompt). Union context packet cohortB/ctx/packet.json sha 2beb16ad1d35161503c4776ac1ef86179d2cbb31dcc723b61e4151fd1def4a13: 257 items (162 first pass, 95 second-pass new), 9 parts, shuffled seed 20261204. Haiku, Opus and Fable each label every part blind to pass and fix location.

Result 2026-12-04 (scored by cohortB/score.py after all 27 label files were in; nothing re-run after scoring):
 B1 FAIL: fix-hunk hit cases first pass 14 -> union 15 (needed >= 17). TP-backed fix cases 10 -> 11.
 B2 PASS: second-pass new findings strict 63.2% (60/95, 95% CI [53.1, 72.2]).
 B3 PASS: union MAIN keeps 15/16 TP fix findings; MAIN strict 73.4% vs first-pass ALL 67.3%.
 Reported: first ALL 67.3% (n=162); union ALL 65.8%; union CONFIRMED 81.8% (n=148, keeps 12/16 fix); Haiku demoted 43 items of which 12 final-TP; Opus/Fable agreement 207/257; 12 labels gave a confidence value other than high/low (verdicts unaffected).
 Reading: the second pass is precision-neutral on held-out data but its recall gain on the development set (+7 hit cases) did not replicate (+1). It finds more real issues, not more of the advisory's fixed bug. Router v2 (demote Haiku FP) held up again: MAIN is +7.6 points over union ALL (+6.1 over first-pass ALL), 1 of 16 fix findings lost.
