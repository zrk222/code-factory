# Router v2 fresh test: demote only Haiku false alarms (pre-registered)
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
