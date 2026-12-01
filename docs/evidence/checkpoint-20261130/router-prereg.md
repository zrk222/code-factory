# Router addendum (pre-registered)
Written 2026-11-30 20:20 EST, before any e2e review, confirmation or label exists, and before the fresh2 escalation tune runs.
Adds to e2e/PREREG.md; that test still runs and is scored as written.

## Router policy (rule-based, frozen here)
Sweep mode, per case:
1. Selection: if in-scope lines (in-language, non-test, files <=3000 lines) <= 10,000, review every file; otherwise Haiku outline skim (skim/prompt.txt), its picks then lexical order filling 10,000 lines.
   Basis: tune+check cohorts, 90 cases at 10k: skim found the fix file where lexical did not in 13 cases, the reverse in 1.
2. Review: one Sonnet review (review50/reviewer_prompt.txt), <=5 findings. Basis: 50k budget added 1 hit of 20 at 42% extra-finding precision.
3. Confirm: Haiku, Arm R verifier prompt, enclosing function + up to 3 call sites. Haiku TP -> CONFIRMED.
4. Escalate: Haiku UNCLEAR -> Sonnet, same prompt and context. Sonnet TP -> CONFIRMED.
   Basis: in fresh2 both TP-backed fix findings that Haiku dropped were Haiku UNCLEAR; Haiku UNCLEAR items were 11 TP / 15 FP / 10 UNCLEAR by full-context labels.
5. Everything not CONFIRMED stays a lead (no suppression). The rule lane is unaffected.

## Escalation gate (tune on fresh2, decided before e2e labels exist)
Run step 4 on the 36 fresh2 items Haiku called UNCLEAR. Keep step 4 in the router only if Sonnet-TP items are >= 50% TP by the existing fresh2 final labels AND Sonnet keeps >= 1 of the 2 dropped TP-backed fix findings. Otherwise the router is steps 1-3 and 5.

## Check on the 20 e2e cases
Baseline = LEX arm, all findings, no confirmation. Router = SKIM-arm selection (identical to rule 1 on these cases: only case 16 is <=10k lines, and its LEX and SKIM selections are equal).
Success (all required):
 (R1) recall not worse: Router hit cases >= LEX hit cases.
 (R2) confirmed tier: Router CONFIRMED precision >= 70% (point estimate; Wilson interval reported, not gated).
 (R3) Router CONFIRMED keeps >= two-thirds (rounded up) of the Router arm's TP-backed fix findings. Inconclusive if fewer than 2.
 (R4) precision gain: Router CONFIRMED precision exceeds Baseline all-findings precision by >= 15 points.
Reported, not gated: escalation additions; tokens and wall time per step; per-step cost per case.
Labels: blinded Opus and Fable on one context packet covering all findings of both arms; verdict = agreed label, else UNCLEAR; UNCLEAR counts as not TP in precision.

## Escalation gate result (recorded 2026-11-30, before any e2e confirmation or label)
Sonnet on the 36 fresh2 Haiku-UNCLEAR items: 23 called TP, of which 10 TP / 5 FP / 8 UNCLEAR by final labels = 43.5% TP (< 50%). It kept both dropped TP-backed fixes. Gate FAILED: the router runs without step 4.

## Result (scored 2026-12-01 ~00:15 EST; e2e/score_router.py, packet sha bc113d39…; Opus/Fable agree 123/147)
Router (SKIM selection, Haiku confirm, no escalation) vs Baseline (LEX, all findings):
- Hit cases 5 vs 5 (R1 pass). Fixed file reviewed 11 vs 11.
- Router CONFIRMED 45 findings: 36 TP / 3 FP / 6 UNCLEAR = 80.0% strict (Wilson 66.2-89.1), 92.3% of decided (R2 pass).
- Baseline all findings 86: 44 TP / 30 FP / 12 UNCLEAR = 51.2% strict (R4 pass: +28.8 pts).
- TP-backed fix findings in the Router arm: 7; CONFIRMED keeps 3 (needs 5): R3 FAIL. The 4 dropped were all Haiku UNCLEAR.
Router check: FAILED (R3). Original e2e prereg: (1) FAIL (5 vs 5), (2) FAIL (keeps 3/7).
Post hoc only (not a pass): Haiku FP items were 16 FP / 0 TP / 4 UNCLEAR here and 22 FP / 5 TP / 4 UNCLEAR on fresh2; no TP-backed fix was ever Haiku FP.
