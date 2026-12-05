# Advisory match: does any finding describe the advisory's own vulnerability? (pre-registered measurement)
Written 2026-12-04 23:00 EST, before any judge sees an item. Exploratory measurement, no gate; nothing is tuned on it.

Why: the fix-hunk metric counts a hit only when a finding's line falls inside the fix diff's old-side span. On cohort B (8 of 40) and fresh4 (12 of 40), the furthest stage reached was "finding in the fixed file, off the fix lines". That stage mixes two situations: a different bug in the same file, or the advisory's bug reported at its sink while the fix landed elsewhere (for example a new check at the entry point).

Items: one per case, for the 40 cohort B and 40 fresh4 cases. Each item holds the advisory summary and details (GitHub advisory database text, first 3,000 characters), its CWE ids and package, and every union finding for the case: id, path, line, weakness and the reviewer's one-sentence reason. Items do not include the fix commit, the changed files or lines, the pass a finding came from, or any label. Cases with no finding are left out (they cannot match). Order shuffled with seed 20261204; 4 parts.
Judges: Opus and Fable, blind and independent. Each names the finding ids that describe the advisory's vulnerability (the same flaw in the same component; a different line or a related sink still counts; a different flaw in the same file does not), or none.
Measures, per set, for the first pass and for the union:
 - advisory-match cases: cases where both judges name at least one common finding;
 - the same, restricted to findings whose agreed precision label is TP;
 - compared with fix-hunk hit cases, and the overlap between the two.

## Result 2026-12-04 (advmatch/score.py). Opus and Fable agreed on whether a case had any match in 40/40 cohort B and 39/39 fresh4 cases (one fresh4 case had no finding).
| Set | Pass | Fix-hunk hit cases | Advisory-match cases | of which TP-labelled | Both | Match, no hunk hit | Hunk hit, no match |
|---|---|---|---|---|---|---|---|
| cohortB | first pass | 14 | 16 | 14 | 14 | 2 | 0 |
| cohortB | with second pass | 15 | 18 | 15 | 15 | 3 | 0 |
| fresh4 | first pass | 5 | 6 | 6 | 4 | 2 | 1 |
| fresh4 | with extension | 5 | 8 | 8 | 4 | 4 | 1 |
Reading: the fix-hunk metric slightly undercounts. Under advisory match, cohort B is 16 -> 18 of 40 and fresh4 6 -> 8 of 40, so each add-on pass gained 2 cases, short of the +3 bar either way (this measure is exploratory and does not change the gates). Fresh4 recall stays low, 6-8 of 40, on either measure.
