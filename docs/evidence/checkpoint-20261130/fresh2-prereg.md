# Fresh replication: full-repository review + context-rich confirmation, full-context labels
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
