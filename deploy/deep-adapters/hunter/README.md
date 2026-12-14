# Lead hunter

A model reads each old-side file that a case's fix changed (no tests, no files the fix added), blind to the project, advisory, CWE and fix, and names up to 8 lines per file where a fix would most likely go (`hunter.md`). Its lines are review leads, like sink-coverage alerts: they are scored with the registered fix-hunk rule and are reported only after a second model confirms them.

- `hunter.md`: the hunter prompt (`hunter.v5`). One Claude Opus subagent per batch file. `v5` adds hybrid static anchor leads (`ANCHORS`), adaptive overlapping chunking for monoliths (`>900` lines, full lines up to `1200` chars), deterministic operation-based family normalization, and preserves `finding.reason` for verification.
- `confirm.md`: dedicated second-opinion confirmation prompt (`hunter-confirm.v4`) replacing static-FP `elephant.md` for hunter leads. v4 counts a line on the attacker's path when it runs the sink, builds the value that reaches it, or is where the protection is missing or broken; authenticated users of multi-user applications count as attackers. On the registered Q15 held-out test, v4 with `falsify.md` v4 raised confirmed fix-hunk recall from 24/60 to 33/60 (see `docs/RECALL_PRECISION.md`). Evaluates `hunter_reason`, `file_header`, `enclosing_symbol`, `static_agreement`, and 1-hop `callers`, routing missing-caller cases to `UNCLEAR` (`needs_caller_lines`) rather than `FP`.
- Scope. By default the hunter reads the ecosystem-language files the recall harness scores (`packets --score S --workdir W`). With `--hunt-index I --hunt-workdir H` it reads the expanded source scope from `scripts/hunt_sources.mjs fetch [--with-callers]`: every source, template, markup and script type a fix changed (including `.svg`, `.xml`, `.phtml`, `.aspx`, `.mdx`, `.eex`/`.heex`, `.sh`, `.sql`) plus optional 1-hop caller snippets (`callers.json`). `--with-callers` indexes every function defined in a hunted file (up to 60 a file and 200 a case, in file order, never chosen by the fix) and keeps up to three repository callers a symbol, one a file, outside the fix files. Packets combine these with callers in the same file outside the shown window and in the other fix files, up to five. `evaluate` reports the source scope as primary and `ecosystem_scope` beside it. Q9 registers the source scope as primary.
- Second opinion & 1-hop caller pass: `lead_hunter_cli.mjs verify-packets` builds enriched confirmation packets; `confirm` keeps `TP` lines and records `UNCLEAR` (`needs_caller_lines`); `caller-packets` expands `UNCLEAR` lines to ±120 lines + 1-hop callers for an optional `--second-elephant` pass.
- `labeller.md`, `adjudicator.md`: the confirmed-line precision protocol. Labellers see the line, its context and the suspected families, never which lane flagged it.

Every evaluation reports, beside the registered hunk rule, the deleted-line rule (a lead on a line the fix deleted) and a chance control: the hits expected if each arm's family-matching leads were placed at random over the same files. Dense lanes score well on the hunk rule partly by chance; the above-chance count and the deleted-line rule show how much is detection.

## Review handoff

Use one fresh directory per arm and keep the original files unchanged. For
`evaluate`, use `--workdir` for sink captures and `--baseline-workdir` for
baseline captures. Omit the latter only if both sets live under the same root.
Retain each score's `captures.old.sarif.path` and `sha256`. A missing or
altered report with recorded alerts makes the run incomplete.

1. Run `verify-packets` once. Keep its output as `--packets` throughout.
   Return one verdict per ID in `--elephant`. `confirm` lists unclear lines.
2. If caller review is needed, run `caller-packets` on that confirmation.
   Supply its output as `--caller-packets` and the new verdicts as
   `--second-elephant` to both `falsify-packets` and the final `confirm`.
3. Give a separate reviewer the `falsify-packets` output. Pass that file as
   `--falsify-packets` and its answers as `--falsifier` to `confirm`.
   The falsifier only rejects (`falsifier_rule: "reject-only"`): its `FP` drops a
   verified line, and its `UNCLEAR` keeps the line, marked `disputed: true`. On
   Q10, Q11 and Q12b, blind labels judged 35 of 39 such lines real, including all
   10 in fix hunks (in-sample; see `docs/RECALL_PRECISION.md`). Never copy first-pass IDs.
   `falsify.md` v4 treats public library API parameters as attacker-controlled
   (as `confirm.md` does), does not count a setting that only enables a feature
   as a trust boundary, and counts a guard only if it stops the bypass the hunter
   named.
   Add `--items --findings --score --workdir` (and the hunt index) to
   `falsify-packets` to widen each survivor to the caller pass's evidence:
   ±120 lines and every caller found. The falsifier's main reason for
   `UNCLEAR` is an unseen caller, so it should see what the caller pass saw.
4. `confirm` reports a `funnel`: cases with a family-matched lead on a fix
   hunk, cases verified, cases confirmed, and where the rest were lost
   (verifier `FP` or `UNCLEAR`, or falsifier `FP` on every verified fix-hunk line).
5. Keep the v2 confirmation and its input files together for `precision-packets`.
   Preserve the score and source index across stages. Use the registered commit
   for v1 receipts. A new run on previously reviewed cases is development evidence.

## Development record (spent cohorts only)

- Q8 (120 advisories, v3 then v4 on the same items): hunter fix-hunk hits 78 → 86, union 81 → 88; above chance 39.3 → 43.0 (hunk rule), 47.9 → 49.3 (deleted-line rule). v4's family-mapping note was written from Q8's misses, so this is in-sample.
- Q7 (119 advisories, v3 and v4 run fresh, out of sample for v4): hunter 84 vs 83, union 87 vs 87; above chance 49.9 vs 46.8 (hunk), 57.5 vs 57.1 (deleted-line); 4 cases gained and 5 lost, which is run-to-run noise. v4's prompt change did not carry over; it is kept for the template guidance the source scope needs, not as a measured recall gain.
