# Lead hunter

A model reads each old-side file that a case's fix changed (no tests, no files the fix added), blind to the project, advisory, CWE and fix, and names up to 8 lines per file where a fix would most likely go (`hunter.md`). Its lines are review leads, like sink-coverage alerts: they are scored with the registered fix-hunk rule and are reported only after a second model confirms them.

- `hunter.md`: the hunter prompt (hunter.v4). One Claude Opus subagent per batch file. v4 adds template guidance and a family-mapping note, and lets `also` name up to two more families.
- Scope. By default the hunter reads the ecosystem-language files the recall harness scores (`packets --score S --workdir W`). With `--hunt-index I --hunt-workdir H` it reads the source scope from `scripts/hunt_sources.mjs fetch`: every source and template type a fix changed, whatever the ecosystem (Go/PHP/Java templates, Kotlin, and so on). `evaluate` then reports the source scope as the primary figure and the ecosystem scope beside it (`ecosystem_scope`), from the same answers; static arms keep their harness score rows. Q9 registers the source scope as primary.
- Second opinion: `lead_hunter_cli.mjs verify-packets` builds elephant packets (about 80 lines either side) for every hunter line; a Claude Sonnet subagent judges them with `../router/elephant.md` and `../router/memory.json`. `confirm` keeps the lines it calls TP.
- `labeller.md`, `adjudicator.md`: the confirmed-line precision protocol. Labellers see the line, its context and the suspected families, never which lane flagged it.

Every evaluation reports, beside the registered hunk rule, the deleted-line rule (a lead on a line the fix deleted) and a chance control: the hits expected if each arm's family-matching leads were placed at random over the same files. Dense lanes score well on the hunk rule partly by chance; the above-chance count and the deleted-line rule show how much is detection.

## Development record (spent cohorts only)

- Q8 (120 advisories, v3 then v4 on the same items): hunter fix-hunk hits 78 → 86, union 81 → 88; above chance 39.3 → 43.0 (hunk rule), 47.9 → 49.3 (deleted-line rule). v4's family-mapping note was written from Q8's misses, so this is in-sample.
- Q7 (119 advisories, v3 and v4 run fresh, out of sample for v4): hunter 84 vs 83, union 87 vs 87; above chance 49.9 vs 46.8 (hunk), 57.5 vs 57.1 (deleted-line); 4 cases gained and 5 lost, which is run-to-run noise. v4's prompt change did not carry over; it is kept for the template guidance the source scope needs, not as a measured recall gain.
