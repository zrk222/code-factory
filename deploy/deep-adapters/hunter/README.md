# Lead hunter

A model reads each old-side file that a case's fix changed (ecosystem scope, no tests, no files the fix added), blind to the project, advisory, CWE and fix, and names up to 8 lines per file where a fix would most likely go (`hunter.md`). Its lines are review leads, like sink-coverage alerts: they are scored with the registered fix-hunk rule and are reported only after a second model confirms them.

- `hunter.md`: the hunter prompt (hunter.v3). One Claude Opus subagent per batch file.
- Second opinion: `lead_hunter_cli.mjs verify-packets` builds elephant packets (about 80 lines either side) for every hunter line; a Claude Sonnet subagent judges them with `../router/elephant.md` and `../router/memory.json`. `confirm` keeps the lines it calls TP.
- `labeller.md`, `adjudicator.md`: the confirmed-line precision protocol. Labellers see the line, its context and the suspected families, never which lane flagged it.

Every evaluation reports, beside the registered hunk rule, the deleted-line rule (a lead on a line the fix deleted) and a chance control: the hits expected if each arm's family-matching leads were placed at random over the same files. Dense lanes score well on the hunk rule partly by chance; the above-chance count and the deleted-line rule show how much is detection.
