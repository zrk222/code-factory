# Q8 router, lead hunter and precision evidence

Outputs of the registered Q8 run ([plan](../fresh-test-plan-q8.json), [receipt](../heldout-recall-results-20261206-q8.json)). Packets that carry source code are not committed; their sha256 digests are in the receipt.

| File | What it is |
|---|---|
| `goldfish-verdicts.json`, `elephant-verdicts.json` | Merged router verdicts on the 820 top-15 sink-coverage lines (Claude Haiku, then Claude Sonnet on the 223 the goldfish did not rule out). |
| `router-evaluation.json` | `lead_router_cli.mjs evaluate`: reach, router order and the confirmed tier (76 lines). |
| `hunter-items.json`, `hunter-findings.json` | The 347 blinded files the hunter read (path, line count, digest, batch) and its merged answers (866 lines, Claude Opus, hunter.v3). |
| `hunter-evaluation.json` | `lead_hunter_cli.mjs evaluate`: every arm and union under the fix-hunk rule and the deleted-line rule, with chance expectations, on all 120 advisories and the 63 repository-disjoint ones. |
| `hunter-elephant-verdicts.json`, `hunter-confirmed.json` | The elephant's verdicts on all 866 hunter lines (Claude Sonnet) and the 268 it confirmed. |
| `precision-key.json` | All 310 confirmed lines (router and hunter, one entry per line), with their lanes; labels were joined to it only after the last label. |
| `precision-labels.json`, `final-labels.json` | Both blind labels and reasons (Claude Opus, Claude Sonnet), Claude Fable's adjudication of the 110 disagreements and unclear cases, and the final labels. |
| `confirmed-precision.json` | `lead_hunter_cli.mjs precision`: confirmed-line precision overall and per lane. |

Two batches were rerun under the plan's rule (same batch, same instructions), because the tools refused their first output: hunter batch 022 (one line past the end of a file) and hunter confirmation batch 010 (29 of 30 verdicts).
