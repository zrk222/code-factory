# Paired Savings Tracker

Code Factory 0.22 records exact baseline-versus-Factory observations and
computes signed savings without filling in missing measurements.

## API cost estimates

A reviewer can start with the verdict, see which inputs were checked, and open
the full report only for findings that need investigation. The receipt stays
available locally. These figures compare the two ways of sending that evidence.

### One Codex installation

| Checkpoint (UTC) | Distinct reports | Full report tokens | Brief tokens | Fewer tokens |
|---|---:|---:|---:|---:|
| [Dec 26, 2026 at 12:04:44](CF_EDITOR_CHECKPOINT.json) | 1,034 | 19,348,907 | 302,604 | 19,046,303 |
| Dec 29, 2026 at 08:37:36 | 1,499 | 53,662,317 | 427,170 | 53,235,147 |
| Dec 30, 2026 at 01:25:22 | 1,590 | 60,396,990 | 457,871 | 59,939,119 |

The latest briefs were **99.24% shorter** in aggregate. From December 26
to December 30, over 85 hours, 20 minutes and 38 seconds, the meter added
556 distinct reports and **40,892,816 fewer report tokens**. Repeated reports count once. This was a busy test period on one machine.
We keep each editor separate because reports can overlap.

### What those tokens could cost

If your agent would send each full report once and sends only the brief instead,
you avoid paying for the difference on a metered API. Multiply the omitted
tokens by the applicable price per million and divide by 1,000,000.

| API use | USD per million | Since install | During the interval | 30 days at this pace |
|---|---:|---:|---:|---:|
| GPT-6.2 Sol, short input | $2 | $119.88 | $81.79 | $689.98 |
| GPT-6.3 Astra, short input | $8 | $479.51 | $327.14 | $2,759.92 |
| GPT-6.3 Astra, long input | $16 | $959.03 | $654.29 | $5,519.85 |
| GPT-6.3 Astra, long input written to a 12-hour cache | $40 | $2,397.56 | $1,635.71 | $13,799.62 |

These are separate [OpenAI API pricing](https://developers.openai.com/api/docs/pricing)
examples. Use the $40 row only for qualifying long-context cache writes.
Cached reads have their own rate. The 30-day projection uses the increase
between the December 26 and December 30 checkpoints,
40,892,816 × 2,592,000 / 307,238, or about **344,990,460 fewer report tokens**. It assumes the same workload every day.

Your actual savings depend on which reports reach the model, follow-up requests,
cache hits and negotiated rates. Subscription quotas and reset periods vary.
Smaller prompts may stretch a quota without changing a fixed monthly fee.
The meter measures report length. It does not read invoices or measure hours
saved or defects prevented.

**What can you do with the extra tokens saved?** Give your reviewer the
failing test and the relevant diff, then open the full trace if needed.

## Three editor checkpoint

Checkpoint taken 2026-12-26 12:04:44 UTC on the local working tree based on `f4f40a93d`. [Download the aggregate readings](CF_EDITOR_CHECKPOINT.json).

| Editor | Last report (UTC) | Reports since install | Full tokens | Brief tokens | Fewer | Reduction | Increase in gap since 0.56.1 |
|---|---|---:|---:|---:|---:|---:|---:|
| Codex | 2026-12-26 12:03:53 | 1,034 | 19,348,907 | 302,604 | 19,046,303 | 98.44% | +14,559,684 |
| Claude Code | 2026-12-23 15:20:01 | 691 | 2,910,955 | 259,769 | 2,651,186 | 91.08% | +2,878 |

Most recent session with reports in each editor. Codex had 975 reports (19,147,344 full vs 287,987 brief, 18,859,357 fewer). Claude Code had 84 reports (124,924 full vs 31,690 brief, 93,234 fewer).

The Codex, Claude Code and Antigravity MCP adapters returned the same two reports. Using the briefs took **3,116 tokens** instead of **5,247**, saving **2,131 tokens of context (40.6%)** for the pair. The adapter test compared AppForge and Mission Control using compact, sorted JSON and o200k_base. Each adapter surfaced the open failure before Assembly. There is no verified native Antigravity session total.

Each editor counts a distinct report once. Reports can overlap across editors. Keep the totals separate. Local deterministic checks can run without a model. These numbers measure report length. Actual model usage and billing depend on what you send.

## Release 0.56.1

A second reading at 15:16 UTC on December 23, 2026 tracks the same installation as the [0.56.0 checkpoint](#release-0560). Since 14:42 UTC, Codex added seven reports and Claude Code added eight. The table compares each full JSON report with its brief. A brief leaves out details you can reopen locally.

| Editor | Distinct reports since install | Full tokens | Brief tokens | Fewer tokens | Reduction | Change since 14:42 |
|---|---:|---:|---:|---:|---:|---:|
| Codex | 462 | 4,630,493 | 143,874 | **4,486,619** | 96.89% | +9,622 |
| Claude Code | 689 | 2,907,284 | 258,976 | **2,648,308** | 91.09% | +5,549 |

Each editor counts a report once. Editors can share reports, so keep the rows separate. Local deterministic checks can run without an LLM. These differences measure report length. Actual model usage and billing depend on what you send.

## Release 0.56.0

These two readings come from the same local meter. From 04:36 to 14:42 UTC, Codex added 113 distinct reports and the gap between full reports and briefs grew by **696,205 tokens**. Claude Code added 223 reports and the gap grew by **620,219 tokens**. Each editor counts a report once even when you reopen it.

### How much shorter were the reports?

A local check can run without calling an AI model. When you want help, you can give your assistant a short summary and open the full report only when you need the details. Here is what the Code Factory meter recorded on one development machine on December 23, 2026.

| UTC | Editor | Distinct reports since install | Full tokens | Brief tokens | Fewer tokens | Reduction |
|---|---|---:|---:|---:|---:|---:|
| 04:36 | Codex | 342 | 3,880,256 | 99,464 | 3,780,792 | 97.44% |
| 14:42 | Codex | 455 | 4,617,865 | 140,868 | **4,476,997** | 96.95% |
| 04:36 | Claude Code | 458 | 2,185,785 | 163,245 | 2,022,540 | 92.53% |
| 14:42 | Claude Code | 681 | 2,898,916 | 256,157 | **2,642,759** | 91.16% |

**Most recent sessions with a brief at the final checkpoint**

- Codex — 403 reports, 4,421,467 full tokens and 127,815 brief tokens. That is 4,293,652 fewer (97.11%).
- Claude Code — 102 reports, 383,226 full tokens and 38,908 brief tokens. That is 344,318 fewer (89.85%).

These sessions are included in the totals. Reports can overlap across editors. The difference measures text you can leave out of an AI conversation. It does not measure total usage, billed savings or a daily guarantee.

<!-- cf-live-sample -->
## Codex and Claude Code

**2,146,251 fewer report tokens (98.8%)** across 85 distinct reports. During work on Code Factory 0.55.0, we measured the same results in two formats. Compact JSON took 2,172,470 tokens. The corresponding CF briefs took 26,219.

| Editor | Reports | Full JSON | CF brief | Tokens saved | Reduction |
| --- | ---: | ---: | ---: | ---: | ---: |
| Codex | 62 | 2,030,478 | 18,840 | 2,011,638 | 99.1% |
| Claude Code | 25 | 144,619 | 7,429 | 137,190 | 94.9% |
| Overlap between editors | 2 | 2,627 | 50 | 2,577 | 98.1% |
| **Distinct reports** | **85** | **2,172,470** | **26,219** | **2,146,251** | **98.8%** |

**Where the savings come from.** The deterministic local audit runs without calling an LLM and uses zero model tokens. Your agent can read a short brief first and request the full report only when needed. The receipt ties the result to its inputs and records which checks ran and which remain incomplete. A receipt proves what was checked within that scope. It cannot guarantee that the code has no defects.

**How we counted.** At 04:56:24 UTC on 21 December 2026 we read the local meter for one Codex session and two Claude Code sessions. The meter uses `o200k_base` for both formats. It counts each report and brief pair once by content digest. Both editors saw two identical pairs, so the combined total subtracts 2,577 shared tokens once. The [anonymous counts](CF_CONTEXT_SAMPLE.json) under `editors.pairs` let you recompute every row. They contain no source, prompts or session IDs.

**What this measures.** These are input tokens avoided when you supply the brief instead of the full JSON. Agents and optional model-assisted reviews still use tokens. Whole-session usage reductions, provider charges and time saved were not measured.

[Find the token meter in Live](PREVIEW.md#code-factory-live). The screenshot shows a later reading from one Codex session. The table above combines distinct reports across both editors at the recorded cutoff.

## Tracked session

| Report | Compact JSON | CF brief | Tokens saved | Verdict retained |
| --- | ---: | ---: | ---: | --- |
| Architecture at `93d26b99` | 17,520 | 249 | 17,271 | HEALTHY |
| Architecture at `ea93645a` | 17,593 | 249 | 17,344 | HEALTHY |
| PR check at `ea93645a` | 1,011 | 373 | 638 | BLOCK |
| **Total** | **36,124** | **871** | **35,253** | **3 of 3** |

On 20 December 2026, from 10:56 to 12:44 UTC, the three CF briefs used **97.6% fewer input tokens** than the corresponding compact JSON reports. The blocked check stayed blocked in its brief. Full reports retain the details needed for investigation.

Measured locally with `tiktoken 0.12.0` and `o200k_base`, using each distinct report once. The first report had two local paths normalized. The two later reports account for 17,982 tokens in the Live viewer. The comparison covers report input size only. Cache hits received no credit. Whole-session token savings and changes in provider charges are unknown.

[Download the counts and SHA-256 digests](CF_CONTEXT_SAMPLE.json).
Each input is sorted compact JSON. Each brief is either the exact text
returned by the architecture summary or the corresponding Live check
projection in sorted compact JSON. We counted both with `encode_ordinary`.
The first two briefs retained the budget decision, module grades and next
action. The third retained the scope, verdict, lane count and receipt digest.
The sample contains no source text, prompts, usernames or host counters.
You can check the arithmetic from the public counts. Repeating the token
count on the original bytes requires the local reports.

## Record a pair

```bash
factory savings record checkout-2026-07-25 --root . \
  --baseline-elapsed-ms 600000 --factory-elapsed-ms 300000 \
  --baseline-tokens 12000 --factory-tokens 8000 \
  --baseline-cost-usd 6.00 --factory-cost-usd 4.00
```

Each receipt is stored atomically under `.factory/savings/`. Reusing a pair ID
is refused unless `--replace` is explicit. Pair IDs cannot traverse outside the
workspace receipt directory.

The calculations are:

- `saved = baseline - Factory`
- `savings rate = saved / baseline`
- `productivity gain = baseline elapsed / Factory elapsed - 1`

Negative values are valid regressions and are never clamped. A metric stays
`null` if either observation is missing or its denominator is zero.

## Prove equivalent outcomes

Time reduction alone does not prove productivity. To calculate productivity
gain, explicitly attest equivalent outcomes and bind the receipt to a local
evidence file:

```bash
factory savings record checkout-proven --root . \
  --baseline-elapsed-ms 600000 --factory-elapsed-ms 300000 \
  --equivalent-outcome --evidence .factory/receipts/verification.json
```

The private receipt stores the evidence file's SHA-256 digest. Code Factory
does not inspect the evidence semantics, make an equivalence claim for you, or
execute either workflow.

## Export a public report

```bash
factory savings report --root . --out savings-public.json
```

The `factory.savings-report.public.v1` export contains pair counts, exact
aggregate totals, weighted savings rates, and proven-productivity coverage. It
omits pair identifiers, evidence paths, evidence digests, and individual
baseline or Factory observations. The report is also visible in Factory
Studio's Savings view and in the VS Code and JetBrains editor integrations.

Treat a public sample as evidence only for the recorded observations. It does
not establish causality, generalize to other projects, or prove equivalent
quality when productivity remains withheld.
