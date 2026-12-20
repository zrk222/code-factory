# Paired Savings Tracker

Code Factory 0.22 records exact baseline-versus-Factory observations and
computes signed savings without filling in missing measurements.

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
