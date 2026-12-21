# Code Factory

**Audit existing code** with a local staged check. **Assemble a new feature** from a brief, test the business rules and review the design. **Do both** when a passing staged check should start a named mission.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

[Choose a workflow](START_HERE.md#choose-a-workflow) for a guided first run or a compact review of timings, findings and missing coverage.

[Watch an app go from brief to build in 88 seconds](https://zrk222.github.io/code-factory/sidecourt/) ·
[Preview the tools](PREVIEW.md) · [Read the Prestige design review (PDF, 3 pages)](assets/prestige-design-review.pdf)

## What you get from a change

<!-- cf-live-sample -->
**Run the audit locally. Send your agent the brief.** Code Factory’s deterministic local checks use **zero model tokens**. The receipt records what ran, the inputs, the verdict and any gaps. Open the full report when you need the details.

Across 85 distinct reports from Codex and Claude Code, CF briefs took **26,219 tokens** versus **2,172,470** for full JSON. That’s [2,146,251 fewer report tokens (98.8%)](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#codex-and-claude-code). Agents and optional model reviews still use tokens.

**A shorter handoff.** In [one tracked session](SAVINGS_TRACKER.md#tracked-session),
two architecture reports and one PR check took 36,124 tokens in compact JSON.
Their briefs took 871, saving **35,253 input tokens**. The PR brief still
flagged the missing evidence. Open the full report to investigate.

- **Before coding**, turn a requirement into an acceptance check with SpecLine.
  Ask ForgeLine to challenge a patch against that scope. For business rules,
  HSF records the source table, compiled artifact and tested boundary cases.
- **During review**, use FactoryLine to scan the diff and challenge a passing
  test. Track active files and handoffs in Live. Trace a changed result to
  its inputs in Graph Ops before deciding whether to accept a repair.
- **Before delivery**, compare Prestige findings with what a person can
  actually see and operate. AppForge collects evidence for the build and
  device under review. A missing test or device run stays visible.

[![First Proof demo. A broken checkout passes the Boolean check and fails the free-shipping assertion.](assets/first-proof-live-demo.gif)](#run-the-demo-yourself)

[Try the checkout in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) ·
[Download Code Factory](https://github.com/zrk222/code-factory/releases/latest) ·
[Browse the source and star the repo](https://github.com/zrk222/code-factory)

## Follow a change in Code Factory Live

Use **Bricks** to see which tool is working, **Open issues** to find a
failed step and **Token meter** to compare matched runs. Start with
[`factory live --attach`](START_HERE.md#read-the-current-change-in-live).

<p align="center">
  <a href="assets/code-factory-live.png"><img src="assets/code-factory-live.png" width="520" alt="Code Factory Live shows Codex handing QA to ForgeLine, the token meter, all seven bricks and the proof trail"></a>
  <br><em>Live capture · Codex to ForgeLine · Select to enlarge</em>
</p>

## From a local check to a decision in Muse

**Muse Code** brings six local tools to the workspace. Start with
`/verify-work` to see the current receipt, finding counts, gaps and next
step. A green test can still miss a broken rule. Follow up with First Proof
in the trusted checkout to challenge that test.

**Meta’s hosted connector** reads summaries you have chosen to share.
Ask which commit was audited, which checks were missing and what to
verify after a repair. A read receipt records the response. Your team
keeps authority over changes and releases.

[Explore the seven outcomes](https://cf.wizeme.app/meta-connector/#outcomes) ·
[Set up Muse Code](MCP_REGISTRY.md#code-factory-in-muse)

## Run the demo yourself

The original checkout gives a $60 order free shipping. Code Factory swaps in
a broken implementation that always charges for shipping. Both versions
return a Boolean, so the weak test passes. The test that asserts free shipping
for that order fails on the broken version.

```sh
uvx --python 3.11 --from factoryline-code-factory==0.53.0 factory first-proof
```

This command runs the bundled example locally and writes a proof card under
`.factory/`. The animation preserves the recorded 0.52.6 demonstration.
[Inspect the shareable demo card](assets/first-proof-demo-proof-card.json).

In your own trusted Python project with pytest, run
`uvx --from factoryline-code-factory factory first-proof --mine`. If the
broken version still passes, add an assertion for the missed behavior and
rerun the specific test with `factory first-proof --test <file>::<test>`.

## Verify a proof card offline

A teammate can check the card without installing Code Factory or running your
project. From a trusted checkout, use Python 3.11 or newer and the example's
published card digest.

```sh
python -I -S scripts/verify_release_preflight.py proof-card docs/assets/first-proof-demo-proof-card.json --expected-sha256 bcc96af85b57e243bf03133064b51ee2b8203928c37bb2becce2023bd14411ea
```

The expected result is `CARD_DIGEST_MATCH` **and** `HOLLOW_TEST_DETECTED`.
The example is intact. Its test still missed a broken checkout.

For a PR, send the JSON card and share its `card_sha256` separately through a
trusted channel. Use the card digest in that command, not the file checksum.
Pair the original card with the card from the repaired test. Ask the reviewer
to compare which behavior changed and reproduce the check on the same commit.
The digest alone cannot establish who ran the test or prove the product works.

[Verify an ordered history of receipts](PROOF_CONTINUITY_LEDGER.md#portable-audit-review)
or [inspect how benchmark misses are counted](RECALL_EVIDENCE.md#held-out-benchmark-methodology).

## Run the five-brick workflow

The [ProofLab fixture](../examples/prooflab) shows how these tools work
together. A score of exactly 75 should approve. The compiled rule passes all
five cases. Changing `>= 75` to `> 75` makes that boundary case return
`DENIED`. The fixture catches that regression and verifies the Factory
Passport that collects the results.

From the repository root, with [uv](https://docs.astral.sh/uv/) installed:

```sh
uv run --isolated --no-project --python 3.11 --with 'factoryline-code-factory[factory]==0.53.0' python -I scripts/prooflab_e2e.py
```

Look for `"verified": true`, `"cases_passed": 5` and the reported decision
divergence for `approval-at-threshold`. The script runs in a temporary
workspace. [Inspect the runner](../scripts/prooflab_e2e.py).

| Brick | What it contributes |
| --- | --- |
| **SpecLine** | Turns intent into acceptance criteria and checks that the spec validator rejects a planted gap. |
| **ForgeLine** | Checks the implementation and tests against the approved spec. Its challenge checks that missing tests are detected. |
| **HSF** | Compiles decision tables such as access, pricing or feature flags. ProofLab tests the compiled artifact and challenges the approval boundary. |
| **Prestige** | Checks design rules and proves the token and design checks can catch a change. |
| **FactoryLine** | Links stage receipts in one proof trace, challenges evidence integrity and verifies the Factory Passport. |

Use **AppForge** inside FactoryLine when the target is an app release. It
collects build, device and store evidence for review. The [AppForge guide](APPFORGE_SUBMISSION_ASSURANCE.md)
shows that separate release workflow.

### Prestige in practice

The [design review](assets/prestige-design-review.pdf) compares two phone
captures of one page. Its source audit scored 93/100, while strict critique
failed on three deterministic issues. The reviewer also checked whether
keyboard users could open each finding and whether a score change altered
the rendered example. Page three turns these observations into proposed
acceptance tests. [Explore the design workflow](PRESTIGE_DESIGN.md).

### RED-TEAM · 25-tool MCP security suite

The optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) checks whether the private service lists all 25 tools. Track a job in Code Factory Live, retrieve its brief and compare redacted reports in Graph Ops. Local proof works without a service key.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request).

## Who benefits

| Who | Why it helps |
| --- | --- |
| **Teams reviewing AI-assisted changes and owners of CI** | Reproduce a missed test in a PR and see which required checks still lack evidence. [GitHub proof review](GITHUB_PROOF_REVIEW.md) |
| **Staff engineers and teams with an audit or release bar** | Use local receipts, Graph Ops and applicable provenance to explain what was checked and who decides what ships. [Proof review workflow](PROOF_REVIEW_WORKFLOW.md) |
| **Founders and small product teams** | Keep acceptance checks, business rules, design and delivery tied to one outcome. [Product Missions](PRODUCT_MISSIONS.md) |
| **Polyglot teams** | Start with the [JavaScript example](../examples/first-proof-js) or [TypeScript example](../examples/first-proof-ts), then use the runtime and worker appropriate to your language. [Quick start](START_HERE.md) |
| **T3 Code and coding-agent users** | Follow the mission and its checkpoint-bound proof alongside the linked worktree. [T3 setup](T3_CODE.md) |

Code Factory fits teams that can act on a failed or incomplete check. Its
security lanes have different coverage and review requirements. See the
[measured recall and precision](RECALL_PRECISION.md) when evaluating scanner
fit. Your team controls approvals, merges and releases.

## Choose your starting point

- **Build or extend a product:** [Product Missions](PRODUCT_MISSIONS.md) for requirements and work slices; [App Builder](APP_BUILDER.md) for a starter app.
- **Audit a project:** [install and run](START_HERE.md) `factory scan --root .`. Add `--static-only` for a quick Python source review.
- **Review AI-written changes:** use [Proof Review](PROOF_REVIEW_WORKFLOW.md), then inspect with `factory studio --root .` or [GitHub checks](GITHUB_PROOF_REVIEW.md).
- **Check design or behavior:** use [Prestige design review](PRESTIGE_DESIGN.md) or configure [runtime checks](RUNTIME_ASSURANCE.md).
- **Prepare a mobile release:** use [AppForge release evidence](APPFORGE_SUBMISSION_ASSURANCE.md) and [RevenueForge monetization checks](REVENUEFORGE.md). These don't submit to stores.

## Example: WMM, built with Code Factory

[![Watch WMM: from intent to a product you can inspect.](https://zrk222.github.io/code-factory/deploy/huggingface/cf-story-v5-poster.jpg)](https://zrk222.github.io/code-factory/deploy/huggingface/cf-story-v5-narrated.mp4)

[▶ Watch the WMM story · 57 seconds · sound](https://zrk222.github.io/code-factory/deploy/huggingface/cf-story-v5-narrated.mp4)

*Example data. Illustrated process.*

![SpecLine: requirements and checks. ForgeLine: scoped changes and tests. FactoryLine: evidence and human review.](assets/overview-workflow.svg)

[Start here](START_HERE.md)

### Matching findings across scans

For static scan findings, save the old and new IDs together on the **same
source revision**. In JSON the mapping is `legacy_finding_id` → `finding_id`.
In SARIF use `partialFingerprints.factoryFindingLegacy/v1` →
`partialFingerprints.factoryFinding/v1`. Migrate suppressions only on a unique
match. If the old revision is unavailable or a match is ambiguous, review it
manually. Historical receipts remain unchanged.

The current ID binds the rule, file path, enclosing symbol, normalized span
and occurrence number among identical matches. Comment-only edits and blank
lines above a match preserve that ID. A file rename, symbol change or edit to
the flagged code can change it. Adding an identical occurrence can renumber
later duplicates. Source changes still change the scan receipt. Native workers
retain their own identities under `factoryNativeIdentity/v1`.
