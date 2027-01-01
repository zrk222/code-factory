# Code Factory

**Code Factory checks the code you’re about to commit and can show you a specific bug that slips past a passing test.** Use it in an existing Git project, assemble a feature from a brief, or let a passing staged check start the build. Local CLI audits are free and unlimited.

**[Core 0.56.8](https://github.com/zrk222/code-factory/releases/tag/v0.56.8) · 31 December 2026 · Python 3.11+**

[Try the demo](#try-the-checkout-example) · [Choose a workflow](#choose-a-workflow) · [See all seven bricks](#what-the-seven-bricks-do) · [Open Live](#follow-a-change-in-code-factory-live) · [Release status](#release-and-source-status)

## Try the checkout example

With [uv](https://docs.astral.sh/uv/) installed, try the bundled checkout example. It runs locally without a project, account or model key.

```sh
uvx --python 3.11 --from factoryline-code-factory==0.56.8 factory first-proof
```

A $60 order should ship free. The example breaks that rule. A test that checks only the return type still passes. The test that checks the customer’s outcome fails.

![First Proof shows a broken checkout passing the Boolean test and failing the free-shipping assertion.](assets/first-proof-live-demo.gif)

[Compare the two assertions](#run-the-demo-yourself) · [Try it in the browser](https://zrk222.github.io/code-factory/playground/#first-proof) · [Inspect the demo card](assets/first-proof-demo-proof-card.json) · [Verify it offline](#verify-a-proof-card-offline)

## Choose a workflow

Install the CLI once with Python 3.11 or newer. Run the next two commands at the root of a trusted Git project after staging a change.

Core 0.56.8 requires Python 3.11+. Python 3.10 cannot install this release.
An unpinned install on 3.10 can select the older 0.54.0 instead. Use the explicit
Python version below and check `factory --version`.

```sh
uv tool install --python 3.11 factoryline-code-factory
factory check --staged
factory first-proof --mine
```

The staged check reads the Git index offline. If no changes are staged, the check has nothing to review. First Proof runs project tests in a temporary copy. Only run those tests in a checkout you trust.

First Proof exits 1 when a test misses a deliberate break. The bundled example demonstrates this exit on purpose. Use `factory first-proof --mine --strict` to also fail CI on changed functions without a test.

| Your goal | Start here | What happens next |
| --- | --- | --- |
| Audit as you edit | `factoryd --panel` | Open the printed local link. Saves give advisory feedback. Staging checks the bytes you intend to commit. |
| Review a branch | `factory check --since origin/main` | On a clean checkout, review changed Git blobs with the base, head and diff recorded. |
| Assemble a feature | `factory assemble checkout` | Follow the named mission through its checks. Missing inputs and required decisions pause the work. |
| Audit and assemble | `factoryd --panel --assemble checkout` | A passing, nonempty staged check can start the mission once when the working tree matches. Watching continues during the build. |

Replace `checkout` with your feature name. If you plan to use Assembly, choose `uv tool install --python 3.11 'factoryline-code-factory[factory]'` at installation to include the companion tools.

[Set up a mission](PRODUCT_MISSIONS.md) · [Choose a workflow](START_HERE.md#choose-a-workflow) · [Watch an app go from brief to build in 88 seconds](https://zrk222.github.io/code-factory/sidecourt/)

For a new project, [start with a working app](APP_BUILDER.md). For an existing project, [review a change with your team](PROOF_REVIEW_WORKFLOW.md) and inspect the evidence with `factory studio --root .`.

## What you get from a change

A check tells you which files it covered, what it found and what to do next. Read the verdict with its scope.

| Result from `factory check` | What to do |
| --- | --- |
| **PASS** | Review the covered change. For stronger evidence, challenge its test. |
| **WARN** | Inspect the limitation before proceeding. A daily check can allow a commit with warnings. |
| **BLOCK** | Open the finding, repair it, stage the change and repeat the same check. |
| **INCOMPLETE** | Identify the missing input, unavailable worker or expired time budget. Restore it and rerun before relying on the result. |

For an individual finding, run `factory explain ID_PREFIX` with its ID. Preview supported repairs with `factory scan --fix --json`. Use `factory scan --fix` to review an edit before applying it, then inspect `git diff`. Use `factory undo` to restore the last supported change.

For broader review, run `factory scan --root . --json`. The default workspace scan budget is 90 seconds. If it expires, exit 5 means partial coverage. Check the remaining files and the `timing` record. In CI, use [a strict branch check](START_HERE.md#use-in-ci) when policy requires workspace evidence.

## What the seven bricks do

Live shows seven product bricks. Five Python distributions provide six local bricks.
The core includes FactoryLine and AppForge. The `[factory]` extra installs four
companion packages (SpecLine, ForgeLine, HSF and Prestige). RED-TEAM is a separate
optional hosted service. The public ProofLab fixture exercises five of those
seven bricks in 0.56.1.

| Brick | Question it answers | What you can inspect |
| --- | --- | --- |
| **Code Factory / FactoryLine** | Would a passing test catch this regression? | The changed files, findings, First Proof result and receipt. |
| **SpecLine** | What must the feature do? | Acceptance criteria and a challenge that checks whether a missing requirement is detected. |
| **ForgeLine** | Does the patch satisfy the approved scope? | Implementation checks, test evidence and gaps that need a decision. |
| **HSF** | What happens exactly at a limit? | A compiled decision table and boundary cases for prices, permissions or feature flags. |
| **Prestige** | Can people understand and operate the interface? | Design checks and a critique to compare against browser captures and keyboard behavior. |
| **AppForge** | Which mobile build and devices have evidence? | A [submission dossier](APPFORGE_SUBMISSION_ASSURANCE.md) with build, device, privacy and store evidence. Check [monetization](REVENUEFORGE.md) before you submit. |
| **RED-TEAM** | What did an authorized security review report? | Job status, redacted findings and retest reports through the [optional bridge](#red-team-reports). |

[Preview the tools](PREVIEW.md) · [Run the five-brick ProofLab example](#run-the-five-brick-workflow) · [Read the Prestige design review (PDF, 3 pages)](assets/prestige-design-review.pdf)

## Follow a change in Code Factory Live

Run `factory live --attach` and open the local URL beside your editor. In a second terminal, run `factory live -- factory check --staged`. **Bricks** shows the current handoff. **Open issues** takes you to the failed step. **Token meter** separates the current session from usage observed since installation in that editor.

<p align="center">
  <a href="assets/code-factory-live.png">
    <picture>
      <source media="(prefers-reduced-motion: no-preference)" srcset="assets/code-factory-in-action.png">
      <img src="assets/code-factory-live.png" width="560" alt="Code Factory Live shows Codex handing QA to ForgeLine with Check lit on the factory line">
    </picture>
  </a>
  <br><em>Live capture · Codex to ForgeLine · Time-lapse</em>
  <br><a href="assets/code-factory-in-action.png">Watch the line (animated PNG)</a> · <a href="assets/code-factory-live.png">See the full dashboard (still PNG)</a>
</p>

Start in **Factory** for guidance. Choose **Balanced** for more detail or **Senior** for a compact view of checks and evidence. If a brick turns red, use [Error replay](START_HERE.md#replay-a-failed-check) to inspect the failed command. Correct the cause and rerun it on the current change. A refresh alone cannot resolve a failure.

### How much context does an agent need?

**Lower API costs with shorter reports.** On one Codex installation, 1,590 briefs
contained **59,939,119 fewer tokens** than full reports. At $2 per million
input tokens, that could save **$119.88** if every brief replaced a full report.
[See the 30-day projection and pricing assumptions](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#api-cost-estimates).
Subscription quotas vary and fixed fees may stay the same.

<!-- cf-live-sample -->
Deterministic local checks use **zero model tokens**. Give your agent the brief first and open the full report when a finding needs investigation. The receipt identifies the inputs, verdict and coverage gaps.

| Measured reports | Full JSON | CF briefs | Fewer input tokens |
| --- | ---: | ---: | ---: |
| Codex · 62 | 2,030,478 | 18,840 | 2,011,638 |
| Claude Code · 25 | 144,619 | 7,429 | 137,190 |
| **85 distinct reports** | **2,172,470** | **26,219** | **2,146,251 (98.8%)** |

Both editors saw two identical reports. The total counts each shared report once. In [one tracked session](SAVINGS_TRACKER.md#tracked-session), three reports alone took **35,253 fewer input tokens** as briefs. These comparisons measure report size. Whole-session savings, fees and time saved were not measured. Agent conversations and optional model reviews still consume tokens.

[Recompute the sample](SAVINGS_TRACKER.md#codex-and-claude-code) · [Inspect the anonymized counts](CF_CONTEXT_SAMPLE.json)

## Who benefits

Choose the row that fits your next task. Both workflows use the same local receipts.

| # | 10 reasons for beginners | 10 reasons for senior engineers |
| ---: | --- | --- |
| 1 | Describe your shop in everyday language. Answer a few questions about what shoppers need. | Check staged Git content or a branch diff before spending CI time. |
| 2 | Use a smaller AI model for the cart. Check its totals against the same examples you’d use with a top model. | [Measure cold, repeat and edited scans](START_HERE.md#measure-scan-time) separately. |
| 3 | Turn “free shipping from $50” into examples for $49.99, $50 and $50.01. | Target a specific pytest node and challenge a boundary condition. |
| 4 | Break the rule in a temporary copy to see if your test notices. | Review severity, expiry and justification in [baseline policy](START_HERE.md#use-in-ci). |
| 5 | Learn by watching the [factory in action](PREVIEW.md#code-factory-live). Select a station to see what it checks. | Rehearse an [assertion repair](START_HERE.md#automatically-strengthen-one-missed-assertion) against an approved expectation. |
| 6 | Get a warning before you accidentally share a private server key. | Trace a failed command to its scope and receipt before rerunning it. |
| 7 | Give your AI a shorter report. [See the millions of tokens left out of the reports in our sample](SAVINGS_TRACKER.md#three-editor-checkpoint). | Verify a compiled decision table at the exact approval threshold. |
| 8 | Check whether shoppers can read the total and find the checkout button. | Review [runtime checks](RUNTIME_ASSURANCE.md) and [language coverage](START_HERE.md#polyglot-coverage) to identify missing workers. |
| 9 | Try a coupon and check that shipping still works the way you intended. | Audit the [98.8% report-size reduction](SAVINGS_TRACKER.md#codex-and-claude-code) against the original counts. |
| 10 | Hand a teammate the plan and test results so they can build on your prototype. | Bind PR evidence to the reviewed revision and [verify receipt history](PROOF_CONTINUITY_LEDGER.md#portable-audit-review). |

## Use your editor or agent

- **Codex and Claude Code** can use local checks and return compact evidence. In Claude Code a positive foreground check is required for the CF VERIFIED stamp. [Agent setup](AI_CLIENTS.md)
- **VS Code and JetBrains** put findings and review actions alongside the code. [VS Code setup](../editors/vscode/README.md) · [JetBrains setup](../editors/intellij/README.md)
- **T3 Code** can tie the Live handoff to the current worktree and thread checkpoint. A mismatch invalidates the link. [T3 setup](T3_CODE.md#use-live-evidence-with-the-current-t3-thread)
- **OpenCode and other MCP clients** can request local evidence for the next task. [OpenCode plugin](../plugins/code-factory-opencode/README.md) · [MCP tools](MCP.md)
- **GitHub reviewers** can inspect the change, a proof summary and the checks still missing from a PR. [GitHub proof review](GITHUB_PROOF_REVIEW.md)

### From a local check to a decision in Muse

[Muse Code](MCP_REGISTRY.md#code-factory-in-muse) offers six local tools. Start with `/verify-work` for the receipt, findings and next step. The hosted connector reads summaries you authorize. Ask which commit was checked and which checks are missing. A read receipt records the response. Your team controls changes, payments and releases. [Explore the seven outcomes](https://cf.wizeme.app/meta-connector/#outcomes)

### RED-TEAM reports

The optional [RED-TEAM bridge](EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) connects to a private **25-tool MCP security suite**. Local audits work without a service key. The [offline quick start](START_HERE.md#red-team-quick-start) uses a synthetic job to test the connection. Tool availability alone says nothing about detection accuracy.

**Free basic audit and two free deep reports per agent key.** The service stays private to limit misuse. Authorized reviews only. [Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request)

## Release and source status

[Check Core 0.56.8 availability on PyPI](https://pypi.org/project/factoryline-code-factory/0.56.8/). Live paid redemption and production tenant isolation remain unverified.

**Claude Code workaround for 0.56.2.** If a push leaves only new Governor files, add the following patterns to the file printed by `git rev-parse --git-path info/exclude`. Rerun the same `factory check --since` command and review any other changes separately. The [0.56.4 patch](../CHANGELOG.md) handles these paths automatically.

```gitignore
/.factory/governor_state/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].json
/.factory/ontology.sqlite3
/.factory/ontology.sqlite3-wal
/.factory/ontology.sqlite3-shm
/.factory/ontology.sqlite3-journal
/.factory/shadow_ledger.sqlite3
/.factory/shadow_ledger.sqlite3-wal
/.factory/shadow_ledger.sqlite3-shm
/.factory/shadow_ledger.sqlite3-journal
```

Run `factory --version` before comparing your installation with the repository. Python 3.10 can resolve an unpinned install to 0.54.0.

The core 0.56.8 `[factory]` extra pins SpecLine 0.6.1, ForgeLine
0.10.10, HSF 0.6.1 and Prestige 0.9.1. The companion packages keep their own versions. The published
ProofLab fixture exercises ForgeLine in Python. Its optional TypeScript lanes
remain unverified in the shipped build.

In 0.56.1, linked worktrees reuse unchanged Git pointers when checking for open failures. [T3 Inbox](T3_CODE.md) can show a recorded First Proof miss as one question to review.

| Area | In 0.55.0 | Changes in 0.56.0 |
| --- | --- | --- |
| Python scans | Prewarm with `factoryd --panel --prewarm`. Policy is evaluated again when you scan. A source edit can invalidate reuse across the workspace. | [#905](https://github.com/zrk222/code-factory/pull/905) can reuse verified clean results for unchanged, self-contained modules after an edit. |
| First Proof | First Proof can challenge a comparison in a helper called by a wrapper in the same file. A crash caused solely by returning `None` cannot earn `CAUGHT` in `--mine`. | [#908](https://github.com/zrk222/code-factory/pull/908) keeps distinct tests of the same function within the search budget. |
| Claude Code | A failed command or a no-op cannot earn the verification stamp. | [#904](https://github.com/zrk222/code-factory/pull/904) names the `FACTORY_CLAUDE_HOOKS=off` option when an edit is denied. The strict Stop hook remains active. |
| Paired review | `factory counterexample review` checks supplied judgments against the current Python source. | [#906](https://github.com/zrk222/code-factory/pull/906) recognizes concrete command and Windows path examples. |

For a new project, start with `factory status`. In Codex, [Plan Mode and Intake Grill](INTAKE_GRILL.md#codex-plan-mode) can turn a confirmed brief into a review plan. Live keeps the last meaningful result through empty checks. Verification stays scoped to the repository that ran the check.

See the [changelog](../CHANGELOG.md) and [PyPI package](https://pypi.org/project/factoryline-code-factory/). For detection accuracy, the [published local SWE-bench review](RECALL_PRECISION.md#local-swe-bench-functional-review) used two Codex reviews per case. Both identified the same line removed by the fix in 83 of 100 original cases. They also flagged 2 of 40 repairs (5%), missing the target of less than 5%. Independent held-out recall and false-positive rates remain unverified.

The local SWE-bench review measures the exposed development panel, and advisory
review results use model labels. The registered human precision audit stands at
0 of 60 labels. Q16 remains unscored. Workspace scan false-positive rates on
healthy repositories remain unmeasured. See [recall and precision methods](RECALL_PRECISION.md).

## Run the demo yourself

Run `factory first-proof` after installation. Compare the two assertions in the bundled Python example.

```python
assert isinstance(free_shipping(60), bool)  # Still passes when shipping is always charged.
assert free_shipping(60) is True            # Catches that break.
```

For your own tests, use `factory first-proof --mine` or `factory first-proof --test path/to/test_file.py::test_name`. If the break survives, add a check for the missing behavior and rerun the same test. [JavaScript example](../examples/first-proof-js) · [TypeScript example](../examples/first-proof-ts)

## Verify a proof card offline

From a trusted copy of this repository, use Python 3.11 or newer. This verifies the published demo card without installing Code Factory or executing project tests.

```sh
python -I -S scripts/verify_release_preflight.py proof-card docs/assets/first-proof-demo-proof-card.json --expected-sha256 bcc96af85b57e243bf03133064b51ee2b8203928c37bb2becce2023bd14411ea
```

Expect `CARD_DIGEST_MATCH` and `HOLLOW_TEST_DETECTED`. The card is intact and records a missed break. For your own review, share the card digest separately through a trusted channel. A matching digest alone cannot identify the operator or prove the whole product correct.

<span id="run-the-five-brick-workflow"></span>

## Run ProofLab with five of the seven bricks

The [ProofLab fixture](../examples/prooflab) exercises five of the seven bricks. SpecLine defines the rule, ForgeLine checks the implementation, HSF compiles the decision table, Prestige checks design evidence and FactoryLine verifies the combined record. This example needs neither a mobile build nor the private security service.

From this repository’s root, run the isolated example with uv.

```sh
uv run --isolated --no-project --python 3.11 --with 'factoryline-code-factory[factory]==0.56.8' python -I scripts/prooflab_e2e.py
```

Look for `"verified": true` and `"cases_passed": 5`. The case `approval-at-threshold` shows why the boundary matters. Changing `>= 75` to `> 75` incorrectly denies an applicant who scored exactly 75. [Inspect the runner](../scripts/prooflab_e2e.py)

### Prestige in practice

The [three-page design review](assets/prestige-design-review.pdf) compares two phone captures. The source audit scored 93/100, yet strict critique found three issues. The reviewer checked keyboard access and whether a score change affected the rendered example. [Explore the design workflow](PRESTIGE_DESIGN.md)

## WMM built with Code Factory

![WMM product walkthrough preview.](https://zrk222.github.io/code-factory/deploy/huggingface/cf-story-v5-poster.jpg)

[Watch the 57-second WMM story with sound](https://zrk222.github.io/code-factory/deploy/huggingface/cf-story-v5-narrated.mp4). This walkthrough uses illustrative data.

### Matching findings across scans

Compare the old and new IDs on the same source revision. In JSON, map `legacy_finding_id` to `finding_id`. In SARIF, map `partialFingerprints.factoryFindingLegacy/v1` to `partialFingerprints.factoryFinding/v1`. Migrate a suppression only on a unique match. Review ambiguous matches and unavailable revisions manually.

The current ID binds the rule, file path, enclosing symbol, normalized span and occurrence number among identical matches. Comments and blank lines above a match preserve it. Renames, changes to the flagged code and new identical occurrences can change it. Source changes still change the scan receipt. Native workers retain their own identities under `factoryNativeIdentity/v1`.

[Start a check](START_HERE.md) · [Plan a feature](PRODUCT_MISSIONS.md) · [Inspect the evidence](RECALL_EVIDENCE.md#held-out-benchmark-methodology)
