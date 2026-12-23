# Code Factory

[![PyPI](https://img.shields.io/pypi/v/factoryline-code-factory?color=2563eb&label=PyPI)](https://pypi.org/project/factoryline-code-factory/)
[![Python](https://img.shields.io/pypi/pyversions/factoryline-code-factory?color=0f766e)](https://pypi.org/project/factoryline-code-factory/)
[![CI](https://github.com/zrk222/code-factory/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zrk222/code-factory/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-b45309)](LICENSE)

**Your tests pass. Would they catch a broken feature?**
Stage an edit in a trusted Git project. Check it locally, then see whether
a passing test would catch a deliberate change to your code.

**Python 3.11 or newer is required for core 0.56.0.** Python 3.10 cannot
install this release. An unpinned install on 3.10 can select the older 0.54.0
instead. Use the explicit Python version below and check `factory --version`.

```sh
uv tool install --python 3.11 factoryline-code-factory
factory check --staged
factory first-proof --mine
```

The last command runs project tests. For a self-contained example, run
`factory first-proof`. Local checks are free and unlimited.

[![First Proof demo. A broken checkout still passes a Boolean check. The free-shipping assertion catches the same break.](docs/assets/first-proof-live-demo.gif)](docs/OVERVIEW.md#run-the-demo-yourself)

You can **audit a change**, [**assemble a feature**](https://github.com/zrk222/code-factory/blob/main/docs/ASSEMBLY_CONTINUE.md) or **do both**. Daily checks need no Assembly setup.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers) · [Choose a workflow](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#choose-a-workflow)

<!-- cf-live-sample -->
**Run the audit locally. Send your agent the brief.** Code Factory’s deterministic local checks use **zero model tokens**. The receipt records what ran, the inputs, the verdict and any gaps. Open the full report when you need the details.

Across 85 distinct reports from Codex and Claude Code, CF briefs took **26,219 tokens** versus **2,172,470** for full JSON. That’s [2,146,251 fewer report tokens (98.8%)](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#codex-and-claude-code). Agents and optional model reviews still use tokens.

**Start with one check.** To try it without installing a tool, run
`uvx --python 3.11 --from factoryline-code-factory factory check --staged`.
Current releases need Python 3.11 or newer.
It checks the staged bytes locally. Keep your tests and language-specific
linters in CI. [Pick a test to challenge](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md) when you want to
see whether it catches a regression. The private RED-TEAM service is optional.
[Set up the hook and signed workers](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#daily-checks).

**You can check code quality without a frontier model.** Write code yourself
or use a local, open-source or hosted model. First Proof and the offline scan
run without a model API key. [Try the same repair with a smaller model](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#work-with-a-smaller-model)
and compare what its tests catch, how long it takes and what it costs.

**[Watch Sidecourt go from PRD to working app in 88 seconds](https://zrk222.github.io/code-factory/sidecourt/)**
Two players try to book the last spot. See the test that missed the bug and the fix that caught it.

### Code Factory Live in your editor

Run `factory live --attach` and open the local link beside your code. Check
**Need attention** for unfinished work, then select a brick to see what ran.
The **Token meter** separates this session from usage observed since install.

<p align="center">
  <a href="docs/assets/code-factory-live.png">
    <picture>
      <source media="(prefers-reduced-motion: no-preference)" srcset="docs/assets/code-factory-in-action.png">
      <img src="docs/assets/code-factory-live.png" width="560" alt="Code Factory Live shows Codex handing QA to ForgeLine with Check lit on the factory line">
    </picture>
  </a>
  <br><em>Live capture · Codex to ForgeLine · Time-lapse</em>
  <br><a href="docs/assets/code-factory-in-action.png">Watch the line (animated PNG)</a> · <a href="docs/assets/code-factory-live.png">See the full dashboard (still PNG)</a>
</p>

[Read the measured token comparison](docs/SAVINGS_TRACKER.md#codex-and-claude-code) ·
**[Explore the Code Factory preview](https://github.com/zrk222/code-factory/blob/main/docs/PREVIEW.md)** ·
[Read the Prestige design review (3-page PDF)](https://github.com/zrk222/code-factory/blob/main/docs/assets/prestige-design-review.pdf)

See why a page scored 93/100 while its mobile content was almost invisible
on first capture. Compare the screenshots, strict critique and proposed fixes.

[Try it in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) ·
[Run the demo and inspect its proof](docs/OVERVIEW.md#run-the-demo-yourself) ·
[Download Code Factory](https://github.com/zrk222/code-factory/releases/latest)

With [uv](https://docs.astral.sh/uv/) installed, run the same built-in demo:

```sh
uvx --python 3.11 --from factoryline-code-factory factory first-proof
```

For an existing Python project with pytest, use First Proof on your own tests:

```sh
uvx --python 3.11 --from factoryline-code-factory factory first-proof --mine
```

First Proof runs the change in a temporary copy and saves a shareable proof
card. [Verify the example with Python alone](docs/OVERVIEW.md#verify-a-proof-card-offline)
or [hand off a release history](docs/PROOF_CONTINUITY_LEDGER.md#portable-audit-review)
to a reviewer. If it helped you catch a gap, [star Code Factory on GitHub](https://github.com/zrk222/code-factory).

**Try the same idea on a decision rule.** In the five-brick example, changing
`>= 75` to `> 75` flips an approval at exactly 75. The decision test catches
it, and FactoryLine verifies the evidence. [Run the five-brick example](docs/OVERVIEW.md#run-the-five-brick-workflow).

By default, Code Factory keeps your source and release decisions local.
Opt-in model review sends selected code context to the configured provider.

**Working in multiple languages?** First Proof supports Python, JavaScript and
TypeScript, Kotlin, Rust, and Swift. Run `factory first-proof --discover` to list
test file hints, local tools and the next command. Discovery never runs project
tests. Review each manifest before executing its commands.

Run a reviewed JavaScript or TypeScript proof with the [JavaScript example](examples/first-proof-js)
or the [TypeScript example](examples/first-proof-ts). Node 22 and the factory extra
run the test against one declared change in a temporary copy.

```sh
uvx --python 3.11 --from 'factoryline-code-factory[factory]' factory first-proof --root examples/first-proof-ts --typescript-manifest mutant.json
```

In [T3 Code](docs/T3_CODE.md), run First Proof and follow live brick activity beside the thread.

## Who benefits

### 10 reasons for beginners

Say you’re vibe coding a little online shop. Your AI assistant has built a cart, and the demo looks good. Now a friend asks, “Does free shipping kick in at exactly $50?” Here’s how Code Factory helps you turn that first draft into a prototype you can keep building on.

1. **Start in your own words.** Describe what a shopper should be able to do. Code Factory asks about missing details, like whether discounts affect shipping.
2. **Try a smaller AI model first.** Ask it to build the cart. Code Factory runs the same checks you’d use with a top model. If the total is wrong, give the smaller model the failing example to fix.
3. **Know what to try before you show anyone.** Write down what should happen at $49.99, $50 and $50.01. You now have three simple ways to tell whether the shop works.
4. **Check that your tests actually catch mistakes.** First Proof can change a rule in a temporary copy. If the shop starts charging shipping at $50 and the test still passes, you’ve found a hole in the test.
5. **Learn by watching Code Factory in action.** [Follow the moving line](#code-factory-live-in-your-editor). Click a station to see what it checks. Open the result to learn what passed and what to fix.
6. **Keep private keys out of your first upload.** Launch Check can warn you when a file you’re about to share contains a server key and show you how to leave it out.
7. **Give your AI less to reread.** Send the short summary first. In [three real reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), that left out **35,253 tokens** and kept the warning about a blocked check.
8. **See the app through a shopper’s eyes.** Review a preview for hard-to-read text or a checkout button that’s easy to miss. Fix the screen before you invite friends to try it.
9. **Add the next feature without losing the first one.** When you add coupons, rerun the shipping examples. If a coupon takes a $55 order down to $45, check that the result matches the rule you chose.
10. **Give a teammate a head start.** Share your prototype with its plan and test results. They can see what works and build on it without reading your entire AI chat.

**How much can shorter reports save in daily use?** Over hundreds of reports on one development machine, the summaries contained [4,476,997 fewer tokens in Codex and 2,642,759 fewer in Claude Code](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#release-0560). Those are separate totals since installation. How much you save depends on what you would otherwise send to your assistant.

[Try a checkout example](https://github.com/zrk222/code-factory/blob/main/docs/OVERVIEW.md#run-the-demo-yourself) · [Plan your first feature](https://github.com/zrk222/code-factory/blob/main/docs/INTAKE_GRILL.md)

### 10 reasons for senior engineers

1. **Separate daily checks from the build.** Audit a staged diff without setting up Assembly, signing keys or feature specs.
2. **Keep up with rapid edits.** Reuse a warm watch process for repeated checks. Save feedback is advisory and the staged verdict covers the Git index.
3. **Triage new risk first.** Compare stable finding IDs with a baseline. Keep reviewed false positives separate from accepted risks.
4. **Challenge agent-written tests.** Use First Proof on changed behavior and inspect the surviving mutation before reviewing the entire patch.
5. **Catch scope drift.** Trace a SpecLine assertion into a ForgeLine review and compare the proposed diff with the approved change.
6. **Reproduce policy decisions.** Compile HSF decision tables and rerun boundary cases when pricing, eligibility or entitlements change.
7. **Distinguish missing coverage from a clean result.** Inspect skipped files, signed worker evidence and optional dependency checks before trusting a scan.
8. **Reduce review context without losing the verdict.** In [three measured reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), CF briefs used **35,253 fewer input tokens** (36,124 → 871, down 97.6%). All three verdicts survived, including a blocked PR check. Open the full evidence through MCP when needed.
9. **Keep parallel work separate.** Follow app and thread status in T3 Code. Use Live Mission control to inspect timings, resource shares and verified repairs.
10. **Review a release across disciplines.** Combine Prestige critique, AppForge device results and source-bound receipts. Keep the final release decision with the reviewer.

### Choose your first check

| If you | Start with | What you can inspect |
| --- | --- | --- |
| **Review AI-assisted PRs** | `factory first-proof --since origin/main` | A deliberate break test for changed code and a [GitHub job summary](docs/GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request) your reviewer can read. |
| **Own engineering quality or release evidence** | `factory scan . --strict` and [Proof Review](docs/PROOF_REVIEW_WORKFLOW.md) | What was checked, where evidence is missing, and which receipts support the result. |
| **Build a product with a small team** | [Product Missions](docs/PRODUCT_MISSIONS.md) and the seven bricks below | Acceptance criteria, tested behavior, compiled decisions and design evidence tied to one mission. |
| **Build in multiple languages or inside T3 Code** | [Runtime examples](docs/OVERVIEW.md#who-benefits) and [T3 setup](docs/T3_CODE.md) | Proof for supported runtimes and a result bound to the worktree's checkpoint. |

`factory --help` shows the common paths, and `factory guide` helps you choose
the next step. The [quick guide](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md) explains scan results and
CI options.

## Install

With [uv](https://docs.astral.sh/uv/) installed, put the core CLI on your PATH:

```sh
uv tool install --python 3.11 factoryline-code-factory
```

For the optional SpecLine, ForgeLine, HSF and Prestige bricks, use
`uv tool install --python 3.11 'factoryline-code-factory[factory]'`. AppForge is
included in the core. For offline installation, download and verify the [offline
application bundle](docs/RELEASE_CHANNELS.md#install-the-six-local-bricks-offline)
before copying it to the offline machine.

## The seven bricks

Start with First Proof. For a full mission, SpecLine records intent, ForgeLine
checks the build against it, HSF compiles recurring decisions, Prestige checks
design, and FactoryLine ties the evidence together. AppForge packages the
delivery evidence for app and mobile releases.
RED-TEAM provides optional hosted security reports. The product has seven
bricks. Five Python distributions provide six local bricks: the core includes
FactoryLine and AppForge, and `[factory]` installs four companion packages.
The [public ProofLab fixture](docs/OVERVIEW.md#run-the-five-brick-workflow)
exercises five of the seven bricks in 0.56.0.
**Use Python 3.11 or newer.** On Python 3.10 an unpinned install silently stops at core 0.54.0. To require 0.56.0 or later, use `python3.11 -m pip install -U "factoryline-code-factory>=0.56.0"` and check `factory --version`. The full `[factory]` install requires Python 3.11+.
The [offline application bundle](docs/RELEASE_CHANNELS.md#install-the-six-local-bricks-offline)
installs the core, AppForge and four separately distributed packages. Core 0.56.0
pins SpecLine 0.6.1, ForgeLine 0.10.10, HSF 0.6.1 and Prestige 0.9.1 in
[`pyproject.toml`](pyproject.toml). Their source lives in the linked repositories.
[Compare released and source-only changes](docs/OVERVIEW.md#release-and-source-status).

| Brick | What it gives you | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | Proof that your tests can fail, a security scan, and a plain list of what was and was not checked | `factory` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | A strict, reviewable spec of what must be true before code is written | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Code built and tested against that spec, with the diff checked against the approved plan | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Business rules compiled into decision tables that give the same answer every run | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Design findings ranked for reviewers, from readiness to visual proof | `prestige score smoke/<feature>.ui` |
| **AppForge** (bundled with the core) | Mobile build, device and submission evidence | [AppForge guide](docs/APPFORGE_SUBMISSION_ASSURANCE.md) |
| **RED-TEAM** (optional hosted service) | Authorized security job status and reports | [Offline quick start](docs/START_HERE.md#red-team-quick-start) |

**AppForge** connects mobile starters to build identity, device-test results
and a submission checklist. **Code Factory Live** shows active work and
handoffs. Open **Graph Ops** to inspect the evidence behind a result.
[Install the full toolchain](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## What the evidence covers

First Proof tests a deliberate break in a defined scope. Scans report their
coverage and mark missing evidence `INCOMPLETE`. Review leads need human
review, and release decisions stay with your team. Software certification
requires a separate assessment.

How often did the detector point to a line the maintainer changed? Recall counts
cases. Precision counts lines that model reviewers judged correct. Only the two
Q15 rows used the same cases and scoring rule.

| Cohort and detector | Confirmed recall | Model-labelled precision |
| --- | --- | --- |
| Held-out Q15 · Hunter v4, reject-only · `40911fce` | 33/60 (55.0%) | 172/180 (95.6%) |
| Held-out Q15 · Hunter v2, reject-only · `40911fce` | 24/60 (40.0%) | 124/124 (100%) |
| Held-out Q13 + Q14 · Hunter v2, reject-only · `95e51a06` and `59c82142` | 25/60 (41.7%) | 72/77 (93.5%) |
| Exposed development · OpenGrep 2.1.0 + CodeQL · `37bcd299`, rules `4deb6260` | 137/161 (85.1%), including two unscored cases in the denominator | Unmeasured for the combined detector |

On Q15, model reviewers accepted at least one matching line in **31/60**
cases for v4 and **24/60** for v2. The development cohort was used for
tuning. Its score cannot predict performance on unseen code.
[Compare detector settings, cohorts and receipts](docs/RECALL_EVIDENCE.md#paired-recall-and-precision-results).

In the advisory review lane, Q8 combined leads reached 81 of 120 registered cases and missed the
preregistered 80% target. Confirmation reached the fixed lines in [30 of 120 registered cases](docs/evidence/q8-lead-hunter/hunter-confirmed.json).
Separately, the [Q9 model review receipt](docs/evidence/heldout-recall-results-20261212-q9-model.json)
records that Claude model reviewers judged 277 of 310 model-confirmed lines
correct within that subset; no human has labelled them. The registered blind
human precision audit stands at 0 of 60 labels. These are advisory-lane,
model-labelled results against registered advisory fixes. Workspace scan
false-positive rates on healthy repositories remain unmeasured. Q16 is unscored;
0.53.0 through 0.56.0 establish no fresh held-out accuracy result. See the [Q8 receipt](docs/evidence/heldout-recall-results-20261206-q8.json)
and [recall and precision methods](docs/RECALL_PRECISION.md) for the individual
lanes, denominators and limits.

## Launch Readiness Report

[Preview the report checkout](https://code-factory-entitlements.vercel.app/report.html) for **US$29 total, once**. The intended report uses an existing scan to create a prioritized repair plan with coverage gaps, printable output and a signed receipt for the file hashes. Your scan stays on your device. A live purchase and successful report retrieval remain unverified. [Seven-day access and refund terms](docs/commercial-model.md#launch-readiness-report).

## Full Suite seats

The published plan and checkout links are available. A live purchase, seat
activation and refund have not yet been verified end to end.

**Basic stays free for everyone.** Since 0.54.2, local CLI audits are unlimited, including full workspace scans. No subscription or Assembly setup is required. In 0.54.1, full workspace scans still count from February 2, 2027 UTC. Staged checks, Auto-audit and First Proof stay free.

The allowances below cover Proof Agent workflows and explicitly metered integrations. Basic includes 15 workflows and 15 metered scans per month from February 2, 2027 UTC.

**Solo** is an optional plan for one person. It includes 25 workflows and 25 scans each month for US$6.95/month or US$49.95/year. Checkout is in testing. Solo billing will start no earlier than February 2, 2027. RED-TEAM Pro is a separate add-on.

**Full Suite** includes **100 workflows and 100 scans per named seat each month**. The US$12.95 monthly promotion runs through April 30, 2027. The rate may change afterward. Pay **US$139.95 annually** to lock in 12 months, US$15.45 less than twelve payments at the promotional price. Applicable taxes are extra. [Plan details](https://github.com/zrk222/code-factory/blob/main/docs/commercial-model.md).

**Subscriptions bill immediately and renew automatically.** The Full Suite allowance starts February 2, 2027 at 00:00 UTC. You can wait until then to subscribe. A monthly subscription started in December renews before the allowance begins.

Prices are in US dollars. Stripe may show a local currency total. The Canadian dollar quote included a 4% currency conversion fee. Check the currency, conversion fee and total before confirming.

[Subscribe monthly · US$12.95](https://buy.stripe.com/6oUaERfadgAldjG54p5Ne01) · [Subscribe annually · US$139.95](https://buy.stripe.com/5kQ5kxgeh3Nzbby0O95Ne02)

The documented key-claim process uses your checkout email within 30 minutes of payment. Live licence redemption has not yet been verified. If delivery fails, [contact support](mailto:rick@sudhi.app) with your receipt before paying again.

### RED-TEAM · 25-tool MCP security suite

[Try the RED-TEAM quick start offline](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#red-team-quick-start) with a local fixture. No account or paid report is needed.

The optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) checks whether the private service lists all 25 tools. Track a job in Code Factory Live, retrieve its brief and compare redacted reports in Graph Ops. Local proof works without a service key.

**Free basic audit and two free deep reports per agent key.** RED-TEAM Pro is a separate paid service. A Full Suite seat does not include Pro. Hosted access requires a service key. The offline fixture verifies the connection contract. The service stays private to limit misuse. Authorized reviews only. [Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request).

## GitLab CI

With a build that includes `factory check`, add this job to
`.gitlab-ci.yml` for protected-branch pushes. Install your project's test
dependencies in the job before the check. Use `--trust-tests` only on a clean
checkout whose code and test commands you trust, since it permits project tests
to execute. Strict mode fails when requested coverage is incomplete.

```yaml
factory-proof:
  image: python:3.11
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_REF_PROTECTED == "true" && $CI_COMMIT_BEFORE_SHA != "0000000000000000000000000000000000000000"'
  script:
    - python -m pip install factoryline-code-factory
    - factory check --since "$CI_COMMIT_BEFORE_SHA" --strict --trust-tests --json
```

Run `factory check` for a local, offline scan of the staged Git bytes.
Staged checks catch broken JSON and TOML syntax, invalid UTF-8, NUL bytes and
merge markers. HTML and Markdown receive text checks only. Review the separate
security coverage and any skipped files before relying on the result.
[Offline file coverage](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md) explains the local policy checks,
what gets parsed and where to find each skipped file’s reason.
With nothing staged, a plain check verifies the index twice and returns
`NO_CHANGES` (exit 0). No proof is granted. An empty selection blocks (exit 2)
with `--strict`, an explicit proof request, required security checks, or any
committed `block` rule in `.factory/check.json`.
In Git projects, scoped rules in `.factory/.gitignore` and
`.factory/ops/.gitignore` keep generated receipts out of `git add -A`.
Existing ignore files and tracked files stay yours.
If an earlier receipt is already staged, unstage just that file.

**Use the same check before a commit or on GitHub.** Select hook ID
`code-factory-check` instead of running both staged hooks. In a trusted project,
add `args: [--trust-tests]` to run First Proof with the current interpreter,
or add `--python` and the path to your project's interpreter. For pull requests,
check out the full history with read-only permissions. Use the external
action pinned to a reviewed commit, with `mode: check` and
`since: ${{ github.event.pull_request.base.sha }}`. Its `verdict` and
`receipt` outputs give the result and runner-local JSON path. This mode
installs the CLI, then scans offline without executing project tests.
The default action still verifies LangGraph receipts.

Staged checks allow 10 seconds per changed path or per 128 KiB of staged
Python, whichever gives more time. The shared default stays capped at
90 seconds. An explicit `--budget` takes precedence.
On a clean checkout, `--since BASE` defaults to 90 seconds and scans the
changed Git blobs. This review can miss interactions with unchanged files.
Use `--strict` for workspace context. Blocking policies, required security
checks, missions, dependency checks and signed workers retain workspace scope.
The scan lane records `scan_scope` in JSON. An explicit `--budget SECONDS`
overrides the default within the existing 1–300 second range.
Save `--json` output
outside the worktree to keep a receipt. A PASS covers the requested local
checks only. The full scan can still be INCOMPLETE. Other languages beyond
Python get a coverage warning even when their pattern checks ran.

`WARN` exits 0 with next steps. `INCOMPLETE` exits 2 when an advisory check
runs out of time. Retry the same scope with more time. `BLOCK` exits 2 for
blocking results, a surviving mutation, a required timeout or stale evidence.
`--strict` also blocks on warnings. `--agent` requires a caught mutation. Only `--trust-tests` enables
test execution. Those tests can access your network and environment.
Start with `factory check --since origin/main --trust-tests` in a trusted
project. First Proof looks for Python in the active environment, project
virtual environment and PATH. If pytest is missing, install the project test
dependencies and select an interpreter with `--trust-tests --python .venv/bin/python`
(Windows: `--trust-tests --python .venv\Scripts\python.exe`).
To set extension policy, commit `{".py":"block","*":"warn"}` in
`.factory/check.json` on the trusted base. `observe` records advisory leads
without prompting, but cannot suppress missing coverage or blocking results.
No model or hosted review runs in this command.

### Start with the change you have

**One next action.** Each daily check includes a Polymath review of security, correctness, UX, reliability and check duration. It uses the receipt's existing evidence and costs no additional model calls. In JSON, each review points to lane indices. Check time uses the local elapsed time and budget. Missing evidence stays visible. The review cannot override a block or grant approval.

Run `factory adopt` to see the next step, languages and repeat proof activity.
Use `--details` for workflows or `--json` for active UTC days, seconds between
the first two visible proofs and median command time. The window covers Live's
24 most recent local proof directories. Only distinct, linked, non-demo receipts
count. These are project runs. User retention is unknown. Token differences
require matched pairs.

`patterns=no_matching_files` means the offline rules found no eligible files.
`dependencies=not_run` is the offline default. Opt into OSV with
`--since BASE --check-deps`. On a clean, trusted revision, use
`factory check --since BASE --deep` to request the signed configuration at
`.factory/native-worker-config.json` or select `--worker-config PATH`.
Before execution, run `factory adopt --verify-workers` or pass a trusted
workspace-relative config path after the flag. This checks the manifest,
signed authorization, trust pin and scope offline. Exit 2 identifies the
blocked step. Compare the trust root digest in `--json` with the operator's
independent copy. No worker runs during this check. The scan revalidates
the inputs and checks the current source snapshot. Review the per-language
source counts and gaps. Even a complete worker run blocks until independent review.

The operator supplies `manifest`, `authorization` and `trust_root` as
workspace-relative file paths, plus `manifest_sha256` and `trust_root_sha256`.
The optional `scope` defaults to `full`. A signed `local-static` plan covers
only its declared static checks.

It does not install software or execute project tests. For repeated staged
checks, start `factory check --watch --json` and send one `check` per line
on stdin, then `quit`. Reuse requires the same index changes, HEAD, Git
configuration and scanner fingerprint. A blocked request clears the cache.

### From a staged change to a local package

Run `factory live --assist` in a trusted Git workspace. Open the printed
loopback URL and keep the terminal running. By default the assistant checks
each new staged change locally. **Change settings** lets you switch to manual
checks. The workspace remembers that choice after a restart. An empty index disables **Recheck staged**
and earns no credit. The button uses the same
offline check and revalidates the inputs. Preparation alone awards no credit.
A click during preparation queues one recheck. Standard Live and embedded IDE
views remain read-only. Stop the standalone session with Ctrl+C.

**Guided** explains the next action. **Professional** shows timing and evidence.
**Mission control** shows resource shares, the current package check and
the last seven UTC days. The streak counts distinct passing changes since
the last non-pass. A boss win requires a verified repair after at least two
failed checks of the same target. Weekly progress uses up to 128 local
receipts per workflow. Savings compare project runs with equivalent outcomes.
The CPU and memory shares and optional `FACTORY_MODEL_TOKEN_BUDGET` split
are advisory. Worker pools reserve process-local slots and run nested work
inline. They do not control other processes or charge a model account.

### Turbo for repeated edits

Start `factory check --watch --json --turbo` once in a trusted workspace.
Send `prepare` on stdin when staging finishes, then `check` when you need a
verdict, and `quit` to release the worker. Each request takes one line.
Assisted Live uses this path automatically. Ordinary watch mode continues
to defer mixed-language changes until `check`.

Turbo moves eligible work earlier. It can reuse the static scan of a mixed
change while keeping the coverage warning for other languages. `READY`
means the worker has prepared inputs. Only `check` issues a verdict. It
revalidates staged bytes, policy, Git configuration and scanner contents.
A block clears the cache. A changed index or scanner forces fresh work.
No tests, model calls, private audits, builds or deployment run in this worker.

Compare `elapsed_ms` for the same staged change with and without preparation.
Include preparation in total work and check `reused_scan`, actions and scope
before crediting a faster response. This measures local feedback time only.

```sh
factory check --autopilot checkout --since origin/main --trust-tests
factory continue checkout --persist-intent --release-contract .factory/release-contracts/checkout.json --package dist/checkout.zip
factory continue checkout --persist-intent --summary-json
```

Autopilot runs a named feature mission with the existing Assembly gates.
Only use it with reviewed project code. For delivery, first bind the release
candidate, required stages and approvals in a release contract. Include a
human-confirmed source named `release-package` in its Oracle contract. Its
JSON must have exactly this shape. Replace the example values and use the
same candidate object as the release contract.

```json
{
  "schema": "factory.release-package.v1",
  "candidate": {"source_version": "1.2.3", "source_commit": "<approved Git commit>"},
  "package": {"path": "dist/checkout.zip", "sha256": "<approved artifact SHA-256>"}
}
```

Store the manifest outside the commit it names. An authorized build can
produce the expected bytes during Assembly. If the final digest is unknown,
build and review the artifact before pinning it. CF cannot infer or approve
a new digest. After a human checkpoint, repeat the last command. The same
command retries an interrupted delivery against the verified run. Live checks
the current run before showing its package receipt, even if the feature name repeats. Changed
intent, tracked changes, stale evidence or mismatched bytes block delivery.
`LOCAL_PACKAGE_READY` means CF verified the exact local artifact and wrote
it under `.factory/continuation/checkout/deliverable/` alongside a package
receipt in the parent folder. Platform signing, physical-device testing
where required, deployment and store approval remain separate checks.

For a named maintenance mission, start with a clean commit and a trusted
ancestor. Map paths on the base revision with
`{"missions":{"checkout":["src/shop/","tests/shop/"]}}` in `.factory/check.json`
or add a feature explicitly. For example, after preparing the mission evidence
and setting up a local signing key with `factory ops janitor keygen`, run

```sh
factory check --since origin/main --task feature --feature checkout --trust-tests --json
```

By default the check reads strict SpecLine and ForgeLine evidence before
project tests. On a trusted checkout, add `--run-bricks` to the named task
to execute Assembly before verification. This can run project code and
write artifacts. The Janitor guard and current SpecLine gate must pass
before Assembly runs. A skipped required stage, missing approval or mismatched run blocks the task. A changed snapshot
requires a new check. An agent PR check (`--agent --since BASE`) needs a
mapped mission or explicit `--feature NAME`.
It checks applicable decision and UI proofs and a signed Janitor guard.
Missing evidence blocks the mission. The check never approves a merge. A `dependency` mission requires
`--check-deps`, which sends package names and versions to OSV. `fix`, `debug`
and `refactor` require a pinned incident, test repair or Journey proof. For
Journey use `--heal-receipt PATH --heal-sha256 HASH` with an independently
retained file digest. The approved patch must match
`git diff --binary --no-ext-diff --no-textconv --no-renames BASE HEAD --`.

Add `--native-manifest PATH` or `--typescript-manifest PATH` to a trusted PR
check to prove a reviewed mutation in a changed source file. C and C++ trials
build the source, named test and generated driver with Clang. The test
returns 0 for success and 1 for a failed assertion. A build error is
incomplete. `--worker-config PATH` requests configured signed native scanning.
A mutation result cannot fill a missing language scan.

Set `required_security` in the trusted base's `.factory/check.json`, for example
`{"required_security":{"staged":["static","patterns"],"pr":["static","dependencies"]}}`.
Staged checks support `static` and `patterns`. PR checks also support
`dependencies`, `workers` and `agent_policy`. The policy never enables network
access or runs workers by itself. Missing requirements block the check and
appear in `security_controls.missing_required`. Completed worker analysis
still requires independent review and cannot satisfy a pass on its own.
The terminal and Live show one suggested repair for the affected check.

Mobile changes require a current iOS and Android matrix at
`.factory/appforge/physical-release-matrix.json` or `--physical-matrix PATH`.
A billing exemption also needs a separate approved `--billing-policy-sha256`
bound to the candidate, exempt artifact, reviewer and reason.

### Check a proposed repair or a fleet

For a trusted Python checkout, use a sealed Oracle contract with a
`human_confirmed` JSON source named `expected-results`. Map an exact test ID
to its function and expected Boolean, integer or string, for example
`{"test_a.py::test_plus":{"function":"a.py:plus","expected":3}}`. Keep the
approved contract digest separately. Both paths must be within contract scope.

```sh
factory check --since origin/main --trust-tests --repair-oracle .factory/oracles/contracts/intent.json --intent-sha256 "$APPROVED_SHA" --json
factory controls fleet --root . --manifest controls/fleet.json --check --workers 2 --budget 60
```

A surviving mutation gets one attempt on a disposable copy. Only an
unambiguous direct call, assignment, truth assertion or type assertion is eligible. `ACCEPTED_CANDIDATE`
returns a reviewable test patch in `repair.patch` when the same test catches
the same break. The original checkout stays blocked until you apply the patch
and check it again. Repeat the Oracle command with
`--recheck-repair PRIOR.json --prior-sha256 DIGEST` using the original
`receipt_sha256`. Regenerate older candidates that lack the module hash
and isolated assertion replay. The test, module and mutation must still match. For a production regression, use
`--incident PATH --incident-sha256 HASH` with a sanitized, approved incident
instead. The selected test must pass now and fail by assertion when CF
restores the deployment's affected module. This replays one module in the
current test environment. Temporary copies do not restrict test permissions.

For durable fleet checks add `--resume --state-key PATH` with an independent
32-byte key outside the workspaces. Read authenticated results with
`factory controls fleet --root . --manifest controls/fleet.json --history --state-key PATH`.
Live shows proof outcomes, timing and token use. In one tracked session,
three CF briefs took **871 tokens** against **36,124** for the full reports.
That saved [35,253 tokens of review context](docs/SAVINGS_TRACKER.md#tracked-session).
Whole-task comparisons require paired runs with equivalent results.

Fleet mode reads the existing `factory.control-fleet.v1` manifest. Each
repository needs `id`, `path` and `policy`. Optional `risk` orders work from
`CRITICAL` to `LOW`, defaulting to `MEDIUM`. The dashboard shows staged
checks and receipt digests under a shared budget. Add `--json` to save the
report. A changed index or exhausted deadline prevents a clean result. Retry
with a larger budget or resume with the same key. A busy queue, a modified
checkpoint or a different key cannot authorize reuse. History retains the last
20 summaries with fresh, reused, successful and failed counts. Check the
report and receipt digests before acting. Policy coverage is a separate
command without `--check`.

## Built-in quick checks

`factory scan . --strict` returns a nonzero exit code when the scan cannot
establish complete coverage. The default command can return 0 with
`INCOMPLETE` when it found no blockers.

`factory scan` also prints three advisory lines that never change the exit code:

- **`launch`**: problems that apps built with tools like Lovable, Bolt or
  Replit often ship with, explained in plain English. It flags Supabase tables
  whose migrations never turn on row level security, secret or service-role keys
  in browser-exposed variables (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`…) or
  client code, and `.env` files with server keys that `.gitignore` does not
  cover. It reads files only. It does not connect to your database, so check
  tables changed in the Supabase dashboard there.
- **`fast`**: 24 single-line pattern rules for PHP, JS/TS, Ruby and Go, such as
  `eval` on request input. They do not follow data between lines; treat them
  as leads to read.
- **`deps`**: with `--check-deps`, pinned packages are checked against OSV.dev.
  That sends package names and versions to `api.osv.dev`.

[Sensor details](factoryline/security_sensors/README.md)

## What changed

**Code Factory 0.56.0**

- **Start with a project status check** — Run `factory status` for a quick overview. Use `factory doctor --optimize-cpu` to review CPU configuration.
- **Verification stamps** — A passing check in another repository cannot verify this one. An empty check cannot turn an earlier failure into a successful verification.
- **Factory home** — Select the Code Factory icon to close open panels, switch to Factory mode and return to the top. A clean rerun of the same command on the same snapshot moves a previous timeout into history. Other findings stay visible.
- **First Proof in GitHub Actions** — The reusable workflow accepts [fixed pip install commands](docs/FIRST_PROOF_ACTION.md). Move custom shell setup into your own CI job before running the CLI.
- **Live handoffs** — An empty staged check keeps the last measured result visible. Reviewed findings have their own status. A hidden IDE tab can reconnect without losing the original issue history.
- **Antigravity** — The core includes the local panel and hooks for the Antigravity integration. Editor publication is separate.
- **First Proof** — Different tests of the same function remain eligible within the search budget. The regression tests cover stopping at the limit and selecting changed files.
- **Review evidence** — The [conditional review protocol](docs/RECALL_PRECISION.md#qualify-conditional-review-on-fresh-responses) separates fresh qualification from historical replay. No new independent held-out score is available.
- **Report size** — At 04:36 UTC on December 23, the [editor checkpoints](https://github.com/zrk222/code-factory/pull/956) showed 342 Codex reports reduced from 3,880,256 to 99,464 tokens as briefs and 458 Claude Code reports from 2,185,785 to 163,245. The counts measure report size since installation. Editors can overlap. Whole-session savings and billing were not measured.
- **Open failures come first** — When a Code Factory command fails, is blocked or times out, the agent hooks now hold the session to fixing it. Claude Code cannot push, publish, or create or merge a pull request until the same command stops failing, or a complete check of committed work finds nothing. Claude Code, Codex, Cursor, Copilot and Junie are also refused when they try to end the turn. The CLI, `factory-live`, MCP and WebMCP apply the same rule in the runtime, so delivery commands and decision tools answer BLOCK too. No setting turns this off. After three refusals the turn ends and tells you what is still open. [Hook settings](docs/AI_CLIENTS.md).
- **An empty range is not a lasting failure** — `factory check --since` with nothing to check still ends in BLOCK. After a later complete check of committed work, Live moves it to history. Strict, required and task checks stay open.
- **No repeated checks** — Claude Code no longer reruns a check that already finished on the same code within the last hour, or the single test First Proof already ran in `factory check`. The check now names that test. The runtime answers `UNCHANGED` to an agent that repeats `factory check` on the same code.
- **YAML check speed** — Repeated reads in a file share checks for replaced builtins and matching import aliases. Each loader still gets its own decision. A changed source invalidates the shared evidence. Large cold scans can still reach their time limit.
- **YAML readers** — Product code that reads YAML now shares one safe reader instead of nine separate spellings, which the security audit reported as unproven loaders. The parsed data, errors and duplicate-key checks are unchanged.
- **Untraced database details** — `factory audit security` lists database details it could not trace as not verified and no longer fails for them alone. The report stays INCOMPLETE. Unread files, parse errors, limits, and a query on a missing table when the audit has read a schema still fail.
- **Database check on large repositories** — The security audit now examines every Python file's database code when the repository exceeds the source retention limit. It reads one file at a time and keeps only the parsed result. The limit is unchanged, and a file it cannot read or parse is still reported as a gap.
- **Security audit** — `factory audit security` still lists every finding, but findings inside a `tests` directory no longer fail it when the evidence is complete. Findings anywhere else fail as before. The audit now also reads projects that disable external pytest plugins or keep a collection hook that is off by default. A pass in Live clears only a failure of the same audit. Failed audits recorded by older versions do not say which audit they ran, so a later pass no longer clears them.
- **Database details** — `factory check` lists database details it could not trace as a note and no longer returns WARN for them alone. Findings, unread files, parse errors, invalid configuration, unknown columns and tables missing from a scanned schema still warn. `--strict` and `--require-complete` still block.
- **Markdown** — `factory check` no longer returns WARN for a Python change only because it also edits documentation that passed the text and structure checks. This covers `docs` folders and standard files such as `README.md`. Agent instructions, other Markdown, unread or malformed documents and `--strict` are unchanged. Private keys and AWS access keys in Markdown are now reported.
- **Live session savings** — The Live pane no longer drops a token pair recorded in the same clock tick the session began, which could happen on Windows.
- **Claude Code hooks** — Claude now hears about an open Live row for any brick at session start and once per change. When a check does not pass, the Stop hook names the verdict and next step. Commands that only read no longer count as edits, `sed -E -i` does, and `2>&1` no longer breaks a check. A check behind `cd` is refused with the command that counts. Reinstalling the Stop hook keeps `--strict`.
- **Codex Plan Mode** — Use [Intake Grill](docs/INTAKE_GRILL.md#codex-plan-mode) to turn one planning conversation into a local product confirmation and a plan for reviewing the diff. Rerun the Codex hook installer after upgrading to add the bundled skill. Previewing a plan grants no approval.
- **Python scans** — After a source edit, workspace scans can reuse clean results for unchanged, self-contained modules. The scanner rebuilds shared context and rejects partial reuse if the workspace changes during verification. [Measure reuse after an edit](docs/START_HERE.md#measure-scan-time).
- **Staged checks** — Rechecking unchanged staged files now reuses the authenticated Python analysis, instead of scanning a fresh copy each time. Any change to the captured bytes, settings or scanner forces a new scan. The scan cache also stops adding a folder for every temporary capture, and keeps the 64 newest workspace folders. [Measure reuse after an edit](docs/START_HERE.md#measure-scan-time).
- **Claude Code** — A denied first edit now explains how to pause the tool hooks alongside the install and repair steps. The strict Stop hook remains active. [Hook settings and viewer lifetime](docs/AI_CLIENTS.md).
- **Live** — A Factory command the installed version does not accept now shows as “Not run” instead of an open issue. A failed command without its own Live label stays open until the same command passes. Live stores a digest of that command, never its text.
- **Live history** — A check that timed out, or was interrupted by a Git change, before recording any finding now moves to history as “superseded, not passed” once a later, complete check of committed work finds no problems. Failed proofs, strict or required checks and anything with findings stay open. Older records without a stored cause also stay open, except a recognized staged scan timeout.
- **Live clearing** — A blocked check now clears when the same command later finishes on committed work, reads every selected file and finds no problems. File types the scan does not cover keep that later check at WARN. A check that selected no changes shows as “Not run” and still exits with code 2. It never clears an earlier failure.
- **RED-TEAM** — The [offline quick start](docs/START_HERE.md#red-team-quick-start) walks through a synthetic job, including why its report exits with code 5.
- **Python compatibility** — Janitor preserves the existing UTC receipt format without using a deprecated clock. Tests build complete Python syntax trees and keep Git operations inside disposable repositories.

- [Changelog](CHANGELOG.md) · [Release notes](https://github.com/zrk222/code-factory/releases/tag/v0.56.0)

## Reference

[Product walkthrough](docs/OVERVIEW.md) ·
[Quick start](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md) ·
[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Package licensing](docs/commercial-model.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

Like Code Factory? [Star on GitHub](https://github.com/zrk222/code-factory) or [leave a one-time tip on Stripe](https://buy.stripe.com/4gM00d8LP0Bn2F20O95Ne00).

<!-- mcp-name: io.github.zrk222/code-factory -->
