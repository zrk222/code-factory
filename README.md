# Code Factory

**Your AI writes the change. Code Factory shows what was actually checked.**
Review agent-written code by collecting local software review evidence:
trace findings to their source, challenge weak tests, and keep the release
decision with your team. Code Factory does not certify software.

**Code Factory 0.51.0**

[Release downloads](https://github.com/zrk222/code-factory/releases) ·
[Release channels](docs/RELEASE_CHANNELS.md) ·
[Quick guide](docs/START_HERE.md) · [Package licensing](docs/commercial-model.md) ·
[Screenshots](#product-walkthrough)

```powershell
python -m pip install factoryline-code-factory==0.51.0
factory scan --root . --static-only
```

The core runs on Python 3.10+. The full `[factory]` install requires Python 3.11+.

The default static scan analyzes Python. Other native analysis requires
[configured workers](docs/START_HERE.md). A scan can exit 0 with status
`INCOMPLETE`. Check that status and the audited file count before relying on it.

## What changed in 0.51.0

**Broader code coverage. Findings you can verify.** This major quality-engineering
update adds cross-file TypeScript controls, improves Ruby, Go and PHP source
intake, and follows up on `.phtml` with configured OpenGrep workers. Native
verification matched 541 annotated fixture findings and checked all 65
reviewed detector-removal controls.

A hosted exposed-development replay recorded 114/161 strict pattern hits with
zero timeouts. A separate paired exposed replay recorded 116/161 combined
strict hits. See [recall and precision evidence](docs/RECALL_PRECISION.md)
for the protocols and how to run the installed observation tool.

## What changed in 0.50.1

The Python scan now detects Stripe-shaped live credentials and canonical MD5
calls. Explicit compatibility checksums retain their exemption, and reports
withhold credential values. [Changes and fixes](CHANGELOG.md#0501--2026-11-23).

## What changed in 0.50.0

Current coverage adds Go, Java, C# and Ruby framework sources/sinks plus wider
Ruby/Swift trust checks. New request coverage is review-tier. Round 7 numbers
below belong to the earlier ruleset, not a fresh score for the shipped variant.
[Coverage evidence and limits](docs/evidence/polyglot-coverage-round8.json).

**New in this release:** retrieve trusted evidence across topics without loading
the whole history, check visible behavior against approved pixels and Prestige
tokens, and operate a foreground coordinator with signed fresh-worker handoffs.
Missing evidence stays visible; your team retains the release decision.
The advisory study records strict old-side fix-hunk detections. CodeQL hit
**15/91 analyzed cases**, with **70/161 unexecuted**. Pattern replay hit
**6/161 exposed cases**. Coverage and recall vary by lane and ecosystem.
These measurements leave whole-product blind recall unestablished.
[Inspect the lane-separated record](docs/evidence/advisory-recall-factory-20261121.json) or [verify recall and precision evidence](docs/RECALL_EVIDENCE.md).

- **JavaScript/TypeScript and Python, plus qualified native workers:** on the
  frozen Sep–Oct 2026 held-out advisories, the pattern lane found
  JavaScript/TypeScript 13/79 and Python 1/41; Go was 0/4. Rules also run for
  C, C++, C#, Go, Java, PHP, Ruby, Rust and Swift, but those languages have no
  non-zero held-out recall yet, so they count as covered only through native
  workers that pass qualification; worker setup and coverage gaps remain explicit.
  [Per-language record](docs/RECALL_PRECISION.md).
- **Measured strengths and gaps:** the fresh Round 7 default tier supported
  **38/40 decided alerts (95%; Wilson 83.5–98.6%)**, with **12 additional unclear**.
  Review tier supported **23/40 (57.5%)**, with 3 unclear. Advisory recall was
  **0/161**; six languages had fewer than five decided alerts. AI labels and
  per-language denominators are disclosed—not twelve-language accuracy or
  independent human validation. [Inspect readiness](docs/evidence/polyglot-readiness-round7.json).
- **Fits the tools you already use:** frozen JSON output, SARIF 2.1.0, opt-in
  pre-commit, source-bound GitHub proof handoffs and an eight-tool read-only
  Devin MCP profile put evidence beside agent suggestions.
- **Review the exact change:** signed-observation `verify_claim`, a bounded
  owner-approved Proof Agent and byte-exact mutation diffs show what was checked,
  what is missing and what to do next. Neither agents nor receipts self-approve.
- **Check visible behavior too:** an optional, explicitly admitted local-browser
  gate compares reviewed pixels, accessible control identity, terminal UI state
  and correlated API responses. Prestige token checks and token-removal
  challenges use the same source-bound receipt. Missing tooling or evidence
  stays incomplete; this is not a native-device or release certificate.

[Changes and fixes](CHANGELOG.md#0500--2026-11-22) ·
[Panel results and limits](https://github.com/zrk222/code-factory/pull/354) ·
[Native worker controls](https://github.com/zrk222/code-factory/actions/runs/44893613016)

| What you need | Command |
| --- | --- |
| Quick Python source review | `factory scan --root . --static-only` |
| Deeper review with available evidence | `factory scan --root .` |
| Visual review workspace | `factory studio --root .` |

Review the findings, repair the code, and rerun your tests and affected checks.
Quick scan reads Python source without running your project. Deep scan adds
applicable evidence lanes and shows what was unmeasured. Native analysis for
JavaScript, shell, and other languages needs configured workers. A clean static
scan does not establish runtime coverage. Missing evidence stays **INCOMPLETE**.

`factory --help` shows the common paths; `factory --help-all` lists the full CLI.
`factory guide` helps you choose the next step.
The [quick guide](docs/START_HERE.md) explains scan results and CI options.

## Fast built-in checks

`factory scan` also runs two quick, advisory checks and prints them as `fast`
and `deps` lines:

- **Pattern leads** (PHP, JS/TS, Ruby, Go): 24 single-line rules such as `eval`
  on request input, string-built SQL, `YAML.load`. They do not follow data
  between lines, so `$s = $_GET['x']; eval($s);` is missed, and their precision
  has not been measured. Treat them as leads to read, not findings to trust.
- **Dependency advisories**: pinned packages in requirements files and
  lockfiles are checked against OSV.dev. This sends package names and versions
  to `api.osv.dev` (only when such a file exists); `--no-deps` skips it.

They do not change the exit code. For verified evidence, use the signed lanes
above (scan, native workers, receipts). Details:
[security_sensors](factoryline/security_sensors/README.md).

## The five bricks

Code Factory is five installable bricks. The core works alone; the others join
when you install the full toolchain.

| Brick | Answers | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | What was actually checked, and what next? | `factory scan --root .` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | What needs to be true? | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Is the code built and tested to that spec? | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Do the selected rules run the same way every time? | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Does the interface meet the design bar? | `prestige score smoke/<feature>.ui` |

AppForge (app and mobile delivery) runs inside the core, not as a separate brick.

**First five minutes:**

1. `factory scan --root . --static-only`: findings with file and line (about a second on a small project).
2. `factory first-proof --root .`: a sandbox test that cannot fail, caught and written to a shareable receipt.
3. `python -m pip install "factoryline-code-factory[factory]==0.51.0"`, then `factory doctor`: which bricks are installed.
4. `factory init`, then `factory assemble <feature> --dry-run`: which brick runs each stage, and the one next
   step (`first_run.next`). Nothing executes in a dry run.

Core 0.50.0 connects these steps in a resumable local mission with recorded
recovery and resource-aware checks.
[Install the full toolchain](docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## Product walkthrough

![Graph Ops and Factory Studio](docs/assets/marketplace/graph-ops-studio-1280x800.png)

<details>
<summary>Four annotated screenshots from the 0.49.6 preview</summary>

![Factory Studio Product Mission draft with intent and review callouts](https://github.com/zrk222/code-factory/releases/download/v0.49.6/studio-product-mission-0496.png)

![Graph Ops guide for choosing the next proof](https://github.com/zrk222/code-factory/releases/download/v0.49.6/graph-ops-proof-guide-0496.png)

![Graph Ops local scan with source coverage and incomplete evidence](https://github.com/zrk222/code-factory/releases/download/v0.49.6/graph-ops-findings-0496.png)

![Expanded Graph Ops finding with its source line and rationale](https://github.com/zrk222/code-factory/releases/download/v0.49.6/graph-ops-finding-detail-0496.png)

The fictional workspace contains a planted finding. Its scan has complete source
coverage and incomplete overall evidence.

</details>

<details>
<summary>Historical precision measurement: N443-38 exposed replay</summary>

On the same observed cases, decided actionable precision was **88.24% (30/34)**
versus 85.71%; 37 of 38 cases returned and all 30 original true positives were
retained. The original sealed first pass was 83.33% on decided labels (30/36)
and 78.95% counting all 38 selected cases. Two blind AI reviewers supplied the
labels. [Case ledger](https://github.com/zrk222/code-factory/releases/download/v0.49.6/original38-regression-0.49.6.json)

</details>

## Reference

[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Changelog](CHANGELOG.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

If Code Factory helps you, a GitHub star helps others find it.

<!-- mcp-name: io.github.zrk222/code-factory -->
