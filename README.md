# Code Factory

**Ship AI code with confidence.** See what your tests actually prove. Code
Factory keeps your source and release decisions local.

```text
cd your-project
uvx --from factoryline-code-factory factory
```

Code Factory finds a pytest test that calls your own code, breaks that function
in a temporary copy, and shows whether the test notices. One keypress to start.
Your files are not changed.

No Python tests yet? See the built-in example with
`uvx --from factoryline-code-factory factory first-proof`.

[Try it without installing](https://zrk222.github.io/code-factory/playground/#first-proof)

> **What a clean scan means.** The Python source checks found nothing to
> report. Runtime behavior still needs tests. Check for `INCOMPLETE` before
> relying on the scan in CI.

## Pick your next step

If you only do one thing, run `factory` in your project.

| I want to… | Start here |
| --- | --- |
| Check my AI-generated PR | [Review the change and its proof](docs/GITHUB_PROOF_REVIEW.md) |
| Scan my Django app | `uvx --from factoryline-code-factory factory scan --static-only` |
| Prove my tests can fail | [Challenge a test locally](docs/FIRST_USE.md) |
| See inline findings | [Scan the current file in VS Code](editors/vscode/README.md) |

## What changed in 0.52.0

[**Code Factory 0.52.0**](https://github.com/zrk222/code-factory/releases/tag/v0.52.0)
connects Studio intent to resumable assembly and checks current evidence at
each brick handoff. ProofLab now tests the compiled HSF artifact and catches a
planted regression at the approval threshold. The [held-out model-review results](docs/evidence/checkpoint-20261130/cohortB-prereg.md)
report 73.4% strict precision in the main tier and a missed recall target.

[Signed and sealed static fixture evidence](https://github.com/zrk222/code-factory/actions/runs/46794672701)
covers TypeScript, Ruby, Go and PHP. See the [validation notes](docs/RECALL_PRECISION.md)
for the scope and separate recall measurements.

Review the findings, repair the code, and rerun your tests and affected checks.
Quick scan reads Python source without running your project. Deep scan adds
applicable evidence lanes and shows what was unmeasured. Native analysis for
JavaScript, shell, and other languages needs configured workers. A clean static
scan does not establish runtime coverage. Missing evidence stays **INCOMPLETE**.

`factory --help` shows the common paths; `factory --help-all` lists the full CLI.
`factory guide` helps you choose the next step.
The [quick guide](docs/START_HERE.md) explains scan results and CI options.
Code Factory does not certify software.

## Fast built-in checks

`factory scan` also runs two quick, advisory checks and prints them as `fast`
and `deps` lines:

- **Pattern leads** (PHP, JS/TS, Ruby, Go): 24 single-line rules such as `eval`
  on request input, string-built SQL, `YAML.load`. They do not follow data
  between lines, so `$s = $_GET['x']; eval($s);` is missed, and their precision
  has not been measured. Treat them as leads to read, not findings to trust.
- **Dependency advisories**: pinned packages in requirements files and
  lockfiles can be checked against OSV.dev with `factory scan --check-deps`.
  That opt-in sends package names and versions to `api.osv.dev`.

They do not change the exit code. For verified evidence, use the signed lanes
above (scan, native workers, receipts). Details:
[security_sensors](factoryline/security_sensors/README.md).

## The five bricks

Code Factory is five installable bricks. The core works on Python 3.10+.
The full `[factory]` install requires Python 3.11+.

| Brick | Answers | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | What was actually checked, and what next? | `factory scan --root .` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | What needs to be true? | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Is the code built and tested to that spec? | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Do the selected rules run the same way every time? | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Which design findings should reviewers inspect? | `prestige score smoke/<feature>.ui` |

AppForge (app and mobile delivery) runs inside the core, not as a separate brick.

[Install the full toolchain](docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## Product walkthrough

![Graph Ops and Factory Studio](docs/assets/marketplace/graph-ops-studio-1280x800.png)

Start a Product mission in Studio to get an editable SpecLine draft and its
strict-check command. Factory-managed ForgeLine runs require the draft when
SpecLine is installed. With SpecLine 0.6 or later, run
`factory studio --check-intent <feature> --intent-base <base-commit>` to flag
files the committed diff changed outside the approved task plan.

Studio also shows [HSF decision tables](examples/decision-tables/README.md)
and their compile evidence. For UI projects, the
[Prestige Intake Grill](docs/PRESTIGE_INTAKE_GRILL.md) leads from readiness to
token and mutation proof with optional local browser evidence.

Run `factory continue <feature>` after a human assembly pause. It rechecks the
completed inputs and resumes the saved run. Assembly and continuation use exit
3 for a human pause, 1 for a halted stage, and 0 for completion or a requested
dry run. Read the JSON `status` and `next_action` for the exact outcome.
If a recorded stage was interrupted, inspect its effects before using
`factory sequence quarantine` to preserve that run and start a replacement.
For a complete new sequence after changing approved inputs, start the
replacement in a fresh ForgeLine feature workspace.
Strict verification rechecks ForgeLine ship intent through SpecLine 0.6,
the source files behind HSF and Prestige evidence, and the source commit
behind any required AppForge mobile receipt.

## Reference

[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Package licensing](docs/commercial-model.md) ·
[Changelog](CHANGELOG.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

If Code Factory helps you, a GitHub star helps others find it.

<!-- mcp-name: io.github.zrk222/code-factory -->
