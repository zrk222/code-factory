# Code Factory

[![PyPI](https://img.shields.io/pypi/v/factoryline-code-factory?color=2563eb&label=PyPI)](https://pypi.org/project/factoryline-code-factory/)
[![Python](https://img.shields.io/pypi/pyversions/factoryline-code-factory?color=0f766e)](https://pypi.org/project/factoryline-code-factory/)
[![CI](https://github.com/zrk222/code-factory/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zrk222/code-factory/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-b45309)](LICENSE)

**Your tests pass. Would they catch a broken feature?**
Code Factory changes one line in a temporary copy and shows whether your test
notices. Your project files stay untouched.

[Try the free-shipping example in your browser](https://zrk222.github.io/code-factory/playground/#first-proof).
Then run First Proof from a project with pytest:

```sh
uvx --from factoryline-code-factory factory first-proof --mine
```

| The test | Same pricing change: `qty > 10` → `qty <= 10` |
| --- | --- |
| Calls `total(12)` | **MISSED.** The test still passed with the broken price. |
| Asserts `total(12) == 96` | **CAUGHT.** The test failed on the broken copy. |

Add the missing assertion, then re-check the test using the name in your result:

```sh
uvx --from factoryline-code-factory factory first-proof --test tests/test_pricing.py::test_bulk_total
```

First Proof saves a local proof card you can share without your source
or repository name. If it helped you catch a gap, [star Code Factory on GitHub](https://github.com/zrk222/code-factory).

By default, Code Factory keeps your source and release decisions local.
Opt-in model review sends selected code context to the configured provider.

Run a reviewed JavaScript or TypeScript proof with the [JavaScript example](examples/first-proof-js)
or the [TypeScript example](examples/first-proof-ts). Node 22 and the factory extra
run the test against one declared change in a temporary copy.

```sh
uvx --python 3.11 --from 'factoryline-code-factory[factory]' factory first-proof --root examples/first-proof-ts --typescript-manifest mutant.json
```

In [T3 Code](docs/T3_CODE.md), run First Proof and follow live brick activity beside the thread.

## From first run to every release

| You are | Run | You get |
| --- | --- | --- |
| **New** (1 minute) | `factory` | One of your tests against a deliberately broken copy of the code it calls: caught or missed, the exact line, and the fix to make. |
| **Fixing tests** | `factory first-proof --test <test>` | The same check on one test after you add an assertion, plus "caught N of M" and the trend since your last run. |
| **Reviewing PRs** | `factory first-proof --since origin/main` | Only the functions the branch changed. In GitHub Actions the result lands in the job summary and never blocks a merge. [Workflow](docs/GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request) |
| **Securing a codebase** | `factory scan .` | Python security and test-quality findings with file and line, plus an explicit `INCOMPLETE` when required evidence is missing. |
| **Running a team pipeline** | The five bricks below | A spec, a build checked against it, rules that run the same way every time, and design review, each with a receipt you can re-verify. |

`factory --help` shows the common paths, and `factory guide` helps you choose
the next step. The [quick guide](docs/START_HERE.md) explains scan results and
CI options.

## The five bricks

Start with First Proof. For a full mission, SpecLine records intent, ForgeLine
checks the build against it, HSF compiles recurring decisions, Prestige checks
design, and FactoryLine ties the evidence together. AppForge packages the
delivery evidence for app and mobile releases.
The core works on Python 3.10+. The full `[factory]` install requires Python 3.11+.

| Brick | What it gives you | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | Proof that your tests can fail, a security scan, and a plain list of what was and was not checked | `factory` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | A strict, reviewable spec of what must be true before code is written | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Code built and tested against that spec, with the diff checked against the approved plan | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Business rules compiled into decision tables that give the same answer every run | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Design findings ranked for reviewers, from readiness to visual proof | `prestige score smoke/<feature>.ui` |

AppForge (app and mobile delivery) runs inside the core.
[Install the full toolchain](docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## What we measured, and what we did not

- **Q8 model-confirmed leads on the fix hunk:** 30 of 120 registered cases
  had at least one hunter line confirmed by a second model on the fix hunk.
  Human-labelled validation is pending.
  [Confirmation record](docs/evidence/q8-lead-hunter/hunter-confirmed.json)
- **Q8 review lead reach:** combined static and opt-in model review
  reached 81 of 120 cases (67.5%, 58.7–75.2%), below the preregistered 80%
  target. The model review reached 78 cases, and static sink coverage reached
  50. Among 310 model-confirmed lines, Claude reviewers judged 277 true
  (89.4%, 85.4–92.3%), above the 80% target for that subset.
  [Q8 receipt](docs/evidence/heldout-recall-results-20261206-q8.json)
- **Detector recall on known fixes:** 137 of 161 registered development cases
  (85%) put a finding on the vulnerable lines. These fixes were visible while
  the rules were tuned, so this is an upper bound.
- **High-recall review leads on unseen fixes:** with the sink-coverage lane
  added, 58 of 132 (43.9%, 95% interval 35.8–52.5%) on a fresh held-out set,
  against 19 (14.4%) for the detector alone, at about 34 times the alerts.
  Of the lines a reviewer reads first, 14% (28 of 200, 9.9–19.5%) were real
  weaknesses: these are leads for review, not findings.
  [Recall receipt](docs/evidence/heldout-recall-results-20261206-q6.json) ·
  [Precision result](docs/evidence/lead-precision-results-q6.json)
- **Verified review leads on a second unseen set (Q7):** union recall 50 of
  119 (42.0%, 33.5–51.0%) against 17 (14.3%) for the detector alone. After the
  Elephant-Goldfish router, 25% of the first five lines per case were real
  weaknesses (50 of 200, 19.5–31.4%, up from 14% on Q6), and 65 of the 70
  lines the router confirmed were real (92.9%, 84.3–96.9%). Verifiers and
  labellers are all Claude models, so these are model-judged; confirmed lines
  are still leads until a human checks them.
  [Q7 receipt](docs/evidence/heldout-recall-results-20261206-q7.json)
- **AI review precision:** 73.4% of findings in the main tier were confirmed
  true by two blind reviewers on a held-out set; the recall target was missed.
  [Results](docs/evidence/checkpoint-20261130/cohortB-prereg.md)
- **Not measured:** the precision of the quick pattern leads for PHP, JS/TS,
  Ruby and Go, and native analysis for languages without configured workers.
  Missing evidence stays `INCOMPLETE`, a clean static scan is not runtime
  coverage, and Code Factory does not certify software.

[Earlier benchmark results and methods](docs/RECALL_PRECISION.md)

## Built-in quick checks

`factory scan . --strict` returns a nonzero exit code when the scan cannot
establish complete coverage. The default command can return 0 with
`INCOMPLETE` when it found no blockers.

`factory scan` also prints two advisory lines that never change the exit code:

- **`fast`**: 24 single-line pattern rules for PHP, JS/TS, Ruby and Go, such as
  `eval` on request input. They do not follow data between lines; treat them
  as leads to read.
- **`deps`**: with `--check-deps`, pinned packages are checked against OSV.dev.
  That sends package names and versions to `api.osv.dev`.

[Sensor details](factoryline/security_sensors/README.md)

## What changed

**Code Factory 0.52.6**

- **Held-out recall & precision optimization (`hunter.v5`, #639):** hybrid
  static-anchor seeding, overlapping monolith chunking (>180 lines), expanded
  Q9 source scope (C/C++, Go, Java, Kotlin, C#, Swift, Rust, Perl, Elixir,
  Scala, Lua, Shell), 1-hop cross-file caller packets, deterministic family
  normalization, and high-precision confirmation (`confirm.md`).
- **Full RED-TEAM MCP CLI & auth diagnostics (#640, #631):** `factory redteam`
  now supports `wire`, `status`, `doctor`, `call`, `submit`, `jobs`, `report`,
  and `drop-zone`, with explicit `UNAUTHORIZED` HTTP 401/403 remediation and
  Graph Ops proof-link bindings (#629).
- **Polyglot First Proof, updated `[factory]` pins & Sigstore attestations
  (#637, #632, #638):** hardened 5-language First Proof performance & accuracy,
  updated brick pins (`0.6.1`/`0.10.10`/`0.6.1`/`0.9.1`), Sigstore OIDC
  `.sigstore.json` bundles and GitHub Build Provenance on release artifacts,
  plus `nesbot/carbon` 3.15.2 security patch in the Blade test runtime.
- **Faster scanning, doctor probes, testing, live Studio UX & hardening
  (#636, #615, #627, #628):** content-keyed protocol catalog caching, parallel
  `factory doctor` probes, live brick-to-brick Studio handoffs and KPI cards,
  clearer blocked/incomplete scan explanations, entitlement hardening, and
  complete fail-closed offline audit-surface coverage.
- [Changelog](CHANGELOG.md) · [Release notes](https://github.com/zrk222/code-factory/releases/tag/v0.52.6)

## Reference

[Product walkthrough](docs/START_HERE.md) ·
[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Package licensing](docs/commercial-model.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

If Code Factory helps you, a GitHub star helps others find it.

<!-- mcp-name: io.github.zrk222/code-factory -->
