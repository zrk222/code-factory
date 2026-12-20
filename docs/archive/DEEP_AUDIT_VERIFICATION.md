# Historical deep audit verification receipts

Historical record. Each section below was a separate file; its original path is the section heading and its text is unchanged apart from heading levels and relative links. Git history keeps the original files.

Current guidance: [DEEP_AUDIT_DECISIONS.md](../DEEP_AUDIT_DECISIONS.md) and [DEEP_DEFECT_MESH.md](../DEEP_DEFECT_MESH.md).

Contents:

- [docs/DEEP_AUDIT_DECISIONS_VERIFICATION.md](#docs-deep-audit-decisions-verification-md)
- [docs/DEEP_AUDIT_SURFACES_VERIFICATION.md](#docs-deep-audit-surfaces-verification-md)
- [docs/DEEP_AUDIT_LOOP_VERIFICATION.md](#docs-deep-audit-loop-verification-md)
- [docs/DEEP_DEFECT_COMPLETION.md](#docs-deep-defect-completion-md)

<a id="docs-deep-audit-decisions-verification-md"></a>

## docs/DEEP_AUDIT_DECISIONS_VERIFICATION.md

### Deep audit evaluator verification

#### CI research and upgrade: 2026-09-28

The earlier measurements below describe a historical evaluator slice. They do
not establish current whole-repository security or behavioral coverage.

##### Changes prepared for this candidate

| Change | Benefit and evidence boundary |
| --- | --- |
| Two pytest workers on all nine existing OS/Python jobs | Keeps platform coverage and required check names. JUnit artifacts and 20 slowest checks expose failures and timing. A local run passed 1,899 checks with 8 skips in 241.32 seconds; no matched serial baseline was measured. |
| Cancel superseded IntelliJ runs by PR/ref | New commits share a concurrency group, preventing obsolete eight-IDE verification runs from continuing independently. Existing applicability checks and required statuses stay active. |
| CodeQL 4.38.2, pinned to its resolved commit | Automatic PR/main analysis and weekly full scans for Python, JS/TS, GitHub Actions, and compiled Java/Kotlin. Security-extended queries, native SARIF, source locations and dataflow traces support concrete repairs. Scan completion is not alert clearance. |
| Scoped mutmut 3.8.0 workflow | Explicit production files and reviewed behavioral checks; two mutation workers, 20-minute execution bound and 30-minute job bound. Tracked source copies preserve root fixtures while excluding untracked files. Receipts bind snapshot bytes. All survivors, absent checks and incomplete counters fail; logs, finding IDs and up to 50 survivor diffs are retained. |
| Reassessment integrity | Pinned ForgeLine 0.10.8 is rerun against current source and policies; a saved A report must match its results and content digest (Git text line endings normalized to LF). A filename/date or self-asserted metrics cannot retire an earlier failing receipt. |

Mutation audit workflow: `.github/workflows/mutation-audit.yml`. Run with explicit
JSON source/check lists in GitHub Actions, or on Linux with `MUTATION_SOURCES`,
`MUTATION_TESTS` and `MUTATION_OUTPUT` set, then `python scripts/ci_mutation_gate.py`.
Without `MUTATION_SOURCES`, `MUTATION_BASE` selects changed Python production
files using an endpoint diff that works in shallow checkouts. Empty scope is
reported as blocked/unproven, never a passing audit. This workflow is available
for deliberate runs; it is not an automatic whole-code mutation merge gate.

##### Research findings and useful next layers

1. **Trace input through callers, storage and sinks.** CodeQL global dataflow
   crosses function boundaries and can expose command injection, unsafe parsing
   and workflow artifact/cache poisoning. Dynamic dispatch, framework models,
   generated code and unbuilt dependencies remain coverage limitations. Plain
   Semgrep CE is per-file; do not label it whole-program interfile analysis.
   Sources: [CodeQL Python dataflow](https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-python/),
   [Actions queries](https://codeql.github.com/codeql-query-help/actions/),
   [Semgrep engine scope](https://semgrep.dev/docs/writing-rules/glossary).
2. **Challenge behavioral assertions independently.** Mutmut determines relevant
   checks and supports incremental work, but a survivor can mean an assertion
   gap or an equivalent mutation. Retain the exact counterexample for review;
   never suppress it solely to raise a score. Module/import-time logic and
   non-Python code require other engines. Mutmut 3 needs POSIX/fork, so native
   Windows execution is unsupported. Source:
   [Mutmut documentation](https://mutmut.readthedocs.io/en/latest/).
3. **Generate API state transitions from contracts.** Schemathesis can exercise
   create/read/update/delete sequences, rejected invalid input, ignored auth,
   schema conformance and resource lifecycle failures. Use an ephemeral service,
   seeded tenants, an explicit endpoint allowlist, request/time budgets and
   no production credentials. OpenAPI links and independently reviewed domain
   invariants are the behavioral oracle; missing contracts cannot be inferred
   as correct. Preserve seeds and minimized reproductions. This adapter remains
   planned, not executed in this candidate. Sources:
   [Stateful testing](https://schemathesis.readthedocs.io/en/stable/explanations/stateful/),
   [Available checks](https://schemathesis.readthedocs.io/en/stable/reference/checks/).
4. **Keep fast feedback and full depth separate.** Run changed-scope adequacy for
   iteration, full scans on main/schedule, and platform parity before release.
   Cache dependencies using dependency hashes; cached verdicts are not fresh
   audit evidence. Measure median/p95 elapsed time, worker time, executed scope,
   uncovered symbols, surviving mutants, alert recurrence and reproduction
   success before claiming speed or quality improvements. Sources:
   [pytest distribution](https://pytest-xdist.readthedocs.io/en/latest/distribution.html),
   [GitHub dependency caching](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching).

##### Release and integration criteria

Native CodeQL results must be reviewed and rebound to a deep-audit candidate
manifest before they count as CF deployment evidence. Missing SARIF, missing
analyzer execution, uncovered paths and absent sandbox runtime stay explicit
gaps. Existing Docker-based deep-audit lanes require an available sandbox and
pinned adapters; a configured workflow does not prove their execution.

CF can own CI evidence, generated contract/property/fuzz checks and independent
mutation challenges. Authorship cannot be reliably inferred from source, and
no scanner replaces all behavioral expectations. Do not delete regression
checks because they were generated by an LLM. Retire a check only after its
requirement has equivalent measured coverage and reviewed counterexamples.

Each actionable finding should retain candidate/source digest, tool version,
rule or mutant ID, path/line, flow or reproduction, impact, suggested repair,
owner and verification command. AI repair proposals receive specialty-agent
review and a fresh rerun; they cannot grant their own release approval.

Current execution boundary: local regression and adapter contract tests passed;
the new Linux mutation engine and remote CodeQL jobs still require native CI
execution. The available local Windows runtime cannot execute mutmut directly.

---

Scope: Deep Defect Mesh plan T4 only. Windows, Python 3.11.

#### Passing checks

- `python -m pytest -q`: **1190 passed, 3 skipped**, 183.11 seconds.
- `python -m pytest -q tests/test_deep_audit.py tests/test_deep_audit_contract.py tests/test_change_review.py`: **65 passed**.
- `specline strict deep-defect-mesh-v1 --root .`: zero warnings.
- `specline verify-validators deep-defect-mesh-v1 --root .`: all 13 requirement mutations killed.
- `specline audit deep-defect-mesh-v1 --root . --files factoryline/deep_audit.py --slice factoryline`: no drift.
- `forge qa deep-audit-decisions --ssat specs/deep-audit-decisions.ssat.yaml --strict --root .`: passed for the three declared entry points; maximum reported complexity 4. This static score is not a production certification.
- Scoped Forge smoke passed and stub rejection passed. Stub rejection is structural evidence, not a substitute for semantic mutation testing.
- A separate in-memory mutation replaced `_canary_actions` with an empty result. The canary test selection produced **7 failures, 1 pass**, demonstrating detection of that specific bypass. Production files were not modified by the mutation.

#### Review history and boundaries

Initial QA rejected evaluator/status complexity. Both were decomposed before
the final passing QA and regression runs. The Forge CLI permits arch-gate
recovery after a failed review; a later review invocation also rejected the
already-smoked state transition. Therefore the state label alone is **not**
used as proof of review. The separate final strict QA and native test results
above are the completion evidence for this slice.

Spec/plan gates were recorded as `agent_prepared_for_user_review`, not independent
human approval. The architecture gate was invoked by the assistant under the
user's implementation request. No external analyst, device, scanner execution,
marketplace or production approval is claimed. No release was published.

Remaining plan work includes CLI/MCP/Mission Control, graph lineage, repair-loop
comparison and broader public documentation. Receipt self-hashes detect accidental
or unrehashed changes, not a malicious local writer able to recompute a hash.

<a id="docs-deep-audit-surfaces-verification-md"></a>

## docs/DEEP_AUDIT_SURFACES_VERIFICATION.md

### Deep audit access slice verification

Scope: plan T5, CLI/MCP/Mission Control status and IDE guidance. No release.

- Full native suite: `python -m pytest -q` — 1197 passed, 3 skipped, 217.42 seconds.
- Final focused suite including an additional JSON-RPC routing test: `python -m pytest -q tests/test_deep_audit_surfaces.py tests/test_mcp.py tests/test_assembly_read_efficiency.py tests/test_ide_playbook.py` — 28 passed.
- SpecLine strict: no warnings; all 13 requirement mutations killed.
- Forge scoped review, architecture gate, stub rejection and smoke passed for `deep-audit-surfaces`. The scoped SSAT checks MCP; it does not certify every function in the large CLI.
- Semantic challenge: replaced Mission Control's deep-audit reader with NOT_RUN in memory. All three selected mission tests failed, including tampered-receipt blocker propagation. No production file was mutated.
- Whole-file SpecLine audit is NOT clean: 20 numeric-parameter findings in pre-existing CLI/MCP code. Running the identical auditor against HEAD contents in memory yielded the same 20 normalized findings after removing line-number differences. No new drift findings were introduced; unrelated defaults were not changed or retroactively authorized.
- `git diff --check` passed.

The gate operator was the assistant under the user's implementation request,
not an independent human reviewer. CLI exit 0 means ready for human review,
not approved. Missing evidence exits 1. MCP and Mission Control remain read-only,
and explicitly do not establish receipt signer authentication or freshness.

This slice exposes structured status, not a new rendered dashboard design.
Graph lineage and repair-loop comparison remain pending. No hosted analyzer,
marketplace publication, production deployment or local Codex update occurred.

<a id="docs-deep-audit-loop-verification-md"></a>

## docs/DEEP_AUDIT_LOOP_VERIFICATION.md

### Deep audit graph and repair-comparison verification

Delivered plan T11/T12 on Windows, Python 3.11. No deployment or publication.

- Full regression: `python -m pytest -q` — 1208 passed, 3 skipped, 196.12 seconds.
- Targeted graph/comparison/surface/shared-reader suite — 29 passed.
- SpecLine strict and 13 requirement-mutation checks passed; drift audit of the new comparison module passed with no warnings.
- Forge scoped review, architecture gate, scaffold rejection and runtime smoke passed for `deep-audit-loop`. The SSAT scopes the two new public comparison/projection entry points, not the entire historical CLI/graph codebase.
- Independent in-memory sabotage forced every comparison to return approval_required. All four selected policy-change, no-progress and regression tests failed. Source files were not changed by this test.
- Graph tests verify six declared lineage stages, unassessed status, 50-chain truncation, complete receipt references and rejection of a changed observed digest.
- `git diff --check` passed.

The architecture gate was invoked by the assistant under the user's scoped
implementation request, not an independent human review. The comparison reads
self-hash-valid observations; it does not authenticate their producer or establish
chronology/freshness. The result never approves, executes, signs or repairs.

Graph lineage is evidence routing, not proof of causation or verified policy
approval. The existing repair-loop adapter exposes this comparison without
closing or modifying existing repair packets. All non-improving outcomes require
review; no background loop, arbitrary retry budget or schedule was introduced.

Public release packaging, complete discovery documentation and publication tasks
remain separate from this implementation slice.

#### Attestation freshness gate

The deep-audit comparison now accepts optional independent DSSE attestations.
Each attestation is checked offline against an operator-pinned trust root and the
exact self-hash receipt it accompanies. Signer identity, complete target/canary
coverage, plan/candidate/ruleset/canary bindings, timezone-aware timestamps and
the bounded age window are verified before a comparison result is returned.
`--require-attestation` requires both sides; missing, invalid, analyzer-self,
future, expired or stale evidence returns a stable `E_DEEP_ATTESTATION_*` code.
The legacy self-hash-only path remains available when no attestation is supplied.
Neither path executes analyzers, applies repairs, approves a change, or grants
release authority.

<a id="docs-deep-defect-completion-md"></a>

## docs/DEEP_DEFECT_COMPLETION.md

### Deep Defect Mesh local completion receipt

All twelve implementation-plan tasks are complete. This is local preparation,
not publication or a claim of universal analyzer compatibility.

#### Evidence

- Last full regression on unchanged runtime code: 1208 passed, 3 skipped.
- Final documentation/publication-metadata/MCP/playbook checks: 39 passed.
- Full feature Forge review, architecture gate, stub rejection and smoke passed.
  SSAT comparison signature was reconciled with its implemented file-based API.
- Wheel and sdist built with `python -m build --outdir dist/deep-mesh-final`;
  `python -m twine check dist/deep-mesh-final/*` passed for both.
- Clean temporary virtual environment installed the wheel, confirmed version
  0.46.2 and site-packages module origins, exposed all three CLI subcommands,
  and passed missing-evidence CLI, comparison and MCP behavior checks.
- Clean-wheel smoke did not run external analyzers or native device workloads.
  Cryptographic behavior is covered by the repository's signed-fixture tests.
- No runtime code changed during this documentation/package closure.

Build snapshot hashes (before this completion receipt and final plan bookkeeping):

| Artifact | SHA-256 |
| --- | --- |
| factoryline_code_factory-0.46.2-py3-none-any.whl | e30d2a4f4011c1ac6203172f4e9d3c1fabb2ae25d94a6dbe164545c39d518a4a |
| factoryline_code_factory-0.46.2.tar.gz | 294c7fea0e3ebb6633a76f7cdb7f1161c2ced0ef80fc0c4e8c268970d7d2d40e |

Architecture gates were invoked by the assistant under the user's implementation
request; they are not independent human approval. Prior slice receipts document
whole-file legacy audit warnings, semantic mutation checks and authenticity limits.
Self-hashed status/comparisons do not authenticate the writer or prove freshness.
Publication, installed-editor updates and production validation remain separate.
