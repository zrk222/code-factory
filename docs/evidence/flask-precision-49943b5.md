# Flask static scan precision review

Target: public upstream `pallets/flask`, commit `49943b5a94413a530761350f04e896f76e8d620e` (2026-10-30T08:05:20-07:00). Code Factory candidate starts at `5a632323380c9c420ca18c48883b449581ba4e3c`. The original reported run's configuration was not supplied. We reproduced its count using offline static mode and zero reused Python files.

## Reproduction

From the Code Factory checkout, with `PYTHONPATH` set to that checkout and `FACTORY_SCAN_WORKERS=2`:

```powershell
factory-live --root ../flask-precision-source --host codex -- factory scan --root ../flask-precision-source --json --static-only --no-baseline
```

All four runs reported `BLOCKED`. The final run scanned 83 of 83 Python files, as did the baseline. The two scans contain matching Python source paths and content hashes; their scanner-generated manifest digests differ. The upstream Git worktree remains clean. One supplemental fast-check warning about a tracked test `.env` file remains outside the static finding counts.

| Static rule | Baseline | Final |
|---|---:|---:|
| QUALITY_BARE_EXCEPT | 1 | 0 |
| QUALITY_EMPTY_IMPLEMENTATION | 3 | 2 |
| QUALITY_UNKNOWN_TEST_ORACLE | 5 | 5 |
| QUALITY_WEAK_TEST_ORACLE | 1 | 1 |
| SECURITY_DYNAMIC_EXECUTION | 2 | 2 |
| SECURITY_HARDCODED_SECRET | 6 | 6 |
| Total | 18 | 16 |

The intermediate candidate that changed only the override checker produced 17. The final static severity counts are 1 critical, 2 high, 8 medium, and 5 informational. All eight security finding locations and severities are conserved.

## Finding review

| Location | Scope assessment |
|---|---|
| `src/flask/app.py:1662` | The handler records the active exception and unconditionally rethrows it. The prior diagnostic incorrectly stated that the exception was hidden. Resolved by recognizing direct bare reraises and import-bound standard-library exception capture before an unconditional bare reraise. |
| `src/flask/sansio/scaffold.py:220` | An intentional extension point, implemented in both `App` and `Blueprint`. The generic project override checker now recognizes a conditional rejection guard as concrete validation. Resolved. |
| `src/flask/sansio/scaffold.py:376` | Intentional base method with decorated overrides. Review remains because the source contract does not resolve the decorators as stable executable overrides. |
| `src/flask/helpers.py:662` | Intentional no-op context-manager entry. Review remains because the local contract does not establish that entry behavior is complete. |
| `src/flask/cli.py:1022` | Evaluates Python read from a path identified by an environment variable. Intentional startup-script support is documented, but arbitrary file contents are dynamic and their ownership is unverified. Retained HIGH. |
| `src/flask/config.py:209` | Executes Python read from a caller-supplied config filename. Intentional functionality; external provenance is unverified. Retained HIGH. |
| `examples/tutorial/flaskr/__init__.py:11` | Tutorial signing default; a warning remains appropriate if reused in deployment. Existing source role is MEDIUM. |
| `tests/conftest.py:32`, `tests/test_config.py:120,124`, `tests/test_reqctx.py:215` | Literal test configuration values, already MEDIUM with test-signing source role. A test path alone does not prove credential isolation. Retained. |
| `tests/test_basic.py:415` | Literal in a session-key rotation test, intentionally changing the key and asserting that the session becomes empty. Its source spelling is not covered by an explicit fixture marker. CRITICAL remains because fixture ownership/deployment isolation is unverified by the scanner. No spelling expansion or test-path blanket suppression was added. |
| Five unknown test oracles | Advisory observations of incomplete local oracle attribution. These require further behavioral claims before classification as defects or false positives. |
| `tests/test_testing.py:381` | The test asserts that an application creation callback was invoked. This can be the intended oracle; the weak-oracle diagnostic is retained pending independent test-intent evidence. |

Both code execution sites operate on file reads. Neither fits a closed, fixed literal-program proof. No trust-based severity downgrade was applied.

## Evidence

- Baseline static JSON SHA-256 `a39a4471af1719459e26860ceadb45e0883e27e99d828d0abbe5397d6983c343`, elapsed 77.789 seconds.
- Intermediate static JSON SHA-256 `ff221d840ab2c7764ed04c95a8fdf231808a5a8ead8ab25bf891cf1386e9ea05`, elapsed 54.962 seconds.
- Pre-refactor static JSON SHA-256 `80f52c9abcab1a763fb16e4286dc03cd944db49e3cd5ba353247d6e164223a76`, elapsed 45.892 seconds. Its architecture check blocked because `review_audits.py` exceeded the 5,997-line ceiling. Reusing its existing rethrow helper and moving the narrow capture-shape check into the existing source-provenance module reduced the file from 6,009 to 5,992 lines without raising limits.
- Final static JSON SHA-256 `c4aec6e5811012def98eba63a04c6b68dfce2a3dead42d74c6ade76196e7e3e2`, elapsed 61.602 seconds.
- Final focused Python 3.11 pytest output SHA-256 `fae218b46ff035783cc9a1d0f2b0eee0eeaaf60093e1163ce7dac9e6f1402f0f`, 35 passed, 2490 deselected in 22.62 seconds. A Windows `pyreadline3` console-destructor message followed completion. The test process exited successfully.
- Final strict architecture health `HEALTHY`, exit 0, SHA-256 `498c969ac08380fd4b52393c3ce3d89a5d35d02e8d735f00608ec8ea045aedbe`.
- `ruff check`, `ruff format --check`, and `git diff --check` on changed Python files complete independently of scan finding counts.

The eight focused guard contract and project-edge tests cover the two ordinary conditional validation forms and unsupported or placeholder guards. The broader focused suite covers rethrowing and swallowing handlers, imported aliases, rebinding, dynamic execution controls and test-signing values. All code changes generalize from syntax and existing source-provenance contracts; no Flask module, path, class or credential spelling is used to admit an exemption.

Focused test selection on Python 3.11:

```powershell
python -m pytest -q tests/test_review_audits.py tests/test_adoption.py -k 'guard_only_override_contract or bind_project_contracts_emits_edge or project_contract_helpers or bare_except_retains_unproven_reraise or short_unmarked_signing_value_in_test or short_test_signing_value_is_reviewable or literal_exec_unsupported_does_not_receive_syntax_credit or security_scan_orchestration_stays_within_complexity_budget'
```

There are two verified removals of manually adjudicated benign findings in this specific 18-finding reproduction, and 16 retained rows. Remaining source-role observations and unknowns require separate review. These counts do not establish a universal false-positive rate, recall, production security, or overall gate clearance. No external publication or native worker execution was performed. Scan timing is included for reproduction and is not controlled performance benchmarking. Accessibility and external effects are inapplicable to this offline report-only detector change.
