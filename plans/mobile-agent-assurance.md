# Plan: mobile-agent-assurance
Spec: specs/mobile-agent-assurance.md
Architect verdict: PASS

## Logical decomposition (phases)
1. Add Android source and merged manifest controls to native-surface verification.
2. Bind external reports to the mobile candidate and enforce producer and evidence requirements.
3. Wire Kotlin proof to a named test with a baseline, mutant, and recheck.
4. Capture in-process graph observations through the native SDK. Verify trace invariants and frozen samples.
5. Document bounds and verify through existing CLI entry points.

## Detailed Implementation Plan (atomic — each independently shippable)
- [ ] T1 | slice=factoryline | files=factoryline/appforge_native_surface.py | verify=`python -m pytest -q tests/test_appforge_native_surface.py` | Add Android static controls.
- [ ] T2 | slice=tests | files=tests/test_appforge_native_surface.py | verify=`python -m pytest -q tests/test_appforge_native_surface.py` | Exercise Android positives and mutations.
- [ ] T3 | slice=factoryline | files=factoryline/appforge_mobile_evidence.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py` | Check candidate-bound tool artifacts.
- [ ] T4 | slice=tests | files=tests/test_appforge_mobile_evidence.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py` | Exercise missing, stale, and contradictory artifact evidence.
- [ ] T5 | slice=factoryline | files=factoryline/e2e_proof.py | verify=`python -m pytest -q tests/test_e2e_proof.py` | Support a bounded Kotlin test run through First Proof.
- [ ] T6 | slice=tests | files=tests/test_e2e_proof.py,tests/qualify_native_first_proof.mjs | verify=`node tests/qualify_native_first_proof.mjs kotlin` | Qualify the real Kotlin fixture.
- [ ] T7 | slice=factoryline | files=factoryline/langgraph_assurance.py,factoryline/cli_domain.py | verify=`python -m pytest -q tests/test_langgraph_assurance.py` | Capture runtime graph events and evaluate frozen lineages.
- [ ] T8 | slice=tests | files=tests/test_langgraph_assurance.py | verify=`python -m pytest -q tests/test_langgraph_assurance.py` | Exercise a live graph and reject drift.
- [ ] T9 | slice=docs | files=docs/APPFORGE_NATIVE_SURFACE.md,docs/APPFORGE_DEVICE_REALITY.md,docs/LANGGRAPH_ASSURANCE.md,docs/APPFORGE_EVIDENCE_KIT.md | verify=`git diff --check` | Document candidate inputs and acceptance boundaries.
- [ ] T10 | slice=factoryline | files=factoryline/appforge_submission_assurance.py,factoryline/cli_revenue.py | verify=`python -m pytest -q tests/test_appforge_submission_assurance.py` | Verify a cross-brick dossier, predecessor link and consented outcome cohort.
- [ ] T11 | slice=tests | files=tests/test_appforge_submission_assurance.py | verify=`python -m pytest -q tests/test_appforge_submission_assurance.py` | Exercise dossier import, independent verification, tampering and diligence regression.
- [ ] T12 | slice=docs | files=docs/APPFORGE_SUBMISSION_ASSURANCE.md,docs/APPFORGE_EVIDENCE_KIT.md | verify=`git diff --check` | Document producer evidence, privacy comparison, dossier verification and outcome methodology.
- [ ] T13 | slice=factoryline | files=factoryline/appforge_device_reality.py,factoryline/release_contract.py,factoryline/appforge_evidence_kit.py,factoryline/appforge_design.py | verify=`python -m pytest -q tests/test_appforge_device_reality.py tests/test_appforge_evidence_kit.py tests/test_appforge_design.py tests/test_appforge_mobile_evidence.py` | Check device imports, explicit mobile release gates, and the kit handoff.
- [ ] T14 | slice=tests | files=tests/test_appforge_device_reality.py,tests/test_appforge_evidence_kit.py,tests/test_appforge_design.py | verify=`python -m pytest -q tests/test_appforge_device_reality.py tests/test_appforge_evidence_kit.py tests/test_appforge_design.py` | Verify named device failures, invalid oracle bytes and mobile next actions.
- [ ] T15 | slice=docs | files=docs/schemas/factory.appforge.evidence.schema.json,docs/T3_CODE.md | verify=`python -m json.tool docs/schemas/factory.appforge.evidence.schema.json` | Publish producer schema definitions and Kotlin host scope in source documentation.
- [ ] T16 | slice=factoryline | files=factoryline/appforge_eas.py,factoryline/appforge_mobile_evidence.py,factoryline/appforge_fastlane_capture.py,factoryline/appforge_store_media.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py` | Replay provider continuity inside Mobile Evidence.
- [ ] T17 | slice=factoryline | files=factoryline/adoption.py,factoryline/studio.py,factoryline/cli_studio.py | verify=`python -m pytest -q tests/test_studio.py tests/test_adoption.py` | Project current delivery and pinned decision evidence into T3.
- [ ] T18 | slice=tests | files=tests/test_appforge_mobile_evidence.py,tests/test_studio.py,tests/test_appforge_eas.py,tests/test_appforge_submission_assurance.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py tests/test_studio.py tests/test_adoption.py` | Test accepted evidence, missing inputs and stale checkpoints.
- [ ] T19 | slice=docs | files=docs/APPFORGE_EVIDENCE_KIT.md,docs/T3_CODE.md,docs/schemas/factory.appforge.evidence.schema.json | verify=`git diff --check` | Document the CI export and mission handoff.
- [ ] T20 | slice=evidence | files=evidence/core-proof-review-request.json | verify=`python -m pytest -q tests/test_github_proof_review.py` | Bind the follow-up to focused proof inputs.
- [ ] T21 | slice=factoryline | files=factoryline/appforge_eas.py,factoryline/cli_revenue.py | verify=`python -m pytest -q tests/test_appforge_eas.py` | Pack CI producer metadata and local artifact hashes in one command.
- [ ] T22 | slice=factoryline | files=factoryline/studio.py,factoryline/cli_studio.py | verify=`python -m pytest -q tests/test_studio.py` | Explain gate state and add on-demand mobile and HSF inspection.
- [ ] T23 | slice=scripts | files=scripts/t3_checkpoint_projection.mjs,scripts/t3_checkpoint_projection.test.mjs | verify=`node --test scripts/t3_checkpoint_projection.test.mjs` | Show checkpoint-bound decision and delivery results in a compact human summary.
- [ ] T24 | slice=docs | files=docs/APPFORGE_EVIDENCE_KIT.md,docs/T3_CODE.md | verify=`git diff --check` | Document the one-command exports and T3 mission readback.
- [ ] T25 | slice=tests | files=tests/test_studio.py,tests/test_appforge_eas.py | verify=`python -m pytest -q tests/test_studio.py tests/test_appforge_eas.py` | Verify CI-export, shadow, and UI recovery paths.
- [ ] T26 | slice=factoryline | files=factoryline/adoption.py,factoryline/appforge_design.py,factoryline/appforge_mobile_evidence.py,factoryline/studio.py | verify=`python -m pytest -q tests/test_appforge_evidence_kit.py tests/test_appforge_design.py tests/test_appforge_mobile_evidence.py tests/test_studio.py` | Recheck only the selected mobile kit and show its result in AppForge, Studio and the T3 checkpoint.
