# AppForge evidence kit

## Build a first local app

Run the `init` example below with `--framework native --platform android`
for Android or `--framework expo --platform both` for Expo. Choose one path
per candidate. Use a new output folder each time.

```sh
factory appforge build --target android --candidate .factory/appforge/start-42/release-candidate.json --out-dir android-preview
factory appforge build --target expo --candidate .factory/appforge/start-42/release-candidate.json --out-dir expo-preview
```

The Android command builds a Daily Focus starter that remembers a task locally.
It requires a JDK and Android SDK with API 35 and build tools 35, and checks
the debug signature, package, version, launcher and permissions before returning
the APK path and receipt. Use a dedicated emulator for a test install.

Expo generates a session-only task editor for the selected platforms. The starter
receipt binds the init receipt, candidate and three generated files. Run
`npm install` and `npm start` inside the output folder to preview it. Use
`npm run export` to bundle the selected platforms. Dependency installation
requires network access on first use.

Both commands produce a fixed starter under the chosen app identity. Neither
compiles arbitrary feature requests, signs production releases, proves device
behavior or publishes to a store. Collect that evidence separately.

## Start from an iOS or Android release candidate

For a native, Flutter, Kotlin Multiplatform or Expo app, select the platform
and framework during initialization. Replace the commit placeholder with the
build's full source SHA, or omit that option to use HEAD in a clean checkout.

```powershell
factory appforge init --out-dir .factory/appforge/start-42 `
  --app-name "Field Notes" --bundle-identifier com.example.notes --version 2.4.0 `
  --build-number 42 --audience "Field crews" --primary-job "Save observations offline" `
  --desired-emotion "Confidence" --platform both --framework kmp `
  --source-commit <40-character-commit-sha> --json
```

```powershell
factory appforge kit --candidate .factory/appforge/start-42/release-candidate.json `
  --design-input .factory/appforge/start-42/user-design-input.md `
  --out-dir .factory/appforge/kit-42 --json
```

```powershell
factory appforge next --json
```

Choose `ios`, `android` or `both` for the platform and `native`, `flutter`,
`kmp` or `expo` for the framework. The candidate stores the selection for the kit.
For an existing candidate, pass the flags directly to `kit`. A framework alone
selects both targets. A platform alone selects native. When the two targets
have distinct app identifiers, versions or build numbers, initialize a kit per
candidate and select the corresponding platform.

Open the generated `README.md`. It lists the exact file paths for the build,
the first verification command and the dossier handoff. Review the six mobile
obligations and record a named approval in `mobile-spec.json`. Adjust the
example production budgets in `mobile-contract.json` before importing results.
For each platform, bind actual binary and export bytes in a tool report,
compare declared and observed privacy inventories and import a Device First
Proof manifest with a screenshot and accessibility tree. Copy the reviewed
claims and refreshed SHA-256 references into `observations.json`.

`next` prints an argument list and runs nothing. Running the displayed local
verifier with the untouched kit produces a blocked receipt. After adding
evidence, run `next` for a fresh output path. A verified mobile receipt leads
to the local dossier and independently trusted root check. The workflow needs
the project's exported artifacts and an authorized reviewer's decisions. It
requires no store account, CI integration or additional credentials.

## Start an iOS submission review

The AppForge evidence kit is the novice-friendly start to an iOS submission
review. Give it one exact release candidate and the user-approved design input.
It creates candidate-bound contracts, intentionally incomplete evidence
templates, and a worklist. It never turns placeholders into a pass.

For a first-time project, start with `appforge-init`. It records the user’s
mission and candidate once, then writes the `release-candidate.json` and
`user-design-input.md` consumed by this kit. Omit `--source-commit` in a clean
git checkout to record `HEAD` (the receipt then says `source_commit_derived: true`);
an explicit value must be the full 40-character SHA and is checked before
anything is written:

```powershell
factory appforge init --root . --out-dir .factory/appforge/init-42 `
  --app-name "My app" --bundle-identifier com.example.app --version 2.4.0 `
  --build-number 42 --source-commit <40-character-commit-sha> --audience "Who it serves" `
  --primary-job "What they need to do" --desired-emotion "How it should feel" --json
```

```powershell
factory appforge kit --root . `
  --candidate .factory/appforge/init-42/release-candidate.json `
  --design-input .factory/appforge/init-42/user-design-input.md `
  --out-dir .factory/appforge/ios-2.4.0-42 `
  --json
```

`release-candidate.json` must be:

```json
{
  "schema": "factory.appforge.release-candidate.v1",
  "candidate": {
    "bundle_identifier": "com.example.app",
    "version": "2.4.0",
    "build_number": "42",
    "source_commit": "40-character-commit-sha"
  }
}
```

The kit asks for ten distinct iPhone journeys and three distinct 13-inch iPad
journeys. That is an AppForge product-quality bundle designed to make the
submission story easy to review; it is not a claim about Apple’s global
minimum screenshot count. The final dossier still requires all four real,
hash-valid gate receipts plus a current Oracle authority receipt for the same candidate.

See [Submission Assurance](APPFORGE_SUBMISSION_ASSURANCE.md) for the final
Markdown/PDF dossier command and its strict authority boundary.
# Returning evidence from mobile CI

Run the build or capture in your existing CI account. Have that workflow export
the completed artifacts into the AppForge workspace with relative paths and SHA-256
digests. Keep credentials and URLs with signed query strings in the CI account.

On a strict Mobile Evidence contract, add a `provider_preflights` map. Each key
selects a required provider and platform, and its value is a reviewed
`{"path": "...", "sha256": "..."}` reference. Add the matching `provider_results`
map to the Mobile Evidence input after CI finishes. The export shape is defined
in the [AppForge evidence schema](schemas/factory.appforge.evidence.schema.json).

In the CI job, write a `factory.appforge.provider-export-plan.v1` with the
observed candidate, provider, platform, `status: completed`, run ID, reviewed
`preflight_sha256`, and observed `identity`. Use file paths for `binary` and
each named `artifacts` entry. One command hashes those files, writes the export
and prints the reference to put under `provider_results`.

```sh
factory appforge ci-export --candidate release-candidate.json \
  --plan exports/completed-build.json --out exports/provider-return.json --json
```

In Studio, choose **Check release evidence** to see the next action and copy
its command. The delivery check refreshes on demand so background telemetry
does not repeatedly read build artifacts.
AppForge, Studio and the local T3 mission check the newest mobile receipt
inside the selected kit. If that receipt or its inputs have changed, review the
current evidence before moving on to the dossier.

| Key | Reviewed preflight | Completed CI export |
| --- | --- | --- |
| `eas:ios` | Receipt from `factory appforge eas` | Completed build ID, build profile, submission profile and App Store Connect app ID, matching IPA, and build report. |
| `codemagic:ios`, `codemagic:android` | `factory.appforge.codemagic-preflight.v1` document with candidate, `config` reference to `codemagic.yaml`, and a named workflow | Completed build ID, workflow name, matching binary, and build report. Use the actual CI commit as the candidate source commit. |
| `fastlane:ios` | Capture receipt from `factory appforge fastlane-capture` | Completed capture ID, capture mode, matching IPA, and reviewed `media_contract` and `media_evidence` references. Raw frames must cover the exact sealed set and capture IDs. |

EAS identity uses the keys `build`, `submit`, and `asc_app_id`. Codemagic uses
`workflow`. Fastlane uses `capture_mode`. EAS and Codemagic require a
`build_report` artifact and can include `test_report`, `update_manifest`, and
`submission_report` as supporting artifacts. A submission report records
supplied evidence and grants no store authority. Use file bytes for the
digest instead of a provider's metadata checksum.

```sh
factory appforge mobile-evidence --candidate .factory/appforge/kit-42/release-candidate.json \
  --contract .factory/appforge/kit-42/mobile-contract.json \
  --evidence .factory/appforge/kit-42/observations.json
factory appforge next
```

The command checks that completed exports match the preflight, current inputs,
candidate and independently identified platform binary. Fastlane also replays
Store Media against the exported frames. Device First Proof still supplies
the device assertions for an explicit release workflow. The verified provider
references become part of the mobile receipt and its dossier replay. An absent
or changed export blocks a required provider. Treat the source and accuracy
of each CI export as properties of the producer and its trust controls.

## Mobile and agent assurance implementation plan

Spec: [Mobile agent assurance](../specs/mobile-agent-assurance.md)
Architect verdict: PASS

### Logical decomposition (phases)
1. Add Android source and merged manifest controls to native-surface verification.
2. Bind external reports to the mobile candidate and enforce producer and evidence requirements.
3. Wire Kotlin proof to a named test with a baseline, mutant, and recheck.
4. Capture in-process graph observations through the native SDK. Verify trace invariants and frozen samples.
5. Document bounds and verify through existing CLI entry points.

### Detailed Implementation Plan (atomic — each independently shippable)
- [ ] T1 | slice=factoryline | files=factoryline/appforge_native_surface.py | verify=`python -m pytest -q tests/test_appforge_submission_assurance.py` | Add Android static controls.
- [ ] T2 | slice=tests | files=tests/test_appforge_submission_assurance.py | verify=`python -m pytest -q tests/test_appforge_submission_assurance.py` | Exercise Android positives and mutations.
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
- [ ] T13 | slice=factoryline | files=factoryline/appforge_device_reality.py,factoryline/release_contract.py,factoryline/appforge_evidence_kit.py,factoryline/appforge_design.py | verify=`python -m pytest -q tests/test_appforge_device_reality.py tests/test_appforge_design.py tests/test_appforge_design.py tests/test_appforge_mobile_evidence.py` | Check device imports, explicit mobile release gates, and the kit handoff.
- [ ] T14 | slice=tests | files=tests/test_appforge_device_reality.py,tests/test_appforge_design.py,tests/test_appforge_design.py | verify=`python -m pytest -q tests/test_appforge_device_reality.py tests/test_appforge_design.py tests/test_appforge_design.py` | Verify named device failures, invalid oracle bytes and mobile next actions.
- [ ] T15 | slice=docs | files=docs/schemas/factory.appforge.evidence.schema.json,docs/T3_CODE.md | verify=`python -m json.tool docs/schemas/factory.appforge.evidence.schema.json` | Publish producer schema definitions and Kotlin host scope in source documentation.
- [ ] T16 | slice=factoryline | files=factoryline/appforge_eas.py,factoryline/appforge_mobile_evidence.py,factoryline/appforge_fastlane_capture.py,factoryline/appforge_store_media.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py` | Replay provider continuity inside Mobile Evidence.
- [ ] T17 | slice=factoryline | files=factoryline/adoption.py,factoryline/studio.py,factoryline/cli_studio.py | verify=`python -m pytest -q tests/test_studio.py tests/test_adoption.py` | Project current delivery and pinned decision evidence into T3.
- [ ] T18 | slice=tests | files=tests/test_appforge_mobile_evidence.py,tests/test_studio.py,tests/test_appforge_design.py,tests/test_appforge_submission_assurance.py | verify=`python -m pytest -q tests/test_appforge_mobile_evidence.py tests/test_studio.py tests/test_adoption.py` | Test accepted evidence, missing inputs and stale checkpoints.
- [ ] T19 | slice=docs | files=docs/APPFORGE_EVIDENCE_KIT.md,docs/T3_CODE.md,docs/schemas/factory.appforge.evidence.schema.json | verify=`git diff --check` | Document the CI export and mission handoff.
- [ ] T20 | slice=evidence | files=evidence/core-proof-review-request.json | verify=`python -m pytest -q tests/test_github_proof_review.py` | Bind the follow-up to focused proof inputs.
- [ ] T21 | slice=factoryline | files=factoryline/appforge_eas.py,factoryline/cli_revenue.py | verify=`python -m pytest -q tests/test_appforge_design.py` | Pack CI producer metadata and local artifact hashes in one command.
- [ ] T22 | slice=factoryline | files=factoryline/studio.py,factoryline/cli_studio.py | verify=`python -m pytest -q tests/test_studio.py` | Explain gate state and add on-demand mobile and HSF inspection.
- [ ] T23 | slice=scripts | files=scripts/t3_checkpoint_projection.mjs,scripts/t3_checkpoint_projection.test.mjs | verify=`node --test scripts/t3_checkpoint_projection.test.mjs` | Show checkpoint-bound decision and delivery results in a compact human summary.
- [ ] T24 | slice=docs | files=docs/APPFORGE_EVIDENCE_KIT.md,docs/T3_CODE.md | verify=`git diff --check` | Document the one-command exports and T3 mission readback.
- [ ] T25 | slice=tests | files=tests/test_studio.py,tests/test_appforge_design.py | verify=`python -m pytest -q tests/test_studio.py tests/test_appforge_design.py` | Verify CI-export, shadow, and UI recovery paths.
- [ ] T26 | slice=factoryline | files=factoryline/adoption.py,factoryline/appforge_design.py,factoryline/appforge_mobile_evidence.py,factoryline/studio.py | verify=`python -m pytest -q tests/test_appforge_design.py tests/test_appforge_design.py tests/test_appforge_mobile_evidence.py tests/test_studio.py` | Recheck only the selected mobile kit and show its result in AppForge, Studio and the T3 checkpoint.
