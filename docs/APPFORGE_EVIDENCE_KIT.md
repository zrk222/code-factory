# AppForge evidence kit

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
