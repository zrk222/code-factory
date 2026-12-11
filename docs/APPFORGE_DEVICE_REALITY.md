# AppForge Device Reality Gate

The Device Reality Gate turns a supervised physical-device walkthrough into a
hash-bound local receipt. It exists to catch a common false positive: a
desktop storyboard, simulator result, or agent narrative is presented as if it
proved the exact mobile candidate behaved correctly on a real device.

It is intentionally narrow. It validates supplied artifact hashes and their
binding to one sealed intent envelope; it does not operate an iPhone or iPad,
run Phone Harness, inspect pixels, access test-account credentials, upload a
build, contact Apple, or promise approval.

## Proof path

```text
sealed Oracle intent + policy sources
  -> named human reviewer
  -> Device Reality intent envelope
  -> approved candidate + user-design-input hash
  -> required journey + forbidden outcome
  -> human-supervised capture metadata + artifact SHA-256
  -> local receipt or explicit blocker
```

Only human-confirmed or trusted-source Oracle rules can supply blocking
obligations to the envelope. A capture worker cannot relax a forbidden outcome,
replace an approved journey, change the candidate, or select a new transport
without producing a different envelope that must go through the normal human
Oracle approval path.

## Create the envelope

First create a current AppForge Oracle Authority receipt from a sealed Oracle
contract. Then complete the generated `device-reality-journeys.json` with
human-confirmed outcomes and negativesâ€”placeholder values are deliberately
invalid.

```powershell
factory appforge device-reality-intent --root . `
  --oracle-authority .factory/appforge/oracle-authority.json `
  --design-input .factory/appforge/user-design-input.md `
  --journeys .factory/appforge/evidence/device-reality-journeys.json `
  --transport manual_physical_device `
  --transport phone_harness `
  --out .factory/appforge/device-reality-intent.json --json
```

`phone_harness` is a declared, user-authorized capture transport only. It is
not an authority source and Code Factory does not invoke it. The human remains
responsible for the physical device, account privacy, OS prompts, and the
meaning of what they observe.

## Verify supplied evidence

The evidence names the exact envelope hash, candidate, reviewed design-input
hash, named envelope approver, authorized transport, and one artifact per
sealed journey. Each artifact must remain inside the workspace and match its
SHA-256.

```powershell
factory appforge device-reality --root . `
  --intent-envelope .factory/appforge/device-reality-intent.json `
  --evidence .factory/appforge/device-reality-evidence.json `
  --out .factory/appforge/device-reality.json --json
```

The receipt is `APPFORGE_DEVICE_REALITY_READY` only when every sealed journey
has exactly one hash-valid, human-supervised passing observation. Candidate,
design, envelope, transport, capture, and supervision mismatches fail closed.

## What this does not prove

This gate is not Apple policy certification, semantic screenshot analysis,
hardware compatibility proof, TestFlight completion, App Store Connect state,
App Review submission, or approval. A ready receipt means only that the
specified local evidence stayed bound to the specified sealed intent.

## Import device-bound First Proof

Use `verify_device_first_proof(root, manifest_path, expected_sha256=manifest_digest)`
to qualify one named test from three existing device runs. Scope the native
runner to that test and export its JUnit XML result. Supported runner profiles
are XCUITest on iOS, Espresso or `android-instrumentation` on Android, and Maestro or Detox on either
platform. For runners that produce a different report, retain the source
artifact and use your existing CI export to produce the JUnit representation.
The importer consumes bounded UTF-8 XML files.

The AppForge Android device proof workflow exercises an isolated SDK 35
emulator. The fixture launches a deep link on the original app, changes the
accepted host in a second APK, and restores the original APK. Its JUnit and
raw instrumentation results retain the named assertion, build digests, and
unique run IDs. The deep-link assertion must return `CAUGHT` and a second
assertion that checks only whether text renders must return `MISSED` on the
same device observations. Run the fixture from an editable checkout with
`python tests/test_appforge_device_reality.py --serial emulator-5554 --out .factory/appforge-android-proof`.
Select a dedicated emulator and a fresh output path. The fixture reports
the behavior of the fixture APK on that virtual device and provides no
production app or physical-device qualification.

On the synthetic `com.factoryline.deviceprooffixture` package, the three
visible outcomes are `Release`, `Route missing`, and `Release`.

For the `android-instrumentation` profile, every run references a
`factory.appforge.android-instrumentation-observation.v1` document through
`native_observation`. It binds the run ID, device ID, APK digest before and
after the test, and a hash-pinned raw transcript. The importer replays the
named assertion in that transcript against the JUnit outcome. The capture
producer supplies the device identity. For a candidate release, capture the
approved APK or IPA and its distinct mutant under the release team's trusted
capture process. Include the approved restore screenshot and accessibility
tree alongside the three device reports. Add the manifest path and SHA-256
to the platform's `device_proofs` entry, verify
`factory appforge mobile-evidence`, and bind that receipt to the
`appforge:mobile-evidence` release stage. Run `factory appforge next --root .`
to find the first missing release input.

Assembly requires the stage when `target_manifest.json` declares
`target_kind: mobile` or the initialized AppForge candidate declares
`mobile_workflow`. Missing or mismatched workflow evidence returns
`RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED`. A malformed target or candidate
returns `RELEASE_CONTRACT_MOBILE_WORKFLOW_INVALID`.

The manifest schema is `factory.appforge.device-first-proof.v1`. It contains
the following fields.

- `candidate` has the bundle identifier, version, build number, and source
  commit used by Device Reality. `platform` is `ios` or `android`. `runner`
  is the lowercase profile name.
- `device_id`, `device_kind` (`physical` or `virtual`), and `os_version`
  identify the producer-reported test environment.
- `approval` references a separately reviewed JSON artifact using
  `{"path": "...", "sha256": "..."}`. Its schema is
  `factory.appforge.device-first-proof-approval.v1`. Approval contains the
  same candidate, platform, and runner, plus `approved_by`, `approved_at`,
  `test_classname`, `test_name`, `assertion`, and lowercase SHA-256 for
  `baseline_source_sha256`, `mutant_source_sha256`,
  `baseline_binary_sha256`, and `mutant_binary_sha256`.
- `runs` contains `baseline`, `mutant`, and `restore` in that order. Each
  run carries its `phase`, unique `run_id`, `started_at`, `finished_at`,
  native runner `returncode`, and matching device fields. Each run also
  carries `source_snapshot`, `binary`, and `report` artifact references.
  Use timezone-qualified ISO 8601 times. Restore uses the original build and
  source snapshot. Distinct run reports require distinct paths and digests.

A `CAUGHT` result requires passing original and restored runs, plus a mutant
failure from the exact test case. The exporter preserves the assertion as
`<failure message="APPFORGE_ASSERTION:assertion-id"/>` with the approved ID.
Use this message only for the named assertion in the underlying test. A
passing mutant is `MISSED`. A failed baseline or restore, an unrelated
failure, a missing or duplicate test case, a skipped test, or conflicting
runner return code yields `INCOMPLETE`. Artifact or metadata binding errors
reject the manifest. Supply a manifest digest from the trusted handoff to
detect changes after import.

An optional approval `oracles` object can pin a screenshot and/or accessibility
tree artifact using the keys `screenshot` and `accessibility_tree`. The restored
candidate run supplies the same keys with its observed artifacts. The verifier
checks both references, requires a structurally valid PNG or JPEG and a
recognizable JSON or XML accessibility tree for each declared category, and
compares exact bytes by digest. Stabilize export
format, viewport, and dynamic data in the capture pipeline when byte equality
is appropriate. Each oracle has its own match result. A mismatch blocks the
receipt even when the named assertion catches the mutant. This comparison
does not measure contrast, order, screen reader behavior, or perceptual
similarity.

All files are local to the workspace. The receipt verifies imported reports
and artifact bytes. The provider supplies the device identity, installed build
identity, run timestamps, and approval. Preserve independent device-lab or CI
provenance when those claims require external verification.
