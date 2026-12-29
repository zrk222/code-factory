# AppForge iOS Submission Assurance

## What it does

AppForge Submission Assurance is a local, fail-closed release dossier. It only
creates the final Markdown checklist and PDF when the same bundle identifier,
version, build number, and source commit have passed all five evidence lanes:

1. App Review readiness: required and conditionally applicable review risks.
2. Store media truth: authentic, hash-bound screenshots with accepted
   dimensions, count, route, journey, device-source, and named representation
   confirmation.
3. SaaS promise proof: OAuth/OIDC, checkout, webhook, entitlement, access, and
   revocation observations bound to the same release candidate.
4. Strict quality audit: confirmed user design input, visual/UX review,
   accessibility common-task matrix, and full-stack operational artifacts.
5. Oracle authority: a current, candidate-bound AppForge Oracle authority
   receipt (`factory appforge oracle --authority <contract>`). The dossier
   blocks without it.

It is an evidence gate, not a submission bot. It does not upload a binary,
contact App Store Connect, create TestFlight testers, submit an app, or claim
Apple approval.

## Commands

```bash
factory appforge store-media \
  --root . \
  --contract appforge/store-media-contract.json \
  --evidence appforge/store-media-evidence.json \
  --out .factory/appforge/store-media.json \
  --json

factory appforge quality-audit \
  --root . \
  --contract appforge/quality-contract.json \
  --evidence appforge/quality-evidence.json \
  --out .factory/appforge/quality-audit.json \
  --json

factory appforge submission-assurance \
  --root . \
  --contract appforge/submission-assurance-contract.json \
  --app-review .factory/appforge/app-review.json \
  --store-media .factory/appforge/store-media.json \
  --saas-proof .factory/saas-proof/latest.json \
  --quality-audit .factory/appforge/quality-audit.json \
  --oracle-authority .factory/appforge/oracle-authority.json \
  --out .factory/appforge/submission-assurance.json \
  --report-dir .factory/appforge/reports \
  --json
```

The ready receipt is sealed after both reports finish and binds their
SHA-256 digests. If rendering fails, correct the error and retry the same
command and paths. If a gate returns a blocked receipt, fix the listed evidence
and rerun with a fresh `--out` path.

`factory appforge status --root . --json` identifies any prerequisite
that has changed since a ready receipt was written. Restore the exact evidence
or issue a fresh dossier in a new output path and report directory.

Use `factory appforge status --stage submission-assurance` to inspect
just the dossier and see its blocker or current receipt. Add `--json` for the
stage payload and matching CLI help command. Status exits zero after a
successful inspection, including when the inspected evidence is blocked.

## Strict design and full-stack checks

The quality contract requires hash-bound artifacts for every listed check. A
plain checkbox is rejected. Each artifact must stay inside the workspace, match
its declared SHA-256, be dated, and identify who performed it.

| Area | Required checks |
| --- | --- |
| Experience design | device-specific layout, visual hierarchy, typography/readability, semantic color/contrast, loading-empty-error states, touch targets/gesture alternatives, Dark Mode/Dynamic Type, reduced motion/feedback, iPad adaptive layout |
| Accessibility | a common-task matrix covering the supported device types; use it before making any App Store accessibility declaration |
| Build and runtime | signed archive/clean build, unit/integration tests, UI automation, physical-device smoke, backend review environment, authentication/authorization, network failure recovery, privacy SDK/processor inventory, performance budget, observability/rollback, dependency and secret scan |
| Conditional commerce | purchase and restore must be marked required or not applicable by a named reviewer with a concrete rationale |

The evidence also requires a named design reviewer to affirm that supplied user
design input was considered and binds a storyboard digest. This prevents a
beautiful-but-generic result from being marked ready without the user’s stated
design direction in the chain of evidence.

## iOS Store sources and boundaries

The gates operationalize local evidence against current Apple guidance, but
they cannot certify compliance or promise an App Review result. Apple’s
guidelines change and Apple alone decides review outcomes.

- [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/)
- [Screenshot specifications](https://developer.apple.com/help/app-store-connect/reference/app-information/screenshot-specifications)
- [Screenshot and app-preview upload rules](https://developer.apple.com/help/app-store-connect/manage-app-information/upload-app-previews-and-screenshots)
- [Accessibility Nutrition Labels](https://developer.apple.com/help/app-store-connect/manage-app-accessibility/overview-of-accessibility-nutrition-labels/)

For an iPad-capable app, current Apple guidance requires 13-inch iPad media.
Apple allows one to ten screenshots per device set in JPEG, JPG, or PNG. The
project’s `10 iPhone + 3 iPad` standard is intentionally stricter than Apple’s
minimum; it is a product-quality policy, not an Apple minimum.

## Example quality contract

```json
{
  "schema": "factory.appforge.quality-audit-contract.v1",
  "candidate": {
    "bundle_identifier": "com.example.app",
    "version": "1.0.0",
    "build_number": "100",
    "source_commit": "40-character-commit-sha"
  },
  "user_design_input_sha256": "sha256-of-confirmed-user-design-input",
  "conditional": {
    "purchase_and_restore": {
      "status": "required",
      "reviewed_by": "Release owner",
      "rationale": "The candidate sells a restorable subscription in the app."
    }
  }
}
```

Do not place credentials, review logins, personal data, raw test logs, or
unredacted screenshots in these JSON receipts. Store those separately under an
access-controlled release process and include only content hashes here.
For a novice-friendly, candidate-bound setup workspace before collecting real
evidence, start with [AppForge Evidence Kit](APPFORGE_EVIDENCE_KIT.md).


## Check the first useful action

Use `factory appforge quality-audit` with a local test journey to check that a
new user can try the core feature before signup or payment. No analytics SDK
or network connection is needed. Use elapsed times from a test run and leave
out names, account IDs, transaction IDs and advertising data.

Add an `onboarding` field to your existing quality contract. For example, this
policy allows three interactions from first open to a successful result.

```json
{
  "onboarding": {
    "max_interactions": 3,
    "steps": ["install", "OB1_hook_viewed", "OB2_problem_selected", "OB3_solution_experienced", "first_true_action"]
  }
}
```

Add the corresponding observations to the quality evidence for the same
candidate and design. These example values describe a synthetic test.

```json
{
  "onboarding": [
    {"event": "install", "at_ms": 0},
    {"event": "OB1_hook_viewed", "at_ms": 120},
    {"event": "OB2_problem_selected", "at_ms": 1600},
    {"event": "OB3_solution_experienced", "at_ms": 3250, "completed_success": true},
    {"event": "first_true_action", "at_ms": 3300, "interaction_count": 3}
  ]
}
```

The receipt reports 3,300 ms to first value, three interactions and a digest
of the observed steps. Use one clock starting at first open. Each timestamp
must advance. Count all interactions through first value. If your contract
includes this journey, missing steps, duplicates or extra fields block it.

You can append `signup_completed`, `OB4_socialproof_viewed`,
`OB5_paywall_presented`, `free_trial_start`, `purchase` and
`OB6_referral_prompted` in that order, omitting stages your app does not use.
For a paid journey require purchase and restore evidence. Specify the same
`offer` in the contract's onboarding object and on every paywall, trial and
purchase event. An example is
`{"sku":"monthly","currency":"USD","price_minor":899,"period":"month","trial_days":5}`.
Use week, month, quarter, year or lifetime for the billing period. A trial
requires a recorded start. A paid conversion cannot precede its scheduled
end. For a direct purchase use zero trial days and omit the trial event.

A passing journey describes one supplied test run. Accessibility, device,
checkout and entitlement evidence remain separate requirements. Omitting
both onboarding fields keeps the existing audit unchanged.

## Verify a portable mobile release dossier

Use an explicit mobile kit to generate the input templates. The [producer schemas](schemas/factory.appforge.evidence.schema.json) document the tool-report, privacy, dossier and outcome envelopes.

1. Approve the mobile SpecLine packet. Fill in the imported tool outputs and digest references for each platform. Keep the producer identity, binary digest, and normalized claims together.
2. Compare the declared privacy inventory with the observed SDKs, network hosts, and consent purposes. Export those inputs from the tools you use to inspect the app. The candidate, platform and binary hash must agree on both sides.
3. Import the device mutation proof for each platform. A release profile requires an approved screenshot and accessibility tree. Both are checked by exact bytes against the restored run.
4. Run Mobile Evidence and bind its current receipt into the release contract. Fill in the dossier's typed proof lanes and the previous dossier reference.

```sh
factory appforge mobile-evidence --candidate release-candidate.json \
  --contract mobile-contract.json --evidence mobile-evidence-input.json \
  --out .factory/appforge/mobile-evidence.json --json
factory appforge dossier dossier-input.json --out dossier.json --json
factory appforge dossier dossier.json --expected-root "$APPFORGE_TRUSTED_ROOT" --json
```

A dossier commits the exact candidate, per-platform binary digests, typed lane references, and the prior root. A previously ready lane that is now missing, stale or blocked appears in `regressions`. Copy the dossier and all referenced files at the same relative paths to verify on another machine. Supply the trusted root through an independent channel. A self-reported root alone provides no issuer identity.

For an identity-backed bundle, the publisher can sign `dossier.json` with the existing `factory receipt sign` workflow. The recipient uses `factory appforge dossier dossier.json --cert-identity "$PUBLISHER_IDENTITY" --cert-oidc-issuer "$EXPECTED_ISSUER" --json`. Missing or failed signature verification blocks this mode. The signer attests the supplied evidence packet. Device identity, provider decisions, and store submission are each separate observations.

## Calibrate store-outcome predictions

Freeze the prediction file SHA-256 before release outcomes are known. The file maps dossier roots to predicted rejection booleans. Add only opt-in approve/reject labels to the separate outcome file, with short guideline IDs for rejected releases. No reviewer names, free-form review notes or store account data are needed.

```sh
factory appforge outcomes outcome-plan.json outcome-labels.json \
  --plan-sha256 "$REGISTERED_PLAN_SHA256" --json
```

The result gives the frozen cohort count, decided and unobserved counts, precision and recall numerators and denominators, and the dossier roots for missed rejections. Treat precision and recall as conditional on decided labels and publish the unobserved count with them. Treat results from a synthetic cohort as a workflow test.
