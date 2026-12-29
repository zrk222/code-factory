"""Bounded, lazily loaded RevenueForge and AppForge CLI dispatch."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .protocol import APPFORGE_SHORT_NAMES

COMMAND_GROUP = "revenue"
OWNER = "revenue-appforge-maintainers"


def add_parser(sub: Any) -> None:
    """Register RevenueForge and AppForge subcommands."""
    revenue = sub.add_parser(
        "revenue",
        help="validate and generate human-governed iOS monetization artifacts",
    )
    revenue_sub = revenue.add_subparsers(required=True, dest="revenue_cmd")
    revenue_validate = revenue_sub.add_parser(
        "validate", help="validate products.yaml and deterministic disclosure gates"
    )
    revenue_validate.add_argument("--root", default=".")
    revenue_validate.add_argument("--products", required=True)
    revenue_validate.add_argument("--json", action="store_true")
    revenue_build = revenue_sub.add_parser(
        "build",
        help="generate RevenueKit, paywall, entitlement-server, and evidence scaffolds",
    )
    revenue_build.add_argument("--root", default=".")
    revenue_build.add_argument("--products", required=True)
    revenue_build.add_argument("--out-dir", default=".factory/revenueforge/default")
    revenue_build.add_argument("--json", action="store_true")
    revenue_growth = revenue_sub.add_parser(
        "growth-plan", help="compile provider-write-free Phase 8 growth operations"
    )
    revenue_growth.add_argument("--root", default=".")
    revenue_growth.add_argument("--products", required=True)
    revenue_growth.add_argument("--growth", required=True)
    revenue_growth.add_argument("--out")
    revenue_growth.add_argument("--json", action="store_true")
    revenue_benchmark = revenue_sub.add_parser(
        "benchmark", help="publish a benchmark cell only at k >= 20 distinct apps"
    )
    revenue_benchmark.add_argument("--records", required=True)
    revenue_benchmark.add_argument("--json", action="store_true")
    revenue_replay = revenue_sub.add_parser(
        "replay",
        help="compare build-bound purchase observations with the required lifecycle",
    )
    revenue_replay.add_argument("--root", default=".")
    revenue_replay.add_argument("--products", required=True)
    revenue_replay.add_argument("--events", required=True)
    revenue_replay.add_argument(
        "--out", default=".factory/revenueforge/default/replay.json"
    )
    revenue_replay.add_argument("--json", action="store_true")
    revenue_testflight = revenue_sub.add_parser(
        "testflight-sync",
        help="normalize an authorized local TestFlight feedback export",
    )
    revenue_testflight.add_argument("--root", default=".")
    revenue_testflight.add_argument("--feedback", required=True)
    revenue_testflight.add_argument(
        "--out", default=".factory/revenueforge/default/testflight-inbox.json"
    )
    revenue_testflight.add_argument("--json", action="store_true")
    revenue_matrix = revenue_sub.add_parser(
        "failure-matrix", help="fail closed across observed monetization negative paths"
    )
    revenue_matrix.add_argument("--root", default=".")
    revenue_matrix.add_argument("--products", required=True)
    revenue_matrix.add_argument("--evidence", required=True)
    revenue_matrix.add_argument(
        "--out", default=".factory/revenueforge/default/failure-matrix.json"
    )
    revenue_matrix.add_argument("--json", action="store_true")
    revenue_policy = revenue_sub.add_parser(
        "policy-watch", help="compare hash-bound official Apple policy snapshots"
    )
    revenue_policy.add_argument("--root", default=".")
    revenue_policy.add_argument("--registry", required=True)
    revenue_policy.add_argument("--snapshot", required=True)
    revenue_policy.add_argument(
        "--out", default=".factory/revenueforge/default/policy-drift.json"
    )
    revenue_policy.add_argument("--json", action="store_true")
    revenue_memory_promote = revenue_sub.add_parser(
        "memory-promote",
        help="promote one human-approved receipt-backed operational lesson",
    )
    revenue_memory_promote.add_argument("--root", default=".")
    revenue_memory_promote.add_argument("--entry", required=True)
    revenue_memory_promote.add_argument("--out", required=True)
    revenue_memory_promote.add_argument("--json", action="store_true")
    revenue_memory_query = revenue_sub.add_parser(
        "memory-query", help="retrieve exact-app unexpired evidence lessons"
    )
    revenue_memory_query.add_argument("--root", default=".")
    revenue_memory_query.add_argument("--app-id", required=True)
    revenue_memory_query.add_argument("--journey", required=True)
    revenue_memory_query.add_argument("--at")
    revenue_memory_query.add_argument("--json", action="store_true")
    revenue_billing = revenue_sub.add_parser(
        "billing-reconcile",
        help="reconcile verified StoreKit, Play Billing, and server observations without granting access",
    )
    revenue_billing.add_argument("--root", default=".")
    revenue_billing.add_argument("--products", required=True)
    revenue_billing.add_argument("--events", required=True)
    revenue_billing.add_argument(
        "--out", default=".factory/revenueforge/default/billing-ledger.json"
    )
    revenue_billing.add_argument("--json", action="store_true")
    revenue_experiment = revenue_sub.add_parser(
        "experiment-plan",
        help="compile an approved-by-human, guardrail-bounded experiment plan without starting it",
    )
    revenue_experiment.add_argument("--root", default=".")
    revenue_experiment.add_argument("--products", required=True)
    revenue_experiment.add_argument("--experiment", required=True)
    revenue_experiment.add_argument(
        "--out", default=".factory/revenueforge/default/experiment-plan.json"
    )
    revenue_experiment.add_argument("--json", action="store_true")
    revenue_integrity = revenue_sub.add_parser(
        "integrity",
        help="evaluate manifest, billing, experiment, and baseline integrity without provider actions",
    )
    revenue_integrity.add_argument("--root", default=".")
    revenue_integrity.add_argument("--products", required=True)
    revenue_integrity.add_argument("--ledger", required=True)
    revenue_integrity.add_argument("--experiment")
    revenue_integrity.add_argument("--baseline")
    revenue_integrity.add_argument(
        "--out", default=".factory/revenueforge/default/integrity.json"
    )
    revenue_integrity.add_argument("--json", action="store_true")
    revenue_design = revenue_sub.add_parser(
        "appforge-design",
        help="compile user intent into a story-led seven-discipline iOS design workspace",
    )
    revenue_design.add_argument("--root", default=".")
    revenue_design.add_argument("--brief", required=True)
    revenue_design.add_argument("--out-dir", default=".factory/appforge/design")
    revenue_design.add_argument("--json", action="store_true")
    revenue_evidence_kit = revenue_sub.add_parser(
        "evidence-kit",
        help="create a candidate-bound, non-passing AppForge iOS evidence workspace and novice worklist",
    )
    revenue_evidence_kit.add_argument("--root", default=".")
    revenue_evidence_kit.add_argument("--candidate", required=True)
    revenue_evidence_kit.add_argument("--design-input", required=True)
    revenue_evidence_kit.add_argument("--out-dir", required=True)
    revenue_evidence_kit.add_argument("--platform", choices=("ios", "android", "both"))
    revenue_evidence_kit.add_argument(
        "--framework", choices=("native", "flutter", "kmp", "expo")
    )
    revenue_evidence_kit.add_argument("--json", action="store_true")
    mobile_build = revenue_sub.add_parser(
        "appforge-build",
        help="build a local Android debug APK or generate an Expo starter",
    )
    mobile_build.add_argument("--root", default=".")
    mobile_build.add_argument("--candidate", required=True)
    mobile_build.add_argument(
        "--out-dir", required=True, help="new workspace directory"
    )
    mobile_build.add_argument("--target", required=True, choices=("android", "expo"))
    mobile_build.add_argument("--json", action="store_true")
    revenue_appforge_init = revenue_sub.add_parser(
        "appforge-init",
        help="capture a user-supplied AppForge mission and exact candidate before design or evidence collection",
    )
    revenue_appforge_init.add_argument("--root", default=".")
    revenue_appforge_init.add_argument("--out-dir", required=True)
    revenue_appforge_init.add_argument("--app-name", required=True)
    revenue_appforge_init.add_argument("--bundle-identifier", required=True)
    revenue_appforge_init.add_argument("--version", required=True)
    revenue_appforge_init.add_argument("--build-number", required=True)
    revenue_appforge_init.add_argument(
        "--source-commit",
        help="40-character build commit; defaults to HEAD of a clean git checkout",
    )
    revenue_appforge_init.add_argument("--audience", required=True)
    revenue_appforge_init.add_argument("--primary-job", required=True)
    revenue_appforge_init.add_argument("--desired-emotion", required=True)
    revenue_appforge_init.add_argument("--json", action="store_true")
    revenue_appforge_status = revenue_sub.add_parser(
        "appforge-status",
        help="read hash-verified local AppForge mission, design, quality, and submission-dossier status",
    )
    revenue_appforge_status.add_argument("--root", default=".")
    revenue_appforge_status.add_argument(
        "--stage",
        help="inspect one stage, such as submission-assurance or release-rehearsal",
    )
    revenue_appforge_status.add_argument("--json", action="store_true")
    revenue_app_review = revenue_sub.add_parser(
        "app-review-gate",
        help="fail closed on exact-build Apple policy and rejection-regression evidence gaps",
    )
    revenue_app_review.add_argument("--root", default=".")
    revenue_app_review.add_argument("--contract", required=True)
    revenue_app_review.add_argument("--evidence", required=True)
    revenue_app_review.add_argument(
        "--out", default=".factory/appforge/app-review.json"
    )
    revenue_app_review.add_argument("--json", action="store_true")
    revenue_store_media = revenue_sub.add_parser(
        "store-media-gate",
        help="verify hash-bound iOS Store media against an exact candidate and storyboard journey contract",
    )
    revenue_store_media.add_argument("--root", default=".")
    revenue_store_media.add_argument("--contract", required=True)
    revenue_store_media.add_argument("--evidence", required=True)
    revenue_store_media.add_argument(
        "--out", default=".factory/appforge/store-media.json"
    )
    revenue_store_media.add_argument("--json", action="store_true")
    revenue_quality_audit = revenue_sub.add_parser(
        "quality-audit",
        help="strictly verify user-design, iOS accessibility, UI/UX, and full-stack evidence for one candidate",
    )
    revenue_quality_audit.add_argument("--root", default=".")
    revenue_quality_audit.add_argument("--contract", required=True)
    revenue_quality_audit.add_argument("--evidence", required=True)
    revenue_quality_audit.add_argument(
        "--out", default=".factory/appforge/quality-audit.json"
    )
    revenue_quality_audit.add_argument("--json", action="store_true")
    revenue_submission_assurance = revenue_sub.add_parser(
        "submission-assurance",
        help="produce final iOS Markdown and PDF checklist only after exact-candidate local gates pass",
    )
    revenue_submission_assurance.add_argument("--root", default=".")
    revenue_submission_assurance.add_argument("--contract", required=True)
    revenue_submission_assurance.add_argument("--app-review", required=True)
    revenue_submission_assurance.add_argument("--store-media", required=True)
    revenue_submission_assurance.add_argument("--saas-proof", required=True)
    revenue_submission_assurance.add_argument("--quality-audit", required=True)
    revenue_submission_assurance.add_argument(
        "--oracle-authority",
        help="source-bound AppForge Oracle authority receipt (the fifth lane; the dossier blocks without a "
        "current one for this candidate)",
    )
    revenue_submission_assurance.add_argument(
        "--out", default=".factory/appforge/submission-assurance.json"
    )
    revenue_submission_assurance.add_argument(
        "--report-dir", default=".factory/appforge/reports"
    )
    revenue_submission_assurance.add_argument("--json", action="store_true")
    revenue_appforge_oracle = revenue_sub.add_parser(
        "appforge-oracle",
        help="verify source-bound AppForge candidate, policy, and gate authority without an Apple action",
    )
    revenue_appforge_oracle.add_argument("--root", default=".")
    revenue_appforge_oracle.add_argument("--authority", required=True)
    revenue_appforge_oracle.add_argument("--out")
    revenue_appforge_oracle.add_argument("--json", action="store_true")
    revenue_device_intent = revenue_sub.add_parser(
        "device-reality-intent",
        help="seal supervised real-device journeys to source-bound AppForge intent without operating a device",
    )
    revenue_device_intent.add_argument("--root", default=".")
    revenue_device_intent.add_argument("--oracle-authority", required=True)
    revenue_device_intent.add_argument("--design-input", required=True)
    revenue_device_intent.add_argument(
        "--journeys",
        required=True,
        help="JSON file containing a required_journeys array",
    )
    revenue_device_intent.add_argument(
        "--transport",
        action="append",
        required=True,
        choices=("manual_physical_device", "phone_harness"),
    )
    revenue_device_intent.add_argument("--out", required=True)
    revenue_device_intent.add_argument("--json", action="store_true")
    revenue_device_reality = revenue_sub.add_parser(
        "device-reality-gate",
        help="verify supervised device evidence against a sealed AppForge intent envelope; never operates a device",
    )
    revenue_device_reality.add_argument("--root", default=".")
    revenue_device_reality.add_argument("--intent-envelope", required=True)
    revenue_device_reality.add_argument("--evidence", required=True)
    revenue_device_reality.add_argument(
        "--out", default=".factory/appforge/device-reality.json"
    )
    revenue_device_reality.add_argument("--json", action="store_true")
    revenue_appforge_eas = revenue_sub.add_parser(
        "appforge-eas",
        help="validate a candidate-bound EAS profile handoff without reading credentials or submitting to Apple",
    )
    revenue_appforge_eas.add_argument("--root", default=".")
    revenue_appforge_eas.add_argument("--candidate", required=True)
    revenue_appforge_eas.add_argument("--eas-json", required=True)
    revenue_appforge_eas.add_argument("--build-profile", required=True)
    revenue_appforge_eas.add_argument("--submit-profile", required=True)
    revenue_appforge_eas.add_argument("--out")
    revenue_appforge_eas.add_argument("--json", action="store_true")
    revenue_rehearsal = revenue_sub.add_parser(
        "appforge-rehearse",
        help="seal a credential-free Fastlane, App Store Connect CLI, Cider, Swiftlane, or Zealot release rehearsal without running a provider",
    )
    revenue_rehearsal.add_argument("--root", default=".")
    revenue_rehearsal.add_argument("--candidate", required=True)
    revenue_rehearsal.add_argument("--submission-assurance", required=True)
    revenue_rehearsal.add_argument("--profile", required=True)
    revenue_rehearsal.add_argument(
        "--out", default=".factory/appforge/release-rehearsal.json"
    )
    revenue_rehearsal.add_argument("--json", action="store_true")
    revenue_native_surface = revenue_sub.add_parser(
        "appforge-native-surface",
        help="verify a source-bound adaptive Apple-surface preflight without building, rendering, or contacting Apple",
    )
    revenue_native_surface.add_argument("--root", default=".")
    revenue_native_surface.add_argument("--candidate", required=True)
    revenue_native_surface.add_argument("--contract", required=True)
    revenue_native_surface.add_argument("--evidence", required=True)
    revenue_native_surface.add_argument(
        "--out", default=".factory/appforge/native-surface.json"
    )
    revenue_native_surface.add_argument("--json", action="store_true")
    revenue_surface_matrix = revenue_sub.add_parser(
        "appforge-surface-matrix",
        help="generate a sealed iPhone/iPad accessibility configuration plan without operating a device",
    )
    revenue_surface_matrix.add_argument("--root", default=".")
    revenue_surface_matrix.add_argument("--candidate", required=True)
    revenue_surface_matrix.add_argument("--native-surface", required=True)
    revenue_surface_matrix.add_argument(
        "--out", default=".factory/appforge/surface-matrix.json"
    )
    revenue_surface_matrix.add_argument("--json", action="store_true")
    revenue_storefront_story = revenue_sub.add_parser(
        "appforge-storefront-story",
        help="verify source-bound Store screenshot story coverage and claim references without generating or uploading media",
    )
    revenue_storefront_story.add_argument("--root", default=".")
    revenue_storefront_story.add_argument("--candidate", required=True)
    revenue_storefront_story.add_argument("--store-media", required=True)
    revenue_storefront_story.add_argument("--contract", required=True)
    revenue_storefront_story.add_argument("--evidence", required=True)
    revenue_storefront_story.add_argument(
        "--out", default=".factory/appforge/storefront-story.json"
    )
    revenue_storefront_story.add_argument("--json", action="store_true")
    revenue_fastlane_capture = revenue_sub.add_parser(
        "appforge-fastlane-capture",
        help="seal a capture-only Fastlane Snapshot contract without running Xcode, Fastlane, or Apple actions",
    )
    revenue_fastlane_capture.add_argument("--root", default=".")
    revenue_fastlane_capture.add_argument("--candidate", required=True)
    revenue_fastlane_capture.add_argument("--surface-matrix", required=True)
    revenue_fastlane_capture.add_argument("--storefront-story", required=True)
    revenue_fastlane_capture.add_argument("--contract", required=True)
    revenue_fastlane_capture.add_argument(
        "--out", default=".factory/appforge/fastlane-capture.json"
    )
    revenue_fastlane_capture.add_argument("--json", action="store_true")
    revenue_submission_integrity = revenue_sub.add_parser(
        "appforge-submission-integrity",
        help="fail closed on loose AppForge iPhone/iPad capture requirements without creating media",
    )
    revenue_submission_integrity.add_argument("--root", default=".")
    revenue_submission_integrity.add_argument("--candidate", required=True)
    revenue_submission_integrity.add_argument("--contract", required=True)
    revenue_submission_integrity.add_argument(
        "--out", default=".factory/appforge/submission-integrity.json"
    )
    revenue_submission_integrity.add_argument("--json", action="store_true")
    revenue_mobile_evidence = revenue_sub.add_parser(
        "appforge-mobile-evidence",
        help="normalize source-bound iOS/Android tool evidence into one candidate-bound readiness receipt without running tools or providers",
    )
    revenue_mobile_evidence.add_argument("--root", default=".")
    revenue_mobile_evidence.add_argument("--candidate", required=True)
    revenue_mobile_evidence.add_argument("--contract", required=True)
    revenue_mobile_evidence.add_argument("--evidence", required=True)
    revenue_mobile_evidence.add_argument(
        "--out", default=".factory/appforge/mobile-evidence.json"
    )
    revenue_mobile_evidence.add_argument("--json", action="store_true")
    _add_appforge_evidence_commands(revenue_sub)
    revenue_appforge_init.add_argument("--platform", choices=("ios", "android", "both"))
    revenue_appforge_init.add_argument(
        "--framework", choices=("native", "flutter", "kmp", "expo")
    )
    revenue_appforge_status.add_argument(
        "--brief",
        action="store_true",
        help="only {stage: marker, ok, path} plus the next command",
    )
    revenue_next = revenue_sub.add_parser(
        "appforge-next",
        help="name the first AppForge stage without a current receipt and the command that produces it",
    )
    revenue_next.add_argument("--root", default=".")
    revenue_next.add_argument("--json", action="store_true")
    revenue_advance = revenue_sub.add_parser(
        "appforge-advance",
        help="run the stages `next` names, in order, until a missing input, a person's step or a blocked gate",
    )
    revenue_advance.add_argument("--root", default=".")
    revenue_advance.add_argument("--json", action="store_true")
    revenue_advance.add_argument(
        "--target",
        action="append",
        metavar="PATH",
        help="advance an independent workspace relative to --root or by absolute path (repeatable)",
    )
    revenue_advance.add_argument(
        "--through-evidence-gates",
        action="store_true",
        help="also run stages that judge human-recorded evidence once every input exists (default: stop there)",
    )
    _default_stage_inputs(revenue_sub)
    _add_appforge_group(sub, revenue_sub)


# A-CON-2: an input that another stage produces defaults to that stage's default --out (still overridable).
_STAGE_INPUT_DEFAULTS = {
    ("submission-assurance", "--app-review"): ".factory/appforge/app-review.json",
    ("submission-assurance", "--store-media"): ".factory/appforge/store-media.json",
    ("submission-assurance", "--quality-audit"): ".factory/appforge/quality-audit.json",
    ("submission-assurance", "--saas-proof"): ".factory/saas-proof/latest.json",
    (
        "appforge-rehearse",
        "--submission-assurance",
    ): ".factory/appforge/submission-assurance.json",
    (
        "appforge-surface-matrix",
        "--native-surface",
    ): ".factory/appforge/native-surface.json",
    (
        "appforge-storefront-story",
        "--store-media",
    ): ".factory/appforge/store-media.json",
    (
        "appforge-fastlane-capture",
        "--surface-matrix",
    ): ".factory/appforge/surface-matrix.json",
    (
        "appforge-fastlane-capture",
        "--storefront-story",
    ): ".factory/appforge/storefront-story.json",
}
_APPFORGE_NAMES = {
    **APPFORGE_SHORT_NAMES,
    "physical-release-matrix": "appforge-physical-release-matrix",
    "prove": "appforge-prove",
}
_APPFORGE_COMMANDS = frozenset(_APPFORGE_NAMES.values())


def _add_appforge_evidence_commands(sub: Any) -> None:
    cloud = sub.add_parser(
        "appforge-cloud",
        help="prepare or verify a Codex Cloud iOS or Android build handoff",
    )
    action = cloud.add_mutually_exclusive_group(required=True)
    action.add_argument("--candidate", help="local AppForge release candidate")
    action.add_argument(
        "--verify", help="transferred handoff JSON in the cloud checkout"
    )
    cloud.add_argument("--out", help="new portable JSON file for the Codex task")
    cloud.add_argument("--sha256", help="original handoff digest for verification")
    cloud.add_argument("--root", default=".")
    cloud.add_argument("--json", action="store_true")
    export = sub.add_parser(
        "appforge-ci-export", help="bind completed CI artifact files to a mobile export"
    )
    export.add_argument("--plan", required=True)
    export.add_argument("--candidate", required=True)
    export.add_argument("--out", required=True)
    export.add_argument("--root", default=".")
    export.add_argument("--json", action="store_true")
    dossier = sub.add_parser(
        "appforge-dossier", help="seal or independently verify a mobile release dossier"
    )
    dossier.add_argument("path")
    dossier.add_argument("--root", default=".")
    mode = dossier.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out")
    mode.add_argument("--expected-root")
    mode.add_argument("--cert-identity")
    dossier.add_argument("--cert-oidc-issuer")
    dossier.add_argument("--trusted-waiver-root-sha256")
    prove = sub.add_parser(
        "appforge-prove",
        help="Compile a brief and verify local submission evidence, or replay a pinned packet offline.",
    )
    modes = prove.add_mutually_exclusive_group(required=True)
    modes.add_argument(
        "--brief", help="Compile this brief before sealing the submission packet."
    )
    modes.add_argument(
        "--verify",
        help="Read-only verification of a sealed packet, using --expected-root.",
    )
    modes.add_argument(
        "--org",
        help="Verify a pinned multi-app policy and generate a seat-scoped report.",
    )
    prove.add_argument("--root", default=".")
    prove.add_argument("--manifest", default=".factory/appforge/submission-input.json")
    prove.add_argument(
        "--expected-root",
        help="Independent SHA-256 pin for the packet or organization policy.",
    )
    prove.add_argument("--trusted-waiver-root-sha256")
    prove.add_argument("--out", help="Fresh packet output path for --brief.")
    prove.add_argument("--json", action="store_true")
    dossier.add_argument("--json", action="store_true")
    outcomes = sub.add_parser(
        "appforge-outcomes",
        help="compare opt-in store outcomes with frozen predictions",
    )
    outcomes.add_argument("plan")
    outcomes.add_argument("labels")
    outcomes.add_argument("--plan-sha256", required=True)
    outcomes.add_argument("--root", default=".")
    outcomes.add_argument("--json", action="store_true")
    device = sub.add_parser(
        "appforge-device-first-proof",
        help="verify externally captured mobile test trials",
    )
    device.add_argument("manifest")
    device.add_argument("--expected-sha256")
    device.add_argument("--root", default=".")
    device.add_argument("--json", action="store_true")
    matrix = sub.add_parser(
        "appforge-physical-release-matrix",
        help="replay release-critical journeys on both physical mobile platforms",
        description=(
            "Verify factory.appforge.physical-release-matrix.v1: provide one candidate "
            "and platforms.ios and platforms.android. Each platform needs artifact and "
            "inventory path/sha256 references, billing applicability, and proofs keyed "
            "by upgrade, offline, accessibility, rollback, and billing when applicable. "
            "For billing=false supply billing_exemption with reviewed_by and reason, "
            "and an external --billing-policy-sha256 pin. "
            "Inventory comes from xctrace list devices or adb devices -l (USB). "
            "Each proof is a pinned device-first-proof manifest whose approved assertion "
            "matches its journey key."
        ),
    )
    matrix.add_argument("--matrix", required=True)
    matrix.add_argument(
        "--billing-policy-sha256",
        help="external SHA-256 of canonical JSON with candidate and exemptions keyed by "
        "platform; exemption rows contain artifact_sha256, reviewed_by, and reason",
    )
    matrix.add_argument("--root", default=".")
    matrix.add_argument("--json", action="store_true")


def _default_stage_inputs(revenue_sub: Any) -> None:
    for (command, flag), default in _STAGE_INPUT_DEFAULTS.items():
        for action in revenue_sub.choices[command]._actions:
            if flag in action.option_strings:
                action.required = False
                action.default = default
                action.help = f"default: {default}"


def _add_appforge_group(sub: Any, revenue_sub: Any) -> None:
    appforge = sub.add_parser(
        "appforge",
        help="Build and verify mobile apps with AppForge",
    )
    group = appforge.add_subparsers(required=True, dest="appforge_cmd")
    helps = {action.dest: action.help for action in revenue_sub._choices_actions}
    for short, long in _APPFORGE_NAMES.items():
        source = revenue_sub.choices[long]
        child = group.add_parser(
            short,
            parents=[source],
            add_help=False,
            help=helps.get(long) or long,
            description=source.description,
        )
        child.set_defaults(revenue_cmd=long)


def _command_validate(args: Any, root: Path) -> dict:
    from .revenueforge import validate_products

    payload = validate_products(root, Path(args.products))
    return payload


def _command_build(args: Any, root: Path) -> dict:
    from .revenueforge import build_revenue_bundle

    payload = build_revenue_bundle(root, Path(args.products), Path(args.out_dir))
    return payload


def _command_growth_plan(args: Any, root: Path) -> dict:
    from .revenueforge import plan_growth

    payload = plan_growth(root, Path(args.products), Path(args.growth))
    if args.out:
        out = Path(args.out)
        out = out.resolve() if out.is_absolute() else (root / out).resolve()
        out.relative_to(root)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        payload = {**payload, "path": str(out)}
    return payload


def _command_benchmark(args: Any, root: Path) -> dict:
    from .revenueforge import benchmark_cell

    payload = benchmark_cell(
        json.loads(Path(args.records).read_text(encoding="utf-8-sig"))
    )
    return payload


def _command_replay(args: Any, root: Path) -> dict:
    from .revenue_evidence import replay_purchase_journey

    payload = replay_purchase_journey(
        root, Path(args.products), Path(args.events), Path(args.out)
    )
    return payload


def _command_testflight_sync(args: Any, root: Path) -> dict:
    from .revenue_evidence import sync_testflight_evidence

    payload = sync_testflight_evidence(root, Path(args.feedback), Path(args.out))
    return payload


def _command_failure_matrix(args: Any, root: Path) -> dict:
    from .revenue_evidence import evaluate_failure_matrix

    payload = evaluate_failure_matrix(
        root, Path(args.products), Path(args.evidence), Path(args.out)
    )
    return payload


def _command_policy_watch(args: Any, root: Path) -> dict:
    from .revenue_evidence import watch_policy_drift

    payload = watch_policy_drift(
        root, Path(args.registry), Path(args.snapshot), Path(args.out)
    )
    return payload


def _command_memory_promote(args: Any, root: Path) -> dict:
    from .revenue_evidence import promote_evidence_memory

    payload = promote_evidence_memory(root, Path(args.entry), Path(args.out))
    return payload


def _command_memory_query(args: Any, root: Path) -> dict:
    from .revenue_evidence import query_evidence_memory

    payload = query_evidence_memory(root, args.app_id, args.journey, args.at)
    return payload


def _command_billing_reconcile(args: Any, root: Path) -> dict:
    from .revenue_integrity import reconcile_billing_events

    payload = reconcile_billing_events(
        root, Path(args.products), Path(args.events), Path(args.out)
    )
    return payload


def _command_experiment_plan(args: Any, root: Path) -> dict:
    from .revenue_integrity import plan_revenue_experiment

    payload = plan_revenue_experiment(
        root, Path(args.products), Path(args.experiment), Path(args.out)
    )
    return payload


def _command_integrity(args: Any, root: Path) -> dict:
    from .revenue_integrity import evaluate_revenue_integrity

    payload = evaluate_revenue_integrity(
        root,
        Path(args.products),
        Path(args.ledger),
        Path(args.experiment) if args.experiment else None,
        Path(args.baseline) if args.baseline else None,
        Path(args.out),
    )
    return payload


def _command_app_review_gate(args: Any, root: Path) -> dict:
    from .app_review_gate import verify_app_review_readiness

    payload = verify_app_review_readiness(
        root, Path(args.contract), Path(args.evidence), Path(args.out)
    )
    return payload


def _command_store_media_gate(args: Any, root: Path) -> dict:
    from .appforge_store_media import verify_store_media

    payload = verify_store_media(
        root, Path(args.contract), Path(args.evidence), Path(args.out)
    )
    return payload


def _command_quality_audit(args: Any, root: Path) -> dict:
    from .appforge_quality_audit import verify_quality_audit

    payload = verify_quality_audit(
        root, Path(args.contract), Path(args.evidence), Path(args.out)
    )
    return payload


def _command_submission_assurance(args: Any, root: Path) -> dict:
    from .appforge_submission_assurance import verify_submission_assurance

    payload = verify_submission_assurance(
        root,
        Path(args.contract),
        Path(args.app_review),
        Path(args.store_media),
        Path(args.saas_proof),
        Path(args.quality_audit),
        Path(args.out),
        Path(args.report_dir),
        Path(args.oracle_authority) if args.oracle_authority else None,
    )
    return payload


def _command_appforge_oracle(args: Any, root: Path) -> dict:
    from .appforge_oracle import verify_appforge_oracle_authority

    payload = verify_appforge_oracle_authority(
        root, Path(args.authority), out=Path(args.out) if args.out else None
    )
    return payload


def _command_device_reality_intent(args: Any, root: Path) -> dict:
    from .appforge_device_reality import create_device_reality_intent_envelope
    from .revenueforge import RevenueForgeError

    journey_path = (
        Path(args.journeys).resolve()
        if Path(args.journeys).is_absolute()
        else (root / Path(args.journeys)).resolve()
    )
    journey_path.relative_to(root)
    if not journey_path.is_file() or journey_path.stat().st_size > 1048576:
        raise RevenueForgeError(
            "APPFORGE_DEVICE_REALITY_INPUT_UNAVAILABLE",
            "journeys input must be a regular workspace JSON file up to 1 MiB",
        )
    journeys_input = json.loads(journey_path.read_text(encoding="utf-8-sig"))
    journeys = (
        journeys_input.get("required_journeys")
        if isinstance(journeys_input, dict)
        else journeys_input
    )
    payload = create_device_reality_intent_envelope(
        root,
        Path(args.oracle_authority),
        Path(args.design_input),
        journeys,
        args.transport,
        Path(args.out),
    )
    return payload


def _command_device_reality_gate(args: Any, root: Path) -> dict:
    from .appforge_device_reality import verify_device_reality

    payload = verify_device_reality(
        root, Path(args.intent_envelope), Path(args.evidence), Path(args.out)
    )
    return payload


def _command_appforge_eas(args: Any, root: Path) -> dict:
    from .appforge_eas import verify_eas_preflight

    payload = verify_eas_preflight(
        root,
        Path(args.candidate),
        Path(args.eas_json),
        args.build_profile,
        args.submit_profile,
        out=Path(args.out) if args.out else None,
    )
    return payload


def _command_appforge_rehearse(args: Any, root: Path) -> dict:
    from .appforge_release_rehearsal import create_release_rehearsal

    payload = create_release_rehearsal(
        root,
        Path(args.candidate),
        Path(args.submission_assurance),
        Path(args.profile),
        Path(args.out),
    )
    return payload


def _command_appforge_native_surface(args: Any, root: Path) -> dict:
    from .appforge_native_surface import verify_native_surface

    payload = verify_native_surface(
        root,
        Path(args.candidate),
        Path(args.contract),
        Path(args.evidence),
        Path(args.out),
    )
    return payload


def _command_appforge_surface_matrix(args: Any, root: Path) -> dict:
    from .appforge_native_surface import create_surface_matrix

    payload = create_surface_matrix(
        root, Path(args.candidate), Path(args.native_surface), Path(args.out)
    )
    return payload


def _command_appforge_storefront_story(args: Any, root: Path) -> dict:
    from .appforge_storefront_story import verify_storefront_story

    payload = verify_storefront_story(
        root,
        Path(args.candidate),
        Path(args.store_media),
        Path(args.contract),
        Path(args.evidence),
        Path(args.out),
    )
    return payload


def _command_appforge_fastlane_capture(args: Any, root: Path) -> dict:
    from .appforge_fastlane_capture import create_fastlane_capture_contract

    payload = create_fastlane_capture_contract(
        root,
        Path(args.candidate),
        Path(args.surface_matrix),
        Path(args.storefront_story),
        Path(args.contract),
        Path(args.out),
    )
    return payload


def _command_appforge_submission_integrity(args: Any, root: Path) -> dict:
    from .appforge_submission_integrity import verify_submission_integrity

    payload = verify_submission_integrity(
        root, Path(args.candidate), Path(args.contract), Path(args.out)
    )
    return payload


def _command_appforge_ci_export(args: Any, root: Path) -> dict:
    from .appforge_eas import pack_provider_return

    return pack_provider_return(
        root, Path(args.plan), Path(args.candidate), Path(args.out)
    )


def _command_appforge_mobile_evidence(args: Any, root: Path) -> dict:
    from .appforge_mobile_evidence import verify_mobile_evidence

    payload = verify_mobile_evidence(
        root,
        Path(args.candidate),
        Path(args.contract),
        Path(args.evidence),
        Path(args.out),
    )
    return payload


def _command_appforge_dossier(args: Any, root: Path) -> dict:
    from .appforge_submission_assurance import appforge_dossier

    return appforge_dossier(
        root,
        Path(args.path),
        out=Path(args.out) if args.out else None,
        expected_root=args.expected_root,
        cert_identity=args.cert_identity,
        cert_oidc_issuer=args.cert_oidc_issuer,
        trusted_waiver_root_sha256=getattr(args, "trusted_waiver_root_sha256", None),
    )


def _command_appforge_prove(args, root):
    from .appforge_submission_assurance import appforge_submission_packet
    from .appforge_design import compile_appforge_design
    from .revenue_evidence import _read_json

    if args.brief:
        if args.expected_root:
            raise ValueError("Supply an independent root during verification only.")
        design = compile_appforge_design(
            root, Path(args.brief), Path(".factory/appforge/design")
        )
        path = Path(args.manifest)
        manifest, _ = _read_json(root, path)
        ref = (
            manifest.get("evidence", {}).get("design")
            if isinstance(manifest.get("evidence"), dict)
            else None
        )
        if not isinstance(ref, dict) or ref.get("sha256") != design["contract_sha256"]:
            raise ValueError(
                "Bind evidence.design to the newly compiled design contract."
            )
        out = Path(args.out or ".factory/appforge/submission-packet.json")
        return appforge_submission_packet(
            root,
            path,
            out=out,
            trusted_waiver_root_sha256=args.trusted_waiver_root_sha256,
        )
    if args.out or not args.expected_root:
        raise ValueError(
            "Read-only verification needs --expected-root and cannot write --out."
        )
    if args.org:
        return _org_proof(root, args, appforge_submission_packet)
    return appforge_submission_packet(
        root,
        Path(args.verify),
        expected_root=args.expected_root,
        trusted_waiver_root_sha256=args.trusted_waiver_root_sha256,
    )


def _org_proof(root, args, verify):
    from . import file_sha256, compat_sha
    from .revenue_evidence import _local, _read_json

    path = _local(root, Path(args.org))
    if file_sha256(path) != args.expected_root:
        raise ValueError("Organization policy digest mismatch.")
    policy, _ = _read_json(root, path)
    if type(policy.get("require_mutation", True)) is not bool:
        raise ValueError("require_mutation must be a boolean.")
    apps = policy.get("apps")
    if (
        policy.get("schema") != "factory.appforge.org.v1"
        or not isinstance(apps, list)
        or not 1 <= len(apps) <= 100
    ):
        raise ValueError("Supply a pinned policy with 1 to 100 app entries.")
    records = []
    seen = set()
    for row in apps:
        record = _org_entry(root, row, policy, verify)
        if record["app"] in seen:
            raise ValueError("Duplicate app identity.")
        seen.add(record["app"])
        records.append(record)
    if file_sha256(path) != args.expected_root:
        raise ValueError("Organization policy changed during review.")
    body = dict(
        schema="factory.appforge.org-audit.v1",
        policy_sha256=args.expected_root,
        apps=records,
        authority="read_only",
    )
    return dict(
        body, receipt_sha256=compat_sha(body), ok=True, marker="APPFORGE_ORG_VERIFIED"
    )


def _org_entry(root, row, policy, verify):
    from .revenue_evidence import _local

    keys = ("app", "seat", "workspace", "packet", "expected_root")
    if not isinstance(row, dict) or not all(
        isinstance(row.get(k), str) and row[k].strip() for k in keys
    ):
        raise ValueError(
            "Each app needs a name, responsible seat, workspace and pinned packet."
        )
    workspace = (root / row["workspace"]).resolve()
    if not workspace.is_relative_to(root) or not workspace.is_dir():
        raise ValueError("App workspace must stay inside the organization root.")
    path = _local(workspace, Path(row["packet"]))
    result = verify(
        workspace,
        path,
        expected_root=row["expected_root"],
        trusted_waiver_root_sha256=policy.get("waiver_root_sha256"),
    )
    if policy.get("require_mutation", True) and "mutation" not in result["input"]:
        raise ValueError("Organization policy requires device mutation evidence.")
    return dict(
        app=row["app"],
        seat=row["seat"],
        candidate=result["candidate"],
        packet_root=result["root_sha256"],
        waivers=result.get("verified", {}).get("prestige_waivers", {}),
    )


def _command_appforge_outcomes(args: Any, root: Path) -> dict:
    from .appforge_submission_assurance import evaluate_appforge_outcomes

    return evaluate_appforge_outcomes(
        root, Path(args.plan), Path(args.labels), args.plan_sha256
    )


def _command_appforge_device_first_proof(args: Any, root: Path) -> dict:
    from .appforge_device_reality import verify_device_first_proof

    return verify_device_first_proof(
        root, Path(args.manifest), expected_sha256=args.expected_sha256
    )


def _command_appforge_physical_release_matrix(args: Any, root: Path) -> dict:
    from .appforge_device_reality import verify_physical_release_matrix

    return verify_physical_release_matrix(
        root, Path(args.matrix), billing_policy_sha256=args.billing_policy_sha256
    )


def _command_evidence_kit(args: Any, root: Path) -> dict:
    from .appforge_evidence_kit import create_evidence_kit

    payload = create_evidence_kit(
        root,
        Path(args.candidate),
        Path(args.design_input),
        Path(args.out_dir),
        platform=args.platform,
        framework=args.framework,
    )
    return payload


def _command_appforge_cloud(args: Any, root: Path) -> dict:
    from .appforge_eas import codex_cloud_handoff

    return codex_cloud_handoff(root, args)


def _command_appforge_build(args: Any, root: Path) -> dict:
    from .appforge_evidence_kit import create_expo_starter, _local

    candidate = _local(root, Path(args.candidate))
    destination = _local(root, Path(args.out_dir), must_exist=False)
    if args.target == "expo":
        return create_expo_starter(root, candidate, destination)
    from .appforge_native_surface import build_android_app

    return build_android_app(root, candidate, destination)


def _command_appforge_init(args: Any, root: Path) -> dict:
    from .appforge_evidence_kit import initialize_appforge

    payload = initialize_appforge(
        root,
        Path(args.out_dir),
        platform=args.platform,
        framework=args.framework,
        app_name=args.app_name,
        bundle_identifier=args.bundle_identifier,
        version=args.version,
        build_number=args.build_number,
        source_commit=args.source_commit,
        audience=args.audience,
        primary_job=args.primary_job,
        desired_emotion=args.desired_emotion,
    )
    return payload


def _command_appforge_status(args: Any, root: Path) -> dict:
    from .appforge_design import appforge_design_projection, appforge_status_brief

    if args.stage is not None:
        return appforge_design_projection(root, stage=args.stage)
    from .revenue_evidence import receipt_paths

    inventory = tuple(receipt_paths(root, "*.json"))  # one walk serves status and next
    payload = appforge_design_projection(root, inventory=inventory)
    brief = appforge_status_brief(root, payload, inventory)
    return (
        brief if getattr(args, "brief", False) else {**payload, "next": brief["next"]}
    )


def _command_appforge_next(args: Any, root: Path) -> dict:
    from .appforge_design import appforge_next

    return appforge_next(root)


def _command_appforge_design(args: Any, root: Path) -> dict:
    from .appforge_design import compile_appforge_design

    payload = compile_appforge_design(root, Path(args.brief), Path(args.out_dir))
    return payload


def _typed_command(args: Any) -> str:
    """Name the command the way the user typed it (`appforge eas`, not `revenue appforge-eas`)."""
    short = getattr(args, "appforge_cmd", None)
    return f"appforge {short}" if short else f"revenue {args.revenue_cmd}"


def _advance_stop(step: dict, through_evidence_gates: bool) -> str | None:
    """Why `advance` must not run the stage `next` names; None when it may run it."""
    if not step.get("argv"):
        return "complete" if step.get("stage") == "complete" else "no runnable command"
    if step.get("inputs_missing"):
        return f"{step['stage']} needs {' '.join(step['inputs_missing'])}"
    if step.get("human_required") and not through_evidence_gates:
        return f"{step['stage']} judges human-recorded evidence; fill it, then rerun with --through-evidence-gates"
    return None


def _command_appforge_advance(args: Any, root: Path) -> dict:
    targets = getattr(args, "target", None)
    if not targets:
        return _advance_appforge_target(args, root)

    from concurrent.futures import ThreadPoolExecutor

    roots: list[Path] = []
    for target in targets:
        workspace = (root / target).resolve()
        if not workspace.is_dir():
            raise ValueError(f"AppForge target is not a directory: {target}")
        if any(
            workspace.is_relative_to(other) or other.is_relative_to(workspace)
            for other in roots
        ):
            raise ValueError(f"AppForge target overlaps another target: {target}")
        roots.append(workspace)

    from .worker_budget import optimal_worker_count

    workers = max(1, optimal_worker_count("io_bound", items=len(roots), cap=16))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(
            pool.map(
                lambda workspace: _advance_appforge_batch_target(args, workspace), roots
            )
        )
    ok = all(result["ok"] for result in results)
    return {
        "schema": "factory.appforge.advance-batch.v1",
        "marker": "APPFORGE_ADVANCE_STOPPED" if ok else "APPFORGE_ADVANCE_BLOCKED",
        "ok": ok,
        "targets": results,
        "authority": "runs local AppForge verifiers only; " + _AUTHORITY_LINE,
    }


def _advance_appforge_batch_target(args: Any, root: Path) -> dict:
    steps: list[dict] = []
    try:
        result = _advance_appforge_target(args, root, steps)
    except (OSError, ValueError) as exc:
        result = {
            "schema": "factory.appforge.advance.v1",
            "marker": "APPFORGE_ADVANCE_BLOCKED",
            "ok": False,
            "steps": steps,
            "stopped": str(exc),
            "code": getattr(exc, "code", "REVENUEFORGE_INPUT_INVALID"),
        }
    return {"target": str(root), **result}


def _mobile_matrix_blocker(root):
    """Do not promote a complete or dossier handoff past stale physical evidence."""
    from .appforge_evidence_kit import appforge_init_projection
    from .appforge_device_reality import verify_physical_release_matrix

    current = appforge_init_projection(root).get("latest") or {}
    candidate = current.get("candidate")
    if not candidate and not current.get("mobile_workflow"):
        return None
    path = Path(".factory/appforge/physical-release-matrix.json")
    evidence = verify_physical_release_matrix(root, path)
    if (
        not candidate
        or evidence.get("ok") is not True
        or evidence.get("candidate") != candidate
    ):
        return f"Verify the current iOS and Android builds with factory appforge physical-release-matrix --matrix {path.as_posix()} --json"
    return None


def _advance_appforge_target(
    args: Any, root: Path, steps: list[dict] | None = None
) -> dict:
    """Run what `next` names with the same handlers a person would call. Adds no authority and skips nothing."""
    import argparse

    from .appforge_design import _NEXT_CHAIN, appforge_next

    parser = argparse.ArgumentParser(prog="factory", add_help=False)
    add_parser(parser.add_subparsers(dest="cmd"))
    if steps is None:
        steps = []
    stop = "step limit reached"
    for _ in range(len(_NEXT_CHAIN)):
        step = appforge_next(root)
        if step["stage"] in {"complete", "dossier", "submission-assurance"}:
            if issue := _mobile_matrix_blocker(root):
                steps.append(
                    dict(
                        stage="physical-release-matrix",
                        marker="APPFORGE_PHYSICAL_RELEASE_MATRIX_BLOCKED",
                        ok=False,
                    )
                )
                stop = issue
                break
        stop = _advance_stop(step, args.through_evidence_gates) or ""
        if stop:
            break
        stage_args = parser.parse_args(step["argv"][1:])
        payload = _COMMANDS[stage_args.revenue_cmd](stage_args, root)
        steps.append(
            {
                "stage": step["stage"],
                "marker": payload.get("marker"),
                "ok": payload.get("ok", True),
                "path": payload.get("path"),
            }
        )
        if payload.get("ok") is False:
            stop = f"{step['stage']} blocked: rerun `factory appforge status --stage {step['stage']}`"
            break
    blocked = bool(steps) and steps[-1]["ok"] is False
    return {
        "schema": "factory.appforge.advance.v1",
        "marker": "APPFORGE_ADVANCE_BLOCKED" if blocked else "APPFORGE_ADVANCE_STOPPED",
        "ok": not blocked,
        "steps": steps,
        "stopped": stop,
        "authority": "runs local AppForge verifiers only; " + _AUTHORITY_LINE,
    }


_AUTHORITY_LINE = "no App Store write, offer send, experiment promotion, review publication, deployment, or credential access"


_COMMANDS = {
    "validate": _command_validate,
    "build": _command_build,
    "growth-plan": _command_growth_plan,
    "benchmark": _command_benchmark,
    "replay": _command_replay,
    "testflight-sync": _command_testflight_sync,
    "failure-matrix": _command_failure_matrix,
    "policy-watch": _command_policy_watch,
    "memory-promote": _command_memory_promote,
    "memory-query": _command_memory_query,
    "billing-reconcile": _command_billing_reconcile,
    "experiment-plan": _command_experiment_plan,
    "integrity": _command_integrity,
    "app-review-gate": _command_app_review_gate,
    "store-media-gate": _command_store_media_gate,
    "quality-audit": _command_quality_audit,
    "submission-assurance": _command_submission_assurance,
    "appforge-oracle": _command_appforge_oracle,
    "device-reality-intent": _command_device_reality_intent,
    "device-reality-gate": _command_device_reality_gate,
    "appforge-eas": _command_appforge_eas,
    "appforge-rehearse": _command_appforge_rehearse,
    "appforge-native-surface": _command_appforge_native_surface,
    "appforge-surface-matrix": _command_appforge_surface_matrix,
    "appforge-storefront-story": _command_appforge_storefront_story,
    "appforge-fastlane-capture": _command_appforge_fastlane_capture,
    "appforge-submission-integrity": _command_appforge_submission_integrity,
    "appforge-mobile-evidence": _command_appforge_mobile_evidence,
    "appforge-ci-export": _command_appforge_ci_export,
    "appforge-dossier": _command_appforge_dossier,
    "appforge-prove": _command_appforge_prove,
    "appforge-outcomes": _command_appforge_outcomes,
    "appforge-device-first-proof": _command_appforge_device_first_proof,
    "appforge-physical-release-matrix": _command_appforge_physical_release_matrix,
    "evidence-kit": _command_evidence_kit,
    "appforge-build": _command_appforge_build,
    "appforge-cloud": _command_appforge_cloud,
    "appforge-init": _command_appforge_init,
    "appforge-status": _command_appforge_status,
    "appforge-next": _command_appforge_next,
    "appforge-advance": _command_appforge_advance,
    "appforge-design": _command_appforge_design,
}


def _render_mobile_build(payload: dict) -> None:
    print(payload["marker"])
    print(f"Output      {payload.get('apk_path') or payload['project_path']}")
    print(f"Receipt     {payload['receipt_path']}")
    print(
        payload.get("next_action")
        or "Test this debug APK on a dedicated device before collecting release evidence."
    )


def _export_guidance(command, payload):
    if command == "quality-audit" and (journey := payload.get("onboarding")):
        count = journey["interactions"]
        print(
            f"First value in {journey['time_to_value_ms']} ms after {count} "
            f"{'interaction' if count == 1 else 'interactions'} "
            f"across {journey['milestones']} observed milestones."
        )
    if command == "appforge-cloud":
        for target, tools in payload.get("missing", {}).items():
            print(f"{target} needs {', '.join(tools)}")
        print(payload["next_action"])
    if command == "appforge-ci-export":
        print(f"Add under provider_results[{payload['provider']}]:")
        print(json.dumps(payload["reference"], sort_keys=True))
        print(payload["next_action"])


def _render_text_command(command: str, payload: dict, root: Path | None = None) -> None:
    print(payload.get("marker", "REVENUEFORGE_OK"))
    if payload.get("receipt_sha256"):
        print(f"receipt     : {payload['receipt_sha256']}")
    if command == "appforge-prove":
        print(
            "Verification root",
            payload.get("root_sha256", payload.get("policy_sha256")),
        )
    if command == "appforge-advance":
        _print_advance(payload)
    _export_guidance(command, payload)
    if command in {"appforge-status", "appforge-next"}:
        from .appforge_design import appforge_status_lines

        for line in appforge_status_lines(payload):
            print("".join(char if char.isprintable() else " " for char in line))
    if command == "submission-assurance" and not payload["ok"]:
        for finding in payload["findings"]:
            print(f"{finding['gate']}: {finding['detail']}")
        print(
            "Fix the listed gates and rerun submission-assurance with a fresh --out path."
        )
    elif payload.get("ok") is False:
        _print_blocked_reasons(payload)
    print(f"authority   : {_AUTHORITY_LINE}")
    if (
        root is not None
        and command not in {"appforge-status", "appforge-next", "appforge-cloud"}
        and "targets" not in payload
    ):
        _print_appforge_next(command, root)


def _print_advance(payload: dict) -> None:
    """One line per stage `advance` ran, then why it stopped."""
    if "targets" in payload:
        for target in payload["targets"]:
            print(f"target      : {target['target']}  {target['marker']}")
            _print_advance(target)
        return
    steps = payload.get("steps") or []
    passed = sum(1 for row in steps if row.get("ok") is not False)
    for row in steps:
        badge = "[PASS]" if row.get("ok") is not False else "[BLOCKED]"
        print(
            f"ran {badge} {row['stage']:<22} {row['marker']}  {row.get('path') or ''}"
        )
    print(f"progress    : {passed}/{len(steps)} steps succeeded")
    print(f"stopped     : {payload['stopped']}")


def _print_blocked_reasons(payload: dict) -> None:
    """A blocked gate says why on screen, not only inside its receipt."""
    from .appforge_design import _repair_messages

    seen: set[str] = set()
    for finding in (payload.get("findings") or [])[:10]:
        if not isinstance(finding, dict):
            continue
        prefix = finding.get("gate") or finding.get("code") or finding.get("stage")
        detail = next(
            (
                str(finding[k]).strip()[:500]
                for k in ("detail", "message", "remediation", "repair")
                if isinstance(finding.get(k), str) and finding.get(k).strip()
            ),
            "",
        )
        if detail and detail not in seen:
            seen.add(detail)
            print(f"  - [{prefix}] {detail}" if prefix else f"  - {detail}")
    for message in dict.fromkeys(_repair_messages(payload.get("findings"))):
        if message not in seen:
            print(f"  - {message}")
    if payload.get("path"):
        print(f"receipt path: {payload['path']}")


def _print_appforge_next(command: str, root: Path) -> None:
    """After an AppForge producer, print the chain's next step so `next` need not be run separately."""
    if command not in _APPFORGE_COMMANDS or command in {
        "appforge-ci-export",
        "appforge-prove",
    }:
        return
    from .appforge_design import _next_line, appforge_next

    try:
        lines = list(_next_line(appforge_next(root)))
    except (
        OSError,
        ValueError,
    ):  # a hint must never turn a finished command into a failure
        return
    for line in lines:
        print(line)


def run(args: Any) -> int:
    """Execute one RevenueForge/AppForge command and render its receipt."""
    from .appforge_store_media import StoreMediaError
    from .revenueforge import RevenueForgeError

    try:
        root = Path(getattr(args, "root", ".")).resolve()
        handler = _COMMANDS.get(args.revenue_cmd)
        if handler is None:
            raise ValueError(f"unknown revenue command: {args.revenue_cmd}")
        payload = handler(args, root)
    except (
        RevenueForgeError,
        StoreMediaError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        error = {
            "schema": "factory.revenueforge.error.v1",
            "marker": "REVENUEFORGE_REFUSED",
            "code": getattr(exc, "code", "REVENUEFORGE_INPUT_INVALID"),
            "message": str(exc),
            **({"path": exc.path} if getattr(exc, "path", None) else {}),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"{_typed_command(args)} refused: {error['code']}: {exc}"
            + (f" ({error['path']})" if "path" in error else ""),
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif args.revenue_cmd == "appforge-build":
        _render_mobile_build(payload)
    else:
        _render_text_command(args.revenue_cmd, payload, root)
    return 0 if payload.get("ok", True) else 1
