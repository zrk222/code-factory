"""Guided, fail-closed local evidence kit for AppForge iOS submissions.

The kit removes JSON ceremony without manufacturing evidence.  It creates
candidate-bound templates and a novice-readable worklist; every template is
deliberately incomplete until a human supplies observed local evidence.
"""

from __future__ import annotations

from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age

from pathlib import Path
from typing import Any
import hashlib
import json
import re
import subprocess

from .app_review_gate import RULES
from .appforge_quality_audit import CONDITIONAL_CHECKS, DESIGN_CHECKS, STACK_CHECKS
from .revenue_evidence import _atomic_json
from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from .appforge_quality_audit import RECEIPT_SCHEMA as QUALITY_AUDIT_SCHEMA
from .saas_proof import RECEIPT_SCHEMA as SAAS_PROOF_SCHEMA


CANDIDATE_SCHEMA = "factory.appforge.release-candidate.v1"
RECEIPT_SCHEMA = "factory.appforge.evidence-kit-receipt.v1"
MOBILE_CONTRACT_SCHEMA = "factory.appforge.mobile-evidence-contract.v1"
MOBILE_EVIDENCE_SCHEMA = "factory.appforge.mobile-evidence-input.v1"
MOBILE_TOOL_REPORT_SCHEMA = "factory.appforge.tool-report.v1"
MOBILE_PRIVACY_INVENTORY_SCHEMA = "factory.appforge.privacy-inventory.v1"
MOBILE_CHECKS = frozenset(
    {
        "build",
        "tests",
        "snapshot",
        "device_frames",
        "layout",
        "contrast",
        "accessibility",
        "store_assets",
        "permissions",
        "privacy_manifest",
        "tracking_disclosure",
        "entitlements",
        "runtime_network",
        "listing_metadata",
        "design_system_conformance",
        "adaptive_layout",
        "r8_permissions",
        "play_metadata",
    }
)
MOBILE_RELEASE_STAGES = (
    "build",
    "signing",
    "upload",
    "processing",
    "tester_group",
    "tester_invitation",
    "review_submission",
    "store_decision",
)
MAX_INPUT_BYTES = 1_048_576
CANDIDATE_KEYS = ("bundle_identifier", "version", "build_number", "source_commit")
IPHONE_JOURNEYS = (
    "first_value",
    "core_action",
    "result",
    "privacy_control",
    "error_recovery",
    "offline_recovery",
    "settings",
    "accessibility",
    "purchase",
    "restore",
)
IPAD_JOURNEYS = ("landing", "core_workspace", "result")

DOSSIER_INPUT_SCHEMA = "factory.appforge.dossier-input.v1"
DOSSIER_LANES = {
    "first_proof": {
        "factory.first-proof.native.v1",
        "factory.first-proof.typescript.v1",
    },
    "factoryline_sarif": {"2.1.0"},
    "specline": {"factory.specline.delivery-packet.v1"},
    "forgeline": {"factory.forgeline.delivery-state.v1"},
    "hsf": {"factory.hsf-decision-proof.v2"},
    "prestige": {"factory.prestige-workflow.v1", QUALITY_AUDIT_SCHEMA},
    "saas": {SAAS_PROOF_SCHEMA},
    "release_contract": {"factory.release-contract.v1"},
    "mobile": {"factory.appforge.mobile-evidence-receipt.v1"},
}


def _local(root: Path, path: Path, *, must_exist: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_EVIDENCE_KIT", must_exist)


def _text(value: object, field: str) -> str:
    result = str(value or "").strip()
    if not result or len(result) > 300:
        raise RevenueForgeError(
            "APPFORGE_EVIDENCE_KIT_CANDIDATE_INVALID",
            f"{field} must be a non-empty bounded string",
        )
    return result


_COMMIT = re.compile(r"[0-9a-f]{40}")


def resolve_source_commit(
    root: Path, value: str | None, *, local_input: Path | None = None
) -> tuple[str, bool]:
    """Validate an explicit 40-hex commit, or derive HEAD from a clean git checkout: (commit, derived)."""
    if value:
        commit = value.strip().lower()
        if not _COMMIT.fullmatch(commit):
            raise RevenueForgeError(
                "APPFORGE_INIT_COMMIT_INVALID",
                "--source-commit must be the full 40-character commit SHA of the build",
            )
        return commit, False
    commit, dirty = _checkout_source(root, local_input)
    if (
        not _COMMIT.fullmatch(commit)
        or dirty is None
        or dirty.returncode != 0
        or dirty.stdout.strip()
    ):
        raise RevenueForgeError(
            "APPFORGE_INIT_COMMIT_REQUIRED",
            "pass --source-commit, or run from a clean git checkout so HEAD can be used"
            + _dirty_hint(dirty),
        )
    return commit, True


def _checkout_source(root, local_input):
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        status = ["git", "status", "--porcelain"]
        if local_input:
            status.extend(["-z", "--untracked-files=all"])
        dirty = subprocess.run(
            status,
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        head = dirty = None
    commit = head.stdout.strip() if head and head.returncode == 0 else ""
    if local_input and dirty:
        rel = local_input.relative_to(root).as_posix()
        # Only a single untracked handoff in CF storage may accompany the checkout.
        if rel.startswith(".factory/") and dirty.stdout == f"?? {rel}\0":
            dirty.stdout = ""
    return commit, dirty


def _dirty_hint(dirty: object) -> str:
    """Name what makes the checkout dirty; Code Factory's own output under .factory/ is the usual cause."""
    porcelain = (
        getattr(dirty, "stdout", "") if getattr(dirty, "returncode", 1) == 0 else ""
    )
    paths = [line[3:] for line in str(porcelain).splitlines() if line.strip()]
    if not paths:
        return ""
    hint = f" (uncommitted: {', '.join(paths[:3])}{' ...' if len(paths) > 3 else ''})"
    if all(path.startswith(".factory/") for path in paths):
        hint += (
            "; only Code Factory output is untracked: add .factory/ops/ (and .factory/appforge/ if you do"
            " not commit receipts) to .gitignore, or pass --source-commit $(git rev-parse HEAD)"
        )
    return hint


def _check_placeholders() -> list[dict[str, str]]:
    """One row per quality check, in the shape the audit reads; every value is invalid until a person fills it."""
    return [
        {
            "id": check,
            "status": "REPLACE_WITH_passed_AFTER_REVIEW",
            "artifact_path": "REPLACE_WITH_WORKSPACE_ARTIFACT_PATH",
            "artifact_sha256": "REPLACE_WITH_ARTIFACT_SHA256",
            "performed_by": "REPLACE_WITH_NAMED_REVIEWER",
            "performed_at": "REPLACE_WITH_RFC3339_TIMESTAMP",
        }
        for check in (*DESIGN_CHECKS, *STACK_CHECKS, *CONDITIONAL_CHECKS)
    ]


def _capture_placeholders() -> list[dict[str, str]]:
    """One row per required store journey; the screenshot path, hash and route stay for a person to record."""
    return [
        {
            "id": f"{set_id}-{journey}",
            "set_id": set_id,
            "path": "REPLACE_WITH_SCREENSHOT_PATH",
            "sha256": "REPLACE_WITH_SCREENSHOT_SHA256",
            "route": "REPLACE_WITH_APP_ROUTE",
            "journey": journey,
            "capture_source": "physical_device",
        }
        for set_id, journeys in (
            ("iphone", IPHONE_JOURNEYS),
            ("ipad_13", IPAD_JOURNEYS),
        )
        for journey in journeys
    ]


def _candidate_snapshot(root: Path, path: Path) -> tuple[dict[str, Any], Path, str]:
    source = _local(root, path)
    value, digest = _artifact_json(
        source,
        "APPFORGE_EVIDENCE_KIT",
        MAX_INPUT_BYTES,
        large_message="candidate input exceeds 1 MiB",
        invalid_message="candidate input must be valid JSON",
        include_digest=True,
    )
    if (
        not isinstance(value, dict)
        or value.get("schema") != CANDIDATE_SCHEMA
        or not isinstance(value.get("candidate"), dict)
    ):
        raise RevenueForgeError(
            "APPFORGE_EVIDENCE_KIT_SCHEMA_REJECTED",
            f"candidate input must use {CANDIDATE_SCHEMA}",
        )
    value["candidate"] = {
        key: _text(value["candidate"].get(key), f"candidate.{key}")
        for key in CANDIDATE_KEYS
    }
    return value, source, digest


def _candidate_input(root: Path, path: Path) -> tuple[dict[str, Any], Path]:
    value, source, _ = _candidate_snapshot(root, path)
    return value, source


def _read_candidate(root: Path, path: Path) -> tuple[dict[str, str], Path]:
    value, source = _candidate_input(root, path)
    return value["candidate"], source


def _mobile_workflow(
    platform: str | None, framework: str | None, saved: object = None
) -> dict[str, dict[str, str]]:
    if (saved, platform, framework) == (None, None, None):
        return {}
    settings = {"platform": "both", "framework": "native"} if saved is None else saved
    if not isinstance(settings, dict) or set(settings) != {"platform", "framework"}:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_SETTINGS_INVALID", "invalid mobile_workflow settings"
        )
    platform = settings["platform"] if platform is None else platform
    framework = settings["framework"] if framework is None else framework
    if platform not in ("ios", "android", "both") or framework not in (
        "native",
        "flutter",
        "kmp",
        "expo",
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_SETTINGS_INVALID",
            "select a supported mobile platform and framework",
        )
    return {"mobile_workflow": {"platform": platform, "framework": framework}}


def _conditional_templates(items: tuple[str, ...]) -> dict[str, dict[str, str]]:
    return {
        item: {
            "status": "REPLACE_WITH_required_OR_not_applicable",
            "reviewed_by": "REPLACE_WITH_NAMED_REVIEWER",
            "rationale": "REPLACE_WITH_A_CONCRETE_RATIONALE_OF_AT_LEAST_20_CHARACTERS",
        }
        for item in items
    }


def _write_readme(
    path: Path, candidate: dict[str, str], design_input: Path, design_sha: str
) -> None:
    lines = [
        "# AppForge iOS evidence kit",
        "",
        "## What this kit does",
        "",
        "This kit binds every later check to one candidate and one user design input. It does **not** run a device, generate screenshots, access credentials, upload to Apple, submit to App Review, or claim approval.",
        "",
        "## Candidate",
        "",
        f"- Bundle identifier: `{candidate['bundle_identifier']}`",
        f"- Version/build: `{candidate['version']} ({candidate['build_number']})`",
        f"- Source commit: `{candidate['source_commit']}`",
        f"- User design input: `{design_input.as_posix()}` (`{design_sha}`)",
        "",
        "## Do these in order",
        "",
        "1. Read `WORKLIST.md`. Replace every `REPLACE_WITH...` value only with an observed fact or a named human decision.",
        "2. Collect real iPhone and iPad captures. This product kit asks for 10 iPhone journeys and 3 iPad 13-inch journeys; this is a product-quality bundle, not Apple’s global screenshot minimum.",
        "3. Run the App Review, Store media, SaaS, and quality gates. A blocked receipt is useful: fix the named gap rather than editing the receipt.",
        "4. Run `factory appforge eas` with the reviewed EAS profile to produce a credential-free handoff packet. It does not invoke EAS or Apple.",
        "5. Seal the supervised Device Reality intent envelope before collecting physical-device evidence. Its exact candidate, design-input digest, journeys, forbidden outcomes, and permitted transport cannot be rewritten by the capture worker.",
        "6. Review the local Oracle authority with `factory appforge oracle --help`, then run `factory appforge submission-assurance` after all required receipts are ready.",
        "7. Read `factory appforge status --stage submission-assurance` to find dossier blockers before preparing a release rehearsal.",
        "",
        "## Authority boundary",
        "",
        "Only a named human can authorize a later Apple handoff. Keep credentials outside this kit; use references such as a keychain item or environment-variable name only.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def _write_worklist(path: Path) -> None:
    checks = [*DESIGN_CHECKS, *STACK_CHECKS, *CONDITIONAL_CHECKS]
    lines = [
        "# AppForge evidence worklist",
        "",
        "Every item below needs a real, candidate-bound artifact. Do not mark an item passed because source code exists or an agent predicted the result.",
        "",
        "## App Review and reviewer access",
        "",
        "- [ ] Classify each conditional App Review rule with a named reviewer and concrete rationale.",
        "- [ ] Record real current-build outcomes for all required App Review checks.",
        "- [ ] Hash review notes and reviewer-access instructions; never place credentials in a receipt.",
        "",
        "## Store media",
        "",
        "- [ ] 10 distinct iPhone journeys, each from an allowed real capture source.",
        "- [ ] 3 distinct 13-inch iPad journeys: landing, core workspace, and result.",
        "- [ ] Named product/design confirmation that captures represent the candidate and storyboard.",
        "",
        "## Device Reality (optional supervised evidence lane)",
        "",
        "- [ ] Complete `device-reality-journeys.json` from user-confirmed outcomes and forbidden outcomes; placeholders are deliberately invalid.",
        "- [ ] Seal the journeys against the AppForge Oracle Authority and user design input before capture.",
        "- [ ] Collect one hash-valid artifact per sealed journey from a named, human-supervised physical-device session. Phone Harness is an allowed transport only when the human authorizes it; it is not a release authority.",
        "",
        "## Strict design, accessibility, and full-stack audit",
        "",
    ]
    lines.extend(f"- [ ] {check.replace('_', ' ')}" for check in checks)
    lines.extend(
        [
            "",
            "## Final dossier",
            "",
            "- [ ] All four gate receipts and the Oracle authority receipt are hash-valid and bound to the same candidate.",
            "- [ ] Named release owner has checked support, privacy, review notes, and reviewer-access packets.",
            "- [ ] Verify reviewed EAS build and iOS submit profile names without placing tokens or credential values in eas.json.",
            "- [ ] Generate Markdown/PDF dossier. This still does not submit to Apple.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def initialize_appforge(
    root: Path,
    out_dir: Path,
    *,
    app_name: str,
    bundle_identifier: str,
    version: str,
    build_number: str,
    source_commit: str | None,
    audience: str,
    primary_job: str,
    desired_emotion: str,
    platform: str | None = None,
    framework: str | None = None,
) -> dict[str, Any]:
    """Capture user-supplied AppForge mission inputs into a safe local start."""
    workspace = Path(root).resolve()
    settings = _mobile_workflow(platform, framework)
    commit, commit_derived = resolve_source_commit(workspace, source_commit)
    candidate = {
        "bundle_identifier": _text(bundle_identifier, "bundle_identifier"),
        "version": _text(version, "version"),
        "build_number": _text(build_number, "build_number"),
        "source_commit": commit,
    }
    mission = {
        "app_name": _text(app_name, "app_name"),
        "audience": _text(audience, "audience"),
        "primary_job": _text(primary_job, "primary_job"),
        "desired_emotion": _text(desired_emotion, "desired_emotion"),
    }
    destination = _local(workspace, out_dir, must_exist=False)
    if destination.exists():
        raise RevenueForgeError(
            "APPFORGE_INIT_OUTPUT_EXISTS",
            "AppForge init destination already exists; choose a new app-and-build directory",
        )
    destination.mkdir(parents=True, exist_ok=False)
    candidate_file = destination / "release-candidate.json"
    design_file = destination / "user-design-input.md"
    brief_file = destination / "appforge-design-brief.json"
    next_file = destination / "NEXT.md"
    _atomic_json(
        candidate_file, {"schema": CANDIDATE_SCHEMA, "candidate": candidate, **settings}
    )
    design_file.write_text(
        "# User design input\n\n"
        f"- App: {mission['app_name']}\n"
        f"- Audience: {mission['audience']}\n"
        f"- Primary job: {mission['primary_job']}\n"
        f"- Desired emotion: {mission['desired_emotion']}\n\n"
        "## User constraints and decisions\n\n"
        "Add the user's non-negotiable flows, content, accessibility needs, brand constraints, and explicit approval notes here before compiling the storyboard.\n",
        encoding="utf-8",
        newline="\n",
    )
    _atomic_json(
        brief_file,
        {
            **mission,
            **settings,
            "screens": [
                {
                    "id": "landing",
                    "user_goal": mission["primary_job"],
                    "primary_action": "continue",
                }
            ],
        },
    )
    here = destination.relative_to(workspace).as_posix()
    next_file.write_text(
        "# AppForge Init — next safe actions\n\n"
        "1. Edit `user-design-input.md` with the user's actual constraints and approval notes.\n"
        f"2. Compile the storyboard: `factory appforge design --root . --brief {here}/appforge-design-brief.json --out-dir .factory/appforge/design --json`.\n"
        f"3. Create the evidence workspace: `factory appforge kit --root . --candidate {here}/release-candidate.json --design-input {here}/user-design-input.md --out-dir .factory/appforge/evidence --json`.\n"
        + (
            "4. Open the evidence kit's README.md to review the mobile specification and import the candidate's exports.\n"
            f"5. Optional Codex Cloud build handoff for this clean commit: `factory appforge cloud --candidate {here}/release-candidate.json --out .factory/appforge/cloud.json`. Review the task before dispatch.\n"
            if settings
            else "4. Validate the reviewed EAS profiles with `factory appforge eas`; do not put tokens or credential values in `eas.json`.\n"
            "5. Collect real evidence. The kit is not a TestFlight upload or Apple submission action.\n"
        ),
        encoding="utf-8",
        newline="\n",
    )
    artifacts = {
        "candidate": candidate_file,
        "user_design_input": design_file,
        "design_brief": brief_file,
        "next": next_file,
    }
    receipt: dict[str, Any] = {
        "schema": "factory.appforge.init-receipt.v1",
        "marker": "APPFORGE_INIT_WRITTEN",
        "ok": True,
        "action_summary": "Record the user-supplied app mission and exact release candidate, then write an AppForge start workspace and next safe actions; do not infer design decisions, collect evidence, access credentials, run devices, or submit to Apple.",
        "candidate": candidate,
        "source_commit_derived": commit_derived,
        **settings,
        "mission": mission,
        "artifacts": {
            key: value.relative_to(workspace).as_posix()
            for key, value in artifacts.items()
        },
        "authority": {
            **AUTHORITY,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "local user-input capture only; not a design approval, evidence receipt, TestFlight state, App Review submission, or Apple approval.",
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(
            receipt, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    receipt_file = destination / "appforge-init-receipt.json"
    _atomic_json(receipt_file, receipt)
    return {**receipt, "path": receipt_file.relative_to(workspace).as_posix()}


def appforge_init_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read hash-valid AppForge Init state without activating a project."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    for path in receipts_by_age(
        receipt_paths(workspace, "appforge-init-receipt.json", inventory)
    )[-100:]:
        try:
            value = read_receipt(workspace, path)
            supplied = value.pop("receipt_sha256", None)
            valid = (
                value.get("schema") == "factory.appforge.init-receipt.v1"
                and isinstance(supplied, str)
                and hashlib.sha256(
                    json.dumps(
                        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
                ).hexdigest()
                == supplied
            )
            if valid:
                current.append(
                    {
                        "path": path.relative_to(workspace).as_posix(),
                        "marker": value.get("marker"),
                        "candidate": value.get("candidate"),
                        "mission": value.get("mission"),
                        **(
                            {"mobile_workflow": value["mobile_workflow"]}
                            if "mobile_workflow" in value
                            else {}
                        ),
                        "receipt_sha256": supplied,
                    }
                )
            else:
                invalid.append(path.relative_to(workspace).as_posix())
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):
            invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.init-projection.v1",
        "marker": "APPFORGE_INIT_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "hash-verified local mission/candidate state only; not design approval, evidence, TestFlight, App Review, or Apple approval.",
    }


_MOBILE_SPEC = {
    "mobile-permissions": "The app requests a permission before explaining its purpose or loses the task after denial.",
    "mobile-privacy": "A collected data type, SDK, network host or purpose is missing from the reviewed store disclosure.",
    "mobile-tracking": "Tracking starts before the required choice or continues after denial. Review ATT applicability on iOS.",
    "mobile-export": "The build ships with an unreviewed encryption inventory or export determination.",
    "mobile-deep-links": "A supported link reaches the wrong account or an invalid link exposes a protected route.",
    "mobile-offline": "Retrying a queued action after reconnect duplicates or loses the user's work.",
}


_EXPO_APP = """import React, { useState } from 'react';
import { registerRootComponent } from 'expo';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { expo } from './app.json';

function Focus() {
  const [note, edit] = useState('');
  const [done, complete] = useState(false);
  const ready = note.trim().length > 0;
  return (
    <ScrollView contentContainerStyle={s.page} keyboardShouldPersistTaps="handled">
      <Text style={s.brand}>{expo.name}</Text>
      <Text accessibilityRole="header" style={s.title}>One thing for today</Text>
      <View style={s.card}>
        <Text style={s.label}>Your focus</Text>
        <TextInput style={s.input} accessibilityLabel="Your focus" multiline maxLength={240}
          placeholder="What matters most?" placeholderTextColor="#50646a"
          value={note} onChangeText={text => { edit(text); complete(false); }} />
        <Pressable accessibilityRole="button" accessibilityState={{ disabled: !ready }}
          disabled={!ready} onPress={() => complete(!done)}
          style={({pressed}) => [s.button, { backgroundColor: ready ? '#00624d' : '#52636a', opacity: pressed ? 0.8 : 1 }]}>
          <Text style={s.cta}>{done ? 'Reopen task' : 'Mark complete'}</Text>
        </Pressable>
        <Text accessibilityLiveRegion="polite" style={s.hint}>
          {done ? 'Done for today.' : 'This draft lasts until you close the app.'}
        </Text>
      </View>
    </ScrollView>
  );
}
const s = StyleSheet.create({
  page: { flexGrow: 1, backgroundColor: '#10292e', padding: 24, paddingTop: 78 },
  brand: { color: '#83f1cd', fontSize: 16, fontWeight: '700' },
  title: { color: '#fff', fontSize: 38, fontWeight: '800', marginVertical: 24 },
  card: { backgroundColor: '#f8fbf9', padding: 20, borderRadius: 22, gap: 16 },
  label: { fontSize: 17, color: '#10292e', fontWeight: '700' },
  input: { color: '#10292e', borderColor: '#627977', borderWidth: 1, borderRadius: 12,
    padding: 12, fontSize: 18, minHeight: 110, textAlignVertical: 'top' },
  button: { padding: 16, borderRadius: 12, alignItems: 'center' },
  cta: { color: '#fff', fontWeight: '700', fontSize: 17 },
  hint: { color: '#405559', fontSize: 14 },
});
registerRootComponent(Focus);
"""


def _expo_manifest(data: dict, name: str) -> dict:
    candidate = data["candidate"]
    identifier = candidate["bundle_identifier"]
    build = candidate["build_number"]
    if not re.fullmatch(
        r"[a-zA-Z][a-zA-Z0-9]*(?:[.][a-zA-Z][a-zA-Z0-9]*)+", identifier
    ):
        raise ValueError("Choose an iOS and Android compatible bundle identifier")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", build) or int(build) > 2100000000:
        raise ValueError("Use a positive Android-compatible integer build number")
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){0,2}", candidate["version"]):
        raise ValueError("Use a numeric mobile version such as 1.0.0")
    workflow = _mobile_workflow(None, None, data.get("mobile_workflow"))
    if workflow and workflow["mobile_workflow"]["framework"] != "expo":
        raise ValueError("Use appforge init --framework expo for an Expo project")
    platform = workflow.get("mobile_workflow", {}).get("platform", "both")
    return {
        "expo": {
            "name": name,
            "slug": identifier.lower().replace(".", "-"),
            "version": candidate["version"],
            "platforms": ["ios", "android"] if platform == "both" else [platform],
            "android": {"package": identifier, "versionCode": int(build)},
            "ios": {"bundleIdentifier": identifier, "buildNumber": build},
        }
    }


def create_expo_starter(root: Path, candidate_path: Path, out_dir: Path) -> dict:
    """Generate source only. Dependency install, signing and store access stay external."""
    data, source, digest = _candidate_snapshot(root, candidate_path)
    init = appforge_init_projection(
        root, inventory=(source.with_name("appforge-init-receipt.json"),)
    )["latest"]
    if (
        not init
        or init["candidate"] != data["candidate"]
        or init.get("mobile_workflow") != data.get("mobile_workflow")
    ):
        raise ValueError(
            "Run appforge init and use its matching release-candidate.json"
        )
    if not re.fullmatch("[0-9a-f]{40}", data["candidate"]["source_commit"]):
        raise ValueError("Invalid source commit")
    mission = init.get("mission")
    if not isinstance(mission, dict) or not isinstance(mission.get("app_name"), str):
        raise ValueError("Missing AppForge mission name")
    manifest = _expo_manifest(data, _text(mission["app_name"], "app_name"))
    folder = _local(root, out_dir, must_exist=False)
    folder.mkdir(parents=True, exist_ok=False)
    _atomic_json(folder / "app.json", manifest)
    _atomic_json(
        folder / "package.json",
        {
            "name": "appforge-starter",
            "version": "1.0.0",
            "private": True,
            "main": "index.js",
            "scripts": {"start": "expo start", "export": "expo export"},
            "dependencies": {
                "expo": "58.1.3",
                "react": "19.3.0",
                "react-native": "0.88.2",
            },
        },
    )
    (folder / "index.js").write_text(_EXPO_APP, encoding="utf-8", newline="\n")
    result = {
        "schema": "factory.appforge.expo-starter.v1",
        "marker": "APPFORGE_EXPO_SOURCE_WRITTEN",
        "candidate_sha256": digest,
        "init_receipt_sha256": init["receipt_sha256"],
        "files": {
            f: hashlib.sha256((folder / f).read_bytes()).hexdigest()
            for f in ("index.js", "app.json", "package.json")
        },
        "project_path": folder.relative_to(root).as_posix(),
        "receipt_path": (folder / "starter-receipt.json").relative_to(root).as_posix(),
        "next_action": "In the output directory run npm install, then npm start. Device and release checks remain open.",
        "authority": {**AUTHORITY, "native_build": False, "store_submission": False},
    }
    _atomic_json(folder / "starter-receipt.json", result)
    return result


def _write_mobile_kit(
    root: Path,
    destination: Path,
    candidate: dict[str, str],
    design_sha: str,
    workflow: dict[str, str],
) -> dict[str, Path]:
    platforms = (
        ["android", "ios"] if workflow["platform"] == "both" else [workflow["platform"]]
    )
    files: dict[str, Path] = {}

    def write(key: str, name: str, value: dict) -> dict[str, str]:
        path = destination / name
        _atomic_json(path, value)
        files[key] = path
        return {
            "path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    spec = write(
        "mobile_spec",
        "mobile-spec.json",
        {
            "schema": "factory.specline.delivery-packet.v1",
            "intent": {
                "candidate": candidate,
                "platforms": platforms,
                "user_design_input_sha256": design_sha,
            },
            "approval": {"origin": "pending_review", "approved_by": None},
            "obligations": [
                {"id": key, "forbidden_behavior": behavior, "gate": key}
                for key, behavior in _MOBILE_SPEC.items()
            ],
            "required_gates": list(_MOBILE_SPEC),
        },
    )
    contract = write(
        "mobile_contract",
        "mobile-contract.json",
        {
            "schema": MOBILE_CONTRACT_SCHEMA,
            "candidate": candidate,
            "platforms": platforms,
            "user_design_input_sha256": design_sha,
            "required_checks": dict.fromkeys(sorted(MOBILE_CHECKS), True),
            "candidate_reports_required": True,
            "release_workflow_required": True,
            "production_thresholds": {
                "crash_free_rate_min": 99.0,
                "anr_rate_max": 1.0,
                "hang_rate_max": 1.0,
                "startup_ms_max": 1200,
            },
        },
    )
    evidence = {
        "schema": MOBILE_EVIDENCE_SCHEMA,
        "candidate": candidate,
        "contract_sha256": contract["sha256"],
        "reports": [],
        "privacy": {},
        "mobile_spec": spec,
        "device_proofs": {},
    }
    for platform in platforms:
        producer = "xcodebuild" if platform == "ios" else "android_gradle"
        claims = {
            "tool": producer,
            "platforms": [platform],
            "checks": {"build": "not_observed"},
            "release_stages": dict.fromkeys(MOBILE_RELEASE_STAGES, "not_attempted"),
            "production_signals": {},
        }
        binary_name = "candidate.ipa" if platform == "ios" else "candidate.apk"
        export = f"exports/{platform}"
        binary = {"path": f"{export}/{binary_name}", "sha256": None}
        tool = write(
            f"{platform}_tool_report",
            f"{platform}-tool-report.json",
            {
                "schema": MOBILE_TOOL_REPORT_SCHEMA,
                "candidate": candidate,
                "binary": binary,
                "artifact": {"path": f"{export}/build-report.json", "sha256": None},
                "claims": claims,
            },
        )
        evidence["reports"].append(
            {**claims, "source_path": tool["path"], "source_sha256": tool["sha256"]}
        )
        evidence["privacy"][platform] = {
            role: write(
                f"{platform}_privacy_{role}",
                f"{platform}-privacy-{role}.json",
                {
                    "schema": MOBILE_PRIVACY_INVENTORY_SCHEMA,
                    "candidate": candidate,
                    "platform": platform,
                    "role": role,
                    "binary_sha256": None,
                    "inventory": dict.fromkeys(
                        ("sdks", "network_hosts", "consent_purposes"), None
                    ),
                    "artifacts": [
                        {"path": f"{export}/privacy-{role}.json", "sha256": None}
                    ],
                },
            )
            for role in ("declared", "observed")
        }
        evidence["device_proofs"][platform] = {
            "path": f"{export}/device-first-proof.json",
            "sha256": None,
        }

    write("mobile_input", "observations.json", evidence)
    binaries = dict.fromkeys(platforms, None)
    write(
        "dossier_input",
        "dossier-input.json",
        {
            "schema": DOSSIER_INPUT_SCHEMA,
            "candidate": candidate,
            "binaries": binaries,
            "previous": None,
            "lanes": {
                lane: {
                    "candidate": candidate,
                    "binaries": binaries,
                    "artifact": None,
                    "state": "missing",
                }
                for lane in DOSSIER_LANES
            },
        },
    )
    here = destination.relative_to(root).as_posix()
    framework = workflow["framework"]
    producer_notes = {
        "native": "Import Xcode/XCTest for iOS or Gradle/Espresso for Android.",
        "kmp": "Import Xcode/XCTest for the iOS target and Gradle/Espresso for the Android target. Link each shared-code export to its target binary.",
        "flutter": "Import flutter_test exports for observed tests and visual checks. Pair each with the corresponding Xcode or Android Gradle build export.",
        "expo": "Use the native build and test exports from the reviewed Expo build for each target.",
    }
    files["readme"] = destination / "README.md"
    files["readme"].write_text(
        f"# Mobile evidence for {candidate['bundle_identifier']}\n\n"
        f"Version {candidate['version']}, build {candidate['build_number']}, source `{candidate['source_commit']}`. "
        f"Targets: {', '.join(platforms)}. Framework: {framework}. All inputs and verifiers run locally with existing exports.\n\n"
        "1. Review the six obligations in `mobile-spec.json`. Fill in this app's permission denial, store privacy, tracking/ATT, export, deep-link and offline recovery decisions. "
        "After approval, set `approval.origin` to `human_confirmed` and record the approver in `approved_by`.\n"
        "2. Review the example production thresholds in `mobile-contract.json`. Set them for this release before importing observations.\n"
        f"3. {producer_notes[framework]} For each export, copy a platform tool report, bind the actual binary and export by workspace-relative path and SHA-256, "
        "and enter only observations supported by that producer. Add its claims and report path/hash to `observations.json`.\n"
        "4. Fill each declared inventory from the reviewed disclosure and each observed inventory from the SDK inventory, network capture and consent-flow exports. "
        "Use arrays of SDKs, network hosts and consent purposes. An empty list records a verified absence. Bind the backing exports and the same platform binary.\n"
        "5. Import a reviewed baseline/mutant/restore device manifest per platform, including screenshot and accessibility-tree baselines. "
        "Verify it locally with `factory appforge device-first-proof exports/PLATFORM/device-first-proof.json --json` after replacing PLATFORM.\n"
        "6. Refresh the SHA-256 references in `observations.json` after editing inputs. Use `Get-FileHash -Algorithm SHA256` or `shasum -a 256` on the actual files. "
        "Missing evidence produces a blocked receipt. Choose a fresh output filename for each retry.\n\n"
        f'```text\nfactory appforge mobile-evidence --candidate "{here}/release-candidate.json" --contract "{here}/mobile-contract.json" '
        f'--evidence "{here}/observations.json" --out "{here}/mobile-evidence-receipt.json" --json\n```\n\n'
        "7. Populate `dossier-input.json` with the platform binary hashes and candidate-bound artifacts for each lane. "
        "Set the previous dossier reference when continuing a release history. Seal the dossier, then verify against the root you obtained independently.\n\n"
        f'```text\nfactory appforge dossier "{here}/dossier-input.json" --out "{here}/dossier.json" --json\n'
        f'factory appforge dossier "{here}/dossier.json" --expected-root TRUSTED_ROOT_SHA256 --json\n```\n',
        encoding="utf-8",
        newline="\n",
    )
    return files


def create_evidence_kit(
    root: Path,
    candidate_path: Path,
    design_input_path: Path,
    out_dir: Path,
    *,
    platform: str | None = None,
    framework: str | None = None,
) -> dict[str, Any]:
    """Create safe templates for a human-reviewed AppForge evidence collection run."""
    workspace = Path(root).resolve()
    document, candidate_source = _candidate_input(workspace, candidate_path)
    candidate = document["candidate"]
    settings = _mobile_workflow(platform, framework, document.get("mobile_workflow"))
    design_source = _local(workspace, design_input_path)
    if design_source.stat().st_size > MAX_INPUT_BYTES:
        raise RevenueForgeError(
            "APPFORGE_EVIDENCE_KIT_INPUT_TOO_LARGE", "design input exceeds 1 MiB"
        )
    design_sha = hashlib.sha256(design_source.read_bytes()).hexdigest()
    destination = _local(workspace, out_dir, must_exist=False)
    if destination.exists():
        raise RevenueForgeError(
            "APPFORGE_EVIDENCE_KIT_OUTPUT_EXISTS",
            "evidence kit destination already exists; choose a new candidate-scoped directory",
        )
    destination.mkdir(parents=True, exist_ok=False)

    def write_json(name: str, value: dict[str, Any]) -> Path:
        path = destination / name
        _atomic_json(path, value)
        return path

    artifacts: dict[str, Path] = {}
    artifacts["candidate"] = write_json(
        "release-candidate.json",
        {"schema": CANDIDATE_SCHEMA, "candidate": candidate, **settings},
    )
    if settings:
        artifacts.update(
            _write_mobile_kit(
                workspace,
                destination,
                candidate,
                design_sha,
                settings["mobile_workflow"],
            )
        )
        return _seal_kit(
            workspace,
            destination,
            artifacts,
            candidate,
            candidate_source,
            design_source,
            design_sha,
            settings,
        )
    app_review_conditionals = tuple(
        key for key, _, mode, _, _ in RULES if mode == "conditional"
    )
    artifacts["app_review_contract"] = write_json(
        "app-review-contract.json",
        {
            "candidate": candidate,
            "applicability": _conditional_templates(app_review_conditionals),
        },
    )
    artifacts["app_review_evidence"] = write_json(
        "app-review-evidence.json",
        {"candidate": candidate, "checks": {key: False for key, *_ in RULES}},
    )
    artifacts["store_media_contract"] = write_json(
        "store-media-contract.json",
        {
            "schema": "factory.appforge.store-media-contract.v1",
            "candidate": candidate,
            "intent_sha256": design_sha,
            "require_no_alpha": True,
            "media_sets": [
                {
                    "id": "iphone",
                    "min_count": 10,
                    "max_count": 10,
                    "accepted_dimensions": [
                        {"width": 1320, "height": 2868},
                        {"width": 1290, "height": 2796},
                    ],
                    "required_journeys": list(IPHONE_JOURNEYS),
                    "allowed_capture_sources": ["physical_device"],
                },
                {
                    "id": "ipad_13",
                    "min_count": 3,
                    "max_count": 10,
                    "accepted_dimensions": [
                        {"width": 2064, "height": 2752},
                        {"width": 2048, "height": 2732},
                    ],
                    "required_journeys": list(IPAD_JOURNEYS),
                    "allowed_capture_sources": ["physical_device"],
                },
            ],
        },
    )
    artifacts["store_media_evidence"] = write_json(
        "store-media-evidence.json",
        {
            "schema": "factory.appforge.store-media-evidence.v1",
            "candidate": candidate,
            "intent_sha256": design_sha,
            "review": {
                "representative_confirmed_by": "REPLACE_WITH_NAMED_REVIEWER",
                "storyboard_confirmed_by": "REPLACE_WITH_NAMED_REVIEWER",
                "confirmed_at": "REPLACE_WITH_RFC3339_TIMESTAMP",
            },
            "captures": _capture_placeholders(),
        },
    )
    artifacts["quality_contract"] = write_json(
        "quality-contract.json",
        {
            "schema": "factory.appforge.quality-audit-contract.v1",
            "candidate": candidate,
            "user_design_input_sha256": design_sha,
            "conditional": _conditional_templates(CONDITIONAL_CHECKS),
        },
    )
    artifacts["quality_evidence"] = write_json(
        "quality-evidence.json",
        {
            "schema": "factory.appforge.quality-audit-evidence.v1",
            "candidate": candidate,
            "user_design_input_sha256": design_sha,
            "design_review": {
                "reviewed_by": "REPLACE_WITH_NAMED_REVIEWER",
                "reviewed_at": "REPLACE_WITH_RFC3339_TIMESTAMP",
                "user_design_input_considered": False,
                "storyboard_sha256": "REPLACE_WITH_REAL_STORYBOARD_SHA256",
            },
            "checks": _check_placeholders(),
        },
    )
    artifacts["oracle_authority"] = write_json(
        "oracle-authority-template.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": "REPLACE_WITH_SEALED_ORACLE_CONTRACT_PATH",
            "candidate": candidate,
            "policy_sources": [],
            "human_reviewer": "REPLACE_WITH_NAMED_RELEASE_OWNER",
            "claim_boundary": "Template only; it is not authority evidence until source-bound and verified.",
        },
    )
    artifacts["device_reality_journeys"] = write_json(
        "device-reality-journeys.json",
        {
            "required_journeys": [
                {
                    "id": journey,
                    "expected_outcome": "REPLACE_WITH_HUMAN_CONFIRMED_EXPECTED_OUTCOME",
                    "forbidden_outcome": "REPLACE_WITH_HUMAN_CONFIRMED_FORBIDDEN_OUTCOME",
                }
                for journey in (*IPHONE_JOURNEYS, *IPAD_JOURNEYS)
            ]
        },
    )
    artifacts["device_reality_evidence"] = write_json(
        "device-reality-evidence.json",
        {
            "schema": "factory.appforge.device-reality-evidence.v1",
            "candidate": candidate,
            "intent_envelope_sha256": "REPLACE_WITH_SEALED_ENVELOPE_SHA256",
            "user_design_input_sha256": design_sha,
            "supervision": {
                "approved_by": "REPLACE_WITH_ENVELOPE_APPROVER",
                "approved_at": "REPLACE_WITH_RFC3339_TIMESTAMP",
                "human_present": False,
            },
            "transport": {
                "kind": "REPLACE_WITH_manual_physical_device_OR_phone_harness",
                "user_authorized": False,
            },
            "captures": [],
        },
    )
    artifacts["eas_profile_template"] = write_json(
        "eas-profile-template.json",
        {
            "schema": "factory.appforge.eas-preflight.v1",
            "candidate": candidate,
            "eas_json_path": "REPLACE_WITH_REVIEWED_EAS_JSON_PATH",
            "build_profile": "REPLACE_WITH_EAS_BUILD_PROFILE",
            "submit_profile": "REPLACE_WITH_EAS_SUBMIT_PROFILE",
            "claim_boundary": "Template only; never place Expo, Apple, or CI credential values in this file or eas.json.",
        },
    )
    artifacts["assurance_contract"] = write_json(
        "submission-assurance-contract.json",
        {
            "schema": "factory.appforge.submission-assurance-contract.v1",
            "candidate": candidate,
            "oracle_authority": {
                "required": True,
                "path": "REPLACE_WITH_ORACLE_AUTHORITY_RECEIPT_PATH",
            },
            "reviewer_packet": {
                "support_url": "REPLACE_WITH_REACHABLE_SUPPORT_URL",
                "privacy_url": "REPLACE_WITH_REACHABLE_PRIVACY_URL",
                "review_notes_sha256": "REPLACE_WITH_REAL_REVIEW_NOTES_SHA256",
                "reviewer_access_instructions_sha256": "REPLACE_WITH_REAL_ACCESS_INSTRUCTIONS_SHA256",
                "approved_by": "REPLACE_WITH_NAMED_RELEASE_OWNER",
                "approved_at": "REPLACE_WITH_RFC3339_TIMESTAMP",
            },
        },
    )
    readme, worklist = destination / "README.md", destination / "WORKLIST.md"
    _write_readme(readme, candidate, design_source.relative_to(workspace), design_sha)
    _write_worklist(worklist)
    artifacts["readme"], artifacts["worklist"] = readme, worklist
    return _seal_kit(
        workspace,
        destination,
        artifacts,
        candidate,
        candidate_source,
        design_source,
        design_sha,
        {},
    )


def _seal_kit(
    workspace: Path,
    destination: Path,
    artifacts: dict[str, Path],
    candidate: dict[str, str],
    candidate_source: Path,
    design_source: Path,
    design_sha: str,
    settings: dict,
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_EVIDENCE_KIT_WRITTEN",
        "ok": True,
        "action_summary": "Create a candidate-bound AppForge evidence worklist and deliberately incomplete local templates; do not infer evidence, access credentials, run devices, upload media, submit to Apple, or claim approval.",
        "candidate": candidate,
        **settings,
        "candidate_source_sha256": hashlib.sha256(
            candidate_source.read_bytes()
        ).hexdigest(),
        "user_design_input": {
            "path": design_source.relative_to(workspace).as_posix(),
            "sha256": design_sha,
        },
        "artifacts": {
            key: value.relative_to(workspace).as_posix()
            for key, value in artifacts.items()
        },
        "authority": {
            **AUTHORITY,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "local setup kit only; the generated templates are not evidence and cannot establish App Review readiness, TestFlight completion, submission, or approval.",
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(
            receipt, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    _atomic_json(destination / "appforge-evidence-kit-receipt.json", receipt)
    return {
        **receipt,
        "path": (destination / "appforge-evidence-kit-receipt.json")
        .relative_to(workspace)
        .as_posix(),
    }
