"""Orchestrator and pure CLI entry helper for 2027 App Store & Google Play preflight."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .preflight_binary import _unique_fields
from .preflight_checks import CHECK_HANDLERS, _linked, collect_project_files

DEFAULT_RULES_PATH = (
    Path(__file__).resolve().parent / "rules" / "store_preflight_2027.json"
)


def load_rules(rules_path: Path | str | None = None) -> dict[str, Any]:
    """Load the declarative JSON store preflight rule catalog."""
    target = Path(rules_path) if rules_path is not None else DEFAULT_RULES_PATH
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != "1":
        raise ValueError("Invalid store preflight rules schema_version")
    return data


def _compute_verdict(
    findings: list[dict[str, Any]],
    unevaluated: list[str],
    strict: bool,
) -> tuple[str, int]:
    blocked = sum(1 for f in findings if f["severity"] == "BLOCKED")
    upcoming = sum(1 for f in findings if f["severity"] == "WARNING_UPCOMING")
    if blocked > 0:
        return "PREFLIGHT_BLOCKED", 2
    if strict and (upcoming > 0 or unevaluated):
        return "PREFLIGHT_BLOCKED", 2
    if unevaluated:
        return "PREFLIGHT_PARTIAL", 4
    return "PREFLIGHT_PASS", 0


def _receipt_sha(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _day(value):
    if value is None:
        return datetime.now(timezone.utc).date()
    if type(value) is date:
        return value
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\d", value):
        raise ValueError("Expected YYYY-MM-DD")
    return date.fromisoformat(value)


def _context(root, platform, category, artifact, vitals, rules, day):
    if platform not in ("ios", "android", "both") or category not in ("app", "game"):
        raise ValueError("Invalid platform or category")
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a directory")
    missing = []
    files = collect_project_files(root, missing)
    ios = (".swift", ".m", ".mm", ".xcprivacy", "Podfile", ".ts", ".dart")
    if platform != "android" and not any(k.endswith(ios) for k in files):
        missing.append("ios_source")
    return dict(
        root=root,
        platform=platform,
        category=category,
        rules=rules,
        as_of=day,
        files=files,
        unevaluated_lanes=missing,
        artifact_path=Path(artifact) if artifact else None,
        vitals_json=Path(vitals) if vitals else None,
    )


def _evaluate(ctx):
    issues = []
    passed = 0
    rules = ctx["rules"]
    if rules["check_kinds"] != list(CHECK_HANDLERS):
        raise ValueError("Incomplete or unrecognized check catalog")
    for kind in rules["check_kinds"]:
        platform, handler = CHECK_HANDLERS[kind]
        if ctx["platform"] != "both" and platform not in ("both", ctx["platform"]):
            continue
        before = len(ctx["unevaluated_lanes"])
        rows = list(handler(ctx))
        if not rows and len(ctx["unevaluated_lanes"]) == before:
            passed += 1
        issues.extend(rows)
    for issue in issues:
        issue["store_citation"] = next(
            value
            for key, value in rules["citations"].items()
            if issue["rule_id"].startswith(key)
        )
        issue["evidence"] = issue["message"]
    return issues, passed


def _summary(findings, passed):
    levels = [item["severity"] for item in findings]
    return dict(
        total=len(findings),
        blockers=levels.count("BLOCKED"),
        upcoming_warnings=levels.count("WARNING_UPCOMING"),
        passed_checks=passed,
    )


def _report(ctx, strict):
    findings, passed = _evaluate(ctx)
    missing = sorted(set(ctx["unevaluated_lanes"]))
    verdict, code = _compute_verdict(findings, missing, strict)
    summary = _summary(findings, passed)
    core = dict(
        schema_version="1",
        rules_version=ctx["rules"]["rules_version"],
        as_of_date=ctx["as_of"].isoformat(),
        platform=ctx["platform"],
        category=ctx["category"],
        strict=strict,
        verdict=verdict,
        exit_code=code,
        semantic_coverage="partial" if missing else "complete",
        unevaluated_lanes=missing,
        summary=summary,
        findings=findings,
        rules_sha256=_receipt_sha(ctx["rules"]),
    )
    if "release_evidence" in ctx:
        core["release_evidence"] = ctx["release_evidence"]
    return {**core, "receipt_sha256": _receipt_sha(core)}


def run_store_preflight(
    root,
    platform="both",
    artifact_path=None,
    category="app",
    vitals_json=None,
    rules_path=None,
    as_of_date=None,
    strict=False,
    *,
    release_evidence_path=None,
    release_evidence_sha256=None,
):
    """Evaluate local project evidence against the selected catalog."""
    if type(strict) is not bool:
        raise ValueError("Expected boolean strict mode")
    ctx = _context(
        root,
        platform,
        category,
        artifact_path,
        vitals_json,
        load_rules(rules_path),
        _day(as_of_date),
    )
    if release_evidence_path is not None or release_evidence_sha256 is not None:
        ctx["release_evidence"] = _release_evidence(
            ctx, release_evidence_path, release_evidence_sha256
        )
    return _report(ctx, strict)


def run_appforge_preflight_argv(argv: list[str] | None = None) -> int:
    """Run preflight from CLI arguments without launching build tools."""
    fields = vars(_arguments(argv))
    fields.pop("json")
    try:
        report = run_store_preflight(
            artifact_path=fields.pop("artifact"),
            as_of_date=fields.pop("as_of"),
            rules_path=fields.pop("rules"),
            **fields,
        )
    except (KeyError, ValueError, OSError, TypeError, re.error, RecursionError):
        print("Invalid AppForge inputs or rules.", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return report["exit_code"]


def _arguments(argv):
    parser = argparse.ArgumentParser(prog="factory appforge preflight")
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--platform", choices=("ios", "android", "both"), default="both"
    )
    parser.add_argument("--artifact", default=None)
    parser.add_argument("--category", choices=("app", "game"), default="app")
    parser.add_argument("--vitals-json", default=None)
    parser.add_argument("--rules", default=None)
    parser.add_argument("--as-of", default=None)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument(
        "--release-evidence",
        dest="release_evidence_path",
        help="Pinned local candidate and receipt manifest, separate from verdict",
    )
    parser.add_argument("--release-evidence-sha256")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


# Optional evidence joins use independently pinned local bytes.
_KEYS = {"bundle_identifier", "version", "build_number", "source_commit"}
_REFS = {
    "artifact",
    "device_first_proof",
    "device_reality",
    "mobile_evidence",
    "app_review",
}
_INVALID = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    RecursionError,
    OverflowError,
    ImportError,
)
_MAX_DOC = 1_048_576
_MAX_ARTIFACT = 512 * 1024 * 1024


def _path(root, name):
    if not isinstance(name, str) or not name or len(name) > 512:
        raise ValueError("Invalid evidence path")
    relative = Path(name)
    if relative.anchor or ".." in relative.parts or "\\" in name or ":" in name:
        raise ValueError("Expected a workspace-relative evidence path")
    path = root
    for part in relative.parts:
        path /= part
        if _linked(path):
            raise ValueError("Linked evidence")
    if not path.is_file() or path.resolve() != path:
        raise ValueError("Evidence is unavailable")
    return path


def _bytes(path, maximum):
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if not data or len(data) > maximum:
        raise ValueError("Evidence size outside bounds")
    return data


def _digest(path, maximum):
    if maximum == _MAX_DOC:
        return hashlib.sha256(_bytes(path, maximum)).hexdigest()
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while block := stream.read(65536):
            total += len(block)
            if total > maximum:
                raise ValueError("Artifact too large")
            digest.update(block)
    if not total:
        raise ValueError("Empty artifact")
    return digest.hexdigest()


def _ref(root, ref, maximum=_MAX_DOC):
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise ValueError("Expected path and SHA-256")
    path = _path(root, ref["path"])
    if _digest(path, maximum) != ref["sha256"]:
        raise ValueError("Evidence hash mismatch")
    return path


def _manifest(root, name, expected):
    path = Path(name)
    if path.is_absolute():
        path = path.relative_to(root)
    path = _path(root, path.as_posix())
    raw = _bytes(path, _MAX_DOC)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected:
        raise ValueError("Evidence manifest hash mismatch")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(value, dict) or set(value) - (
        _REFS | {"schema_version", "platform", "candidate"}
    ):
        raise ValueError("Invalid evidence manifest")
    if value.get("schema_version") != "1" or value.get("platform") not in (
        "android",
        "ios",
    ):
        raise ValueError("Unknown evidence schema or platform")
    return value


def _candidate(value):
    if not isinstance(value, dict) or set(value) != _KEYS:
        raise ValueError("Missing candidate identity")
    if not all(
        type(v) is str and 0 < len(v) <= 200 and v.strip() == v for v in value.values()
    ):
        raise ValueError("Invalid candidate identity")
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", value["source_commit"]):
        raise ValueError("Expected full source commit")
    if not re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", value["bundle_identifier"], re.ASCII):
        raise ValueError("Expected a bundle identifier")
    return value


def _artifact(ctx, manifest):
    path = _ref(ctx["root"], manifest["artifact"], _MAX_ARTIFACT)
    platform = manifest["platform"]
    suffixes = {"ios": {".ipa"}, "android": {".apk", ".aab"}}
    if path.suffix.lower() not in suffixes[platform]:
        raise ValueError("Artifact platform mismatch")
    supplied = ctx["artifact_path"]
    if platform == "android" and (not supplied or supplied.resolve() != path):
        raise ValueError("Android evidence must bind the inspected artifact")
    return manifest["artifact"]["sha256"]


def _device(root, path, manifest, binary):
    from factoryline.appforge_device_reality import verify_device_first_proof

    proof = verify_device_first_proof(
        root, path, expected_sha256=manifest["device_first_proof"]["sha256"]
    )
    if (
        proof["candidate"] != manifest["candidate"]
        or proof["platform"] != manifest["platform"]
    ):
        raise ValueError("Device proof candidate mismatch")
    if any(
        run["binary_sha256"] != binary for run in (proof["runs"][0], proof["runs"][-1])
    ):
        raise ValueError("Device proof artifact mismatch")
    return {
        "state": "REPLAYED_LOCAL" if proof["ok"] is True else "LOCAL_CHECK_FAILED",
        "reported_device_kind": proof["device"]["kind"],
        "outcome": proof["status"],
        "receipt_sha256": proof["receipt_sha256"],
        "approval_sha256": proof["approval_sha256"],
    }


def _mobile(root, path, manifest, binary):
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence_receipt

    receipt = verify_mobile_evidence_receipt(root, path)
    if receipt.get("ok") is not True or receipt["candidate"] != manifest["candidate"]:
        raise ValueError("Mobile evidence failed replay")
    providers = [
        row["provider"]
        for row in receipt.get("provider_returns", [])
        if row["provider"].endswith(":" + manifest["platform"])
        and row["binary_sha256"] == binary
        and row["state"] == "BOUND"
    ]
    if not providers:
        raise ValueError("No matching provider return")
    return {
        "state": "REPLAYED_LOCAL",
        "providers": sorted(providers),
        "receipt_sha256": receipt["receipt_sha256"],
    }


def _reality(root, path, manifest, _binary):
    from factoryline.appforge_device_reality import device_reality_projection

    receipt = device_reality_projection(root, inventory=(path,))["latest"]
    if not receipt or receipt["candidate"] != manifest["candidate"]:
        raise ValueError("Device Reality receipt mismatch")
    if (
        receipt.get("marker")
        not in {"APPFORGE_DEVICE_REALITY_READY", "APPFORGE_DEVICE_REALITY_BLOCKED"}
        or type(receipt.get("ok")) is not bool
    ):
        raise ValueError("Unexpected Device Reality receipt")
    return {"state": "LOCAL_METADATA_ONLY", "receipt_sha256": receipt["receipt_sha256"]}


def _review(root, path, manifest, _binary):
    from factoryline.app_review_gate import app_review_gate_projection

    if manifest["platform"] != "ios":
        raise ValueError("Apple review evidence requires iOS")
    receipt = app_review_gate_projection(root, inventory=(path,))["latest"]
    if not receipt or receipt["candidate"] != manifest["candidate"]:
        raise ValueError("App Review receipt mismatch")
    if receipt.get("marker") not in {"APP_REVIEW_READY", "APP_REVIEW_BLOCKED"}:
        raise ValueError("Unexpected review receipt")
    if receipt.get("release_authority", {}).get("apple_approval_claim") is not False:
        raise ValueError("Untrusted approval claim")
    return {"state": "LOCAL_METADATA_ONLY", "receipt_sha256": receipt["receipt_sha256"]}


_READERS = {
    "device_first_proof": _device,
    "device_reality": _reality,
    "mobile_evidence": _mobile,
    "app_review": _review,
}


def _inspect(root, manifest, key, binary):
    if key not in manifest:
        return {"state": "MISSING"}
    if not binary:
        return {"state": "UNBOUND"}
    try:
        path = _ref(root, manifest[key])
        result = _READERS[key](root, path, manifest, binary)
        if _ref(root, manifest[key]) != path:
            raise ValueError("Evidence changed during replay")
    except _INVALID:
        return {"state": "INVALID_OR_MISMATCH"}
    return {**result, "source_sha256": manifest[key]["sha256"]}


def _release_state(manifest):
    return {
        "manifest": manifest,
        "candidate": None,
        "artifact_sha256": None,
        "app_identifier": "UNAVAILABLE",
        "approved_artifact": "UNAVAILABLE",
        "physical_execution": "UNVERIFIED",
        "store_submission": "UNVERIFIED",
        "store_approval": "UNVERIFIED",
        "evidence": {key: {"state": "MISSING"} for key in _READERS},
        "next_actions": [
            "Obtain human authorization for this exact candidate and artifact.",
            "Verify physical runs against authorized device records.",
            "Confirm submission and review separately in the provider console.",
        ],
    }


def _bind_artifact(ctx, manifest, result):
    if "artifact" not in manifest:
        result["next_actions"].insert(
            0, "Supply the exact candidate artifact and hash."
        )
        return
    try:
        result["artifact_sha256"] = _artifact(ctx, manifest)
        result["approved_artifact"] = "UNVERIFIED"
    except _INVALID:
        result["approved_artifact"] = "INVALID_OR_MISMATCH"
        result["next_actions"].insert(0, "Check the artifact path, platform and hash.")


def _inspect_manifest(ctx, name, pin):
    state = _release_state("INVALID_OR_MISMATCH")
    try:
        manifest = _manifest(ctx["root"], name, pin)
        if ctx["platform"] not in ("both", manifest["platform"]):
            raise ValueError("Platform mismatch")
        state["candidate"] = _candidate(manifest["candidate"])
    except _INVALID:
        state["next_actions"].insert(
            0, "Supply a pinned manifest and complete candidate identity."
        )
        return state
    state.update(
        manifest="HASH_MATCH", manifest_sha256=pin, platform=manifest["platform"]
    )
    state["app_identifier"] = "SUPPLIED"
    _bind_artifact(ctx, manifest, state)
    for key in _READERS:
        state["evidence"][key] = _inspect(
            ctx["root"], manifest, key, state["artifact_sha256"]
        )
    return state


def _release_evidence(ctx, path, expected_sha256):
    """Review pinned local evidence without taking device or store authority."""
    if not path:
        return _release_state("MISSING")
    return _inspect_manifest(ctx, path, expected_sha256)
