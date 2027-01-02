"""Offline source evidence. Results describe matched patterns, not runtime proof."""

import os
from pathlib import Path
from xml.parsers.expat import ExpatError
import plistlib
import re
from datetime import date

from .preflight_binary import evaluate_vitals, inspect_android_artifact
from .preflight_android import api_findings, build_findings

_INVALID_PLIST = (
    ValueError,
    TypeError,
    AttributeError,
    plistlib.InvalidFileException,
    ExpatError,
)
_IOS = (".swift", ".m", ".mm", ".h", ".strings", ".xcstrings", ".plist")
_ANDROID = (
    ".kt",
    ".java",
    ".gradle",
    ".kts",
    ".xml",
    ".pro",
    ".toml",
    ".properties",
    ".so",
)
_SHARED = (".ts", ".tsx", ".dart")
_DEPS = ("Package.swift", "Podfile", "Podfile.lock", "Package.resolved")
_SKIP = {".git", ".factory", "node_modules", "build", ".gradle", "DerivedData", "Pods"}
_TEXT = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' """, re.S | re.X
)


def _read(path):
    if path.suffix == ".so":
        return ""
    with path.open("rb") as stream:
        blob = stream.read(1_048_577)
    if len(blob) > 1_048_576:
        raise ValueError("Source file exceeds preflight budget")
    if path.name == "PrivacyInfo.xcprivacy":
        return blob
    text = blob.decode("utf-8-sig")
    if path.name.startswith("Podfile") or path.suffix in (
        ".properties",
        ".toml",
        ".pro",
    ):
        return re.sub(r"(?m)^\s*#.*$", "", text)
    return _TEXT.sub(lambda m: " " if m[0].startswith("/") else m[0], text)


def _linked(path):
    return path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 1024


def _include(path):
    return path.name in (*_DEPS, "PrivacyInfo.xcprivacy") or path.suffix in (
        *_IOS,
        *_ANDROID,
        *_SHARED,
    )


def collect_project_files(root, missing):
    files = {}
    remaining = 32_000_000

    def denied(_):
        missing.append("source_read")

    for parent, dirs, names in os.walk(root, onerror=denied):
        dirs[:] = sorted(set(dirs) - _SKIP)
        for folder in dirs.copy():
            if _linked(Path(parent) / folder):
                dirs.remove(folder)
                missing.append("linked_source")
        for name in sorted(names):
            path = Path(parent) / name
            if not _include(path):
                continue
            raw = _safe_read(path, missing)
            remaining -= len(raw)
            if remaining < 0 or len(files) >= 10000:
                missing.append("source_limit")
                return files
            files[path.relative_to(root).as_posix()] = raw
    return files


def _safe_read(path, missing):
    try:
        if not _linked(path) and path.is_file():
            return _read(path)
    except (ValueError, OSError):
        pass
    missing.append("source_read")
    return ""


def _files(ctx, platform):
    suffixes = _IOS + _DEPS if platform == "ios" else _ANDROID
    return {k: v for k, v in ctx["files"].items() if k.endswith(suffixes + _SHARED)}


def _providers(files, rules, platform):
    for sdk in rules["ai_sdks"][platform]:
        markers = sdk["dependency_markers"]
        for path, src in files.items():
            deps = (
                src
                if path.endswith(_DEPS + (".gradle", ".kts", ".toml"))
                else _code(src)
            )
            if any(m.lower() in deps.lower() for m in markers) or any(
                host in src for host in sdk["hosts"]
            ):
                yield sdk["provider"], path
                break


def _code(src):
    return _TEXT.sub(" ", src)


def _any(patterns, src):
    return any(re.search(p, src, re.I) for p in patterns)


def _disclosed(provider, copy, cfg):
    return any(
        provider.lower() in phrase
        and any(term in phrase for term in cfg["disclosure_data_terms"])
        for phrase in copy
    )


def _revoked(code, name, cfg):
    assignment = rf"\b{re.escape(name)}\s*=\s*false\b"
    setting = rf"Toggle\s*\([^)]*\${re.escape(name)}\b"
    return re.search(setting, code) or any(
        re.search(pre + assignment, code, re.I) for pre in cfg["revocation_patterns"]
    )


def _guarded(code, name, cfg):
    gate = rf"\b(?:guard|if)\s+\(?\s*{re.escape(name)}\b"
    guards = list(re.finditer(gate, code))
    if not guards:
        return False
    calls = list(re.finditer(cfg["request_pattern"], code, re.I))
    return bool(calls) and all(
        any(
            _protected(code[g.start() : call.start()])
            for g in guards
            if g.start() < call.start()
        )
        for call in calls
        if not re.search(r"\bfunc\s+$", code[: call.start()])
    )


def _protected(prefix):
    if re.search(r"\bfunc\b|\|\||==\s*false", prefix):
        return False
    if prefix.startswith("guard"):
        return bool(re.search(r"else\s*\{[^{}]*\b(?:return|throw)\b[^{}]*\}", prefix))
    return prefix.count("{") > prefix.count("}") and "else" not in prefix


def _ui_copy(path, src):
    literals = r'"([^"\n]*)"'
    if path.endswith((".strings", ".xcstrings")):
        return re.findall(r"(?:=|:\s*)\s*" + literals, src)
    controls = r"\b(?:Text|Label|Alert|NSLocalizedString|title|message|subtitle)"
    return re.findall(controls + r"\s*[(:=]\s*@?" + literals, src)


def _consent(files, cfg):
    views = [src for key, src in files.items() if not key.endswith(_DEPS)]
    code = _code("\n".join(views))
    copy = [s.lower() for path, src in files.items() for s in _ui_copy(path, src)]
    pattern = "|".join(cfg["consent_gate_patterns"])
    persisted = rf"@AppStorage\s*\([^)]*\)\s*(?:private\s+)?var\s+({pattern})\b"
    names = re.findall(persisted, code, re.I)
    names += re.findall(
        rf"\b(?:let|var)\s+({pattern})\s*=\s*UserDefaults\.standard\.bool", code, re.I
    )
    valid = [n for n in names if _guarded(code, n, cfg)]
    revoke = any(_revoked(code, n, cfg) for n in valid)
    return copy, bool(valid), revoke


def _issue(rule, path, detail, fix, level="BLOCKED", platform="ios"):
    return dict(
        rule_id=rule,
        severity=level,
        platform=platform,
        file=path,
        message=detail,
        remediation=fix,
    )


def _consent_findings(provider, path, level, guard, disclosed, revoke):
    if not guard:
        yield _issue(
            "APPLE_5_1_2_I_AI_CONSENT_MISSING",
            path,
            "No persisted pre-call consent gate found.",
            "Check stored consent before sending personal data.",
            level,
        )
    if not disclosed:
        yield _issue(
            "APPLE_5_1_2_I_PROVIDER_UNDISCLOSED",
            path,
            f"No disclosure names {provider} and shared data.",
            "Name the provider and data in the consent screen.",
            level,
        )
    if not revoke:
        yield _issue(
            "APPLE_5_1_2_I_NO_REVOCATION",
            path,
            "No setting resets the persisted consent.",
            "Offer a setting to revoke consent.",
            level,
        )


def check_apple_ai_consent(ctx):
    files = _files(ctx, "ios")
    cfg = ctx["rules"]["apple_5_1_2_i"]
    copy, guard, revoke = _consent(files, cfg)
    level = date_gated_severity(ctx["as_of"], cfg["enforcement_date"], 0)
    for provider, path in _providers(files, ctx["rules"], "ios"):
        yield from _consent_findings(
            provider, path, level, guard, _disclosed(provider, copy, cfg), revoke
        )


def _signals(files, rules):
    corpus = "\n".join(src for k, src in files.items() if k.endswith(_IOS + _DEPS))
    code = _code(corpus)
    apis = [
        cat
        for cat, pats in rules["required_reason_api_patterns"].items()
        if _any(pats, code)
    ]
    sdks = {
        sdk: meta
        for sdk, meta in rules["privacy_manifest_sdks"].items()
        if any(m in corpus for m in [sdk, *meta.get("aliases", [])])
    }
    if "ATTrackingManager" in code:
        sdks["ATTrackingManager"] = {"tracks": True, "required_data_types": []}
    return apis, sdks


def _declared(plist, category, rules):
    key = category.removeprefix("NSPrivacyAccessedAPICategory")
    codes = rules["required_reason_codes"][key]
    for row in plist.get("NSPrivacyAccessedAPITypes", []):
        reasons = row.get("NSPrivacyAccessedAPITypeReasons")
        if row.get("NSPrivacyAccessedAPIType") == category and type(reasons) is list:
            if reasons and all(code in codes for code in reasons):
                return True
    return False


def _sdk_findings(path, plist, sdks, tracking):
    declared = {
        r.get("NSPrivacyCollectedDataType")
        for r in plist.get("NSPrivacyCollectedDataTypes", [])
    }
    for sdk, meta in sorted(sdks.items()):
        if meta["tracks"] and not tracking:
            yield _issue(
                "IOS_PRIVACY_TRACKING_CONTRADICTION",
                path,
                f"Review {sdk} against tracking settings.",
                "Reconcile actual tracking with the manifest.",
            )
        if set(meta["required_data_types"]) - declared:
            yield _issue(
                "IOS_PRIVACY_SDK_DATA_MISMATCH",
                path,
                f"Expected {sdk} data types are absent.",
                "Review SDK data collection and declarations.",
            )


def _privacy(path, plist, sdks):
    tracking = plist.get("NSPrivacyTracking", False)
    domains = plist.get("NSPrivacyTrackingDomains", [])
    if type(tracking) is not bool or not isinstance(domains, list):
        raise ValueError("Invalid tracking declaration")
    if tracking and not any(isinstance(d, str) and d.strip() for d in domains):
        yield _issue(
            "IOS_PRIVACY_TRACKING_DOMAINS_EMPTY",
            path,
            "Tracking is on without domains.",
            "List the tracking domains.",
        )
    yield from _sdk_findings(path, plist, sdks, tracking)


def _reason_findings(path, plist, apis, rules):
    for category in apis:
        if not _declared(plist, category, rules):
            yield _issue(
                "IOS_REQUIRED_REASON_API_UNDECLARED",
                path,
                f"No valid reason for {category}.",
                "Declare an applicable approved reason.",
            )


def check_ios_privacy_manifest(ctx):
    rules = ctx["rules"]
    files = _files(ctx, "ios")
    apis, sdks = _signals(files, rules)
    manifests = [p for p in ctx["files"] if p.endswith("PrivacyInfo.xcprivacy")]
    if not manifests and (apis or sdks):
        yield _issue(
            "IOS_PRIVACY_MANIFEST_MISSING",
            "PrivacyInfo.xcprivacy",
            "Required API or SDK found.",
            "Provide a privacy manifest.",
        )
    if len(manifests) > 1:
        ctx["unevaluated_lanes"].append("ios_manifest_target_mapping")
    for path in manifests:
        try:
            plist = plistlib.loads(ctx["files"][path])
            yield from _privacy(path, plist, sdks)
            yield from _reason_findings(path, plist, apis, rules)
        except _INVALID_PLIST:
            ctx["unevaluated_lanes"].append("ios_privacy_manifest")


def date_gated_severity(as_of, deadline, window):
    days = (date.fromisoformat(deadline) - as_of).days
    return "BLOCKED" if days <= 0 else "WARNING_UPCOMING" if days <= window else "INFO"


def _action(code, patterns):
    # A declaration, label or comment by itself is not a report action.
    names = "|".join(patterns)
    call = rf"\b(?:{names})\s*\("
    body = rf"(?:func|fun)\s+(?:{names})\s*\([^)]*\)\s*\{{([^}}]*)\}}"
    found = re.findall(body, code)
    if found and not any(re.search(r"\w+\s*[(=]", s) for s in found):
        return False
    return bool(re.search(call, re.sub(body, "", code)))


def check_ai_content_reporting(ctx):
    cfg = ctx["rules"]["ai_content_reporting"]
    for platform in ("ios", "android"):
        if ctx["platform"] not in (platform, "both"):
            continue
        files = _files(ctx, platform)
        for path, src in files.items():
            code = _code(src)
            if not _any(cfg["output_flow_patterns"], _code(src)):
                continue
            report = _action(code, cfg["in_app_report_patterns"])
            external = _any(cfg["external_only_patterns"], src)
            block = platform != "ios" or _action(code, cfg["ios_block_filter_patterns"])
            if not (report and block):
                rule = "STORE_AI_IN_APP_REPORTING_MISSING"
                if external and not report:
                    rule = "STORE_AI_REPORTING_EXTERNAL_ONLY"
                yield _issue(
                    rule,
                    path,
                    "No matching in-app moderation flow.",
                    "Add reporting and, on iOS, blocking or filtering.",
                    platform=platform,
                )


def _binary(ctx, options, severity, static):
    if ctx["artifact_path"]:
        yield from inspect_android_artifact(
            ctx["artifact_path"],
            ctx["rules"],
            ctx["category"],
            page_severity=severity["page_size_16kb"],
            weakened=any(
                f["rule_id"] == "PLAY_DEX_R8_DISABLED_OR_WEAKENED" for f in static
            ),
            **options,
        )
    else:
        options["missing"].extend(
            ["android_binary_16kb_elf", "android_binary_dex_size"]
        )


def _vitals(ctx, options, severity):
    if ctx["vitals_json"]:
        yield from evaluate_vitals(
            ctx["vitals_json"],
            ctx["rules"],
            ctx["category"],
            mem_severity=severity["memory_hygiene"],
            **options,
        )
    else:
        options["missing"].extend(
            ["android_play_vitals_dex", "android_play_vitals_memory"]
        )


def check_google_play_feb_2027(ctx):
    feb = ctx["rules"]["google_play_feb_2027"]
    severity = {
        k: date_gated_severity(
            ctx["as_of"], v["enforcement_date"], v["warn_window_days"]
        )
        for k, v in feb.items()
    }
    static = list(build_findings(ctx, feb, severity))
    yield from static
    options = dict(
        dex_severity=severity["dex_optimization"], missing=ctx["unevaluated_lanes"]
    )
    yield from _binary(ctx, options, severity, static)
    yield from _vitals(ctx, options, severity)


CHECK_HANDLERS = {
    "apple_ai_consent": ("ios", check_apple_ai_consent),
    "ios_privacy_manifest": ("ios", check_ios_privacy_manifest),
    "google_play_api": ("android", api_findings),
    "ai_content_reporting": ("both", check_ai_content_reporting),
    "google_play_feb_2027": ("android", check_google_play_feb_2027),
}
