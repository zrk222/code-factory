"""Read Android build declarations without executing build scripts."""

import re
from datetime import date
from xml.etree import ElementTree as ET


def _issue(rule, path, detail, fix, level="BLOCKED"):
    return dict(
        rule_id=rule,
        severity=level,
        platform="android",
        file=path,
        message=detail,
        remediation=fix,
    )


def _values(files):
    values = {}
    for path, source in files.items():
        if path.endswith((".toml", ".properties", ".gradle", ".kts")):
            for key, val in re.findall(
                r"""([\w.-]+)\s*=\s*['"]?(\d+)(?:['"]|\b)""", source
            ):
                values[key.split(".")[-1].lower()] = int(val)
    return values


def _sdk(token, values):
    if token.isdigit():
        return int(token)
    name = re.sub(r"\.(?:get|toInt)\b.*", "", token)
    return values.get(name.split(".")[-1].lower())


def _targets(ctx):
    files = ctx["files"]
    values = _values(files)
    pat = r"""\btargetSdk(?:Version)?\b[\s=(]+['"]?([\w.]+)"""
    for path, src in files.items():
        if not path.endswith(("build.gradle", "build.gradle.kts")):
            continue
        for match in re.finditer(pat, src):
            value = _sdk(match[1], values)
            if value is None:
                ctx["unevaluated_lanes"].append("android_target_sdk")
            else:
                yield path, value


def _manifest(ctx, cfg):
    forms = set()
    for path, src in ctx["files"].items():
        if not path.endswith("AndroidManifest.xml"):
            continue
        try:
            root = ET.fromstring(src)
        except ET.ParseError:
            ctx["unevaluated_lanes"].append("android_manifest")
            continue
        features = {
            v for item in root.iter("uses-feature") for v in item.attrib.values()
        }
        form = next(
            (k for k, v in cfg["form_factor_features"].items() if v in features),
            "mobile",
        )
        forms.add(form)
    if len(forms) > 1:
        ctx["unevaluated_lanes"].append("android_form_factor_mapping")
    return next(iter(forms)) if len(forms) == 1 else "mobile"


def _locks(files, sdk, cfg):
    for path, src in files.items():
        if not path.endswith(".xml"):
            continue
        text = re.sub(r"<!--.*?-->", "", src, flags=re.S).replace("'", '"')
        locks = (
            r'screenOrientation\s*=\s*"(?:portrait|landscape|'
            r'sensorPortrait|sensorLandscape)"'
        )
        if re.search(locks, text) or "windowOptOutEdgeToEdgeEnforcement" in text:
            yield _issue(
                "PLAY_API36_LARGE_SCREEN_LOCK",
                path,
                "Large-screen layout constraint.",
                "Check adaptive layouts.",
                "WARNING",
            )
        if any(opt in text for opt in cfg["api37_removed_opt_outs"]):
            yield _issue(
                "PLAY_API37_OPT_OUT_REMOVED",
                path,
                "Resizability opt-out found.",
                "Remove the compatibility override.",
                "BLOCKED" if sdk >= 37 else "WARNING",
            )


def _level(ctx, deadline, window):
    remaining = (date.fromisoformat(deadline) - ctx["as_of"]).days
    return (
        "BLOCKED"
        if remaining <= 0
        else "WARNING_UPCOMING"
        if remaining <= window
        else "INFO"
    )


def _floor_findings(ctx, targets, form, cfg, floor):
    for path, sdk in targets:
        if sdk < floor["min_target_sdk"]:
            yield _issue(
                "PLAY_TARGET_SDK_BELOW_36",
                path,
                f"Target API {sdk} below {form} floor {floor['min_target_sdk']}.",
                "Raise the target SDK.",
                _level(ctx, cfg["enforced_since"], 60),
            )
        elif floor["upcoming_target_sdk"] and sdk < floor["upcoming_target_sdk"]:
            severity = _level(ctx, floor["enforcement_date"], floor["warn_window_days"])
            if severity != "INFO":
                yield _issue(
                    "PLAY_TARGET_SDK_37_UPCOMING",
                    path,
                    cfg["future_policy"],
                    "Plan the target SDK migration.",
                    severity,
                )


def api_findings(ctx):
    cfg = ctx["rules"]["google_play_api_floors"]
    form = _manifest(ctx, cfg)
    floor = cfg["form_factors"][form]
    targets = list(_targets(ctx))
    if not targets:
        ctx["unevaluated_lanes"].append("android_target_sdk")
        return
    yield from _floor_findings(ctx, targets, form, cfg, floor)
    highest = max(value for _, value in targets)
    if highest >= 36:
        yield from _locks(ctx["files"], highest, cfg)


def _old_tools(src, cfg):
    pattern = (
        r"""(?:com\.android\.tools\.build:gradle:|"""
        r"""com\.android\.application.{0,24}?version\s*['"]|"""
        r"""agp\s*=\s*['"])(\d+\.\d+\.\d+)"""
    )
    versions = re.findall(pattern, src)
    minimum = tuple(map(int, cfg["min_agp"].split(".")))
    old = any(tuple(map(int, v.split("."))) < minimum for v in versions)
    ndks = re.findall(r"""ndkVersion\s*=?\s*['"]r?(\d+)""", src)
    legacy = re.search(r"useLegacyPackaging\s*=?\s*true", src)
    return old or any(int(n) < cfg["min_ndk_major"] for n in ndks) or legacy


def _weak(gradle, pro, cfg):
    flags = cfg["forbidden_proguard_flags"]
    if any(re.search(r"(?m)^\s*" + re.escape(flag) + r"\b", pro) for flag in flags):
        return True
    if re.search(r"-keep\s+class\s+\*\*\s*\{\s*\*\s*;\s*\}", pro):
        return True
    for release in re.findall(r"""\brelease\b['")\s]*\{([^}]*)""", gradle):
        for flag in ("minifyEnabled", "shrinkResources"):
            if not re.search(r"(?:is)?" + flag + r"\s*=?\s*true\b", release, re.I):
                return True
    return False


def _memory(code, cfg, level):
    holder = r"static\s+(?:final\s+)?(?:Bitmap|Drawable)\b"
    companion = r"companion\s+object[^}]*\b(?:Bitmap|Drawable)\b"
    if re.search(holder + "|" + companion, code):
        yield _issue(
            "PLAY_MEMORY_STATIC_BITMAP_LEAK",
            "android",
            "Static bitmap holder.",
            "Use a bounded cache.",
            level,
        )
    if "BitmapFactory.decode" in code and not any(
        item in code for item in cfg["bounded_loader_patterns"]
    ):
        yield _issue(
            "PLAY_MEMORY_NO_BITMAP_TRIM",
            "android",
            "Unbounded decoding.",
            "Use lifecycle-managed loading.",
            level,
        )


def _native(files, gradle, cfg, levels):
    if any(p.endswith(".so") for p in files) or "externalNativeBuild" in gradle:
        if _old_tools(gradle, cfg["page_size_16kb"]):
            yield _issue(
                "PLAY_16KB_BUILD_TOOLCHAIN_OLD",
                "build.gradle",
                "Review native packaging.",
                "Upgrade AGP and NDK.",
                levels["page_size_16kb"],
            )


def build_findings(ctx, cfg, levels):
    files = ctx["files"]

    def joined(*ext):
        return "\n".join(v for p, v in files.items() if p.endswith(ext))

    gradle = joined(".gradle", ".kts", ".toml")
    yield from _native(files, gradle, cfg, levels)
    if _weak(gradle, joined(".pro"), cfg["dex_optimization"]):
        yield _issue(
            "PLAY_DEX_R8_DISABLED_OR_WEAKENED",
            "build.gradle",
            "Release shrinking weakened.",
            "Enable R8 and resource shrinking.",
            levels["dex_optimization"],
        )
    yield from _memory(
        joined(".kt", ".java"), cfg["memory_hygiene"], levels["memory_hygiene"]
    )
