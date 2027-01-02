"""Offline acceptance matrix for AppForge's 2027 store preflight."""

import hashlib
import io
import json
import plistlib
import struct
import zipfile
from datetime import date
from pathlib import Path

import pytest

from appforge.preflight import (
    DEFAULT_RULES_PATH,
    load_rules,
    run_appforge_preflight_argv,
    run_store_preflight,
)
from appforge.preflight_android import api_findings, build_findings
from appforge.preflight_binary import (
    evaluate_vitals,
    inspect_android_artifact,
    inspect_elf64_16kb,
)
from appforge.preflight_checks import (
    check_ai_content_reporting,
    check_apple_ai_consent,
    check_google_play_feb_2027,
    check_ios_privacy_manifest,
    collect_project_files,
    date_gated_severity,
)
from factoryline.appforge_quality_audit import run_store_preflight as audit_preflight
from factoryline.architecture_health import _module_classification

ROOT = Path(__file__).resolve().parents[1]
AS_OF = "2027-09-01"
BINARY = {"android_binary_16kb_elf", "android_binary_dex_size"}
VITALS = {"android_play_vitals_dex", "android_play_vitals_memory"}
CONSENT = "APPLE_5_1_2_I_AI_CONSENT_MISSING"
DISCLOSURE = "APPLE_5_1_2_I_PROVIDER_UNDISCLOSED"
REVOCATION = "APPLE_5_1_2_I_NO_REVOCATION"
ELF = "PLAY_16KB_ELF_MISALIGNED"
DEX = "PLAY_DEX_EXCEEDS_10MB_UNOPTIMIZED"
SCORE = "PLAY_DEX_SCORE_BELOW_25"
MEMORY = "PLAY_MEMORY_THRESHOLD_EXCEEDED"
SCORES = {
    "dex_optimization_score": 25,
    "dex_shrinking_score": 25,
    "dex_obfuscation_score": 25,
}
MEMORY_LIMITS = {
    "bitmap_p90_background_mb": 200,
    "bitmap_p90_services_mb": 200,
    "bitmap_p90_cached_mb": 400,
    "rss_swap_8gb_foreground_mb": 2250,
    "rss_swap_8gb_background_mb": 1500,
}
GATE = """@AppStorage("allow") var aiConsentGranted = false
func ask() {
    guard aiConsentGranted else { return }
    sendPrompt()
}
"""
REVOKE = "func revokeAIConsent() { aiConsentGranted = false }\n"
NOTICE = 'Text("Your prompts are sent to OpenAI")\n'
REPORT = """func reportAIContent() { saveReport() }
func blockContent() { hideMessage() }
Button("Report") { reportAIContent() }
Button("Block") { blockContent() }
"""


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _run(root, platform="ios", **options):
    options.setdefault("as_of_date", AS_OF)
    return run_store_preflight(root, platform=platform, **options)


def _ids(report):
    return {finding["rule_id"] for finding in report["findings"]}


def _severity(report):
    return {row["rule_id"]: row["severity"] for row in report["findings"]}


def _assert_receipt(report):
    payload = {key: value for key, value in report.items() if key != "receipt_sha256"}
    wire = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    assert report["receipt_sha256"] == hashlib.sha256(wire.encode()).hexdigest()
    assert report["summary"]["total"] == len(report["findings"])
    assert report["summary"]["blockers"] == sum(
        f["severity"] == "BLOCKED" for f in report["findings"]
    )
    assert report["summary"]["upcoming_warnings"] == sum(
        f["severity"] == "WARNING_UPCOMING" for f in report["findings"]
    )
    assert all(f["store_citation"] and f["evidence"] for f in report["findings"])
    assert report["semantic_coverage"] == (
        "partial" if report["unevaluated_lanes"] else "complete"
    )


def test_architecture_and_custom_catalog(tmp_path):
    adapter = ROOT / "factoryline/appforge_quality_audit.py"
    assert len(adapter.read_text(encoding="utf-8").splitlines()) <= 1000
    paths = [
        p.relative_to(ROOT).as_posix() for p in (ROOT / "factoryline").rglob("*.py")
    ]
    domains, _ = _module_classification(ROOT, paths)
    policy = json.loads((ROOT / "architecture-policy.json").read_text())
    assert domains["core"] <= policy["budgets"]["max_core_modules"] <= 140
    rules = load_rules(DEFAULT_RULES_PATH)
    assert (rules["schema_version"], rules["rules_version"]) == ("1", "2027.01")
    rules["ai_sdks"]["ios"] = [
        {"provider": "CustomAcmeAI", "dependency_markers": ["AcmeSDK"], "hosts": []}
    ]
    catalog = _write(tmp_path / "custom.json", json.dumps(rules))
    _write(tmp_path / "Package.swift", '.package(url: "https://example.test/AcmeSDK")')
    _write(tmp_path / "View.swift", 'Text("Hello")')
    assert _run(tmp_path)["verdict"] == "PREFLIGHT_PASS"
    report = audit_preflight(
        tmp_path, platform="ios", rules_path=catalog, as_of_date=AS_OF
    )
    assert {CONSENT, DISCLOSURE, REVOCATION} <= _ids(report)
    assert report["exit_code"] == 2
    _assert_receipt(report)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import OpenAI", {CONSENT, DISCLOSURE, REVOCATION}),
        (GATE + REVOKE + 'Text("Your prompts go to a cloud service")', {DISCLOSURE}),
        (GATE + NOTICE, {REVOCATION}),
        (GATE + REVOKE + NOTICE, set()),
        (GATE + REVOKE + NOTICE + "sendPrompt()", {CONSENT, REVOCATION}),
        (
            GATE.replace('@AppStorage("allow") ', "") + REVOKE + NOTICE,
            {CONSENT, REVOCATION},
        ),
        (GATE + REVOKE + 'let log = "Your prompts are sent to OpenAI"', {DISCLOSURE}),
    ],
)
def test_apple_consent(tmp_path, source, expected):
    _write(
        tmp_path / "Package.swift", '.package(url: "https://github.com/MacPaw/OpenAI")'
    )
    _write(tmp_path / "ChatView.swift", source)
    report = _run(tmp_path)
    assert _ids(report) == expected
    assert report["exit_code"] == (2 if expected else 0)
    _assert_receipt(report)


def test_on_device_models(tmp_path):
    _write(tmp_path / "Local.swift", "import CoreML\nimport FoundationModels\n")
    assert _run(tmp_path)["verdict"] == "PREFLIGHT_PASS"


def test_privacy_manifest_truth(tmp_path):
    _write(tmp_path / "Podfile", "pod 'FirebaseCrashlytics'\n")
    _write(tmp_path / "Prefs.swift", 'let v = UserDefaults.standard.bool(forKey: "k")')
    manifest = tmp_path / "PrivacyInfo.xcprivacy"
    assert "IOS_PRIVACY_MANIFEST_MISSING" in _ids(_run(tmp_path))
    payload = {
        "NSPrivacyTracking": True,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyCollectedDataTypes": [],
        "NSPrivacyAccessedAPITypes": [],
    }
    manifest.write_bytes(plistlib.dumps(payload))
    assert {
        "IOS_REQUIRED_REASON_API_UNDECLARED",
        "IOS_PRIVACY_TRACKING_DOMAINS_EMPTY",
        "IOS_PRIVACY_SDK_DATA_MISMATCH",
    } <= _ids(_run(tmp_path))
    payload.update(
        NSPrivacyTracking=False,
        NSPrivacyCollectedDataTypes=[
            {"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeCrashData"}
        ],
        NSPrivacyAccessedAPITypes=[
            {
                "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
            }
        ],
    )
    manifest.write_bytes(plistlib.dumps(payload))
    assert _run(tmp_path)["verdict"] == "PREFLIGHT_PASS"
    payload["NSPrivacyAccessedAPITypes"][0]["NSPrivacyAccessedAPITypeReasons"] = [
        "invalid"
    ]
    manifest.write_bytes(plistlib.dumps(payload))
    assert "IOS_REQUIRED_REASON_API_UNDECLARED" in _ids(_run(tmp_path))


def test_tracking_and_ignored_api_text(tmp_path):
    _write(tmp_path / "Notes.swift", '// UserDefaults.standard\nlet s = "UserDefaults"')
    assert _run(tmp_path)["verdict"] == "PREFLIGHT_PASS"
    _write(tmp_path / "Podfile", "pod 'FirebaseAnalytics'")
    manifest = tmp_path / "PrivacyInfo.xcprivacy"
    manifest.write_bytes(plistlib.dumps({"NSPrivacyTracking": False}))
    assert "IOS_PRIVACY_TRACKING_CONTRADICTION" in _ids(_run(tmp_path))
    manifest.write_bytes(b"invalid plist")
    assert "ios_privacy_manifest" in _run(tmp_path)["unevaluated_lanes"]


def _android(root, target="37", feature="", attributes=""):
    _write(
        root / "app/build.gradle.kts",
        f"""plugins {{ id("com.android.application") version "8.5.1" }}
android {{
    ndkVersion = "28.0.0"
    defaultConfig {{ targetSdk = {target} }}
    buildTypes {{
        release {{ isMinifyEnabled = true; isShrinkResources = true }}
    }}
}}
""",
    )
    _write(
        root / "app/src/main/AndroidManifest.xml",
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        f'{feature}<application><activity android:name=".Main" {attributes}/>'
        "</application></manifest>",
    )
    return root


@pytest.mark.parametrize(
    ("sdk", "feature", "blocked"),
    [
        ("35", "", True),
        ("35", "android.hardware.type.watch", False),
        ("35", "android.hardware.type.automotive", False),
        ("34", "android.software.leanback", False),
    ],
)
def test_android_floors(tmp_path, sdk, feature, blocked):
    marker = f'<uses-feature android:name="{feature}"/>' if feature else ""
    report = _run(_android(tmp_path, sdk, marker), "android")
    assert ("PLAY_TARGET_SDK_BELOW_36" in _ids(report)) is blocked
    if not blocked:
        assert "PLAY_TARGET_SDK_37_UPCOMING" not in _ids(report)


def test_api_37_dates_and_locks(tmp_path):
    _android(tmp_path, "libs.versions.targetSdk.get().toInt()")
    _write(tmp_path / "gradle/libs.versions.toml", '[versions]\ntargetSdk = "36"')
    report = _run(tmp_path, "android", as_of_date="2027-02-01")
    assert _severity(report)["PLAY_TARGET_SDK_37_UPCOMING"] == "WARNING_UPCOMING"
    assert (
        _severity(_run(tmp_path, "android"))["PLAY_TARGET_SDK_37_UPCOMING"] == "BLOCKED"
    )
    _android(tmp_path, "37", attributes='android:screenOrientation="portrait"')
    manifest = tmp_path / "app/src/main/AndroidManifest.xml"
    prop = (
        '<property android:name="android.window.'
        'PROPERTY_COMPAT_ALLOW_RESTRICTED_RESIZABILITY" android:value="true"/>'
    )
    _write(
        manifest,
        manifest.read_text().replace("</application>", prop + "</application>"),
    )
    assert {
        "PLAY_API36_LARGE_SCREEN_LOCK",
        "PLAY_API37_OPT_OUT_REMOVED",
    } <= _ids(_run(tmp_path, "android"))


def test_android_ext_and_properties(tmp_path):
    _android(tmp_path, "ext.targetApi")
    _write(tmp_path / "gradle.properties", "targetApi=35")
    assert "PLAY_TARGET_SDK_BELOW_36" in _ids(_run(tmp_path, "android"))
    _write(tmp_path / "gradle.properties", "targetApi=37")
    assert "PLAY_TARGET_SDK_BELOW_36" not in _ids(_run(tmp_path, "android"))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('val url = "mailto:help@example.test"', "STORE_AI_REPORTING_EXTERNAL_ONLY"),
        ("val method = ACTION_SENDTO", "STORE_AI_REPORTING_EXTERNAL_ONLY"),
        ("", "STORE_AI_IN_APP_REPORTING_MISSING"),
        (
            "fun reportAIContent() {}; reportAIContent()",
            "STORE_AI_IN_APP_REPORTING_MISSING",
        ),
        ("fun reportAIContent() { saveReport() }; reportAIContent()", None),
    ],
)
def test_android_reporting(tmp_path, source, expected):
    _android(tmp_path)
    _write(
        tmp_path / "Chat.kt", "val reply = client.generateContent(prompt)\n" + source
    )
    assert _ids(_run(tmp_path, "android")) == ({expected} if expected else set())


def test_ios_reporting_and_blocking(tmp_path):
    path = tmp_path / "Chat.swift"
    _write(path, "let output = AIResponse()\n" + REPORT)
    assert _run(tmp_path)["verdict"] == "PREFLIGHT_PASS"
    _write(path, "let output = AIResponse()\nreportAIContent()")
    assert "STORE_AI_IN_APP_REPORTING_MISSING" in _ids(_run(tmp_path))


def test_static_android_checks(tmp_path):
    _android(tmp_path)
    _write(
        tmp_path / "build.gradle",
        'agp="8.4.0"\nndkVersion="27.0"\nexternalNativeBuild {}',
    )
    _write(tmp_path / "app/proguard-rules.pro", "-dontoptimize\n")
    _write(
        tmp_path / "Main.java", "static Bitmap icon; BitmapFactory.decodeFile(path);"
    )
    assert {
        "PLAY_16KB_BUILD_TOOLCHAIN_OLD",
        "PLAY_DEX_R8_DISABLED_OR_WEAKENED",
        "PLAY_MEMORY_STATIC_BITMAP_LEAK",
        "PLAY_MEMORY_NO_BITMAP_TRIM",
    } <= _ids(_run(tmp_path, "android"))


def _elf(align=0x4000, relro=0x4000, load_end=0x4000, address=0):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, 183, 1)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HHH", header, 52, 64, 56, 2 if relro else 1)
    header.extend(struct.pack("<IIQQQQQQ", 1, 5, 0, address, 0, 64, load_end, align))
    if relro:
        header.extend(
            struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, address, 0, 64, relro, 1)
        )
    return bytes(header)


def _archive(path, entries, compression=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    path.write_bytes(stream.getvalue())
    return path


def _vitals(path, data=None):
    return _write(path, json.dumps(SCORES | MEMORY_LIMITS if data is None else data))


def _evidence(root):
    project = _android(root / "project")
    artifact = _archive(root / "test.apk", [("classes.dex", b"dex")])
    vitals = _vitals(root / "vitals.json")
    return project, {"artifact_path": artifact, "vitals_json": vitals}


def test_elf_load_and_relro_boundaries():
    assert not inspect_elf64_16kb(_elf())
    assert not inspect_elf64_16kb(_elf(relro=0x3000, load_end=0x3000))
    assert inspect_elf64_16kb(_elf(relro=0x3000))
    assert inspect_elf64_16kb(_elf(align=0x1000))
    assert inspect_elf64_16kb(_elf(align=0x6000))
    assert inspect_elf64_16kb(_elf(address=0x1000))
    assert inspect_elf64_16kb(_elf()[:64])
    assert inspect_elf64_16kb(_elf(relro=0x5000))


@pytest.mark.parametrize(
    ("suffix", "compression", "blocked"),
    [
        ("apk", zipfile.ZIP_STORED, True),
        ("apk", zipfile.ZIP_DEFLATED, False),
        ("aab", zipfile.ZIP_STORED, False),
    ],
)
def test_zip_alignment(tmp_path, suffix, compression, blocked):
    project, options = _evidence(tmp_path)
    prefix = "base/" if suffix == "aab" else ""
    library = prefix + "lib/x86_64/native.so"
    options["artifact_path"] = _archive(
        tmp_path / f"test.{suffix}", [(library, _elf())], compression
    )
    report = _run(project, "android", **options)
    assert _ids(report) == ({ELF} if blocked else set())
    assert report["exit_code"] == (2 if blocked else 0)
    assert report["unevaluated_lanes"] == []


def test_multiple_dex_and_mapping(tmp_path):
    project, options = _evidence(tmp_path)
    entries = [
        ("base/dex/classes.dex", b"a" * (6 * 1024 * 1024)),
        ("feature/dex/classes2.dex", b"b" * (5 * 1024 * 1024)),
    ]
    bundle = tmp_path / "app.aab"
    options["artifact_path"] = _archive(bundle, entries)
    assert _ids(_run(project, "android", **options)) == {DEX}
    assert _run(project, "android", category="game", **options)["exit_code"] == 0
    _archive(bundle, entries + [("mapping.txt", b"a.b -> c.d:\n")])
    assert _run(project, "android", **options)["exit_code"] == 0
    _write(project / "app/proguard-rules.pro", "-dontobfuscate\n")
    assert {DEX, "PLAY_DEX_R8_DISABLED_OR_WEAKENED"} <= _ids(
        _run(project, "android", **options)
    )


def test_february_enforcement_dates(tmp_path):
    project, options = _evidence(tmp_path)
    _write(project / "app/proguard-rules.pro", "-dontobfuscate\n")
    _archive(
        options["artifact_path"],
        [
            ("lib/arm64-v8a/native.so", _elf(align=0x1000)),
            ("classes.dex", b"x" * (11 * 1024 * 1024)),
        ],
    )
    _vitals(
        options["vitals_json"],
        SCORES
        | MEMORY_LIMITS
        | {"dex_obfuscation_score": 24, "bitmap_p90_cached_mb": 401},
    )
    rules = {ELF, DEX, SCORE, MEMORY, "PLAY_DEX_R8_DISABLED_OR_WEAKENED"}
    earlier = _run(project, "android", as_of_date="2027-01-02", **options)
    assert _severity(earlier) == dict.fromkeys(rules, "WARNING_UPCOMING")
    assert earlier["exit_code"] == 0
    assert (
        _run(project, "android", strict=True, as_of_date="2027-01-02", **options)[
            "exit_code"
        ]
        == 2
    )
    february = _run(project, "android", as_of_date="2027-02-01", **options)
    assert _severity(february)[ELF] == "BLOCKED"
    assert _severity(february)[DEX] == "WARNING_UPCOMING"
    later = _run(project, "android", as_of_date="2027-02-15", **options)
    assert _severity(later) == dict.fromkeys(rules, "BLOCKED")
    assert later["exit_code"] == 2


@pytest.mark.parametrize("field", [*SCORES, *MEMORY_LIMITS])
def test_each_vitals_boundary(tmp_path, field):
    project, options = _evidence(tmp_path)
    data = SCORES | MEMORY_LIMITS
    assert _run(project, "android", **options)["exit_code"] == 0
    data[field] += -1 if field in SCORES else 1
    _vitals(options["vitals_json"], data)
    expected = {SCORE} if field in SCORES else {MEMORY}
    for category in ("app", "game"):
        assert _ids(_run(project, "android", category=category, **options)) == expected


@pytest.mark.parametrize("bad", [None, True, -1, 101, "25", float("nan")])
def test_missing_or_invalid_score(tmp_path, bad):
    project, options = _evidence(tmp_path)
    _vitals(
        options["vitals_json"], SCORES | MEMORY_LIMITS | {"dex_shrinking_score": bad}
    )
    report = _run(project, "android", **options)
    assert report["unevaluated_lanes"] == ["android_play_vitals_dex"]
    assert report["exit_code"] == 4


def test_partial_and_invalid_evidence(tmp_path):
    project, options = _evidence(tmp_path)
    for absent, lanes in [("artifact_path", BINARY), ("vitals_json", VITALS)]:
        partial = _run(
            project, "android", **{k: v for k, v in options.items() if k != absent}
        )
        assert set(partial["unevaluated_lanes"]) == lanes
        assert partial["exit_code"] == 4
    _archive(options["artifact_path"], [])
    _write(options["vitals_json"], "{bad")
    report = _run(project, "android", **options)
    assert set(report["unevaluated_lanes"]) == BINARY | VITALS
    assert report["exit_code"] == 4
    _assert_receipt(report)
    options["artifact_path"].write_bytes(b"invalid ZIP")
    _vitals(options["vitals_json"], SCORES)
    report = _run(project, "android", **options)
    assert set(report["unevaluated_lanes"]) == BINARY | {"android_play_vitals_memory"}
    _archive(options["artifact_path"], [("lib/arm64-v8a/native.so", b"invalid")])
    assert (
        "android_binary_16kb_elf"
        in _run(project, "android", **options)["unevaluated_lanes"]
    )


def test_cli_coverage_and_receipt(tmp_path, capsys):
    project, options = _evidence(tmp_path)
    argv = ["--root", str(project), "--platform", "android", "--as-of", AS_OF, "--json"]
    for extra, code in [([], 4), (["--strict"], 2)]:
        assert run_appforge_preflight_argv(argv + extra) == code
        report = json.loads(capsys.readouterr().out)
        assert set(report["unevaluated_lanes"]) == BINARY | VITALS
        assert report["exit_code"] == code
        _assert_receipt(report)
    argv.extend(
        [
            "--artifact",
            str(options["artifact_path"]),
            "--vitals-json",
            str(options["vitals_json"]),
        ]
    )
    assert run_appforge_preflight_argv(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "PREFLIGHT_PASS"
    assert report["unevaluated_lanes"] == []
    assert report == _run(project, "android", **options)
    assert run_appforge_preflight_argv(argv) == 0
    assert json.loads(capsys.readouterr().out) == report
    _assert_receipt(report)
    _write(project / "app/proguard-rules.pro", "-dontshrink")
    upcoming = [arg if arg != AS_OF else "2027-01-02" for arg in argv]
    assert run_appforge_preflight_argv(upcoming) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["upcoming_warnings"] == 1
    assert run_appforge_preflight_argv(upcoming + ["--strict"]) == 2
    assert json.loads(capsys.readouterr().out)["strict"] is True
    assert run_appforge_preflight_argv(argv) == 2
    blocked = json.loads(capsys.readouterr().out)
    assert blocked["receipt_sha256"] != report["receipt_sha256"]
    _assert_receipt(blocked)


def test_custom_threshold_and_invalid_rules(tmp_path, capsys):
    project, options = _evidence(tmp_path)
    rules = load_rules(DEFAULT_RULES_PATH)
    rules["google_play_feb_2027"]["dex_optimization"]["min_vitals_score"] = 26
    path = _write(tmp_path / "rules.json", json.dumps(rules))
    report = _run(project, "android", rules_path=path, **options)
    assert _ids(report) == {SCORE}
    assert report["rules_sha256"] != _run(project, "android", **options)["rules_sha256"]
    _write(path, '{"schema_version":"invalid"}')
    assert (
        run_appforge_preflight_argv(["--root", str(project), "--rules", str(path)]) == 2
    )
    assert capsys.readouterr().out == ""


def test_aligned_stored_apk_and_second_library(tmp_path):
    project, options = _evidence(tmp_path)
    entry = zipfile.ZipInfo("lib/arm64-v8a/native.so")
    pad = 0x4000 - 30 - len(entry.filename.encode())
    entry.extra = struct.pack("<HH", 0xCAFE, pad - 4) + bytes(pad - 4)
    artifact = options["artifact_path"]
    with zipfile.ZipFile(artifact, "w") as archive:
        archive.writestr(entry, _elf())
    assert _run(project, "android", **options)["exit_code"] == 0
    with zipfile.ZipFile(artifact, "a") as archive:
        archive.writestr("lib/x86_64/other.so", _elf(align=4096), zipfile.ZIP_DEFLATED)
    report = _run(project, "android", **options)
    assert _ids(report) == {ELF}
    assert report["findings"][0]["file"] == "lib/x86_64/other.so"


def test_partial_vitals_does_not_erase_known_breach(tmp_path):
    project, options = _evidence(tmp_path)
    _vitals(
        options["vitals_json"],
        {"dex_shrinking_score": 24, "rss_swap_8gb_background_mb": 1501},
    )
    report = _run(project, "android", **options)
    assert set(report["unevaluated_lanes"]) == VITALS
    assert _ids(report) == {SCORE, MEMORY}
    assert report["exit_code"] == 2
    _assert_receipt(report)


def _handler_context(files, platform="android"):
    return {
        "files": files,
        "platform": platform,
        "rules": load_rules(),
        "as_of": date.fromisoformat(AS_OF),
        "unevaluated_lanes": [],
        "artifact_path": None,
        "vitals_json": None,
        "category": "app",
    }


def test_collect_project_files_excludes_generated_and_marks_invalid_text(tmp_path):
    _write(tmp_path / "App.swift", 'Text("Ready") // ignored')
    _write(tmp_path / "build/App.swift", "generated")
    _write(tmp_path / "other.log", "unrelated")
    (tmp_path / "Broken.swift").write_bytes(b"\xff")
    missing = []
    files = collect_project_files(tmp_path, missing)
    assert set(files) == {"App.swift", "Broken.swift"}
    assert files["App.swift"].strip() == 'Text("Ready")'
    assert missing == ["source_read"]


def test_api_findings_unresolved_target_is_partial():
    ctx = _handler_context({"build.gradle": "targetSdk = ext.missing"})
    assert list(api_findings(ctx)) == []
    assert "android_target_sdk" in ctx["unevaluated_lanes"]


def test_build_findings_rejects_disabled_release_shrinking():
    ctx = _handler_context(
        {
            "build.gradle": "release { minifyEnabled true; shrinkResources false }",
            "rules.pro": "# -dontoptimize",
        }
    )
    config = ctx["rules"]["google_play_feb_2027"]
    findings = list(build_findings(ctx, config, dict.fromkeys(config, "BLOCKED")))
    assert [f["rule_id"] for f in findings] == ["PLAY_DEX_R8_DISABLED_OR_WEAKENED"]
    assert findings[0]["severity"] == "BLOCKED"


def test_inspect_android_artifact_rejects_truncated_directory(tmp_path):
    path = _archive(tmp_path / "app.apk", [("classes.dex", b"data")])
    path.write_bytes(path.read_bytes()[:-10])
    missing = []
    findings = inspect_android_artifact(
        path,
        load_rules(),
        "app",
        page_severity="BLOCKED",
        dex_severity="BLOCKED",
        missing=missing,
    )
    assert findings == []
    assert set(missing) == BINARY


def test_evaluate_vitals_duplicate_fields_are_ambiguous(tmp_path):
    path = _write(
        tmp_path / "vitals.json", '{"dex_shrinking_score":25,"dex_shrinking_score":0}'
    )
    missing = []
    findings = evaluate_vitals(
        path,
        load_rules(),
        "game",
        dex_severity="BLOCKED",
        mem_severity="BLOCKED",
        missing=missing,
    )
    assert findings == []
    assert set(missing) == VITALS


def test_check_apple_ai_consent_requires_each_provider():
    ctx = _handler_context(
        {"Chat.swift": "import OpenAI\nimport Anthropic\n" + GATE + NOTICE + REVOKE},
        "ios",
    )
    findings = list(check_apple_ai_consent(ctx))
    assert [f["rule_id"] for f in findings] == [DISCLOSURE]
    assert "Anthropic" in findings[0]["message"]


def test_check_ios_privacy_manifest_reports_ambiguous_targets():
    manifest = plistlib.dumps({"NSPrivacyTracking": False})
    ctx = _handler_context(
        {
            "App/PrivacyInfo.xcprivacy": manifest,
            "Widget/PrivacyInfo.xcprivacy": manifest,
        },
        "ios",
    )
    assert list(check_ios_privacy_manifest(ctx)) == []
    assert ctx["unevaluated_lanes"] == ["ios_manifest_target_mapping"]


def test_date_gated_severity_includes_first_warning_day():
    deadline = "2027-02-15"
    assert date_gated_severity(date(2026, 12, 16), deadline, 60) == "INFO"
    assert date_gated_severity(date(2026, 12, 17), deadline, 60) == "WARNING_UPCOMING"
    assert date_gated_severity(date(2027, 2, 15), deadline, 60) == "BLOCKED"


def test_check_ai_content_reporting_requires_actions_in_the_output_view():
    ctx = _handler_context(
        {"Chat.swift": "let reply = AIResponse()", "Settings.swift": REPORT}, "ios"
    )
    findings = list(check_ai_content_reporting(ctx))
    assert [f["rule_id"] for f in findings] == ["STORE_AI_IN_APP_REPORTING_MISSING"]
    assert findings[0]["file"] == "Chat.swift"


def test_check_google_play_feb_2027_preserves_static_breach_with_missing_evidence():
    ctx = _handler_context({"rules.pro": "-dontshrink"})
    findings = list(check_google_play_feb_2027(ctx))
    assert [f["rule_id"] for f in findings] == ["PLAY_DEX_R8_DISABLED_OR_WEAKENED"]
    assert set(ctx["unevaluated_lanes"]) == BINARY | VITALS


def _release_ref(root, path):
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _release_fixture(root, platform="android"):
    _android(root)
    artifact = _archive(root / "candidate.apk", [("classes.dex", b"dex")])
    return {
        "schema_version": "1",
        "platform": platform,
        "candidate": {
            "bundle_identifier": "com.example.fixture",
            "source_commit": "a" * 40,
            "version": "1.2.3",
            "build_number": "17",
        },
        "artifact": _release_ref(root, artifact),
    }


def _release_run(root, manifest, **overrides):
    path = _write(root / "evidence.json", json.dumps(manifest))
    args = {
        "release_evidence_path": path,
        "release_evidence_sha256": _release_ref(root, path)["sha256"],
        "artifact_path": root / "candidate.apk",
        "vitals_json": _vitals(root / "vitals.json"),
    }
    return _run(root, "android", **(args | overrides))


def _assert_unverified(report):
    _assert_receipt(report)
    evidence = report["release_evidence"]
    for key in ("physical_execution", "store_submission", "store_approval"):
        assert evidence[key] == "UNVERIFIED"
    assert evidence["next_actions"]
    return evidence


def test_release_evidence_is_opt_in_and_hash_bound(tmp_path):
    manifest = _release_fixture(tmp_path)
    report = _release_run(tmp_path, manifest)
    evidence = _assert_unverified(report)
    assert evidence["candidate"] == manifest["candidate"]
    assert evidence["artifact_sha256"] == manifest["artifact"]["sha256"]
    assert evidence["approved_artifact"] == "UNVERIFIED"
    assert all(row["state"] == "MISSING" for row in evidence["evidence"].values())
    default = _run(
        tmp_path,
        "android",
        artifact_path=tmp_path / "candidate.apk",
        vitals_json=tmp_path / "vitals.json",
    )
    assert default["verdict"] == report["verdict"] == "PREFLIGHT_PASS"
    assert "release_evidence" not in default
    assert default["receipt_sha256"] != report["receipt_sha256"]


@pytest.mark.parametrize(
    "field", ["bundle_identifier", "version", "source_commit", "build_number"]
)
def test_missing_release_identity_is_unavailable(tmp_path, field):
    manifest = _release_fixture(tmp_path)
    del manifest["candidate"][field]
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["manifest"] == "INVALID_OR_MISMATCH"
    assert evidence["app_identifier"] == "UNAVAILABLE"
    assert evidence["candidate"] is None


def test_candidate_and_artifact_are_separate_requirements(tmp_path):
    manifest = _release_fixture(tmp_path)
    del manifest["artifact"]
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["app_identifier"] == "SUPPLIED"
    assert evidence["approved_artifact"] == "UNAVAILABLE"
    assert evidence["artifact_sha256"] is None


def test_release_manifest_and_artifact_tampering(tmp_path):
    manifest = _release_fixture(tmp_path)
    stale = _release_run(tmp_path, manifest, release_evidence_sha256="0" * 64)
    assert _assert_unverified(stale)["manifest"] == "INVALID_OR_MISMATCH"
    _archive(tmp_path / "candidate.apk", [("classes.dex", b"replacement")])
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["artifact_sha256"] is None
    assert evidence["approved_artifact"] == "INVALID_OR_MISMATCH"
    manifest["artifact"] = {"path": "../outside.apk", "sha256": "0" * 64}
    assert (
        _assert_unverified(_release_run(tmp_path, manifest))["artifact_sha256"] is None
    )


def test_release_evidence_rejects_untrusted_success_flags(tmp_path):
    manifest = _release_fixture(tmp_path)
    manifest["store_approval"] = "APPROVED"
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["manifest"] == "INVALID_OR_MISMATCH"
    del manifest["store_approval"]
    forged = {"candidate": manifest["candidate"], "ok": True, "marker": "APPROVED"}
    forged["receipt_sha256"] = hashlib.sha256(
        json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    path = _write(tmp_path / "mobile-evidence.json", json.dumps(forged))
    manifest["mobile_evidence"] = _release_ref(tmp_path, path)
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["evidence"]["mobile_evidence"]["state"] == "INVALID_OR_MISMATCH"


def _run_ref(root, phase, index, device, binary, source):
    mutant = phase == "mutant"
    failure = '<failure message="APPFORGE_ASSERTION:restore"/>' if mutant else ""
    xml = (
        f'<testsuite name="{phase}"><testcase classname="Flow" name="check">'
        f"{failure}</testcase></testsuite>"
    )
    report = _write(root / f"{phase}.xml", xml)
    return {
        **device,
        "phase": phase,
        "run_id": phase,
        "started_at": f"2027-01-01T0{index}:00:00Z",
        "finished_at": f"2027-01-01T0{index}:01:00Z",
        "returncode": int(mutant),
        "binary": binary,
        "source_snapshot": source,
        "report": _release_ref(root, report),
    }


def _device_fixture(root, manifest, kind):
    profile = {
        "candidate": manifest["candidate"],
        "platform": "android",
        "runner": "espresso",
    }
    device = {"device_id": "fixture", "device_kind": kind, "os_version": "15"}
    binaries = [
        manifest["artifact"],
        _release_ref(root, _write(root / "mutant.apk", "changed")),
    ]
    sources = [
        _release_ref(root, _write(root / f"{name}.tar", name))
        for name in ("base", "mutant")
    ]
    approval = {
        **profile,
        "schema": "factory.appforge.device-first-proof-approval.v1",
        "approved_by": "fixture",
        "approved_at": "2027-01-01T00:00:00Z",
        "test_classname": "Flow",
        "test_name": "check",
        "assertion": "restore",
        "baseline_binary_sha256": binaries[0]["sha256"],
        "mutant_binary_sha256": binaries[1]["sha256"],
        "baseline_source_sha256": sources[0]["sha256"],
        "mutant_source_sha256": sources[1]["sha256"],
    }
    proof = {
        **profile,
        **device,
        "schema": "factory.appforge.device-first-proof.v1",
        "approval": _release_ref(
            root, _write(root / "approval.json", json.dumps(approval))
        ),
        "runs": [
            _run_ref(
                root,
                phase,
                i,
                device,
                binaries[phase == "mutant"],
                sources[phase == "mutant"],
            )
            for i, phase in enumerate(("baseline", "mutant", "restore"), 1)
        ],
    }
    return _release_ref(root, _write(root / "device.json", json.dumps(proof)))


@pytest.mark.parametrize("kind", ["physical", "virtual"])
def test_imported_device_replay_never_claims_execution(tmp_path, kind):
    manifest = _release_fixture(tmp_path)
    manifest["device_first_proof"] = _device_fixture(tmp_path, manifest, kind)
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    proof = evidence["evidence"]["device_first_proof"]
    assert proof["state"] == "REPLAYED_LOCAL"
    assert proof["outcome"] == "CAUGHT"
    assert proof["reported_device_kind"] == kind
    assert evidence["approved_artifact"] == "UNVERIFIED"
    _write(tmp_path / "restore.xml", "modified")
    stale = _assert_unverified(_release_run(tmp_path, manifest))
    assert stale["evidence"]["device_first_proof"]["state"] == "INVALID_OR_MISMATCH"


@pytest.mark.parametrize(
    "key", ["bundle_identifier", "build_number", "version", "source_commit"]
)
def test_device_replay_rejects_other_candidate(tmp_path, key):
    manifest = _release_fixture(tmp_path)
    manifest["device_first_proof"] = _device_fixture(tmp_path, manifest, "physical")
    manifest["candidate"][key] = "b" * 40 if key == "source_commit" else "com.other.app"
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["evidence"]["device_first_proof"]["state"] == "INVALID_OR_MISMATCH"


def test_release_evidence_cli_pins_manifest(tmp_path, capsys):
    manifest = _release_fixture(tmp_path)
    path = _write(tmp_path / "evidence.json", json.dumps(manifest))
    args = [
        "--root",
        str(tmp_path),
        "--platform",
        "android",
        "--artifact",
        str(tmp_path / "candidate.apk"),
        "--vitals-json",
        str(_vitals(tmp_path / "vitals.json")),
        "--as-of",
        AS_OF,
        "--release-evidence",
        str(path),
    ]
    assert run_appforge_preflight_argv(args) == 0
    assert (
        _assert_unverified(json.loads(capsys.readouterr().out))["manifest"]
        == "INVALID_OR_MISMATCH"
    )
    assert (
        run_appforge_preflight_argv(
            args + ["--release-evidence-sha256", _release_ref(tmp_path, path)["sha256"]]
        )
        == 0
    )
    assert (
        _assert_unverified(json.loads(capsys.readouterr().out))["manifest"]
        == "HASH_MATCH"
    )


def test_provider_replay_requires_matching_platform_and_artifact(tmp_path, monkeypatch):
    from factoryline import appforge_mobile_evidence

    manifest = _release_fixture(tmp_path)
    path = _write(tmp_path / "mobile-evidence.json", "{}")
    manifest["mobile_evidence"] = _release_ref(tmp_path, path)
    returned = {
        "provider": "codemagic:android",
        "binary_sha256": manifest["artifact"]["sha256"],
        "state": "BOUND",
    }

    def verified(root, receipt):
        assert root == tmp_path and receipt == path
        return {
            "ok": True,
            "candidate": manifest["candidate"],
            "receipt_sha256": "f" * 64,
            "provider_returns": [returned],
        }

    monkeypatch.setattr(
        appforge_mobile_evidence, "verify_mobile_evidence_receipt", verified
    )
    evidence = _assert_unverified(_release_run(tmp_path, manifest))
    assert evidence["evidence"]["mobile_evidence"]["providers"] == ["codemagic:android"]
    for changes in ({"provider": "codemagic:ios"}, {"binary_sha256": "0" * 64}):
        returned.update(
            provider="codemagic:android", binary_sha256=manifest["artifact"]["sha256"]
        )
        returned.update(changes)
        evidence = _assert_unverified(_release_run(tmp_path, manifest))
        assert evidence["evidence"]["mobile_evidence"]["state"] == "INVALID_OR_MISMATCH"


def test_local_app_review_receipt_is_only_metadata(tmp_path):
    from factoryline.app_review_gate import RULES, verify_app_review_readiness

    manifest = _release_fixture(tmp_path, "ios")
    _write(tmp_path / "View.swift", 'Text("Local")')
    artifact = _write(tmp_path / "candidate.ipa", "fixture")
    manifest["artifact"] = _release_ref(tmp_path, artifact)
    contract = {
        "candidate": manifest["candidate"],
        "applicability": {
            key: {
                "status": "required",
                "reviewed_by": "fixture",
                "rationale": "Fixture",
            }
            for key, _, mode, _, _ in RULES
            if mode == "conditional"
        },
    }
    inputs = {
        "candidate": manifest["candidate"],
        "checks": {row[0]: True for row in RULES},
    }
    path = tmp_path / "app-review.json"
    verify_app_review_readiness(
        tmp_path,
        _write(tmp_path / "contract.json", json.dumps(contract)),
        _write(tmp_path / "review.json", json.dumps(inputs)),
        path,
    )
    manifest["app_review"] = _release_ref(tmp_path, path)
    request = _write(tmp_path / "manifest.json", json.dumps(manifest))
    report = _run(
        tmp_path,
        release_evidence_path=request,
        release_evidence_sha256=_release_ref(tmp_path, request)["sha256"],
    )
    assert (
        _assert_unverified(report)["evidence"]["app_review"]["state"]
        == "LOCAL_METADATA_ONLY"
    )


def test_device_reality_receipt_needs_matching_hash_and_identity(tmp_path):
    manifest = _release_fixture(tmp_path)
    path = _write(tmp_path / "device-reality.json", "{}")
    manifest["device_reality"] = _release_ref(tmp_path, path)
    result = _assert_unverified(_release_run(tmp_path, manifest))
    assert result["evidence"]["device_reality"]["state"] == "INVALID_OR_MISMATCH"
    path.write_text('{"marker":"APPFORGE_DEVICE_REALITY_READY"}')
    stale = _assert_unverified(_release_run(tmp_path, manifest))
    assert stale["evidence"]["device_reality"]["state"] == "INVALID_OR_MISMATCH"
