"""Static, source-bound native-surface preflight for AppForge.

The gate is intentionally narrower than a device or App Store review.  It
binds confirmed design intent to local Swift source, checks a small set of
high-signal adaptive/accessibility/material patterns, and keeps the resulting
receipt separate from device, Store media, TestFlight, and Apple evidence.
"""

from __future__ import annotations

from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age

from .contract import write_atomic_json

from datetime import datetime
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile
from xml.etree import ElementTree

from .appforge_evidence_kit import _candidate_snapshot, _read_candidate
from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import file_sha256 as _file_sha


CONTRACT_SCHEMA = "factory.appforge.native-surface-contract.v1"
ANDROID_CONTRACT_SCHEMA = "factory.appforge.android-native-surface-contract.v1"
EVIDENCE_SCHEMA = "factory.appforge.native-surface-evidence.v1"
RECEIPT_SCHEMA = "factory.appforge.native-surface-receipt.v1"
MAX_BYTES = 1_048_576
PLATFORMS = frozenset({"iphone", "ipad"})
ANDROID_PLATFORMS = frozenset({"android_phone", "android_tablet"})
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_ANDROID_COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}
_ANDROID_SIGNALS = {
    "ADAPTIVE": r"\b(?:currentWindowAdaptiveInfo(?:V2)?|ListDetailPaneScaffold|SupportingPaneScaffold)\s*\(",
    "ACCESSIBILITY": r"\b(?:contentDescription\s*=\s*(?!null\b)\S|semantics\s*\{)",
    "MATERIAL": r"\bandroidx\.compose\.material3\.",
}
_UNSAFE_WEBVIEW = re.compile(
    r"\b(?:addJavascriptInterface\s*\(|allow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*=\s*true\b"
    r"|setAllow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*\(\s*true\s*\))"
)
_KOTLIN_TOKEN = re.compile(
    r'/\*|//[^\r\n]*|"""[\s\S]*?"""|"(?:\\.|[^"\\\r\n])*"|'
    r"'(?:\\.|[^'\\\r\n])*'"
)
_KOTLIN_COMMENT = re.compile(r"/\*|\*/")
ADAPTIVE_APIS = (
    "NavigationSplitView",
    "horizontalSizeClass",
    "ViewThatFits",
    "AnyLayout",
    "containerRelativeFrame",
    "GeometryReader",
)
FORBIDDEN_SCREEN_GEOMETRY = ("UIScreen.main.bounds", "UIApplication.shared.windows")

_ANDROID_DEBUG_ACTIVITY = r"""package __PACKAGE__;

import android.app.Activity;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputFilter;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.*;

public final class FocusActivity extends Activity {
    private static final int PAPER = 0xfff2f4ef, INK = 0xff18312a, GREEN = 0xff226045;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        SharedPreferences prefs = getSharedPreferences("focus", MODE_PRIVATE);
        getWindow().setDecorFitsSystemWindows(false);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(PAPER);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets bars = insets.getInsets(
                WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() |
                WindowInsets.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return insets;
        });
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(26), dp(34), dp(26), dp(32));
        scroll.addView(layout);
        setContentView(scroll);
        scroll.post(() -> {
            WindowInsetsController controller = scroll.getWindowInsetsController();
            int lightBars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            if (controller != null) controller.setSystemBarsAppearance(lightBars, lightBars);
        });

        label(layout, getApplicationInfo().loadLabel(getPackageManager()).toString(), 16, true);
        label(layout, "Make time for\none thing.", 38, true);
        label(layout, "Choose one task. Save it here and mark it done when it is finished.", 17, false);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(16));
        GradientDrawable surface = new GradientDrawable();
        surface.setColor(Color.WHITE);
        surface.setCornerRadius(dp(22));
        card.setBackground(surface);
        layout.addView(card);
        TextView prompt = label(card, "My focus", 19, true);
        EditText input = new EditText(this);
        input.setId(View.generateViewId());
        prompt.setLabelFor(input.getId());
        input.setHint("e.g. Plan tomorrow");
        input.setTextColor(INK);
        input.setTextSize(18);
        input.setSingleLine(true);
        input.setFilters(new InputFilter[] { new InputFilter.LengthFilter(160) });
        input.setText(prefs.getString("task", ""));
        card.addView(input);
        Button save = new Button(this);
        save.setText("Save focus");
        save.setTextColor(Color.WHITE);
        save.setBackgroundTintList(android.content.res.ColorStateList.valueOf(GREEN));
        card.addView(save);
        CheckBox done = new CheckBox(this);
        done.setText("Mark as done");
        done.setTextColor(INK);
        done.setMinHeight(dp(48));
        done.setChecked(prefs.getBoolean("done", false));
        done.setEnabled(!prefs.getString("task", "").isEmpty());
        card.addView(done);
        TextView status = label(card, done.isChecked() ? "Focus complete" : "", 16, false);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        done.setOnCheckedChangeListener((button, checked) -> {
            prefs.edit().putBoolean("done", checked).apply();
            status.setText(checked ? "Focus complete" : "Focus saved");
        });
        save.setOnClickListener(view -> {
            String task = input.getText().toString().trim();
            if (task.isEmpty()) {
                input.setError("Enter a task to save");
                return;
            }
            if (!task.equals(prefs.getString("task", ""))) done.setChecked(false);
            prefs.edit().putString("task", task).apply();
            done.setEnabled(true);
            status.setText(done.isChecked() ? "Focus complete" : "Focus saved");
        });
        scroll.setFocusableInTouchMode(true);
        scroll.requestFocus();
    }

    private TextView label(LinearLayout layout, String text, int size, boolean bold) {
        TextView label = new TextView(this);
        label.setText(text);
        label.setTextColor(INK);
        label.setTextSize(size);
        label.setPadding(0, 0, 0, dp(12));
        if (bold) label.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        layout.addView(label);
        return label;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
"""

_SDK_API = "35"
_SDK_TOOLS = "35.0.0"
_MIN_ANDROID_API = "30"


def _android_build_error(message: str) -> RevenueForgeError:
    return RevenueForgeError("APPFORGE_ANDROID_BUILD_FAILED", message)


def _android_command(stage: str, *args: str | Path) -> str:
    try:
        result = subprocess.run(
            [str(arg) for arg in args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _android_build_error(
            f"{stage} could not complete: {type(exc).__name__}"
        ) from exc
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-2000:]
        raise _android_build_error(f"{stage} exited {result.returncode}: {detail}")
    return result.stdout


def _android_toolchain() -> dict[str, Path]:
    sdk_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk_home:
        raise _android_build_error("Set ANDROID_HOME to a local Android SDK.")
    sdk = Path(sdk_home).resolve()
    tools = sdk / "build-tools" / _SDK_TOOLS
    suffix = ".exe" if os.name == "nt" else ""
    result = {
        "android": sdk / "platforms" / f"android-{_SDK_API}" / "android.jar",
        "aapt": tools / f"aapt{suffix}",
        "aapt2": tools / f"aapt2{suffix}",
        "zipalign": tools / f"zipalign{suffix}",
        "d8": tools / "lib" / "d8.jar",
        "apksigner": tools / "lib" / "apksigner.jar",
    }
    java_home = os.environ.get("JAVA_HOME")
    for tool in ("java", "javac", "keytool"):
        executable = f"{tool}{suffix}"
        found = (
            Path(java_home) / "bin" / executable
            if java_home
            else shutil.which(executable)
        )
        if not found:
            raise _android_build_error(f"Set JAVA_HOME to a local JDK with {tool}.")
        result[tool] = Path(found).resolve()
    missing = [str(path) for path in result.values() if not path.is_file()]
    if missing:
        raise _android_build_error(
            f"Local Android toolchain files missing: {', '.join(missing)}"
        )
    return result


def _android_debug_sources(
    stage: Path, package: str, version: str, build: str, app_name: str
) -> tuple[Path, Path, Path]:
    manifest = stage / "AndroidManifest.xml"
    manifest.write_text(
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="{package}" android:versionCode="{build}" android:versionName="{version}">\n'
        '  <application android:label="@string/app_name" android:allowBackup="false" '
        'android:debuggable="true" android:theme="@android:style/Theme.Material.Light.NoActionBar">\n'
        '    <activity android:name=".FocusActivity" android:exported="true" '
        'android:windowSoftInputMode="adjustResize">\n'
        '      <intent-filter><action android:name="android.intent.action.MAIN"/>'
        '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>\n'
        "    </activity>\n  </application>\n</manifest>\n",
        encoding="utf-8",
    )
    strings = stage / "res" / "values" / "strings.xml"
    strings.parent.mkdir(parents=True)
    label = app_name.replace("\\", "\\\\").replace('"', '\\"')
    label = " ".join(label.split())
    strings.write_text(
        f'<resources><string name="app_name">"{escape(label)}"</string></resources>\n',
        encoding="utf-8",
    )
    activity = stage / "FocusActivity.java"
    activity.write_text(
        _ANDROID_DEBUG_ACTIVITY.replace("__PACKAGE__", package), encoding="utf-8"
    )
    return manifest, strings, activity


def _android_compile(
    stage: Path, tools: dict[str, Path], sources: tuple[Path, Path, Path]
) -> Path:
    manifest, _, activity = sources
    compiled, unsigned, aligned, signed = (
        stage / name
        for name in ("res.zip", "unsigned.apk", "aligned.apk", "app-debug.apk")
    )
    classes = stage / "classes"
    classes.mkdir()
    _android_command(
        "Compile Android resources",
        tools["aapt2"],
        "compile",
        "--dir",
        stage / "res",
        "-o",
        compiled,
    )
    _android_command(
        "Link Android resources",
        tools["aapt2"],
        "link",
        "-I",
        tools["android"],
        "--manifest",
        manifest,
        "--min-sdk-version",
        _MIN_ANDROID_API,
        "--target-sdk-version",
        _SDK_API,
        "-o",
        unsigned,
        compiled,
    )
    _android_command(
        "Compile Java activity",
        tools["javac"],
        "--release",
        "8",
        "-encoding",
        "UTF-8",
        "-classpath",
        tools["android"],
        "-d",
        classes,
        activity,
    )
    _android_command(
        "Compile Dalvik bytecode",
        tools["java"],
        "-cp",
        tools["d8"],
        "com.android.tools.r8.D8",
        "--lib",
        tools["android"],
        "--min-api",
        _MIN_ANDROID_API,
        "--output",
        stage,
        *sorted(classes.rglob("*.class")),
    )
    with ZipFile(unsigned, "a", compression=ZIP_DEFLATED) as apk:
        apk.write(stage / "classes.dex", "classes.dex")
    _android_command("Align Android APK", tools["zipalign"], "4", unsigned, aligned)
    keystore = stage / "debug.p12"
    # This disposable Android Debug key stays in the build scratch directory.
    _android_command(
        "Generate debug signing key",
        tools["keytool"],
        "-genkeypair",
        "-keystore",
        keystore,
        "-storetype",
        "PKCS12",
        "-storepass",
        "android",
        "-keypass",
        "android",
        "-alias",
        "androiddebugkey",
        "-dname",
        "CN=Android Debug,O=Android,C=US",
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-validity",
        "365",
        "-noprompt",
    )
    _android_command(
        "Sign debug Android APK",
        tools["java"],
        "-jar",
        tools["apksigner"],
        "sign",
        "--ks",
        keystore,
        "--ks-pass",
        "pass:android",
        "--out",
        signed,
        aligned,
    )
    return signed


def _android_apk_readback(
    apk: Path, tools: dict[str, Path], package: str, version: str, build: str
) -> dict[str, Any]:
    _android_command("Verify Android APK alignment", tools["zipalign"], "-c", "4", apk)
    _android_command(
        "Verify debug APK signature",
        tools["java"],
        "-jar",
        tools["apksigner"],
        "verify",
        apk,
    )
    badging = _android_command(
        "Read Android APK metadata", tools["aapt"], "dump", "badging", apk
    )
    required = (
        f"package: name='{package}' versionCode='{build}' versionName='{version}' ",
        f"launchable-activity: name='{package}.FocusActivity' ",
    )
    if (
        not all(
            any(line.startswith(value) for line in badging.splitlines())
            for value in required
        )
        or "application-debuggable" not in badging.splitlines()
        or any(line.startswith("uses-permission") for line in badging.splitlines())
    ):
        raise _android_build_error(
            "APK metadata did not match the offline debug candidate."
        )
    with ZipFile(apk) as archive:
        if archive.testzip() or not {
            "AndroidManifest.xml",
            "classes.dex",
            "resources.arsc",
        }.issubset(archive.namelist()):
            raise _android_build_error(
                "APK payload failed package integrity verification."
            )
    return {
        "signature": "debug_verified",
        "alignment": "verified",
        "application_id": package,
        "version_name": version,
        "version_code": int(build),
        "launch_activity": f"{package}.FocusActivity",
        "permissions": [],
        "min_android_api": int(_MIN_ANDROID_API),
        "target_android_api": int(_SDK_API),
        "build_tools": _SDK_TOOLS,
    }


def _android_candidate_metadata(value: dict[str, Any]) -> tuple[str, str, str]:
    candidate = value["candidate"]
    workflow = value.get("mobile_workflow", {"platform": "both", "framework": "native"})
    if (
        not isinstance(workflow, dict)
        or workflow.get("platform") not in ("android", "both")
        or workflow.get("framework") != "native"
    ):
        raise _android_build_error("Candidate must select the native Android workflow.")
    package, version, build = (
        candidate[key] for key in ("bundle_identifier", "version", "build_number")
    )
    if (
        not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", version)
        or not re.fullmatch(r"[1-9][0-9]{0,9}", build)
        or int(build) > 2_100_000_000
    ):
        raise _android_build_error(
            "Candidate needs a valid Android package, version and version code."
        )
    if not re.fullmatch(r"[0-9a-fA-F]{40}", candidate["source_commit"]):
        raise _android_build_error("Candidate needs a 40-character source commit SHA.")
    return package, version, build


def _android_name_and_brief(
    workspace: Path, candidate_file: Path
) -> tuple[str, dict[str, str] | None]:
    brief = candidate_file.with_name("appforge-design-brief.json")
    if not (brief.exists() or brief.is_symlink()):
        return "Daily Focus", None
    brief = _artifact_local(workspace, brief, "APPFORGE_ANDROID_BUILD")
    with brief.open("rb") as source:
        brief_bytes = source.read(MAX_BYTES + 1)
    try:
        if len(brief_bytes) > MAX_BYTES:
            raise ValueError("Overlong design brief")
        content = json.loads(brief_bytes)
        if not isinstance(content, dict) or not isinstance(
            content.get("app_name"), str
        ):
            raise ValueError("Missing app name")
        app_name = content["app_name"].strip()
        if (
            not app_name
            or len(app_name) > 80
            or any(ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in app_name)
        ):
            raise ValueError("Invalid app name")
    except (UnicodeError, ValueError) as exc:
        raise _android_build_error(
            "Design brief needs a valid app name of up to 80 characters."
        ) from exc
    return app_name, {
        "path": brief.relative_to(workspace).as_posix(),
        "sha256": hashlib.sha256(brief_bytes).hexdigest(),
    }


def build_android_app(
    root: Path, candidate_path: Path, out_dir: Path
) -> dict[str, Any]:
    """Build and verify a local, offline Android debug APK from an AppForge candidate."""
    workspace = root.resolve()
    value, candidate_file, candidate_digest = _candidate_snapshot(
        workspace, candidate_path
    )
    candidate = value["candidate"]
    package, version, build = _android_candidate_metadata(value)
    destination = _artifact_local(workspace, out_dir, "APPFORGE_ANDROID_BUILD", False)
    if destination.exists() or out_dir.is_symlink():
        raise _android_build_error("Choose a new Android build output directory.")
    inputs = {
        "candidate": {
            "path": candidate_file.relative_to(workspace).as_posix(),
            "sha256": candidate_digest,
        }
    }
    app_name, brief = _android_name_and_brief(workspace, candidate_file)
    if brief is not None:
        inputs["design_brief"] = brief

    tools = _android_toolchain()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".android-build-", dir=destination.parent
    ) as scratch:
        stage = Path(scratch)
        sources = _android_debug_sources(stage, package, version, build, app_name)
        apk = _android_compile(stage, tools, sources)
        verification = _android_apk_readback(apk, tools, package, version, build)
        local_output = destination.relative_to(workspace)
        receipt = {
            "schema": "factory.appforge.android-build-receipt.v1",
            "marker": "APPFORGE_ANDROID_DEBUG_APK_VERIFIED",
            "candidate": candidate,
            "app_name": app_name,
            "inputs": inputs,
            "sources": [
                {
                    "path": (local_output / path.relative_to(stage)).as_posix(),
                    "sha256": _file_sha(path),
                }
                for path in sources
            ],
            "apk_path": (local_output / apk.name).as_posix(),
            "apk_sha256": _file_sha(apk),
            "receipt_path": (local_output / "android-build-receipt.json").as_posix(),
            "verification": verification,
            "authority": {
                **AUTHORITY,
                "device_access": False,
                "store_submission": False,
            },
        }
        try:
            destination.mkdir(exist_ok=False)
        except FileExistsError as exc:
            raise _android_build_error(
                "Choose a new Android build output directory."
            ) from exc
        for path in (*sources, apk):
            target = destination / path.relative_to(stage)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output, path.open("rb") as source:
                shutil.copyfileobj(source, output)
        write_atomic_json(destination / "android-build-receipt.json", receipt)
    return receipt


def _text(value: object, field: str, *, limit: int = 500) -> str:
    result = str(value or "").strip()
    if not result or len(result) > limit:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_INVALID",
            f"{field} must be a non-empty bounded string",
        )
    return result


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", result):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_INVALID", f"{field} must be a SHA-256 hex digest"
        )
    return result


def _timestamp(value: object, field: str) -> str:
    result = _text(value, field, limit=60)
    try:
        datetime.fromisoformat(result.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_INVALID", f"{field} must be RFC3339"
        ) from exc
    return result


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_NATIVE_SURFACE", exists)


def _read_json(root: Path, path: Path, schema: str) -> tuple[dict[str, Any], Path]:
    source = _local(root, path)
    value = _artifact_json(source, "APPFORGE_NATIVE_SURFACE", MAX_BYTES, schema=schema)
    return value, source


def _sealed(value: object) -> bool:
    if not isinstance(value, dict) or value.get("schema") != RECEIPT_SCHEMA:
        return False
    supplied = value.get("receipt_sha256")
    return (
        isinstance(supplied, str)
        and len(supplied) == 64
        and _sha({key: item for key, item in value.items() if key != "receipt_sha256"})
        == supplied
    )


def _contract_design_and_platforms(
    value: dict[str, Any], candidate: dict[str, str]
) -> tuple[str, list[str]]:
    required = {
        "schema",
        "candidate",
        "user_design_input_sha256",
        "platforms",
        "source_files",
        "adaptive",
        "accessibility",
        "materials",
        "storyboard",
    }
    if set(value) != required or value.get("candidate") != candidate:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "contract must contain only the native-surface fields and match the exact candidate",
        )
    design_hash = _digest(
        value.get("user_design_input_sha256"), "user_design_input_sha256"
    )
    platforms = value.get("platforms")
    if (
        not isinstance(platforms, list)
        or not platforms
        or len(platforms) > 2
        or set(platforms) - PLATFORMS
        or len(platforms) != len(set(platforms))
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "platforms must be a unique non-empty iphone/ipad list",
        )
    return design_hash, platforms


def _contract_sources(root: Path, source_files: object) -> list[Path]:
    if not isinstance(source_files, list) or not 1 <= len(source_files) <= 100:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "source_files must contain 1-100 Swift source paths",
        )
    sources: list[Path] = []
    for item in source_files:
        path = _local(root, Path(_text(item, "source_files[]", limit=600)))
        if path.suffix.lower() != ".swift" or path in sources:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
                "source_files must be unique Swift files",
            )
        if path.stat().st_size > MAX_BYTES:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_INPUT_TOO_LARGE", "Swift source exceeds 1 MiB"
            )
        sources.append(path)

    return sources


def _adaptive_contract(adaptive: object, platforms: list[str]) -> dict[str, Any]:
    if not isinstance(adaptive, dict) or set(adaptive) != {
        "iphone_navigation",
        "ipad_navigation",
        "independent_destination_paths",
        "hardcoded_screen_geometry_allowed",
    }:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "adaptive must have the fixed navigation fields",
        )
    if adaptive.get("iphone_navigation") not in {
        "tabs_or_stack",
        "stack",
    } or adaptive.get("ipad_navigation") not in {"split_or_sidebar", "not_supported"}:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "adaptive navigation values are unsupported",
        )
    if (
        adaptive.get("independent_destination_paths") is not True
        or adaptive.get("hardcoded_screen_geometry_allowed") is not False
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "adaptive navigation must retain destination paths and reject hardcoded screen geometry",
        )
    if ("ipad" in platforms) != (adaptive.get("ipad_navigation") == "split_or_sidebar"):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "iPad support must declare split_or_sidebar, and iPhone-only apps must declare not_supported",
        )

    return adaptive


def _accessibility_contract(accessibility: object) -> dict[str, Any]:
    expected_accessibility = {
        "dynamic_type",
        "reduce_motion",
        "reduce_transparency",
        "icon_labels",
    }
    if (
        not isinstance(accessibility, dict)
        or set(accessibility) != expected_accessibility
        or any(accessibility.get(item) is not True for item in expected_accessibility)
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "all native accessibility expectations must be explicitly true",
        )

    return accessibility


def _materials_contract(materials: object) -> dict[str, Any]:
    if not isinstance(materials, dict) or set(materials) != {
        "system_components_preferred",
        "content_layer_glass_allowed",
        "max_custom_glass_controls",
    }:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "materials must have the fixed usage fields",
        )
    if (
        materials.get("system_components_preferred") is not True
        or materials.get("content_layer_glass_allowed") is not False
        or not isinstance(materials.get("max_custom_glass_controls"), int)
        or not 0 <= materials["max_custom_glass_controls"] <= 3
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "materials must prefer system components, disallow content glass, and cap custom glass at 0-3",
        )

    return materials


def _storyboard_contract(
    storyboard: object, platforms: list[str]
) -> list[dict[str, Any]]:
    if not isinstance(storyboard, list) or not storyboard or len(storyboard) > 20:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "storyboard must contain 1-20 platform-bound scenes",
        )
    seen: set[str] = set()
    represented: set[str] = set()
    for scene in storyboard:
        if not isinstance(scene, dict) or set(scene) != {
            "id",
            "platform",
            "journey",
            "user_value",
        }:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
                "each storyboard scene must use the fixed fields",
            )
        identifier = _text(scene.get("id"), "storyboard.id", limit=80)
        platform = _text(scene.get("platform"), "storyboard.platform", limit=16)
        if identifier in seen or platform not in platforms:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
                "storyboard ids must be unique and bind declared platforms",
            )
        seen.add(identifier)
        represented.add(platform)
        _text(scene.get("journey"), "storyboard.journey", limit=120)
        _text(scene.get("user_value"), "storyboard.user_value", limit=180)
    if represented != set(platforms):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
            "storyboard must show every declared platform",
        )

    return storyboard


def _contract(
    root: Path, value: dict[str, Any], candidate: dict[str, str]
) -> tuple[dict[str, Any], list[Path]]:
    design_hash, platforms = _contract_design_and_platforms(value, candidate)
    sources = _contract_sources(root, value.get("source_files"))
    adaptive = _adaptive_contract(value.get("adaptive"), platforms)
    accessibility = _accessibility_contract(value.get("accessibility"))
    materials = _materials_contract(value.get("materials"))
    storyboard = _storyboard_contract(value.get("storyboard"), platforms)
    return {
        "candidate": candidate,
        "user_design_input_sha256": design_hash,
        "platforms": sorted(platforms),
        "source_files": [item.relative_to(root).as_posix() for item in sources],
        "adaptive": adaptive,
        "accessibility": accessibility,
        "materials": materials,
        "storyboard": storyboard,
    }, sources


def _evidence(
    value: dict[str, Any], candidate: dict[str, str], contract_sha: str
) -> dict[str, str]:
    if (
        set(value) != {"schema", "candidate", "contract_sha256", "review"}
        or value.get("candidate") != candidate
        or _digest(value.get("contract_sha256"), "evidence.contract_sha256")
        != contract_sha
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_EVIDENCE_INVALID",
            "evidence must match the candidate and exact native-surface contract",
        )
    review = value.get("review")
    if not isinstance(review, dict) or set(review) != {
        "reviewed_by",
        "confirmed_at",
        "adaptive_navigation",
        "accessibility_fallbacks",
        "material_hierarchy",
        "storyboard_truth",
    }:
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_EVIDENCE_INVALID",
            "review must contain the fixed named confirmations",
        )
    if any(
        review.get(key) is not True
        for key in (
            "adaptive_navigation",
            "accessibility_fallbacks",
            "material_hierarchy",
            "storyboard_truth",
        )
    ):
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_REVIEW_REQUIRED",
            "all named native-surface review confirmations are required",
        )
    return {
        "reviewed_by": _text(
            review.get("reviewed_by"), "review.reviewed_by", limit=120
        ),
        "confirmed_at": _timestamp(review.get("confirmed_at"), "review.confirmed_at"),
    }


def _accessibility_signals(text: str) -> dict[str, bool]:
    return {
        "dynamic_type": any(
            signal in text for signal in ("dynamicTypeSize", "DynamicTypeSize")
        ),
        "reduce_motion": "accessibilityReduceMotion" in text,
        "reduce_transparency": "accessibilityReduceTransparency" in text,
    }


def _source_observation(root: Path, source: Path, text: str) -> dict[str, Any]:
    return {
        "path": source.relative_to(root).as_posix(),
        "sha256": _file_sha(source),
        "system_icons": text.count("Image(systemName:"),
        "explicit_icon_labels": text.count(".accessibilityLabel(")
        + text.count("Label("),
        "custom_glass_effects": text.count("glassEffect("),
        "adaptive_api_hits": [api for api in ADAPTIVE_APIS if api in text],
        "observed_accessibility_signals": _accessibility_signals(text),
    }


def _scan_sources(root: Path, sources: list[Path]) -> tuple[list[dict[str, Any]], str]:
    observations: list[dict[str, Any]] = []
    all_text = ""
    for source in sources:
        try:
            text = source.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_INPUT_INVALID", "Swift source must be UTF-8"
            ) from exc
        all_text += "\n" + text
        observations.append(_source_observation(root, source, text))
    return observations, all_text


def _geometry_findings(all_text: str) -> list[dict[str, str]]:
    forbidden = [token for token in FORBIDDEN_SCREEN_GEOMETRY if token in all_text]
    if forbidden:
        return [
            {
                "code": "APPFORGE_NATIVE_FIXED_SCREEN_GEOMETRY",
                "detail": f"source references non-adaptive screen geometry: {', '.join(forbidden)}",
            }
        ]
    return []


def _adaptive_findings(all_text: str, contract: dict[str, Any]) -> list[dict[str, str]]:
    if "ipad" in contract["platforms"] and not any(
        api in all_text for api in ADAPTIVE_APIS
    ):
        return [
            {
                "code": "APPFORGE_NATIVE_ADAPTIVE_API_MISSING",
                "detail": "iPad support has no recognized adaptive SwiftUI API in the sealed sources",
            }
        ]
    return []


def _accessibility_findings(
    all_text: str, contract: dict[str, Any]
) -> list[dict[str, str]]:
    signals = _accessibility_signals(all_text)
    findings: list[dict[str, str]] = []
    for name, observed in signals.items():
        if contract["accessibility"][name] and not observed:
            findings.append(
                {
                    "code": "APPFORGE_NATIVE_ACCESSIBILITY_SIGNAL_MISSING",
                    "detail": f"sealed source has no recognized {name} accessibility signal",
                }
            )
    return findings


def _material_findings(all_text: str, contract: dict[str, Any]) -> list[dict[str, str]]:
    glass_count = all_text.count("glassEffect(")
    if glass_count > contract["materials"]["max_custom_glass_controls"]:
        return [
            {
                "code": "APPFORGE_NATIVE_GLASS_OVERUSE",
                "detail": f"sealed source declares {glass_count} custom glass effects; contract allows {contract['materials']['max_custom_glass_controls']}",
            }
        ]
    return []


def _icon_label_findings(all_text: str) -> list[dict[str, str]]:
    icons = all_text.count("Image(systemName:")
    labels = all_text.count(".accessibilityLabel(") + all_text.count("Label(")
    if icons and labels < icons:
        return [
            {
                "code": "APPFORGE_NATIVE_ICON_LABEL_REVIEW_REQUIRED",
                "detail": f"sealed source has {icons} system-icon declarations but only {labels} explicit label signals; verify every custom icon with VoiceOver",
            }
        ]
    return []


def _scan(
    root: Path, sources: list[Path], contract: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    observations, all_text = _scan_sources(root, sources)
    findings = [
        *_geometry_findings(all_text),
        *_adaptive_findings(all_text, contract),
        *_accessibility_findings(all_text, contract),
        *_material_findings(all_text, contract),
        *_icon_label_findings(all_text),
    ]
    return observations, findings


def _atomic(path: Path, payload: dict[str, Any]) -> None:
    write_atomic_json(path, payload, ensure_ascii=True)


def _android_binding(root: Path, ref: object, suffix: str) -> tuple[dict, str]:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_BINDING_REQUIRED",
            "bind each Android input by path and SHA-256",
        )
    source = _local(root, Path(_text(ref["path"], "Android input path", limit=600)))
    if source.suffix.lower() != suffix:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_INPUT_INVALID", f"Android input must be {suffix}"
        )
    with source.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > MAX_BYTES or digest != _digest(
        ref["sha256"], "Android input SHA-256"
    ):
        raise RevenueForgeError(
            "APPFORGE_ANDROID_INPUT_STALE",
            "Android input exceeds the limit or differs from reviewed bytes",
        )
    try:
        return {
            "path": source.relative_to(root).as_posix(),
            "sha256": digest,
        }, raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_INPUT_INVALID", "Android input must be UTF-8"
        ) from exc


def _android_names(value: object, field: str, limit: int) -> list[str]:
    if not isinstance(value, list) or len(value) > limit:
        raise RevenueForgeError("APPFORGE_ANDROID_CONTRACT_INVALID", f"invalid {field}")
    names = [_text(item, field, limit=240) for item in value]
    if len(set(names)) != len(names):
        raise RevenueForgeError(
            "APPFORGE_ANDROID_CONTRACT_INVALID", f"duplicate {field}"
        )
    return names


def _kotlin_code(text: str) -> str:
    """Mask comments and string contents so they cannot satisfy code checks."""
    parts: list[str] = []
    start = depth = 0
    while depth or start < len(text):
        grammar = _KOTLIN_COMMENT if depth else _KOTLIN_TOKEN
        match = grammar.search(text, start)
        if match is None:
            if not depth:
                parts.append(text[start:])
            break
        token = match[0]
        if not depth:
            parts.extend(
                (text[start : match.start()], '""' if token.startswith('"') else " ")
            )
        depth += int(token == "/*") - int(token == "*/" and depth > 0)
        start = match.end()
    return "".join(parts)


def _android_finding(code: str, detail: str) -> dict[str, str]:
    return {"code": f"APPFORGE_ANDROID_{code}", "detail": detail}


def _android_compose_findings(code: str) -> list[dict[str, str]]:
    findings = [
        _android_finding(
            f"{name}_SIGNAL_MISSING", f"Compose source needs a {name.lower()} signal"
        )
        for name, pattern in _ANDROID_SIGNALS.items()
        if not re.search(pattern, code)
    ]
    if _UNSAFE_WEBVIEW.search(code):
        findings.append(
            _android_finding(
                "WEBVIEW_REVIEW_REQUIRED",
                "Review WebView bridges and file access before admission",
            )
        )
    return findings


def _read_android_manifest(text: str) -> ElementTree.Element:
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        raise RevenueForgeError(
            "APPFORGE_ANDROID_MANIFEST_INVALID",
            "XML entities and document types are prohibited",
        )
    try:
        manifest = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_MANIFEST_INVALID", "invalid merged Android manifest"
        ) from exc
    if manifest.tag != "manifest" or len(manifest.findall("application")) != 1:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_MANIFEST_INVALID", "exactly one application is required"
        )
    return manifest


def _android_component_findings(
    application: ElementTree.Element, package: str, approved: set[str]
) -> list[dict[str, str]]:
    findings = []
    for element in application:
        if element.tag not in _ANDROID_COMPONENTS:
            continue
        name = element.get(_ANDROID_NS + "name", "")
        if "." not in name:
            name = "." + name
        qualified = package + name if name.startswith(".") else name
        exported = element.get(_ANDROID_NS + "exported")
        if exported not in {"true", "false"}:
            findings.append(
                _android_finding(
                    "EXPORTED_UNRESOLVED",
                    f"{qualified} needs an explicit exported value",
                )
            )
        elif exported == "true" and qualified not in approved:
            findings.append(
                _android_finding(
                    "EXPORT_UNAPPROVED",
                    f"{qualified} is exported outside the approved list",
                )
            )
    return findings


def _android_manifest_findings(
    text: str, candidate: dict[str, str], permissions: list[str], exports: list[str]
) -> list[dict[str, str]]:
    manifest = _read_android_manifest(text)
    package = candidate["bundle_identifier"]
    observed = (
        manifest.get("package"),
        manifest.get(_ANDROID_NS + "versionName"),
        manifest.get(_ANDROID_NS + "versionCode"),
    )
    findings = []
    if observed != (package, candidate["version"], candidate["build_number"]):
        findings.append(
            _android_finding(
                "CANDIDATE_MISMATCH",
                "merged manifest package, version name, or version code differs",
            )
        )
    used = {
        item.get(_ANDROID_NS + "name", "")
        for item in manifest
        if item.tag == "uses-permission" or item.tag.startswith("uses-permission-sdk-")
    }
    for permission in sorted(used - set(permissions)):
        findings.append(
            _android_finding(
                "PERMISSION_UNAPPROVED",
                f"permission outside the approved list: {permission}",
            )
        )
    application = manifest.find("application")
    assert application is not None
    for attribute in ("debuggable", "testOnly", "usesCleartextTraffic"):
        if application.get(_ANDROID_NS + attribute, "false") not in {"false", "0"}:
            findings.append(
                _android_finding(
                    "RELEASE_FLAG_UNSAFE",
                    f"review Android application flag {attribute}",
                )
            )
    return [*findings, *_android_component_findings(application, package, set(exports))]


def _android_surface(
    root: Path, value: dict[str, Any], candidate: dict[str, str]
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, str]]]:
    required = {
        "schema",
        "candidate",
        "user_design_input_sha256",
        "platforms",
        "source_files",
        "manifest",
        "allowed_permissions",
        "approved_exports",
        "storyboard",
    }
    if set(value) != required or value["candidate"] != candidate:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_CONTRACT_INVALID",
            "contract must bind the exact candidate",
        )
    platforms = _android_names(value["platforms"], "platforms", 2)
    if not platforms or set(platforms) - ANDROID_PLATFORMS:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_CONTRACT_INVALID", "declare Android phone or tablet"
        )
    sources = value["source_files"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 40:
        raise RevenueForgeError(
            "APPFORGE_ANDROID_CONTRACT_INVALID", "bind 1-40 Compose source files"
        )
    bound = [_android_binding(root, source, ".kt") for source in sources]
    observations = [row for row, _ in bound]
    _android_names([row["path"] for row in observations], "source paths", 40)
    manifest, xml = _android_binding(root, value["manifest"], ".xml")
    permissions = _android_names(
        value["allowed_permissions"], "allowed permissions", 120
    )
    exports = _android_names(value["approved_exports"], "approved exports", 120)
    findings = _android_manifest_findings(xml, candidate, permissions, exports)
    findings.extend(
        _android_compose_findings("\n".join(_kotlin_code(text) for _, text in bound))
    )
    contract = {
        "user_design_input_sha256": _digest(
            value["user_design_input_sha256"], "design SHA-256"
        ),
        "platforms": sorted(platforms),
        "storyboard": _storyboard_contract(value["storyboard"], platforms),
    }
    return contract, [*observations, manifest], findings


def verify_native_surface(
    root: Path,
    candidate_path: Path,
    contract_path: Path,
    evidence_path: Path,
    out_path: Path,
) -> dict[str, Any]:
    """Verify a static native-surface preflight without building an app."""
    workspace = Path(root).resolve()
    candidate, _candidate_source = _read_candidate(workspace, candidate_path)
    contract_source = _local(workspace, contract_path)
    contract_raw = _artifact_json(contract_source, "APPFORGE_NATIVE_SURFACE", MAX_BYTES)
    contract_sha = _file_sha(contract_source)
    evidence, evidence_source = _read_json(workspace, evidence_path, EVIDENCE_SCHEMA)
    review = _evidence(evidence, candidate, contract_sha)
    if contract_raw.get("schema") == ANDROID_CONTRACT_SCHEMA:
        contract, observations, findings = _android_surface(
            workspace, contract_raw, candidate
        )
    else:
        if contract_raw.get("schema") != CONTRACT_SCHEMA:
            raise RevenueForgeError(
                "APPFORGE_NATIVE_SURFACE_CONTRACT_INVALID",
                "unsupported native-surface schema",
            )
        contract, sources = _contract(workspace, contract_raw, candidate)
        observations, findings = _scan(workspace, sources, contract)
    result: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_NATIVE_SURFACE_READY"
        if not findings
        else "APPFORGE_NATIVE_SURFACE_BLOCKED",
        "ok": not findings,
        "action_summary": "Check reviewed adaptive layout, accessibility, material and storyboard evidence against native source.",
        "candidate": candidate,
        "contract_sha256": contract_sha,
        "evidence_sha256": _file_sha(evidence_source),
        "user_design_input_sha256": contract["user_design_input_sha256"],
        "platforms": contract["platforms"],
        "storyboard": contract["storyboard"],
        "review": review,
        "static_observations": observations,
        "findings": findings,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "apple_asset_download": False,
            "app_store_connect_write": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Static source and named review evidence only. Runtime layout, accessibility, screenshots, device compatibility and store decisions require separate evidence.",
    }
    result["receipt_sha256"] = _sha(result)
    destination = _local(workspace, out_path, exists=False)
    if destination.exists():
        raise RevenueForgeError(
            "APPFORGE_NATIVE_SURFACE_OUTPUT_COLLISION",
            "receipt output path already exists",
        )
    _atomic(destination, result)
    return {**result, "path": destination.relative_to(workspace).as_posix()}


def native_surface_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read only hash-valid native-surface receipts for Graph Ops/editor adapters."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    for path in receipts_by_age(
        receipt_paths(workspace, "*native-surface*.json", inventory)
    )[-1:]:
        try:
            value = read_receipt(workspace, path)
        except (OSError, ValueError):
            invalid.append(path.relative_to(workspace).as_posix())
            continue
        if _sealed(value) and _android_inputs_current(workspace, value):
            current.append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "marker": value.get("marker"),
                    "receipt_sha256": value.get("receipt_sha256"),
                    "candidate": value.get("candidate"),
                    "platforms": value.get("platforms"),
                    "findings": value.get("findings", []),
                }
            )
        else:
            invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.native-surface-projection.v1",
        "marker": "APPFORGE_NATIVE_SURFACE_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "apple_asset_download": False,
            "app_store_connect_write": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Read-only local static preflight status; not a device, accessibility, screenshot, App Store Connect, TestFlight, App Review, or Apple approval result.",
    }


def _android_inputs_current(root: Path, receipt: dict[str, Any]) -> bool:
    platforms = receipt.get("platforms", [])
    if not isinstance(platforms, list) or not any(
        name in platforms for name in ANDROID_PLATFORMS
    ):
        return True
    rows = receipt.get("static_observations")
    if not isinstance(rows, list) or not 2 <= len(rows) <= 41:
        return False
    try:
        for index, row in enumerate(rows):
            _android_binding(root, row, ".xml" if index == len(rows) - 1 else ".kt")
    except (OSError, RevenueForgeError):
        return False
    return True


# Surface matrix (merged from appforge_surface_matrix.py): a device-configuration test plan derived only from a
# ready native-surface receipt. Error codes keep the APPFORGE_SURFACE_MATRIX prefix.
MATRIX_RECEIPT_SCHEMA = "factory.appforge.surface-matrix-receipt.v1"


def _matrix_local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_SURFACE_MATRIX", exists)


def _matrix_read(root: Path, path: Path) -> tuple[dict[str, Any], Path]:
    source = _matrix_local(root, path)
    value = _artifact_json(
        source,
        "APPFORGE_SURFACE_MATRIX",
        MAX_BYTES,
        object_message="input must be an object",
        large_message="input exceeds 1 MiB",
    )
    return value, source


def _sealed_native(value: dict[str, Any]) -> bool:
    return (
        value.get("schema") == RECEIPT_SCHEMA
        and value.get("marker") == "APPFORGE_NATIVE_SURFACE_READY"
        and isinstance(value.get("receipt_sha256"), str)
        and _sha({key: item for key, item in value.items() if key != "receipt_sha256"})
        == value["receipt_sha256"]
    )


def create_surface_matrix(
    root: Path, candidate_path: Path, native_surface_path: Path, out_path: Path
) -> dict[str, Any]:
    """Create a device-configuration test plan; it never operates a device."""
    workspace = Path(root).resolve()
    candidate, _candidate_source = _read_candidate(workspace, candidate_path)
    native, native_source = _matrix_read(workspace, native_surface_path)
    if (
        not _sealed_native(native)
        or native.get("candidate") != candidate
        or not _android_inputs_current(workspace, native)
    ):
        raise RevenueForgeError(
            "APPFORGE_SURFACE_MATRIX_NATIVE_SURFACE_INVALID",
            "native-surface receipt must be hash-valid, ready, and bound to the exact candidate",
        )
    platforms = native.get("platforms")
    if (
        not isinstance(platforms, list)
        or any(platform not in PLATFORMS | ANDROID_PLATFORMS for platform in platforms)
        or not platforms
    ):
        raise RevenueForgeError(
            "APPFORGE_SURFACE_MATRIX_NATIVE_SURFACE_INVALID",
            "native-surface receipt has unsupported platforms",
        )
    shared = [
        "default appearance",
        "Dynamic Type accessibility size",
        "Reduce Motion",
        "Reduce Transparency",
        "Increase Contrast",
        "VoiceOver",
    ]
    scenarios: list[dict[str, str]] = []
    if "iphone" in platforms:
        scenarios.extend(
            {
                "platform": "iphone",
                "configuration": item,
                "required_evidence": "supervised physical-device capture",
            }
            for item in shared
        )
    if "ipad" in platforms:
        scenarios.extend(
            {
                "platform": "ipad",
                "configuration": item,
                "required_evidence": "supervised physical-device capture",
            }
            for item in [
                "regular-width workspace",
                "Split View / compact width",
                *shared,
            ]
        )
    scenarios.extend(_android_matrix_scenarios(platforms))
    result: dict[str, Any] = {
        "schema": MATRIX_RECEIPT_SCHEMA,
        "marker": "APPFORGE_SURFACE_MATRIX_WRITTEN",
        "action_summary": "Generate the exact cross-device and accessibility configurations that must be proven later through supervised Device Reality; do not launch a simulator, control hardware, collect captures, access Apple, or claim any configuration passed.",
        "candidate": candidate,
        "native_surface_receipt_sha256": native["receipt_sha256"],
        **(
            {"native_surface_path": native_source.relative_to(workspace).as_posix()}
            if any(platform in ANDROID_PLATFORMS for platform in platforms)
            else {}
        ),
        "native_surface_path_sha256": hashlib.sha256(
            native_source.read_bytes()
        ).hexdigest(),
        "scenarios": scenarios,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "apple_access": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "A sealed test plan only. Every listed configuration remains unproven until a matching supervised Device Reality evidence receipt is reviewed.",
    }
    result["receipt_sha256"] = _sha(result)
    destination = _matrix_local(workspace, out_path, exists=False)
    _atomic(destination, result)
    return {**result, "path": destination.relative_to(workspace).as_posix()}


def _android_matrix_scenarios(platforms: list[str]) -> list[dict[str, str]]:
    configurations = {
        "android_phone": (
            "compact width",
            "large font",
            "TalkBack",
            "reduced animations",
        ),
        "android_tablet": (
            "expanded width",
            "split-screen",
            "large font",
            "TalkBack",
            "reduced animations",
        ),
    }
    return [
        {
            "platform": platform,
            "configuration": item,
            "required_evidence": "Android device or device-cloud report",
        }
        for platform, variants in configurations.items()
        if platform in platforms
        for item in variants
    ]


def _matrix_inputs_current(root: Path, value: dict) -> bool:
    target = value.get("native_surface_path")
    if target is None:
        return True
    if not isinstance(target, str):
        return False
    try:
        native, source = _matrix_read(root, Path(target))
        return (
            _file_sha(source) == value.get("native_surface_path_sha256")
            and _sealed_native(native)
            and _android_inputs_current(root, native)
        )
    except (RevenueForgeError, OSError, ValueError):
        return False


def surface_matrix_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Project valid local surface-matrix plans without asserting device or Store execution."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    for path in receipts_by_age(
        receipt_paths(workspace, "*surface-matrix*.json", inventory)
    )[-1:]:
        try:
            value = read_receipt(workspace, path)
        except (OSError, ValueError):
            invalid.append(path.relative_to(workspace).as_posix())
            continue
        supplied = value.get("receipt_sha256") if isinstance(value, dict) else None
        if (
            isinstance(value, dict)
            and value.get("schema") == MATRIX_RECEIPT_SCHEMA
            and isinstance(supplied, str)
            and _sha(
                {key: item for key, item in value.items() if key != "receipt_sha256"}
            )
            == supplied
            and _matrix_inputs_current(workspace, value)
        ):
            current.append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "marker": value.get("marker"),
                    "receipt_sha256": supplied,
                    "candidate": value.get("candidate"),
                    "scenario_count": len(value.get("scenarios", [])),
                }
            )
        else:
            invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.surface-matrix-projection.v1",
        "marker": "APPFORGE_SURFACE_MATRIX_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "apple_access": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Read-only local device-test plan status; not a simulator, physical device, screenshot, TestFlight, App Review, or approval result.",
    }
