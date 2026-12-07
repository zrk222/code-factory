"""Lazy CLI boundary for the loopback-only Factory Studio server."""

from __future__ import annotations

import json
from pathlib import Path


def add_parser(sub) -> None:
    """Register the local Studio status and server commands."""
    studio = sub.add_parser("studio", help="run the loopback-only local target builder")
    studio.add_argument(
        "--root", default=".", help="directory beneath which Studio may create targets"
    )
    studio.add_argument(
        "--port", default=0, type=int, help="loopback port; 0 selects an available port"
    )
    studio.add_argument(
        "--no-browser",
        action="store_true",
        help="do not open the local URL automatically",
    )
    studio.add_argument(
        "--check",
        action="store_true",
        help="report the exact Studio boundary without starting a server",
    )
    studio.add_argument("--json", action="store_true")
    studio.add_argument(
        "--activity", action="store_true", help="open the live brick view"
    )
    studio.add_argument(
        "--compile-decisions",
        action="store_true",
        help="compile and verify local HSF decision tables",
    )
    studio.add_argument(
        "--decision-base", help="verify HSF tables touched since this Git commit"
    )
    studio.add_argument(
        "--check-intent",
        metavar="FEATURE",
        help="compare the PR diff to a sealed SpecLine plan",
    )
    studio.add_argument(
        "--intent-base", help="base Git commit SHA for the intent review"
    )
    studio.add_argument(
        "--scaffold-prestige",
        metavar="FEATURE",
        help="generate a local design after the Intake Grill",
    )
    studio.add_argument(
        "--verify-prestige",
        metavar="FEATURE",
        help="verify the generated design and its design tokens",
    )
    studio.add_argument(
        "--browser-receipt", help="optional bound visual-behavior receipt"
    )


def _decision_sources(root: Path, base: str | None) -> list[Path]:
    import re
    import subprocess

    demo = list((root / "examples" / "decision-tables" / "specs").glob("*.yaml"))
    if base is None:
        if not demo:
            raise ValueError("no decision table examples are present")
        return sorted(demo)
    if not re.fullmatch("[a-f0-9]{40}", base):
        raise ValueError("decision base must be a Git commit SHA")
    diff = (
        subprocess.check_output(
            ["git", "diff", "--name-only", "-z", "--no-renames", base, "HEAD", "--"],
            cwd=root,
            timeout=15,
        )
        .decode("utf-8")
        .split("\0")
    )
    sources = (
        set(demo)
        if any(path.startswith("examples/decision-tables/") for path in diff)
        else set()
    )
    for name in diff:
        if not name.endswith((".yaml", ".yml")):
            continue
        source = root / name
        if source.is_file() and _workflow_id(source.read_text(encoding="utf-8")):
            sources.add(source)
        else:
            previous = subprocess.run(
                ["git", "show", f"{base}:{name}"],
                cwd=root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            if previous.returncode == 0 and _workflow_id(previous.stdout):
                raise ValueError(f"changed HSF source has no current workflow: {name}")
    return sorted(sources)


def _workflow_id(text: str) -> str | None:
    import re
    import yaml

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        if "workflow_spec" in text:
            raise ValueError("malformed HSF workflow YAML") from exc
        return None
    if not isinstance(data, dict) or "workflow_spec" not in data:
        return None
    value = data["workflow_spec"]
    if not isinstance(value, str) or not re.fullmatch(
        "[A-Za-z0-9][A-Za-z0-9_-]{0,79}", value
    ):
        raise ValueError("invalid HSF workflow ID")
    return value


def _decision_proof(
    native: dict, workflow: str, source_hash: str, artifact: bytes
) -> int:
    from . import sha256_hex

    gates = {row["gate"]: row for row in native["gates"]}
    accuracy = gates["accuracy"]["evidence"]
    checked = accuracy["n"]
    runtime = native["token_meter"]["runtime"]
    normalized = artifact.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if not all(
        (
            native["spec_id"] == workflow,
            native["shipped"] is True,
            native.get("spec_file_sha256", source_hash) == source_hash,
            native["artifact_sha"] == sha256_hex(normalized),
            set(gates) == {"security", "syntax", "execution", "accuracy"},
            all(gate["passed"] is True for gate in gates.values()),
            type(checked) is int,
            checked > 0,
            accuracy["correct"] == checked,
            runtime["model_calls_per_tx"] == runtime["tokens_per_tx"] == 0,
        )
    ):
        raise ValueError(
            f"HSF did not produce a verified zero-model decision table: {workflow}"
        )
    return checked


def _compile_decision(root: Path, source: Path, executable: str) -> dict:
    import tempfile

    from . import sha256_hex
    from .assembly_process import run_cli_detailed
    from .contract import write_atomic_json
    from .studio import _guided_path, _guided_write

    relative = source.relative_to(root).as_posix()
    source = _guided_path(root, relative, required=True)
    source_bytes = source.read_bytes()
    workflow = _workflow_id(source_bytes.decode("utf-8"))
    if workflow is None:
        raise ValueError(f"HSF workflow ID missing: {relative}")
    goldens = source.parent.parent / "goldens" / workflow / "cases.jsonl"
    goldens = _guided_path(root, goldens.relative_to(root).as_posix(), required=True)
    golden_bytes = goldens.read_bytes()
    with tempfile.TemporaryDirectory(prefix="factory-hsf-") as directory:
        stage = Path(directory)
        spec = stage / "specs" / source.name
        cases = stage / "goldens" / workflow / "cases.jsonl"
        for path, data in ((spec, source_bytes), (cases, golden_bytes)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        result = run_cli_detailed(
            executable,
            ["compile", spec.relative_to(stage).as_posix(), "--engine", "template"],
            stage,
            timeout=90,
        )
        if not result["ok"]:
            raise ValueError(
                f"HSF compile failed for {relative}: {result['output'][-1500:]}"
            )
        (receipt,) = (stage / "receipts").glob("*.receipt.json")
        (artifact,) = (stage / "registry_store").glob("*.py")
        native_data, artifact_data = receipt.read_bytes(), artifact.read_bytes()
        native = json.loads(native_data)
        checked = _decision_proof(
            native, workflow, sha256_hex(source_bytes), artifact_data
        )
        if (
            source.read_bytes() != source_bytes
            or spec.read_bytes() != source_bytes
            or goldens.read_bytes() != golden_bytes
            or cases.read_bytes() != golden_bytes
        ):
            raise ValueError(f"HSF input drift during compilation: {relative}")
    stem = f".factory/decision-tables/{workflow}-{sha256_hex(relative.encode())[:8]}"
    artifacts = {}
    for label, suffix, content in (
        ("native_receipt", ".receipt", native_data),
        ("artifact", ".code", artifact_data),
    ):
        digest = sha256_hex(content)
        path = _guided_write(root, f"{stem}-{digest}{suffix}", content)
        artifacts[label] = {
            "path": path.relative_to(root).as_posix(),
            "sha256": digest,
        }
    record = {
        "schema": "factory.hsf-decision-proof.v1",
        "workflow": workflow,
        "compiled_at": native["compiled_at"],
        "golden_cases": checked,
        "source": {"path": relative, "sha256": sha256_hex(source_bytes)},
        "goldens": {
            "path": goldens.relative_to(root).as_posix(),
            "sha256": sha256_hex(golden_bytes),
        },
        **artifacts,
    }
    path = _guided_path(root, f"{stem}.proof.json")
    write_atomic_json(path, record, durable=True)
    return record


def _run_decisions(root: Path, base: str | None) -> int:
    import shutil
    import subprocess
    import sys
    from .studio import StudioRequestError

    try:
        sources = _decision_sources(root, base)
        executable = shutil.which("hsf")
        if sources and executable is None:
            raise ValueError(
                "install Code Factory with the factory extra to compile HSF tables"
            )
        records = [_compile_decision(root, source, executable) for source in sources]
    except (
        ImportError,
        OSError,
        ValueError,
        KeyError,
        StudioRequestError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"HSF decisions blocked: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"compiled": records, "matched_sources": len(sources)}, indent=2))
    return 0


def run(a) -> int:
    """Run or inspect Studio without granting network or deployment authority."""
    if a.compile_decisions:
        return _run_decisions(Path(a.root).resolve(), a.decision_base)
    if a.check_intent:
        return _run_intent_check(Path(a.root), a.check_intent, a.intent_base)
    if a.scaffold_prestige or a.verify_prestige:
        return _run_prestige(a)
    from .studio import StudioRequestError, serve_studio, studio_status

    if a.check:
        payload = studio_status(Path(a.root), a.port)
        if a.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print("Factory Studio check")
            print(f"marker  : {payload['marker']}")
            print(
                f"listener: {payload['listener']['host']}:{payload['listener']['port']}"
            )
            print(f"root    : {payload['root']}")
        return 0
    try:
        print("marker: STUDIO_STARTED", flush=True)
        serve_studio(
            Path(a.root),
            port=a.port,
            open_browser=not a.no_browser,
            activity=a.activity,
        )
    except StudioRequestError as exc:
        print(
            f"studio failed: {exc.code}: {exc.message}", file=__import__("sys").stderr
        )
        return 2
    except OSError as exc:
        print(f"studio failed: LISTENER_ERROR: {exc}", file=__import__("sys").stderr)
        return 1
    return 0


def _run_intent_check(root: Path, feature: str, base: str | None) -> int:
    import subprocess
    import sys

    from .change_review import review_specline_diff

    try:
        review = review_specline_diff(root, feature, base or "")
    except (
        ImportError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
        SystemExit,
    ) as exc:
        print(f"SpecLine intent check blocked: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(review, indent=2))
    return 0 if review["ok"] else 2


def _run_prestige(args) -> int:
    import sys

    from .full_stack_ux_harness import FullStackUXHarnessError
    from .studio import StudioRequestError, scaffold_prestige, verify_prestige_design

    try:
        root = Path(args.root).resolve()
        if args.scaffold_prestige:
            result = scaffold_prestige(root, args.scaffold_prestige)
        else:
            result = verify_prestige_design(
                root, args.verify_prestige, args.browser_receipt
            )
    except (
        ImportError,
        OSError,
        ValueError,
        StudioRequestError,
        FullStackUXHarnessError,
    ) as exc:
        print(f"Prestige blocked: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result.get("passed", True) else 2
