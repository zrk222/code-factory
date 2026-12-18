"""Bounded local artifact access and HSF decision proof verification."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from threading import Lock
from typing import Any

from . import sha256_hex as _guided_digest


_ORACLE_INPUTS = {
    "facts": ("facts.json", 16_384),
    "artifact": ("decision.py", 1_048_576),
    "signature": ("decision.py.sig", 4096),
    "public_key": ("issuer.ed25519", 32),
}
_ORACLE_REPLAY_CACHE: set[tuple] = set()
_ORACLE_REPLAY_LOCK = Lock()


class StudioRequestError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400):
        from .failure_guidance import explain_failure

        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.guidance = explain_failure(code, message)


def _guided_relative(relative: Any) -> Path:
    if (
        not isinstance(relative, str)
        or not relative
        or "\\" in relative
        or "\x00" in relative
    ):
        raise StudioRequestError("PATH_REJECTED", "artifact path must be relative")
    rel = Path(relative)
    if rel.is_absolute() or rel.drive or any(part in {".", ".."} for part in rel.parts):
        raise StudioRequestError(
            "PATH_REJECTED", "artifact path must stay in Studio root"
        )
    return rel


def _guided_path(root: Path, relative: Any, *, required: bool = False) -> Path:
    rel = _guided_relative(relative)
    base = Path(root).resolve()
    path = base
    for part in rel.parts:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise StudioRequestError("PATH_REJECTED", "artifact path contains a link")
    if not path.is_relative_to(base) or (required and not path.is_file()):
        raise StudioRequestError(
            "ARTIFACT_NOT_FOUND",
            "guided artifact is missing or outside Studio root",
            409,
        )
    return path


def _guided_read(path: Path, limit: int = 32 * 1024) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise StudioRequestError(
                    "ARTIFACT_SIZE_INVALID",
                    "guided artifact exceeds its regular-file bound",
                    409,
                )
            data = stream.read(limit + 1)
    except OSError as exc:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided artifact cannot be read", 409
        ) from exc
    if len(data) > limit:
        raise StudioRequestError(
            "ARTIFACT_SIZE_INVALID", "guided artifact exceeds its byte bound", 409
        )
    return data


def _guided_write(root: Path, relative: str, data: bytes) -> Path:
    path = _guided_path(root, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    _guided_path(root, relative)
    if path.exists():
        if _guided_read(path, max(len(data), 64 * 1024)) == data:
            return path
        raise StudioRequestError(
            "ARTIFACT_EXISTS", "refusing to replace immutable guided artifact", 409
        )
    try:
        descriptor = os.open(
            path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError as exc:
        raise StudioRequestError(
            "ARTIFACT_EXISTS", "guided artifact already exists", 409
        ) from exc
    _guided_path(root, relative, required=True)
    return path


def _guided_rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(Path(root).resolve()).as_posix()


def _decision_rows(workflow: str, raw: bytes) -> list[str]:
    """Name every declared branch row with the compiler's emitted trace format."""
    import yaml

    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError("Malformed decision table source") from exc
    return [
        f"{workflow}.yaml#{step['id']}.rules[{index}]"
        for step in document["steps"]
        if step["type"] == "branch"
        for index, _ in enumerate(step["rules"])
    ]


def _decision_coverage(challenge: dict, workflow: str, rows: list[str]) -> list[str]:
    """Return uncovered branch rows after checking the native mutation receipt."""
    if (
        challenge.get("schema"),
        challenge.get("brick"),
        challenge.get("feature"),
        challenge.get("stage"),
    ) != ("factory.challenge.v1", "hsf", workflow, "decision_counterfactual"):
        raise ValueError("HSF row challenge belongs to a different table")
    mutations = challenge["mutations"]
    observed = {row["trace"]: row["killed"] for row in mutations}
    uncovered = [row for row in rows if observed.get(row) is not True]
    killed = sum(value is True for value in observed.values())
    passed = len(mutations) > 1 and killed == len(mutations)
    if (
        not rows
        or len(observed) != len(mutations)
        or set(observed) - {*rows, "runtime.injection"}
        or any(type(value) is not bool for value in observed.values())
        or observed.get("runtime.injection") is not True
        or type(challenge["mutants_total"]) is not int
        or challenge["mutants_total"] != len(mutations)
        or type(challenge["mutants_killed"]) is not int
        or challenge["mutants_killed"] != killed
        or challenge.get("passed") is not passed
    ):
        raise ValueError("Invalid HSF decision row challenge")
    return uncovered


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


def _compile_parity(artifact: bytes) -> dict:
    """Compare the normal and optimized AST compilation without executing either."""
    import ast

    name = "<hsf-decision>"
    try:
        normal = compile(artifact, name, "exec", dont_inherit=True, optimize=0)
        syntax = compile(
            artifact, name, "exec", ast.PyCF_ONLY_AST, dont_inherit=True, optimize=0
        )
        optimized = compile(syntax, name, "exec", dont_inherit=True, optimize=1)
    except (SyntaxError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("HSF artifact did not compile in both modes") from exc
    if normal != optimized:
        raise ValueError("HSF decision differs under optimized compilation")
    return {
        "schema": "factory.hsf-compile-parity.v1",
        "artifact_sha256": _guided_digest(artifact),
        "modes": ["source-O0", "ast-O1"],
        "matched": True,
    }


def _decision_proof(
    native: dict, workflow: str, source_hash: str, artifact: bytes
) -> int:
    gates = {row["gate"]: row for row in native["gates"]}
    accuracy = gates["accuracy"]["evidence"]
    checked = accuracy["n"]
    runtime = native["token_meter"]["runtime"]
    normalized = artifact.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if not all(
        (
            native["spec_id"] == workflow,
            native["shipped"] is True,
            native.get("spec_file_sha256") == source_hash,
            native["artifact_sha"] == _guided_digest(normalized),
            len(gates) == len(native["gates"]),
            set(gates) == {"security", "syntax", "execution", "accuracy"},
            all(gate["passed"] is True for gate in gates.values()),
            type(checked) is int,
            checked > 0,
            type(accuracy["correct"]) is int,
            accuracy["correct"] == checked,
            accuracy["accuracy"] == 1.0 and type(accuracy["accuracy"]) is not bool,
            runtime.get("exact") is True,
            all(
                type(runtime[key]) is int and runtime[key] == 0
                for key in ("model_calls_per_tx", "tokens_per_tx")
            ),
        )
    ):
        raise ValueError(
            f"HSF did not produce a verified zero-model decision table: {workflow}"
        )
    return checked


def verify_hsf_decision(root: Path, path: Path) -> dict:
    """Recheck the HSF receipt and replay its pinned signed oracle when required."""
    path = _guided_path(root, _guided_rel(root, path), required=True)
    proof_bytes = _guided_read(path)
    record = json.loads(proof_bytes)
    if record.get("schema") not in {
        "factory.hsf-decision-proof.v1",
        "factory.hsf-decision-proof.v2",
    }:
        raise StudioRequestError("DECISION_RECEIPT_INVALID", "invalid decision receipt")
    row = {
        "workflow": record["workflow"],
        "compiled_at": record["compiled_at"],
        "receipt": _guided_rel(root, path),
        "source": record["source"]["path"],
        "input_sha256": {
            record[key]["path"]: record[key]["sha256"] for key in ("source", "goldens")
        },
        "receipt_sha256": _guided_digest(proof_bytes),
        "golden_cases": record["golden_cases"],
        "state": "blocked",
        "changed": [],
    }
    if record["schema"] == "factory.hsf-decision-proof.v1":
        return {**row, "changed": ["challenge"]}
    changed, bound = _decision_inputs(root, record)
    if changed:
        return {**row, "state": "drifted", "changed": changed}
    verified = {
        **row,
        **_decision_status(
            record, bound, _decision_coverage, _decision_proof, _decision_rows
        ),
    }
    return _decision_oracle_status(root, record, verified)


def _decision_oracle_status(root: Path, record: dict, row: dict) -> dict:
    """Recheck declared oracle evidence and expose its review state without facts."""
    source = root / row["source"]
    manifest = source.with_name(source.name + ".oracle.json")
    saved = record.get("oracle_replay", {})
    if not (saved or manifest.exists() or manifest.is_symlink()):
        return row
    current = saved
    if saved.get("state") == "verified":
        current = _decision_oracle(
            root, source, record, replays=1, expected_manifest=saved["manifest_sha256"]
        )
        if current == saved:
            row["input_sha256"][current["manifest"]] = current["manifest_sha256"]
            return {**row, "oracle_replay": current}
    return {
        **row,
        "state": "blocked",
        "changed": ["oracle replay"],
        "oracle_replay": {
            "state": "blocked",
            "next_action": current.get(
                "next_action",
                "Review the pinned oracle evidence and recompile the table.",
            ),
        },
    }


def _decision_inputs(root: Path, record: dict) -> tuple[list[str], dict]:
    """Read each bound receipt input from the workspace and flag stale bytes."""
    changed = []
    bound = {}
    for label in ("source", "goldens", "artifact", "native_receipt", "challenge"):
        pin = record[label]
        try:
            current = _guided_read(
                _guided_path(root, pin["path"], required=True), 1_048_576
            )
        except StudioRequestError:
            changed.append(label)
            continue
        if _guided_digest(current) != pin["sha256"]:
            changed.append(label)
        else:
            bound[label] = current
    return changed, bound


def _decision_status(record, bound, coverage, prove, declared_rows):
    """Recompute verification fields from exact inputs for Studio readback."""
    native = json.loads(bound["native_receipt"])
    checks = prove(
        native, record["workflow"], record["source"]["sha256"], bound["artifact"]
    )
    parity = _compile_parity(bound["artifact"])
    rows = declared_rows(record["workflow"], bound["source"])
    challenge = json.loads(bound["challenge"])
    uncovered = coverage(challenge, record["workflow"], rows)
    golden_count = sum(
        bool(line.strip()) for line in bound["goldens"].decode("utf-8").splitlines()
    )
    expected = {key: record[key]["sha256"] for key in ("source", "goldens", "artifact")}
    if (
        checks != record["golden_cases"]
        or checks != golden_count
        or record.get("compile_parity", parity) != parity
        or native.get("goldens_sha256") != record["goldens"]["sha256"]
        or len(rows) != record["decision_rows"]
        or uncovered != record["uncovered_rows"]
        or challenge["bindings"] != {**expected, "compiler": record["compiler"]}
    ):
        raise StudioRequestError(
            "DECISION_RECEIPT_INVALID", "decision evidence differs"
        )
    return {
        "state": "blocked" if uncovered else "active",
        "compiler": record["compiler"],
        "compile_parity": parity,
        "decision_rows": len(rows),
        "uncovered_rows": uncovered,
    }


def _oracle_object(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate oracle fields")
    return data


def _oracle_pins(raw: bytes, source_hash: str) -> dict:
    import re

    data = json.loads(raw, object_pairs_hook=_oracle_object)
    digests = {"source_sha256", "expected_output_sha256", *_ORACLE_INPUTS}
    if (
        not isinstance(data, dict)
        or set(data) != {"schema", *digests}
        or data["schema"] != "factory.hsf-oracle-pins.v1"
        or data["source_sha256"] != source_hash
        or any(
            not isinstance(data[key], str)
            or not re.fullmatch(r"[a-f0-9]{64}", data[key])
            for key in digests
        )
    ):
        raise ValueError("invalid oracle pins for this table")
    return data


def _oracle_files(root: Path, source: Path, workflow: str, pins: dict) -> dict:
    from . import sha256_hex

    folder = source.parent.parent / "oracle-evidence" / workflow
    evidence = {}
    for name, (filename, limit) in _ORACLE_INPUTS.items():
        relative = (folder / filename).relative_to(root).as_posix()
        raw = _guided_read(_guided_path(root, relative, required=True), limit)
        if sha256_hex(raw) != pins[name]:
            raise ValueError(f"oracle {name} differs from its pin")
        evidence[name] = raw
    return evidence


def _oracle_fields(raw: bytes) -> dict:
    fields = json.loads(raw, object_pairs_hook=_oracle_object)
    if (
        not isinstance(fields, dict)
        or len(fields) > 64
        or any(
            len(name) > 96 or type(value) not in (str, int, bool)
            for name, value in fields.items()
        )
    ):
        raise ValueError("oracle facts must be bounded scalar inputs")
    return fields


def _oracle_replay(stage: Path, fields: dict, pins: dict) -> str:
    from hsf.runtime import Orchestrator

    from . import canonical_sha

    artifact = stage / _ORACLE_INPUTS["artifact"][0]
    result = Orchestrator(
        artifact,
        audit_path=stage / "replay.jsonl",
        trusted_public_key=stage / _ORACLE_INPUTS["public_key"][0],
        expected_sha=pins["artifact"],
        structured_only=True,
    ).run_structured(fields)
    return canonical_sha({"status": result.status, "reason": result.reason})


def _oracle_outputs(evidence: dict, pins: dict, replays: int) -> list[str]:
    from tempfile import TemporaryDirectory

    fields = _oracle_fields(evidence["facts"])
    with TemporaryDirectory(prefix="factory-hsf-oracle-") as directory:
        stage = Path(directory)
        for name in ("artifact", "signature", "public_key"):
            (stage / _ORACLE_INPUTS[name][0]).write_bytes(evidence[name])
        return [_oracle_replay(stage, fields, pins) for _ in range(replays)]


def _verified_oracle_output(
    manifest_sha256: str, evidence: dict, pins: dict, replays: int, *, readback: bool
) -> str:
    from hsf.runtime import Orchestrator

    key = (
        manifest_sha256,
        Orchestrator.run_structured,
        _oracle_replay,
        _oracle_outputs,
    )
    expected = pins["expected_output_sha256"]
    with _ORACLE_REPLAY_LOCK:
        if readback and key in _ORACLE_REPLAY_CACHE:
            return expected
    if _oracle_outputs(evidence, pins, replays) != [expected] * replays:
        raise ValueError("oracle output differs from expected decision")
    with _ORACLE_REPLAY_LOCK:
        if len(_ORACLE_REPLAY_CACHE) >= 64:
            _ORACLE_REPLAY_CACHE.clear()
        _ORACLE_REPLAY_CACHE.add(key)
    return expected


def _decision_oracle(
    root: Path,
    source: Path,
    record: dict,
    replays: int,
    *,
    expected_manifest: str | None = None,
) -> dict:
    """Check an opt-in oracle and emit only its checkpoint pin and replay digest."""
    from . import sha256_hex

    path = source.with_name(source.name + ".oracle.json")
    relative = path.relative_to(root).as_posix()
    reason = "Review the oracle pin manifest for this table."
    try:
        path = _guided_path(root, relative)
        if not path.exists():
            return {}
        raw = _guided_read(path, 4096)
        digest = sha256_hex(raw)
        if expected_manifest is not None and digest != expected_manifest:
            raise ValueError("oracle manifest changed after verification")
        pins = _oracle_pins(raw, record["source"]["sha256"])
        reason = "Restore the pinned facts, artifact, signature and public key."
        evidence = _oracle_files(root, source, record["workflow"], pins)
        if pins["artifact"] != record["artifact"]["sha256"]:
            raise ValueError("signed artifact differs from compiled table")
        reason = "Verify the approved artifact signature and replay expected output."
        output = _verified_oracle_output(
            digest, evidence, pins, replays, readback=expected_manifest is not None
        )
    except ImportError:
        return {
            "state": "blocked",
            "manifest": relative,
            "next_action": "Install the Code Factory factory extra for signed HSF replay.",
        }
    except (
        OSError,
        RuntimeError,
        TypeError,
        ValueError,
        StudioRequestError,
    ):
        return {"state": "blocked", "manifest": relative, "next_action": reason}
    return {
        "state": "verified",
        "manifest": relative,
        "manifest_sha256": digest,
        "output_sha256": output,
    }


_SHADOW_DIR = Path(".factory/decision-proposals")


def _shadow_read(root: Path, relative: str, limit: int = 1_048_576) -> bytes:
    return _guided_read(_guided_path(root, relative, required=True), limit)


def _shadow_pin(root: Path, reference: dict) -> bytes:
    from . import sha256_hex

    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise ValueError("HSF shadow requires exact evidence references")
    raw = _shadow_read(root, reference["path"])
    if sha256_hex(raw) != reference["sha256"]:
        raise ValueError("HSF shadow evidence changed after proposal")
    return raw


def _shadow_manifest(raw: bytes) -> dict:
    data = json.loads(raw, object_pairs_hook=_oracle_object)
    required = {"schema", "active_receipt", "candidate", "expected_changes"}
    if (
        not isinstance(data, dict)
        or set(data) - {"repair_scope"} != required
        or data["schema"] != "factory.hsf-decision-proposal.v1"
        or not isinstance(data["expected_changes"], dict)
    ):
        raise ValueError("invalid HSF shadow proposal")
    candidate = data["candidate"]
    if not isinstance(candidate, dict) or set(candidate) != {
        "root",
        "source_sha256",
        "goldens_sha256",
        "oracle_sha256",
    }:
        raise ValueError("invalid HSF shadow candidate pins")
    return data


def _shadow_candidate_root(root: Path, relative: str) -> Path:
    path = _guided_path(root, relative)
    destination = path.relative_to(root)
    if (
        destination.parent != _SHADOW_DIR
        or destination.name in {"current", "receipts"}
        or not path.is_dir()
    ):
        raise ValueError("HSF shadow requires a separate decision proposal directory")
    return path


def _shadow_oracle_inputs(
    root: Path, source: str, record: dict, expected: str | None
) -> dict:
    relative = f"{source}.oracle.json"
    path = _guided_path(root, relative)
    if expected is None:
        if path.exists():
            raise ValueError("HSF shadow oracle evidence has no pin")
        return {}
    raw = _shadow_pin(root, {"path": relative, "sha256": expected})
    pins = _oracle_pins(raw, record["source_sha256"])
    evidence = _oracle_files(root, root / source, record["workflow"], pins)
    folder = Path(source).parent.parent / "oracle-evidence" / record["workflow"]
    return {
        relative: raw,
        **{
            (folder / _ORACLE_INPUTS[name][0]).as_posix(): content
            for name, content in evidence.items()
        },
    }


def _shadow_inputs(root: Path, active: dict, pins: dict) -> dict:
    source = active["source"]["path"]
    goldens = active["goldens"]["path"]
    return {
        source: _shadow_pin(root, {"path": source, "sha256": pins["source_sha256"]}),
        goldens: _shadow_pin(root, {"path": goldens, "sha256": pins["goldens_sha256"]}),
        **_shadow_oracle_inputs(
            root,
            source,
            {**pins, "workflow": active["workflow"]},
            pins["oracle_sha256"],
        ),
    }


def _shadow_cases(raw: bytes) -> dict[str, tuple[str, str]]:
    from . import canonical_sha

    cases = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        case = json.loads(line, object_pairs_hook=_oracle_object)
        label = case["case_id"]
        if (
            not isinstance(label, str)
            or not label
            or label in cases
            or label == "@oracle"
        ):
            raise ValueError("HSF shadow requires unique nonempty case IDs")
        expected = case["expected"]
        if not isinstance(expected, dict) or set(expected) != {"status", "reason"}:
            raise ValueError("HSF shadow cases require exact expected decisions")
        cases[label] = (
            canonical_sha([case["input_text"], case["extracted"]]),
            canonical_sha(expected),
        )
    return cases


def _shadow_golden_deltas(
    goldens: str, snapshots: tuple[dict, dict]
) -> tuple[int, dict]:
    active, candidate = (_shadow_cases(snapshot[goldens]) for snapshot in snapshots)
    if {key: row[0] for key, row in active.items()} != {
        key: row[0] for key, row in candidate.items()
    }:
        raise ValueError("HSF shadow requires the same golden inputs and case IDs")
    changes = {
        key: {"from_sha256": active[key][1], "to_sha256": candidate[key][1]}
        for key in sorted(active)
        if active[key][1] != candidate[key][1]
    }
    return len(active), changes


def _shadow_oracle_delta(snapshots, oracles, changes) -> None:
    before, after = oracles
    if not before or not after:
        raise ValueError(
            "HSF shadow requires comparable oracle evidence on both tables"
        )
    a, b = (
        json.loads(snapshot[record["manifest"]])
        for snapshot, record in zip(snapshots, oracles, strict=True)
    )
    if (a["facts"], a["public_key"]) != (b["facts"], b["public_key"]):
        raise ValueError("HSF shadow requires identical oracle facts and trusted key")
    if before["output_sha256"] != after["output_sha256"]:
        changes["@oracle"] = {
            "from_sha256": before["output_sha256"],
            "to_sha256": after["output_sha256"],
        }


def _shadow_active_pins(active: dict) -> dict:
    return {
        "source_sha256": active["source"]["sha256"],
        "goldens_sha256": active["goldens"]["sha256"],
        "oracle_sha256": active.get("oracle_replay", {}).get("manifest_sha256"),
    }


def _shadow_receipt_path(digest: str) -> str:
    return f"{_SHADOW_DIR.as_posix()}/receipts/{digest}.json"


def _shadow_index(digest: str) -> str:
    return f"{_SHADOW_DIR.as_posix()}/current/{digest}.json"


def _shadow_pinned_oracle_output(snapshot: dict, manifest: str) -> dict | None:
    if manifest not in snapshot:
        return None
    return {
        "manifest": manifest,
        "output_sha256": json.loads(snapshot[manifest])["expected_output_sha256"],
    }


def _shadow_pinned_comparison(active: dict, snapshots: tuple[dict, dict]) -> dict:
    cases, changes = _shadow_golden_deltas(active["goldens"]["path"], snapshots)
    oracle_path = active["source"]["path"] + ".oracle.json"
    oracles = tuple(
        _shadow_pinned_oracle_output(snapshot, oracle_path) for snapshot in snapshots
    )
    if any(oracles):
        _shadow_oracle_delta(snapshots, oracles, changes)
    return {"cases": cases, "oracle_cases": int(any(oracles)), "changes": changes}


_BRICK_ROUTE_RULES: tuple[
    tuple[str, str, str, tuple[str, ...], tuple[str, ...]], ...
] = (
    ("factory", "Core security scan & staged check", "factory check --staged", (), ()),
    (
        "specline",
        "Specification, contract, or documentation changed",
        "specline strict <feature>",
        (".ssat", ".md"),
        ("spec", "prd", "mission", "docs/", "contract", "ssat"),
    ),
    (
        "forge",
        "Application source or test logic changed",
        "factory first-proof --mine",
        (
            ".py",
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".go",
            ".rs",
            ".java",
            ".kt",
            ".cs",
            ".rb",
            ".php",
        ),
        ("src/", "tests/", "factoryline/"),
    ),
    (
        "hsf",
        "Decision table, policy, or workflow config changed",
        "hsf harness check --json",
        (".toml", ".yaml", ".yml", ".json"),
        ("decision", "rule", "policy", "hsf", "workflow"),
    ),
    (
        "prestige",
        "UI template, styles, or design tokens changed",
        "prestige score smoke/<feature>.ui",
        (".html", ".css", ".scss", ".tsx", ".jsx", ".vue", ".svelte", ".ui"),
        ("studio_", "token", "theme", "ui/"),
    ),
    (
        "appforge",
        "Mobile or native app packaging changed",
        "factory appforge --help",
        (".swift", ".kt", ".kts", ".dart", ".plist", ".gradle"),
        ("android/", "ios/", "appforge", "tauri", "electron", "capacitor"),
    ),
    (
        "redteam",
        "Security, auth, crypto, or credential boundary changed",
        "factory redteam status",
        (".pem", ".key", ".env"),
        (
            "auth",
            "security",
            "crypto",
            "token",
            "secret",
            "credential",
            "redteam",
            "oauth",
        ),
    ),
)


def _path_matches_brick(
    path: str, exts: tuple[str, ...], tokens: tuple[str, ...]
) -> bool:
    low = path.lower()
    return any(low.endswith(ext) for ext in exts) or any(tok in low for tok in tokens)


def route_bricks_for_paths(changed_paths: list[str] | tuple[str, ...]) -> dict:
    """Deterministically route changed workspace paths to required vs skipped Bricks."""
    clean = [
        str(p).replace("\\", "/").lstrip("./")
        for p in changed_paths
        if isinstance(p, str) and p.strip()
    ][:256]
    bricks, required, skipped, commands = {}, [], [], []
    for brick, reason, cmd, exts, tokens in _BRICK_ROUTE_RULES:
        matched = (
            list(clean)
            if brick == "factory"
            else [p for p in clean if _path_matches_brick(p, exts, tokens)]
        )
        is_req = bool(matched)
        bricks[brick] = {
            "status": "required" if is_req else "skipped",
            "reason": reason if is_req else "No matching files in current diff",
            "matched_count": len(matched),
            "sample_files": [Path(p).name for p in matched[:4]],
            "command": cmd,
        }
        if is_req:
            required.append(brick)
            commands.append(cmd)
        else:
            skipped.append(brick)
    return {
        "schema": "factory.brick-router.v1",
        "total_paths": len(clean),
        "required_bricks": required,
        "skipped_bricks": skipped,
        "bricks": bricks,
        "release_readiness": {
            "required_count": len(required),
            "recommended_commands": commands,
        },
    }


def _changed_workspace_paths(root: Path) -> tuple[list[str], str]:
    import subprocess

    for args, scope in (
        (["git", "-C", str(root), "diff", "--cached", "--name-only"], "staged"),
        (["git", "-C", str(root), "status", "--porcelain"], "working_tree"),
    ):
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=2.5)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        raw_lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if scope == "staged" and raw_lines:
            return raw_lines[:256], "staged"
        if scope == "working_tree" and raw_lines:
            return [
                line[3:].strip().split(" -> ")[-1]
                for line in raw_lines
                if len(line) > 3
            ][:256], "working_tree"
    return [], "clean"


def brick_router_snapshot(root: Path, live_snapshot: dict | None = None) -> dict:
    """Combine diff-aware 7-Brick routing with current live verdicts into a readiness scoreboard."""
    paths, diff_scope = _changed_workspace_paths(root)
    routed = route_bricks_for_paths(paths)
    latest = (live_snapshot or {}).get("latest_by_brick", {})
    passed, blocked, pending = [], [], []
    for brick in routed["required_bricks"]:
        row = latest.get(brick)
        if not isinstance(row, dict):
            pending.append(brick)
            routed["bricks"][brick]["live_verdict"] = "pending"
            continue
        failed = row.get("exit_code") not in (None, 0) or row.get("verdict") in (
            "BLOCK",
            "INCOMPLETE",
        )
        if failed and not row.get("resolved"):
            blocked.append(brick)
            routed["bricks"][brick]["live_verdict"] = "blocked"
        elif row.get("status") == "running":
            pending.append(brick)
            routed["bricks"][brick]["live_verdict"] = "running"
        else:
            passed.append(brick)
            routed["bricks"][brick]["live_verdict"] = "passed"
    routed["diff_scope"] = diff_scope
    routed["release_readiness"].update(
        passed_required=passed,
        blocked_required=blocked,
        pending_required=pending,
        ready_for_human_review=bool(routed["required_bricks"])
        and not blocked
        and not pending,
    )
    return routed
