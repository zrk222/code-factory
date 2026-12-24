"""factoryline.contract — the Lego stud/socket spec for the code factory.

Each module (SpecLine, ForgeLine, HSF, Prestige) is an independent, separately
installable package. This module defines the *shared shape* that lets them snap
together without depending on each other: a common on-disk layout and a common
receipt envelope. A module doesn't import factoryline; factoryline knows how to
line the modules up.

The contract is deliberately filesystem-based — the most portable interop there
is. Any IDE, agent (Codex / Claude Code / Cursor), CI runner, or OS can drive the
chain by reading and writing these paths. No network, no daemon, no lock-in.

## The assembly line

    intent ─► [SpecLine] ─► spec + strict contract ─► handoff/*_decisions.yaml
                                                          │
              [ForgeLine] ◄──── tasks / plan ◄───────────┘
                   │  architect → build → gates → smoke → ship
                   ├─► if UI in scope ─► [Prestige] design-quality gate
                   └─► if decision table ─► [HSF] compile → deterministic artifact

## The shared layout (a "factory root")

    <root>/
      specs/        <feature>.md            (SpecLine owns)
      plans/        <feature>.md            (SpecLine owns)
      handoff/      <feature>_decisions.yaml(SpecLine → HSF)
      slices/       <feature>/*.py          (ForgeLine builds here)
      smoke/        <feature>.json          (ForgeLine smoke gate reads)
      registry/     <feature>-<sha>.py      (HSF signed artifacts)
      receipts/     <module>-<feature>-*.json (every module writes here)
      .factory/     state.json, meter.jsonl (factoryline orchestration + metering)

## The receipt envelope (the common socket)

Every module, when driven through factoryline, emits a receipt with at least:

    {
      "module":   "specline|forgeline|hsf|prestige",
      "stage":    "<the step, e.g. 'strict' | 'smoke' | 'compile'>",
      "feature":  "<feature id>",
      "ok":       true|false,
      "inputs":   { "sha": "...", "paths": [...] },
      "outputs":  { "paths": [...], "sha": "..." },
      "meter":    { "wall_ms": 0, "model_calls": 0, "tokens_in": 0, "tokens_out": 0 },
      "ts":       "<iso8601>"
    }

The `meter` block is what makes the time/token/savings story *real*: each module
reports its own cost, factoryline aggregates. Numbers are measured, never invented.
"""

from __future__ import annotations
from dataclasses import dataclass, field, asdict
from glob import escape as glob_escape
from pathlib import Path
from typing import Any, Callable
import datetime as _dt
import hashlib
import re
import errno
import json
import os
import tempfile
import time
import uuid

from .attribution import Attribution, rollup_attributions
from .protocol import RECEIPT_SCHEMA, package_version, provenance
from . import file_sha256


def _replace_with_retry(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
    for attempt in range(8):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if not (isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32, 33)) or attempt == 7:
                raise
            time.sleep(0.01 * (attempt + 1))


def _fdopen_or_close(fd: int, mode: str, **kwargs: Any):
    try:
        return os.fdopen(fd, mode, **kwargs)
    except BaseException:
        os.close(fd)
        raise


def write_atomic_bytes(
    path: Path,
    data: bytes,
    *,
    force: bool,
    on_exists: Callable[[], Exception],
) -> Path:
    """Atomically write bytes with fsync; preserve existing identical output or raise."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() == data:
            return path
        if not force:
            raise on_exists()
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with _fdopen_or_close(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _replace_with_retry(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path


def load_json_object(
    path: Path, error_type: type[Exception], code: str
) -> dict[str, Any]:
    """Load one bounded JSON object from disk, wrapping I/O or shape errors."""
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise error_type(code, str(exc)) from exc
    if not isinstance(value, dict):
        raise error_type(code, "JSON must be an object")
    return value


def bounded_text(
    value: object,
    field: str,
    *,
    limit: int,
    error_type: type[Exception],
    code: str,
    message: str | None = None,
) -> str:
    """Validate and strip a non-empty bounded string field."""
    result = str(value or "").strip()
    if not result or len(result) > limit:
        raise error_type(code, message or f"{field} must be a non-empty bounded string")
    return result


def require_candidate_identity(
    value: object,
    field: str,
    keys: tuple[str, ...],
    *,
    text_fn: Callable[..., str],
    error_type: type[Exception],
    code: str,
    limit: int = 200,
) -> dict[str, str]:
    """Validate a candidate identity mapping across required bounded string keys."""
    if not isinstance(value, dict):
        raise error_type(code, f"{field} must be an object")
    return {key: text_fn(value.get(key), f"{field}.{key}", limit=limit) for key in keys}


class AtomicOutputExistsError(FileExistsError):
    """An existing file or concurrent exclusive publisher owns the destination."""


def _publish_with_claim(source: Path, destination: Path) -> None:
    """Serialize publishers on volumes that cannot create hard links."""
    claim = destination.with_name(f".{destination.name}.publishing")
    with claim.open("xb"):
        pass
    try:
        if os.path.lexists(destination):
            raise FileExistsError(destination)
        _replace_with_retry(source, destination)
    finally:
        claim.unlink(missing_ok=True)


def publish_file_exclusive(source: Path, destination: Path) -> None:
    """Publish a staged file atomically without overwriting an existing output."""
    try:
        try:
            os.link(source, destination)
        except OSError as exc:
            unavailable = {errno.EPERM, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}
            if exc.errno not in unavailable and getattr(exc, "winerror", None) not in (
                1,
                50,
            ):
                raise
            _publish_with_claim(source, destination)
    except FileExistsError as exc:
        raise AtomicOutputExistsError(destination) from exc


def write_atomic_json(
    path: Path,
    payload: dict,
    *,
    ensure_ascii: bool = False,
    durable: bool = False,
    exclusive: bool = False,
) -> None:
    """Write sorted, indented JSON with LF termination using atomic publication."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with _fdopen_or_close(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=ensure_ascii, indent=2, sort_keys=True)
            handle.write("\n")
            if durable:
                handle.flush()
                os.fsync(handle.fileno())
        if exclusive:
            publish_file_exclusive(Path(temporary), path)
        else:
            _replace_with_retry(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# Canonical subdirectories of a factory root.
LAYOUT = {
    "specs": "specs",
    "plans": "plans",
    "handoff": "handoff",
    "slices": "slices",
    "smoke": "smoke",
    "registry": "registry",
    "receipts": "receipts",
    "state": ".factory",
}

MODULES = {
    "specline": {
        "cli": "specline",
        "pip": "code-factory-1-spec",
        "role": "spec integrity + anti-drift input contract",
    },
    "forgeline": {
        "cli": "forge",
        "pip": "code-factory-2-forge",
        "role": "agentic SDLC state machine + gates + smoke",
    },
    "hsf": {
        "cli": "hsf",
        "pip": "code-factory-3-compile",
        "role": "compile-once deterministic decision artifacts",
    },
    "prestige": {
        "cli": "prestige",
        "pip": "code-factory-4-design",
        "role": "design-quality scoring gate for UI",
    },
}


@dataclass
class Meter:
    wall_ms: int = 0
    model_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0

    def merge(self, other: "Meter") -> "Meter":
        """Return a new meter whose counters are the sums of both observations."""
        return Meter(
            self.wall_ms + other.wall_ms,
            self.model_calls + other.model_calls,
            self.tokens_in + other.tokens_in,
            self.tokens_out + other.tokens_out,
        )


@dataclass
class Receipt:
    module: str
    stage: str
    feature: str
    ok: bool
    tenant_id: str = "local"
    schema: str = RECEIPT_SCHEMA
    producer_version: str | None = None
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    inputs: dict = field(default_factory=dict)
    outputs: dict = field(default_factory=dict)
    meter: Meter = field(default_factory=Meter)
    attribution: dict | None = None
    ts: str = field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat()
    )

    def write(self, root: Path) -> Path:
        """Write this receipt into the standard layout and return its final path."""
        d = Path(root) / LAYOUT["receipts"]
        d.mkdir(parents=True, exist_ok=True)
        if self.producer_version is None:
            package = MODULES.get(self.module, {}).get("pip", "code-factory")
            self.producer_version = package_version(package)
        p = d / f"{self.module}-{self.feature}-{self.stage}-{self.run_id[:12]}.json"
        payload = asdict(self)
        # Bind every standard receipt to the producing package/build.  The
        # source commit may be null for a dirty checkout; that uncertainty is
        # explicit and must not be upgraded into release provenance.
        try:
            payload["provenance"] = provenance()
        except Exception:
            payload["provenance"] = {
                "schema": "factoryline.provenance.v1",
                "package": "factoryline-code-factory",
                "version": self.producer_version,
                "source_commit": None,
                "build_hash": None,
                "identity_complete": False,
            }
        encoded = json.dumps(payload, indent=2, sort_keys=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=d, delete=False
            ) as stream:
                temporary = Path(stream.name)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            _replace_with_retry(temporary, p)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return p

    @classmethod
    def from_dict(cls, payload: dict) -> "Receipt":
        """Validate and construct a receipt from its serialized dictionary form."""
        _validate_receipt_payload(payload)
        producer_version = _validate_receipt_metadata(payload)
        meter = _meter_from_payload(payload)
        timestamp = _timestamp_from_payload(payload)
        return cls(
            module=payload["module"].strip(),
            stage=payload["stage"].strip(),
            feature=payload["feature"].strip(),
            ok=payload["ok"],
            tenant_id=payload["tenant_id"].strip(),
            schema=payload["schema"],
            producer_version=producer_version,
            run_id=payload["run_id"].strip(),
            inputs=payload["inputs"],
            outputs=payload["outputs"],
            meter=meter,
            attribution=payload.get("attribution"),
            ts=timestamp,
        )


def _validate_receipt_payload(payload: dict) -> None:
    """Validate required receipt fields and their non-empty identity values."""
    if not isinstance(payload, dict):
        raise ValueError("receipt must be an object")
    required = {"module", "stage", "feature", "ok"}
    missing = required - payload.keys()
    if missing:
        raise ValueError(f"receipt missing required fields: {sorted(missing)}")
    _validate_receipt_identity(payload)
    _validate_receipt_result(payload)


def _validate_receipt_identity(payload: dict) -> None:
    """Require non-empty module, stage, and feature identifiers."""
    for field_name in ("module", "stage", "feature"):
        value = payload[field_name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"receipt {field_name} must be a non-empty string")


def _validate_receipt_result(payload: dict) -> None:
    """Require an explicit boolean result and the current receipt schema."""
    # Do not coerce truthy strings such as "false".  Receipts are evidence
    # envelopes, so an ambiguous result must be rejected rather than
    # interpreted as a passing stage.
    if not isinstance(payload["ok"], bool):
        raise ValueError("receipt ok must be a boolean")
    # A receipt is an evidence envelope, not an arbitrary JSON object.
    # Accepting unknown schemas or silently inventing run/timestamp data
    # lets stale or forged files enter a readiness decision.  Migration of
    # old v1 envelopes belongs in ``enterprise_receipts``; the assembly
    # line consumes only the current, explicit protocol.
    if payload.get("schema") != RECEIPT_SCHEMA:
        raise ValueError(f"receipt schema must be {RECEIPT_SCHEMA}")


def _validate_receipt_metadata(payload: dict) -> str | None:
    """Validate bounded metadata and return the normalized producer version."""
    _validate_receipt_ids(payload)
    producer_version = _producer_version(payload)
    _validate_receipt_objects(payload)
    _validate_receipt_attribution(payload)
    return producer_version


def _validate_receipt_ids(payload: dict) -> None:
    """Require non-empty, bounded tenant and run identifiers."""
    for field_name in ("tenant_id", "run_id"):
        value = payload.get(field_name)
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 256:
            raise ValueError(f"receipt {field_name} must be a non-empty bounded string")


def _producer_version(payload: dict) -> str | None:
    """Validate the optional bounded producer version."""
    producer_version = payload.get("producer_version")
    if producer_version is not None and (
        not isinstance(producer_version, str) or len(producer_version.strip()) > 128
    ):
        raise ValueError("receipt producer_version must be a bounded string")
    return producer_version.strip() if isinstance(producer_version, str) else None


def _validate_receipt_objects(payload: dict) -> None:
    """Require receipt inputs and outputs to be JSON objects."""
    for field_name in ("inputs", "outputs"):
        value = payload.get(field_name)
        if not isinstance(value, dict):
            raise ValueError(f"receipt {field_name} must be an object")


def _validate_receipt_attribution(payload: dict) -> None:
    """Validate optional failure attribution with its owning schema."""
    attribution = payload.get("attribution")
    if attribution is not None:
        Attribution.from_dict(attribution)


def _meter_from_payload(payload: dict) -> Meter:
    """Validate serialized usage counters and produce their typed meter."""
    meter = payload.get("meter", {})
    if not isinstance(meter, dict) or set(meter) - {
        "wall_ms",
        "model_calls",
        "tokens_in",
        "tokens_out",
    }:
        raise ValueError("receipt meter must contain only known counters")
    counters: dict[str, int] = {}
    for name in ("wall_ms", "model_calls", "tokens_in", "tokens_out"):
        value = meter.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"receipt meter {name} must be a non-negative integer")
        counters[name] = value
    return Meter(**counters)


def _timestamp_from_payload(payload: dict) -> str:
    """Validate and normalize the receipt's explicit ISO-8601 timestamp."""
    timestamp = payload.get("ts")
    if not isinstance(timestamp, str) or not timestamp.strip() or len(timestamp) > 128:
        raise ValueError("receipt ts must be a bounded ISO-8601 string")
    try:
        _dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("receipt ts must be a valid ISO-8601 timestamp") from exc
    return timestamp.strip()


def ensure_layout(root: Path) -> None:
    """Create every standard Code Factory evidence directory below the given root."""
    root = Path(root)
    for sub in LAYOUT.values():
        (root / sub).mkdir(parents=True, exist_ok=True)


def sha_of(path: Path) -> str:
    """Return a short SHA-256 digest for an existing file, or empty text if absent."""
    return (
        hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]
        if Path(path).exists()
        else ""
    )


def print_layout_created(root: Path) -> None:
    """Report the created layout and the next first-run step for the five-brick chain."""
    print(f"factory layout created under {Path(root).resolve()}")
    for sub_name in LAYOUT.values():
        print(f"  {sub_name}/")
    print("next: factory doctor                      (which bricks are installed)")
    print("      factory assemble <feature> --dry-run (which brick runs each stage)")


# Read-only stage contracts shared by the executor and the independent verifier.
MAX_RECEIPT_BYTES = 1_048_576
MAX_RECEIPT_FILES = 1_000


@dataclass(frozen=True)
class _AssemblyStage:
    module: str
    cli: str
    args: list[str]
    name: str
    stage_id: str
    required: bool
    present: bool
    release_policy_path: Path | None = None
    release_policy_digest: str | None = None


def _forge_receipt_lines(root: Path, feature: str) -> list[str] | None:
    """Read a bounded Forge receipt log strictly beneath the requested root."""
    try:
        root_path = Path(root).resolve()
        receipt_path = (root_path / ".forge" / feature / "receipts.jsonl").resolve()
        receipt_path.relative_to(root_path)
    except (OSError, ValueError):
        return None
    try:
        if receipt_path.stat().st_size > 1_048_576:
            return None
        return receipt_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None


def _latest_forge_ship(
    lines: list[str], *, phase: str = "ship"
) -> tuple[dict, str] | None:
    """Find the last named phase, refusing the whole log if malformed."""
    latest: tuple[dict, str] | None = None
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            return None
        if isinstance(value, dict) and value.get("phase") == phase:
            latest = (value, line)
    return latest


def _validated_forge_acceptance(root, feature, envelope, intent_hash) -> bool:
    if not isinstance(envelope, dict) or envelope.get("sealed_hash") != intent_hash:
        return False
    try:
        from specline.acceptance import validate_acceptance_envelope

        result = validate_acceptance_envelope(root, feature, envelope)
        return result["state"] == "PASS" and result["sealed_hash"] == intent_hash
    except (
        ImportError,
        SystemExit,
        ValueError,
        OSError,
        KeyError,
        TypeError,
        RuntimeError,
    ):
        return False


def _ssat_contract(root: Path, feature: str) -> Path:
    """Resolve the supported SSAT locations without adopting a near match."""
    for path in (
        root / "specs" / f"{feature}.ssat.yaml",
        root / "specs" / "ssat" / f"{feature}.ssat.yaml",
        root / f"{feature}.ssat.yaml",
        root / f"{feature}.adoption.ssat.yaml",
    ):
        if path.is_file():
            return path
    return root / "specs" / f"{feature}.ssat.yaml"


_DECISION_ROW = re.compile(r"^\|\s*\d+\s*\|[^|\n]+\|[^|\n]+\|\s*$", re.M)


def decision_source(root: Path, feature: str) -> str | None:
    """Where the feature's decision logic lives: a legacy HSF spec, or a SpecLine decision table, or nowhere."""
    if (root / "specs" / f"{feature}.yaml").is_file():
        return "hsf_spec"
    try:
        text = (root / "specs" / f"{feature}.md").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    section = (
        text.split("## Decision logic", 1)[1] if "## Decision logic" in text else ""
    )
    return (
        "decision_table" if _DECISION_ROW.search(section.split("\n## ", 1)[0]) else None
    )


# How many leading ForgeLine assembly stages a Forge state already proves. verify-tests, smoke and ship
# are idempotent in ForgeLine and always run; only the non-repeatable stages are skipped.
_FORGE_SKIPPABLE = ("architect", "review", "arch-gate")
_FORGE_STATE_PROVES = {
    "scaffolded": 1,
    "filled": 1,
    "reviewed": 2,
    "arch_gated": 3,
    "tests_verified": 3,
    "smoked": 3,
    "shipped": 3,
}
_FORGE_FAILED_GATE_PROVES = {"fill": 1, "review": 1, "arch_gate": 2}


def _forge_stages_proven(root: Path, feature: str) -> tuple[str | None, int]:
    """Forge state and the count of skippable stages it proves (a blocked run proves those before its failure)."""
    try:
        run = json.loads(
            (root / ".forge" / feature / "state.json").read_text(encoding="utf-8")
        )
        state = run.get("state")
        if state == "blocked":
            gate = (run.get("history") or [{}])[-1].get("failed_gate")
            return state, _FORGE_FAILED_GATE_PROVES.get(gate, 3 if gate else 0)
        return state, _FORGE_STATE_PROVES.get(state, 0)
    except (OSError, ValueError, AttributeError, TypeError):
        return None, 0


def _prior_passing_receipt(
    root: Path, feature: str, module: str, stage: str
) -> str | None:
    """The newest passing FactoryLine receipt for one stage, as a workspace-relative path."""
    directory = root / LAYOUT["receipts"]
    newest: tuple[str, str] | None = None
    for path in directory.glob(f"{module}-{feature}-{stage}-*.json"):
        try:
            receipt = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (
            receipt.get("ok") is True
            and receipt.get("stage") == stage
            and receipt.get("feature") == feature
        ):
            key = (str(receipt.get("ts", "")), path.relative_to(root).as_posix())
            newest = max(newest or key, key)
    return newest[1] if newest else None


def forge_stage_skippable(
    root: Path, feature: str, stage: _AssemblyStage
) -> tuple[bool, str | None, str | None]:
    """Whether the Forge run is already past this stage: (skip, forge state, prior passing receipt).

    A release-contract-required stage is skippable only when a prior passing receipt for it exists. Skipped
    stages are left out of the run's declared sequence, so whole-run evidence still needs a complete run."""
    if stage.module != "forgeline" or stage.name not in _FORGE_SKIPPABLE:
        return False, None, None
    state, proven = _forge_stages_proven(root, feature)
    if _FORGE_SKIPPABLE.index(stage.name) >= proven:
        return False, state, None
    prior = _prior_passing_receipt(root, feature, stage.module, stage.name)
    return not (stage.required and prior is None), state, prior


def _assembly_source_path(root: Path, value: str | Path) -> tuple[Path, str]:
    path = root / Path(value)
    resolved = path.resolve(strict=True)
    relative = resolved.relative_to(root).as_posix()
    if resolved != path or not path.is_file() or path.is_symlink():
        raise ValueError(f"assembly input is not a regular file: {relative}")
    return path, relative


def _source_binding(root: Path, value: str | Path) -> dict[str, str]:
    """Hash one contained assembly input using the filesystem bytes."""

    path, relative = _assembly_source_path(root, value)
    return {"path": relative, "sha256": file_sha256(path)}


def _decision_inputs(root, feature, exported):
    from .studio_evidence import _workflow_id

    handoff = decision_source(root, feature) == "decision_table"
    if handoff and not exported:
        raise ValueError("HSF handoff did not provide the decision path")
    decision = exported["decision"] if handoff else f"specs/{feature}.yaml"
    path, relative = _assembly_source_path(root, decision)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if handoff and relative != f"handoff/{feature}_decisions-{digest[:16]}.yaml":
        raise ValueError(
            "HSF handoff does not match the feature and the exported bytes"
        )
    workflow = _workflow_id(raw.decode("utf-8"))
    if not workflow:
        raise ValueError("HSF decision spec requires a workflow ID")
    bindings = {
        "decision": {"path": relative, "sha256": digest},
        "goldens": _source_binding(root, f"goldens/{workflow}/cases.jsonl"),
    }
    if handoff:
        bindings["spec"] = _source_binding(root, f"specs/{feature}.md")
    return bindings


def _stage_source_inputs(root, feature, stage_id, exported=None):
    """Record files consumed by gates that must survive recheck and continuation."""
    paths = {}
    if stage_id.startswith("prestige:"):
        paths = {
            "ui": f"smoke/{feature}.ui",
            "intake": f".factory/prestige-intake/{feature}.json",
        }
        if stage_id == "prestige:score" and (root / "DESIGN.md").exists():
            paths["tokens"] = "DESIGN.md"
    elif stage_id == "hsf:compile":
        return _decision_inputs(root, feature, exported)
    elif stage_id == "hsf:harness-check":
        paths = {"harness": "harness/harness.yaml"}
    elif stage_id == "forgeline:architect":
        paths = {"ssat": _ssat_contract(root, feature)}
    elif stage_id in {
        "specline:strict",
        "specline:verify-validators",
        "specline:gate-spec",
        "specline:tasks",
        "specline:gate-plan",
    }:
        paths = {"spec": f"specs/{feature}.md"}
        if stage_id in {"specline:tasks", "specline:gate-plan"}:
            paths["plan"] = f"plans/{feature}.md"
    return {key: _source_binding(root, path) for key, path in paths.items()}


def _read_rollup_receipt(path: Path, feature: str) -> tuple[Receipt, bytes, int]:
    before = path.stat()
    if before.st_size > MAX_RECEIPT_BYTES:
        raise ValueError(f"receipt exceeds {MAX_RECEIPT_BYTES} bytes")
    raw = path.read_bytes()
    payload = json.loads(raw.decode("utf-8-sig"))
    after = path.stat()
    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise ValueError("receipt changed while being read")
    receipt = Receipt.from_dict(payload)
    if receipt.feature != feature:
        raise _ForeignFeatureReceipt("receipt feature does not match requested feature")
    return receipt, raw, after.st_mtime_ns


class _ForeignFeatureReceipt(ValueError):
    """A well-formed receipt whose file name matched another feature's glob."""


def feature_receipt_paths(receipt_dir: Path, feature: str) -> list[Path]:
    """Return candidate receipt files for a feature with glob metacharacters escaped."""
    return sorted(
        Path(receipt_dir).glob(f"*-{glob_escape(feature)}-*.json"),
        key=lambda item: item.name,
    )


def rollup_receipts(root: Path, feature: str) -> dict:
    """Load exact-feature receipts with deterministic supersession.

    A malformed or concurrently rewritten receipt is retained as invalid input
    to the decision instead of silently disappearing.  ``ts`` is producer data,
    so filesystem nanoseconds and a stable path tiebreaker define local
    supersession; neither establishes producer authenticity.
    """
    receipt_dir = Path(root) / "receipts"
    latest: dict[tuple[str, str], tuple[tuple[int, str], dict]] = {}
    invalid: list[dict[str, str]] = []
    paths = feature_receipt_paths(receipt_dir, feature)
    truncated = len(paths) > MAX_RECEIPT_FILES
    if truncated:
        # We may still show a bounded diagnostic, but a readiness decision must
        # remain blocked because the complete evidence set was not observed.
        invalid.append(
            {
                "path": "receipts/",
                "reason": f"receipt scan exceeded {MAX_RECEIPT_FILES} files",
            }
        )
        paths = paths[-MAX_RECEIPT_FILES:]
    for path in paths:
        try:
            receipt, raw, mtime_ns = _read_rollup_receipt(path, feature)
        except _ForeignFeatureReceipt:
            continue
        except (ValueError, TypeError, OSError) as exc:
            invalid.append({"path": path.name, "reason": str(exc)[:240]})
            continue
        # Receipt producers historically used both ``verify_tests`` and
        # ``verify-tests``.  Treat them as one gate before supersession so a
        # stale spelling cannot hide the current result.
        stage = receipt.stage.replace("_", "-")
        key = (receipt.module, stage)
        rank = (mtime_ns, path.name)
        row = {
            "module": receipt.module,
            "stage": stage,
            "status": "ok" if receipt.ok else "failed",
            "attribution": receipt.attribution,
            "inputs": receipt.inputs,
            "outputs": receipt.outputs,
            "receipt_path": path.name,
            "receipt_mtime_ns": mtime_ns,
            "run_id": receipt.run_id,
            "producer_version": receipt.producer_version,
            "receipt_sha256": hashlib.sha256(raw).hexdigest(),
        }
        if key not in latest or rank > latest[key][0]:
            latest[key] = (rank, row)
    stages = [
        item[1]
        for item in sorted(
            latest.values(),
            key=lambda item: (item[1]["receipt_mtime_ns"], item[1]["receipt_path"]),
        )
    ]
    historical = []
    current = []
    for row in stages:
        destination = (
            historical
            if (row["module"], row["stage"]) == ("hsf", "harness-heal")
            else current
        )
        destination.append(row)
    return rollup_attributions(current) | {
        "historical_stages": historical,
        "receipt_snapshot": {
            "schema": "factory.receipt-snapshot.v1",
            "feature": feature,
            "valid_count": len(stages),
            "invalid_count": len(invalid),
            "invalid": invalid,
            "truncated": truncated,
            "claim_boundary": "Local stable-read snapshot only; receipt hashes and timestamps do not authenticate a producer or external execution.",
        },
    }


_SPEC_STAGES = (
    ("specline", "strict", "spec contract changed"),
    ("specline", "verify-validators", "spec validator coverage changed"),
    ("specline", "gate-spec", "sealed spec evidence changed"),
    ("specline", "tasks", "task breakdown must match the changed spec"),
    ("specline", "gate-plan", "sealed plan evidence changed"),
)
_ARCHITECTURE_STAGES = (
    ("forgeline", "architect", "architecture may need regeneration"),
    ("forgeline", "review", "architecture review may be stale"),
    ("forgeline", "arch-gate", "architecture gate may be stale"),
    ("forgeline", "verify-tests", "test instrument must match new spec"),
    ("forgeline", "smoke", "runtime evidence may be stale"),
)
_SSAT_STAGES = (
    ("forgeline", "architect", "SSAT scaffold changed"),
    ("forgeline", "review", "SSAT review may be stale"),
    ("forgeline", "arch-gate", "SSAT gate may be stale"),
    ("forgeline", "verify-tests", "stub identity and hollow-test proof changed"),
    ("forgeline", "smoke", "runtime evidence may be stale"),
)
# (prefix, suffix, stages); the first match wins and "" matches any path.
_PATH_STAGE_RULES = (
    (
        "smoke/",
        ".ui",
        (
            ("prestige", "score", "design surface changed"),
            ("prestige", "states", "design states changed"),
        ),
    ),
    (
        "smoke/",
        "",
        (
            ("forgeline", "verify-tests", "smoke instrument changed"),
            ("forgeline", "smoke", "runtime smoke evidence changed"),
        ),
    ),
    (
        "slices/",
        "",
        (
            ("forgeline", "smoke", "implementation behavior changed"),
            ("forgeline", "ship", "shipping receipt must reflect new implementation"),
        ),
    ),
    (
        ("registry/", "registry_store/"),
        "",
        (("hsf", "compile", "compiled artifact changed"),),
    ),
    (
        "",
        (".md", ".rst", ".txt"),
        (("factoryline", "evidence", "public evidence/docs changed"),),
    ),
)
_HARNESS_FILES = frozenset({"harness/harness.yaml", "harness/protected.lock.json"})
_UNKNOWN_CHANGE_STAGES = (
    ("specline", "strict", "unknown change; safest minimal entry is input contract"),
    ("specline", "verify-validators", "unknown change may affect validator coverage"),
    ("forgeline", "smoke", "unknown change may affect behavior"),
)


def invalidated_stages(path: str) -> tuple[tuple[str, str, str], ...]:
    """Map a normalized repository path to ordered proof obligations and reasons."""
    if path.startswith(("specs/", "plans/", "handoff/")):
        decision_spec = path.startswith("specs/") and path.endswith((".yaml", ".yml"))
        hsf = (("hsf", "compile", "decision spec changed"),)
        if decision_spec and not path.endswith(".ssat.yaml"):
            return _SPEC_STAGES + hsf + _ARCHITECTURE_STAGES
        return _SPEC_STAGES + _ARCHITECTURE_STAGES
    if "ssat" in path:
        return _SSAT_STAGES
    if path in _HARNESS_FILES:
        return (("hsf", "harness-check", "harness policy or protection changed"),)
    for prefix, suffix, stages in _PATH_STAGE_RULES:
        if path.startswith(prefix) and path.endswith(suffix):
            return stages
    return _UNKNOWN_CHANGE_STAGES


AUTOMATION_PRINCIPAL = "factoryline:automation"


def manual_gate_phase(module: str, args: list[str]) -> str | None:
    """SpecLine's gate command is a signoff, never an automated check."""
    return (
        args[1]
        if module == "specline" and len(args) > 1 and args[0] == "gate"
        else None
    )


def _spec_signer(text, feature, spec_hash, fields):
    pattern = re.compile(
        rf"^- \[.*?\] GATE spec {re.escape(feature)} approver=(.+?) strict=True sha={spec_hash[:16]}$"
    )
    for line in reversed(text.splitlines()):
        if match := pattern.fullmatch(line):
            fields["approval_record_sha256"] = hashlib.sha256(line.encode()).hexdigest()
            return match[1]
    return None


def verify_manual_gate(root: Path, feature: str, phase: str) -> dict | None:
    """Read existing native approval evidence without reissuing the signoff."""

    def bounded(path):
        path, _ = _assembly_source_path(root, path)
        if path.stat().st_size > MAX_RECEIPT_BYTES:
            raise ValueError("approval input exceeds bounds")
        return path

    if phase not in ("spec", "plan"):
        return None
    try:
        from specline.gates import require_plan_approval, receipt_path
        from specline.paths import read_text

        spec = bounded(f"specs/{feature}.md")
        spec_hash = hashlib.sha256(spec.read_bytes()).hexdigest()
        fields = {"spec_sha256": spec_hash}
        if phase == "spec":
            progress = bounded("context/PROGRESS.md")
            signer = _spec_signer(read_text(progress), feature, spec_hash, fields)
        else:
            bounded(f"plans/{feature}.md")
            bounded(receipt_path(root, feature))
            approval = require_plan_approval(root, feature)
            if (
                approval.get("strict") is not True
                or approval.get("spec_sha256") != spec_hash
            ):
                return None
            signer = approval.get("approver")
            fields.update(
                plan_sha256=approval["plan_sha256"], approval_seal=approval["seal"]
            )
        if (
            not isinstance(signer, str)
            or not signer.strip()
            or signer.strip().casefold() == AUTOMATION_PRINCIPAL
        ):
            return None
        return {
            **fields,
            "verification_principal": AUTOMATION_PRINCIPAL,
            "historical_approver": signer,
            "current_approver": None,
        }
    except (OSError, ValueError, KeyError, TypeError, ImportError, SystemExit):
        return None
