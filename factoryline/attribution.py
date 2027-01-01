"""Deterministic, build-time failure attribution shared by factory modules."""

from __future__ import annotations


import json
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Iterable

from .protocol import assembly_stage_order


class FailureClass(str, Enum):
    AMBIGUOUS_REQUIREMENT = "ambiguous_requirement"
    UNTYPED_INPUT = "untyped_input"
    SCOPE_ESCAPE = "scope_escape"
    INVENTED_PARAM = "invented_param"
    SIGNATURE_DRIFT = "signature_drift"
    STUB_UNFILLED = "stub_unfilled"
    COMPLEXITY_EXCEEDED = "complexity_exceeded"
    INCONSISTENT_LOGIC = "inconsistent_logic"
    RUNTIME_CRASH = "runtime_crash"
    RUNTIME_TIMEOUT = "runtime_timeout"
    WRONG_OUTPUT = "wrong_output"
    HOLLOW_TEST = "hollow_test"
    HOLLOW_MANIFEST = "hollow_manifest"
    HOLLOW_VALIDATOR = "hollow_validator"
    HOLLOW_COVERAGE = "hollow_coverage"
    ORACLE_WEAKENING = "oracle_weakening"
    ACCURACY_REGRESSION = "accuracy_regression"
    NONDETERMINISM = "nondeterminism"
    SECURITY_FINDING = "security_finding"


@dataclass(frozen=True)
class UnitResult:
    unit: str
    stage: str
    passed: bool
    evidence: str
    failure_class: FailureClass | None = None

    def __post_init__(self) -> None:
        if not all(
            isinstance(value, str) and value.strip()
            for value in (self.unit, self.stage)
        ):
            raise ValueError("unit and stage are required")
        if type(self.passed) is not bool:
            raise ValueError("passed must be a boolean")
        if not isinstance(self.evidence, str):
            raise ValueError("evidence must be a string")
        if self.failure_class is not None and not isinstance(
            self.failure_class, FailureClass
        ):
            raise ValueError("failure_class must be a recognized FailureClass")
        if not self.passed and self.failure_class is None:
            raise ValueError("failed units require a failure_class")
        if not self.passed and not self.evidence.strip():
            raise ValueError("failed units require concrete evidence")
        if self.passed and self.failure_class is not None:
            raise ValueError("passed units cannot carry a failure_class")


@dataclass
class Attribution:
    stage: str
    n_checked: int
    n_passed: int
    units: list[UnitResult]

    def __post_init__(self) -> None:
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise ValueError("stage is required")
        if type(self.n_checked) is not int or type(self.n_passed) is not int:
            raise ValueError("attribution counts must be integers")
        if not isinstance(self.units, list) or not all(
            isinstance(unit, UnitResult) for unit in self.units
        ):
            raise ValueError("units must be a list of UnitResult objects")
        if self.n_checked != len(self.units):
            raise ValueError("n_checked must equal the number of units")
        actual_passed = sum(unit.passed for unit in self.units)
        if self.n_passed != actual_passed:
            raise ValueError("n_passed must equal the number of passing units")

    @property
    def rate(self) -> float:
        """Return the passing-unit ratio, using zero for empty attribution."""
        return self.n_passed / self.n_checked if self.n_checked else 0.0

    @property
    def failures(self) -> list[UnitResult]:
        """Return failed units while preserving their original order."""
        return [unit for unit in self.units if not unit.passed]

    def dominant_failure_class(self) -> FailureClass | None:
        """Return the most frequent failure class with deterministic ties."""
        counts = {failure_class: 0 for failure_class in FailureClass}
        for unit in self.failures:
            counts[unit.failure_class] += 1
        maximum = max(counts.values(), default=0)
        if maximum == 0:
            return None
        return next(kind for kind in FailureClass if counts[kind] == maximum)

    def to_dict(self) -> dict:
        """Serialize units with derived rate and dominant failure class."""
        payload = asdict(self)
        payload["rate"] = self.rate
        dominant = self.dominant_failure_class()
        payload["dominant_failure_class"] = dominant.value if dominant else None
        return payload

    @classmethod
    def from_dict(cls, payload: dict) -> "Attribution":
        """Reconstruct validated attribution data from a dictionary payload."""
        if not isinstance(payload, dict) or "stage" not in payload:
            raise ValueError("attribution requires an object with a stage")
        raw_units = payload.get("units", [])
        if not isinstance(raw_units, list) or not all(
            isinstance(item, dict) and {"unit", "passed"} <= item.keys()
            for item in raw_units
        ):
            raise ValueError("attribution units require a list of unit objects")
        units = [
            UnitResult(
                unit=item["unit"],
                stage=item.get("stage", payload["stage"]),
                passed=item["passed"],
                evidence=item.get("evidence", ""),
                failure_class=(
                    FailureClass(item["failure_class"])
                    if item.get("failure_class") is not None
                    else None
                ),
            )
            for item in raw_units
        ]
        return cls(
            stage=payload["stage"],
            n_checked=payload.get("n_checked", len(units)),
            n_passed=payload.get("n_passed", sum(unit.passed for unit in units)),
            units=units,
        )


def attribution(stage: str, units: Iterable[UnitResult]) -> Attribution:
    """Materialize unit results and compute checked and passing counts."""
    materialized = list(units)
    return Attribution(
        stage,
        len(materialized),
        sum(unit.passed for unit in materialized),
        materialized,
    )


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _covered_requirement_ids(root: Path) -> set[str]:
    covered: set[str] = set()
    smoke_dir = Path(root) / "smoke"
    if not smoke_dir.exists():
        return covered
    for manifest in smoke_dir.glob("*.json"):
        payload = _load_json(manifest)
        for check in payload.get("checks", []):
            if check.get("must_fail_on_stub", True):
                covered.update(str(item) for item in check.get("covers", []))
    return covered


def requirement_coverage(root: Path) -> dict:
    """Return fail-closed coverage for requirement-to-test mapping."""
    root = Path(root)
    manifest = root / "coverage" / "requirements.json"
    if not manifest.exists():
        if not (root / "app_blueprint.json").is_file():
            return {
                "ok": True,
                "applicable": False,
                "status": "not_applicable",
                "manifest": str(manifest),
                "covered": [],
                "uncovered": [],
                "attribution": {
                    "stage": "coverage",
                    "n_checked": 0,
                    "n_passed": 0,
                    "rate": None,
                    "units": [],
                },
            }
        unit = UnitResult(
            "coverage:manifest",
            "coverage",
            False,
            "missing coverage/requirements.json",
            FailureClass.HOLLOW_COVERAGE,
        )
        attr = Attribution("coverage", 1, 0, [unit])
        return {
            "ok": False,
            "applicable": True,
            "status": "incomplete",
            "manifest": str(manifest),
            "covered": [],
            "uncovered": ["coverage:manifest"],
            "attribution": attr.to_dict(),
        }

    payload = _load_json(manifest)
    covered_ids = _covered_requirement_ids(root)
    units: list[UnitResult] = []
    uncovered: list[str] = []
    for req in payload.get("requirements", []):
        req_id = str(req["id"])
        passed = req_id in covered_ids
        if not passed:
            uncovered.append(req_id)
        units.append(
            UnitResult(
                unit=f"coverage:{req_id}",
                stage="coverage",
                passed=passed,
                evidence=(
                    "covered by a non-hollow smoke check"
                    if passed
                    else "no non-hollow smoke check declares this requirement in covers[]"
                ),
                failure_class=None if passed else FailureClass.HOLLOW_COVERAGE,
            )
        )

    attr = Attribution(
        "coverage", len(units), sum(unit.passed for unit in units), units
    )
    return {
        "ok": attr.n_checked > 0 and attr.rate == 1.0,
        "applicable": True,
        "status": "complete"
        if attr.n_checked > 0 and attr.rate == 1.0
        else "incomplete",
        "manifest": str(manifest),
        "covered": sorted(covered_ids),
        "uncovered": uncovered,
        "attribution": attr.to_dict(),
    }


def rollup_attributions(stages: list[dict]) -> dict:
    """Aggregate module attribution with canonical pipeline failure priority.

    Older receipts without attribution remain visible but do not crash the line.
    The recommendation is always the earliest failing stage, never the worst rate.
    """
    rows = []
    for stage in stages:
        raw = stage.get("attribution")
        if raw is None:
            rows.append(
                {
                    **stage,
                    "order": assembly_stage_order(stage["module"], stage["stage"])[0],
                    "rate": None,
                    "dominant_failure_class": None,
                }
            )
            continue
        attr = Attribution.from_dict(raw)
        dominant = attr.dominant_failure_class()
        rows.append(
            {
                **stage,
                "order": assembly_stage_order(stage["module"], stage["stage"])[0],
                "rate": attr.rate,
                "n_checked": attr.n_checked,
                "n_passed": attr.n_passed,
                "dominant_failure_class": dominant.value if dominant else None,
            }
        )
    failures = [
        row
        for row in rows
        if row.get("status") == "failed"
        or (row["rate"] is not None and row["rate"] < 1.0)
    ]
    first = min(
        failures,
        key=lambda row: assembly_stage_order(row["module"], row["stage"]),
        default=None,
    )
    return {
        "stages": rows,
        "earliest_failing_stage": (
            f"{first['module']}:{first['stage']}" if first else None
        ),
        "recommended_edit_class": (
            "structural"
            if first and first["dominant_failure_class"]
            else "inspect_stage_output"
            if first
            else None
        ),
    }


@dataclass(frozen=True)
class Edit:
    edit_class: str
    target_stage: str
    failure_class: FailureClass
    description: str


def select_edit(target_stage: str, failure_class: FailureClass) -> Edit:
    """Select the smallest permitted corrective edit for a classified stage failure."""
    structural = {
        FailureClass.AMBIGUOUS_REQUIREMENT,
        FailureClass.SCOPE_ESCAPE,
        FailureClass.SIGNATURE_DRIFT,
        FailureClass.STUB_UNFILLED,
        FailureClass.INCONSISTENT_LOGIC,
        FailureClass.HOLLOW_TEST,
        FailureClass.HOLLOW_MANIFEST,
        FailureClass.HOLLOW_VALIDATOR,
    }
    configuration = {
        FailureClass.RUNTIME_CRASH,
        FailureClass.RUNTIME_TIMEOUT,
        FailureClass.SECURITY_FINDING,
    }
    edit_class = (
        "structural"
        if failure_class in structural
        else "configuration"
        if failure_class in configuration
        else "parametric"
    )
    return Edit(
        edit_class, target_stage, failure_class, "localized deterministic correction"
    )


def pareto_win(
    current: dict[str, float], previous: dict[str, float], target: str
) -> bool:
    """Return whether the target improved without regressing any guarded metric."""
    return current.get(target, 0.0) > previous.get(target, 0.0) and all(
        current.get(stage, 0.0) >= rate for stage, rate in previous.items()
    )


class RejectionLedger:
    def __init__(self, root: Path):
        self.path = Path(root) / ".factory" / "rejection_ledger.jsonl"

    def log(self, edit: Edit, before: dict, after: dict):
        """Append one refinement decision and its before/after evidence to the ledger."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "edit": {**asdict(edit), "failure_class": edit.failure_class.value},
            "before_rates": before,
            "after_rates": after,
        }
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, sort_keys=True) + "\n")


def refine(evaluate, propose, apply, revert, root: Path, max_iters: int = 6) -> dict:
    """Run a bounded loop, reverting edits that are not Pareto improvements."""
    previous = evaluate()
    no_win_streak = 0
    ledger = RejectionLedger(root)
    for iteration in range(max_iters):
        if previous and all(rate == 1.0 for rate in previous.values()):
            return {"converged": True, "iters": iteration}
        target, failure_class = propose(previous)
        edit = select_edit(target, failure_class)
        snapshot = apply(edit)
        current = evaluate()
        if pareto_win(current, previous, target):
            previous = current
            no_win_streak = 0
            continue
        revert(snapshot)
        ledger.log(edit, previous, current)
        no_win_streak += 1
        if no_win_streak >= 2:
            return {"converged": False, "reason": "plateau", "iters": iteration + 1}
    return {"converged": False, "reason": "budget", "iters": max_iters}


BUILD_TIME_ONLY = {"attribution", "refine", "rejection_ledger", "edit_selection"}


def assert_no_attribution_in_artifact(artifact_path: Path) -> None:
    """Reject generated artifacts that leak build-time learning symbols."""
    source = Path(artifact_path).read_text(encoding="utf-8")
    leaked = sorted(symbol for symbol in BUILD_TIME_ONLY if symbol in source)
    if leaked:
        raise ValueError(
            f"build-time symbols leaked into artifact: {', '.join(leaked)}"
        )


def assert_build_metadata_locations(root: Path) -> None:
    """Reject build-only metadata files found beneath the runtime registry."""
    registry = Path(root) / "registry"
    if not registry.exists():
        return
    offenders = [
        path
        for path in registry.rglob("*")
        if path.is_file() and any(token in path.name for token in BUILD_TIME_ONLY)
    ]
    if offenders:
        raise ValueError(f"build metadata found in registry: {offenders}")
