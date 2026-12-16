"""Deterministic assurance-plane primitives.

The module is deliberately standard-library only. It provides the contracts
that a hosted runner, container sandbox, SBOM provider, or private challenge
service can implement later without changing the evidence shape.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import hashlib
import re
from . import CodedMessageError, canonical_or_bytes_sha as _sha
import json
import os
import subprocess
import tempfile
from typing import Any, Callable, Iterable

from .control_plane import canonical_json, sha256
from . import CodedRuntimeError


ASSURANCE_SCHEMA = "factory.assurance.v1"
GRAPH_SCHEMA = "factory.evidence.graph.v1"
DAG_SCHEMA = "factory.risk.dag.v1"
RUNNER_SCHEMA = "factory.runner.result.v1"
SBOM_SCHEMA = "factory.sbom.cyclonedx.v1"
VEX_SCHEMA = "factory.vex.v1"
CHALLENGE_SCHEMA = "factory.private.challenge-set.v1"


class AssuranceError(CodedRuntimeError):
    pass


def _required(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AssuranceError("E_REQUIRED", f"{name} is required")
    return value.strip()


def _graph_record(record: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    """Validate and normalize one tenant-bound evidence record."""
    if not isinstance(record, dict):
        raise AssuranceError("E_GRAPH_RECORD", "graph records must be JSON objects")
    evidence_id = _required(record.get("evidence_id"), "evidence_id")
    record_tenant = _required(record.get("tenant_id"), "tenant_id")
    if record_tenant != tenant_id:
        raise AssuranceError("E_TENANT_BOUNDARY", "evidence graph cannot mix tenants")
    parents = record.get("parent_ids", record.get("parents", []))
    if not isinstance(parents, list) or not all(
        isinstance(parent, str) and parent.strip() for parent in parents
    ):
        raise AssuranceError(
            "E_GRAPH_PARENTS", f"parents for {evidence_id} must be a list of ids"
        )
    return {
        "evidence_id": evidence_id,
        "tenant_id": tenant_id,
        "stage": str(record.get("stage", "unknown")),
        "verdict": str(record.get("verdict", "UNKNOWN")),
        "parent_ids": sorted(set(parents)),
        "subject_digest": record.get("subject_digest"),
    }


def build_evidence_graph(
    records: Iterable[dict[str, Any]], *, tenant_id: str
) -> dict[str, Any]:
    """Build and verify a tenant-scoped DAG from receipt-like records."""
    tenant_id = _required(tenant_id, "tenant_id")
    nodes: dict[str, dict[str, Any]] = {}
    for record in records:
        node = _graph_record(record, tenant_id)
        evidence_id = node["evidence_id"]
        if evidence_id in nodes:
            raise AssuranceError(
                "E_GRAPH_DUPLICATE", f"duplicate evidence id: {evidence_id}"
            )
        nodes[evidence_id] = node
    for node in nodes.values():
        missing = [parent for parent in node["parent_ids"] if parent not in nodes]
        if missing:
            raise AssuranceError(
                "E_GRAPH_MISSING_PARENT",
                f"{node['evidence_id']} references missing parent(s): {missing}",
            )

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node_id: str) -> None:
        if node_id in visiting:
            raise AssuranceError(
                "E_GRAPH_CYCLE", f"evidence graph cycle includes {node_id}"
            )
        if node_id in visited:
            return
        visiting.add(node_id)
        for parent in nodes[node_id]["parent_ids"]:
            visit(parent)
        visiting.remove(node_id)
        visited.add(node_id)

    for node_id in sorted(nodes):
        visit(node_id)
    child_ids = {parent for node in nodes.values() for parent in node["parent_ids"]}
    payload = {
        "schema": GRAPH_SCHEMA,
        "tenant_id": tenant_id,
        "nodes": [nodes[node_id] for node_id in sorted(nodes)],
        "roots": sorted(
            node_id for node_id in nodes if not nodes[node_id]["parent_ids"]
        ),
        "heads": sorted(node_id for node_id in nodes if node_id not in child_ids),
    }
    payload["graph_sha256"] = sha256(canonical_json(payload))
    return payload


@dataclass(frozen=True)
class GateNode:
    name: str
    risk: int
    depends_on: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()


class RiskDAG:
    def __init__(self, nodes: Iterable[GateNode]):
        self.nodes = {node.name: node for node in nodes}
        if not self.nodes:
            raise AssuranceError("E_DAG_EMPTY", "risk DAG needs at least one gate")
        for node in self.nodes.values():
            if node.risk < 1 or node.risk > 5:
                raise AssuranceError(
                    "E_DAG_RISK", f"gate {node.name} risk must be between 1 and 5"
                )
            missing = [dep for dep in node.depends_on if dep not in self.nodes]
            if missing:
                raise AssuranceError(
                    "E_DAG_DEPENDENCY",
                    f"gate {node.name} references missing dependency {missing}",
                )
        self._topological()

    def _topological(self) -> list[str]:
        state: dict[str, int] = {}
        ordered: list[str] = []

        def visit(name: str) -> None:
            if state.get(name) == 1:
                raise AssuranceError("E_DAG_CYCLE", f"risk DAG cycle includes {name}")
            if state.get(name) == 2:
                return
            state[name] = 1
            for dependency in sorted(self.nodes[name].depends_on):
                visit(dependency)
            state[name] = 2
            ordered.append(name)

        for name in sorted(self.nodes):
            visit(name)
        return ordered

    def plan(
        self, changed_paths: Iterable[str], *, minimum_risk: int = 1
    ) -> dict[str, Any]:
        """Select changed gates plus transitive dependencies in stable order."""
        changed = tuple(
            sorted(
                {
                    str(path).replace("\\", "/")
                    for path in changed_paths
                    if str(path).strip()
                }
            )
        )
        selected: set[str] = {
            node.name
            for node in self.nodes.values()
            if node.risk >= minimum_risk
            and (
                not node.paths
                or any(
                    changed_path == path
                    or changed_path.startswith(path.rstrip("/") + "/")
                    for changed_path in changed
                    for path in node.paths
                )
            )
        }

        # Every selected gate brings its dependencies, preserving correctness
        # when a low-risk leaf depends on a higher-risk contract gate.
        def include_dependencies(name: str) -> None:
            for dependency in self.nodes[name].depends_on:
                if dependency not in selected:
                    selected.add(dependency)
                include_dependencies(dependency)

        for name in tuple(sorted(selected)):
            include_dependencies(name)
        ordered = [name for name in self._topological() if name in selected]
        return {
            "schema": DAG_SCHEMA,
            "changed_paths": list(changed),
            "minimum_risk": minimum_risk,
            "selected": ordered,
            "gates": [
                {"name": name, "risk": self.nodes[name].risk} for name in ordered
            ],
        }


def _runner_work_path(command: list[str], root: Path, cwd: str) -> Path:
    """Validate argv and resolve a working directory beneath the caller's root."""
    if not command or not all(isinstance(item, str) and item for item in command):
        raise AssuranceError(
            "E_RUNNER_COMMAND", "command must be a non-empty argv list"
        )
    root_path = Path(root).resolve()
    work_path = (root_path / cwd).resolve()
    try:
        work_path.relative_to(root_path)
    except ValueError as exc:
        raise AssuranceError(
            "E_RUNNER_CWD", "runner cwd must remain inside root"
        ) from exc
    if not work_path.is_dir():
        raise AssuranceError("E_RUNNER_CWD", "runner cwd does not exist")
    return work_path


def _runner_environment(env_keys: Iterable[str]) -> dict[str, str]:
    """Keep only host process essentials and explicitly allowed variables."""
    # Keep only the runtime variables required to launch a process on the
    # host. Application secrets and user variables remain opt-in.
    runtime_keys = {"PATH", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP"}
    env = {
        key: os.environ[key]
        for key in runtime_keys.union(set(env_keys))
        if key in os.environ
    }
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_constrained(
    command: list[str],
    *,
    root: Path,
    cwd: str = ".",
    timeout: int = 60,
    env_keys: Iterable[str] = (),
) -> dict[str, Any]:
    """Run argv with a contained cwd and an allow-listed environment.

    This is a process boundary, not a kernel/container sandbox. The result
    states that limitation so callers can require a stronger runner for
    untrusted code.
    """
    work_path = _runner_work_path(command, root, cwd)
    env = _runner_environment(env_keys)
    try:
        completed = subprocess.run(
            command,
            cwd=work_path,
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "schema": RUNNER_SCHEMA,
            "ok": completed.returncode == 0,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "isolation": "process-boundary",
            "network": "not-enforced-by-stdlib-runner",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "schema": RUNNER_SCHEMA,
            "ok": False,
            "returncode": None,
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "") if isinstance(exc.stderr, str) else "",
            "error": "E_RUNNER_TIMEOUT",
            "isolation": "process-boundary",
            "network": "not-enforced-by-stdlib-runner",
        }


def build_cyclonedx_sbom(components: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Build a deterministic CycloneDX inventory from validated component rows."""
    normalized = []
    for component in components:
        if not isinstance(component, dict):
            raise AssuranceError("E_SBOM_COMPONENT", "SBOM components must be objects")
        name = _required(component.get("name"), "component.name")
        version = _required(component.get("version"), "component.version")
        normalized.append(
            {
                "type": str(component.get("type", "library")),
                "name": name,
                "version": version,
                "purl": component.get("purl"),
                "scope": str(component.get("scope", "required")),
            }
        )
    normalized.sort(key=lambda item: (item["name"], item["version"], item["type"]))
    result = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "schema": SBOM_SCHEMA,
        "components": normalized,
    }
    result["serialNumber"] = (
        "urn:uuid:" + hashlib.sha256(canonical_json(result)).hexdigest()[:32]
    )
    result["bom_sha256"] = sha256(canonical_json(result))
    return result


VEX_STATUSES = frozenset({"not_affected", "affected", "fixed", "under_investigation"})


def build_vex(entries: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Build deterministic VEX entries or raise AssuranceError for invalid status."""
    normalized = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise AssuranceError("E_VEX_ENTRY", "VEX entries must be objects")
        status = _required(entry.get("status"), "status")
        if status not in VEX_STATUSES:
            raise AssuranceError("E_VEX_STATUS", f"unsupported VEX status: {status}")
        normalized.append(
            {
                "vulnerability": _required(entry.get("vulnerability"), "vulnerability"),
                "component": _required(entry.get("component"), "component"),
                "status": status,
                "justification": str(entry.get("justification", "")),
                "action": str(entry.get("action", "")),
            }
        )
    normalized.sort(key=lambda item: (item["vulnerability"], item["component"]))
    result = {"schema": VEX_SCHEMA, "entries": normalized}
    result["vex_sha256"] = sha256(canonical_json(result))
    return result


def _rule_mutations(policy: dict[str, Any], rules: list[Any]) -> list[dict[str, Any]]:
    mutations: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or not rule.get("id"):
            raise AssuranceError("E_POLICY_RULE", "each policy rule needs an id")
        deleted = json.loads(json.dumps(policy))
        deleted["rules"].pop(index)
        deleted["mutation"] = {"kind": "delete", "rule_id": rule["id"]}
        mutations.append(deleted)
        for field in ("required", "enabled", "allow"):
            if isinstance(rule.get(field), bool):
                inverted = json.loads(json.dumps(policy))
                inverted["rules"][index][field] = not rule[field]
                inverted["mutation"] = {
                    "kind": "invert",
                    "rule_id": rule["id"],
                    "field": field,
                }
                mutations.append(inverted)
                break
    return mutations


def _boolean_paths(value: Any, path: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    if isinstance(value, dict):
        return [
            child
            for key in sorted(value)
            if key not in {"schema", "mutation"}
            for child in _boolean_paths(value[key], path + (key,))
        ]
    return [path] if isinstance(value, bool) else []


def _boolean_mutations(policy: dict[str, Any]) -> list[dict[str, Any]]:
    mutations: list[dict[str, Any]] = []
    for path in _boolean_paths(policy):
        rule_id = ".".join(path)
        deleted = json.loads(json.dumps(policy))
        target = deleted
        for key in path[:-1]:
            target = target[key]
        target.pop(path[-1])
        deleted["mutation"] = {"kind": "delete", "rule_id": rule_id}
        mutations.append(deleted)
        inverted = json.loads(json.dumps(policy))
        target = inverted
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = not target[path[-1]]
        inverted["mutation"] = {"kind": "invert", "rule_id": rule_id}
        mutations.append(inverted)
    return mutations


def policy_mutations(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Generate delete/invert mutations for explicit rules or boolean settings."""
    rules = policy.get("rules")
    mutations = (
        _rule_mutations(policy, rules)
        if isinstance(rules, list) and rules
        else _boolean_mutations(policy)
    )
    if not mutations:
        raise AssuranceError(
            "E_HOLLOW_POLICY", "policy has no mutable rules or boolean settings"
        )
    return mutations


def verify_policy_mutations(
    policy: dict[str, Any], evaluator: Callable[[dict[str, Any]], bool]
) -> dict[str, Any]:
    """Require a policy evaluator to reject every delete and invert mutation."""
    baseline = bool(evaluator(policy))
    if not baseline:
        raise AssuranceError(
            "E_POLICY_BASELINE", "policy evaluator did not pass the unmutated policy"
        )
    results = []
    for mutation in policy_mutations(policy):
        caught = not bool(evaluator(mutation))
        results.append({"mutation": mutation["mutation"], "caught": caught})
    hollow = [item for item in results if not item["caught"]]
    return {
        "schema": ASSURANCE_SCHEMA,
        "challenge": "policy-mutation",
        "status": "VERIFIED" if not hollow else "HOLLOW_POLICY",
        "mutations": results,
        "hollow": hollow,
    }


def _policy_challenge_work_path(
    command: list[str], root: Path, cwd: str, timeout: int
) -> tuple[Path, Path]:
    """Validate the process boundary and resolve its workspace directory."""
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(item, str) and item for item in command)
    ):
        raise AssuranceError(
            "E_POLICY_CHALLENGE_COMMAND",
            "challenge command must be a non-empty argv list",
        )
    if not any("{policy}" in item for item in command):
        raise AssuranceError(
            "E_POLICY_CHALLENGE_PLACEHOLDER", "challenge command must contain {policy}"
        )
    if timeout < 1 or timeout > 600:
        raise AssuranceError(
            "E_POLICY_CHALLENGE_TIMEOUT",
            "challenge timeout must be between 1 and 600 seconds",
        )
    root = Path(root).resolve()
    work = (root / cwd).resolve()
    try:
        work.relative_to(root)
    except ValueError as exc:
        raise AssuranceError(
            "E_POLICY_CHALLENGE_CWD", "challenge cwd must remain inside root"
        ) from exc
    if not work.is_dir():
        raise AssuranceError("E_POLICY_CHALLENGE_CWD", "challenge cwd does not exist")
    return root, work


def _execute_policy_candidate(
    candidate: dict[str, Any],
    path: Path,
    command: list[str],
    root: Path,
    work: Path,
    timeout: int,
) -> dict[str, Any]:
    path.write_text(json.dumps(candidate, indent=2, sort_keys=True), encoding="utf-8")
    argv = [item.replace("{policy}", str(path)) for item in command]
    result = run_constrained(
        argv, root=root, cwd=str(work.relative_to(root)), timeout=timeout
    )
    if result.get("error"):
        raise AssuranceError("E_POLICY_CHALLENGE_EXECUTION", result["error"])
    return result


def _challenge_policy_mutations(
    policy: dict[str, Any], command: list[str], root: Path, work: Path, timeout: int
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run the baseline and each mutation against the same constrained runner."""

    with tempfile.TemporaryDirectory(prefix="factory-policy-") as temporary:
        temporary_root = Path(temporary)
        baseline = _execute_policy_candidate(
            policy, temporary_root / "baseline.json", command, root, work, timeout
        )
        if not baseline["ok"]:
            raise AssuranceError(
                "E_POLICY_BASELINE",
                "challenge command did not pass the unmutated policy",
            )
        results = []
        for index, mutation in enumerate(policy_mutations(policy)):
            result = _execute_policy_candidate(
                mutation,
                temporary_root / f"mutation-{index}.json",
                command,
                root,
                work,
                timeout,
            )
            results.append(
                {
                    "mutation": mutation["mutation"],
                    "caught": not result["ok"],
                    "returncode": result["returncode"],
                }
            )
    return baseline, results


def verify_policy_command(
    policy: dict[str, Any],
    command: list[str],
    *,
    root: Path,
    cwd: str = ".",
    timeout: int = 60,
) -> dict[str, Any]:
    """Prove a policy evaluator fails when each policy rule is sabotaged.

    ``command`` is argv, never a shell string, and must include ``{policy}``.
    The original policy must pass before a mutation can count as caught.
    """
    root, work = _policy_challenge_work_path(command, root, cwd, timeout)
    baseline, results = _challenge_policy_mutations(
        policy, command, root, work, timeout
    )
    hollow = [item for item in results if not item["caught"]]
    return {
        "schema": ASSURANCE_SCHEMA,
        "challenge": "policy-mutation-command",
        "status": "VERIFIED" if not hollow else "HOLLOW_POLICY",
        "baseline_returncode": baseline["returncode"],
        "mutations": results,
        "hollow": hollow,
    }


def private_challenge_manifest(
    name: str, challenges: Iterable[dict[str, Any]], *, tenant_id: str
) -> dict[str, Any]:
    """Describe private challenges by digest without disclosing their payloads."""
    payload = [challenge for challenge in challenges]
    if not payload:
        raise AssuranceError(
            "E_CHALLENGE_EMPTY", "private challenge set cannot be empty"
        )
    digest = sha256(canonical_json(payload))
    return {
        "schema": CHALLENGE_SCHEMA,
        "name": _required(name, "name"),
        "tenant_id": _required(tenant_id, "tenant_id"),
        "challenge_count": len(payload),
        "challenge_sha256": digest,
        "disclosure": "digest-and-count-only",
    }


AGENTIC_SCHEMA = "factory.agentic-control.v1"
DRIFT_SCHEMA = "factory.agentic-control-drift.v1"
_SHA = re.compile(r"^[0-9a-f]{64}$")


_AGENTIC_AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "credential": False,
    "connector": False,
    "model_call": False,
}


class AgenticControlError(CodedMessageError):
    """Fail-closed validation error for the agent-access boundary."""


def _agentic_digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise AgenticControlError(
            "E_AGENTIC_DIGEST", f"{label} must be a SHA-256 digest"
        )
    return value


def _projection_core(projection: dict[str, Any]) -> dict[str, Any]:
    """Return the stable projection fields used for reproducible drift hashes."""
    core = dict(projection)
    core.pop("marker", None)
    return core


def _validate_projection(projection: object, label: str) -> dict[str, Any]:
    """Validate a control projection before comparing its nested policy state."""
    if not isinstance(projection, dict) or projection.get("schema") != AGENTIC_SCHEMA:
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA", f"{label} must use {AGENTIC_SCHEMA}"
        )
    features = projection.get("features")
    extended = projection.get("extended_assurance")
    authority = projection.get("authority")
    if not isinstance(features, dict) or not features:
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA", f"{label}.features must be a non-empty object"
        )
    if not isinstance(extended, dict) or not isinstance(authority, dict):
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA",
            f"{label} must include extended assurance and authority",
        )
    if any(value is not False for value in authority.values()):
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_AUTHORITY", f"{label} contains an authority escalation"
        )
    if projection.get("root_bound") is not True:
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA", f"{label}.root_bound must remain true"
        )
    return projection


def _deep_diffs(before: object, after: object, path: str = "") -> list[dict[str, Any]]:
    """Produce bounded, deterministic leaf diffs for nested JSON-compatible values."""
    if isinstance(before, dict) and isinstance(after, dict):
        diffs: list[dict[str, Any]] = []
        for key in sorted(set(before) | set(after)):
            child = f"{path}.{key}" if path else str(key)
            if key not in before:
                diffs.append(
                    {
                        "path": child,
                        "kind": "added",
                        "before": None,
                        "after": after[key],
                    }
                )
            elif key not in after:
                diffs.append(
                    {
                        "path": child,
                        "kind": "removed",
                        "before": before[key],
                        "after": None,
                    }
                )
            else:
                diffs.extend(_deep_diffs(before[key], after[key], child))
        return diffs
    if before != after:
        return [
            {"path": path or "$", "kind": "changed", "before": before, "after": after}
        ]
    return []


def _assurance_lane_drift(diff: dict[str, Any]) -> tuple[str, str]:
    """Classify added or removed extended assurance lanes."""
    before = set(diff["before"] or []) if isinstance(diff["before"], list) else set()
    after = set(diff["after"] or []) if isinstance(diff["after"], list) else set()
    if before - after:
        return "AGENTIC_ASSURANCE_LANE_REMOVED", "BLOCKED"
    return "AGENTIC_ASSURANCE_LANES_CHANGED", "REVIEW_REQUIRED"


def _extended_assurance_drift(
    path: str, kind: str, diff: dict[str, Any]
) -> tuple[str, str]:
    """Classify drift in optional assurance policy and lane coverage."""
    if path == "extended_assurance.blocking_policy" and diff["after"] != (
        "only explicitly required lanes can block release"
    ):
        return "AGENTIC_BLOCKING_POLICY_WEAKENED", "BLOCKED"
    if path == "extended_assurance.status" and diff["after"] == "disabled":
        return "AGENTIC_ASSURANCE_DISABLED", "BLOCKED"
    if path == "extended_assurance.lanes" and kind == "changed":
        return _assurance_lane_drift(diff)
    return "AGENTIC_CONTROL_DRIFT", "REVIEW_REQUIRED"


def _drift_classification(diff: dict[str, Any]) -> tuple[str, str]:
    """Apply release-sensitive rules to one changed control-plane path."""
    path = str(diff["path"])
    kind = str(diff["kind"])
    if path.startswith("authority."):
        return "AGENTIC_AUTHORITY_ESCALATION", "BLOCKED"
    if path == "schema" or path.endswith(".schema"):
        return "AGENTIC_SCHEMA_CHANGED", "BLOCKED"
    if path.startswith("features.") and kind == "removed":
        return "AGENTIC_FEATURE_REMOVED", "BLOCKED"
    return _extended_assurance_drift(path, kind, diff)


def _drift_finding(diff: dict[str, Any]) -> dict[str, Any]:
    """Classify one projection diff using release-sensitive control-plane rules."""
    code, severity = _drift_classification(diff)
    return {**diff, "code": code, "severity": severity}


def compare_agentic_control_drift(
    baseline: dict[str, Any], current: dict[str, Any]
) -> dict[str, Any]:
    """Compare two control projections and emit a tamper-evident drift receipt."""
    baseline = _validate_projection(baseline, "baseline")
    current = _validate_projection(current, "current")
    baseline_core = _projection_core(baseline)
    current_core = _projection_core(current)
    diffs = _deep_diffs(baseline_core, current_core)
    findings = [_drift_finding(item) for item in diffs[:128]]
    blocked = [item for item in findings if item["severity"] == "BLOCKED"]
    verdict = "BLOCKED" if blocked else ("REVIEW_REQUIRED" if findings else "CLEAR")
    core = {
        "schema": DRIFT_SCHEMA,
        "baseline_sha256": _sha(baseline_core),
        "current_sha256": _sha(current_core),
        "findings": findings,
        "verdict": verdict,
        "authority": dict(_AGENTIC_AUTHORITY),
    }
    return {
        **core,
        "drift_sha256": _sha(core),
        "marker": f"AGENTIC_CONTROL_DRIFT_{verdict}",
        "summary": {
            "changed": len(findings),
            "blocked": len(blocked),
            "review_required": sum(
                item["severity"] == "REVIEW_REQUIRED" for item in findings
            ),
        },
        "claim_boundary": "Deterministic comparison of supplied control-plane projections only; it does not prove runtime behavior, identity, deployment, publication, or release approval.",
    }


def _expected_drift_verdict(findings: list[dict[str, Any]]) -> str:
    """Derive the strongest reported drift verdict from finding severities."""
    if any(item.get("severity") == "BLOCKED" for item in findings):
        return "BLOCKED"
    return "REVIEW_REQUIRED" if findings else "CLEAR"


def _verify_drift_authority(authority: Any) -> None:
    """Reject a drift receipt that grants any downstream authority."""
    if not isinstance(authority, dict) or any(
        value is not False for value in authority.values()
    ):
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_AUTHORITY", "drift receipt cannot grant authority"
        )


def verify_agentic_control_drift(receipt: dict[str, Any]) -> dict[str, Any]:
    """Verify a control-plane drift receipt hash, verdict, and authority boundary."""
    if not isinstance(receipt, dict) or receipt.get("schema") != DRIFT_SCHEMA:
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA", f"receipt must use {DRIFT_SCHEMA}"
        )
    core_keys = (
        "schema",
        "baseline_sha256",
        "current_sha256",
        "findings",
        "verdict",
        "authority",
    )
    core = {key: receipt.get(key) for key in core_keys}
    for key in ("baseline_sha256", "current_sha256"):
        _agentic_digest(core[key], key)
    if not isinstance(core["findings"], list) or core["verdict"] not in {
        "CLEAR",
        "REVIEW_REQUIRED",
        "BLOCKED",
    }:
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_SCHEMA", "receipt findings or verdict are invalid"
        )
    _verify_drift_authority(core["authority"])
    if receipt.get("drift_sha256") != _sha(core):
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_TAMPERED", "drift receipt digest does not match contents"
        )
    expected = _expected_drift_verdict(core["findings"])
    if (
        core["verdict"] != expected
        or receipt.get("marker") != f"AGENTIC_CONTROL_DRIFT_{expected}"
    ):
        raise AgenticControlError(
            "E_AGENTIC_DRIFT_TAMPERED", "drift verdict does not match findings"
        )
    return {
        "schema": DRIFT_SCHEMA,
        "verdict": expected,
        "drift_sha256": receipt["drift_sha256"],
        "marker": "AGENTIC_CONTROL_DRIFT_VERIFIED",
        "claim_boundary": receipt.get("claim_boundary"),
    }


def _required_digest(value: object, label: str) -> str:
    """Accept a plain SHA-256 value or a sha256:<value> notation."""
    if isinstance(value, str) and value.startswith("sha256:"):
        value = value[7:]
    return _agentic_digest(value, label)


def _supply_chain_lane(evidence: object) -> dict[str, Any]:
    if not isinstance(evidence, dict):
        return {"status": "BLOCKED", "reason": "provenance evidence is required"}
    required = ("source_sha256", "builder_id", "artifact_sha256", "dependencies_sha256")
    if any(key not in evidence for key in required):
        return {
            "status": "BLOCKED",
            "reason": "source, builder, artifact, and dependency bindings are required",
        }
    try:
        source = _required_digest(evidence["source_sha256"], "source_sha256")
        artifact = _required_digest(evidence["artifact_sha256"], "artifact_sha256")
        dependencies = _required_digest(
            evidence["dependencies_sha256"], "dependencies_sha256"
        )
    except AgenticControlError as exc:
        return {"status": "BLOCKED", "reason": exc.message}
    builder = evidence["builder_id"]
    if not isinstance(builder, str) or not builder.strip() or len(builder) > 256:
        return {
            "status": "BLOCKED",
            "reason": "builder_id must be a bounded non-empty identifier",
        }
    challenge = evidence.get("challenge")
    if (
        not isinstance(challenge, dict)
        or challenge.get("provenance_mutation_rejected") is not True
    ):
        return {
            "status": "BLOCKED",
            "reason": "provenance mutation challenge must be rejected",
        }
    return {
        "status": "PASSED",
        "bindings": {
            "source_sha256": source,
            "artifact_sha256": artifact,
            "dependencies_sha256": dependencies,
            "builder_id": builder.strip(),
        },
        "challenge": {"provenance_mutation_rejected": True},
    }


def _semantic_case(case: Any, index: int) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize one differential case or return its specific refusal reason."""
    if not isinstance(case, dict) or set(case) != {
        "case_id",
        "expected",
        "observed",
        "matched",
    }:
        return (
            None,
            f"case {index} must contain case_id, expected, observed, and matched",
        )
    if (
        not isinstance(case["case_id"], str)
        or not case["case_id"].strip()
        or not isinstance(case["matched"], bool)
    ):
        return None, f"case {index} has invalid identity or match flag"
    return {
        "case_id": case["case_id"].strip(),
        "expected": str(case["expected"]),
        "observed": str(case["observed"]),
        "matched": case["matched"],
    }, None


def _semantic_challenge(challenge: Any) -> tuple[tuple[int, int] | None, str | None]:
    """Require an equal number of attempted and caught semantic mutations."""
    if not isinstance(challenge, dict):
        return None, "semantic mutation challenge is required"
    attempted, caught = (
        challenge.get("mutations_attempted"),
        challenge.get("mutations_caught"),
    )
    if (
        any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in (attempted, caught)
        )
        or caught != attempted
    ):
        return None, "every semantic mutation must be caught"
    return (attempted, caught), None


def _semantic_lane(evidence: object) -> dict[str, Any]:
    if not isinstance(evidence, dict):
        return {
            "status": "BLOCKED",
            "reason": "semantic robustness evidence is required",
        }
    cases = evidence.get("cases")
    if not isinstance(cases, list) or not cases:
        return {
            "status": "BLOCKED",
            "reason": "at least one differential/property case is required",
        }
    normalized = []
    for index, case in enumerate(cases):
        normalized_case, reason = _semantic_case(case, index)
        if reason is not None:
            return {"status": "BLOCKED", "reason": reason}
        normalized.append(normalized_case)
    counts, reason = _semantic_challenge(evidence.get("challenge"))
    if reason is not None:
        return {"status": "BLOCKED", "reason": reason}
    attempted, caught = counts
    if not all(case["matched"] for case in normalized):
        return {
            "status": "BLOCKED",
            "reason": "differential/property observations diverge from their declared expectations",
        }
    return {
        "status": "PASSED",
        "cases": normalized,
        "challenge": {"mutations_attempted": attempted, "mutations_caught": caught},
    }
