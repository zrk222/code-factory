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
from typing import Any, Callable, Iterable, Protocol
from . import canonical_json_bytes as _canonical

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


_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_GIT_SHA = re.compile(r"^[0-9a-f]{40,64}$")


def _id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise AgenticControlError("E_AGENTIC_ID", f"{label} must be a safe identifier")
    return value


def _bounded_text(value: object, label: str, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > maximum
        or any(ord(char) < 32 for char in value)
    ):
        raise AgenticControlError(
            "E_AGENTIC_SCHEMA", f"{label} must be a bounded printable string"
        )
    return value.strip()


# This durable runtime stores normalized observations from authenticated host
# adapters. It does not authenticate providers or launch models by itself.
WORKFLOW_RUNTIME_SCHEMA = "factory.workflow-runtime.v1"
_WORKFLOW_SOURCE_FIELDS = {
    "provider",
    "account",
    "repository",
    "kind",
    "external_id",
    "revision",
    "head_sha",
    "state",
    "title",
}


def _runtime_source(value, allowed):
    if not isinstance(value, dict) or set(value) != _WORKFLOW_SOURCE_FIELDS:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "exact normalized source required"
        )
    source = dict(value)
    for key in (
        "provider",
        "account",
        "repository",
        "kind",
        "external_id",
        "state",
        "title",
    ):
        source[key] = _bounded_text(source[key], key, 512)
    if (source["provider"], source["account"], source["repository"]) not in allowed:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "source is outside connected scope"
        )
    if type(source["revision"]) is not int or not 0 <= source["revision"] < 2**63:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "monotonic source revision required"
        )
    if source["provider"] == "factoryline":
        if source != value:
            raise AgenticControlError(
                "E_WORKFLOW_SOURCE", "local mission source must already be normalized"
            )
        _validate_local_mission_source(source)
        return source
    if source["kind"] not in {"issue", "pull_request"} or source["state"] not in {
        "open",
        "closed",
        "merged",
        "missing",
    }:
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "unsupported source state or kind"
        )
    if source["head_sha"] is not None and not _GIT_SHA.fullmatch(
        str(source["head_sha"])
    ):
        raise AgenticControlError("E_WORKFLOW_SOURCE", "source head is invalid")
    if source["state"] == "merged" and (
        source["kind"] != "pull_request" or source["head_sha"] is None
    ):
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "merged observation requires PR head"
        )
    return source


def _validate_local_mission_source(source):
    """Accept a local job identity without inheriting any provider authority."""
    if (
        source["account"] != "local"
        or source["kind"] != "mission"
        or not _SHA.fullmatch(source["external_id"])
        or source["state"] not in {"open", "missing"}
    ):
        raise AgenticControlError(
            "E_WORKFLOW_SOURCE", "local mission identity is invalid"
        )
    head = source["head_sha"]
    if source["state"] == "missing":
        valid_head = head is None
    else:
        valid_head = (
            isinstance(head, str)
            and len(head) in {40, 64}
            and _GIT_SHA.fullmatch(head) is not None
        )
    if not valid_head:
        raise AgenticControlError("E_WORKFLOW_SOURCE", "local mission head is invalid")


def _runtime_source_key(source):
    return _sha(
        {
            key: source[key]
            for key in ("provider", "account", "repository", "kind", "external_id")
        }
    )


def _runtime_path(root):
    import stat

    base = Path(root).resolve(strict=True)
    directory = base / ".factory" / "workflow-runtime"
    for path in (
        base / ".factory",
        directory,
        directory / "runtime.sqlite3",
        directory / "runtime.sqlite3-wal",
        directory / "runtime.sqlite3-shm",
    ):
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise AgenticControlError(
                    "E_WORKFLOW_PATH", "linked runtime storage forbidden"
                )
            if stat.S_ISDIR(info.st_mode) != (path in (base / ".factory", directory)):
                raise AgenticControlError(
                    "E_WORKFLOW_PATH", "runtime storage type differs"
                )
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "runtime.sqlite3"


def _runtime_phase(source):
    return {
        "open": "intake",
        "closed": "closed_external",
        "merged": "merged_external",
        "missing": "source_missing",
    }[source["state"]]


def _runtime_result(item, status, action):
    return {
        "schema": WORKFLOW_RUNTIME_SCHEMA,
        "status": status,
        "summary": action,
        "item": item,
        "next_actions": [action],
        "artifacts": [],
        "authority": dict(_AGENTIC_AUTHORITY),
    }


class WorkflowEventStore:
    """Transactional source events and fenced run ownership, without dispatch authority.

    Provider authentication and live-handle observation belong to registered host
    adapters. Local database hashes detect drift, not a hostile writer who reseals
    the database. External merged/closed states do not certify CF audit completion.
    """

    def __init__(
        self,
        root,
        allowed_sources,
        *,
        clock=None,
        phase_verifiers=None,
        source_observer=None,
    ):
        import time

        self.path = _runtime_path(root)
        self.clock = clock or time.time
        self.allowed = self._scope(allowed_sources)
        self.phase_verifiers = _workflow_verifiers(phase_verifiers)
        self.source_observer = source_observer
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS items (key TEXT PRIMARY KEY, payload TEXT NOT NULL, sha TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS ingress (id TEXT PRIMARY KEY, sha TEXT NOT NULL, source_key TEXT NOT NULL, outcome TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, source_key TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, sha TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS journal_source_sequence ON journal(source_key,seq);
            """)
            scope = _sha(sorted(self.allowed))
            db.execute("INSERT OR IGNORE INTO settings VALUES ('scope', ?)", (scope,))
            if (
                db.execute("SELECT value FROM settings WHERE key='scope'").fetchone()[0]
                != scope
            ):
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE",
                    "stored account scope differs; explicit migration required",
                )

    @staticmethod
    def _scope(values):
        if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 100:
            raise AgenticControlError(
                "E_WORKFLOW_SCOPE", "bounded connected source scope required"
            )
        scope = set()
        for entry in values:
            if not isinstance(entry, (tuple, list)) or len(entry) != 3:
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE", "provider/account/repository tuple required"
                )
            normalized = tuple(
                _bounded_text(value, "source scope", 512) for value in entry
            )
            if normalized[0] == "factoryline":
                if normalized[1] != "local" or tuple(entry) != normalized:
                    raise AgenticControlError(
                        "E_WORKFLOW_SCOPE", "exact local mission scope required"
                    )
            elif normalized[0] not in {
                "github",
                "gitlab",
                "linear",
                "jira",
                "incidentio",
            }:
                raise AgenticControlError(
                    "E_WORKFLOW_SCOPE", "unsupported source provider"
                )
            scope.add(normalized)
        return scope

    def _connect(self):
        import sqlite3
        from contextlib import contextmanager

        @contextmanager
        def transaction():
            _runtime_path(self.path.parents[2])
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN IMMEDIATE")
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()

        return transaction()

    @staticmethod
    def _read(db, key):
        _agentic_digest(key, "source key")
        row = db.execute("SELECT payload,sha FROM items WHERE key=?", (key,)).fetchone()
        if row is None:
            raise AgenticControlError("E_WORKFLOW_ITEM", "source item not found")
        try:
            item = json.loads(row[0])
        except (ValueError, TypeError) as error:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "stored item is not valid JSON"
            ) from error
        if (
            not isinstance(item, dict)
            or _sha(item) != row[1]
            or item.get("source_key") != key
        ):
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "stored item hash differs"
            )
        return item

    @staticmethod
    def _write(db, item, action):
        raw, seal = _canonical(item).decode(), _sha(item)
        db.execute(
            "INSERT INTO items VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET payload=excluded.payload,sha=excluded.sha",
            (item["source_key"], raw, seal),
        )
        db.execute(
            "INSERT INTO journal(source_key,action,payload,sha) VALUES (?,?,?,?)",
            (item["source_key"], action, raw, seal),
        )

    def get(self, key):
        """Read the current hash-checked source item across process restarts."""
        with self._connect() as db:
            return self._read(db, key)

    def history(self, key, *, after=0, limit=50):
        """Page recorded transitions without replaying their side effects."""
        if type(after) is not int or not 0 <= after < 2**63:
            raise AgenticControlError("E_WORKFLOW_CURSOR", "invalid event cursor")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise AgenticControlError("E_WORKFLOW_CURSOR", "event limit must be 1-100")
        with self._connect() as db:
            current = self._read(db, key)
            _runtime_source(current["source"], self.allowed)
            rows = db.execute(
                "SELECT seq,action,payload,sha FROM journal WHERE source_key=? AND seq>? ORDER BY seq LIMIT ?",
                (key, after, limit + 1),
            ).fetchall()
            events = [self._history_event(key, row) for row in rows[:limit]]
        return dict(
            schema="factory.workflow-history.v1",
            source_key=key,
            events=events,
            next_cursor=events[-1]["sequence"] if events else after,
            has_more=len(rows) > limit,
            integrity_scope="Snapshot hashes and source binding; not signed chronology or protection against a hostile database writer",
            authority=dict(_AGENTIC_AUTHORITY),
            next_actions=[
                "Inspect recorded transitions; live recovery requires a registered observer"
            ],
        )

    def _history_event(self, key, row):
        try:
            item = json.loads(row[2])
            source = _runtime_source(item["source"], self.allowed)
            valid = (
                _sha(item) == row[3]
                and item["source_key"] == key
                and _runtime_source_key(source) == key
            )
        except (ValueError, KeyError, TypeError) as error:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "invalid recorded event"
            ) from error
        if not valid:
            raise AgenticControlError(
                "E_WORKFLOW_INTEGRITY", "recorded event hash differs"
            )
        return dict(sequence=row[0], action=row[1], item=item)

    def intake(self, event_id, source):
        """Atomically deduplicate a scoped adapter event without launching an agent."""
        event_id = _id(event_id, "event id")
        source = _runtime_source(source, self.allowed)
        key, seal = _runtime_source_key(source), _sha(source)
        with self._connect() as db:
            prior = db.execute(
                "SELECT sha,source_key,outcome FROM ingress WHERE id=?", (event_id,)
            ).fetchone()
            if prior is not None:
                if prior[:2] != (seal, key):
                    raise AgenticControlError(
                        "E_WORKFLOW_EVENT_REUSE",
                        "event identity reused with different bytes",
                    )
                return _runtime_result(
                    self._read(db, key),
                    "duplicate",
                    "No duplicate task or agent launch",
                )
            item, outcome = self._apply_source(db, key, source)
            db.execute(
                "INSERT INTO ingress VALUES (?,?,?,?)", (event_id, seal, key, outcome)
            )
            return _runtime_result(
                item,
                outcome,
                "Reconcile source before selecting the next guarded phase",
            )

    def _apply_source(self, db, key, source):
        exists = db.execute("SELECT 1 FROM items WHERE key=?", (key,)).fetchone()
        item = self._read(db, key) if exists else None
        if item is not None and source["revision"] < item["source"]["revision"]:
            return item, "stale"
        if item is not None and source["revision"] == item["source"]["revision"]:
            if source != item["source"]:
                raise AgenticControlError(
                    "E_WORKFLOW_REVISION",
                    "one revision cannot have different source bytes",
                )
            return item, "unchanged"
        epoch = item["epoch"] + 1 if item is not None else 1
        run = item["run"] if item is not None else None
        if run is not None:
            run["invalidated"] = True
        item = {
            "source_key": key,
            "source": source,
            "epoch": epoch,
            "phase": "retirement_required"
            if run is not None
            else _runtime_phase(source),
            "run": run,
            "attempts": 0,
        }
        self._write(db, item, "source_observed")
        return item, "updated" if exists else "created"

    @staticmethod
    def _ttl(value):
        if type(value) is not int or not 1 <= value <= 3600:
            raise AgenticControlError(
                "E_WORKFLOW_LEASE", "lease duration must be 1-3600 seconds"
            )
        return value

    @staticmethod
    def _validate_claim_item(item, expected_epoch, expected_source_sha256):
        if expected_epoch is not None and item["epoch"] != expected_epoch:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "source owner epoch changed before claim"
            )
        if expected_source_sha256 is not None and _sha(item["source"]) != (
            expected_source_sha256
        ):
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "source changed before claim"
            )
        if item["run"] is not None:
            raise AgenticControlError(
                "E_WORKFLOW_RECOVERY_REQUIRED",
                "observe the existing live handle before retiring ownership",
            )
        if item["phase"] not in {
            "intake",
            "triage",
            "planning",
            "building",
            "auditing",
            "reviewing",
        }:
            raise AgenticControlError(
                "E_WORKFLOW_PHASE", "phase does not admit agent work"
            )
        if item["attempts"] >= 3:
            raise AgenticControlError(
                "E_WORKFLOW_RETRY",
                "retry budget exhausted; explicit remediation required",
            )

    def _prepare_claim_item(self, item, key, owner, ttl, driver_binding):
        if driver_binding is not None:
            driver_binding = _incident_driver_binding(
                driver_binding, key, _sha(item["source"])
            )
        item["epoch"] += 1
        item["attempts"] += 1
        item["run"] = {
            "id": _sha([key, item["epoch"]]),
            "source_sha256": _sha(item["source"]),
            "owner": owner,
            "epoch": item["epoch"],
            "expires_at": self.clock() + ttl,
            "handle": None,
            "invalidated": False,
        }
        if driver_binding is not None:
            item["run"]["driver_binding"] = driver_binding
        item["phase"] = "triage" if item["phase"] == "intake" else item["phase"]
        return item

    def claim(
        self,
        key,
        owner,
        *,
        ttl=30,
        driver_binding=None,
        expected_epoch=None,
        expected_source_sha256=None,
    ):
        """Fence one owner; expired or unknown existing runs require observation."""
        owner, ttl = _id(owner, "owner"), self._ttl(ttl)
        with self._connect() as db:
            item = self._read(db, key)
            self._validate_claim_item(item, expected_epoch, expected_source_sha256)
            item = self._prepare_claim_item(item, key, owner, ttl, driver_binding)
            self._write(db, item, "run_claimed")
            return _runtime_result(
                item,
                "claimed",
                "Launch only through the registered isolated agent driver using run.id as idempotency key",
            )

    @staticmethod
    def _owned(item, owner, epoch):
        run = item["run"]
        if (
            run is None
            or run["owner"] != owner
            or run["epoch"] != epoch
            or item["epoch"] != epoch
            or run["invalidated"]
        ):
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "stale owner cannot change this run"
            )
        return run

    def reserve_factory_proof_dispatch(self, key, owner, run_id, action_intent_sha256):
        """Let the trusted host reserve one verify dispatch for this local mission."""
        return self.reserve_factory_dispatch(
            key, owner, run_id, action_intent_sha256, "verify"
        )

    def reserve_factory_dispatch(self, key, owner, run_id, action_intent_sha256, phase):
        """Persist one native repair or proof dispatch before the host runs it."""
        marker = {
            "repair": "forge_dispatch_reserved",
            "verify": "proof_dispatch_reserved",
        }.get(phase)
        if marker is None:
            raise AgenticControlError(
                "E_WORKFLOW_PROOF_DISPATCH", "invalid native phase"
            )
        owner = _id(owner, "owner")
        _agentic_digest(run_id, "run id")
        _agentic_digest(action_intent_sha256, "action intent")
        with self._connect() as db:
            item = self._read(db, key)
            run = self._owned(item, owner, item["epoch"])
            if run["expires_at"] <= self.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED", "expired lease requires observation"
                )
            source = _runtime_source(item["source"], self.allowed)
            binding = run.get("driver_binding", {})
            if (
                (source["provider"], source["state"]) != ("factoryline", "open")
                or run["id"] != run_id
                or (binding.get("phase"), binding.get("action_intent_sha256"))
                != (phase, action_intent_sha256)
                or binding.get("source_sha256") != _sha(source)
            ):
                raise AgenticControlError(
                    "E_WORKFLOW_PROOF_DISPATCH",
                    "current local native phase binding required",
                )
            prior = db.execute(
                "SELECT 1 FROM journal WHERE source_key=? AND action=? LIMIT 1",
                (key, marker),
            ).fetchone()
            if run.get(marker) or prior is not None:
                raise AgenticControlError(
                    "E_WORKFLOW_PROOF_DISPATCH_RESERVED",
                    "phase dispatch was already reserved; reconcile retained evidence",
                )
            run[marker] = True
            self._write(db, item, marker)
            return _runtime_result(item, "reserved", "Dispatch this bound phase once")

    def heartbeat(self, key, owner, epoch, *, ttl=30, handle=None):
        """Renew the current live owner and bind its immutable driver handle."""
        ttl = self._ttl(ttl)
        with self._connect() as db:
            item = self._read(db, key)
            run = self._owned(item, owner, epoch)
            if run["expires_at"] <= self.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED",
                    "expired lease requires live-handle observation",
                )
            if handle is not None:
                handle = _bounded_text(handle, "live handle", 512)
                if run["handle"] is not None and run["handle"] != handle:
                    raise AgenticControlError(
                        "E_WORKFLOW_HANDLE", "run cannot change its live handle"
                    )
                run["handle"] = handle
            run["expires_at"] = self.clock() + ttl
            self._write(db, item, "run_heartbeat")
            return _runtime_result(item, "live", "Observe the same registered handle")

    def reconcile_run(self, key, observer):
        """Retire ownership only after a trusted driver observes termination or absence."""
        snapshot = self.get(key)
        run = snapshot["run"]
        if run is None:
            return _runtime_result(snapshot, "idle", "No owned run to reconcile")
        # Probe outside the DB lock; atomic epoch comparison fences source changes
        # that occur while the trusted driver is checking its authoritative handle.
        observation = observer(dict(run))
        if not isinstance(observation, dict) or set(observation) != {
            "run_id",
            "handle",
            "state",
        }:
            raise AgenticControlError(
                "E_WORKFLOW_OBSERVATION",
                "exact authoritative handle observation required",
            )
        if (
            observation["run_id"] != run["id"]
            or (
                observation["handle"] != run["handle"]
                and not (
                    run["handle"] is None
                    and observation["state"] in {"live", "terminal"}
                    and isinstance(observation["handle"], str)
                )
            )
            or observation["state"] not in {"live", "terminal", "missing", "unknown"}
        ):
            raise AgenticControlError(
                "E_WORKFLOW_OBSERVATION", "observation identity or state differs"
            )
        return self._reconcile_observation(key, snapshot, observation)

    def _reconcile_observation(self, key, snapshot, observation):
        with self._connect() as db:
            item = self._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED",
                    "source or ownership changed during observation",
                )
            run = item["run"]
            if run["handle"] is None and observation["handle"] is not None:
                run["handle"] = _bounded_text(
                    observation["handle"], "observed live handle", 512
                )
            state = observation["state"]
            if state in {"live", "unknown"}:
                if run["handle"] != snapshot["run"]["handle"]:
                    self._write(db, item, "run_handle_reconciled")
                return _runtime_result(
                    item,
                    state,
                    "Keep the same run; observation timeout is not termination",
                )
            item["last_run"] = {**item["run"], "terminal_state": state}
            item["run"] = None
            item["epoch"] += 1
            if item["phase"] == "retirement_required":
                item["phase"] = _runtime_phase(item["source"])
            self._write(db, item, "run_retired_" + state)
            return _runtime_result(
                item,
                "retired",
                "Verify retained result evidence before phase advancement or bounded retry",
            )

    def advance(self, key, target, evidence):
        """Advance only with current-source evidence verified by a trusted host adapter.

        Host-registered verifiers must authenticate approvals and inspect retained
        artifacts. A dictionary supplied by a model is not a trusted verifier.
        This gate does not dispatch work, publish, merge or certify remote results.
        """
        snapshot = self.get(key)
        expected = _workflow_phase_evidence(snapshot, target, evidence)
        verifier = self.phase_verifiers.get(expected["verifier_id"])
        if verifier is None or not callable(self.source_observer):
            raise AgenticControlError(
                "E_WORKFLOW_TRUST",
                "registered verifier and fresh source observer required",
            )
        current_source = _runtime_source(
            self.source_observer(dict(snapshot["source"])), self.allowed
        )
        if current_source != snapshot["source"]:
            self.intake("observed-" + _sha(current_source), current_source)
            raise AgenticControlError(
                "E_WORKFLOW_FENCED",
                "provider source changed; reconcile before advancement",
            )
        verified = verifier(dict(expected))
        if not isinstance(verified, dict) or verified != expected:
            raise AgenticControlError(
                "E_WORKFLOW_EVIDENCE", "host did not verify exact phase evidence"
            )
        with self._connect() as db:
            item = self._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED", "source or run changed during verification"
                )
            item["phase"] = target
            item["phase_evidence"] = expected
            item["last_run"] = None
            item["attempts"] = 0
            self._write(db, item, "phase_advanced_" + target)
            return _runtime_result(
                item,
                "advanced",
                "Run the next registered phase; merge remains external",
            )


def _workflow_verifiers(values):
    if values is None:
        return {}
    if not isinstance(values, dict) or not 1 <= len(values) <= 32:
        raise AgenticControlError(
            "E_WORKFLOW_TRUST", "bounded host verifier registry required"
        )
    for name, callback in values.items():
        _id(name, "verifier_id")
        if not callable(callback):
            raise AgenticControlError(
                "E_WORKFLOW_TRUST", "host verifier must be callable"
            )
    return dict(values)


def _workflow_phase_evidence(item, target, evidence):
    transitions = {
        "triage": ("planning", "triage"),
        "planning": ("building", "approved_plan"),
        "building": ("auditing", "isolated_build"),
        "auditing": ("reviewing", "six_lane_audit"),
        "reviewing": ("ready_for_merge", "independent_review"),
    }
    if item["phase"] not in transitions or transitions[item["phase"]][0] != target:
        raise AgenticControlError("E_WORKFLOW_PHASE", "phase transition is not allowed")
    run = item.get("last_run")
    if (
        item["run"] is not None
        or not run
        or run.get("terminal_state") != "terminal"
        or run.get("handle") is None
    ):
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE",
            "observed terminal run required; absence is insufficient",
        )
    required = {
        "source_sha256",
        "run_id",
        "phase",
        "kind",
        "artifact_sha256",
        "verifier_id",
    }
    if not isinstance(evidence, dict) or set(evidence) != required:
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE", "exact phase evidence required"
        )
    expected = dict(evidence)
    for name in ("source_sha256", "artifact_sha256"):
        _agentic_digest(expected[name], name)
    _id(expected["verifier_id"], "verifier_id")
    if (
        expected["source_sha256"] != _sha(item["source"])
        or expected["run_id"] != run["id"]
        or expected["phase"] != item["phase"]
        or expected["kind"] != transitions[item["phase"]][1]
        or run.get("source_sha256") != expected["source_sha256"]
        or run["invalidated"]
    ):
        raise AgenticControlError(
            "E_WORKFLOW_EVIDENCE", "phase evidence is stale or mismatched"
        )
    return expected


INCIDENT_PHASES = ("detect", "investigate", "reproduce", "repair", "verify", "review")


class RegisteredIncidentDriver(Protocol):
    """Host-registered idempotent launch and authoritative action lookup port."""

    def lookup(self, action_intent_id: str, intent: dict[str, Any]) -> dict[str, Any]:
        """Return an authoritative observation for this exact action intent."""
        ...

    def launch(self, run_id: str, action_intent_id: str, intent: dict[str, Any]) -> str:
        """Start an action only when its intent and caller scope are authorized."""
        ...

    # The registered implementation must enforce caller scope at the external
    # effect boundary; the orchestration checks are admission and race guards.


def _incident_driver_binding(value, source_key, source_sha256):
    if not isinstance(value, dict) or set(value) != {
        "driver_id",
        "phase",
        "source_sha256",
        "policy_sha256",
        "action_sha256",
        "action_intent_sha256",
    }:
        raise AgenticControlError(
            "E_INCIDENT_INTENT", "exact driver action intent required"
        )
    binding = dict(value)
    _id(binding["driver_id"], "driver_id")
    if binding["phase"] not in INCIDENT_PHASES:
        raise AgenticControlError("E_INCIDENT_PHASE", "unsupported incident phase")
    if binding["source_sha256"] != source_sha256:
        raise AgenticControlError("E_INCIDENT_SOURCE", "driver source binding differs")
    _agentic_digest(binding["policy_sha256"], "policy_sha256")
    _agentic_digest(binding["action_sha256"], "action_sha256")
    expected = _sha(
        {
            "schema": "factory.incident-action-intent.v1",
            "source_key": source_key,
            "source_sha256": source_sha256,
            "phase": binding["phase"],
            "driver_id": binding["driver_id"],
            "policy_sha256": binding["policy_sha256"],
            "action_sha256": binding["action_sha256"],
        }
    )
    if binding["action_intent_sha256"] != expected:
        raise AgenticControlError("E_INCIDENT_INTENT", "action intent binding differs")
    return binding


def _incident_drivers(values):
    if not isinstance(values, dict) or not 1 <= len(values) <= 32:
        raise AgenticControlError(
            "E_INCIDENT_DRIVER", "bounded registered driver map required"
        )
    result = {}
    for key, driver in values.items():
        _id(key, "driver_id")
        if not callable(getattr(driver, "lookup", None)) or not callable(
            getattr(driver, "launch", None)
        ):
            raise AgenticControlError(
                "E_INCIDENT_DRIVER", "driver lookup and launch required"
            )
        result[key] = driver
    return result


class DurableIncidentDriver:
    """Explicit incident steps over the existing fenced workflow event store.

    This is an opt-in adapter contract, not a watcher, scheduler, sandbox, or
    source of production telemetry. Unknown driver outcomes never authorize retry.
    """

    def __init__(self, store, drivers, *, authorizer, phase_verifiers, source_observer):
        if not isinstance(store, WorkflowEventStore):
            raise AgenticControlError("E_INCIDENT_STORE", "WorkflowEventStore required")
        self.store = store
        self.drivers = _incident_drivers(drivers)
        if not callable(authorizer) or not callable(source_observer):
            raise AgenticControlError(
                "E_INCIDENT_TRUST", "caller authorizer and source observer required"
            )
        self.authorizer = authorizer
        self.source_observer = source_observer
        if (
            not isinstance(phase_verifiers, dict)
            or set(phase_verifiers) != set(INCIDENT_PHASES)
            or any(
                not isinstance(registry, dict)
                or not registry
                or any(not callable(verifier) for verifier in registry.values())
                for registry in phase_verifiers.values()
            )
        ):
            raise AgenticControlError(
                "E_INCIDENT_TRUST",
                "registered verifier map required for every incident phase",
            )
        self.phase_verifiers = {
            phase: dict(registry) for phase, registry in phase_verifiers.items()
        }

    def _authorized(self, owner, intent):
        try:
            permitted = self.authorizer(owner, dict(intent))
        except Exception as error:
            raise AgenticControlError(
                "E_INCIDENT_AUTHORITY", "caller authorization could not be verified"
            ) from error
        if permitted is not True:
            raise AgenticControlError(
                "E_INCIDENT_AUTHORITY", "caller lacks current driver permission"
            )

    @staticmethod
    def _observation(driver, binding, intent):
        try:
            value = driver.lookup(binding["action_intent_sha256"], dict(intent))
        except Exception:
            return {"state": "unknown", "handle": None, "authoritative": False}
        if (
            not isinstance(value, dict)
            or set(value)
            != {"action_intent_sha256", "state", "handle", "authoritative"}
            or value["action_intent_sha256"] != binding["action_intent_sha256"]
            or value["state"] not in {"live", "terminal", "missing", "unknown"}
            or type(value["authoritative"]) is not bool
            or (value["state"] == "missing" and value["handle"] is not None)
            or (
                value["state"] in {"live", "terminal"}
                and not isinstance(value["handle"], str)
            )
        ):
            return {"state": "unknown", "handle": None, "authoritative": False}
        if value["state"] == "missing" and value["authoritative"] is not True:
            return {"state": "unknown", "handle": None, "authoritative": False}
        if value["state"] in {"live", "terminal"} and not value["authoritative"]:
            return {"state": "unknown", "handle": None, "authoritative": False}
        return value

    @staticmethod
    def _intent(item, phase, policy_sha256, action_sha256, driver_id):
        source_sha256 = _sha(item["source"])
        registered_driver_id = _id(driver_id, "driver_id")
        payload = {
            "schema": "factory.incident-action-intent.v1",
            "source_key": item["source_key"],
            "source_sha256": source_sha256,
            "phase": phase,
            "driver_id": registered_driver_id,
            "policy_sha256": _agentic_digest(policy_sha256, "policy_sha256"),
            "action_sha256": _agentic_digest(action_sha256, "action_sha256"),
        }
        binding = {
            "driver_id": registered_driver_id,
            "phase": phase,
            "source_sha256": source_sha256,
            "policy_sha256": payload["policy_sha256"],
            "action_sha256": payload["action_sha256"],
            "action_intent_sha256": _sha(payload),
        }
        return payload, binding

    @staticmethod
    def _phase_allowed(item, phase):
        checkpoints = item.get("incident", {}).get("checkpoints", [])
        if not isinstance(checkpoints, list) or len(checkpoints) >= len(
            INCIDENT_PHASES
        ):
            raise AgenticControlError(
                "E_INCIDENT_PHASE", "incident has no pending phase"
            )
        expected = INCIDENT_PHASES[len(checkpoints)]
        if phase != expected:
            raise AgenticControlError(
                "E_INCIDENT_PHASE", "incident phase order differs"
            )
        if checkpoints and checkpoints[-1]["source_sha256"] != _sha(item["source"]):
            raise AgenticControlError(
                "E_INCIDENT_SOURCE", "source changed after checkpoint"
            )

    @staticmethod
    def _result(item, status, summary):
        run = item.get("run") or item.get("last_run") or {}
        return {
            "schema": "factory.durable-incident.v1",
            "status": status,
            "phase": run.get("driver_binding", {}).get("phase"),
            "item": item,
            "summary": summary,
            "next_actions": [summary],
            "authority": dict(_AGENTIC_AUTHORITY),
        }

    def _prepare_launch_phase(
        self, key, owner, phase, driver_id, policy_sha256, action_sha256
    ):
        item = self.store.get(key)
        self._phase_allowed(item, phase)
        payload, binding = self._intent(
            item, phase, policy_sha256, action_sha256, driver_id
        )
        driver = self.drivers.get(driver_id)
        if driver is None:
            raise AgenticControlError("E_INCIDENT_DRIVER", "driver is not registered")
        self._authorized(owner, payload)
        return item, payload, binding, driver, item.get("run")

    @staticmethod
    def _validate_active_launch_run(run, owner, binding):
        if run.get("driver_binding") != binding:
            raise AgenticControlError("E_INCIDENT_INTENT", "active run intent differs")
        if run.get("owner") != owner:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED", "active run belongs to another owner"
            )

    @staticmethod
    def _validate_previous_launch(item, phase, binding, previous):
        previous_binding = previous.get("driver_binding")
        if previous_binding and previous_binding.get("phase") == phase:
            if previous.get("terminal_state") != "missing":
                return True
            if previous_binding != binding:
                raise AgenticControlError(
                    "E_INCIDENT_INTENT", "retry intent differs from retired run"
                )
        elif previous_binding is None and not item.get("incident"):
            raise AgenticControlError(
                "E_INCIDENT_INTENT", "prior non-incident run must be resolved"
            )
        return False

    def _validate_launch_run(self, item, owner, phase, binding, run):
        if run is not None:
            self._validate_active_launch_run(run, owner, binding)
            return False
        previous = item.get("last_run")
        if previous is None:
            return False
        return self._validate_previous_launch(item, phase, binding, previous)

    def _observe_launch_phase(self, key, owner, item, payload, binding, driver, run):
        observation = self._observation(driver, binding, payload)
        if self.store.get(key) != item:
            raise AgenticControlError(
                "E_WORKFLOW_FENCED",
                "source or owner epoch changed during driver lookup",
            )
        self._authorized(owner, payload)
        if observation["state"] == "unknown":
            return self._result(
                item, "unknown", "Resolve driver lookup uncertainty before retry"
            )
        if run is not None:
            event = {
                "run_id": run["id"],
                "handle": observation["handle"]
                if observation["handle"] is not None
                else run["handle"],
                "state": observation["state"],
            }
            reconciled = self.store.reconcile_run(key, lambda _run: event)
            return self._result(
                reconciled["item"],
                reconciled["status"],
                "Checkpoint terminal evidence or retain the same live run",
            )
        if observation["state"] != "missing":
            return self._result(
                item, observation["state"], "Observe the existing action; do not launch"
            )
        return None

    def _launch_claimed_phase(self, key, owner, item, payload, binding, driver, ttl):
        claimed = self.store.claim(
            key,
            owner,
            ttl=ttl,
            driver_binding=binding,
            expected_epoch=item["epoch"],
            expected_source_sha256=payload["source_sha256"],
        )["item"]
        try:
            self._authorized(owner, payload)
            if self.store.get(key) != claimed:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED",
                    "source or owner epoch changed before driver launch",
                )
            if claimed["run"]["expires_at"] <= self.store.clock():
                raise AgenticControlError(
                    "E_WORKFLOW_RECOVERY_REQUIRED", "claim expired before driver launch"
                )
            handle = _bounded_text(
                driver.launch(
                    claimed["run"]["id"],
                    binding["action_intent_sha256"],
                    dict(payload),
                ),
                "driver handle",
                512,
            )
            live = self.store.heartbeat(
                key, owner, claimed["run"]["epoch"], ttl=ttl, handle=handle
            )
        except Exception:
            return self._result(
                self.store.get(key),
                "unknown",
                "Reconcile the persisted action intent before retry",
            )
        return self._result(
            live["item"],
            "launched",
            "Observe the registered handle before checkpointing",
        )

    def launch_phase(
        self, key, owner, phase, *, driver_id, policy_sha256, action_sha256, ttl=30
    ):
        """Launch one explicitly requested phase after an action-intent lookup."""
        item, payload, binding, driver, run = self._prepare_launch_phase(
            key, owner, phase, driver_id, policy_sha256, action_sha256
        )
        if self._validate_launch_run(item, owner, phase, binding, run):
            return self._result(
                item,
                "checkpoint_required",
                "Record evidence for the terminal phase",
            )
        observed = self._observe_launch_phase(
            key, owner, item, payload, binding, driver, run
        )
        if observed is not None:
            return observed
        return self._launch_claimed_phase(
            key, owner, item, payload, binding, driver, ttl
        )

    def _checkpoint_run_context(self, snapshot, owner, phase):
        self._phase_allowed(snapshot, phase)
        run = snapshot.get("last_run")
        binding = run.get("driver_binding") if run else None
        if (
            snapshot["run"] is not None
            or not run
            or run.get("terminal_state") != "terminal"
            or run.get("owner") != owner
            or not binding
            or binding.get("phase") != phase
            or run.get("source_sha256") != _sha(snapshot["source"])
        ):
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "matching terminal run required"
            )
        return run, binding

    @staticmethod
    def _checkpoint_expected(snapshot, run, binding, evidence):
        required = {
            "run_id",
            "action_intent_sha256",
            "source_sha256",
            "policy_sha256",
            "outcome",
            "result_sha256",
            "verifier_id",
        }
        if not isinstance(evidence, dict) or set(evidence) != required:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "exact verified phase outcome required"
            )
        for field in (
            "action_intent_sha256",
            "source_sha256",
            "policy_sha256",
            "result_sha256",
        ):
            _agentic_digest(evidence[field], field)
        verifier_id = _id(evidence["verifier_id"], "verifier_id")
        expected = {
            "run_id": run["id"],
            "action_intent_sha256": binding["action_intent_sha256"],
            "source_sha256": _sha(snapshot["source"]),
            "policy_sha256": binding["policy_sha256"],
            "outcome": "succeeded",
            "result_sha256": evidence["result_sha256"],
            "verifier_id": verifier_id,
        }
        if evidence != expected:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "phase outcome binding differs"
            )
        return expected, verifier_id

    @staticmethod
    def _checkpoint_authorization(expected, binding, owner, run):
        return {
            "schema": "factory.incident-checkpoint-authorization.v1",
            **expected,
            "driver_id": binding["driver_id"],
            "owner": owner,
            "owner_epoch": run["epoch"],
        }

    def _verify_checkpoint_source_and_result(
        self, snapshot, phase, expected, verifier_id, owner, authorization
    ):
        self._authorized(owner, authorization)
        current_source = _runtime_source(
            self.source_observer(dict(snapshot["source"])), self.store.allowed
        )
        if current_source != snapshot["source"]:
            raise AgenticControlError(
                "E_INCIDENT_SOURCE", "fresh source differs from checkpoint source"
            )
        verifier = self.phase_verifiers.get(phase, {}).get(verifier_id)
        if verifier is None:
            raise AgenticControlError(
                "E_INCIDENT_TRUST", "phase verifier is not registered"
            )
        try:
            verified = verifier(dict(expected))
        except Exception as error:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "registered phase verifier failed"
            ) from error
        if not isinstance(verified, dict) or verified != expected:
            raise AgenticControlError(
                "E_INCIDENT_EVIDENCE", "registered verifier did not confirm success"
            )

    @staticmethod
    def _checkpoint_record(phase, run, binding, expected, verifier_id):
        checkpoint = {
            "phase": phase,
            "source_sha256": run["source_sha256"],
            "policy_sha256": binding["policy_sha256"],
            "action_sha256": binding["action_sha256"],
            "action_intent_sha256": binding["action_intent_sha256"],
            "result_sha256": expected["result_sha256"],
            "verifier_id": verifier_id,
            "driver_id": binding["driver_id"],
            "run_id": run["id"],
            "owner_epoch": run["epoch"],
        }
        checkpoint["checkpoint_sha256"] = _sha(checkpoint)
        return checkpoint

    def _persist_checkpoint(
        self, key, owner, snapshot, authorization, checkpoint, phase
    ):
        with self.store._connect() as db:
            item = self.store._read(db, key)
            if item != snapshot:
                raise AgenticControlError(
                    "E_WORKFLOW_FENCED", "incident changed before checkpoint"
                )
            self._authorized(owner, authorization)
            item.setdefault("incident", {"checkpoints": []})["checkpoints"].append(
                checkpoint
            )
            item["attempts"] = 0
            self.store._write(db, item, "incident_checkpoint_" + phase)
        return item

    def checkpoint(self, key, owner, phase, evidence):
        """Persist evidence only after a registered host verifier confirms success."""
        snapshot = self.store.get(key)
        run, binding = self._checkpoint_run_context(snapshot, owner, phase)
        expected, verifier_id = self._checkpoint_expected(
            snapshot, run, binding, evidence
        )
        authorization = self._checkpoint_authorization(expected, binding, owner, run)
        self._verify_checkpoint_source_and_result(
            snapshot, phase, expected, verifier_id, owner, authorization
        )
        checkpoint = self._checkpoint_record(phase, run, binding, expected, verifier_id)
        item = self._persist_checkpoint(
            key, owner, snapshot, authorization, checkpoint, phase
        )
        status = "pending_review" if phase == "review" else "checkpointed"
        return self._result(
            item,
            status,
            "Human review is required"
            if phase == "review"
            else "Explicitly request the next phase",
        )
