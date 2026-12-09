"""Proof-carrying PR evidence for Factoryline.

The proof layer turns existing receipts into a hash-linked trace. It does not
invent a new verdict: it makes the verdict replayable, tamper-evident, and easy
to summarize for humans.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from . import canonical_ascii_json_compat_bytes as _canonical_encode
from .attribution import rollup_attributions
from .contract import LAYOUT, MODULES, Receipt, ensure_layout
from .meter import summarize
from .protocol import (
    CHALLENGE_SCHEMA,
    DEFAULT_CHAIN,
    PASSPORT_SCHEMA,
    assembly_stage_order as _stage_order,
)
from .attribution import assert_build_metadata_locations
from . import file_sha256 as _sha256
from . import sha256_hex as _sha256_bytes

TRACE_SCHEMA = "factoryline.proof_trace.v1"


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(Path(path).read_bytes())


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve())).replace("\\", "/")
    except ValueError:
        return str(path)


def _coerce_paths(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, Path)):
        return [str(value)]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_coerce_paths(item))
        return out
    return []


def _declared_paths(container: object) -> list[str]:
    if not isinstance(container, dict):
        return []
    out: list[str] = []
    for key, value in container.items():
        if "path" in key or key in {"file", "files", "artifact", "artifacts"}:
            out.extend(_coerce_paths(value))
        elif isinstance(value, dict):
            out.extend(_declared_paths(value))
    return out


def _artifact_hashes(root: Path, receipt: Receipt) -> list[dict]:
    artifacts: list[dict] = []
    for kind, container in (("input", receipt.inputs), ("output", receipt.outputs)):
        for raw in _declared_paths(container):
            path = Path(raw)
            if not path.is_absolute():
                path = root / path
            if path.is_file():
                artifacts.append(
                    {
                        "kind": kind,
                        "path": _rel(path, root),
                        "sha256": _sha256_file(path),
                    }
                )
    return sorted(artifacts, key=lambda item: (item["kind"], item["path"]))


def _load_latest_receipts(root: Path, feature: str) -> list[dict]:
    receipt_dir = root / LAYOUT["receipts"]
    latest: dict[tuple[str, str], tuple[float, Path, Receipt, dict]] = {}
    for path in receipt_dir.glob(f"*-{feature}-*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            receipt = Receipt.from_dict(payload)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        key = (receipt.module, receipt.stage)
        current = latest.get(key)
        if current is None or path.stat().st_mtime >= current[0]:
            latest[key] = (path.stat().st_mtime, path, receipt, payload)

    rows = []
    for _, path, receipt, payload in latest.values():
        rows.append(
            {
                "path": path,
                "receipt": receipt,
                "payload": payload,
                "order": _stage_order(receipt.module, receipt.stage)[0],
            }
        )
    return sorted(
        rows,
        key=lambda row: (row["order"], row["receipt"].module, row["receipt"].stage),
    )


def _stage_command(feature: str, module: str, stage: str) -> str | None:
    normalized = stage.replace("_", "-")
    for chain_module, args in DEFAULT_CHAIN:
        if chain_module == module and args[0].replace("_", "-") == normalized:
            cli = MODULES[module]["cli"]
            rendered = [part.replace("{f}", feature) for part in args]
            return f"{cli} {' '.join(rendered)}"
    return None


def build_trace(root: Path, feature: str, *, out: Path | None = None) -> dict:
    """Build and persist a tamper-evident trace from latest feature receipts."""
    root = Path(root)
    ensure_layout(root)
    rows = _load_latest_receipts(root, feature)
    if not rows:
        raise ValueError(
            f"no receipts found for feature {feature!r}; a proof trace cannot certify an empty run"
        )
    stages_for_rollup = []
    nodes = []
    previous_hash = "0" * 64

    for row in rows:
        receipt = row["receipt"]
        path = row["path"]
        artifacts = _artifact_hashes(root, receipt)
        receipt_hash = _sha256_file(path)
        node_core = {
            "module": receipt.module,
            "stage": receipt.stage,
            "ok": receipt.ok,
            "receipt_path": _rel(path, root),
            "receipt_sha256": receipt_hash,
            "artifacts": artifacts,
            "previous_hash": previous_hash,
        }
        node_hash = _sha256_bytes(_canonical(node_core))
        previous_hash = node_hash
        nodes.append(
            {
                **node_core,
                "order": row["order"],
                "ts": receipt.ts,
                "meter": asdict(receipt.meter),
                "attribution": receipt.attribution,
                "command": _stage_command(feature, receipt.module, receipt.stage),
                "node_sha256": node_hash,
            }
        )
        stages_for_rollup.append(
            {
                "module": receipt.module,
                "stage": receipt.stage,
                "status": "ok" if receipt.ok else "failed",
                "attribution": receipt.attribution,
            }
        )

    rollup = rollup_attributions(stages_for_rollup)
    trace_core = {
        "schema": TRACE_SCHEMA,
        "feature": feature,
        "root": str(root.resolve()),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "chain_head": previous_hash,
        "nodes": nodes,
        "rollup": rollup,
        "meter": summarize(root),
        "guarantees": {
            "hash_linked_receipts": True,
            "stage_order": "canonical DEFAULT_CHAIN order",
            "h0_boundary": "build metadata must stay out of registry artifacts",
        },
    }
    trace_hash = _sha256_bytes(_canonical(trace_core))
    trace = {**trace_core, "trace_sha256": trace_hash}

    if out is None:
        out = root / LAYOUT["state"] / "traces" / f"{feature}.trace.json"
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(trace, indent=2, sort_keys=True), encoding="utf-8")
    trace["trace_path"] = _rel(out, root)
    return trace


def load_trace(path: Path) -> dict:
    """Load a proof trace JSON object from disk without inferring missing evidence."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _stage_order_errors(node: dict, previous_order: int) -> tuple[int, list[str]]:
    errors: list[str] = []
    canonical_order = _stage_order(node["module"], node["stage"])[0]
    if node.get("order") != canonical_order:
        errors.append(f"stage order mismatch: {node['module']}:{node['stage']}")
    if canonical_order < previous_order:
        errors.append(f"stage order regression: {node['module']}:{node['stage']}")
    return canonical_order, errors


def _resolved_trace_path(root: Path, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        return root / path
    return path


def _verify_artifact_paths(root: Path, node: dict) -> list[str]:
    errors: list[str] = []
    for artifact in node.get("artifacts", []):
        path = _resolved_trace_path(root, artifact["path"])
        if not path.exists():
            errors.append(f"missing artifact: {artifact['path']}")
        elif _sha256_file(path) != artifact.get("sha256"):
            errors.append(f"artifact hash mismatch: {artifact['path']}")
    return errors


def _verify_receipt_path(root: Path, node: dict) -> tuple[bool, list[str]]:
    path = _resolved_trace_path(root, node["receipt_path"])
    if not path.exists():
        return False, [f"missing receipt: {node['receipt_path']}"]
    if _sha256_file(path) != node.get("receipt_sha256"):
        return True, [f"receipt hash mismatch: {node['receipt_path']}"]
    return True, []


def _node_core(node: dict, previous_hash: str) -> dict:
    return {
        "module": node["module"],
        "stage": node["stage"],
        "ok": node["ok"],
        "receipt_path": node["receipt_path"],
        "receipt_sha256": node["receipt_sha256"],
        "artifacts": node.get("artifacts", []),
        "previous_hash": previous_hash,
    }


def _verify_trace_nodes(trace: dict, trace_root: Path) -> tuple[list[str], str]:
    errors: list[str] = []
    previous_hash = "0" * 64
    previous_order = -1
    for node in trace.get("nodes", []):
        canonical_order, order_errors = _stage_order_errors(node, previous_order)
        errors.extend(order_errors)
        previous_order = canonical_order
        receipt_exists, receipt_errors = _verify_receipt_path(trace_root, node)
        errors.extend(receipt_errors)
        if not receipt_exists:
            continue
        errors.extend(_verify_artifact_paths(trace_root, node))
        node_hash = _sha256_bytes(_canonical(_node_core(node, previous_hash)))
        if node_hash != node.get("node_sha256"):
            errors.append(f"node hash mismatch: {node['module']}:{node['stage']}")
        previous_hash = node_hash
    return errors, previous_hash


def _trace_digest_errors(trace: dict, previous_hash: str) -> list[str]:
    errors: list[str] = []
    if previous_hash != trace.get("chain_head"):
        errors.append("chain head mismatch")
    trace_core = {
        key: value
        for key, value in trace.items()
        if key not in {"trace_sha256", "trace_path"}
    }
    if _sha256_bytes(_canonical(trace_core)) != trace.get("trace_sha256"):
        errors.append("trace hash mismatch")
    return errors


def _trace_structure_errors(trace: dict) -> list[str]:
    errors: list[str] = []
    if trace.get("schema") != TRACE_SCHEMA:
        errors.append(f"unsupported trace schema: {trace.get('schema')!r}")
    if not trace.get("nodes"):
        errors.append("trace contains no proof nodes")
    return errors


def _trace_result(trace_path: Path, trace: dict, errors: list[str]) -> dict:
    return {
        "trace": str(trace_path),
        "feature": trace.get("feature"),
        "valid": not errors,
        "errors": errors,
        "chain_head": trace.get("chain_head"),
        "trace_sha256": trace.get("trace_sha256"),
        "nodes_verified": len(trace.get("nodes", [])) if not errors else None,
    }


def verify_trace(trace_path: Path, *, root: Path | None = None) -> dict:
    """Verify trace hash chain, receipt hashes, artifact hashes, and H=0 boundary."""
    trace_path = Path(trace_path)
    trace = load_trace(trace_path)
    trace_root = Path(root or trace.get("root") or trace_path.parent)
    errors = _trace_structure_errors(trace)
    node_errors, previous_hash = _verify_trace_nodes(trace, trace_root)
    errors.extend(node_errors)
    errors.extend(_trace_digest_errors(trace, previous_hash))

    try:
        assert_build_metadata_locations(trace_root)
    except ValueError as exc:
        errors.append(f"H=0 boundary violation: {exc}")

    return _trace_result(trace_path, trace, errors)


def risk_for_paths(paths: Iterable[str]) -> dict:
    """Map changed paths to invalidated factory guarantees and rerun stages."""
    stage_reasons: dict[tuple[str, str], set[str]] = {}
    path_entries = []
    for raw in paths:
        # Preserve dotfiles and hidden directories in the evidence presented
        # to users; `.github/...` is not the same path as `github/...`.
        path = raw.replace("\\", "/").removeprefix("./")
        stages: list[tuple[str, str, str]] = []
        if path.startswith(("specs/", "plans/", "handoff/")):
            stages.extend(
                [
                    ("specline", "strict", "spec contract changed"),
                    (
                        "specline",
                        "verify-validators",
                        "spec validator coverage changed",
                    ),
                    ("specline", "gate", "sealed spec evidence changed"),
                    ("forgeline", "architect", "architecture may need regeneration"),
                    ("forgeline", "review", "architecture review may be stale"),
                    ("forgeline", "arch-gate", "architecture gate may be stale"),
                    (
                        "forgeline",
                        "verify-tests",
                        "test instrument must match new spec",
                    ),
                    ("forgeline", "smoke", "runtime evidence may be stale"),
                ]
            )
        elif path.endswith(".ssat.yaml") or "ssat" in path:
            stages.extend(
                [
                    ("forgeline", "architect", "SSAT scaffold changed"),
                    ("forgeline", "review", "SSAT review may be stale"),
                    ("forgeline", "arch-gate", "SSAT gate may be stale"),
                    (
                        "forgeline",
                        "verify-tests",
                        "stub identity and hollow-test proof changed",
                    ),
                    ("forgeline", "smoke", "runtime evidence may be stale"),
                ]
            )
        elif path.startswith("smoke/"):
            stages.extend(
                [
                    ("forgeline", "verify-tests", "smoke instrument changed"),
                    ("forgeline", "smoke", "runtime smoke evidence changed"),
                ]
            )
        elif path.startswith("slices/"):
            stages.extend(
                [
                    ("forgeline", "smoke", "implementation behavior changed"),
                    (
                        "forgeline",
                        "ship",
                        "shipping receipt must reflect new implementation",
                    ),
                ]
            )
        elif path.startswith(("registry/", "registry_store/")):
            stages.extend(
                [
                    ("hsf", "compile", "compiled artifact changed"),
                ]
            )
        elif path.endswith((".md", ".rst", ".txt")):
            stages.extend(
                [
                    ("factoryline", "evidence", "public evidence/docs changed"),
                ]
            )
        else:
            stages.extend(
                [
                    (
                        "specline",
                        "strict",
                        "unknown change; safest minimal entry is input contract",
                    ),
                    (
                        "specline",
                        "verify-validators",
                        "unknown change may affect validator coverage",
                    ),
                    ("forgeline", "smoke", "unknown change may affect behavior"),
                ]
            )

        for module, stage, reason in stages:
            stage_reasons.setdefault((module, stage), set()).add(reason)
        path_entries.append(
            {
                "path": path,
                "invalidates": [
                    {"module": module, "stage": stage, "reason": reason}
                    for module, stage, reason in stages
                ],
            }
        )

    ordered = [
        {
            "module": module,
            "stage": stage,
            "reasons": sorted(reasons),
        }
        for (module, stage), reasons in sorted(
            stage_reasons.items(), key=lambda item: _stage_order(*item[0])
        )
    ]
    return {"paths": path_entries, "rerun_stages": ordered}


def replay_plan(trace: dict, changed_paths: Iterable[str]) -> dict:
    """Plan the minimal canonical-stage replay implied by changed paths."""
    risk = risk_for_paths(changed_paths)
    feature = trace["feature"]
    commands = []
    for item in risk["rerun_stages"]:
        command = _stage_command(feature, item["module"], item["stage"])
        commands.append({**item, "command": command})
    return {
        "feature": feature,
        "trace_sha256": trace.get("trace_sha256"),
        "changed_paths": list(changed_paths),
        "commands": commands,
        "note": "Plan only; run these commands after `factory verify-trace` succeeds.",
    }


def execute_replay(plan: dict, *, root: Path) -> dict:
    """Execute a replay plan after the caller has verified the trace."""
    results = []
    for item in plan.get("commands", []):
        command = item.get("command")
        if not command:
            results.append(
                {**item, "status": "skipped", "reason": "no executable command"}
            )
            continue
        proc = subprocess.run(
            command.split(),
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=300,
        )
        results.append(
            {
                **item,
                "status": "ok" if proc.returncode == 0 else "failed",
                "returncode": proc.returncode,
                "log_tail": (proc.stdout + proc.stderr)[-1200:],
            }
        )
        if proc.returncode != 0:
            break
    return {
        "feature": plan["feature"],
        "trace_sha256": plan.get("trace_sha256"),
        "executed": True,
        "results": results,
        "ok": all(item.get("status") in {"ok", "skipped"} for item in results),
    }


def export_attestations(trace: dict, *, out_dir: Path) -> dict:
    """Export unsigned in-toto/SLSA-shaped statements for a proof trace."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    subjects = [
        {
            "name": artifact["path"],
            "digest": {"sha256": artifact["sha256"]},
        }
        for node in trace.get("nodes", [])
        for artifact in node.get("artifacts", [])
    ]
    if not subjects:
        subjects = [
            {
                "name": f"{trace['feature']}.trace.json",
                "digest": {"sha256": trace["trace_sha256"]},
            }
        ]

    in_toto = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://code-factory.dev/proof-carrying-pr/v1",
        "predicate": {
            "feature": trace["feature"],
            "trace_sha256": trace["trace_sha256"],
            "chain_head": trace["chain_head"],
            "earliest_failing_stage": trace.get("rollup", {}).get(
                "earliest_failing_stage"
            ),
            "stage_count": len(trace.get("nodes", [])),
            "verified_by": "factory verify-trace",
        },
    }
    slsa = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://code-factory.dev/buildtypes/proof-carrying-pr/v1",
                "externalParameters": {
                    "feature": trace["feature"],
                    "factory_trace_sha256": trace["trace_sha256"],
                },
                "internalParameters": {
                    "stage_order": trace.get("guarantees", {}).get("stage_order"),
                },
            },
            "runDetails": {
                "builder": {"id": "pkg:github/zrk222/code-factory"},
                "metadata": {
                    "invocationId": trace["chain_head"],
                    "startedOn": trace.get("generated_at"),
                    "finishedOn": trace.get("generated_at"),
                },
            },
        },
    }

    outputs = {
        "in_toto": out_dir / f"{trace['feature']}.intoto.statement.json",
        "slsa": out_dir / f"{trace['feature']}.slsa.provenance.json",
    }
    outputs["in_toto"].write_text(
        json.dumps(in_toto, indent=2, sort_keys=True), encoding="utf-8"
    )
    outputs["slsa"].write_text(
        json.dumps(slsa, indent=2, sort_keys=True), encoding="utf-8"
    )
    return {key: str(path) for key, path in outputs.items()}


def git_changed_paths(root: Path, base: str) -> list[str]:
    """Return every reviewable local path from a Git base and working tree.

    The branch delta alone is not an IDE user's current diff.  Include tracked
    unstaged changes, index changes, and non-ignored untracked files so an
    analysis-only review can account for the exact local work a developer sees.
    A missing base still fails closed rather than silently narrowing the scope.
    """
    commands = (
        ["git", "diff", "--name-only", f"{base}...HEAD"],
        ["git", "diff", "--name-only"],
        ["git", "diff", "--cached", "--name-only"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    )
    paths: set[str] = set()
    for command in commands:
        proc = subprocess.run(
            command,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip())
        paths.update(line.strip() for line in proc.stdout.splitlines() if line.strip())
    return sorted(paths)


def public_evidence(
    root: Path, feature: str, *, trace_path: Path | None = None
) -> dict:
    """Create a public-safe proof summary from a trace."""
    root = Path(root)
    if trace_path is None:
        trace_path = root / LAYOUT["state"] / "traces" / f"{feature}.trace.json"
    trace = load_trace(trace_path)
    verification = verify_trace(trace_path, root=root)
    stages = []
    for node in trace.get("nodes", []):
        attr = node.get("attribution") or {}
        stages.append(
            {
                "stage": f"{node['module']}:{node['stage']}",
                "ok": node["ok"],
                "receipt_sha256": node["receipt_sha256"],
                "rate": attr.get("rate"),
                "dominant_failure_class": attr.get("dominant_failure_class"),
            }
        )
    return {
        "feature": feature,
        "trace_sha256": trace.get("trace_sha256"),
        "chain_head": trace.get("chain_head"),
        "verified": verification["valid"],
        "verification_errors": verification["errors"],
        "earliest_failing_stage": trace.get("rollup", {}).get("earliest_failing_stage"),
        "recommended_edit_class": trace.get("rollup", {}).get("recommended_edit_class"),
        "stages": stages,
        "meter": trace.get("meter"),
        "scope_limits": [
            "Public evidence omits raw logs and private receipt payloads.",
            "Token savings are measured only when modules report token counts; otherwise they remain labeled as a model.",
        ],
    }


def _public_stage_lines(stages: list[dict]) -> list[str]:
    """Render each recorded stage verdict without inferring missing results."""
    lines = []
    for stage in stages:
        verdict = "ok" if stage["ok"] else "failed"
        failure = stage.get("dominant_failure_class") or "-"
        rate = "-" if stage.get("rate") is None else stage["rate"]
        lines.append(f"{stage['stage']:<28} {verdict:<7} rate={rate} class={failure}")
    return lines


def _public_meter_lines(meter: dict) -> list[str]:
    """Render measured cost values only when a meter was supplied."""
    if not meter:
        return []
    return [
        "",
        "COST / TOKEN MODEL",
        "-" * 52,
        f"stages measured      : {meter.get('stages_measured')}",
        f"build wall ms        : {meter.get('build_wall_ms')}",
        f"tokens saved         : {meter.get('tokens_saved')}",
        f"percent saved        : {meter.get('pct_tokens_saved')}%",
    ]


def public_evidence_text(evidence: dict) -> str:
    """Render public evidence as human-readable Markdown without inventing claims."""
    status = "verified" if evidence["verified"] else "not verified"
    lines = [
        "PROOF-CARRYING PR EVIDENCE",
        "-" * 52,
        f"feature              : {evidence['feature']}",
        f"trace_sha256         : {evidence['trace_sha256']}",
        f"chain_head           : {evidence['chain_head']}",
        f"verification         : {status}",
        f"earliest failure     : {evidence.get('earliest_failing_stage') or 'none'}",
        f"recommended edit     : {evidence.get('recommended_edit_class') or 'none'}",
        "",
        "STAGES",
        "-" * 52,
    ]
    lines.extend(_public_stage_lines(evidence["stages"]))
    lines.extend(_public_meter_lines(evidence.get("meter") or {}))
    if evidence["verification_errors"]:
        lines.extend(["", "VERIFICATION ERRORS", "-" * 52])
        lines.extend(f"- {error}" for error in evidence["verification_errors"])
    lines.extend(["", "SCOPE LIMITS", "-" * 52])
    lines.extend(f"- {limit}" for limit in evidence["scope_limits"])
    return "\n".join(lines)


def challenge_trace(trace_path: Path, root: Path | None = None) -> dict:
    """Mutate a proof trace and report whether each invalid variant is rejected."""
    trace_path = Path(trace_path)
    trace = load_trace(trace_path)
    baseline = verify_trace(trace_path, root=root)
    mutations = []
    variants = []

    empty = deepcopy(trace)
    empty["nodes"] = []
    variants.append(("empty_trace", empty))

    bad_hash = deepcopy(trace)
    if bad_hash.get("nodes"):
        bad_hash["nodes"][0]["receipt_sha256"] = "0" * 64
    variants.append(("receipt_hash_tamper", bad_hash))

    if len(trace.get("nodes", [])) > 1:
        reordered = deepcopy(trace)
        reordered["nodes"] = list(reversed(reordered["nodes"]))
        variants.append(("stage_reorder", reordered))

    with tempfile.TemporaryDirectory(prefix="factory-challenge-") as temp:
        for name, variant in variants:
            path = Path(temp) / f"{name}.json"
            path.write_text(json.dumps(variant, indent=2), encoding="utf-8")
            result = verify_trace(path, root=root)
            mutations.append(
                {
                    "unit": name,
                    "killed": not result["valid"],
                    "evidence": "; ".join(result["errors"])
                    if result["errors"]
                    else "mutant incorrectly verified",
                }
            )
    killed = sum(bool(item["killed"]) for item in mutations)
    return {
        "schema": "factory.challenge.v1",
        "brick": "factoryline",
        "feature": trace.get("feature"),
        "stage": "proof_integrity_counterfactual",
        "passed": baseline["valid"] and killed == len(mutations),
        "mutants_total": len(mutations),
        "mutants_killed": killed,
        "mutations": mutations,
    }


def _canonical(payload: object) -> bytes:
    return _canonical_encode(payload)


def _safe_label(value: object) -> str:
    return str(value).replace('"', "'").replace("\n", " ")


def mermaid_for(passport: dict) -> str:
    """Render a compact Mermaid proof-chain graph from a passport payload."""
    lines = [
        "flowchart LR",
        '    A["Intent / PRD"] --> B["Real build + gates"]',
        '    A --> C["Counterfactual challenges"]',
    ]
    challenge_nodes = []
    for index, challenge in enumerate(passport.get("challenges", []), 1):
        node = f"C{index}"
        challenge_nodes.append(node)
        label = _safe_label(
            f"{challenge['brick']}: {challenge['mutants_killed']}/{challenge['mutants_total']} rejected"
        )
        lines.append(f'    C --> {node}["{label}"]')
    if challenge_nodes:
        for node in challenge_nodes:
            lines.append(f'    {node} --> P["Factory Passport"]')
    else:
        lines.append('    C --> P["Factory Passport"]')
    lines.extend(
        [
            "    B --> P",
            '    P --> G["GitHub PR summary + badge + attestations"]',
        ]
    )
    return "\n".join(lines) + "\n"


def _badge(passport: dict) -> str:
    killed = sum(item["mutants_killed"] for item in passport["challenges"])
    total = sum(item["mutants_total"] for item in passport["challenges"])
    status = "verified" if passport["verified"] else "blocked"
    color = "#2ea44f" if passport["verified"] else "#b42318"
    label = f"factory passport | {status} | {killed}/{total} sabotages rejected"
    width = max(420, len(label) * 7 + 24)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="32" role="img" aria-label="{label}">
<rect width="{width}" height="32" fill="#20242c"/><rect x="145" width="{width - 145}" height="32" fill="{color}"/>
<text x="12" y="21" fill="white" font-family="Verdana,sans-serif" font-size="12">factory passport</text>
<text x="157" y="21" fill="white" font-family="Verdana,sans-serif" font-size="12">{status} | {killed}/{total} sabotages rejected</text>
</svg>\n'''


def build_passport(
    root: Path, feature: str, trace_path: Path, challenge_paths: list[Path]
) -> dict:
    """Build a hash-bound feature passport from trace and challenge evidence."""
    root = Path(root)
    trace_path = Path(trace_path)
    verification = verify_trace(trace_path, root=root)
    if not verification["valid"]:
        raise ValueError(
            "trace verification failed: " + "; ".join(verification["errors"])
        )
    challenges = []
    for path in challenge_paths:
        path = Path(path)
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("schema") != CHALLENGE_SCHEMA:
            raise ValueError(f"unsupported challenge schema in {path}")
        if payload.get("feature") not in {None, feature}:
            raise ValueError(f"challenge feature mismatch in {path}")
        total = int(payload.get("mutants_total", 0))
        killed = int(payload.get("mutants_killed", 0))
        passed = bool(payload.get("passed")) and total > 0 and killed == total
        challenges.append(
            {
                "brick": payload["brick"],
                "stage": payload.get("stage", "challenge"),
                "passed": passed,
                "mutants_total": total,
                "mutants_killed": killed,
                "receipt_path": str(path.resolve()),
                "receipt_sha256": _sha256(path),
            }
        )
    if not challenges:
        raise ValueError("at least one counterfactual challenge receipt is required")
    challenge_keys = [(item["brick"], item["stage"]) for item in challenges]
    if len(set(challenge_keys)) != len(challenge_keys):
        raise ValueError("duplicate challenge brick/stage receipts are not allowed")
    trace = load_trace(trace_path)
    verified = all(item["passed"] for item in challenges)
    core = {
        "schema": PASSPORT_SCHEMA,
        "feature": feature,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "trace_path": str(trace_path.resolve()),
        "trace_sha256": trace["trace_sha256"],
        "trace_nodes": len(trace["nodes"]),
        "challenges": challenges,
        "verified": verified,
        "scope": "proofs observed gates and counterfactual rejection; it does not replace human release authority",
    }
    passport = {**core, "passport_sha256": hashlib.sha256(_canonical(core)).hexdigest()}
    out_dir = root / ".factory" / "passports"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{feature}.passport.json"
    mmd_path = out_dir / f"{feature}.passport.mmd"
    svg_path = out_dir / f"{feature}.passport.svg"
    json_path.write_text(
        json.dumps(passport, indent=2, sort_keys=True), encoding="utf-8"
    )
    mmd_path.write_text(mermaid_for(passport), encoding="utf-8")
    svg_path.write_text(_badge(passport), encoding="utf-8")
    return {
        **passport,
        "paths": {
            "json": str(json_path),
            "mermaid": str(mmd_path),
            "badge": str(svg_path),
        },
    }


def verify_passport(path: Path) -> dict:
    """Verify a passport's schema, bound artifacts, and internal content digest."""
    path = Path(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    errors = []
    if payload.get("schema") != PASSPORT_SCHEMA:
        errors.append("unsupported passport schema")
    core = {
        key: value
        for key, value in payload.items()
        if key not in {"passport_sha256", "paths"}
    }
    if hashlib.sha256(_canonical(core)).hexdigest() != payload.get("passport_sha256"):
        errors.append("passport hash mismatch")
    for item in payload.get("challenges", []):
        receipt = Path(item["receipt_path"])
        if not receipt.exists():
            errors.append(f"missing challenge receipt: {receipt}")
        elif _sha256(receipt) != item.get("receipt_sha256"):
            errors.append(f"challenge receipt hash mismatch: {receipt}")
    trace_path = Path(payload.get("trace_path", ""))
    if not trace_path.exists():
        errors.append(f"missing trace: {trace_path}")
    else:
        trace_result = verify_trace(trace_path)
        errors.extend(trace_result["errors"])
        if load_trace(trace_path).get("trace_sha256") != payload.get("trace_sha256"):
            errors.append("passport trace hash mismatch")
    if not payload.get("challenges"):
        errors.append("passport contains no challenge receipts")
    if not payload.get("verified"):
        errors.append("passport verdict is blocked")
    return {
        "valid": not errors,
        "errors": errors,
        "feature": payload.get("feature"),
        "passport_sha256": payload.get("passport_sha256"),
    }


DEFAULT_POLICY = {
    "schema": "factory.policy.v1",
    "risk": {
        "default": "supervised",
        "require_human_approval_for": [
            "security",
            "auth",
            "billing",
            "production-deploy",
        ],
    },
    "quality": {
        "require_hollow_tests": True,
        "require_hollow_validators": True,
        "min_goldens": 1.0,
        "max_complexity_delta": 10,
    },
    "tokens": {
        "require_meter": True,
        "max_estimated_cost_usd": 5.0,
    },
    "design": {
        "purpose_profile": "developer",
        "require_prestige_audit": True,
    },
    "release": {
        "require_clean_install": True,
        "require_license": True,
        "require_ci": True,
    },
}


def write_policy(root: Path, *, force: bool = False) -> Path:
    """Write the default optimizer policy, refusing replacement unless forced."""
    root = Path(root)
    path = root / "factory.policy.json"
    if path.exists() and not force:
        return path
    path.write_text(json.dumps(DEFAULT_POLICY, indent=2), encoding="utf-8")
    return path


def _git_current_branch(root: Path) -> str | None:
    proc = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _changed_paths(
    root: Path, base: str, explicit: list[str] | None = None
) -> list[str]:
    if explicit:
        return explicit
    try:
        return git_changed_paths(root, base)
    except RuntimeError:
        proc = subprocess.run(
            ["git", "diff", "--name-only"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def pr_pack(
    root: Path, feature: str, *, trace_path: Path | None = None, out: Path | None = None
) -> dict:
    """Write a reviewer packet with public-safe proof and meter nuance."""
    root = Path(root)
    ensure_layout(root)
    if trace_path is None:
        trace_path = root / LAYOUT["state"] / "traces" / f"{feature}.trace.json"
    evidence = public_evidence(root, feature, trace_path=trace_path)
    meter = summarize(root)
    packet = {
        "schema": "factory.pr_pack.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "feature": feature,
        "branch": _git_current_branch(root),
        "evidence": evidence,
        "meter": meter,
        "review_contract": {
            "no_hand_copied_metrics": True,
            "deterministic_gates_before_ai_review": True,
            "auto_merge": False,
        },
    }
    if out is None:
        out = root / LAYOUT["state"] / "pr-packs" / f"{feature}.PR_EVIDENCE.md"
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# PR Evidence: {feature}",
        "",
        public_evidence_text(evidence),
        "",
        "## Review Contract",
        "",
        "- Metrics come from receipts, traces, or command output.",
        "- Deterministic gates run before AI review loops.",
        "- Auto-merge is intentionally out of scope.",
    ]
    out.write_text("\n".join(lines), encoding="utf-8")
    packet["packet_path"] = str(out)
    return packet


def optimize_pr(
    root: Path,
    *,
    base: str = "main",
    changed: list[str] | None = None,
    feature: str | None = None,
) -> dict:
    """Create a bounded PR hardening plan from the current diff."""
    root = Path(root)
    paths = _changed_paths(root, base, changed)
    risk = risk_for_paths(paths)
    needs_design = any(
        path.endswith((".html", ".css", ".tsx", ".jsx", ".vue", ".svelte"))
        for path in paths
    )
    needs_release = any(
        Path(path).name
        in {"pyproject.toml", "package.json", "uv.lock", "requirements.txt"}
        for path in paths
    )
    stages = [f"{item['module']}:{item['stage']}" for item in risk["rerun_stages"]]
    if needs_design and "prestige:audit" not in stages:
        stages.append("prestige:audit")
    if needs_design and "quality-harness:verify" not in stages:
        stages.append("quality-harness:verify")
    if needs_release and "factoryline:release-readiness" not in stages:
        stages.append("factoryline:release-readiness")
    return {
        "schema": "factory.optimize_pr.v1",
        "feature": feature,
        "base": base,
        "changed_paths": paths,
        "risk": risk,
        "recommended_stages": stages,
        "loop": {
            "max_iterations": 5,
            "terminal_states": ["ready", "blocked", "approval_required", "stagnated"],
            "authority": "may edit local PR branch; must not merge, publish, deploy, or message externally without approval",
        },
        "next_commands": [
            "factory risk-diff --changed <path>",
            "factory replay <trace> --changed <path>",
            "factory pr-pack <feature>",
        ],
    }
