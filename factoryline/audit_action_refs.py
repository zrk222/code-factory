"""Resolve agent work references without promoting report text to instructions."""

from __future__ import annotations
import weakref
import hashlib

import ast
import gc
import sys
import re
import json
from .worker_budget import _SCAN_STATS, run_scan_child, scan_file_progress
import threading
from collections import Counter, OrderedDict
from contextvars import ContextVar
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from typing import Any
from pathlib import Path

from .failure_guidance import only_untraced_database_gaps
from .runtime_audit_common import canonical_bytes
from .import_context import _declaration_bindings
from .repo_coordination import (
    _STATIC_SCAN_DISK_MAX_ENTRIES,
    _static_scan_cache_dir,
    _read_scan_cache,
    _write_scan_cache,
    _scan_cache_files,
)

from .agent_contract import (
    audit_remediation_packet as audit_remediation_packet,
    _expected_reference as _expected_reference,
    derive_agent_action_references as derive_agent_action_references,
    _bound_report as _bound_report,
    _validate_report_shape as _validate_report_shape,
    _validate_report_contract as _validate_report_contract,
    _validate_report_digest as _validate_report_digest,
    _taxonomy_value as _taxonomy_value,
    _denominator as _denominator,
    resolve_agent_action_reference as resolve_agent_action_reference,
    ACTION_EXECUTION_CONTRACT as ACTION_EXECUTION_CONTRACT,
    _NUMBER_FIELDS as _NUMBER_FIELDS,
    _DENOMINATOR_STATES as _DENOMINATOR_STATES,
    _CODE_RULES as _CODE_RULES,
)
from . import import_context
from .import_context import binding_walker_epoch
from .import_context import prepared_security_snapshot_batch, with_discarded_sources
from .runtime_audit_common import RuntimeAuditError
from collections import defaultdict
from contextlib import ExitStack
from types import MappingProxyType
import os

_canonical = canonical_bytes


def _security_scan_hash(value: Any, *, ensure_ascii: bool) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=ensure_ascii,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def security_scan_pytest_collection_snapshot(
    root: Path, *, security_only: bool = False
) -> dict[str, Any]:
    """Capture effective pytest collection settings without executing project code."""
    from .pytest_collection_audit import _pytest_collection_config

    patterns, identity = _pytest_collection_config(
        Path(root).resolve(), allow_unknown=security_only
    )
    return {**identity, "patterns": sorted(patterns)}


def _capture_security_scan_collection(root, security_only):
    try:
        return security_scan_pytest_collection_snapshot(
            root, security_only=security_only
        )
    except Exception:
        return None


def _bind_security_scan_collection_observation(
    report,
    before,
    after,
    *,
    scan_identity=None,
    final=None,
    final_checked=False,
    strict_transaction=False,
):
    """Bind collection observations into a report before its independent seal."""
    prepared = deepcopy(report)
    oracle = prepared.get("oracle_context")
    if not isinstance(oracle, dict):
        raise ValueError("security scan oracle context is malformed")
    if scan_identity is None:
        scan_identity = oracle.get("static_pytest_collection")
    scan_matches = not strict_transaction or (
        isinstance(scan_identity, dict)
        and isinstance(before, dict)
        and {key: value for key, value in before.items() if key != "patterns"}
        == scan_identity
    )
    previous = oracle.get("pytest_collection")
    prior_state = previous.get("capture_state") if isinstance(previous, dict) else None
    prior_drift = prior_state == "changed_during_scan"
    diverged = (
        prior_drift
        or isinstance(before, dict)
        and isinstance(after, dict)
        and before != after
        or strict_transaction
        and isinstance(before, dict)
        and isinstance(scan_identity, dict)
        and not scan_matches
        or final_checked
        and isinstance(final, dict)
        and isinstance(after, dict)
        and final != after
    )
    stable = (
        isinstance(before, dict)
        and isinstance(after, dict)
        and before == after
        and scan_matches
        and (not strict_transaction or isinstance(scan_identity, dict))
        and (not final_checked or isinstance(final, dict) and final == after)
        and not prior_drift
    )
    capture_state = (
        "stable_pre_post"
        if stable
        else "changed_during_scan"
        if diverged
        else "collection_unresolved"
    )
    collection = {
        **(after if isinstance(after, dict) else {}),
        "capture_state": capture_state,
        "capture_observations": {
            "before": before,
            **({"scan": scan_identity} if strict_transaction else {}),
            "post_scan": after,
        },
    }
    if final_checked:
        collection["capture_observations"]["final"] = final
    oracle["pytest_collection"] = collection
    configs = oracle.get("configuration_sources")
    if not isinstance(configs, list):
        raise ValueError("security scan configuration manifest is malformed")
    observed = (after, final) if final_checked else (after,)
    for item in observed:
        if (
            isinstance(item, dict)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("sha256"), str)
            and type(item.get("bytes")) is int
        ):
            row = {
                "path": item["path"],
                "sha256": item.get("sha256"),
                "bytes": item.get("bytes"),
            }
            existing_index = next(
                (
                    index
                    for index, existing in enumerate(configs)
                    if isinstance(existing, dict)
                    and existing.get("path") == row["path"]
                ),
                None,
            )
            if existing_index is None:
                configs.append(row)
            else:
                configs[existing_index] = row
            configs.sort(key=lambda item: item.get("path", ""))
    if not stable:
        coverage = prepared.get("audit_coverage")
        source_limit_blocked = (
            oracle.get("mode") == "not_assessed_source_limit"
            or isinstance(coverage, dict)
            and coverage.get("measurement_state") == "blocked"
        )
        if prepared.get("state") != "BLOCKED" or not source_limit_blocked:
            prepared["state"] = "INCOMPLETE"
        reason = (
            "Pytest collection configuration changed during the scan; rerun before relying on coverage."
            if diverged
            else "Pytest collection configuration could not be verified; rerun before relying on coverage."
        )
        prepared["action_summary"] = (
            str(prepared.get("action_summary", "")) + " " + reason
        ).strip()
    prepared["source_manifest_sha256"] = _security_scan_hash(
        {"sources": prepared.get("sources", []), "oracle_context": oracle},
        ensure_ascii=False,
    )
    return prepared


def _security_scan_candidate_payload(
    sources: Any,
    tenant_read_contract: Any,
    oracle_context: Any,
    database_context: Any = None,
    *,
    include_database_context: bool = True,
) -> dict[str, Any]:
    """Return the shared candidate binding payload for a security scan."""
    payload = {
        "sources": sources,
        "tenant_read_contract": tenant_read_contract,
        "oracle_context": oracle_context,
    }
    if include_database_context:
        payload["database_context"] = (
            {} if database_context is None else database_context
        )
    return payload


def _security_scan_report_candidate_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Build the shared candidate payload from a sealed scan report."""
    payload = _security_scan_candidate_payload(
        report.get("sources", []),
        report.get("tenant_read_contract", {}),
        report.get("oracle_context", {}),
        report.get("database_context", {}),
        include_database_context="database_context" in report,
    )
    if "selected_defect_policy" in report:
        decision = report.get("defect_policy_decision")
        payload["selected_defect_policy"] = report["selected_defect_policy"]
        payload["defect_policy_sha256"] = (
            decision.get("policy_sha256") if isinstance(decision, dict) else None
        )
        payload["defect_policy_evidence_sha256"] = (
            decision.get("evidence_sha256") if isinstance(decision, dict) else None
        )
        from .primitive_observation_binding import finding_tier_policy_sha256

        payload["finding_tier_policy_sha256"] = finding_tier_policy_sha256()
    return payload


def _security_scan_state(
    files: list[Path],
    findings: list[dict[str, Any]],
    database_context: dict | None = None,
    coverage: dict | None = None,
) -> str:
    if any(item["severity"] in {"CRITICAL", "HIGH"} for item in findings):
        return "BLOCKED"
    if any(item.get("code") == "QUALITY_UNKNOWN_TEST_ORACLE" for item in findings):
        return "INCOMPLETE"
    if database_context and database_context.get("status") not in {
        "COMPLETE",
        "NOT_APPLICABLE",
    }:
        return "INCOMPLETE"
    if (
        coverage is not None
        and coverage.get("complete") is False
        and coverage.get("measurement_state") != "no_eligible_sources"
    ):
        return "INCOMPLETE"
    if not files:
        return "NO_SOURCES"
    return "FINDINGS" if findings else "CLEAN"


_DATABASE_NOTE_LIMIT = 20


def _database_alone_incomplete(scan, security, database):
    """Any other cause of an incomplete scan rewrites the state or the summary."""
    coverage = security["audit_coverage"]
    return (
        scan["state"] != "BLOCKED"
        and {security["state"], database.get("status")} == {"INCOMPLETE"}
        and security.get("action_summary")
        == _security_scan_action_summary("INCOMPLETE")
        and coverage.get("complete") is True
        and bool(coverage.get("files_audited"))
    )


def database_note(scan: dict) -> dict | None:
    """List untraced details. A visible schema makes a missing table a real problem."""
    security = scan["static_security"]
    database = security.get("database_context") or {}
    gaps = database.get("gaps")
    if not gaps or not _database_alone_incomplete(scan, security, database):
        return None
    if not only_untraced_database_gaps(database):
        return None
    return {"total": len(gaps), "gaps": gaps[:_DATABASE_NOTE_LIMIT]}


def record_database_note(row: dict, scan: dict, policy: str) -> bool:
    """Attach the note to a scan lane. A blocking policy keeps its required action."""
    note = database_note(scan) if row["static_state"] == "INCOMPLETE" else None
    if note and policy != "block" and not row["static_findings"]:
        row["database_note"] = note
        return True
    if note and note["gaps"] == ["database_dialect_confirmation_required"]:
        row["database_dialect_required"] = True
    return False


def _security_scan_action_summary(state: str) -> str:
    if state == "INCOMPLETE":
        return (
            "Some sources or database details could not be verified. "
            "Review the reported coverage gaps and rerun after resolving them."
        )
    if state == "NO_SOURCES":
        return (
            "No eligible Python sources were found; no security conclusions were drawn."
        )
    if state == "CLEAN":
        return "No high-risk static security or quality patterns found."
    return "Resolve each listed finding and rerun this deterministic scan before release review."


def _application_configuration_hashes(class_profiles):
    from .captured_security_audit import _application_configuration_hashes as capture

    return capture(class_profiles)


def _captured_application_source_bytes(
    workspace,
    findings,
    bindings,
    source_bytes,
    *,
    capture_all_sources=False,
    read_source=None,
):
    from .captured_security_audit import _captured_application_source_bytes as capture

    if capture_all_sources and read_source is not None:
        source_bytes = with_discarded_sources(
            workspace, bindings, source_bytes, read_source
        )
    captured = capture(
        workspace,
        findings,
        bindings,
        source_bytes,
        capture_all_sources=capture_all_sources,
    )
    if any(
        row.get("facts", {}).get("disposition") == "TEST_OWNED_APPLICATION_CREDENTIAL"
        for row in findings
    ):
        captured.source_role_capture["fixture_workspace"] = workspace
    return captured


class _ConfigurationProofCapture(dict):
    """Own one provisional proof collector without changing the captured bytes map."""

    def __init__(self, *args, provisional_exclusions=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.provisional_exclusions = provisional_exclusions

    def bind_provisional_exclusions(self, captured, workspace):
        """Bind provisional source points to their captured workspace for replay."""
        if self.provisional_exclusions:
            captured.source_role_capture["fixture_workspace"] = workspace
            captured.source_role_capture["provisional_exclusions"] = tuple(
                sorted(self.provisional_exclusions)
            )


class _CapturedSecuritySources(dict):
    """Keep auxiliary source-role bytes outside the scanner's Python inventory."""

    def __init__(
        self,
        *args,
        source_role_sources=None,
        source_role_bindings=(),
        source_role_workspace=None,
        source_role_capture=None,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.source_role_capture = deepcopy(
            source_role_capture
            or {
                "sources": dict(source_role_sources or {}),
                "bindings": list(source_role_bindings),
                "workspace": source_role_workspace,
            }
        )

    @property
    def source_role_sources(self):
        """Return auxiliary bytes without adding them to the source inventory."""
        return self.source_role_capture.get("sources", {})

    @source_role_sources.setter
    def source_role_sources(self, value):
        """Replace the auxiliary source map used for local verification."""
        self.source_role_capture["sources"] = dict(value or {})

    def update(self, other=(), /, **kwargs):
        """Preserve private capture metadata when merging scan source maps."""
        if isinstance(other, _CapturedSecuritySources):
            self.source_role_capture = deepcopy(other.source_role_capture)
        super().update(other, **kwargs)

    def __deepcopy__(self, memo):
        result = type(self)(
            deepcopy(dict(self), memo),
            source_role_capture=deepcopy(self.source_role_capture, memo),
        )
        memo[id(self)] = result
        return result


class _SourceBoundSecurityReport(dict):
    """Keep captured bytes outside the serializable report for local revalidation."""

    __slots__ = ("_captured_sources", "_source_role_capture", "scan_dispatch")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._captured_sources = ()
        self._source_role_capture = {}
        self.scan_dispatch = None

    def copy(self):
        """Copy public fields while retaining the immutable source capture."""
        result = _SourceBoundSecurityReport(self)
        result._captured_sources = self._captured_sources
        result.scan_dispatch = self.scan_dispatch
        result._source_role_capture = deepcopy(self._source_role_capture)
        return result


def _prepare_security_scan_sources(core, prior_tier_report):
    """Normalize review rows and temporarily expose captured bytes to integrity."""
    core["findings"] = [*core.get("findings", []), *core.pop("context_reviews", [])]
    core.pop("context_review_count", None)
    for row in (prior_tier_report or {}).get("ledger", []):
        row.pop("source_role_review", None)
    captured = core.pop("_primitive_source_bytes", None)
    if captured is None and type(core) is _SourceBoundSecurityReport:
        captured = _CapturedSecuritySources(
            dict(core._captured_sources),
            source_role_capture=core._source_role_capture,
        )
    if captured is not None:
        core["_primitive_source_bytes"] = captured
    return captured


def _preserve_security_scan_incomplete_state(audit, core, prior_state, prior_summary):
    """Prevent resealing from promoting a previously incomplete scan to clean."""
    if prior_state == "INCOMPLETE" and core.get("state") == "CLEAN":
        core["state"] = "INCOMPLETE"
        core["action_summary"] = prior_summary or audit._security_scan_action_summary(
            "INCOMPLETE"
        )


def _apply_security_scan_policy(
    audit,
    core,
    captured,
    prior_tier_report,
    prior_state,
    producer_source_model=None,
    _verifier_native_rows=None,
):
    """Recompute only the explicitly selected defect policy after integrity runs."""
    if "selected_defect_policy" in core:
        from . import primitive_observation_binding as primitive

        policy = primitive.validate_security_defect_policy(
            core["selected_defect_policy"]
        )
        core.pop("defect_policy_decision", None)
        if policy == "trusted-core-v1":
            core["defect_policy_decision"] = primitive.security_defect_policy_decision(
                core,
                captured,
                prior_tiers=prior_tier_report,
                prior_source_state=prior_state,
                _verifier_native_rows=_verifier_native_rows,
            )
        elif policy in {"source-role-v1", "source-role-v2", "source-role-v3"}:
            primitive.apply_pickle_source_role_policy(
                core,
                captured,
                source_model=producer_source_model,
                configuration_bytes={
                    row["path"]: captured[row["path"]]
                    for row in core.get("oracle_context", {}).get(
                        "configuration_sources", []
                    )
                    if isinstance(captured, dict)
                    and isinstance(captured.get(row.get("path")), bytes)
                    and sha256(captured[row["path"]]).hexdigest() == row.get("sha256")
                },
                prior_tiers=prior_tier_report,
                prior_source_state=prior_state,
                _verifier_native_rows=_verifier_native_rows,
            )
    else:
        core.pop("defect_policy_decision", None)


def _security_scan_seal_findings(findings, selected, supported, failed):
    if failed:
        return findings
    return [
        item
        for item in findings
        if not selected
        or not item.get("code", "").startswith("SECURITY_")
        or _canonical(item) in supported
    ]


def _security_scan_seal_actions(audit, candidate, findings, witnesses, failed):
    if failed:
        return [], None
    actions = []
    seen = set()
    packet_ids = set()
    for item in findings:
        identity = _canonical(item)
        if identity in seen:
            continue
        seen.add(identity)
        snapshot = json.loads(identity)
        witness_ref = witnesses.get(identity)
        try:
            expected = audit_remediation_packet(
                candidate, deepcopy(snapshot), deepcopy(witness_ref)
            )
            packet = audit.audit_remediation_packet(
                candidate,
                deepcopy(snapshot),
                **(
                    {"source_bound_security_precondition": deepcopy(witness_ref)}
                    if witness_ref is not None
                    else {}
                ),
            )
            matches = isinstance(packet, dict) and _canonical(packet) == _canonical(
                expected
            )
        except Exception:
            matches = False
            packet = None
        if not matches or packet["id"] in packet_ids:
            return [], "MALFORMED_OR_DUPLICATE_PACKET"
        packet_ids.add(packet["id"])
        actions.append(packet)
    if len(actions) != len(seen) or len(packet_ids) != len(actions):
        return [], "MISSING_OR_DUPLICATE_PACKET"
    return actions, None


def _finish_security_scan_seal(audit, core, captured, baseline, input_physical):
    """Bind candidate actions and report digest after all source policy checks."""
    candidate = sha256(
        json.dumps(
            audit._security_scan_report_candidate_payload(core),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    core["candidate_sha256"] = candidate
    conservation_failed = core.get("finding_conservation", {}).get("state") == "FAILED"
    findings = core["findings"]
    effect_witnesses = {}
    selected = core.get("selected_defect_policy") not in {None, "legacy-v1"}
    blocked = core.get("defect_policy_decision", {}).get("state") == "BLOCKED"
    supported_rows = {}
    for row in core.get("finding_tier_report", {}).get("ledger", []):
        raw_finding = row.get("raw_finding")
        if row.get("tier") != "SUPPORTED_DEFECT" or not isinstance(raw_finding, dict):
            continue
        key = _canonical(raw_finding)
        supported_rows[key] = row if key not in supported_rows else None
    ambiguous_supported = (
        selected and not blocked and any(row is None for row in supported_rows.values())
    )
    if ambiguous_supported and not conservation_failed:
        core["finding_conservation"].update(
            state="FAILED",
            failure_code="SECURITY_ACTION_HANDOFF_INVALID",
            handoff_state="FAILED",
            handoff_failure="AMBIGUOUS_SUPPORTED_LEDGER_ROW",
        )
        _security_scan_block_conservation_failure(
            core,
            baseline,
            input_physical,
            failure_code="SECURITY_ACTION_HANDOFF_INVALID",
        )
        conservation_failed = True
    supported = {
        key
        for key, row in supported_rows.items()
        if selected and not blocked and row is not None
    }
    source_hashes = {
        item.get("path"): item.get("sha256")
        for item in core.get("sources", [])
        if isinstance(item, dict)
    }
    for key, row in supported_rows.items():
        if not selected or blocked or row is None:
            continue
        witness_ref = row.get("source_bound_security_precondition")
        identity = row.get("source_identity")
        if not isinstance(witness_ref, dict) or not isinstance(identity, dict):
            continue
        source_path = witness_ref.get("source_path")
        source_sha256 = witness_ref.get("source_sha256")
        if (
            identity.get("path") == source_path
            and identity.get("source_sha256") == source_sha256
            and identity.get("identity_sha256")
            == witness_ref.get("finding_identity_sha256")
            and source_hashes.get(source_path) == source_sha256
            and isinstance(captured.get(source_path), bytes)
            and sha256(captured[source_path]).hexdigest() == source_sha256
        ):
            effect_witnesses[key] = witness_ref
    findings = _security_scan_seal_findings(
        findings, selected, supported, conservation_failed
    )
    actions, handoff_failure = _security_scan_seal_actions(
        audit, candidate, findings, effect_witnesses, conservation_failed
    )
    if handoff_failure is not None:
        core["finding_conservation"].update(
            state="FAILED",
            failure_code="SECURITY_ACTION_HANDOFF_INVALID",
            handoff_state="FAILED",
            handoff_failure=handoff_failure,
        )
        _security_scan_block_conservation_failure(
            core,
            baseline,
            input_physical,
            failure_code="SECURITY_ACTION_HANDOFF_INVALID",
        )
        actions = []
    core["agent_actions"] = actions
    core.pop("audit_sha256", None)
    core["audit_sha256"] = sha256(
        json.dumps(
            core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    if captured:
        result = _SourceBoundSecurityReport(core)
        result._captured_sources = tuple(captured.items())
        result._source_role_capture = deepcopy(
            getattr(captured, "source_role_capture", {})
        )
        return result
    return core


def _security_fixture_verifier_bindings(audit, core, root, verified):
    """Validate current collection and configuration; producer proof rows are not inputs."""
    from .import_context import (
        application_configuration_names,
        application_profile_configuration,
    )
    from .pytest_collection_audit import pytest_collection_authoritative

    if root is None and _has_application_fixture_claim(core):
        return _security_fixture_snapshot_bindings(audit, core, verified)
    if not isinstance(root, Path) or not root.is_absolute():
        return None
    expected = core.get("oracle_context", {}).get("static_pytest_collection")
    try:
        files = audit._security_source_files(root)
        observed = {path.relative_to(root).as_posix() for path in files}
        if observed != {name for name in verified if name.endswith(".py")}:
            return None
        audit._verify_security_bindings(root, core["sources"])
        _, current = audit._pytest_collection_config(root, files, allow_unknown=True)
        if current != expected or not pytest_collection_authoritative(current):
            return None
        _, identities, valid = application_profile_configuration(
            root, audit._security_source_bytes, audit.MAX_BYTES
        )
    except (OSError, ValueError, audit.ReviewAuditError, audit.RuntimeAuditError):
        return None
    names = application_configuration_names(verified) & verified.keys()
    reads = {
        name: item["sha256"]
        for name, item in identities.items()
        if item.get("state") == "read"
    }
    if not valid or reads.keys() != names:
        return None
    expected_digests = tuple(sorted(reads.items()))
    if any(
        sha256(verified[name]).hexdigest() != digest
        for name, digest in expected_digests
    ):
        return None
    return expected_digests


def _security_fixture_snapshot_bindings(audit, core, verified):
    """Replay detached, hash-checked bytes through the canonical static verifier."""
    from tempfile import TemporaryDirectory

    try:
        with TemporaryDirectory(prefix="factory-fixture-replay-") as directory:
            root = Path(directory).resolve()
            for name, raw in verified.items():
                destination = root / name
                if not destination.resolve().is_relative_to(root):
                    return None
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
            return _security_fixture_verifier_bindings(audit, core, root, verified)
    except (OSError, ValueError):
        return None


def _has_application_fixture_claim(core):
    return any(
        row.get("facts", {}).get("disposition") == "TEST_OWNED_APPLICATION_CREDENTIAL"
        for field in (
            "findings",
            "primitive_observations",
            "refuted_security_observations",
        )
        for row in core.get(field, ())
    )


def rebuild_application_fixture_context(audit, model, verified, fixture_bindings):
    """Rebuild per-source scan proof from verifier-owned syntax and bytes."""
    contexts = {path: {} for path in model.snapshots}
    if fixture_bindings is not None:
        from .context_efficiency import bind_application_fixture_context

        configs = {name: verified[name] for name, _ in fixture_bindings}
        bind_application_fixture_context(
            model.root,
            model.snapshots,
            contexts,
            [{"path": name, "sha256": digest} for name, digest in fixture_bindings],
            lambda _root, name: configs[name],
            audit.MAX_BYTES,
            source_bytes=model.source_bytes,
            source_inventory=model.inventory,
        )
    audit.integrity.bind_fixed_program_workspace(
        model.root, contexts, model.snapshots, list(model.snapshots)
    )
    return contexts


def _tier_native_evidence(findings, bindings, source_bytes, verifier_rows):
    """Regenerate each bound security file in one provisional snapshot batch."""
    from .primitive_observation_binding import (
        _finding_source_binding,
        _regenerate_native_findings,
        _regenerate_source_model,
    )

    if verifier_rows is not None:
        # Only the independent complete-source pass supplies these rows.
        native = {path: [] for path in bindings}
        for row in verifier_rows:
            native.setdefault(row["path"], []).append(row)
        return native, False

    paths = dict.fromkeys(
        finding["path"]
        for finding in findings
        if isinstance(finding, dict)
        and isinstance(finding.get("path"), str)
        and str(finding.get("code", "")).startswith("SECURITY_")
    )
    captured = {}
    for path in paths:
        _, _, raw, bound = _finding_source_binding(
            {"path": path}, bindings, source_bytes
        )
        if bound:
            captured[path] = raw
    kept = (_SCAN_STATS.get() or {}).get("second_pass")
    native = kept.checked(captured) if kept else {}
    if native.keys() == captured.keys():
        return native, False

    from . import review_audits as audit

    model = _regenerate_source_model(source_bytes, bindings)
    if model is None:
        return {}, True
    mutations = {}
    try:
        with audit._security_snapshot_analysis_batch({"source": model}):
            for path in [name for name in captured if name not in native]:
                native[path] = _regenerate_native_findings(
                    path,
                    captured[path],
                    source_model=model,
                    provider_mutation_cache=mutations,
                )
                if kept:
                    kept.keep_check(path, native[path])
    except Exception:
        return {}, True
    return native, False


def _security_scan_verification_state(audit, core, captured, primitive):
    """Snapshot the complete source, tenant and implementation identity for resealing."""
    from . import finite_capture

    if core.get("selected_defect_policy") not in {
        "trusted-core-v1",
        "source-role-v1",
        "source-role-v2",
        "source-role-v3",
    } or core.get("state") not in {
        "CLEAN",
        "FINDINGS",
        "REVIEW_REQUIRED",
        "BLOCKED",
        "INCOMPLETE",
    }:
        return None
    sources = primitive._trusted_core_complete_sources(core, captured, audit)
    tenant = primitive._trusted_core_tenant_arguments(core, audit)
    if sources is None or tenant != ((), {}, False):
        return None
    fields = (
        "tenant_read_contract",
        "oracle_context",
        "database_context",
        "provider_analysis_profile",
        "selected_defect_policy",
        "audit_coverage",
    )
    functions = (
        "_regenerate_native_findings",
        "_tier_native_evidence",
        "_trusted_core_native_security_rows",
        "build_finding_tier_report",
        "_trusted_core_regenerated_tiers",
        "_trusted_core_complete_sources",
        "_trusted_core_tenant_arguments",
        "_trusted_core_surface_matches",
        "_native_surface_identity",
        "security_defect_policy_decision",
    )
    return (
        sources,
        tenant,
        audit._oracle_context_cache_key(
            Path("."),
            core["sources"],
            {k: core.get(k) for k in fields},
            captured=True,
        ),
        tuple(
            (fn, getattr(fn, "__code__", None))
            for fn in (
                audit._security_scan_tree,
                _security_fixture_verifier_bindings,
                _security_fixture_snapshot_bindings,
                _has_application_fixture_claim,
                rebuild_application_fixture_context,
                _negative_semantic_points,
                _bound_test_configuration_refutation,
                primitive.application_fixture_binding,
                primitive.closed_shell_binding,
                *(
                    value
                    for name, value in vars(finite_capture).items()
                    if "shell" in name and callable(value)
                ),
                *(getattr(primitive, k) for k in functions),
            )
        ),
        _security_fixture_verifier_bindings(
            audit,
            core,
            getattr(captured, "source_role_capture", {}).get("fixture_workspace"),
            sources[0],
        ),
    )


def _security_scan_transaction_copy(core):
    """Copy mutable checkpoint state while retaining private source capture."""
    captured = (
        getattr(core, "_captured_sources", None)
        if type(core) is _SourceBoundSecurityReport
        else None
    )
    working = deepcopy(core)
    if type(working) is _SourceBoundSecurityReport and captured is not None:
        working._captured_sources = captured
        working._source_role_capture = deepcopy(core._source_role_capture)
    return working


def _security_scan_diagnostic_rows(core, verified_runtime_rows=()):
    return [
        row
        for values in (
            core.get("findings", []),
            core.get("context_reviews", []),
            core.get("primitive_observations", []),
            verified_runtime_rows,
        )
        if isinstance(values, (list, tuple))
        for row in values
        if isinstance(row, dict)
    ]


def _security_scan_verified_runtime_rows(core, rows, ledger):
    """Accept only current source-bound QUALITY rows with unique raw ledger owners."""
    if type(core) is not _SourceBoundSecurityReport or not getattr(
        core, "_captured_sources", None
    ):
        return []
    try:
        available = Counter(
            _canonical(row["raw_finding"])
            for row in ledger
            if isinstance(row, dict) and isinstance(row.get("raw_finding"), dict)
        )
        trusted = []
        for row in rows:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("code"), str)
                or not row["code"].startswith("QUALITY_")
            ):
                return []
            identity = _canonical(row)
            if available[identity] != 1:
                return []
            available[identity] -= 1
            trusted.append(deepcopy(row))
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        return []
    return trusted


def _security_scan_sync_runtime_coverage_ledger(core, before, after):
    """Carry only a new validated coverage field into one exact raw ledger row."""
    annotated = deepcopy(after)
    facts = annotated.get("facts")
    coverage = facts.get("runtime_case_coverage") if isinstance(facts, dict) else None
    if not isinstance(coverage, dict) or type(coverage.get("eligible")) is not bool:
        return
    annotated["facts"].pop("runtime_case_coverage")
    if annotated != before:
        return
    ledger = core.get("finding_tier_report", {}).get("ledger", [])
    if not isinstance(ledger, list):
        return
    try:
        identity = _canonical(before)
        matches = [
            row
            for row in ledger
            if isinstance(row, dict)
            and isinstance(row.get("raw_finding"), dict)
            and _canonical(row["raw_finding"]) == identity
        ]
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        return
    if len(matches) == 1:
        matches[0]["raw_finding"] = deepcopy(after)


def _security_scan_identity_counts(
    rows, *, owners=None, allow_rejected=False, primitive=None
):
    try:
        if owners is not None:
            return Counter(owners.get(_canonical(row)) for row in rows)
        counts = Counter(_canonical(row) for row in rows)
        ambiguous = False
        if allow_rejected:
            row_owners = {_canonical(row): _canonical(row) for row in rows}
            rejected_dispositions = primitive.fixed_program_proof_dispositions() | {
                "PROVEN_PUBLIC_SYMBOLIC_IDENTIFIER",
                "PROVEN_FINITE_TEMPLATE_INPUT",
                "ENDPOINT_DECLARATION_ROLE_PROVEN",
                "TEST_OWNED_LOCAL_FIXTURE",
                "TEST_OWNED_APPLICATION_CREDENTIAL",
                "SOURCE_PRESENTATION_METADATA",
                "PROVEN_LOCAL_CRYPTO_TEST_PRIMITIVE",
                "PROVEN_CLOSED_OPERATION_COMMAND_SYNTAX",
                "PROVEN_CLOSED_LITERAL_PICKLE_BYTES",
                "PROVEN_LOCAL_CONTROL_LABEL",
                "CONDITIONAL_PROVIDER_CONTRACT",
            }
            for row in rows:
                identity = _canonical(row)
                facts = row.get("facts", {})
                if (
                    not isinstance(facts, dict)
                    or facts.get("disposition") not in rejected_dispositions
                ):
                    continue
                rejected_identity = _canonical(primitive.rejected_primitive_proof(row))
                if rejected_identity == identity:
                    continue
                owner = row_owners.get(rejected_identity)
                if owner is not None and owner != identity:
                    ambiguous = True
                row_owners[rejected_identity] = identity
            return row_owners, ambiguous
        return counts
    except (TypeError, ValueError):
        return (None, True) if allow_rejected else None


def _security_scan_conservation(
    core,
    baseline,
    input_physical,
    native_expected_rows,
    primitive,
    native_surface_mismatch=False,
    native_verification_invalidated=False,
    verified_runtime_rows=(),
    negative_expected_rows=(),
):
    ledger = core.get("finding_tier_report", {}).get("ledger", [])
    ledger_valid = isinstance(ledger, list) and all(
        isinstance(row, dict) and isinstance(row.get("raw_finding"), dict)
        for row in ledger
    )
    ledger_rows = (
        [
            row["raw_finding"]
            for row in ledger
            if isinstance(row, dict) and isinstance(row.get("raw_finding"), dict)
        ]
        if isinstance(ledger, list)
        else []
    )
    physical_rows = _security_scan_diagnostic_rows(core, verified_runtime_rows)
    baseline_counts = _security_scan_identity_counts(baseline)
    physical_owners, ambiguous_physical = _security_scan_identity_counts(
        baseline, allow_rejected=True, primitive=primitive
    )
    input_physical_counts = _security_scan_identity_counts(
        input_physical, owners=physical_owners
    )
    physical_counts = _security_scan_identity_counts(
        physical_rows, owners=physical_owners
    )
    ledger_counts = _security_scan_identity_counts(ledger_rows)
    counts_valid = all(
        counts is not None
        for counts in (
            baseline_counts,
            physical_owners,
            input_physical_counts,
            physical_counts,
            ledger_counts,
        )
    )
    physical_matches = (
        counts_valid
        and not ambiguous_physical
        and input_physical_counts == baseline_counts
        and physical_counts == baseline_counts
    )
    ledger_matches = counts_valid and ledger_valid and ledger_counts == baseline_counts
    native_matches = (
        native_expected_rows is None
        and not native_surface_mismatch
        and not native_verification_invalidated
    )
    negative_rows = core.get("refuted_security_observations", [])
    negative_matches = _canonical(negative_rows) == _canonical(
        list(negative_expected_rows)
    ) and core.get("refuted_security_observation_count", 0) == len(negative_rows)
    if native_expected_rows is not None and not (
        native_surface_mismatch or native_verification_invalidated
    ):
        try:
            native_matches = primitive._trusted_core_surface_matches(
                core, native_expected_rows
            ) and primitive._trusted_core_surface_matches(
                {"findings": ledger_rows}, native_expected_rows
            )
        except Exception:
            native_matches = False
        if not native_matches and physical_matches and not native_surface_mismatch:
            native_matches = primitive._trusted_core_surface_matches(
                {"findings": baseline}, native_expected_rows
            )
    return {
        "state": (
            "PASS"
            if physical_matches
            and ledger_matches
            and native_matches
            and negative_matches
            and not native_surface_mismatch
            and not native_verification_invalidated
            else "FAILED"
        ),
        "scope": "diagnostic_identity_multiplicity",
        "native_rows": (
            "MISMATCH"
            if native_surface_mismatch
            else "INVALIDATED"
            if native_verification_invalidated
            else "VERIFIED"
            if native_expected_rows is not None
            else "UNAVAILABLE"
        ),
        "native_surface_mismatch": native_surface_mismatch,
        "native_verification_state_changed": native_verification_invalidated,
        "native_matches": native_matches,
        "physical_matches_expected": physical_matches,
        "ledger_matches_expected": ledger_matches,
        "refuted_observations_match_expected": negative_matches,
        "refuted_observation_rows": len(negative_rows),
        "original_observation_rows": len(physical_rows) + len(negative_rows),
        "expected_raw_rows": len(baseline),
        "input_physical_raw_rows": len(input_physical),
        "physical_raw_rows": len(physical_rows),
        "ledger_raw_rows": len(ledger_rows),
        "expected_security_rows": (
            len(native_expected_rows) if native_expected_rows is not None else None
        ),
    }


def _security_scan_block_conservation_failure(
    core,
    baseline,
    input_physical,
    failure_code="SECURITY_FINDING_CONSERVATION_FAILED",
):
    """Keep forensic rows and suppress every action after a surface mismatch."""
    conservation = core["finding_conservation"]
    conservation["failure_code"] = failure_code
    conservation["baseline_raw_diagnostics"] = baseline
    conservation["input_physical_raw_diagnostics"] = input_physical
    core["state"] = "BLOCKED"
    message = (
        f"Provisional exclusion rolled back ({failure_code}); raw diagnostics were "
        "retained and no repair actions were emitted."
        if conservation.get("provisional_exclusion_rollback")
        else "Security finding conservation failed after policy; raw diagnostics were "
        "retained and no repair actions were emitted."
    )
    core["action_summary"] = f"{core.get('action_summary', '')} {message}".strip()
    decision = core.get("defect_policy_decision")
    if isinstance(decision, dict):
        conservation["prior_policy_state"] = decision.get("state")
        decision.update(
            state="BLOCKED",
            exit_code=2,
            passed=False,
            clean=False,
            release_approved=False,
            failure_code=conservation["failure_code"],
            action_summary=message,
        )


def _unreconciled_native_diagnostics(core, captured, baseline, native_rows):
    """Expose missing verifier findings without treating them as policy inputs."""
    from .primitive_observation_binding import _RULE_SPAN_KEYS, _native_surface_identity

    if not isinstance(captured, dict):
        return []
    source_hashes = {
        row["path"]: row["sha256"]
        for row in core.get("sources", [])
        if isinstance(row, dict)
        and isinstance(row.get("path"), str)
        and isinstance(row.get("sha256"), str)
    }
    present = Counter()
    for row in baseline:
        try:
            present[_native_surface_identity(row)] += 1
        except TypeError:
            continue
    missing, checked = [], {}
    for row in native_rows:
        try:
            identity = _native_surface_identity(row)
            if present[identity]:
                present[identity] -= 1
                continue
        except (AttributeError, TypeError):
            continue
        path = row.get("path")
        if not isinstance(path, str) or path not in source_hashes:
            continue
        if path not in checked:
            raw = captured.get(path)
            checked[path] = (
                isinstance(raw, bytes)
                and sha256(raw).hexdigest() == source_hashes[path]
            )
        if not checked[path]:
            continue
        diagnostic = {
            key: row.get(key, 0 if key == "column" else None)
            for key in (*_RULE_SPAN_KEYS, "severity")
        }
        missing.append({**diagnostic, "source_sha256": source_hashes[path]})
    return missing


_VERIFIER_BINDING_MEMO = ContextVar("factory_verifier_binding_memo", default=None)


def _verifier_binding_helpers():
    from . import import_context, semantic_credential_sensor as sensor
    from .credential_role_constructor_provider import (
        SourceSnapshotIndex,
        _ast_matches_source,
    )

    return (
        import_context.epoch_binding_occurrences,
        import_context.binding_walker_epoch,
        sensor.signing_configuration_inventory,
        sensor._signing_inventory_snapshots,
        SourceSnapshotIndex._matches_snapshot,
        _ast_matches_source,
        _verifier_owned_nodes,
        _verifier_binding_query,
        ast.walk,
        ast.iter_child_nodes,
        ast.parse,
        ast.dump,
        sha256,
    )


def _verifier_owned_nodes(snapshots):
    nodes = []
    for tree in snapshots.values():
        for node in ast.walk(tree):
            nodes.append(node)
            if len(nodes) > 65536:
                return None
    return tuple(nodes)


class _VerifierBindingMemo:
    """Cache default binding queries over one independently parsed signing graph."""

    def __init__(self):
        self.entries = OrderedDict()
        self.inputs = None
        self.changed = False
        self.active = True

    def enroll(self, inventory, captured, bindings):
        from .credential_role_constructor_provider import (
            SourceSnapshotIndex,
            _helper_snapshot,
        )

        index = inventory.get("index") if isinstance(inventory, dict) else None
        if (
            not self.active
            or type(index) is not SourceSnapshotIndex
            or not index.bounded
        ):
            return
        if self.inputs is not None:
            self.changed = True
            return
        self.node_order = _verifier_owned_nodes(index.snapshots)
        self.helpers = _helper_snapshot(_verifier_binding_helpers)
        if not self.node_order or self.helpers is None:
            return
        self.owned = frozenset(self.node_order)
        self.walker = binding_walker_epoch()
        self.inputs = (
            index,
            dict(index.snapshots),
            dict(index.source_bytes),
            dict(index.inventory),
            captured,
            dict(captured),
            bindings,
            dict(bindings),
        )

    def query(self, statements, name):
        from .credential_role_constructor_provider import _binding_occurrence_events

        if (
            not self.active
            or self.inputs is None
            or self.changed
            or type(statements) not in (list, tuple)
        ):
            return statements, None
        if not 0 < len(statements) <= 256:
            return statements, None
        roots = tuple(statements)
        if any(
            not isinstance(node, ast.AST) or node not in self.owned for node in roots
        ):
            return statements, None
        if self.walker != binding_walker_epoch():
            self.changed = True
            return statements, None
        key = roots, name
        if key not in self.entries:
            rows = tuple(_binding_occurrence_events(roots, name))
            if self.walker != binding_walker_epoch():
                self.changed = True
                return statements, None
            if len(rows) > 256:
                return roots, rows
            if len(self.entries) == 4096:
                self.entries.popitem(last=False)
            self.entries[key] = rows
        self.entries.move_to_end(key)
        return roots, self.entries[key]

    def current(self):
        from .credential_role_constructor_provider import (
            SourceSnapshotIndex,
            _helper_snapshot,
            _same_helper_epoch,
        )

        if self.inputs is None:
            return not self.changed
        index, trees, raw, digests, captured, before, bindings, keys = self.inputs
        if (
            self.changed
            or captured != before
            or bindings != keys
            or self.walker != binding_walker_epoch()
            or not _same_helper_epoch(
                _helper_snapshot(_verifier_binding_helpers), self.helpers
            )
        ):
            return False
        return (
            index.snapshots == trees
            and index.source_bytes == raw
            and index.inventory == digests
            and all(
                SourceSnapshotIndex._matches_snapshot(
                    index, p, tree, raw[p], sha256(raw[p]).hexdigest()
                )
                for p, tree in trees.items()
            )
            and _verifier_owned_nodes(trees) == self.node_order
        )

    def retire(self):
        """Disable inherited contexts and release snapshot references after staging."""
        self.active = False
        self.entries.clear()
        self.inputs = None
        self.node_order = self.owned = ()


def _verifier_signing_inventory(sensor, captured, bindings):
    inventory = sensor.signing_configuration_inventory(captured, bindings)
    memo = _VERIFIER_BINDING_MEMO.get()
    if memo is not None:
        try:
            memo.enroll(inventory, captured, bindings)
        except Exception:
            memo.changed = True
    return inventory


def _verifier_binding_query(statements, name, per_pass_facts):
    memo = _VERIFIER_BINDING_MEMO.get()
    if memo is None or per_pass_facts is not None or type(name) is not str:
        return statements, None
    try:
        return memo.query(statements, name)
    except Exception:
        # The raw walker still owns ordinary errors on the uncached path.
        memo.changed = True
        return statements, None


def _verifier_ledger_current(memo):
    try:
        return memo is None or memo.current()
    except Exception:
        return False


def _bounded_verifier_tier_report(build, *args, **kwargs):
    """Publish a staged ledger only after checking its independent binding epoch."""
    memo = (
        _VerifierBindingMemo()
        if kwargs.get("_verifier_native_rows") is not None
        else None
    )
    token = _VERIFIER_BINDING_MEMO.set(memo)
    try:
        report = build(*args, **kwargs)
        current = _verifier_ledger_current(memo)
    finally:
        if memo is not None:
            memo.retire()
        _VERIFIER_BINDING_MEMO.reset(token)
    if current:
        return report

    token = _VERIFIER_BINDING_MEMO.set(None)
    try:
        return build(*args, **kwargs)
    finally:
        _VERIFIER_BINDING_MEMO.reset(token)


def _primitive_source_capture(core):
    """Read the report's private source snapshot without exposing it in its mapping."""
    if "_primitive_source_bytes" in core:
        captured = core["_primitive_source_bytes"]
    else:
        captured = getattr(core, "_captured_sources", ())
        if type(captured) is tuple and all(
            type(row) is tuple and len(row) == 2 for row in captured
        ):
            captured = dict(captured)
    return captured if isinstance(captured, dict) else {}


def _partition_with_fixture_authority(audit, core, captured, rows, *, stale=False):
    if captured is not None:
        core["_primitive_source_bytes"] = captured
    if stale:
        core["_stale_fixture_authority"] = True
    try:
        audit.integrity.partition_proven_primitive_observations(core, rows)
    finally:
        core.pop("_primitive_source_bytes", None)
        core.pop("_stale_fixture_authority", None)


def _restore_refuted_observations(core):
    """Check the negative surface and recover every row for native replay."""
    capture = getattr(core, "_source_role_capture", {})
    originals = capture.get("sealed_exclusion_rows", ())
    negative = capture.get("sealed_negative_rows", ())
    observed = core.pop("refuted_security_observations", [])
    count = core.pop("refuted_security_observation_count", 0)
    valid = type(observed) is list and all(type(row) is dict for row in observed)
    if not valid:
        capture["negative_observation_invalid"] = True
        observed = []
    if negative or observed:
        if (_canonical(list(negative)), len(negative)) != (_canonical(observed), count):
            capture["negative_observation_invalid"] = True
        # Untrusted additions remain visible to the independent native comparison.
        originals = (*originals, *(row for row in observed if row not in negative))
    return originals


def _restore_provisional_rows(core):
    """Recover original diagnostics before the next independent verification."""
    originals = _restore_refuted_observations(core)
    if not originals:
        return

    def missing_from(rows):
        present = Counter()
        for row in rows:
            try:
                present[_canonical(row)] += 1
            except (TypeError, ValueError):
                continue
        for row in originals:
            key = _canonical(row)
            if present[key]:
                present[key] -= 1
            else:
                yield deepcopy(row)

    core["findings"] = [
        *core.get("findings", []),
        *missing_from(_security_scan_diagnostic_rows(core)),
    ]
    report = core.get("finding_tier_report", {})
    ledger = report.get("ledger")
    if isinstance(ledger, list):
        raw_rows = (
            entry.get("raw_finding") for entry in ledger if isinstance(entry, dict)
        )
        core["finding_tier_report"] = {
            **report,
            "ledger": [
                *ledger,
                *({"raw_finding": row} for row in missing_from(raw_rows)),
            ],
        }


def _without_provisional_rows(rows, keys, primitive):
    return [row for row in rows if primitive._native_surface_identity(row) not in keys]


def _declaration_record_field(node, owner):
    match node:
        case ast.Subscript(
            value=ast.Name(id=name),
            slice=ast.Constant(value=str() as key),
            ctx=ast.Load(),
        ) if name == owner:
            return key
    return None


def _declaration_record_domain(tree, gate, loop, nodes):
    if not isinstance(loop.iter, ast.Name):
        return None
    name, allowed, records = loop.iter.id, {loop.iter}, []
    deferred = any(
        isinstance(stmt, ast.ImportFrom)
        and stmt.module == "__future__"
        and any(alias.name == "annotations" for alias in stmt.names)
        for stmt in tree.body
    )
    for statement in tree.body[: tree.body.index(gate)]:
        match statement:
            case (
                ast.Assign(targets=[ast.Name() as target], value=ast.List() as value)
                | ast.AnnAssign(
                    target=ast.Name() as target,
                    value=ast.List() as value,
                )
            ) if target.id == name and not records:
                if isinstance(statement, ast.AnnAssign) and not (
                    deferred or isinstance(statement.annotation, ast.Name)
                ):
                    return None
            case ast.AugAssign(
                target=ast.Name() as target, op=ast.Add(), value=ast.List() as value
            ) if target.id == name and records:
                pass
            case _:
                continue
        if len(records) + len(value.elts) > 64 or not all(
            isinstance(item, ast.Dict) for item in value.elts
        ):
            return None
        allowed.add(target)
        records.extend(value.elts)
    uses = {node for node in nodes if isinstance(node, ast.Name) and node.id == name}
    return (
        records
        if records
        and uses == allowed
        and _declaration_bindings(nodes, {name}) < allowed
        else None
    )


def _plain_function_declaration(source, name):
    from .finite_capture import _fixed_eval_attribute_hazard, _fixed_eval_name_hazard

    if not (type(source) is str and type(name) is str and len(source) <= 16384):
        return False
    tree = ast.parse(source)
    if len(tree.body) != 1 or not isinstance(function := tree.body[0], ast.FunctionDef):
        return False
    args = function.args
    if (
        function.name != name
        or name.startswith("_")
        or function.decorator_list
        or function.returns
        or getattr(function, "type_params", ())
        or any([*args.defaults, *args.kw_defaults])
        or any(node.annotation for node in ast.walk(args) if isinstance(node, ast.arg))
    ):
        return False
    reflection = {
        "eval",
        "exec",
        "compile",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "__builtins__",
    }
    return not any(
        _fixed_eval_name_hazard(node, None, reflection)
        or _fixed_eval_attribute_hazard(node)
        for node in ast.walk(function)
    ) and _declaration_provider_clear(tree)


def _declaration_provider_clear(tree):
    from .finite_capture import _fixed_eval_builtin_provider_risk

    return not any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__main__"
        or isinstance(node, ast.alias)
        and node.name in {"__main__", "*"}
        for node in ast.walk(tree)
    ) and not _fixed_eval_builtin_provider_risk(tree)


def _owned_declaration_seed(seed, preceding, nodes):
    if not isinstance(seed, ast.Dict) or any(
        not isinstance(key, ast.Constant)
        or type(key.value) is not str
        or not key.value.isidentifier()
        or key.value.startswith("_")
        for key in seed.keys
    ):
        return False
    if len({key.value for key in seed.keys}) != len(seed.keys) or any(
        not isinstance(value, (ast.Name, ast.Constant)) for value in seed.values
    ):
        return False
    names = {node.id for node in seed.values if isinstance(node, ast.Name)}
    owned = {
        alias
        for stmt in preceding
        if isinstance(stmt, ast.Import)
        for alias in stmt.names
        if (alias.asname or alias.name.split(".")[0]) in names
    }
    return len(owned) == len(names) and _declaration_bindings(nodes, names) == owned


def _declaration_loop_use(loop, statement, call):
    """Prove the record and namespace are used only at the selected read boundary."""
    owner, namespace = loop.target.id, call.args[1]
    nodes = list(ast.walk(loop))
    parents = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    if _declaration_bindings(nodes, {owner}) != {loop.target} or any(
        _declaration_record_field(parents.get(node), owner) is None
        for node in nodes
        if isinstance(node, ast.Name) and node.id == owner and node is not loop.target
    ):
        return None
    i = loop.body.index(statement)
    if not 1 <= i < len(loop.body) - 1:
        return None
    match loop.body[i - 1]:
        case (
            ast.Assign(targets=[ast.Name() as target], value=seed)
            | ast.AnnAssign(
                target=ast.Name() as target, annotation=ast.Name(), value=seed
            )
        ) if target.id == namespace.id:
            pass
        case _:
            return None
    match loop.body[i + 1]:
        case ast.Assign(
            value=ast.Subscript(value=ast.Name() as access, slice=ast.Name(id=selector))
        ) if access.id == namespace.id:
            pass
        case _:
            return None
    uses = {
        node for node in nodes if isinstance(node, ast.Name) and node.id == namespace.id
    }
    if uses != {target, namespace, access} or _declaration_bindings(
        nodes, {namespace.id}
    ) != {target}:
        return None
    for stmt in loop.body[: i - 1]:
        match stmt:
            case ast.Assign(targets=[ast.Name(id=name) as bound], value=value) if (
                name == selector
            ):
                if _declaration_bindings(nodes, {selector}) == {bound}:
                    return seed, _declaration_record_field(value, owner)
    return None


def _declaration_entry(tree, node):
    for gate in tree.body:
        match gate:
            case ast.If(
                test=ast.Compare(
                    left=ast.Name(id="__name__"),
                    ops=[ast.Eq()],
                    comparators=[ast.Constant(value="__main__")],
                ),
                orelse=[],
            ):
                for loop in gate.body:
                    if isinstance(loop, ast.For) and isinstance(loop.target, ast.Name):
                        for i, stmt in enumerate(loop.body):
                            if isinstance(stmt, ast.Expr) and stmt.value is node:
                                return gate, loop, i, stmt
    return None


def _captured_declaration_domain_clear(tree, call, entry):
    gate, loop, _, statement = entry
    nodes = list(ast.walk(tree))
    if _declaration_bindings(nodes, {"exec", "__name__"}):
        return False
    program = _declaration_record_field(call.args[0], loop.target.id)
    boundary = _declaration_loop_use(loop, statement, call)
    if program is None or boundary is None or boundary[1] in {None, program}:
        return False
    seed, selector = boundary
    if not _owned_declaration_seed(seed, tree.body[: tree.body.index(gate)], nodes):
        return False
    domain = _declaration_record_domain(tree, gate, loop, nodes)
    if not domain:
        return False
    for row in domain:
        record = ast.literal_eval(row)
        if len(record) != len(row.keys) or not _plain_function_declaration(
            record.get(program), record.get(selector)
        ):
            return False
    return True


def _captured_declaration_authority(index, path, node):
    from .runtime_audit_integrity import _exact_source_call

    exact = _exact_source_call(index.source_bytes[path], node)
    if exact is None:
        return None
    tree, call = exact
    entry = _declaration_entry(tree, call)
    if entry is None or not _captured_declaration_domain_clear(tree, call, entry):
        return None
    gate, loop, pos, statement = entry
    # Mask only the already verified declaration when checking provider effects.
    # This tree belongs to the verifier; the scanner's source AST is untouched.
    loop.body[pos] = ast.copy_location(ast.Pass(), statement)
    if not _declaration_provider_clear(tree):
        return None
    sources = {}
    for peer, snapshot in index.snapshots.items():
        relative = index.relative(peer)
        if relative is None or relative in sources or not index.validate(peer):
            return None
        if peer != path and not _declaration_provider_clear(snapshot):
            return None
        sources[relative] = index.inventory[peer]
    return sha256(
        canonical_bytes(
            ["closed-entry-declaration-v1", sources, gate.lineno, loop.lineno]
        )
    ).hexdigest()


def with_captured_declaration_proof(relative, node, row):
    """Bind observed program roles to source and stage their proof for replay."""
    match row, node:
        case {"code": "SECURITY_DYNAMIC_EXECUTION", "severity": "HIGH"}, ast.Call(
            func=ast.Name(id="eval"), args=[ast.Attribute(), ast.Name()], keywords=[]
        ):
            from .finite_capture import _fixed_eval_builtin_provider_risk
            from .xonsh_program_audit import stage_xonsh_program_refutation

            stage_xonsh_program_refutation(
                relative,
                node,
                row,
                _declaration_source_stage,
                _fixed_eval_builtin_provider_risk,
            )
            return row
        case {"code": "SECURITY_DYNAMIC_EXECUTION", "severity": "HIGH"}, ast.Call(
            func=ast.Name(id="exec"), args=[ast.Subscript(), ast.Name()], keywords=[]
        ):
            pass
        case _:
            return _with_captured_operand_proof(relative, node, row)
    from .captured_security_audit import _native_span

    index, path, stage = _declaration_source_stage(node)
    if type(stage) is not set or path is None or len(index.snapshots) > 128:
        return row
    try:
        if index.relative(path) != relative or not index.validate(path):
            return row
        span = _native_span(node)
        authority = _captured_declaration_authority(index, path, node) if span else None
        if authority:
            stage.add((row["code"], relative, *span, row["severity"], authority))
    except (ValueError, SyntaxError, TypeError, RecursionError, MemoryError):
        pass
    return row


def _declaration_source_stage(node):
    """Return the source index, path and provisional exclusions bound to a node."""
    from .pytest_collection_audit import _captured_pytest_inputs
    from .semantic_credential_sensor import _security_helper_source_context

    module, index, path = _security_helper_source_context(node, None)
    staged = getattr(_captured_pytest_inputs(module)[1], "provisional_exclusions", None)
    return index, path, staged


def _captured_operand_prover(code, node):
    """Select the proof for this exact diagnostic and syntactic operand shape."""
    match code, node:
        case "SECURITY_DYNAMIC_EXECUTION", ast.Call(
            func=ast.Name(id="eval"), args=[ast.Call()], keywords=[]
        ):
            from .captured_operand_audit import captured_local_representation_proof

            return captured_local_representation_proof
        case "SECURITY_OS_COMMAND", ast.Call(args=[_], keywords=[]):
            from .captured_operand_audit import captured_command_operand_proof

            return captured_command_operand_proof
        case "SECURITY_UNSAFE_DESERIALIZATION", ast.Call(
            args=[ast.Call()], keywords=[]
        ):
            from .pickle_model_audit import captured_local_serialization_proof

            return captured_local_serialization_proof
        case "SECURITY_HARDCODED_SECRET", (
            ast.Assign(value=ast.Constant(value=str()))
            | ast.AnnAssign(value=ast.Constant(value=str()))
        ):
            return _captured_credential_operand_proof
        case _:
            return None


def _captured_credential_operand_proof(index, path, node):
    from .fixture_scope_value_audit import (
        captured_hash_fixture_proof,
        captured_password_validation_proof,
    )
    from .source_provenance import (
        captured_oauth_placeholder_proof,
        captured_oauth_service_locator_proof,
    )
    from .pytest_collection_audit import captured_http_fixture_token_proof

    if len(index.snapshots) > 128:
        return captured_hash_fixture_proof(index, path, node)
    if isinstance(index.parents[path].get(id(node)), ast.Module):
        return captured_oauth_placeholder_proof(
            index, path, node
        ) or captured_oauth_service_locator_proof(index, path, node)
    return (
        captured_password_validation_proof(index, path, node)
        or captured_hash_fixture_proof(index, path, node)
        or captured_http_fixture_token_proof(index, path, node)
    )


def _with_captured_operand_proof(relative, node, row):
    """Bind a captured operand refutation to the original primitive and source inventory."""
    prove = _captured_operand_prover(row["code"], node)
    if prove is None or row["facts"].get("security_precondition") is not None:
        return row

    from .captured_security_audit import _native_span
    from .fixture_scope_value_audit import HASH_FIXTURE_MAX_SNAPSHOTS
    from .pytest_collection_audit import _captured_pytest_inputs
    from .semantic_credential_sensor import _security_helper_source_context

    module, index, path = _security_helper_source_context(node, None)
    span = _native_span(node)
    if path is None or span is None or index.relative(path) != relative:
        return row
    point = (row["code"], relative, *span, row["severity"])
    max_snapshots = (
        HASH_FIXTURE_MAX_SNAPSHOTS
        if row["code"] == "SECURITY_HARDCODED_SECRET"
        else 128
    )
    evidence = _bound_operand_refutation(
        index, path, node, point, prove, max_snapshots=max_snapshots
    )
    if evidence is None:
        if row["code"] == "SECURITY_OS_COMMAND":
            _attach_installer_prerequisite(index, path, node, point, row)
        elif row["code"] == "SECURITY_HARDCODED_SECRET":
            _attach_validation_marker_context(index, path, node, point, row)
        return row
    row["facts"]["captured_operand_role"] = evidence
    stage = getattr(_captured_pytest_inputs(module)[1], "provisional_exclusions", None)
    if type(stage) is set:
        stage.add((*point, evidence["source_authority_sha256"]))
    return row


def _attach_installer_prerequisite(index, path, node, point, row):
    """Record a conditional manifest guard while preserving the shell finding."""
    from .captured_operand_audit import captured_installer_prerequisite
    from .pytest_collection_audit import captured_pytest_documents

    evidence = _bound_operand_refutation(
        index, path, node, point, captured_installer_prerequisite
    )
    if evidence is None:
        return
    manifest = evidence["manifest"]
    documents = captured_pytest_documents(index.snapshots[path]) or {}
    raw = documents.get(manifest["path"])
    if not isinstance(raw, bytes) or sha256(raw).hexdigest() != manifest["sha256"]:
        return
    row["facts"]["captured_installer_prerequisite"] = evidence
    row["message"] = (
        "The script raises before this shell call when the working directory selects "
        "the captured root manifest. The actual invocation directory remains unresolved."
    )


def _attach_validation_marker_context(index, path, node, point, row):
    """Record the local test use while keeping the unresolved credential review."""
    from .pytest_collection_audit import captured_validation_marker_context

    evidence = _bound_operand_refutation(
        index, path, node, point, captured_validation_marker_context
    )
    if evidence is None:
        return
    row["facts"]["captured_validation_marker_context"] = evidence
    row["message"] = (
        "The captured in-process test uses this literal as a validation marker. "
        "The declared classifier engine reads a shared registry. "
        "Actual consumer selection remains unresolved."
    )


def _bound_operand_refutation(index, path, node, point, prove, *, max_snapshots=128):
    from .credential_role_constructor_provider import SourceSnapshotIndex

    if (
        not index.bounded
        or len(index.snapshots) > max_snapshots
        or not index.validate(path)
    ):
        return None
    try:
        proof = prove(index, path, node)
        if proof is None:
            return None
        # A successful proof must survive a fresh byte-to-AST check and freshly
        # built parent maps before even its first-pass evidence is attached.
        source = SourceSnapshotIndex(
            index.root,
            dict(index.snapshots),
            dict(index.source_bytes),
            dict(index.inventory),
        )
        if not all(source.validate(peer) for peer in source.snapshots):
            return None
        if prove(source, path, node) != proof:
            return None
        manifest = sorted(
            (source.relative(peer), source.inventory[peer]) for peer in source.snapshots
        )
        authority = sha256(
            canonical_bytes(["captured-operand-refutation-v1", point, manifest, proof])
        ).hexdigest()
    except (SyntaxError, TypeError, ValueError, RecursionError, MemoryError):
        return None
    return {**proof, "source_authority_sha256": authority}


def _provisional_witnesses(points):
    witnesses = {}
    for point in points:
        if len(point) not in (7, 8):
            raise ValueError("invalid source role point")
        identity = tuple((type(value), value) for value in point[:7])
        authority = point[7] if len(point) == 8 else None
        if identity in witnesses or (
            len(point) == 8
            and not (
                type(authority) is str and re.fullmatch(r"[0-9a-f]{64}", authority)
            )
        ):
            raise ValueError("ambiguous or invalid source role point")
        witnesses[identity] = authority
    return witnesses


def _bound_test_configuration_refutation(
    row, facts, core, captured, primitive, *, verify
):
    """Collect a fixture claim; rebuild it only when validating native replay."""
    match facts:
        case {
            "disposition": "TEST_OWNED_APPLICATION_CREDENTIAL",
            "fixture_evidence": {
                "profile": "SOURCE_BOUND_TEST_SCOPE_ONLY",
                "settings_selection": {
                    "authority_role": "SOURCE_BOUND_TEST_CONFIGURATION",
                },
            },
        }:
            if facts.get("security_precondition") is not None:
                return None
        case _:
            return None
    digest = facts.get("proof_facts_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    if not verify:
        return digest
    configs = core.get("oracle_context", {}).get("configuration_sources", [])
    sources = [*core["sources"], *configs]
    bindings = {source["path"]: source["sha256"] for source in sources}
    if primitive.application_fixture_binding(row, sources, bindings, captured):
        return digest
    return None


def _negative_semantic_points(rows, core, captured, primitive, *, verify_fixture=True):
    """Recompute a specific refuted hypothesis, never general runtime safety."""
    if core.get("audit_coverage", {}).get("complete") is not True:
        return set()
    sources = core.get("sources", [])
    bindings = {row["path"]: row["sha256"] for row in sources}
    fixture_sources = [
        *sources,
        *core.get("oracle_context", {}).get("configuration_sources", []),
    ]
    fixture_bindings = {row["path"]: row["sha256"] for row in fixture_sources}
    collection_known = not primitive._unknown_collection(core)
    points = set()
    for row in rows:
        facts = row.get("facts", {})
        shell = (
            facts.get("disposition") == "PROVEN_CLOSED_OPERATION_COMMAND_SYNTAX"
            and facts.get("operation_role")
            in {
                "empty_command_input",
                "terminal_display_reset",
                "fixed_privileged_stop_syntax",
            }
            and facts.get("hypothesis") == "SOURCE_COMMAND_INJECTION"
            and primitive.closed_shell_binding(row, sources, bindings, captured)
        )
        fixture = (
            collection_known
            and facts.get("disposition") == "TEST_OWNED_APPLICATION_CREDENTIAL"
            and isinstance(evidence := facts.get("fixture_evidence"), dict)
            and (
                evidence.get("source_hypothesis")
                == "SOURCE_TEST_CLIENT_CREDENTIAL_UNUSED"
                or evidence.get("fixture_contract") == "DRF_CLASS_ACCOUNT_LIFECYCLE"
            )
            and primitive.application_fixture_binding(
                row, fixture_sources, fixture_bindings, captured
            )
        )
        if shell or fixture:
            points.add(
                tuple(row.get(key) for key in (*primitive._RULE_SPAN_KEYS, "severity"))
            )
        elif digest := _bound_test_configuration_refutation(
            row, facts, core, captured, primitive, verify=verify_fixture
        ):
            identity = tuple(
                row.get(key) for key in (*primitive._RULE_SPAN_KEYS, "severity")
            )
            points.add((*identity, digest))
    return points


def _stage_provisional_exclusions(
    audit,
    core,
    claims,
    proof,
    baseline,
    input_physical,
    native_rows,
    primitive,
):
    """Stage only rows whose source proof and original bytes agree in replay."""
    if native_rows is None:
        return None, (), set()
    claimed, verified = _provisional_witnesses(claims), _provisional_witnesses(proof)
    if not claimed.items() <= verified.items():
        return None, (), set()
    keys = set(claimed)
    identity = primitive._native_surface_identity
    originals = [row for row in input_physical if identity(row) in keys]
    if Counter(map(identity, originals)) != Counter(keys):
        return None, (), set()
    raw = _security_scan_identity_counts(originals)
    if raw is None or any(
        _security_scan_identity_counts(row for row in rows if identity(row) in keys)
        != raw
        for rows in (baseline, native_rows)
    ):
        return None, (), set()
    candidate = core.copy()
    candidate["refuted_security_observations"] = deepcopy(originals)
    candidate["refuted_security_observation_count"] = len(
        candidate["refuted_security_observations"]
    )
    candidate["findings"] = _without_provisional_rows(core["findings"], keys, primitive)
    if "primitive_observations" in core:
        candidate["primitive_observations"] = _without_provisional_rows(
            core["primitive_observations"], keys, primitive
        )
    report = core.get("finding_tier_report")
    if isinstance(report, dict) and isinstance(report.get("ledger"), list):
        candidate["finding_tier_report"] = {
            **report,
            "ledger": [
                row
                for row in report["ledger"]
                if identity(row["raw_finding"]) not in keys
            ],
        }
    findings = candidate["findings"]
    candidate["finding_counts"] = dict(
        sorted(Counter(row["code"] for row in findings).items())
    )
    candidate["state"] = audit._security_scan_state(
        core["sources"], findings, core.get("database_context"), core["audit_coverage"]
    )
    candidate["action_summary"] = audit._security_scan_action_summary(
        candidate["state"]
    )
    return candidate, originals, keys


def _security_scan_replay_native_rows(
    audit, core, captured, primitive, state_builder, proof
):
    """Replay the verified source snapshot and compare its full diagnostic surface."""
    verified = expected = None
    try:
        verified = state_builder(audit, core, captured, primitive)
        if verified is None:
            return verified, None, expected, False
        sources, tenant, _, _, fixture = verified
        rows = primitive._trusted_core_native_security_rows(
            sources[0],
            tenant,
            audit,
            *((fixture,) if fixture is not None else ()),
            **(
                {"provisional_exclusions": proof}
                if proof is not None and fixture is not None
                else {}
            ),
        )
        if rows is None:
            return verified, None, expected, False
        if proof is not None:
            proof.update(_negative_semantic_points(rows, core, captured, primitive))
        expected = deepcopy(rows)
        if not primitive._trusted_core_surface_matches(core, rows):
            return verified, None, expected, True
        return verified, rows, expected, False
    except Exception:
        return verified, None, expected, False


def _security_scan_verification_unchanged(
    audit, core, captured, primitive, verified, state_builder, state_code
):
    """Compare source and verifier authority again before committing staged rows."""
    try:
        return (
            state_builder(audit, core, captured, primitive),
            _security_scan_verification_state,
            state_builder.__code__,
        ) == (verified, state_builder, state_code)
    except Exception:
        return False


def _security_scan_partition_native_rows(
    audit, core, captured, primitive, baseline, input_physical, *, allow_exclusions=True
):
    """Partition from fresh native rows and retain invalidation evidence."""
    state_builder = _security_scan_verification_state
    state_code = state_builder.__code__
    capture = getattr(captured, "source_role_capture", {})
    claims = set()
    if (
        allow_exclusions
        and core.get("selected_defect_policy") == "source-role-v3"
        and not capture.get("negative_observation_invalid")
    ):
        claims.update(capture.get("provisional_exclusions", ()))
        claims.update(
            _negative_semantic_points(
                input_physical, core, captured, primitive, verify_fixture=False
            )
        )
    proof = set() if claims else None
    verified, native_rows, native_expected_rows, native_surface_mismatch = (
        _security_scan_replay_native_rows(
            audit, core, captured, primitive, state_builder, proof
        )
    )
    native_verification_invalidated = False
    staged, originals, keys = None, (), set()
    if claims and not native_surface_mismatch:
        try:
            staged, originals, keys = _stage_provisional_exclusions(
                audit,
                core,
                claims,
                proof,
                baseline,
                input_physical,
                native_rows,
                primitive,
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            pass
        if staged is None:
            native_verification_invalidated = True
            native_rows = None
    fixture_claim = bool(core.get("selected_defect_policy")) and (
        _has_application_fixture_claim(core)
    )
    partitioned = core if staged is None else staged
    partition_rows = (
        native_rows
        if staged is None
        else _without_provisional_rows(native_rows, keys, primitive)
    )
    stale_fixture = fixture_claim and (native_rows is None or verified[4] is None)
    _partition_with_fixture_authority(
        audit,
        partitioned,
        captured,
        partition_rows,
        stale=stale_fixture,
    )
    if (
        native_expected_rows is not None
        and not native_verification_invalidated
        and not _security_scan_verification_unchanged(
            audit, partitioned, captured, primitive, verified, state_builder, state_code
        )
    ):
        native_verification_invalidated = True
        native_rows = None
    capture.pop("sealed_exclusion_rows", None)
    capture.pop("sealed_negative_rows", None)
    if native_verification_invalidated:
        if staged is not None or (fixture_claim and not stale_fixture):
            _partition_with_fixture_authority(
                audit, core, captured, None, stale=fixture_claim
            )
        keys = set()
    elif staged is not None:
        core.clear()
        core.update(staged)
        capture["sealed_exclusion_rows"] = tuple(deepcopy(originals))
        capture["sealed_negative_rows"] = tuple(
            deepcopy(core.get("refuted_security_observations", []))
        )
        native_rows = partition_rows
        native_expected_rows = _without_provisional_rows(
            native_expected_rows, keys, primitive
        )
    return (
        native_rows,
        native_expected_rows,
        native_surface_mismatch,
        native_verification_invalidated,
        keys,
    )


def _security_scan_seal_baseline(core, runtime_rows):
    """Snapshot both raw surfaces before partitioning can change either."""
    input_ledger = core.get("finding_tier_report", {}).get("ledger", [])
    verified_runtime_rows = _security_scan_verified_runtime_rows(
        core, runtime_rows, input_ledger
    )
    input_physical = deepcopy(
        _security_scan_diagnostic_rows(core, verified_runtime_rows)
    )
    baseline = deepcopy(
        [row["raw_finding"] for row in input_ledger]
        if isinstance(input_ledger, list)
        and (bool(input_ledger) or not input_physical)
        and all(
            isinstance(row, dict) and isinstance(row.get("raw_finding"), dict)
            for row in input_ledger
        )
        else input_physical
    )
    return baseline, input_physical, verified_runtime_rows


def _record_security_scan_conservation(
    core,
    captured,
    conservation,
    baseline,
    input_physical,
    native_expected_rows,
    provisional_failure,
):
    """Record the conservation check and keep forensic rows on failed seals."""
    if provisional_failure is not None:
        conservation.update(
            state="FAILED", provisional_exclusion_rollback=provisional_failure
        )
    core["finding_conservation"] = conservation
    if conservation["state"] != "FAILED":
        return
    if (
        conservation["native_surface_mismatch"]
        and not conservation["native_verification_state_changed"]
    ):
        missing = _unreconciled_native_diagnostics(
            core, captured, input_physical, native_expected_rows
        )
        if missing:
            conservation["unreconciled_native_diagnostics"] = missing
    _security_scan_block_conservation_failure(
        core,
        baseline,
        input_physical,
        provisional_failure
        or conservation.get("failure_code")
        or "SECURITY_FINDING_CONSERVATION_FAILED",
    )


def seal_security_scan(
    audit,
    core: dict[str, Any],
    *,
    producer_source_model=None,
    _verified_runtime_rows=None,
    _provisional_failure=None,
) -> dict[str, Any]:
    """Revalidate local captures on every seal; never serialize their source bytes."""
    caller_core = core
    core = _security_scan_transaction_copy(caller_core)
    prior_tier_report = core.get("finding_tier_report")
    _restore_provisional_rows(core)
    baseline, input_physical, verified_runtime_rows = _security_scan_seal_baseline(
        core, _verified_runtime_rows
    )
    prior_state, prior_summary = core.get("state"), core.get("action_summary")
    captured = _prepare_security_scan_sources(core, prior_tier_report)
    from . import primitive_observation_binding as primitive

    (
        native_rows,
        native_expected_rows,
        native_surface_mismatch,
        native_verification_invalidated,
        exclusions,
    ) = _security_scan_partition_native_rows(
        audit,
        core,
        captured,
        primitive,
        baseline,
        input_physical,
        allow_exclusions=_provisional_failure is None,
    )
    if exclusions:
        baseline = _without_provisional_rows(baseline, exclusions, primitive)
        input_physical = _without_provisional_rows(
            input_physical, exclusions, primitive
        )
    from .captured_security_audit import _revalidate_scan_role_support

    _revalidate_scan_role_support(audit, core, captured, primitive, native_rows)
    _preserve_security_scan_incomplete_state(audit, core, prior_state, prior_summary)
    _apply_security_scan_policy(
        audit,
        core,
        captured,
        prior_tier_report,
        prior_state,
        producer_source_model,
        native_rows,
    )
    _apply_security_scan_configuration(audit, core, captured)
    conservation = _security_scan_conservation(
        core,
        baseline,
        input_physical,
        native_expected_rows,
        primitive,
        native_surface_mismatch,
        native_verification_invalidated,
        verified_runtime_rows,
        getattr(captured, "source_role_capture", {}).get("sealed_negative_rows", ()),
    )
    _record_security_scan_conservation(
        core,
        captured,
        conservation,
        baseline,
        input_physical,
        native_expected_rows,
        _provisional_failure,
    )
    result = _finish_security_scan_seal(audit, core, captured, baseline, input_physical)
    if exclusions and any(
        value.get("state") == "BLOCKED"
        for value in (result, result.get("defect_policy_decision", {}))
    ):
        # The caller still holds the untouched raw rows and the prior tier evidence.
        failure_code = (
            conservation.get("failure_code")
            or core.get("defect_policy_decision", {}).get("failure_code")
            or "SECURITY_PROVISIONAL_EXCLUSION_POLICY_BLOCKED"
        )
        return seal_security_scan(
            audit,
            caller_core,
            producer_source_model=producer_source_model,
            _verified_runtime_rows=_verified_runtime_rows,
            _provisional_failure=failure_code,
        )
    caller_core.clear()
    caller_core.update(result)
    if type(caller_core) is _SourceBoundSecurityReport:
        caller_core._captured_sources = getattr(
            result, "_captured_sources", getattr(caller_core, "_captured_sources", None)
        )
        caller_core._source_role_capture = deepcopy(
            getattr(result, "_source_role_capture", {})
        )
    return result


def _apply_security_scan_configuration(audit, core, captured):
    """Finalize descriptive tenant metadata after partition and policy decisions."""
    configuration = core.get("tenant_read_contract", {}).get("configuration")
    if not isinstance(configuration, dict) or configuration.get("state") != "missing":
        return
    if core.get("state") == "CLEAN":
        core["state"] = "INCOMPLETE"
        _apply_security_scan_policy(
            audit, core, captured, core.get("finding_tier_report"), "INCOMPLETE"
        )
    if core.get("selected_defect_policy") in {
        "source-role-v1",
        "source-role-v2",
        "source-role-v3",
    } and (
        core.get("defect_policy_decision", {}).get("source_sha256") is not None
        or core.get("state") == "INCOMPLETE"
    ):
        return
    message = (
        " Tenant isolation remains unassessed for custom reads; add "
        "`.factory/tenant-read-contract.json` with every tenant-scoped "
        "read and its binding, or explicitly declare an empty read set."
    )
    if message.strip() not in core.get("action_summary", ""):
        core["action_summary"] = core.get("action_summary", "") + message


def security_scan_report(
    audit,
    files: list[Path],
    findings: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
    counts: dict[str, int],
    outcomes: dict[str, int],
    tenant_read_calls: tuple[str, ...],
    tenant_read_bindings: dict[str, tuple[str, ...]],
    oracle_edges: list[dict[str, Any]],
    oracle_configuration: list[dict[str, Any]],
    database_context: dict | None = None,
    tenant_policy_applies: bool = False,
    primitive_source_bytes: dict[str, bytes] | None = None,
    *,
    source_limit: int | None = None,
    collection_identity: dict | None = None,
    security_only: bool = False,
    defect_policy: str = "legacy-v1",
    tenant_read_configuration: dict | None = None,
    producer_source_model=None,
    collection_observation: dict | None = None,
    defer_collection_binding: bool = False,
) -> dict[str, Any]:
    """Assemble and seal the bounded Python security scan report with coverage, source bindings, findings, and its non-runtime, non-approval limits."""
    audit_coverage = audit._security_scan_coverage(
        files,
        outcomes,
        _validate_source_file_limit(
            audit.MAX_SECURITY_SOURCE_FILES if source_limit is None else source_limit
        ),
    )
    state = audit._security_scan_state(
        files, findings, database_context, audit_coverage
    )
    core: dict[str, Any] = {
        "schema": audit.SECURITY_SCHEMA,
        "marker": "SECURITY_AUDIT_COMPLETE",
        "state": state,
        "files_scanned": len(bindings),
        "parse_errors": outcomes["syntax_error"],
        "unreadable_sources": outcomes["unreadable"],
        "oversized_sources": outcomes["too_large"],
        "audit_coverage": audit_coverage,
        "tenant_read_contract": audit._tenant_read_contract(
            tenant_read_calls, tenant_read_bindings, tenant_policy_applies
        ),
        "oracle_context": audit.contracts.import_context_metadata(
            files, oracle_edges, oracle_configuration
        ),
        "sources": bindings,
        "_primitive_source_bytes": primitive_source_bytes or {},
        "database_context": database_context or {},
        "findings": findings,
        "finding_counts": dict(sorted(counts.items())),
        "governance": "human_controlled",
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
        },
        "claim_boundary": "Bounded Python AST pattern scan only. Declared tenant argument bindings verify syntactic pass-through, not tenant identity, authorization, or access isolation; this is not a penetration test, runtime exploit proof, dependency advisory, or release approval.",
    }
    _apply_security_scan_report_metadata(
        core,
        security_only,
        defect_policy,
        tenant_read_configuration,
        collection_identity,
    )
    core["source_manifest_sha256"] = audit.sha256(
        json.dumps(
            {
                "sources": bindings,
                "oracle_context": core["oracle_context"],
                "database_context": core["database_context"],
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    core["action_summary"] = audit._security_scan_action_summary(state)
    if collection_observation is not None and not defer_collection_binding:
        core = _bind_security_scan_collection_observation(
            core,
            collection_observation.get("before"),
            collection_observation.get("after"),
            scan_identity=collection_identity,
            strict_transaction=True,
        )
    return audit._seal_security_scan(
        core,
        **(
            {"producer_source_model": producer_source_model}
            if producer_source_model is not None
            else {}
        ),
    )


def _apply_security_scan_report_metadata(
    core, security_only, defect_policy, tenant_read_configuration, collection_identity
):
    if security_only is True:
        core["oracle_context"]["test_oracle_assessment"] = "NOT_ASSESSED_SECURITY_ONLY"
    if defect_policy != "legacy-v1":
        core["selected_defect_policy"] = defect_policy
    if tenant_read_configuration is not None:
        core["tenant_read_contract"]["configuration"] = deepcopy(
            tenant_read_configuration
        )
    if collection_identity is not None:
        from .pytest_collection_audit import pytest_collection_authoritative

        core["oracle_context"]["static_pytest_collection"] = deepcopy(
            collection_identity
        )
        if not pytest_collection_authoritative(collection_identity):
            core["oracle_context"]["pytest_collection"] = deepcopy(collection_identity)
            core["state"] = "INCOMPLETE"


def _security_scan_context(audit, security_only, evidence, configuration=None):
    """Keep effective security-only mode and its oracle boundary together."""
    if type(security_only) is not bool:
        raise audit.ReviewAuditError("security_only must be a boolean.")
    enabled = security_only or audit._SECURITY_ONLY_SCAN.get() is True
    if enabled and any(value is not None for value in evidence):
        raise audit.ReviewAuditError(
            "security_only cannot credit runtime test-oracle evidence."
        )
    if configuration is not None:
        if not isinstance(configuration, dict) or configuration.get("state") not in (
            "missing",
            "loaded",
        ):
            raise audit.ReviewAuditError("Tenant configuration metadata is malformed.")
        try:
            canonical_bytes(configuration)
        except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
            raise audit.ReviewAuditError(
                "Tenant configuration metadata must contain valid JSON values."
            ) from None
    return audit._security_only_scan_context(enabled)


# Retain the existing import for consumers of the SQL binding helper.
sqlite_parameter_bindings = import_context.sqlite_parameter_bindings


def _prepare_security_scan_transaction(
    audit,
    root,
    evidence,
    tenant_read_calls,
    tenant_read_bindings,
    tenant_read_scopes,
    tenant_policy_applies,
    cache_enabled,
    analysis_profile,
    provider_contracts,
    defect_policy,
    max_files,
    tenant_read_configuration,
    bind_collection_receipt,
    source_partition,
):
    from .finite_capture import provider_analysis_profile
    from .primitive_observation_binding import validate_security_defect_policy

    selected_policy = validate_security_defect_policy(defect_policy)
    if type(bind_collection_receipt) is not bool:
        raise audit.ReviewAuditError("bind_collection_receipt must be a boolean.")
    source_limit = audit._validate_source_file_limit(max_files)
    profile = provider_analysis_profile(analysis_profile, provider_contracts)
    workspace = Path(root).resolve()
    effective_security_only = audit._SECURITY_ONLY_SCAN.get() is True
    receipt_before = None
    if bind_collection_receipt:
        receipt_before = _capture_security_scan_collection(
            workspace, effective_security_only
        )
    if not isinstance(tenant_policy_applies, bool):
        raise audit.ReviewAuditError("tenant_policy_applies must be a boolean.")
    tenant_read_calls = audit._tenant_contract_calls(tenant_read_calls)
    tenant_read_bindings = audit._tenant_contract_bindings(
        tenant_read_bindings, tenant_read_calls
    )
    tenant_read_scopes = audit._validate_tenant_scopes(workspace, tenant_read_scopes)
    cache_enabled = audit._validate_cache_enabled(cache_enabled)
    files = audit._security_source_files(workspace)
    if source_partition is not None:
        index, count = source_partition
        files = files[index - 1 :: count]
    if tenant_policy_applies:
        tenant_read_scopes[""] = {
            "calls": (),
            "bindings": {},
            "_policy_applies": True,
        }
    transaction = SimpleNamespace(
        selected_policy=selected_policy,
        source_limit=source_limit,
        profile=profile,
        workspace=workspace,
        receipt_before=receipt_before,
        effective_security_only=effective_security_only,
        tenant_read_calls=tenant_read_calls,
        tenant_read_bindings=tenant_read_bindings,
        tenant_read_scopes=tenant_read_scopes,
        cache_enabled=cache_enabled,
        files=files,
        blocked=None,
    )
    if len(files) > source_limit:
        blocked = audit._security_source_limit_report(
            workspace,
            files,
            tenant_read_calls,
            tenant_read_bindings,
            tenant_policy_applies,
            evidence,
            profile,
            selected_policy,
            source_limit,
            tenant_read_configuration,
        )
        if bind_collection_receipt:
            after = _capture_security_scan_collection(
                workspace, effective_security_only
            )
            blocked = _bind_security_scan_collection_observation(
                blocked, receipt_before, after
            )
            blocked = audit._seal_security_scan(blocked)
            blocked = _finish_security_scan_collection_receipt(
                audit,
                workspace,
                blocked,
                receipt_before,
                after,
                None,
                effective_security_only,
                strict_transaction=False,
            )
        transaction.blocked = blocked
    return transaction


def _collect_security_scan_inputs(audit, transaction, runtime_requested):
    """Collect the source inventory and any provisional evidence before sealing."""
    database_context = {}
    captured = _CapturedSecuritySources()
    conditional = transaction.profile["conditional"]
    configuration = _ConfigurationProofCapture(
        provisional_exclusions=(
            set()
            if transaction.selected_policy == "source-role-v3"
            and not conditional
            and not runtime_requested
            else None
        )
    )
    producer_source_model = {"configuration_bytes": configuration}
    collection_identity = {}
    scanned = audit._scan_security_sources(
        transaction.workspace,
        transaction.files,
        transaction.tenant_read_calls,
        transaction.tenant_read_bindings,
        transaction.tenant_read_scopes,
        cache_enabled=transaction.cache_enabled and not conditional,
        database_context=database_context,
        primitive_source_bytes_out=captured,
        capture_all_sources=conditional or transaction.selected_policy != "legacy-v1",
        producer_source_model_out=producer_source_model,
        collection_identity_out=collection_identity,
    )
    configuration.bind_provisional_exclusions(captured, transaction.workspace)
    return (
        scanned,
        database_context,
        captured,
        producer_source_model.get("source"),
        collection_identity,
    )


_STATIC_SCAN_MEM_CACHE_LOCK = threading.Lock()
_STATIC_SCAN_MEM_CACHE: dict[str, dict[str, Any]] = {}
_STATIC_SCAN_MEM_MAX = 32
_STATIC_SCAN_ENGINE_DIGEST: str | None = None
_STATIC_SCAN_CACHE_STATS: dict[str, int] = {
    "mem_hits": 0,
    "disk_hits": 0,
    "misses": 0,
    "stores": 0,
}
_STATIC_SCAN_DISK_DISABLED_AFTER_CLEAR = False


def static_scan_cache_clear(*, disable_disk: bool = False) -> None:
    """Clear in-memory static scan cache (and optionally bypass disk cache for deterministic tests)."""
    global _STATIC_SCAN_DISK_DISABLED_AFTER_CLEAR
    with _STATIC_SCAN_MEM_CACHE_LOCK:
        _STATIC_SCAN_MEM_CACHE.clear()
        _STATIC_SCAN_DISK_DISABLED_AFTER_CLEAR = disable_disk


def static_scan_cache_stats() -> dict[str, Any]:
    """Return real bounded counters for the static security scan cache."""
    cache_dir = _static_scan_cache_dir()
    disk_entries = 0
    if cache_dir is not None and cache_dir.is_dir():
        try:
            disk_entries = sum(1 for _ in _scan_cache_files(cache_dir))
        except OSError:
            disk_entries = 0
    with _STATIC_SCAN_MEM_CACHE_LOCK:
        return {
            "mem_entries": len(_STATIC_SCAN_MEM_CACHE),
            "mem_capacity": _STATIC_SCAN_MEM_MAX,
            "disk_entries": disk_entries,
            "disk_capacity": _STATIC_SCAN_DISK_MAX_ENTRIES,
            "mem_hits": _STATIC_SCAN_CACHE_STATS["mem_hits"],
            "disk_hits": _STATIC_SCAN_CACHE_STATS["disk_hits"],
            "misses": _STATIC_SCAN_CACHE_STATS["misses"],
            "stores": _STATIC_SCAN_CACHE_STATS["stores"],
            "engine_sha256_prefix": _static_scan_engine_digest()[:12],
        }


def _static_scan_engine_digest() -> str:
    """Content digest of core scanner modules so any rule/code change invalidates disk cache."""
    global _STATIC_SCAN_ENGINE_DIGEST
    if _STATIC_SCAN_ENGINE_DIGEST is not None:
        return _STATIC_SCAN_ENGINE_DIGEST
    pkg_dir = Path(__file__).resolve().parent
    h = hashlib.sha256(b"cf.static-scan-engine.v2\0")
    for source in sorted(pkg_dir.rglob("*.py")):
        h.update(source.relative_to(pkg_dir).as_posix().encode() + b"\0")
        h.update(hashlib.sha256(source.read_bytes()).digest())
    _STATIC_SCAN_ENGINE_DIGEST = h.hexdigest()
    return _STATIC_SCAN_ENGINE_DIGEST


def _record_static_match(report):
    """Deduplicate verified fingerprints only. A stored match never supplies a verdict."""
    digest = report.get("audit_sha256")
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        return
    key = hashlib.sha256((_static_scan_engine_digest() + digest).encode()).hexdigest()
    payload = {"audit_sha256": digest}
    with _STATIC_SCAN_MEM_CACHE_LOCK:
        if key in _STATIC_SCAN_MEM_CACHE:
            _STATIC_SCAN_CACHE_STATS["mem_hits"] += 1
            return
        disk_allowed = not _STATIC_SCAN_DISK_DISABLED_AFTER_CLEAR
    matched = disk_allowed and _read_scan_cache(key) == payload
    with _STATIC_SCAN_MEM_CACHE_LOCK:
        _STATIC_SCAN_CACHE_STATS["disk_hits" if matched else "misses"] += 1
        _STATIC_SCAN_MEM_CACHE[key] = payload
        if len(_STATIC_SCAN_MEM_CACHE) > _STATIC_SCAN_MEM_MAX:
            _STATIC_SCAN_MEM_CACHE.pop(next(iter(_STATIC_SCAN_MEM_CACHE)))
        if not matched:
            _STATIC_SCAN_CACHE_STATS["stores"] += 1
    if disk_allowed and not matched:
        _write_scan_cache(key, canonical_bytes(payload), payload)


def _scan_profile(
    evidence, source_partition, bind_collection_receipt, analysis_profile, defect_policy
):
    runtime_requested = any(value is not None for value in evidence)
    evidence_profile = (
        runtime_requested,
        bool(bind_collection_receipt),
        analysis_profile,
        defect_policy,
    )
    if source_partition is not None and evidence_profile != (
        False,
        False,
        "source-closed-v1",
        "legacy-v1",
    ):
        raise ValueError("Partitioned scans support local static evidence only.")
    return runtime_requested


def security_scan(
    audit,
    root: Path,
    *,
    tenant_read_calls: tuple[str, ...] = (),
    tenant_read_bindings: tuple[str, ...] = (),
    tenant_read_scopes: dict | None = None,
    tenant_policy_applies: bool = False,
    cache_enabled: bool = True,
    oracle_evidence: str | None = None,
    oracle_trust_root: str | None = None,
    oracle_trust_sha256: str | None = None,
    oracle_environment_sha256: str | None = None,
    analysis_profile: str = "source-closed-v1",
    provider_contracts: tuple[dict, ...] = (),
    defect_policy: str = "legacy-v1",
    max_files: int | None = None,
    security_only: bool = False,
    tenant_read_configuration: dict | None = None,
    bind_collection_receipt: bool = False,
    source_partition: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Run a bounded AST scan with content-bound process-local context reuse."""
    evidence = (
        oracle_evidence,
        oracle_trust_root,
        oracle_trust_sha256,
        oracle_environment_sha256,
    )
    runtime_requested = _scan_profile(
        evidence,
        source_partition,
        bind_collection_receipt,
        analysis_profile,
        defect_policy,
    )
    dispatch = {}
    _SCAN_DISPATCH.set(dispatch)
    with _security_scan_context(
        audit, security_only, evidence, tenant_read_configuration
    ):
        transaction = _prepare_security_scan_transaction(
            audit,
            root,
            evidence,
            tenant_read_calls,
            tenant_read_bindings,
            tenant_read_scopes,
            tenant_policy_applies,
            cache_enabled,
            analysis_profile,
            provider_contracts,
            defect_policy,
            max_files,
            tenant_read_configuration,
            bind_collection_receipt,
            source_partition,
        )
        if transaction.blocked is not None:
            return transaction.blocked
        selected_policy = transaction.selected_policy
        source_limit = transaction.source_limit
        profile = transaction.profile
        workspace = transaction.workspace
        receipt_before = transaction.receipt_before
        effective_security_only = transaction.effective_security_only
        tenant_read_calls = transaction.tenant_read_calls
        tenant_read_bindings = transaction.tenant_read_bindings
        files = transaction.files
        (
            (
                bindings,
                findings,
                counts,
                outcomes,
                oracle_edges,
                oracle_configuration,
            ),
            database_context,
            primitive_source_bytes,
            producer_source_model,
            collection_identity,
        ) = _collect_security_scan_inputs(audit, transaction, runtime_requested)
        receipt_observation = None
        if bind_collection_receipt:
            receipt_after = _capture_security_scan_collection(
                workspace, effective_security_only
            )
            receipt_observation = {"before": receipt_before, "after": receipt_after}
        result = audit._security_scan_report(
            files,
            findings,
            bindings,
            counts,
            outcomes,
            tenant_read_calls,
            tenant_read_bindings,
            oracle_edges,
            oracle_configuration,
            database_context,
            tenant_policy_applies,
            primitive_source_bytes,
            source_limit=source_limit,
            collection_identity=collection_identity,
            security_only=audit._SECURITY_ONLY_SCAN.get() is True,
            defect_policy=selected_policy
            if not profile["conditional"]
            else "legacy-v1",
            tenant_read_configuration=(
                None
                if profile["conditional"] or runtime_requested
                else tenant_read_configuration
            ),
            producer_source_model=producer_source_model,
            collection_observation=receipt_observation,
            defer_collection_binding=runtime_requested,
        )
        result = _finish_native_security_scan(
            audit,
            workspace,
            result,
            evidence,
            profile,
            selected_policy,
            primitive_source_bytes,
            producer_source_model,
            tenant_read_configuration,
        )
        final_result = _finish_security_scan_collection_receipt(
            audit,
            workspace,
            result,
            receipt_before,
            receipt_observation.get("after") if receipt_observation else None,
            collection_identity,
            effective_security_only,
            producer_source_model,
            enabled=bind_collection_receipt,
        )
        if transaction.cache_enabled and not runtime_requested:
            _record_static_match(final_result)
        return _bind_scan_dispatch(final_result, dispatch)


def _bind_scan_dispatch(result, dispatch):
    """Keep process telemetry outside the signed report and detach mutable state."""
    if isinstance(result, _SourceBoundSecurityReport):
        result.scan_dispatch = dict(dispatch) or None
    return result


def _finish_security_scan_collection_receipt(
    audit,
    workspace,
    report,
    before,
    after,
    scan_identity,
    security_only,
    producer_source_model=None,
    strict_transaction=True,
    enabled=True,
):
    if not enabled:
        return report
    final = _capture_security_scan_collection(workspace, security_only)
    current = report.get("oracle_context", {}).get("pytest_collection", {})
    if (
        isinstance(final, dict)
        and final == after
        and isinstance(current, dict)
        and isinstance(current.get("capture_observations"), dict)
    ):
        proof_root = getattr(report, "_source_role_capture", {}).get(
            "fixture_workspace"
        )
        if not proof_root or not report.get("selected_defect_policy"):
            return report
        # Pytest identity does not cover the launch and dependency configuration
        # used by application fixture proofs.
        if (
            proof_root == workspace
            and _security_fixture_verifier_bindings(
                audit, report, proof_root, dict(report._captured_sources)
            )
            is not None
        ):
            return report
        report = report.copy()
        # Keep live authority revocation distinct from a detached JSON receipt.
        report._source_role_capture["fixture_workspace"] = False
        return audit._seal_security_scan(
            report, producer_source_model=producer_source_model
        )
    prepared = _bind_security_scan_collection_observation(
        report,
        before,
        after,
        scan_identity=scan_identity,
        final=final,
        final_checked=True,
        strict_transaction=strict_transaction,
    )
    return audit._seal_security_scan(
        prepared, producer_source_model=producer_source_model
    )


def _finish_native_security_scan(
    audit,
    workspace,
    result,
    evidence,
    profile,
    selected_policy,
    primitive_source_bytes,
    producer_source_model,
    tenant_read_configuration,
):
    """Retain resealing only after conditional or runtime inputs actually change."""
    runtime_requested = any(value is not None for value in evidence)
    if profile["conditional"]:
        from .primitive_observation_binding import apply_conditional_provider_profile

        result = apply_conditional_provider_profile(
            result, profile, primitive_source_bytes
        )
        if selected_policy != "legacy-v1":
            result["selected_defect_policy"] = selected_policy
            result = audit._seal_security_scan(
                result, producer_source_model=producer_source_model
            )
    if tenant_read_configuration is not None and (
        profile["conditional"] or runtime_requested
    ):
        result["tenant_read_contract"]["configuration"] = deepcopy(
            tenant_read_configuration
        )
        if not runtime_requested:
            result = audit._seal_security_scan(result)
    if runtime_requested:
        result = audit._reconcile_runtime_oracles(workspace, result, evidence)
    return result


def _validate_source_file_limit(value: int | None) -> int:
    from .review_audits import MAX_SECURITY_SOURCE_FILES, ReviewAuditError

    if value is None:
        return MAX_SECURITY_SOURCE_FILES
    if type(value) is not int or not 1 <= value <= MAX_SECURITY_SOURCE_FILES:
        raise ReviewAuditError(
            f"max_files must be an integer from 1 to {MAX_SECURITY_SOURCE_FILES}."
        )
    return value


def _security_scan_coverage(
    files: list[Path], outcomes: dict[str, int], limit: int
) -> dict[str, Any]:
    audited = outcomes["audited"]
    attempted = len(files)
    complete = bool(files) and attempted == audited
    if not files:
        measurement_state = "no_eligible_sources"
    elif complete:
        measurement_state = "complete"
    else:
        measurement_state = "incomplete"
    return {
        "language": "Python",
        "files_discovered": len(files),
        "files_attempted": attempted,
        "files_audited": audited,
        "audit_rate": round(audited / len(files), 4) if files else None,
        "rate_defined": bool(files),
        "inventory_complete": True,
        "measurement_state": measurement_state,
        "complete": complete,
        "limit": limit,
    }


def blocked_security_scan_report(
    audit,
    workspace: Path,
    files: list[Path],
    tenant_read_calls: tuple[str, ...],
    tenant_read_bindings: dict[str, tuple[str, ...]],
    tenant_policy_applies: bool = False,
    source_limit: int | None = None,
) -> dict[str, Any]:
    """Return a fail-closed receipt when the bounded inventory is exceeded."""
    relative_paths = [path.relative_to(workspace).as_posix() for path in files]
    source_limit = _validate_source_file_limit(
        audit.MAX_SECURITY_SOURCE_FILES if source_limit is None else source_limit
    )
    advice = (
        f"rerun factory scan --max-files {audit.MAX_SECURITY_SOURCE_FILES}."
        if source_limit < audit.MAX_SECURITY_SOURCE_FILES
        else "partition the workspace to stay within the captured-source bound."
    )
    finding = audit._security_finding(
        "SECURITY_AUDIT_INCOMPLETE",
        ".",
        audit.ast.Module(body=[], type_ignores=[]),
        (
            f"Eligible Python source inventory contains {len(files)} files, above "
            f"the {source_limit}-file scan limit. No files were scanned; {advice}"
        ),
        "INFO",
        files_discovered=len(files),
        files_scanned=0,
    )
    core = {
        "schema": audit.SECURITY_SCHEMA,
        "marker": "SECURITY_AUDIT_COMPLETE",
        "state": "BLOCKED",
        "files_scanned": 0,
        "parse_errors": 0,
        "unreadable_sources": 0,
        "oversized_sources": 0,
        "audit_coverage": {
            "language": "Python",
            "files_discovered": len(files),
            "files_attempted": 0,
            "files_audited": 0,
            "audit_rate": 0.0,
            "rate_defined": True,
            "measurement_state": "blocked",
            "reason": "BUDGET",
            "inventory_complete": True,
            "complete": False,
            "limit": source_limit,
            "inventory_sha256": audit.sha256(
                "\n".join(relative_paths).encode("utf-8")
            ).hexdigest(),
        },
        "tenant_read_contract": audit._tenant_read_contract(
            tenant_read_calls, tenant_read_bindings, tenant_policy_applies
        ),
        "sources": [],
        "oracle_context": {
            "mode": "not_assessed_source_limit",
            "configuration_sources": [],
        },
        "findings": [finding],
        "finding_counts": {finding["code"]: 1},
        "governance": "human_controlled",
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
        },
        "claim_boundary": (
            "No security analysis completed because the eligible Python source "
            "inventory exceeded the configured scan limit. Other languages, "
            "runtime behavior, dependency advisories, and release approval are "
            "outside this scanner's scope."
        ),
        "action_summary": finding["message"],
    }
    return audit._seal_security_scan(core)


# Static-scan acceleration: memoised AST digests, forked per-file scans with
# batch freshness carried back, and the provider-mutation event index.

_DUMP_DIGESTS = weakref.WeakKeyDictionary()


_FORKED_JOB = None
_FORKED_JOB_LOCK = threading.Lock()


def ast_dump_digest(node):
    """sha256 of ast.dump(node), computed once per node object; scanner trees are read-only."""
    digest = _DUMP_DIGESTS.get(node) if isinstance(node, ast.AST) else None
    if digest is None:
        try:
            dump = ast.dump(node, include_attributes=False)
            digest = hashlib.sha256(dump.encode("utf-8")).hexdigest()
        except (TypeError, ValueError):
            digest = ""
        if isinstance(node, ast.AST):
            _DUMP_DIGESTS[node] = digest
    return digest


def scan_workers(jobs):
    """Forked workers on Linux for four or more files; FACTORY_SCAN_WORKERS overrides the count."""

    if jobs < 4 or os.name != "posix" or os.uname().sysname != "Linux":
        return 1
    if threading.active_count() > 1:  # fork() from a threaded process can deadlock
        return 1
    from .worker_budget import optimal_worker_count

    return max(
        1,
        optimal_worker_count(
            "process_pool", items=jobs, env_var="FACTORY_SCAN_WORKERS", cap=16
        ),
    )


def _run_forked(index):
    """Run one job in a forked worker; any exception becomes a sentinel the parent replays."""
    try:
        return True, _FORKED_JOB(index)
    except BaseException:  # noqa: BLE001 - replayed serially so the parent raises it
        return False, None


def map_scan_jobs(jobs, scan, settle=None, absorb=None):
    """Return (job[0], scan(*job)) in input order; forked children inherit the parsed trees.

    settle() runs in the worker after each job and returns picklable state for
    absorb(states) in the parent, so batch checks still see every worker's work.
    A failed job reruns serially in the parent; a dead worker or unpicklable result
    reruns everything serially, so errors and rows match a serial scan.
    """
    from concurrent.futures import ProcessPoolExecutor
    import multiprocessing

    global _FORKED_JOB
    workers = scan_workers(len(jobs))
    if workers < 2 or not _FORKED_JOB_LOCK.acquire(blocking=False):
        return [(job[0], scan_file_progress(job[0], scan(*job))) for job in jobs]
    settle = settle or (lambda: None)
    try:
        _FORKED_JOB = lambda index: (scan(*jobs[index]), settle())  # noqa: E731
        try:
            context = multiprocessing.get_context("fork")
            with ProcessPoolExecutor(workers, mp_context=context) as pool:
                results = []
                for job, result in zip(jobs, pool.map(_run_forked, range(len(jobs)))):
                    if result[0]:
                        scan_file_progress(job[0], result[1][0])
                    results.append(result)
        except Exception:  # noqa: BLE001 - dead worker or unpicklable result: rerun serially
            return [(job[0], scan_file_progress(job[0], scan(*job))) for job in jobs]
    finally:
        _FORKED_JOB = None
        _FORKED_JOB_LOCK.release()

    if absorb is not None:
        absorb([result[1][1] for result in results if result[0]])
    rows = [
        result[1][0] if result[0] else scan_file_progress(job[0], scan(*job))
        for job, result in zip(jobs, results)
    ]
    return [(job[0], row) for job, row in zip(jobs, rows)]


# Job source bytes where a spawn pool beat a warm serial scan on Windows (4 workers,
# 16 CPUs): a cold pool crossed over between 141 KB and 289 KB, a running one near 61 KB.
_SPAWN_SCAN_COLD_BYTES = 256 * 1024
_SPAWN_SCAN_WARM_BYTES = 64 * 1024
_SCAN_DISPATCH: ContextVar[dict | None] = ContextVar("scan_dispatch", default=None)


def last_scan_dispatch():
    """How the latest scan in this context ran, even for a plain-dict report."""
    record = _SCAN_DISPATCH.get()
    return dict(record) if record else None


def note_scan_dispatch(**fields):
    """Record how per-file scans ran. Reports carry it outside audit_sha256."""
    record = _SCAN_DISPATCH.get()
    if record is not None:
        record.update(fields)


def spawn_scan_workers(job_count: int, source_bytes: int) -> int:
    """Spawn pool size on Windows and macOS above the measured break-even; 1 is serial."""

    from .worker_budget import optimal_worker_count, spawn_pool_running

    warm = spawn_pool_running()
    floor = _SPAWN_SCAN_WARM_BYTES if warm else _SPAWN_SCAN_COLD_BYTES
    if job_count < 2 or source_bytes < floor:
        return 1
    if os.name == "posix" and os.uname().sysname == "Linux":
        return 1
    return max(
        1,
        optimal_worker_count(
            "process_pool", items=job_count, env_var="FACTORY_SCAN_WORKERS", cap=8
        ),
    )


def _spawn_snapshots(audit, retained, model_paths, precomputed=None):
    """Parse the parent's whole model so cross-file rules see every source."""
    snapshots, fingerprints = {}, {}
    known = precomputed or {}
    for path in model_paths:
        raw = retained.get(path)
        try:
            tree = ast.parse(raw)
        except (SyntaxError, ValueError, TypeError, RecursionError):
            continue
        sha = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = sha
        snapshots[path] = tree
        fp = known.get((path, sha))
        fingerprints[path] = (
            fp if fp is not None else audit._oracle_tree_fingerprint(tree)
        )
    return snapshots, fingerprints


def _run_spawned_scan_chunk(payload):
    """Spawn starts a fresh interpreter without the parent's scan GC budget."""
    previous = gc.get_threshold()
    tune = (
        sys.implementation.name == "cpython"
        and sys.version_info < (3, 14)
        and previous == (700, 10, 10)
    )
    try:
        if tune:
            gc.set_threshold(20000, 50, 50)
        return run_scan_child(_scan_chunk, payload)
    finally:
        if tune:
            gc.set_threshold(*previous)


_STOCK_AST_PARSE = ast.parse
_STOCK_SPAWN_SNAPSHOTS = _spawn_snapshots
_WORKER_MODEL_CACHE: dict[tuple, tuple] = {}


def _stock_worker_helpers(audit, own_fn):
    return (
        ast.parse is _STOCK_AST_PARSE
        and _spawn_snapshots is _STOCK_SPAWN_SNAPSHOTS
        and getattr(own_fn, "__module__", None)
        == "factoryline.credential_role_constructor_provider"
        and getattr(audit._oracle_tree_fingerprint, "__module__", None)
        == "factoryline.review_audits"
    )


def _sources_cache_digest(payload):
    if isinstance(payload, dict):
        if any(
            not isinstance(p, Path) or type(raw) is not bytes
            for p, raw in payload.items()
        ):
            return None
        parts = sorted(
            (str(p), hashlib.sha256(raw).hexdigest()) for p, raw in payload.items()
        )
        return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()
    if (
        isinstance(payload, tuple)
        and len(payload) == 2
        and isinstance(payload[0], dict)
        and isinstance(payload[1], dict)
        and payload[0].keys() == payload[1].keys()
    ):
        return _packed_sources_digest(payload[0], payload[1])
    return None


def _packed_sources_digest(bindings, packed):
    parts = []
    for p in sorted(bindings, key=str):
        entry, raw = bindings[p], packed[p]
        if (
            not isinstance(p, Path)
            or not isinstance(entry, tuple)
            or len(entry) != 2
            or type(entry[0]) is not int
            or type(entry[1]) is not bytes
            or type(raw) is not bytes
        ):
            return None
        parts.append(
            (str(p), entry[0], entry[1].hex(), hashlib.sha256(raw).hexdigest())
        )
    return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()


def _precomputed_cache_digest(precomputed):
    if precomputed is None:
        return ("none",)
    if not isinstance(precomputed, dict):
        return None
    parts = []
    for k, fp in precomputed.items():
        if (
            not isinstance(k, tuple)
            or len(k) != 2
            or not isinstance(k[0], Path)
            or type(k[1]) is not str
            or type(fp) is not str
        ):
            return None
        parts.append((str(k[0]), k[1], fp))
    parts.sort()
    return ("dict", hashlib.sha256(repr(parts).encode("utf-8")).hexdigest())


def _worker_cache_key(audit, workspace, raw_retained, model_paths, precomputed, own_fn):
    if (
        model_paths is None
        or not isinstance(workspace, Path)
        or not _stock_worker_helpers(audit, own_fn)
    ):
        return None
    src_dig = _sources_cache_digest(raw_retained)
    pre_dig = _precomputed_cache_digest(precomputed)
    if src_dig is None or pre_dig is None:
        return None
    return (
        workspace,
        src_dig,
        model_paths,
        pre_dig,
        own_fn,
        getattr(own_fn, "__code__", None),
        audit._oracle_tree_fingerprint,
    )


def _clear_worker_snapshot_sidecars(audit, snapshots):
    clear = getattr(getattr(audit, "contracts", None), "_clear_analysis_sidecars", None)
    for tree in snapshots.values():
        if clear is not None:
            clear(tree)
        for attr in ("_security_provider_events", "_security_helper_table"):
            if hasattr(tree, attr):
                delattr(tree, attr)


def _worker_cached_inputs(audit, key, items, workspace, own_fn):
    cached = _WORKER_MODEL_CACHE.get(key)
    if cached is None:
        return None
    retained, snapshots, fingerprints, selected = cached
    check_paths = {item[0] for item in items}
    for _, _, _, ctx in items:
        for name in ctx.get("_spawn_callback_pins", ()):
            check_paths.add(Path(name))
    for path in check_paths:
        tree = snapshots.get(path)
        if tree is None or audit._oracle_tree_fingerprint(tree) != fingerprints.get(
            path
        ):
            _WORKER_MODEL_CACHE.pop(key, None)
            return None
    _clear_worker_snapshot_sidecars(audit, snapshots)
    model = own_fn(workspace, snapshots, selected, fingerprints)
    if model is None:
        _WORKER_MODEL_CACHE.pop(key, None)
        return None
    return retained, snapshots, fingerprints, selected, model


def _resolve_worker_model(
    audit, workspace, raw_retained, model_paths, precomputed, items, own_fn, restore_fn
):
    key = _worker_cache_key(
        audit, workspace, raw_retained, model_paths, precomputed, own_fn
    )
    if key is not None:
        hit = _worker_cached_inputs(audit, key, items, workspace, own_fn)
        if hit is not None:
            return (*hit, key, True)
    retained = restore_fn(raw_retained)
    if retained is None:
        return None
    parse = model_paths if model_paths is not None else [item[0] for item in items]
    snapshots, fingerprints = _spawn_snapshots(audit, retained, parse, precomputed)
    model, selected = None, None
    if model_paths is not None:
        if len(snapshots) != len(model_paths):
            return None
        selected = {path: retained.get(path) for path in snapshots}
        model = own_fn(workspace, snapshots, selected, fingerprints)
        if model is None:
            return None
    return retained, snapshots, fingerprints, selected, model, key, False


def _scan_worker_items(
    audit, workspace, retained, snapshots, fingerprints, patterns, items, shared, rebind
):
    rows = []
    for path, calls, bindings, context in items:
        context = {**context, **shared}
        tree = snapshots.get(path)
        if tree is None or not rebind(context, snapshots, fingerprints):
            return None
        args = patterns, retained.get(path), tree, fingerprints.get(path)
        rows.append(
            (
                path,
                audit._security_scan_file_snapshot(
                    workspace, path, calls, bindings, context, *args
                ),
            )
        )
    return rows


def _scan_chunk(payload):
    """Scan one chunk in a spawned worker; return its rows and batch settle state."""
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _own_security_snapshot,
        _restore_scan_sources,
        _rebind_worker_callbacks as rebind,
    )

    workspace, raw_retained, patterns, security_only, configs, model_paths, items = (
        payload[:7]
    )
    precomputed = payload[7] if len(payload) > 7 else None
    resolved = _resolve_worker_model(
        audit,
        workspace,
        raw_retained,
        model_paths,
        precomputed,
        items,
        _own_security_snapshot,
        _restore_scan_sources,
    )
    if resolved is None:
        return None
    retained, snapshots, fingerprints, selected, model, cache_key, cache_hit = resolved
    model_out = {"source": model, "configuration_bytes": configs}
    shared = {
        "_security_source_context": (workspace, retained),
        "_security_launch_configs": configs,
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": {},
        "_security_source_model": model,
    }
    skip_owner = cache_hit or (
        precomputed is None
        and model is not None
        and isinstance(workspace, Path)
        and _stock_worker_helpers(audit, _own_security_snapshot)
    )
    token = audit._SECURITY_ONLY_SCAN.set(bool(security_only))
    try:
        inputs = snapshots, fingerprints, retained
        with ExitStack() as stack:
            if skip_owner:
                stack.enter_context(audit._security_snapshot_analysis_batch(model_out))
            else:
                stack.enter_context(
                    prepared_security_snapshot_batch(
                        audit, workspace, model_out, inputs
                    )
                )
                if model_out["source"] is not model:
                    return None
            rows = _scan_worker_items(
                audit,
                workspace,
                retained,
                snapshots,
                fingerprints,
                patterns,
                items,
                shared,
                rebind,
            )
            if rows is None:
                return None
            settle = _batch_settle(model_out)
        if cache_key is not None and model is not None and selected is not None:
            from .credential_role_constructor_provider import _SPAWN_WIRE_BYTES

            _WORKER_MODEL_CACHE.clear()
            if sum(map(len, retained.values())) <= _SPAWN_WIRE_BYTES:
                _WORKER_MODEL_CACHE[cache_key] = (
                    retained,
                    snapshots,
                    fingerprints,
                    selected,
                )
        return rows, settle
    except (audit.RuntimeAuditError, audit.ReviewAuditError):
        if cache_key is not None:
            _WORKER_MODEL_CACHE.pop(cache_key, None)
        return None
    finally:
        audit._SECURITY_ONLY_SCAN.reset(token)


def _merge_spawned_chunks(source_model_out, parts, order=None):
    """Absorb every chunk's settle state, as the fork path does, then merge rows."""
    _batch_absorb(source_model_out, [part[1] for part in parts])
    rows = [row for part in parts for row in part[0]]
    if order is not None:
        rows.sort(key=lambda row: order.get(row[0], len(order)))
    return rows


_SPAWN_JOB_LOCK = threading.Lock()


class _LocalScanError(Exception):
    """Wrap parent work-stealing scan_fn errors so healthy spawn pools are not retired."""

    def __init__(self, cause: BaseException):
        super().__init__(str(cause))
        self.cause = cause


def _drain_ready_futures(pending, ready, parts, progress):
    failed = False
    for future in ready:
        idx = pending.pop(future)
        part = parts[idx] = future.result()
        if part is None:
            failed = True
        else:
            for path, row in part[0]:
                progress(path, row)
    return failed


def _submit_up_to(pool, queue, pending, limit):
    while queue and len(pending) < limit:
        idx, chunk = queue.pop(0)
        pending[pool.submit(_run_spawned_scan_chunk, chunk)] = idx


def _run_local_window_chunk(
    pool, chunk, job_map, scan_fn, pending, queue, parts, limit
):
    rows = []
    for item in chunk[6]:
        job = job_map[item[0]]
        try:
            row = scan_fn(*job)
        except Exception as exc:
            raise _LocalScanError(exc) from exc
        scan_file_progress(job[0], row)
        rows.append((job[0], row))
        ready = [f for f in pending if f.done()]
        if ready:
            if _drain_ready_futures(pending, ready, parts, scan_file_progress):
                return rows, True
            _submit_up_to(pool, queue, pending, limit)
    return rows, False


def _collect_windowed_batches(pool, chunks, local, max_in_flight):
    """Stream sub-chunks with <= max_in_flight child futures and parent work-stealing."""
    from concurrent.futures import FIRST_COMPLETED, wait

    limit = max(1, int(max_in_flight))
    queue = list(enumerate(chunks))
    parts = [None] * len(chunks)
    pending = {}
    job_map = (
        {job[0]: job for job in local[0]} if local and local[1] is not None else None
    )
    try:
        _submit_up_to(pool, queue, pending, limit)
        while queue or pending:
            if job_map is not None and queue:
                idx, chunk = queue.pop()
                rows, failed = _run_local_window_chunk(
                    pool, chunk, job_map, local[1], pending, queue, parts, limit
                )
                parts[idx] = (rows, None)
                if failed:
                    break
                continue
            if not pending:
                _submit_up_to(pool, queue, pending, limit)
                continue
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            if _drain_ready_futures(pending, done, parts, scan_file_progress):
                break
            _submit_up_to(pool, queue, pending, limit)
    finally:
        for future in pending:
            future.cancel()
    return parts


def _use_windowed_dispatch(chunks, local, max_in_flight):
    if max_in_flight is None:
        return False
    parent_steal = bool(
        local and local[1] is not None and len(local[0]) >= 2 * len(chunks)
    )
    return len(chunks) > max(1, int(max_in_flight)) + int(parent_steal)


def _collect_spawned_parts(pool, chunks, local=None, max_in_flight=None):
    """Checkpoint ready chunks immediately, preserving deterministic batch order."""
    from .credential_role_constructor_provider import _collect_scan_batches

    if _use_windowed_dispatch(chunks, local, max_in_flight):
        return _collect_windowed_batches(
            pool, chunks, local, max(1, int(max_in_flight))
        )
    return _collect_scan_batches(
        pool, chunks, local, _run_spawned_scan_chunk, scan_file_progress
    )


def _spawn_replica_limit(retained, workers):
    from .credential_role_constructor_provider import _SPAWN_WIRE_BYTES

    size = sum(map(len, retained.values()))
    if size <= _SPAWN_WIRE_BYTES:
        return workers
    return max(1, min(workers, workers * _SPAWN_WIRE_BYTES // size))


def _spawn_fallback(reason):
    """Scan serially. The serial rows must replace any the failed pool returned."""
    if kept := (_SCAN_STATS.get() or {}).get("second_pass"):
        kept.forget(resumed=False)
    return note_scan_dispatch(fallback=reason)


def _dispatch_spawn_chunks(chunks, jobs, retained, workers, replicas, scan):
    from .worker_budget import persistent_spawn_pool, retire_spawn_pool

    local = (jobs, scan, retained)
    pool_size = replicas if _use_windowed_dispatch(chunks, local, replicas) else workers
    pool = None
    try:
        pool = persistent_spawn_pool(pool_size)
        return _collect_spawned_parts(pool, chunks, local, max_in_flight=replicas)
    except _LocalScanError as exc:
        raise exc.cause from None
    except Exception as exc:  # noqa: BLE001 - retain serial fallback for this scan
        reason = f"{type(exc).__name__}: {exc}"[:200]
        retire_spawn_pool(reason, expected=pool)
        return _spawn_fallback(reason)


def map_scan_jobs_spawned(
    jobs, workspace, retained, patterns, security_only, model, scan=None
):
    """Run fresh per-file scans on a persistent spawn pool; None means scan serially."""
    from .credential_role_constructor_provider import (
        _spawn_precomputed_fingerprints,
        _spawn_scan_chunks,
    )
    from .worker_budget import spawn_pool_failure

    work = sum(len(retained.get(job[0]) or b"") for job in jobs)
    workers = spawn_scan_workers(len(jobs), work)
    if workers < 2:
        return None
    if spawn_pool_failure() is not None:
        return note_scan_dispatch(fallback="pool disabled: " + spawn_pool_failure())
    if not _SPAWN_JOB_LOCK.acquire(blocking=False):
        return note_scan_dispatch(fallback="spawn pool busy")
    try:
        source = (model or {}).get("source")
        configs = (model or {}).get("configuration_bytes", {})
        paths = None if source is None else tuple(source.snapshots)
        precomputed = _spawn_precomputed_fingerprints(source)
        settings = patterns, security_only, configs, paths
        chunks = _spawn_scan_chunks(
            jobs,
            workers,
            workspace,
            retained,
            *settings,
            precomputed=precomputed,
            parent=scan is not None,
        )
        if chunks is None:
            return note_scan_dispatch(fallback="context not transferable")
        replicas = _spawn_replica_limit(retained, workers)
        parts = _dispatch_spawn_chunks(chunks, jobs, retained, workers, replicas, scan)
        if parts is None:
            return None
        if any(part is None for part in parts):
            return _spawn_fallback("worker could not verify the full snapshot")
        note_scan_dispatch(
            mode="spawn", workers=min(replicas, len(chunks)), fallback=None
        )
        order = {job[0]: idx for idx, job in enumerate(jobs)}
        return _merge_spawned_chunks(model, parts, order=order)
    finally:
        _SPAWN_JOB_LOCK.release()


def _batch_memo(source_model_out):
    source = (source_model_out or {}).get("source")
    return getattr(source, "class_chain_memo", None)


def _batch_settle(source_model_out):
    # The parent's batch exit re-validates every merged path against fresh
    # source, so a worker checks only what lives in its own memory.
    from .credential_role_constructor_provider import _view, helper_epochs_valid

    current = _batch_memo(source_model_out)
    state = getattr(current, "_analysis_batch", None)
    if state is None:
        return None
    fresh = (
        current.matches(current.imports, current.classes, current.audit)
        and _view(current.imports, current.classes) == current.view
        and current.index.inventory == current.inventory
        and helper_epochs_valid(state.helper_epoch)
    )
    return fresh, dict(current.index.validated)


def _batch_absorb(source_model_out, states):
    current = _batch_memo(source_model_out)
    for item in states:
        if item is not None and (current is None or not item[0]):
            if kept := (_SCAN_STATS.get() or {}).get("second_pass"):
                kept.forget()
            raise RuntimeAuditError("E_INPUT_CHANGED", "Shared batch rejected.")
        if item is not None:
            current.index.validated.update(item[1])


def scan_batch_bridge(source_model_out):
    """Carry each forked worker's batch freshness and validated paths back to the parent."""
    return (
        lambda: _batch_settle(source_model_out),
        lambda states: _batch_absorb(source_model_out, states),
    )


def provider_expr_root(expr):
    """The Name at the bottom of an Attribute/Subscript chain, else None (as _provider_paths walks)."""
    while isinstance(expr, (ast.Attribute, ast.Subscript)):
        expr = expr.value
    return expr.id if isinstance(expr, ast.Name) else None


_EMPTY_ROOTS = frozenset()


def provider_event_roots(node):
    """Root names through which _provider_mutation_for_node could record a fact for node."""
    if isinstance(node, ast.Call):
        first = provider_expr_root(node.args[0]) if node.args else None
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        return frozenset(filter(None, (first, provider_expr_root(receiver))))
    if isinstance(node, ast.Name) or (
        isinstance(node, ast.Attribute)
        and not isinstance(node.ctx, (ast.Store, ast.Del))
    ):
        root = provider_expr_root(node)
    else:
        root = provider_expr_root(getattr(node, "value", None))
    return frozenset((root,)) if root else _EMPTY_ROOTS


def provider_reachable_names(aliases, binding_roots):
    """Alias keys plus every name whose recorded binding values reach one, transitively."""
    reachable, changed = set(aliases), True
    while changed:
        changed = False
        for name, roots in binding_roots.items():
            if name not in reachable and not roots.isdisjoint(reachable):
                reachable.add(name)
                changed = True
    return reachable


def _owning_module(nodes, parents):
    node = nodes[0] if nodes else None
    for _ in range(256):
        if node is None or isinstance(node, ast.Module):
            return node
        node = parents.get(id(node))
    return None


def _provider_event_index(nodes, parents):
    """Events, bindings and root names, kept on the owning module for this node tuple and parent map."""
    from .finite_capture import _provider_alias_bindings, _provider_events

    module = _owning_module(nodes, parents)
    cached = getattr(module, "_security_provider_events", None)
    if not (
        cached and cached[1] is parents and (cached[0] is nodes or cached[0] == nodes)
    ):
        events, bindings = (
            _provider_events(nodes, parents),
            _provider_alias_bindings(nodes),
        )
        roots = tuple(map(provider_event_roots, events))
        values = {
            name: frozenset(filter(None, map(provider_expr_root, bound)))
            for name, bound in bindings.items()
        }
        cached = (nodes, parents, events, bindings, roots, values)
        if module is not None:
            module._security_provider_events = cached
    return cached[2:]


def provider_reachable_events(
    nodes, parents, aliases, audit, capture=False, argument=False
):
    """Provider events for nodes that can record a fact, and the alias bindings.

    Events, bindings and root names are kept on the owning module for this exact
    node tuple and parent map. With the plain alias resolver only events whose
    root names reach an alias key (directly or through bindings) are returned,
    plus every node whose capture or argument predicate would run, so predicates
    are evaluated on exactly the original nodes in the original order. The others
    cannot record a fact. Any other resolver gets every event.
    """
    from .review_audits import _resolved_ast_name

    events, bindings, roots, values = _provider_event_index(nodes, parents)
    if getattr(audit, "_resolved_ast_name", None) is not _resolved_ast_name:
        return events, bindings
    reachable = provider_reachable_names(aliases, values)
    gated = (ast.Assign, ast.AnnAssign, ast.NamedExpr) if capture else ()
    kept = tuple(
        e
        for e, r in zip(events, roots)
        if not r.isdisjoint(reachable)
        or isinstance(e, gated)
        or argument
        and _predicate_argument(e)
    )
    return kept, bindings


def _predicate_argument(node):
    """An event that reaches the argument-predicate branch: a name or loaded attribute."""
    return isinstance(node, ast.Name) or (
        isinstance(node, ast.Attribute)
        and not isinstance(node.ctx, (ast.Store, ast.Del))
    )


def _security_scope_helper_table(scope, scope_body):
    cached = getattr(scope, "_security_helper_table", None)
    if cached is not None:
        return cached
    from . import review_audits as audit

    body = scope_body(scope)
    if not any(isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) for i in body):
        table = (False, {}, ())
        scope._security_helper_table = table
        return table
    bindings, steps = {}, []
    for item in body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bindings[item.name] = item
            steps.append((item, True, item.name, item))
            continue
        bound = audit._bound_names(item)
        value = getattr(item, "value", None)
        targets = getattr(item, "targets", [getattr(item, "target", None)])
        alias_target = (
            targets[0].id
            if len(targets) == 1 and isinstance(targets[0], ast.Name)
            else None
        )
        alias_src = value.id if alias_target and isinstance(value, ast.Name) else None
        alias = bindings.get(alias_src) if alias_src is not None else None
        for bound_name in bound:
            bindings[bound_name] = alias if bound_name == alias_target else None
        steps.append((item, False, bound, (alias_src, alias_target)))
    table = (True, bindings, tuple(steps))
    scope._security_helper_table = table
    return table


def _security_prefix_helper_binding(steps, stop_statement, name):
    bindings = {}
    for item, is_func, info, payload in steps:
        if item is stop_statement:
            break
        if is_func:
            bindings[info] = payload
            continue
        alias_src, alias_target = payload
        alias = bindings.get(alias_src) if alias_src is not None else None
        for bound_name in info:
            bindings[bound_name] = alias if bound_name == alias_target else None
    return bindings.get(name)


_PROTOCOL_CATALOG_LOCK = threading.Lock()
_PROTOCOL_CATALOG_CACHE: dict = {}


def _cached_protocol_catalog(raw, expected_sha, reader):
    if not isinstance(raw, bytes):
        return (), {}
    key = (raw, expected_sha)
    with _PROTOCOL_CATALOG_LOCK:
        hit = _PROTOCOL_CATALOG_CACHE.get(key)
    if hit is not None:
        return hit
    facts = tuple(MappingProxyType(fact) for fact in reader(raw))
    grouped = {}
    for fact in facts:
        grouped.setdefault(fact["value"], []).append(fact)
    entry = (facts, {v: tuple(items) for v, items in grouped.items()})
    with _PROTOCOL_CATALOG_LOCK:
        if len(_PROTOCOL_CATALOG_CACHE) >= 4:
            _PROTOCOL_CATALOG_CACHE.clear()
        _PROTOCOL_CATALOG_CACHE[key] = entry
    return entry


def _valid_owned_roots(query_facts, roots) -> bool:
    if not roots:
        return False
    valid_roots = getattr(query_facts, "valid_roots", None)
    if valid_roots is None:
        valid_roots = set()
        query_facts.valid_roots = valid_roots
    try:
        if roots in valid_roots:
            return True
    except TypeError:
        return False
    nodes = query_facts.nodes
    if any(nodes.get(id(node), (None,))[0] is not node for node in roots):
        return False
    if all(type(node).__eq__ is object.__eq__ for node in roots):
        valid_roots.add(roots)
    return True


def _pure_argument_predicate_token(argument_predicate):
    if argument_predicate is None:
        return None
    token = getattr(argument_predicate, "_pure_provider_predicate", None)
    if token is None:
        return None
    return (
        token,
        argument_predicate,
        getattr(argument_predicate, "__code__", None),
        id(getattr(argument_predicate, "__defaults__", None)),
    )


def _build_foreign_provider_batch_entry(
    fc, module, sources, audit, alias_reader, argument_predicate, inventory_projector
):
    from .source_provenance import _foreign_batch_file_facts

    by_hash, fact_counts, error_hashes = {}, defaultdict(int), set()
    wildcard_for_all, total = False, 0
    for source_path, source in sources.items():
        if not str(source_path).lower().endswith(".py"):
            continue
        data = fc._foreign_provider_source_bytes(source)
        if data is None:
            wildcard_for_all = True
            continue
        total += len(data)
        if total > 64 * 1024 * 1024:
            wildcard_for_all = True
            break
        source_hash = import_context._provider_source_digest(module, data)
        if source_hash in by_hash or source_hash in error_hashes:
            continue
        file_facts = _foreign_batch_file_facts(
            fc,
            module,
            data,
            source_hash,
            audit,
            alias_reader,
            argument_predicate,
            inventory_projector,
        )
        if file_facts is None:
            error_hashes.add(source_hash)
            continue
        by_hash[source_hash] = file_facts
        for fact in file_facts:
            fact_counts[fact] += 1
    return (
        by_hash,
        dict(fact_counts),
        frozenset(fact_counts.keys()),
        wildcard_for_all,
        frozenset(error_hashes),
    )


def _provider_batch_index(module, sources, capture, argument, projector):
    if len(sources) > 2048 or (
        capture is not None and (argument is not None or projector is not None)
    ):
        return None
    context = getattr(module, "_security_oracle_context", None)
    return (
        context.get("_security_provider_batch_index")
        if isinstance(context, dict)
        else None
    )


def foreign_provider_batch_aggregate(
    fc,
    module,
    sources,
    current_hash,
    audit,
    aliases,
    alias_reader,
    capture_predicate,
    argument_predicate,
    inventory_projector,
    inventory_dependencies,
    foreign_root=None,
):
    """Share foreign facts while the source paths, bytes and resolver identity match."""
    from .source_provenance import (
        _foreign_batch_file_facts,
        _other_provider_facts,
        foreign_provider_capture_batch,
        foreign_provider_lazy_batch,
    )

    index = _provider_batch_index(
        module, sources, capture_predicate, argument_predicate, inventory_projector
    )
    if not isinstance(index, dict):
        return None
    token = _pure_argument_predicate_token(argument_predicate)
    if argument_predicate is not None and token is None:
        return None
    cache, key = fc._foreign_provider_mutation_cache(
        module,
        "",
        audit,
        alias_reader,
        None,
        None,
        inventory_projector,
        inventory_dependencies,
    )
    if cache is None or key is None:
        return None
    shared = fc, module, sources, current_hash, audit, aliases, alias_reader
    lookup = (
        import_context._provider_source_digest,
        import_context._foreign_source_silent,
    )
    if capture_predicate is not None:
        return foreign_provider_capture_batch(
            *shared,
            capture_predicate,
            foreign_root,
            index,
            key,
            _current_ast_name_resolver(),
            *lookup,
        )
    batch = _provider_batch_key(sources, key, token)
    if foreign_root is not None:
        return foreign_provider_lazy_batch(
            *shared,
            argument_predicate,
            inventory_projector,
            foreign_root,
            index,
            batch,
            *lookup,
            _foreign_batch_file_facts,
        )
    entry = _provider_inventory_entry(
        index,
        batch,
        sources,
        fc,
        module,
        audit,
        alias_reader,
        argument_predicate,
        inventory_projector,
    )
    return _other_provider_facts(entry, current_hash, aliases)


def _provider_inventory_entry(index, batch, sources, fc, module, *analysis):
    snapshot = tuple(sources.items())
    cached = index.get(batch)
    if cached is not None and cached[0] == snapshot:
        return cached[1]
    entry = _build_foreign_provider_batch_entry(fc, module, sources, *analysis)
    if len(index) < 512:
        index[batch] = (snapshot, entry)
    return entry


def _current_ast_name_resolver():
    from . import review_audits

    return review_audits._resolved_ast_name


def _provider_batch_key(sources, base_key, arg_token):
    resolver = _current_ast_name_resolver() if arg_token is not None else None
    return (
        id(sources),
        base_key,
        arg_token,
        resolver,
        getattr(resolver, "__code__", None),
    )
