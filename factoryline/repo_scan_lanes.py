"""Repository scan lanes: analyzer lanes, scan identity, readiness and the sealed result.

Split from ``adoption``; ``adoption`` keeps the scan entry points and re-exports these names.
"""

from __future__ import annotations

import ast
import copy
from collections import Counter
from contextlib import suppress
from hashlib import sha256
import hmac
import math
import tempfile
import json
from .worker_budget import _SCAN_STATS, scan_progress
import os
from pathlib import Path
from typing import Any, Callable
from .first_lap import (
    SCAN_BASELINE_SCHEMA as SCAN_BASELINE_SCHEMA,
    _SEVERITY_RANK,
    _UNACCEPTABLE_FINDINGS,
    _accepted_entry,
    _DISPUTE,
    _LEGACY_UNWAIVABLE_SUNSET,
    _baseline_entry,
    _baseline_summary,
    _declaration_rename,
    _finding_coordinate,
    _finding_rule,
    _finding_scan_order,
    _legacy_static_finding_id,
    _match_baseline,
    _require_judged_scan,
    _severity_rank,
    _static_findings,
    _unwaivable,
    _waivable_signing_role,
    _utc_today,
)
from .run_metrics import _SHA256
from .runtime_audit_common import MAX_SECURITY_SOURCE_FILES
from .protocol import POLYGLOT_SUFFIXES, _local_sources, bind_local_policy
from .workspace_advisor import (
    _enclosing_python_symbol,
    _local_python_reuse,
    _manifest_paths,
    _normalized_code_span,
)
from . import compat_sha as _sha
from .runtime_audit_common import RuntimeAuditError
from .runtime_audit_common import require_digest
import time


def _project_native_worker_execution(result: dict[str, Any]) -> None:
    """Remove only run-envelope fields from the native worker result schema."""
    for key in (
        "run_id",
        "parent_run",
        "sequence",
        "event_sha256",
        "updated_at",
        "review_evidence_path",
    ):
        result.pop(key, None)
    enrollment = result.get("action_enrollment")
    if isinstance(enrollment, dict):
        enrollment.pop("actions_sha256", None)
        for action in enrollment.get("actions", []):
            if isinstance(action, dict):
                action.pop("run_id", None)
                action.pop("action_id", None)
    for lane in result.get("lanes", []):
        if isinstance(lane, dict):
            lane.pop("action_id", None)


def _project_native_observation(domain: object) -> None:
    if isinstance(domain, dict) and isinstance(domain.get("result"), dict):
        domain["result"].pop("run_id", None)


def _scan_identity_projection(result: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic scan content while excluding run receipt evidence."""
    identity = copy.deepcopy(result)
    identity.pop("scan_sha256", None)
    identity.pop("run_receipt_sha256", None)
    deep_audit = identity.get("deep_audit")
    if isinstance(deep_audit, dict):
        deep_audit.pop("telemetry", None)
        deep_audit.pop("audit_sha256", None)
        for lane in deep_audit.get("lanes", []):
            if isinstance(lane, dict) and isinstance(lane.get("result"), dict):
                if lane.get("measurement_id") == "native_worker_execution":
                    _project_native_worker_execution(lane["result"])
                if lane.get("measurement_id") in {
                    "runtime_coverage",
                    "dependencies_and_supply_chain",
                }:
                    _project_native_observation(
                        lane["result"].get("native_observations")
                    )
        native_domains = deep_audit.get("native_domains")
        if isinstance(native_domains, dict):
            for domain in native_domains.get("domains", []):
                _project_native_observation(domain)
            for finding in native_domains.get("findings", []):
                if isinstance(finding, dict):
                    finding.pop("run_id", None)
    return identity


SCHEMA = "factory.deep-repository-audit.v1"


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()


def _lane(
    measurement_id: str,
    *,
    state: str,
    applicable: bool,
    result: Any = None,
    basis: str,
    next_action: str,
    denominator_state: str = "DECLARED",
) -> dict[str, Any]:
    measurement_state = {
        "PASS": "MEASURED",
        "HEALTHY": "MEASURED",
        "CLEAN": "MEASURED",
        "OBSERVED": "MEASURED",
        "NOT_APPLICABLE": "NOT_APPLICABLE",
        "NOT_RUN": "NOT_MEASURED",
        "INCOMPLETE": "NOT_MEASURED",
        "BLOCKED": "BLOCKED",
        "INVALID": "BLOCKED",
        "REVIEW_REQUIRED": "REVIEW_REQUIRED",
    }.get(state, "NOT_MEASURED")
    return {
        "measurement_id": measurement_id,
        "state": state,
        "measurement_state": measurement_state,
        "applicability_state": "APPLICABLE" if applicable else "NOT_APPLICABLE",
        "denominator_state": denominator_state,
        "basis": basis,
        "result": result,
        "next_action": next_action,
    }


def _safe(call: Callable[[], Any], *, error_action: str) -> tuple[Any, str | None]:
    try:
        return call(), None
    except Exception as exc:  # analyzers must not hide a failed lane
        return {
            "state": "INVALID",
            "message": _analyzer_failure_message(exc),
        }, error_action


def _analyzer_failure_message(error):
    """Expose bounded analyzer input errors without serializing arbitrary failures."""
    from .review_audits import ReviewAuditError

    message = "Analyzer failed: " + type(error).__name__
    if isinstance(error, ReviewAuditError):
        detail = " ".join(str(error).split())[:500]
        if detail:
            message += ": " + detail
    return message


def _receipt_inventory(
    root: Path, *, patterns: tuple[str, ...]
) -> list[dict[str, Any]]:
    """Inventory bounded worker receipts without treating presence as proof."""
    evidence_root = root / ".factory"
    if not evidence_root.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    from .deep_audit_io import local_file

    for path in evidence_root.rglob("*"):
        if not any(path.match(pattern) for pattern in patterns) or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        try:
            verified_path = local_file(root, relative)
            with verified_path.open("rb") as stream:
                payload = stream.read(16 * 1024 * 1024 + 1)
        except (OSError, UnicodeError, ValueError):
            continue
        if len(payload) > 16 * 1024 * 1024:
            continue
        parsed_schema = None
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(payload.decode("utf-8"))
                if isinstance(parsed, dict):
                    parsed_schema = parsed.get("schema")
            except (UnicodeError, json.JSONDecodeError):
                parsed_schema = None
        rows.append(
            {
                "path": relative,
                "sha256": sha256(payload).hexdigest(),
                "schema": parsed_schema,
                "verification": "PRESENT_UNVERIFIED",
            }
        )
        if len(rows) >= 256:
            break
    return sorted(rows, key=lambda row: row["path"])


def _state_for_findings(
    result: dict[str, Any], *, clean: str = "PASS", advisory_findings: bool = False
) -> str:
    if result.get("state") in {"BLOCKED", "INVALID"}:
        return "BLOCKED"
    if str(result.get("state", "")).upper() in {
        "INCOMPLETE",
        "NOT_RUN",
        "INSUFFICIENT_EVIDENCE",
    }:
        return "INCOMPLETE"
    if result.get("decision") == "REVIEW_REQUIRED":
        return "REVIEW_REQUIRED"
    if result.get("findings"):
        return "REVIEW_REQUIRED" if advisory_findings else "BLOCKED"
    if result.get("regressions"):
        return "BLOCKED"
    return clean


_SCAN_CACHE_BYTES = 4 * 1024 * 1024
_KEEP_SECONDS = 1  # Finished work a stopped scan may lose. Grows if saving is slow.
_KEEP_MOST = 10  # One stalled write must not put off every later save.


def _read_python_scan(path, key, scope):
    if (
        not path.is_file()
        or path.resolve() != path
        or path.stat().st_size > _SCAN_CACHE_BYTES
    ):
        return None
    with path.open("rb") as f:
        tag, body = f.read(32), f.read(_SCAN_CACHE_BYTES)
    if hmac.compare_digest(tag, hmac.digest(key, scope[0] + body, "sha256")):
        return json.loads(body)
    return None


def _save_python_scan(path, key, scope, result):
    if (
        result.get("audit_coverage", {}).get("complete") is not True
        or result.get("sources") != scope[1]
        or result.get("state") == "INVALID"
    ):
        return
    return _seal_python_scan(path, key, scope, json.dumps(result, sort_keys=True))


def _seal_python_scan(path, key, scope, text):
    """Replace one bounded, authenticated cache file. Report whether it was stored."""
    body = text.encode()
    if len(body) + 32 > _SCAN_CACHE_BYTES:
        return
    fd, tmp = tempfile.mkstemp(".tmp", "observations-", path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(hmac.digest(key, scope[0] + body, "sha256") + body)
        os.replace(tmp, path)
        return True
    finally:
        Path(tmp).unlink(missing_ok=True)


def _exact_json(value):
    """Keep only plain values that decode to the same types."""
    if type(value) is dict:
        return all(type(k) is str and _exact_json(v) for k, v in value.items())
    if type(value) is list:
        return all(map(_exact_json, value))
    return value is None or type(value) in (str, int, float, bool)


class _KeptScanRows:
    """Rows finished under one exact input key, for a retry. Never a verdict."""

    def __init__(self, memo, stats, reused, clean, unchanged):
        path, self.key, (shared, sources) = memo
        self.path = path.with_name("observations-partial.bin")
        exact = b"partial" + shared + json.dumps(sources, sort_keys=True).encode()
        self.scope = (sha256(exact).digest(),)
        self.sources = {row["path"]: row["sha256"] for row in sources}
        self.stats, self.reused, self.clean = stats, reused, clean
        self.unchanged = unchanged
        self.rows, self.second, self.bound = {}, {}, set()
        self.written, self.cost, self.reserve = -math.inf, 0, 0.5

    def _stamp(self):
        """See an edit even when a stopped scan never reaches its final check."""
        found = (os.stat(self.root / name) for name in self.sources)
        return [(row.st_size, row.st_mtime_ns, row.st_ino) for row in found]

    def start(self, root, retained, snapshots):
        """Trust kept rows only while the captured bytes match the input key."""
        self.root = root
        try:
            self.stamp = self._stamp()
            # Above the retention cap the parser binds the bytes it read to each AST.
            captured = {
                p: sha256(retained[root / p]).hexdigest()
                if retained
                else getattr(snapshots[root / p], "_oracle_source_sha256", None)
                for p in self.sources
            }
            if captured == self.sources and self.unchanged():
                self._resume()
        except (OSError, ValueError, KeyError, TypeError):
            self.rows = {}
        return self.lookup

    def _resume(self):
        for torn in self.path.parent.glob("observations-*.tmp"):
            # A recent file can belong to another scan that is still writing it.
            with suppress(OSError):
                if time.time() - torn.stat().st_mtime > 3600:
                    torn.unlink()
        saved = _read_python_scan(self.path, self.key, self.scope) or {}
        self.rows, self.second = saved.get("rows", {}), saved.get("second", {})
        self.resumed = dict(self.rows)
        self.seen, self.first = set(self.rows), len(self.rows)
        self.before = self.first + len(self.second)
        scan_progress(python_files_reused=self.first)
        # A worker pool can hit the limit before any chunk returns a row.
        self.stats["serial_rows"] = saved.get("first") == self.first
        self.stats["keep_row"], self.stats["second_pass"] = self.keep, self
        self._write()

    def lookup(self, relative, data, tree, patterns):
        if relative in self.rows:
            self.reused.append(relative)
            return tuple(self.rows[relative])
        return self.clean and self.clean(relative, data, tree, patterns)

    def keep(self, path, row):
        """Store finished work now. The worker can be stopped at any moment."""
        relative = path.relative_to(self.root).as_posix()
        if relative in self.seen:
            return
        self.seen.add(relative)
        if row[2] == "audited" and _exact_json([*row]):
            self.rows[relative] = json.loads(json.dumps(row))
        self._save(len(self.seen) == len(self.sources))

    def checked(self, captured):
        """Second-pass rows already regenerated from these exact bytes."""
        self.bound = {
            path
            for path, raw in captured.items()
            if self.sources.get(path) == sha256(raw).hexdigest()
        }
        return {p: copy.deepcopy(self.second[p]) for p in self.bound & {*self.second}}

    def keep_check(self, path, rows):
        """A failed regeneration returns no rows, so never keep an empty answer."""
        if rows and path in self.bound and _exact_json(rows):
            self.second[path] = copy.deepcopy(rows)
            self._save()

    def forget(self, resumed=True):
        """Drop a rejected batch, and earlier attempts too unless told otherwise."""
        self.rows = {} if resumed else dict(self.resumed)
        self.second, self.seen = {} if resumed else self.second, set(self.rows)
        self.path.unlink(missing_ok=True)
        if self.rows:
            self._write()

    def _save(self, now=False):
        """Aim to spend about a twentieth of the scan on saving it."""
        start = time.monotonic()
        gap = min(_KEEP_MOST, _KEEP_SECONDS * max(1, 20 * self.cost))
        urgent = self.stats.get("_scan_deadline", math.inf) - start <= 15
        if now or start - self.written >= gap or (urgent and self.cost < self.reserve):
            self._write()
            self.written = time.monotonic()
            self.cost = self.written - start
            if urgent:
                self.reserve -= self.cost

    def _write(self):
        kept = {"first": self.first, "rows": self.rows, "second": self.second}
        text = json.dumps(kept)
        with suppress(OSError):
            stored = self._stamp() == self.stamp and _seal_python_scan(
                self.path, self.key, self.scope, text
            )
            # Promise a useful retry only after this attempt added something.
            if stored and len(self.rows) + len(self.second) > self.before:
                scan_progress(kept=len(self.rows))


def _cached_python_lane(scan, root, **options):
    """CLI-only local observations. Never persist a baseline decision, worker result or gate."""

    stats = _SCAN_STATS.get()
    if not stats:
        return scan(root, **options)
    stats["phase"] = "Python analysis"
    started = time.perf_counter()
    try:
        result = _reuse_python_observations(scan, root, options, stats)
        scan_progress(
            phase="checking coverage",
            coverage=result.get("audit_coverage", {}),
            findings=result.get("findings", []),
            reused=stats["python_files_reused"],
        )
        return result
    finally:
        # A complete hit skips scan(), leaving the private source snapshot in stats.
        _drop_scan_hooks(stats)
        stats["python_ms"] = round((time.perf_counter() - started) * 1000)
        stats["phase"] = "checking coverage"


def _match_python_scan(memo, stats, reused, matches_test, unchanged):
    saved = _read_python_scan(*memo)
    # The HMAC binds shared inputs and the previous report's source digests.
    if saved and saved["sources"] == memo[2][1]:
        return saved
    inputs = stats.get("_prescan")
    clean = saved and _local_python_reuse(saved, reused, matches_test, inputs)
    stats["reuse_rows"] = _KeptScanRows(memo, stats, reused, clean, unchanged).start
    return None


def _store_python_scan(memo, result, stats):
    """Store a complete result; its partial rows are then no longer needed."""
    if _save_python_scan(*memo, result):
        stats["cache"] = "stored"
        memo[0].with_name("observations-partial.bin").unlink(missing_ok=True)


def _drop_scan_hooks(stats):
    for name in ("reuse_rows", "keep_row", "second_pass", "serial_rows", "_prescan"):
        stats.pop(name, None)


def _reuse_python_observations(scan, root, options, stats):
    from . import review_audits as audit
    from .context_efficiency import _scan_memo, _scan_input_key

    # Static and full scans use the same unpartitioned Python analysis.
    if options.get("source_partition") is None:
        options.pop("source_partition", None)
    memo = None
    reused = []

    def unchanged():
        return memo[2] == _scan_input_key(root, options)

    errors = (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        audit.ReviewAuditError,
    )
    try:
        if stats["reuse"] and not any(k.startswith("oracle_") for k in options):
            memo = _scan_memo(root, options)
        if (
            memo
            and (
                saved := _match_python_scan(
                    memo, stats, reused, audit._pytest_file_matches, unchanged
                )
            )
            and unchanged()
        ):
            stats["python_files_reused"] = saved["audit_coverage"]["files_audited"]
            stats["cache"] = "reused"
            return saved
    except errors:
        memo = None
    if not memo and stats.get("prewarm"):
        raise ValueError("Workspace cannot be cached.")
    result = scan(root, **options)
    stable = False
    try:
        if memo and result.get("sources") == memo[2][1] and unchanged():
            stable = True
            _store_python_scan(memo, result, stats)
    except errors:
        pass
    if reused and not stable:
        # Retrying just Python could pair fresh rows with a stale outer inventory.
        raise audit.ReviewAuditError(
            "Workspace changed during Python scan. Scan again."
        )
    stats["python_files_reused"] = len(reused)
    return result


def _python_audit_lanes(
    workspace: Path,
    python_count: int,
    tenant_contract: str,
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    lanes: list[dict[str, Any]] = []
    if python_count:
        from .review_audits import (
            load_tenant_read_contract,
            security_evals,
            security_scan,
        )

        try:
            calls, bindings, contract = load_tenant_read_contract(
                workspace, tenant_contract
            )
            security = _cached_python_lane(
                security_scan,
                workspace,
                max_files=max_files,
                tenant_read_calls=tuple(calls),
                tenant_read_bindings=tuple(bindings),
                tenant_read_scopes=contract.get("scoped_reads"),
                tenant_policy_applies=contract.get("policy_applies", False),
                **(oracle_options or {}),
            )
            security_state = _state_for_findings(
                security,
                clean=security.get("state", "INVALID"),
                advisory_findings=True,
            )
        except Exception as exc:
            security = {
                "state": "INVALID",
                "message": _analyzer_failure_message(exc),
            }
            security_state = "BLOCKED"
        lanes.append(
            _lane(
                "python_ast_security",
                state=security_state,
                applicable=True,
                result=security,
                basis=f"Python AST security, hollow-test, tenant-contract and alias-aware checks over the {max_files or MAX_SECURITY_SOURCE_FILES}-file scanner boundary.",
                next_action=security.get(
                    "action_summary", "Resolve Python security or test-oracle findings."
                ),
                denominator_state="MEASURED"
                if security_state != "BLOCKED"
                else "DECLARED",
            )
        )
        evals, error = _safe(
            security_evals,
            error_action="Repair the scanner self-evaluation fixtures and rerun.",
        )
        if error:
            evals["next_action"] = error
        lanes.append(
            _lane(
                "scanner_self_evaluation",
                state="PASS" if evals.get("state") == "PASS" else "BLOCKED",
                applicable=True,
                result=evals,
                basis="Adversarial and safe-control fixtures for scanner rule behavior; separate from repository findings.",
                next_action=evals.get(
                    "action_summary", "Repair failed scanner self-evaluations."
                ),
            )
        )
    else:
        lanes.extend(
            [
                _lane(
                    "python_ast_security",
                    state="NOT_APPLICABLE",
                    applicable=False,
                    basis="No Python source was discovered.",
                    next_action="Run a language-specific security lane for each detected non-Python language.",
                    denominator_state="MEASURED",
                ),
                _lane(
                    "scanner_self_evaluation",
                    state="NOT_APPLICABLE",
                    applicable=False,
                    basis="Python scanner self-evaluation is not applicable without Python source.",
                    next_action="Use the applicable language-specific verifier suite.",
                    denominator_state="MEASURED",
                ),
            ]
        )

    return lanes


_WORKER_CONFIG = ".factory/native-worker-config.json"


def _worker_inputs(workspace, config):
    """Resolve the same bounded files for read-only inspection and execution."""
    from .deep_audit_io import LIMIT, local_file, strict_json

    with local_file(workspace, config).open("rb") as stream:
        settings = strict_json(stream.read(LIMIT + 1))
    scope = settings.pop("scope", "full")
    required = {
        "manifest",
        "manifest_sha256",
        "authorization",
        "trust_root",
        "trust_root_sha256",
    }
    if set(settings) != required or scope not in ("full", "local-static"):
        raise ValueError(
            "Worker configuration fields or scope do not match the execution contract"
        )
    return dict(
        manifest=local_file(workspace, settings["manifest"]),
        manifest_sha256=require_digest(settings["manifest_sha256"], "manifest_sha256"),
        authorization=local_file(workspace, settings["authorization"]),
        trust_root=local_file(workspace, settings["trust_root"]),
        trust_root_sha256=require_digest(
            settings["trust_root_sha256"], "trust_root_sha256"
        ),
        **({"local_static": True} if scope == "local-static" else {}),
    )


def inspect_worker_config(
    workspace: Path, config: str, *, workspace_only=False
) -> dict:
    """Check the signed plan offline. Do not launch tools or grant coverage."""
    from .deep_audit_contract import load_execution_manifest
    from .deep_audit_attestation import verify_execution_authorization

    report = dict(
        executed=False, coverage_verified=False, independent_review_required=True
    )
    stage = "configuration"
    try:
        inputs = _worker_inputs(workspace, config)
        stage = "manifest"
        local = inputs.pop("local_static", False)
        plan = load_execution_manifest(
            inputs.pop("manifest"),
            inputs["manifest_sha256"],
            candidate_root=workspace,
            local_static=local,
            workspace_only=workspace_only,
        )
        stage = "authorization"
        verify_execution_authorization(plan, **inputs)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, RuntimeAuditError) else "INVALID"
        return dict(report, state="BLOCKED", stage=stage, code=code)
    return dict(
        report,
        state="SIGNATURE_VERIFIED",
        scope="local-static" if local else "full",
        manifest_sha256=inputs["manifest_sha256"],
        trust_root_sha256=inputs["trust_root_sha256"],
        candidate_sha256=plan["candidate_sha256"],
        lanes=len(plan["lanes"]),
        static_languages=_static_plan_modes(plan),
    )


def _static_plan_modes(plan):
    """Report static declarations only after the signed plan has been verified."""
    from .deep_audit_io import LANGUAGES

    modes = {}
    for lane in plan["lanes"]:
        if lane["family"] != "static":
            continue
        for language in lane["languages"]:
            if language in LANGUAGES:
                modes.setdefault(language, "limited")
                if lane["mode"] == "interprocedural-full":
                    modes[language] = "full"
    return dict(sorted(modes.items()))


def project_readiness(workspace: Path) -> dict:
    """One bounded project snapshot for read-only clients. No host tools or raw paths."""
    from .live_activity import recent_project_proofs, workspace_focus

    proofs = recent_project_proofs(workspace)
    config = workspace / _WORKER_CONFIG
    worker = {"state": "MISSING"}
    if config.exists() or config.is_symlink():
        worker = inspect_worker_config(workspace, _WORKER_CONFIG, workspace_only=True)
    focus = workspace_focus(workspace)
    if focus["situation"] == "IDLE" and worker["state"] == "BLOCKED":
        focus.update(situation="WORKER_BLOCKED", next_action="VERIFY_WORKERS")
    packet = {
        "schema": "factory.project-readiness.v1",
        "worker_state": worker["state"],
        "worker_stage": worker.get("stage"),
        "worker_scope": worker.get("scope"),
        "static_languages": worker.get("static_languages", {}),
        "operator_check": worker.get("code") == "E_OPERATOR_BUNDLE",
        **focus,
        "attempted": proofs["attempted"],
        "caught": proofs["caught"],
        "active_days": proofs["active_days"],
        "repeat_proof": proofs["repeat_proof"],
        "time_to_second_seconds": proofs["time_to_second_seconds"],
        "coverage_verified": False,
        "release_approval": False,
        "independent_review_required": True,
    }
    return {**packet, "receipt_sha256": _sha(packet)}


def _native_worker_lane(
    workspace: Path, config: str | None, applicable: bool
) -> dict[str, Any]:
    """Execute authorized native worker plans discovered in the workspace."""
    action = "Configure .factory/native-worker-config.json with a signed execution manifest, authorization and pinned trust root."
    default_config = workspace / _WORKER_CONFIG
    if config is None and (default_config.exists() or default_config.is_symlink()):
        config = _WORKER_CONFIG
    if config is None:
        return _lane(
            "native_worker_execution",
            state="NOT_RUN" if applicable else "NOT_APPLICABLE",
            applicable=applicable,
            basis="Isolated native scanners require explicit signed authorization.",
            next_action=action,
        )
    from .deep_audit import scan_deep_audit

    def execute() -> dict:
        inputs = _worker_inputs(workspace, config)
        return scan_deep_audit(
            workspace, inputs.pop("manifest"), inputs.pop("manifest_sha256"), **inputs
        )

    result, error = _safe(execute, error_action=action)
    state = "BLOCKED" if error else "INCOMPLETE"
    if not error and result.get("analysis_complete") is True:
        state = "REVIEW_REQUIRED"
    return _lane(
        "native_worker_execution",
        state=state,
        applicable=True,
        result=result,
        basis="Worker execution reports the boundary declared by its signed manifest, with authorization and trust-root checks.",
        next_action=action
        if error
        else "Inspect native gaps and repairs; obtain independent agent review for this run before release.",
    )


def _candidate_inventory_lane(
    inventory: dict[str, Any], source_count: int
) -> dict[str, Any]:
    truncated = inventory.get("files_truncated")
    return _lane(
        "candidate_inventory",
        state="PASS" if source_count and not truncated else "INCOMPLETE",
        applicable=True,
        result=inventory,
        basis="Bounded relative-path inventory with byte sizes and stable digest.",
        next_action=(
            "Resolve an empty or truncated candidate inventory before trusting any lane."
            if not source_count or truncated
            else "Inventory is bound; continue through every applicable lane."
        ),
        denominator_state="MEASURED",
    )


def _architecture_health_lane(workspace: Path) -> dict[str, Any]:
    policy_path = workspace / "architecture-policy.json"
    if not policy_path.is_file():
        return _lane(
            "architecture_health",
            state="NOT_APPLICABLE",
            applicable=False,
            basis="No architecture-policy.json was supplied by this repository.",
            next_action="Add a reviewed architecture policy if architecture budgets are required.",
            denominator_state="UNDECLARED",
        )
    from .architecture_health import evaluate_architecture_health

    result, error = _safe(
        lambda: evaluate_architecture_health(workspace, policy_path, strict=True),
        error_action="Repair the architecture policy or runner error, then rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "architecture_health",
        state=_state_for_findings(result, clean=result.get("decision", "INVALID")),
        applicable=True,
        result=result,
        basis="Strict architecture budgets, file-size guards, boundaries, changelog and cadence policy.",
        next_action=result.get("next_action", "Resolve architecture findings."),
    )


def _pattern_guard_path_lane(workspace: Path, source_count: int) -> dict[str, Any]:
    review_policy = workspace / ".factory" / "review-audits.json"
    if not review_policy.is_file():
        return _lane(
            "pattern_and_guard_path_audit",
            state="NOT_MEASURED",
            applicable=bool(source_count),
            basis="No .factory/review-audits.json manifest was supplied.",
            next_action="Create a project review-audits manifest before treating pattern coverage as measured.",
            denominator_state="UNDECLARED",
        )
    from .review_audits import audit_code

    result, error = _safe(
        lambda: audit_code(workspace, ".factory/review-audits.json", tool="all"),
        error_action="Repair or bind the project review-audits manifest, then rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "pattern_and_guard_path_audit",
        state=_state_for_findings(result),
        applicable=True,
        result=result,
        basis="Manifest-bound patterns and guard paths; unlisted paths are not silently counted as clean.",
        next_action=result.get(
            "next_action", "Resolve each pattern or guard-path finding."
        ),
    )


def _unique_coverage_paths(values):
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value for value in values
    ):
        return None
    paths = set(values)
    return paths if len(paths) == len(values) else None


def _native_static_paths(row, source_paths):
    paths = _unique_coverage_paths(row.get("covered_paths"))
    if (
        row.get("state") == "OBSERVED"
        and row.get("gaps") == []
        and _unique_coverage_paths(row.get("obligations"))
        and paths
        and paths <= source_paths
        and all(
            _SHA256.fullmatch(str(row.get(key, "")))
            for key in ("report_sha256", "coverage_sha256", "challenge_sha256")
        )
    ):
        return paths
    return set()


def _non_python_security_lane(
    workspace: Path, languages: list[str], execution: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Project the in-process scan_deep_audit result, never a receipt file."""
    non_python = [name for name in languages if name not in {"python", "docs"}]
    receipts = _receipt_inventory(
        workspace,
        patterns=(
            "*.sarif",
            "*codeql*.json",
            "*semgrep*.json",
            "*gitleaks*.json",
            "*trivy*.json",
        ),
    )
    result = {"receipts": receipts, "verification": "UNVERIFIED"}
    state = "NOT_MEASURED" if non_python else "NOT_APPLICABLE"
    if non_python and execution and execution.get("candidate_sha256"):
        from .deep_audit_io import inventory_candidate

        inventory = inventory_candidate(workspace)
        source_paths = {row["path"] for row in inventory["files"]}
        current = (
            not inventory["gaps"]
            and len(source_paths) == len(inventory["files"])
            and not any(
                row.get("code")
                in {"SOURCE_CHANGED_DURING_RUN", "CANDIDATE_DRIFT", "SNAPSHOT_DRIFT"}
                for row in execution.get("gaps", [])
            )
            and inventory["candidate_sha256"] == execution["candidate_sha256"]
        )
        workers = [
            row for row in execution.get("lanes", []) if row.get("family") == "static"
        ]
        observed = []
        covered = set()
        for row in workers if current else ():
            if paths := _native_static_paths(row, source_paths):
                observed.append(row)
                covered.update(paths)
        language_results = []
        for language in non_python:
            group = {
                "c_cpp": {"c", "cpp"},
                "shell": {"shell", "powershell"},
            }.get(language, {language})
            sources = [row for row in inventory["files"] if row["language"] in group]
            covered_paths = [row["path"] for row in sources if row["path"] in covered]
            count = len(covered_paths)
            complete = count > 0 and count == len(sources)
            language_results.append(
                {
                    "language": language,
                    "sources": sources,
                    "covered": count,
                    "covered_paths": covered_paths,
                    "state": "REVIEW_REQUIRED" if complete else "INCOMPLETE",
                }
            )
        state = (
            "REVIEW_REQUIRED"
            if all(row["state"] == "REVIEW_REQUIRED" for row in language_results)
            and len(observed) == len(workers)
            else "INCOMPLETE"
        )
        result.update(
            languages=language_results,
            workers=[
                {key: value for key, value in row.items() if key != "action_id"}
                for row in workers
            ],
            candidate_sha256=execution["candidate_sha256"],
            sources=inventory["files"],
            source_current=current,
            remaining_gaps=execution.get("gaps", []),
            findings=[
                finding for row in observed for finding in row.get("findings", [])
            ],
            verification="SCOPED" if state == "REVIEW_REQUIRED" else "INCOMPLETE",
        )
    return _lane(
        "non_python_security",
        state=state,
        applicable=bool(non_python),
        result=result,
        basis="The bundled AST lane does not cover non-Python source languages; native observations are bounded by captured paths and obligations.",
        next_action=(
            "Run and verify language-specific CodeQL/Semgrep or equivalent worker receipts for: "
            + ", ".join(non_python)
            if non_python
            else "No non-Python source was discovered."
        ),
        denominator_state=("SCOPED" if state == "REVIEW_REQUIRED" else "UNMEASURED")
        if non_python
        else "MEASURED",
    )


def _documentation_integrity_lane(
    documentation_count: int,
) -> dict[str, Any]:
    applicable = bool(documentation_count)
    return _lane(
        "documentation_integrity",
        state="NOT_MEASURED" if applicable else "NOT_APPLICABLE",
        applicable=applicable,
        result={"files_discovered": documentation_count},
        basis="Documentation was inventoried separately from executable source; links, examples and product claims need explicit documentation checks.",
        next_action=(
            "Run canonical-document, link, example and claim-boundary checks for the documentation set."
            if applicable
            else "No supported documentation files were discovered."
        ),
        denominator_state="UNMEASURED" if applicable else "MEASURED",
    )


def _workflow_integrity_lane(workspace: Path) -> dict[str, Any]:
    workflow_dir = workspace / ".github" / "workflows"
    if not workflow_dir.is_dir() or not list(workflow_dir.glob("*.y*ml")):
        return _lane(
            "workflow_integrity",
            state="NOT_APPLICABLE",
            applicable=False,
            basis="No GitHub workflow files were discovered.",
            next_action="Declare a CI profile if external workflow integrity is in scope.",
            denominator_state="MEASURED",
        )
    from .workflow_audit import audit_action_pins

    result, error = _safe(
        lambda: audit_action_pins(workspace),
        error_action="Repair workflow evidence and rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "workflow_integrity",
        state=_state_for_findings(result),
        applicable=True,
        result=result,
        basis="GitHub workflow syntax and immutable action/container reference pinning.",
        next_action=result.get(
            "next_action", "Pin every workflow action to an immutable revision."
        ),
    )


def _requirement_runtime_lanes(
    workspace: Path, code_count: int
) -> list[dict[str, Any]]:
    from .attribution import requirement_coverage
    from .runtime_coverage import read_runtime_coverage_report

    requirement = requirement_coverage(workspace)
    applies = bool(requirement.get("applicable"))
    requirement_lane = _lane(
        "requirement_to_test_coverage",
        state=(
            "PASS"
            if requirement.get("status") == "complete"
            else "NOT_APPLICABLE"
            if not applies
            else "INCOMPLETE"
        ),
        applicable=applies,
        result=requirement,
        basis="Requirement manifest to non-hollow smoke-test mapping when an app blueprint declares it.",
        next_action=(
            "Resolve uncovered requirements."
            if applies
            else "No app requirement manifest declared."
        ),
        denominator_state="MEASURED" if applies else "UNDECLARED",
    )

    runtime = read_runtime_coverage_report(workspace, include_files=True)
    runtime_state = (
        "PASS"
        if runtime.get("state") == "OBSERVED"
        and runtime.get("receipt_status") == "VERIFIED"
        else "NOT_MEASURED"
        if runtime.get("state") == "NOT_RUN"
        else "INCOMPLETE"
    )
    runtime_lane = _lane(
        "runtime_coverage",
        state=runtime_state,
        applicable=bool(code_count),
        result=runtime,
        basis="Hash-bound Coverage.py statement and branch evidence; runtime counts do not prove correctness.",
        next_action="Run the project tests with the documented coverage profile and bind a clean receipt.",
        denominator_state=(
            "MEASURED" if runtime.get("state") == "OBSERVED" else "UNMEASURED"
        ),
    )
    return [requirement_lane, runtime_lane]


def _supply_chain_lane(workspace: Path) -> dict[str, Any]:
    manifests = _manifest_paths(workspace)
    receipts = _receipt_inventory(
        workspace,
        patterns=(
            "*.sbom.json",
            "*osv*.json",
            "*supply-chain*.json",
            "*provenance*.json",
        ),
    )
    has_manifests = bool(manifests)
    return _lane(
        "dependencies_and_supply_chain",
        state="NOT_MEASURED" if has_manifests else "NOT_APPLICABLE",
        applicable=has_manifests,
        result={
            "manifests": manifests,
            "worker_receipts": receipts,
            "verification": "UNVERIFIED",
        },
        basis="Dependency manifests were inventoried; advisory, SBOM and provenance workers require explicit receipts.",
        next_action=(
            "Generate a pinned SBOM and run OSV/advisory/provenance workers."
            if has_manifests
            else "No supported dependency manifest was discovered."
        ),
        denominator_state="UNMEASURED" if has_manifests else "MEASURED",
    )


def _native_domain_projection(lanes: list[dict[str, Any]]) -> dict[str, Any]:
    """Project fresh engine output, never receipt filenames, into bounded domains."""
    execution = next(
        row.get("result") or {}
        for row in lanes
        if row["measurement_id"] == "native_worker_execution"
    )
    domains = []
    findings = []
    families = ("static", "secrets", "configuration", "dependencies", "runtime", "fuzz")
    for family in families:
        workers = [
            row for row in execution.get("lanes", []) if row.get("family") == family
        ]
        observed = [
            row
            for row in workers
            if row.get("state") == "OBSERVED" and not row.get("gaps")
        ]
        current = bool(execution.get("candidate_sha256")) and not any(
            row.get("code")
            in {"SOURCE_CHANGED_DURING_RUN", "CANDIDATE_DRIFT", "SNAPSHOT_DRIFT"}
            for row in execution.get("gaps", [])
        )
        state = (
            "REVIEW_REQUIRED"
            if observed and len(observed) == len(workers) and current
            else "INCOMPLETE"
            if workers
            else "NOT_RUN"
        )
        domains.append(
            _lane(
                "native_" + family,
                state=state,
                applicable=True,
                result={
                    "workers": workers,
                    "observed_workers": len(observed) if current else 0,
                    "run_id": execution.get("run_id"),
                    "candidate_sha256": execution.get("candidate_sha256"),
                    "manifest_sha256": execution.get("manifest_sha256"),
                    "execution_gaps": execution.get("gaps", []),
                    "source_current": current,
                    "authority": "none",
                },
                basis="Validated native execution observations cover only the recorded paths and obligations; not whole-domain approval.",
                next_action="Review findings and worker coverage/challenge gaps; supply missing source-bound obligations and rerun affected workers.",
                denominator_state="SCOPED" if observed and current else "UNMEASURED",
            )
        )
        for worker in workers:
            findings.extend(
                {
                    **finding,
                    "family": family,
                    "engine": worker["engine"],
                    "candidate_sha256": execution.get("candidate_sha256"),
                    "run_id": execution.get("run_id"),
                    "source_current": current,
                    "worker_state": worker["state"],
                    "report_sha256": worker.get("report_sha256"),
                }
                for finding in worker.get("findings", [])
            )
    targets = {
        "dependencies": "dependencies_and_supply_chain",
        "runtime": "runtime_coverage",
    }
    for family, target in targets.items():
        lane = next(row for row in lanes if row["measurement_id"] == target)
        domain = next(
            row for row in domains if row["measurement_id"] == "native_" + family
        )
        lane["result"]["native_observations"] = domain
    return {"domains": domains, "findings": findings, "authority": "none"}


def _deep_audit_report(
    lanes: list[dict[str, Any]],
    python_count: int,
    languages: list[str],
    max_files: int | None = None,
) -> dict[str, Any]:
    applicable = [lane for lane in lanes if lane["applicability_state"] == "APPLICABLE"]
    blocked = [lane for lane in applicable if lane["measurement_state"] == "BLOCKED"]
    unmeasured = [
        lane for lane in applicable if lane["measurement_state"] == "NOT_MEASURED"
    ]
    review_required = [
        lane for lane in applicable if lane["measurement_state"] == "REVIEW_REQUIRED"
    ]
    measured = [lane for lane in applicable if lane["measurement_state"] == "MEASURED"]
    state = (
        "BLOCKED"
        if blocked
        else "INCOMPLETE"
        if unmeasured or review_required
        else "PASS"
    )
    return {
        "schema": SCHEMA,
        "state": state,
        "scope": {
            "root": ".",
            "python_source_limit": max_files or MAX_SECURITY_SOURCE_FILES,
            "python_source_discovered": python_count,
            "languages": languages,
        },
        "lanes": lanes,
        "native_domains": _native_domain_projection(lanes),
        "coverage": {
            "applicable": len(applicable),
            "measured": len(measured),
            "blocked": len(blocked),
            "unmeasured": len(unmeasured),
            "review_required": len(review_required),
            "not_applicable": len(lanes) - len(applicable),
            "audit_rate": round(len(measured) / len(applicable), 4)
            if applicable
            else None,
        },
        "claim_boundary": "Full local orchestration of available evidence lanes; not a penetration test, runtime certification, or release approval.",
        "next_actions": [
            lane["next_action"] for lane in [*blocked, *unmeasured, *review_required]
        ],
    }


def _observed_native_lane(recorder, name, operation):
    from .operations import measured_span

    attributes = {"operation": name}
    try:
        with measured_span(recorder, name, attributes=attributes) as parent_id:
            result = operation()
            result_sha256 = _digest(result)
            attributes["result_sha256"] = result_sha256
            rows = result if isinstance(result, list) else [result]
            for row in rows:
                recorder.span(
                    row["measurement_id"],
                    parent_span_id=parent_id,
                    attributes={
                        "kind": "lane_result_observation",
                        "result_sha256": result_sha256
                        if row is result
                        else _digest(row),
                        "lane_state": row["state"],
                    },
                )
        return rows
    except Exception as exc:
        failed = _lane(
            name,
            state="BLOCKED",
            applicable=True,
            basis=_analyzer_failure_message(exc),
            next_action="Repair the failed local analyzer and rerun its affected checks.",
        )
        recorder.span(
            name + ".failure",
            parent_span_id=recorder._active.get(),
            status="ERROR",
            attributes={
                "kind": "lane_result_observation",
                "result_sha256": _digest(failed),
                "lane_state": "BLOCKED",
            },
        )
        return [failed]


def _native_static_projection(payload):
    """Reject malformed native projections without discarding prior analyzer evidence."""
    if isinstance(payload, dict):
        findings, languages = payload.get("findings", []), payload.get("languages", [])
        valid_findings = isinstance(findings, list) and all(
            isinstance(row, dict) for row in findings
        )
        valid_languages = isinstance(languages, list) and all(
            isinstance(row, dict)
            and isinstance(row.get("language"), str)
            and row["language"]
            for row in languages
        )
        if valid_findings and valid_languages:
            return payload, None
    return (
        {},
        "E_NATIVE_PROJECTION: malformed native static projection; native findings were not admitted.",
    )


def _mixed_security_sources(workspace, python, native):
    from .deep_audit_io import _source_bytes, digest

    native_sources = native.get("sources", [])
    findings = native.get("findings", [])
    if len({row["path"] for row in native_sources}) != len(native_sources):
        raise ValueError("duplicate native source binding")
    if (native_sources or findings) and (
        native.get("source_current") is not True
        or digest(native_sources) != native.get("candidate_sha256")
    ):
        raise ValueError("native source inventory is not current and bound")
    sources = {}
    for row in [*python.get("sources", []), *native_sources]:
        binding = {"path": row["path"], "sha256": row["sha256"]}
        if binding["path"] in sources and sources[binding["path"]] != binding:
            raise ValueError("conflicting source bindings")
        sources[binding["path"]] = binding
    for binding in sources.values():
        raw, _ = _source_bytes(workspace, binding["path"])
        if sha256(raw).hexdigest() != binding["sha256"]:
            raise ValueError("source binding changed")
    identities = [
        (row.get("lane_id"), row.get("finding_id", row.get("id"))) for row in findings
    ]
    if any(not isinstance(key, str) or not key for _, key in identities) or len(
        set(identities)
    ) != len(identities):
        raise ValueError("missing or duplicate native finding identity")
    for row in findings:
        if sources.get(row.get("path"), {}).get("sha256") != row.get(
            "source_sha256"
        ) or not row.get("source_sha256"):
            raise ValueError("native finding source is unbound")
    return [sources[path] for path in sorted(sources)]


def _mixed_security_report(workspace, python, native, projection_error=None):
    """Assemble observations without extending the Python producer's policy or seals."""
    error = projection_error
    native_findings = native.get("findings", [])
    try:
        sources = _mixed_security_sources(workspace, python, native)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        error = "E_NATIVE_PROJECTION: " + _analyzer_failure_message(exc)
        sources = python.get("sources", [])
    if error:
        native_findings = []
    findings = [*python.get("findings", []), *native_findings]
    result = {
        "schema": "factory.mixed-security-audit.v1",
        "marker": "MIXED_SECURITY_AUDIT_INCOMPLETE",
        "state": python["state"]
        if python.get("state") in {"INVALID", "BLOCKED"}
        else "INVALID"
        if error
        else "INCOMPLETE",
        "findings": findings,
        "finding_counts": dict(
            sorted(
                Counter(
                    row.get("code")
                    or row.get("rule_id")
                    or row.get("id")
                    or "UNCLASSIFIED"
                    for row in findings
                ).items()
            )
        ),
        "sources": sources,
        "source_binding_count": len(sources),
        "source_manifest_sha256": _digest(sources),
        "candidate_sha256": native.get("candidate_sha256"),
        "candidate_scope": "native_execution_inventory",
        "python_ast_security": python,
        "policy_scope": "python_ast_security",
        "python_finding_conservation": python.get("finding_conservation", {}),
        "finding_conservation": {
            "state": "FAILED" if error else "UNASSESSED",
            "scope": "mixed_diagnostic_identity_multiplicity",
            "expected_raw_rows": len(python.get("findings", []))
            + len(native.get("findings", [])),
            "physical_raw_rows": len(findings),
            "python_rows": len(python.get("findings", [])),
            "native_raw_rows": len(native_findings),
            "native_policy_state": "UNASSESSED",
        },
        "policy_scopes": {
            "native_static": {
                "state": "UNASSESSED",
                "raw_rows": len(native_findings),
                "admitted_rows": None,
            }
        },
        "languages": native.get("languages", []),
        "audit_coverage": {
            "complete": False,
            "measurement_state": "incomplete",
            "python_ast_security": python.get("audit_coverage", {}),
            "native_static": {
                "measurement_state": native.get("verification", "UNAVAILABLE")
            },
        },
        "claim_boundary": "Python policy and producer seals apply only to python_ast_security. Native rows are source-bound observations, not supported defects or release approval.",
        "action_summary": "Review source-bound findings and remaining language obligations; native observations grant no approval.",
    }
    for key in (
        "message",
        "oracle_context",
        "finding_tier_report",
        "action_packets",
        "selected_defect_policy",
        "defect_policy_decision",
    ):
        if key in python:
            result[key] = python[key]
    if error:
        result["native_projection_error"] = error
    return {**result, "audit_sha256": _digest(result)}, error


def _prewarm_observations(workspace):
    """Use precisely the normal, offline, unpartitioned Python input contract."""
    from .pytest_collection_audit import advisory_collection_context
    from .review_audits import _validate_source_file_limit
    from .workspace_advisor import _workspace_inventory

    root = Path(workspace).resolve(strict=True)
    stats = dict(prewarm=True, reuse=True, python_files_reused=0)
    token = _SCAN_STATS.set(stats)
    try:
        with advisory_collection_context(True):
            _scan_static_security(
                root,
                _workspace_inventory(root),
                max_files=_validate_source_file_limit(None),
            )
        return stats.get("cache", "unavailable")
    finally:
        _SCAN_STATS.reset(token)


def _scan_static_security(
    workspace: Path,
    inventory: dict[str, Any],
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
    source_partition: tuple[int, int] | None = None,
) -> dict[str, Any]:
    python_count = int(inventory.get("file_types", {}).get("python", 0))
    if not python_count:
        return {
            "state": "NO_SOURCES",
            "findings": [],
            "audit_coverage": {"measurement_state": "not_applicable"},
            "action_summary": "No eligible Python sources were found; no static security conclusions were drawn.",
        }
    try:
        from .review_audits import load_tenant_read_contract, security_scan

        calls, bindings, contract = load_tenant_read_contract(
            workspace, ".factory/tenant-read-contract.json"
        )
        return _cached_python_lane(
            security_scan,
            workspace,
            max_files=max_files,
            source_partition=source_partition,
            tenant_read_calls=tuple(calls),
            tenant_read_bindings=tuple(bindings),
            tenant_read_scopes=contract.get("scoped_reads"),
            tenant_policy_applies=contract.get("policy_applies", False),
            **(oracle_options or {}),
        )
    except Exception as exc:
        return {
            "state": "INVALID",
            "message": _analyzer_failure_message(exc),
            "findings": [],
            "audit_coverage": {"measurement_state": "invalid"},
        }


def _repo_scan_state(
    deep_audit: dict[str, Any] | None,
    static_security: dict[str, Any],
    deep: bool,
    inventory: dict[str, Any],
) -> tuple[str, str]:
    from .pytest_collection_audit import _UNAVAILABLE_COLLECTION_INPUTS

    python_security = static_security.get("python_ast_security", static_security)
    collection = python_security.get("oracle_context", {}).get(
        "static_pytest_collection", {}
    )
    if collection.get("state") in _UNAVAILABLE_COLLECTION_INPUTS:
        return "BLOCKED", "BLOCKED"
    if any(
        str(finding.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
        for finding in static_security.get("findings", [])
    ):
        return "BLOCKED", "BLOCKED"
    if static_security.get("schema") == "factory.mixed-security-audit.v1":
        if static_security.get("state") in {
            "INVALID",
            "BLOCKED",
        } or python_security.get("regressions"):
            return "BLOCKED", "BLOCKED"
        if deep_audit is None or deep_audit["state"] == "PASS":
            return "INCOMPLETE", "INCOMPLETE"
    if deep_audit is not None:
        state = deep_audit["state"]
        return state, state
    findings = static_security.get("findings", [])
    if static_security.get("state") in {"BLOCKED", "INVALID"}:
        return "BLOCKED", "BLOCKED"
    if findings:
        return "INCOMPLETE", "INCOMPLETE"
    if static_security.get("regressions"):
        return "BLOCKED", "BLOCKED"
    return "INCOMPLETE", "INCOMPLETE"


def _scan_block_reasons(result: dict[str, Any]) -> list[str]:
    """Name each block that no baseline or severity threshold may clear."""
    if "deadline" in result:
        return ["DEADLINE"]
    if result.get("state") not in {"BLOCKED", "INVALID"}:
        return []
    from .pytest_collection_audit import _UNAVAILABLE_COLLECTION_INPUTS

    static = result.get("static_security") or {}
    python = static.get("python_ast_security", static)
    findings = _static_findings(result)
    deep = result.get("deep_audit") or {}
    lanes = [
        lane
        for lane in deep.get("lanes", [])
        if isinstance(lane, dict) and lane.get("state") in {"BLOCKED", "INVALID"}
    ]
    collection = (python.get("oracle_context") or {}).get(
        "static_pytest_collection", {}
    )
    checks = (
        ("invalid", "INVALID" in (result.get("state"), result.get("verdict"))),
        ("scanner_error", bool(result.get("static_security_error"))),
        ("test_collection", collection.get("state") in _UNAVAILABLE_COLLECTION_INPUTS),
        (
            "audit_incomplete",
            any(_finding_rule(row) in _UNACCEPTABLE_FINDINGS for row in findings),
        ),
        (
            "audit_invalid",
            python.get("marker") != "SECURITY_AUDIT_COMPLETE"
            or "INVALID" in (static.get("state"), python.get("state")),
        ),
        ("regressions", bool(python.get("regressions") or static.get("regressions"))),
        ("deep_audit", deep.get("state") in {"BLOCKED", "INVALID"} and not lanes),
        ("text_integrity", bool((result.get("text_integrity") or {}).get("findings"))),
    )
    reasons = [name for name, hit in checks if hit]
    reasons += sorted(
        {
            f"lane:{lane.get('measurement_id')}"
            for lane in lanes
            if lane.get("measurement_id") != "python_ast_security"
        }
    )
    if not reasons and not any(
        _severity_rank(row.get("severity")) >= _SEVERITY_RANK["HIGH"]
        for row in findings
    ):
        reasons.append("unexplained")
    return reasons


def _pattern_gate_rows(result):
    """Project built-in rule hits separately from dependency and launch advice."""
    fast = result.get("fast_checks") or {}
    observer = fast.get("patterns", {}).get("observer", {})
    sources = {
        row["path_sha256"]: row["source_sha256"] for row in observer.get("files", [])
    }
    for row in fast.get("findings", []):
        if row.get("source") != "pattern":
            continue
        digest = sources.get(sha256(row["path"].encode()).hexdigest())
        yield {
            **row,
            "severity": {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(
                row["severity"], row["severity"]
            ),
            "finding_id": _sha([row["path"], row["line"], row["rule_id"], digest]),
        }


def scan_gate(
    result: dict[str, Any],
    *,
    fail_on: str | None = None,
    baseline: dict[str, Any] | None = None,
    today=None,
) -> dict[str, Any]:
    """Decide a CI gate from findings that no unexpired baseline entry accepts.

    The receipt's own state and verdict are never changed. A block that a
    finding acceptance cannot explain stays BLOCKED.
    """
    day = (today or _utc_today()).isoformat()
    threshold = (fail_on or "high").upper()
    entries = {row["finding_id"]: row for row in (baseline or {}).get("entries", [])}
    from .security_configuration import file_role

    eligible, advisory, patterns = [], [], []
    for row in [*_static_findings(result), *_pattern_gate_rows(result)]:
        role = file_role(row.get("path") or "")
        if (
            role in {"test", "fixture"}
            and not row.get("product_consumer")
            and _finding_rule(row) not in _UNACCEPTABLE_FINDINGS
        ):
            severity = row.get("severity")
            if _severity_rank(severity) > _SEVERITY_RANK["MEDIUM"]:
                severity = "MEDIUM"
            advisory.append({**row, "role": role, "severity": severity})
        elif row.get("source") == "pattern":
            patterns.append(row)
        else:
            eligible.append(row)
    accepted, matched, expired, fresh = _match_baseline(
        eligible, entries, day, (baseline or {}).get("rename_sha256", {})
    )
    # Pattern observations have no baseline authority.
    fresh.update(row["severity"] for row in patterns)
    failing = sum(
        count
        for severity, count in fresh.items()
        if _severity_rank(severity) >= _SEVERITY_RANK[threshold]
    )
    reasons = _scan_block_reasons(result)
    accepted_ids = {entry["finding_id"] for entry in accepted}
    return {
        "schema": "factory.scan-gate.v1",
        "fail_on": fail_on.upper() if fail_on else None,
        "threshold": threshold,
        "decision": "BLOCKED" if reasons else "FAIL" if failing else "PASS",
        "reasons": reasons,
        "new_counts": dict(sorted(fresh.items())),
        "failing": failing,
        "advisory": advisory,
        "block": [
            row
            for row in [*eligible, *patterns]
            if _severity_rank(row.get("severity")) >= _SEVERITY_RANK[threshold]
            and row.get("finding_id") not in accepted_ids
        ],
        "accepted": len(accepted),
        "accepted_findings": [
            {key: entry[key] for key in _GATE_ACCEPTANCE_KEYS if key in entry}
            for entry in sorted(accepted, key=lambda entry: entry["finding_id"])
        ],
        "expired": expired,
        "stale_entries": len(set(entries) - matched),
        "baseline": _baseline_summary(baseline, len(entries)),
        **_disposition_counts(accepted),
    }


def _disposition_counts(accepted: list[dict[str, Any]]) -> dict[str, Any]:
    """Report disputes and pre-dispute CRITICAL/secret acceptances, never hide them."""
    disputed = sum("disposition" in entry for entry in accepted)
    legacy = sum(
        "disposition" not in entry
        and _unwaivable(entry["rule"], entry["severity"], entry.get("source_role"))
        for entry in accepted
    )
    counts = {"disputed": disputed} if disputed else {}
    if legacy:
        counts.update(legacy_unwaivable=legacy, legacy_sunset=_LEGACY_UNWAIVABLE_SUNSET)
    return counts


_GATE_ACCEPTANCE_KEYS = (
    "finding_id",
    "owner",
    "reason",
    "expires",
    "ticket",
    "approver",
    "disposition",
    "source_role",
)


def _accepted_row(row: dict, active: dict, disputes: tuple[str, ...], fields: dict):
    """Use one review per finding. Missing prior fields must stay absent."""
    fid = row.get("finding_id")
    if fid in disputes:
        return {**fields, "disposition": _DISPUTE}
    if fid in active:
        return active[fid]
    severity = str(row.get("severity") or "").upper()
    if disputes or _unwaivable(
        _finding_rule(row), severity, _waivable_signing_role(row)
    ):
        return None
    return fields


def _check_dispute_request(result, disputes, policy) -> None:
    if not disputes:
        return
    if policy and not policy.get("allow_disputes", True):
        raise ValueError(f"waiver policy {policy['path']} forbids disputes")
    known = {row.get("finding_id") for row in _static_findings(result)}
    if missing := sorted(set(disputes) - known):
        raise ValueError(f"finding {missing[0]} is not in this scan")


def accept_scan_findings(
    result: dict[str, Any],
    baseline: dict[str, Any] | None,
    *,
    owner: str,
    reason: str,
    expires: str,
    ticket: str | None = None,
    approver: str | None = None,
    policy: dict[str, Any] | None = None,
    today=None,
    disputes: tuple[str, ...] = (),
) -> tuple[dict[str, Any], int]:
    """Accept every waivable finding; keep unexpired entries and drop stale ones.

    A ticket and approver are recorded when given. CRITICAL and actual credential
    findings are never accepted as risk: they keep blocking unless named in
    ``disputes``, which records an approved false positive instead. A dispute
    request accepts nothing else that is new.
    """
    acceptance = {
        "owner": owner,
        "reason": reason,
        "expires": expires,
        "ticket": ticket,
        "approver": approver,
    }
    day = today or _utc_today()
    gate = scan_gate(result, baseline=baseline, today=day)
    _require_judged_scan(result, gate["reasons"])
    disputes = tuple(disputes)
    _check_dispute_request(result, disputes, policy)
    active = {row["finding_id"]: row for row in gate["accepted_findings"]}
    fields = {key: value for key, value in acceptance.items() if value}
    kept, renames = {}, {}
    added = 0
    for row in _static_findings(result):
        if (review := _accepted_row(row, active, disputes, fields)) is None:
            continue
        entry = _accepted_entry(row, **review)
        fid = entry["finding_id"]
        if fid in kept:
            raise ValueError("finding_id values must be unique")
        kept[fid] = _baseline_entry(entry, day)
        added += int(fid not in active)
        if digest := row.get("rename_sha256"):
            renames[fid] = digest
    entries = sorted(
        kept.values(), key=lambda row: (row["path"], row["rule"], row["finding_id"])
    )
    document = {"schema": SCAN_BASELINE_SCHEMA, "entries": entries}
    if renames:
        document["rename_sha256"] = renames
    return document, added


def _validated_oracle_options(
    options: dict[str, str] | None,
    python_count: int,
) -> dict[str, str]:
    """Reject silently unused or partial oracle evidence before orchestration."""
    if not options:
        return {}
    required = {
        "oracle_evidence",
        "oracle_trust_root",
        "oracle_trust_sha256",
        "oracle_environment_sha256",
    }
    if set(options) != required or any(
        not isinstance(value, str) or not value.strip() for value in options.values()
    ):
        raise ValueError(
            "Runtime oracle evidence requires all four nonempty oracle options"
        )
    if not python_count:
        raise ValueError("Runtime oracle evidence requires Python sources in the scan")
    return dict(options)


def _repo_scan_next_actions(deep_audit, static_security) -> list[str]:
    """Preserve audit guidance and surface the specific tenant-read action first."""
    actions = (
        list(deep_audit["next_actions"])
        if deep_audit is not None
        else [
            "Run applicable workers and bind clean, commit-scoped receipts before treating the result as complete.",
            "Review every finding and unmeasured lane before making a merge or release decision.",
        ]
    )
    if any(
        finding.get("code") == "SECURITY_TENANT_READ_UNDECLARED"
        for finding in static_security.get("findings", [])
    ):
        actions.insert(
            0,
            "Review the observed potential ORM read for tenant scope; if tenant isolation applies, declare it in .factory/tenant-read-contract.json and bind its tenant scope.",
        )
    return actions


def _load_scan_source(
    rel_path: str,
    workspace: Path | None,
    cache: dict[str, str],
) -> str:
    if rel_path in cache:
        return cache[rel_path]
    if (
        workspace is None
        or not rel_path
        or rel_path.startswith("/")
        or ".." in Path(rel_path).parts
    ):
        cache[rel_path] = ""
        return ""
    candidate = (workspace / rel_path).resolve()
    try:
        if not candidate.is_relative_to(workspace.resolve()) or not candidate.is_file():
            cache[rel_path] = ""
            return ""
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    cache[rel_path] = text
    return text


def _bind_declaration_rename(row, tree):
    """Remove stale rename evidence before deriving it from this source."""
    row.pop("rename_sha256", None)
    if row.get("code") != "SECURITY_HARDCODED_SECRET" or tree is None:
        return
    from .review_audits import _SECRET_ASSIGNMENT

    if digest := _declaration_rename(row, tree, _SECRET_ASSIGNMENT):
        row["rename_sha256"] = digest


def attach_stable_finding_ids(
    findings: list[dict[str, Any]],
    workspace: Path | None = None,
    *,
    file_contents: dict[str, str] | None = None,
) -> None:
    """Populate edit-stable ``finding_id`` and ``legacy_finding_id`` on scan findings."""
    sources = dict(file_contents or {})
    tree_cache: dict[str, ast.AST | None] = {}
    ordinals: Counter[tuple[str, str, str, str]] = Counter()
    for row in sorted(findings, key=_finding_scan_order):
        if row.get("lane_id") and row.get("finding_id"):
            continue
        rel_path = str(row.get("path") or "")
        rule = str(row.get("code") or row.get("rule_id") or "FINDING")
        line = _finding_coordinate(row, "line")
        end_line = _finding_coordinate(row, "end_line", line)
        source = _load_scan_source(rel_path, workspace, sources)
        is_py = rel_path.endswith(".py")
        symbol = (
            _enclosing_python_symbol(source, line, tree_cache, rel_path)
            if is_py
            else ""
        )
        snippet = _normalized_code_span(source, line, end_line, is_python=is_py)
        key = (rule, rel_path, symbol, snippet)
        ordinal = ordinals[key]
        ordinals[key] += 1
        row.setdefault("legacy_finding_id", _legacy_static_finding_id(row))
        row["enclosing_symbol"] = symbol
        _bind_declaration_rename(row, tree_cache.get(rel_path))
        row["finding_id"] = _sha(
            {
                "schema": "factory.finding-id.v2",
                "rule": rule,
                "path": rel_path,
                "symbol": symbol,
                "snippet": snippet,
                "ordinal": ordinal,
            }
        )


def _validate_scan_profile(
    worker_config, deep, source_partition, oracle_options, worktree
):
    if worktree and (not deep or source_partition):
        raise ValueError("--worktree requires an unpartitioned deep workspace scan")
    if worker_config is not None and not deep:
        raise ValueError("--worker-config requires --deep")
    if source_partition and (deep or oracle_options):
        raise ValueError(
            "--partition requires --static-only without runtime oracle evidence"
        )


def _bind_file_policy(workspace, result, file_inputs, max_files, source_partition):
    if source_partition:
        return
    from .deep_audit_contract import _gitleaks_disable_rule as disable
    from .security_sensors.fast_checks import check_file_policy

    if result["assessment"]["files_truncated"]:
        file_inputs.append({"path": ".", "reason_code": "truncated", "directory": True})
    options = dict(static=result["static_security"], disable_rule=disable)
    report = check_file_policy(workspace, file_inputs, max_files, **options)
    result["file_policy"] = report
    if (report["gaps"] or report["leads"]) and result["state"] == "PASS":
        result.update(state="INCOMPLETE", verdict="INCOMPLETE")


def _polyglot_coverage(scan, error, file_inputs=()):
    """Join discovered files with source-verified observations, without reading files again."""
    inventory = scan["assessment"]
    plan = (scan.get("deep_audit") or {}).get("lanes", [])
    workers = [r for r in plan if r["measurement_id"] == "native_worker_execution"]
    state = workers[0].get("state") if len(workers) == 1 else "NOT_RUN"
    languages = scan["static_security"].get("languages", [])
    groups = {row["language"]: row for row in languages} if not error else {}
    if inventory["files_truncated"] or len(groups) != len(languages):
        groups.clear()
    captured = _local_sources(file_inputs) if groups else {}
    files = scan.get("file_policy", {}).get("files", [])
    policy = _local_sources(files) if groups else {}
    return [
        _language_coverage(name, count, state, groups.get(name, {}), captured, policy)
        for name, count in sorted(inventory["file_types"].items())
        if count and name in POLYGLOT_SUFFIXES
    ]


def _language_coverage(name, count, status, group, captured, policy):
    state = status if status in ("NOT_RUN", "BLOCKED") else "INCOMPLETE"
    covered = 0
    sources, measured = group.get("sources"), group.get("covered")
    group_state = group.get("state")
    if (
        state != "INCOMPLETE"
        or group_state not in ("INCOMPLETE", "REVIEW_REQUIRED")
        or not isinstance(sources, list)
        or not all(isinstance(row, dict) for row in sources)
    ):
        return dict(language=name, sources=count, covered=covered, state=state)
    # An unreadable path belongs in the inventory, but never earns coverage.
    inputs = captured.get(name, [])
    expected = _unique_coverage_paths([row["path"] for row in inputs])
    readable = _current_worker_paths(inputs, policy.get(name, []), sources)
    paths = _unique_coverage_paths([row.get("path") for row in sources])
    observed = _unique_coverage_paths(group.get("covered_paths"))
    if (
        expected is not None
        and len(expected) == count
        and paths == expected
        and observed is not None
        and observed <= readable
        and type(measured) is int
        and measured == len(observed)
        and (group_state != "REVIEW_REQUIRED" or measured == count)
    ):
        covered = len(observed)
        if group_state == "REVIEW_REQUIRED":
            state = "REVIEW_REQUIRED"
    return dict(language=name, sources=count, covered=covered, state=state)


def _current_worker_paths(inputs, policy, sources):
    if _unique_coverage_paths([r["path"] for r in policy]) != {
        r["path"] for r in inputs
    }:
        return set()
    digests = {
        r["path"]: r.get("sha256")
        for r in policy
        if "reason_code" not in r and not r.get("truncated")
    }
    readable = {r["path"] for r in inputs if "reason_code" not in r}
    return {
        r["path"]
        for r in sources
        if isinstance(r.get("path"), str)
        and r["path"] in readable
        and _SHA256.fullmatch(str(r.get("sha256")))
        and digests.get(r["path"]) == r["sha256"]
    }


def _seal_repo_scan_result(
    result, security_error, source_partition, file_inputs
) -> dict[str, Any]:
    """Bind scanner errors and partition limits into the returned receipt."""
    if security_error:
        result["static_security_error"] = security_error
    if not source_partition and (
        rows := _polyglot_coverage(result, security_error, file_inputs)
    ):
        if not result["assessment"]["files_truncated"]:
            bind_local_policy(
                rows,
                result["file_policy"],
                file_inputs,
                static_only=result.get("deep_audit") is None and not security_error,
            )
        from .security_sensors.core import EXT_LANG, RULES

        result["coverage_gaps"] = [
            row["language"]
            for row in rows
            if row["covered"] < row["sources"]
            and any(
                not RULES.get(EXT_LANG.get(ext))
                for ext in POLYGLOT_SUFFIXES[row["language"]]
            )
        ]
        result["worker_coverage"] = rows
        result["worker_missing"] = {
            r["language"]: r["sources"] - r["covered"] for r in rows
        }
    if source_partition:
        index, count = source_partition
        inventory = result["assessment"]
        result["source_partition"] = {
            "index": index,
            "count": count,
            "scope": "partial_python_static",
            "workspace_inventory_python_files": inventory["file_types"]["python"],
            "workspace_inventory_truncated": bool(inventory["files_truncated"]),
        }
        result["evidence_limits"].insert(
            0,
            "Partial source scan. Files and context outside this partition are unmeasured.",
        )
    identity = (
        result if result["deep_audit"] is None else _scan_identity_projection(result)
    )
    result["scan_sha256"] = _sha(identity)
    result["run_receipt_sha256"] = _sha(result)
    return result
