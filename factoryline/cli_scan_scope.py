"""Select Git working-tree inputs for the default scan."""

from __future__ import annotations

import copy
from typing import Any
from hashlib import sha256
from . import PRIVATE_MCP_PATH, is_sha256_hex, protocol, workspace_advisor as advisor
import hmac
import json
import sqlite3
import time
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from . import runtime_audit_compatibility as prep
from pathlib import Path
from tempfile import TemporaryDirectory

from . import compat_sha as _sha
from .runtime_audit_common import (
    MAX_SECURITY_SOURCE_FILES,
    RuntimeAuditError,
    _bounded_file,
    require_digest,
)
from .worker_budget import _scan_auth_key, retire_spawn_pool, scan_progress
import subprocess
from .deep_audit_io import (
    LANGUAGES,
    LIMIT,
    _source_bytes,
    digest,
    local_file,
    strict_json,
)
from .repo_coordination import (
    git_environment_without_overrides,
    run_workspace_git,
)


def flag_private_configs(selected, integrity):
    """Report prohibited local configuration paths without reading their contents."""
    for name in sorted(selected):
        if PRIVATE_MCP_PATH.search(name):
            integrity["findings"].append(
                {
                    "category": "credentials",
                    "severity": "error",
                    "code": "PRIVATE_MCP_CONFIG",
                    "path": name,
                    "line": 1,
                    "message": "Remove the local MCP configuration from Git and rotate any exposed keys.",
                }
            )


def _checked_language_paths(row, scan):
    checked = verified_worker_paths(scan)
    lanes = "document_checks php workflow_checks database_checks metadata_checks"
    for lane in lanes.split():
        checked.update(row.get(lane, {}).get("files", {}))
    for language in ("javascript", "typescript", "shell"):
        if (evidence := row.get(language, {})).get("state") == "PASS":
            checked.update(evidence.get("inputs", {}))
    return checked


def _scan_merge_base(git, tips, head, explicit):
    if explicit:
        if explicit.startswith("-") or "\x00" in explicit:
            raise ValueError("Invalid comparison ref")
        return git("merge-base", explicit, head.decode()).strip().decode("ascii")
    ref = "refs/remotes/origin/HEAD"
    default = git("symbolic-ref", "--quiet", ref, optional=True).strip()
    # Resolve the available branches together, keeping a known default exclusive.
    default = default or tips.get(ref.encode())
    order = b"refs/remotes/origin/main refs/remotes/origin/master refs/heads/main refs/heads/master"
    for tip in [default] if default else [tips[k] for k in order.split() if k in tips]:
        if tip == head:
            return head.decode()
        merge = git("merge-base", tip.decode(), head.decode(), optional=True).strip()
        if merge:
            return merge.decode("ascii")
    return None


def _branch_paths(git, base, head):
    if not base or base == head:
        return ()
    flags = "diff --no-ext-diff --no-textconv --no-renames --name-only -z"
    return filter(None, git(*flags.split(), base, head, "--").decode().split("\0"))


def changed_scan_paths(root: Path, *, base_ref=None):
    """Select current paths from the branch, index, working tree and untracked set."""
    if not (root / ".git").exists():
        return None, [], []

    def git(*args, optional=False):
        try:
            env = git_environment_without_overrides()
            return run_workspace_git(root, "-c", "core.fsmonitor=false", *args, env=env)
        except subprocess.TimeoutExpired as exc:
            raise ValueError(
                "Git inventory timed out. Retry factory scan --full."
            ) from exc
        except ValueError:
            if optional:
                return b""
            raise

    refs = git("show-ref", "--head", "HEAD", "main", "master", optional=True)
    tips = {name: oid for oid, name in (line.split() for line in refs.splitlines())}
    head = tips.get(b"HEAD", b"")
    status = "--no-optional-locks status --porcelain=v1 -z --untracked-files=all --no-renames"
    base = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        work = pool.submit(git, *status.split())
        if head:
            base = _scan_merge_base(git, tips, head, base_ref)
            if base is None:
                return None, [], []
        branch = _branch_paths(git, base, head.decode("ascii"))
        paths, divergent = _worktree_paths(work.result())
        paths.update(branch)
    if git("rev-parse", "--verify", "HEAD", optional=True).strip() != head:
        return None, [], []
    return base, sorted(paths), sorted(divergent)


ChangedScope = namedtuple("ChangedScope", "mode paths base_ref merge_base")
LaneScanOutcome = namedtuple(
    "LaneScanOutcome",
    "mode target_paths audited reused_count remaining timed_out used_pool prep_ms elapsed_ms notice",
)


def _worktree_paths(raw):
    paths, divergent = set(), set()
    for row in filter(None, raw.decode().split("\0")):
        xy, name = row[:2], row[3:]
        if xy == "??" and name.startswith(".factory/"):
            continue
        paths.add(name)
        if xy != "??" and " " not in xy:
            divergent.add(name)
    return paths, divergent


def collect_changed_scan_paths(repo_root, *, base_ref=None, suffixes=(".py",)):
    """Select existing changed files under the repository, or return None without a base or changes."""
    root = prep._prep_safe_path(repo_root)
    base, paths, _ = changed_scan_paths(root, base_ref=base_ref)
    if base is None and not paths:
        return None
    selected = []
    for name in paths:
        if suffixes and not name.endswith(tuple(suffixes)):
            continue
        rel = prep._prep_relative(name)
        if prep._prep_safe_path(root / rel).is_file():
            selected.append(rel)
    return ChangedScope("diff", sorted(set(selected)), base_ref, base)


def _lane_bytes(root, paths):
    return {rel: _source_bytes(root, rel)[0] for rel in paths}


def _lane_key(root, entry, engine, options, sources):
    # All selected peers, caller-provided dependency identity and flags bind the cache.
    identity = [
        str(root),
        entry,
        engine,
        options,
        [(name, sha256(data).hexdigest()) for name, data in sources.items()],
    ]
    return sha256(prep._prep_json(identity).encode()).hexdigest()


class _VerdictConnection(sqlite3.Connection):
    """Each scan owns its connection and checks the on-disk cache layout before reuse."""

    def initialize(self):
        super().execute("PRAGMA trusted_schema=OFF")
        super().execute("PRAGMA journal_mode=WAL")
        expected = (
            "CREATE TABLE scan_verdicts_v1("
            "path TEXT, scope TEXT, body BLOB, tag BLOB, PRIMARY KEY(path,scope))"
        )
        existing = self._definition()
        if existing is None:
            # A concurrent first writer can win between lookup and creation.
            try:
                super().execute(expected)
            except sqlite3.OperationalError:
                if self._definition() != (expected,):
                    raise
        elif existing != (expected,):
            raise ValueError("Unexpected scan cache schema")

    def _definition(self):
        query = "SELECT sql FROM sqlite_master WHERE type='table' AND name='scan_verdicts_v1'"
        return super().execute(query).fetchone()

    def cached_rows(self, key, scope, paths):
        hits = {}
        if not key:
            return hits
        query = "SELECT body,tag FROM scan_verdicts_v1 WHERE path=? AND scope=?"
        for name in paths:
            row = super().execute(query, (name, scope)).fetchone()
            if row and all(isinstance(x, bytes) for x in row):
                body, tag = row
                mac = hmac.digest(
                    key, scope.encode() + name.encode() + b"\x00" + body, "sha256"
                )
                if hmac.compare_digest(mac, tag):
                    hits[name] = json.loads(body)
        return hits

    def record_result(self, key, scope, sources, row):
        name = row.get("file") or row.get("rel_posix")
        if (
            name not in sources
            or row.get("sha256") != sha256(sources[name]).hexdigest()
        ):
            raise ValueError("Unbound scan observation")
        if key and row.get("state") not in {"ERROR", "INCOMPLETE", "INVALID"}:
            body = prep._prep_json(row).encode()
            tag = hmac.digest(
                key, scope.encode() + name.encode() + b"\x00" + body, "sha256"
            )
            super().execute(
                "INSERT OR REPLACE INTO scan_verdicts_v1 VALUES (?,?,?,?)",
                (name, scope, body, tag),
            )
        return name


def _dispatch_delta(root, db, prepared, sources, entry, engine, options, budget, hook):
    key = _scan_auth_key(root)
    scope = _lane_key(root, entry, engine, options, sources)
    rows = db.cached_rows(key, scope, sources)
    reused = len(rows)
    pending = [name for name in sources if name not in rows]

    def checkpoint(row):
        name = db.record_result(key, scope, sources, row)
        if name not in pending or name in rows:
            raise ValueError("Unexpected scan row")
        rows[name] = row
        if hook:
            hook(row)

    result = prep.dispatch_zero_pickle_scan(
        repo_root=root,
        pending_paths=pending,
        prep_paths=pending,
        extract_fn=prep.extract_file_prep_summary,
        engine_fingerprint=engine,
        entry_spec=entry,
        checkpoint_fn=checkpoint,
        time_budget_s=max(0, budget - time.monotonic()),
        scan_opts=options,
        prepared=prepared,
    )
    if _lane_bytes(root, sources) != sources:
        raise ValueError("Workspace changed during diff scan")
    return [rows[name] for name in sources if name in rows], reused, result


def run_diff_first_scan(
    *,
    repo_root,
    all_tracked_paths,
    entry_spec,
    engine_fingerprint,
    full=False,
    base_ref=None,
    time_budget_s=90.0,
    scan_opts=None,
    checkpoint_hook=None,
):
    """Parent-owned local observations. Cross-file callers must bind external dependencies in engine_fingerprint."""
    start = time.monotonic()
    root = prep._prep_safe_path(repo_root)
    scope = None if full else collect_changed_scan_paths(root, base_ref=base_ref)
    mode = "diff" if scope else "full"
    paths = (
        scope.paths
        if scope
        else sorted({prep._prep_relative(p) for p in all_tracked_paths})
    )
    sources = _lane_bytes(root, paths)
    prepared = prep.sync_scan_prep(
        root,
        paths,
        prep.extract_file_prep_summary,
        engine_fingerprint=engine_fingerprint,
        prune_missing=scope is None,
        captured=sources,
    )
    cache = prep._prep_db_path(root, ".factory/cache/scan_verdicts.sqlite3")
    with closing(
        _VerdictConnection(str(cache), timeout=0.25, isolation_level=None)
    ) as db:
        db.initialize()
        rows, reused, result = _dispatch_delta(
            root,
            db,
            prepared,
            sources,
            entry_spec,
            engine_fingerprint,
            scan_opts or {},
            start + time_budget_s,
            checkpoint_hook,
        )
    if scope and collect_changed_scan_paths(root, base_ref=base_ref) != scope:
        raise ValueError("Workspace scope changed during diff scan")
    elapsed = round((time.monotonic() - start) * 1000, 2)
    notice = f"{mode}: {len(rows)} of {len(paths)} files, {reused} reused."
    if scope:
        notice += " Use --full for the entire workspace."
    return LaneScanOutcome(
        mode,
        paths,
        rows,
        reused,
        result.remaining,
        result.timed_out,
        result.used_pool,
        prepared.elapsed_ms,
        elapsed,
        notice,
    )


def _capture_scan_configuration(root, target, bindings, omitted):
    config = {}
    files = "factory.toml pyproject.toml pytest.ini setup.cfg tox.ini mypy.ini pyrightconfig.json"
    for name in files.split():
        if name in bindings:
            config[name] = bindings[name]
        elif name not in omitted and (
            (root / name).exists() or (root / name).is_symlink()
        ):
            raw, _ = _source_bytes(root, name)
            config[name] = sha256(raw).hexdigest()
            if name != "factory.toml":
                (target / name).write_bytes(raw)
    return config


def capture_changed_sources(root, base, paths, divergent, target):
    """Copy the selected working files and bind the scan to their exact bytes."""
    if len(paths) > MAX_SECURITY_SOURCE_FILES:
        raise ValueError(
            "Changed path inventory exceeds the limit. Run factory scan --full."
        )
    bindings, omitted, total = {}, [], 0
    for name in paths:
        source = root / name
        if not source.exists() and not source.is_symlink():
            omitted.append(name)
            continue
        raw, _ = _source_bytes(root, name)
        total += len(raw)
        if total > 96_000_000:
            raise ValueError("Changed source snapshot exceeds its byte budget.")
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        bindings[name] = sha256(raw).hexdigest()
    config = _capture_scan_configuration(root, target, bindings, omitted)
    scope = dict(
        scope="changed",
        merge_base=base,
        changed_paths=paths,
        source_hashes=bindings,
        supporting_inputs={
            name: digest for name, digest in config.items() if name not in bindings
        },
        unavailable_paths=omitted,
        divergent_index_paths=divergent,
    )
    return scope, f"changed:{root}:{_sha(config)}"


def _scan_partition(value: str | None) -> tuple[int, int] | None:
    if value is None:
        return None
    try:
        index, count = map(int, value.split("/"))
        if 1 <= index <= count <= 2000 and count >= 2:
            return index, count
    except ValueError:
        pass
    raise ValueError(
        "--partition needs INDEX/COUNT with 1 <= INDEX <= COUNT and 2 <= COUNT <= 2000"
    )


def default_changed(args):
    """Choose the Git change set only for compatible everyday scan options."""
    selected = args.deep and not any(
        getattr(args, flag, None)
        for flag in (
            "full",
            "staged",
            "worktree",
            "partition",
            "max_files",
            "require_complete",
            "worker_config",
            "oracle_evidence",
            "oracle_trust_root",
            "oracle_trust_sha256",
            "oracle_environment_sha256",
            "check_deps",
            "update_baseline",
            "fix",
            "triage",
            "sarif",
            "sarif_out",
            "fail_on",
            "baseline",
        )
    )
    if getattr(args, "since_last", False) and not (selected or args.full):
        raise ValueError("--since-last requires a default or --full workspace scan")
    return selected


def analyze(args, stats, workspace_scan, attach_fast_checks):
    """Run the requested scan and fast checks against a common source snapshot."""
    scope = {"scope": "full"} if getattr(args, "full", False) else None
    if getattr(args, "changed_default", False):
        root = Path(args.root).resolve()
        base, paths, divergent = changed_scan_paths(root)
        if paths:
            scratch = getattr(args, "_scratch", None)
            with TemporaryDirectory(prefix="factory-changed-", dir=scratch) as tmp:
                captured = Path(tmp)
                scope, identity = capture_changed_sources(
                    root, base, paths, divergent, captured
                )
                stats["workspace"] = identity
                result = workspace_scan(args, root=captured, scan_scope=scope)
                attach_fast_checks(result, args, root=captured)
                return result
        scope = {"scope": "full"}
    result = workspace_scan(args, scan_scope=scope) if scope else workspace_scan(args)
    from .runtime_audit_recovery import _ScanDrainTimeout

    retire_spawn_pool(drain=_ScanDrainTimeout().stop_workers)
    stats["phase"] = "fast checks"
    scan_progress(phase=stats["phase"])
    attach_fast_checks(result, args)
    return result


def print_changed(result, elapsed):
    """Show the changed scope, reuse counts and the full workspace command."""
    if result.get("scope") == "changed":
        reused = result.get("timing", {}).get("python_files_reused", 0)
        print(
            f"changed: {len(result['changed_paths'])} files in {elapsed:.2f}s ({reused} Python files reused)"
        )
        print("Scan the entire workspace with factory scan --full.")


def _worker_inputs(workspace, config):
    """Resolve the same bounded files for read-only inspection and execution."""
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
    from .deep_audit_contract import EXECUTION_FAMILIES, load_execution_manifest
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
        _, authorization_sha256 = verify_execution_authorization(
            plan, **inputs, return_envelope_sha256=True
        )
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, RuntimeAuditError) else "INVALID"
        return dict(report, state="BLOCKED", stage=stage, code=code)
    return dict(
        report,
        state="SIGNATURE_VERIFIED",
        authorization_sha256=authorization_sha256,
        scope="local-static" if local else "full",
        manifest_sha256=inputs["manifest_sha256"],
        trust_root_sha256=inputs["trust_root_sha256"],
        candidate_sha256=plan["candidate_sha256"],
        lanes=len(plan["lanes"]),
        missing_execution_families=sorted(
            EXECUTION_FAMILIES.difference(lane["family"] for lane in plan["lanes"])
        ),
        static_languages=_static_plan_modes(plan),
    )


def _static_plan_modes(plan):
    """Report static declarations only after the signed plan has been verified."""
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


def _bind_file_policy(
    workspace, result, file_inputs, max_files, source_partition, finish=None, bind=None
):
    if source_partition:
        return
    from .deep_audit_contract import _gitleaks_disable_rule as disable
    import factoryline.security_sensors.fast_checks as checks

    if result["assessment"]["files_truncated"]:
        file_inputs.append({"path": ".", "reason_code": "truncated", "directory": True})
    options = dict(static=result["static_security"], disable_rule=disable)
    if finish is not None:
        options["paged"] = True
    if bind:
        report = bind(workspace, file_inputs, max_files, checks, options)
    else:
        report = checks.check_file_policy(workspace, file_inputs, max_files, **options)
    if finish and report["gaps"]:
        report = finish(workspace, report, checks)
    result["file_policy"] = report
    if (report["gaps"] or report["leads"]) and result["state"] == "PASS":
        result.update(state="INCOMPLETE", verdict="INCOMPLETE")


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
            is_sha256_hex(row.get(key))
            for key in ("report_sha256", "coverage_sha256", "challenge_sha256")
        )
    ):
        return paths
    return set()


def _reconcile_supply_chain(lane: dict[str, Any], execution: dict[str, Any]) -> None:
    """Use only current, validated worker output from this scan."""
    result = lane["result"]
    manifests = set(result.get("manifests", ()))
    domain = result["native_observations"]
    if not manifests or domain["state"] != "REVIEW_REQUIRED":
        return
    if not all(
        is_sha256_hex(execution.get(key))
        for key in ("manifest_sha256", "candidate_sha256")
    ):
        return
    verified = set()
    for worker in domain["result"]["workers"]:
        engine = worker["engine"]
        accounting = worker.get("source_accounting") or {}
        if engine not in {"syft", "osv"} or accounting.get("state") != "COMPLETE":
            continue
        paths = worker.get("covered_paths", [])
        if (
            accounting.get("missing_paths") != []
            or accounting.get("required_paths") != paths
            or accounting.get("measured_paths") != paths
            or not manifests <= set(paths)
        ):
            continue
        if not all(
            is_sha256_hex(worker.get(key))
            for key in ("report_sha256", "coverage_sha256", "challenge_sha256")
        ):
            continue
        if engine == "osv" and (
            not worker.get("obligations")
            or accounting.get("report_sha256") != worker["report_sha256"]
            or accounting.get("errors") != []
        ):
            continue
        verified.add(engine)
    if not verified:
        return
    result["verified_workers"] = sorted(verified)
    result["verification"] = "PARTIAL"
    missing = sorted({"syft", "osv"} - verified)
    result["missing_evidence"] = [*missing, "build_provenance"]
    lane.update(
        state="REVIEW_REQUIRED",
        measurement_state="REVIEW_REQUIRED",
        denominator_state="SCOPED",
        next_action="Review native findings and supply missing evidence for "
        + ", ".join(result["missing_evidence"])
        + ".",
    )


def _shell_launchers(inputs, files):
    """Use only extensionless interpreters found in both bounded snapshots."""
    launchers = {
        row["path"]
        for row in files
        if row.get("language") in ("shell", "powershell")
        and not Path(row["path"]).suffix
        and not row.get("directory")
    }
    return launchers.intersection(r["path"] for r in inputs if not r.get("directory"))


def _polyglot_paths(inputs):
    """Include extensionless entry points until policy identifies their interpreter."""
    return {
        row["path"]
        for row in inputs
        if not row.get("directory")
        and (protocol.polyglot_language(row["path"]) or not Path(row["path"]).suffix)
    }


def _start_polyglot(workspace, inventory, inputs, limit, partition, deep):
    """Check local language rules before expensive lanes. Only the final join grants credit."""
    if partition:
        return None
    if not _polyglot_paths(inputs):
        return {}
    from .security_sensors.fast_checks import check_file_policy

    scan_progress(phase="Polyglot local policy")
    policy = check_file_policy(workspace, inputs, limit, static={}, polyglot_only=True)
    preview = dict(
        assessment=inventory,
        file_policy=policy,
        static_security={},
        deep_audit={} if deep else None,
    )
    rows = _polyglot_coverage(preview, None, inputs, bind_local=True)
    pins = {
        r["path"]: r.get("sha256") for r in policy["files"] if not r.get("directory")
    }
    if not rows:
        return pins
    launchers = _shell_launchers(inputs, policy["files"])
    if launchers:
        inventory["extensionless_shell_files"] = len(launchers)
        inventory["file_types"]["shell"] += len(launchers)
    scan_progress(
        phase="Polyglot local policy complete",
        polyglot=rows,
        policy_digest=policy["digest"],
        policy_leads=len(policy["leads"]),
    )
    return pins


def _finish_polyglot(workspace, result, inputs, preview, supporting, error):
    """Reject changed membership and same-length replacements before sealing."""
    if preview is None:
        return error
    # Only new names and previous candidates need fresh metadata.
    skip = set(supporting).union(
        r["path"] for r in inputs if not r.get("directory") and r["path"] not in preview
    )
    current = []
    advisor._workspace_inventory(workspace, policy=current, supporting_inputs=skip)
    changed = _polyglot_paths(current) != preview.keys()
    if not changed and not preview:
        return error
    final = {
        r["path"]: r.get("sha256")
        for r in result["file_policy"]["files"]
        if r["path"] in preview
    }
    for row in inputs:
        path = row["path"]
        if digest := preview.get(path):
            try:
                raw = _bounded_file(workspace / path, root=workspace)
                valid = digest == final.get(path) == sha256(raw).hexdigest()
            except (OSError, ValueError):
                valid = False
            row["sha256"] = digest if valid else None
            changed |= not valid
    if changed:
        result.update(state="BLOCKED", verdict="BLOCKED")
        result["evidence_limits"].insert(
            0, "Polyglot sources changed during the scan. Rerun on stable inputs."
        )
        return (
            error or "E_POLYGLOT_DRIFT: source set or contents changed during the scan"
        )
    return error


def _polyglot_coverage(scan, error, file_inputs=(), *, bind_local=False):
    """Join discovered files with source-verified observations, without reading files again."""
    inventory = scan["assessment"]
    plan = (scan.get("deep_audit") or {}).get("lanes", [])
    workers = [r for r in plan if r["measurement_id"] == "native_worker_execution"]
    state = workers[0].get("state") if len(workers) == 1 else "NOT_RUN"
    languages = scan["static_security"].get("languages", [])
    groups = {row["language"]: row for row in languages} if not error else {}
    if inventory["files_truncated"] or len(groups) != len(languages):
        groups.clear()
    files = scan.get("file_policy", {}).get("files", [])
    launchers = _shell_launchers(file_inputs, files)
    captured = protocol._local_sources(file_inputs, launchers)
    policy = protocol._local_sources(files, launchers)
    counts = inventory["file_types"].copy()
    if "extensionless_shell_files" not in inventory:
        counts["shell"] = counts.get("shell", 0) + len(launchers)
    rows = [
        _language_coverage(name, count, state, groups.get(name, {}), captured, policy)
        for name, count in sorted(counts.items())
        if count and name in protocol.POLYGLOT_SUFFIXES
    ]
    if bind_local and not inventory["files_truncated"]:
        protocol.bind_local_policy(
            rows,
            scan["file_policy"],
            file_inputs,
            indexes=(captured, policy),
            static_only=scan.get("deep_audit") is None and not error,
        )
    return rows


def unverified_suffixes(scan, paths, other):
    """One uncovered path keeps the entire changed suffix open."""
    verified = verified_worker_paths(scan)
    groups = {}
    for path in paths:
        groups.setdefault(Path(path).suffix.lower() or "(no extension)", set()).add(
            path
        )
    return [ext for ext in other if ext not in groups or not groups[ext] <= verified]


def verified_worker_paths(scan):
    """Recover scoped observations from a verified deep scan, never from display counts."""
    if not scan.get("deep_audit") or "staged_scope" in scan or "commit_scope" in scan:
        return set()
    try:
        return _verified_native_paths(scan)
    except (KeyError, AttributeError, TypeError, ValueError):
        return set()


def _verified_native_paths(scan):
    lanes = scan["deep_audit"]["lanes"]
    results = []
    for key in ("native_worker_execution", "non_python_security"):
        (lane,) = [item for item in lanes if item["measurement_id"] == key]
        if (
            lane["state"] != "REVIEW_REQUIRED"
            or lane["measurement_state"] != lane["state"]
        ):
            return set()
        results.append(lane["result"])
    execution, native = results
    security = scan["static_security"]
    sources = native["sources"]
    paths = _unique_coverage_paths([s["path"] for s in sources])
    if (
        not paths
        or scan.get("static_security_error")
        or not is_sha256_hex(scan["run_receipt_sha256"])
        or execution["analysis_complete"] is not True
        or execution["action_coverage"]["state"] != "VERIFIED"
        or execution["gaps"] != []
        or not is_sha256_hex(execution["manifest_sha256"])
        or not is_sha256_hex(execution["authorization_sha256"])
        or native["source_current"] is not True
        or native["verification"] != "SCOPED"
        or native["remaining_gaps"] != []
        or native["languages"] != security["languages"]
        or not (
            digest(sources)
            == native["candidate_sha256"]
            == execution["candidate_sha256"]
            == security["candidate_sha256"]
        )
    ):
        return set()
    measured = set()
    for worker in execution["lanes"]:
        if worker["family"] == "static":
            if not (observed := _native_static_paths(worker, paths)):
                return set()
            measured.update(observed)
    # Repeat the inventory/policy/hash join using the signed candidate as input.
    rows = _polyglot_coverage(scan, None, sources)
    reported = protocol.worker_coverage_rows(scan["worker_coverage"])
    if not rows or len(rows) != len(reported):
        return set()
    counts = {
        r["language"]: r["sources"] for r in reported if r["state"] == "REVIEW_REQUIRED"
    }
    if any(
        r["state"] != "REVIEW_REQUIRED" or counts.get(r["language"]) != r["sources"]
        for r in rows
    ):
        return set()
    covered = {
        p
        for g in native["languages"]
        if g["language"] in counts
        for p in g["covered_paths"]
    }
    return covered if covered <= measured else set()


def _language_coverage(name, count, status, group, captured, policy):
    state = status if status in ("NOT_RUN", "BLOCKED") else "INCOMPLETE"
    covered = 0
    sources, measured = group.get("sources"), group.get("covered")
    group_state = group.get("state")
    if (
        status not in ("INCOMPLETE", "REVIEW_REQUIRED")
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


def _same_worker_source(policy, captured, native):
    """The inventory binds size. Policy and native reads must both bind the same bytes."""
    size = policy.get("bytes")
    return (
        protocol.source_matches(policy, captured)
        and native.get("sha256") == policy["sha256"]
        and type(native.get("bytes", size)) is int
        and native.get("bytes", size) == size
        and "reason_code" not in native
        and not native.get("truncated")
    )


def _current_worker_paths(inputs, policy, sources):
    captured = {r["path"]: r for r in inputs}
    if _unique_coverage_paths([r["path"] for r in policy]) != captured.keys():
        return set()
    by_path = {r["path"]: r for r in policy}
    return {
        path
        for r in sources
        if isinstance(path := r.get("path"), str)
        and path in captured
        and _same_worker_source(by_path[path], captured[path], r)
    }


_WORKER_CONFIG = ".factory/native-worker-config.json"
