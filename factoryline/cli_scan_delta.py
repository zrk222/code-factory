"""Compare hash-bound static observations from successive local workspace scans."""

from __future__ import annotations

from collections import Counter
from time import monotonic
from hashlib import sha256
import json
from pathlib import Path, PureWindowsPath
import re

from .runtime_audit_stateful import summarize_scan_coverage
from . import compat_sha, is_sha256_hex
from .context_protocol_audit import _scan_auth_key
from .proof_delta import _new_evidence
from .repo_coordination import (
    run_workspace_git,
    _janitor_blob,
    _check_git,
    _janitor_head,
    _check_snapshot,
    _make_scan_shard,
    _static_scan_cache_dir,
)
from .repo_scan_lanes import _read_python_scan, _seal_python_scan


def _non_python_suffixes(paths):
    return sorted({Path(p).suffix.lower() or "(no extension)" for p in paths} - {".py"})


def _database_inputs(other, paths, row, scan, compiler):
    """Use only parser-verified SQLite declarations from this exact index."""
    row.pop("database_checks", None)
    db = scan.get("static_security", {}).get("database_context") or {}
    if (
        not compiler
        or db.get("status") != "COMPLETE"
        or db.get("gaps") != []
        or db.get("dialect") != "sqlite"
        or row.get("omitted") != 0
        or not scan.get("staged_scope")
    ):
        return other
    from .first_lap import _staged_source_blobs

    names = [
        p
        for p in paths
        if p == "factory.database.json" or p.lower().endswith(".sqlite.sql")
    ]
    if not 0 < len(names) <= 32:
        return other
    pins = {s["path"]: s["sha256"] for s in db.get("configuration_sources", [])}
    policy = row.get("file_policy") or {}
    if policy.get("state") != "OBSERVED" or policy.get("gaps") != 0:
        return other
    checked = {
        s["path"]: s.get("sha256")
        for s in policy["files"]
        if s.get("handling")
        == ("json" if s["path"] == "factory.database.json" else "sqlite_schema")
    }
    if not all(pins.get(p) and pins[p] == checked.get(p) for p in names):
        return other
    blobs = _staged_source_blobs(
        *compiler, names, scan["staged_scope"], None, "database"
    )
    inputs = {p: sha256(raw).hexdigest() for p, raw in blobs.items()}
    if inputs != {p: pins[p] for p in names}:
        return other
    row["database_checks"] = dict(files=inputs, dialect="sqlite", worker_credit=False)
    remaining = _non_python_suffixes(set(paths) - set(inputs))
    return [s for s in other if s in remaining]


_CORE_REQUEST = "evidence/core-proof-review-request.json"


def _request_gate(gate, names, command_digest):
    """Recognize the reviewed, read-only pytest request shape without running it."""
    fields = {"name", "command", "inputs", "outputs", "read_only", "safe_to_skip"}
    if not isinstance(gate, dict) or set(gate) - {"absent_inputs"} != fields:
        return False
    name, argv = gate["name"], gate["command"]
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", name):
        return False
    if (
        name in names
        or gate["read_only"] is not True
        or gate["safe_to_skip"] is not False
    ):
        return False
    names.add(name)
    command_digest(argv)
    output = f".factory/github-proof-review/{name}.xml"
    return (
        gate["outputs"] == [output]
        and argv[:5] == ["python", "-m", "pytest", "-q", "--junitxml=" + output]
        and len(argv) > 5
        and all(_test_selector(arg) for arg in argv[5:])
        and _request_paths(gate["inputs"], gate.get("absent_inputs", []), argv[5:])
    )


def _test_selector(arg):
    return _safe_input(arg.split("::", 1)[0]) and re.fullmatch(
        r"tests/test_[A-Za-z0-9_]+\.py(?:::[A-Za-z0-9_]+)*", arg
    )


def _request_paths(present, absent, selectors):
    if not isinstance(present, list) or not present or not isinstance(absent, list):
        return False
    selected = {arg.split("::", 1)[0] for arg in selectors}
    paths = present + absent
    if not all(
        _safe_input(p)
        and re.fullmatch(r"[\w./-]+", p)
        and not any(part.endswith(".") for part in p.split("/"))
        for p in paths
    ):
        return False
    # A portable request must bind each selected file exactly, without Windows aliases.
    return selected <= set(present) and len({p.casefold() for p in paths}) == len(paths)


def _proof_request_count(raw):
    from .proof_reuse import ProofReuseError, _command_digest, _validated_gates
    from .release_route_integrity import _distinct_fields

    try:
        manifest = json.loads(raw.decode("utf8"), object_pairs_hook=_distinct_fields)
        gates = _validated_gates(manifest)
        names = set()
        if set(manifest) == {"schema", "gates"} and all(
            _request_gate(gate, names, _command_digest) for gate in gates
        ):
            return len(gates)
    except (ProofReuseError, ValueError, RecursionError):
        pass
    return 0


def _request_documents(names, row, scope, compiler):
    from .first_lap import _staged_source_blobs
    from .release_route_integrity import _document_fully_checked

    policy = row.get("file_policy") or {}
    integrity = row.get("text_integrity") or {}
    files = [f for f in policy.get("files", []) if f.get("handling") == "json"]
    captured = [f["path"] for f in scope.get("captured", ()) if f["path"] in names]
    if (
        policy.get("state") != "OBSERVED"
        or sorted(captured) != sorted(names)
        or integrity.get("findings") != []
        or integrity.get("coverage", {}).get("json", {}).get("matched") != len(names)
        or not _document_fully_checked(row, len(names), "json")
        or len(files) != len(names)
        or {f["path"] for f in files} != set(names)
    ):
        return None
    blobs = _staged_source_blobs(*compiler, names, scope, None, "proof request")
    for item in files:
        raw = blobs[item["path"]]
        if len(raw) != item.get("bytes") or sha256(raw).hexdigest() != item.get(
            "sha256"
        ):
            return None
    return blobs


def _request_payload(paths, row, scope, compiler):
    names = [p for p in paths if Path(p).suffix.lower() == ".json"]
    database = "factory.database.json"
    if sorted(names) not in ([_CORE_REQUEST], [_CORE_REQUEST, database]):
        return None
    blobs = _request_documents(names, row, scope, compiler)
    if not blobs:
        return None
    if database in blobs:
        pins = row.get("database_checks", {}).get("files", {})
        if pins.get(database) != sha256(blobs[database]).hexdigest():
            return None
    return blobs[_CORE_REQUEST]


def staged_proof_request(other, paths, row, scan, compiler, policy):
    """Cover only a staged request and any separately proven SQLite configuration."""
    scope = scan.get("staged_scope")
    if not (compiler and scope and policy in ("warn", "observe") and ".json" in other):
        return other, None
    if scope.get("kind") != "git_index" or row.get("pattern_state") != "OK":
        return other, None
    raw = _request_payload(paths, row, scope, compiler)
    if raw is None:
        return other, None
    if not (count := _proof_request_count(raw)):
        return other, None
    proof = dict(
        files={_CORE_REQUEST: sha256(raw).hexdigest()},
        checks=["text_integrity", "json", "proof_request_schema", "pytest_argv"],
        gates=count,
        executed=False,
        worker_credit=False,
    )
    return [s for s in other if s != ".json"], proof


def record_staged_request(row, request):
    """Keep file-specific evidence when an HTML or Markdown check also ran."""
    if request:
        documents = row.setdefault("document_checks", {"files": {}, "executed": False})
        documents["files"].update(request["files"])
        documents["proof_request"] = request


def _history(root):
    cache = _static_scan_cache_dir()
    if cache is None or cache.resolve() != cache or cache.is_relative_to(root):
        raise ValueError("Scan history cache is unavailable.")
    identity = sha256(("scan-delta-v1:" + str(root)).encode()).digest()
    shard = cache / ("python-" + identity.hex()[:24])
    if shard.resolve() != shard:
        raise ValueError("Scan history cache is redirected.")
    _make_scan_shard(shard)
    key = _scan_auth_key(root)
    if not key:
        raise ValueError("Scan history authentication is unavailable.")
    return shard / "observations-delta.bin", key, (identity,)


def _safe_input(name):
    return (
        isinstance(name, str)
        and name.isprintable()
        and not any(part in {"", ".", ".."} for part in name.split("/"))
        and ":" not in name
        and "\\" not in name
    )


def _db_stage_rows(root, commits, names, deadline=None):
    if not names:
        return []
    command = (
        ("ls-tree", "-z", commits[1]) if commits else ("ls-files", "--stage", "-z")
    )
    if deadline is None:
        deadline = monotonic() + 5
    args = ("--literal-pathspecs", *command, "--", *names)
    raw = _check_git(root, deadline, *args, offline=True)
    rows = []
    for entry in raw.split(b"\0")[:-1]:
        blob = _janitor_blob(entry, not commits)
        if not blob or blob[0] not in names:
            raise ValueError("Expected regular Git database inputs")
        rows.append(blob)
    return rows


def _db_stage_paths(names):
    folded = set(map(str.casefold, names))
    if sum(map(len, names)) > 23_000 or len(folded) != len(names):
        raise ValueError("Duplicate database migration path")
    for name in names:
        if not (
            _safe_input(name)
            and name.lower().endswith(".sql")
            and all(
                re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", p) and not p.endswith(".")
                for p in name.split("/")
            )
            and not any(PureWindowsPath(part).is_reserved() for part in name.split("/"))
        ):
            raise ValueError("Unsafe database migration path")
    return names


def _db_migration_support(root, commits, target, names, ops, budget):
    config = "factory.database.json"
    rows = _db_stage_rows(root, commits, [config])
    if not rows:
        return [], budget
    extra = [] if config in names else rows
    budget -= ops._db_stage_copy(root, target, extra, min(budget, 16_384))
    paths = _db_stage_paths(ops._db_stage_config(target))
    migrations = _db_stage_rows(root, commits, paths)
    if sorted(n for n, _ in migrations) != sorted(paths):
        raise ValueError("Missing Git database migration")
    added = [(n, oid) for n, oid in migrations if n not in names]
    budget -= ops._db_stage_copy(root, target, added, min(budget, 16_000_000))
    return extra + added, budget


def staged_database_scope(root, commits, target, packets, ops):
    """Only unchanged regular blobs can supply context outside the changed inventory."""
    from .service_boundaries import _db_adapter_support

    names = {p["path"] for p in packets}
    if not any(
        n == "factory.database.json" or n.lower().endswith((".py", ".sql"))
        for n in names
    ):
        return None
    budget = 96_000_000 - sum((target / n).stat().st_size for n in names)
    extra, budget = _db_migration_support(root, commits, target, names, ops, budget)
    providers = _db_adapter_support(names)
    added = _db_stage_rows(root, commits, providers)
    if added:
        ops._db_stage_copy(root, target, added, budget)
    if not extra and not added:
        return None
    pins = {n: sha256((target / n).read_bytes()).hexdigest() for n, _ in extra + added}
    if commits:
        return dict(scope="commit", supporting_inputs=pins)
    head = run_workspace_git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    if sorted(_db_stage_rows(root, (head, head), pins)) != sorted(extra + added):
        raise ValueError("Supporting inputs differ from Git HEAD")
    return dict(scope="staged", supporting_inputs=pins, supporting_head=head)


def verify_database_snapshot(root, result, diff, raw):
    """Reject revision or migration drift during database snapshot capture."""
    if head := result.get("supporting_head"):
        if (
            run_workspace_git(root, *diff) != raw
            or _janitor_head(root) != head
            or _db_stage_rows(root, None, result["supporting_inputs"])
            != _db_stage_rows(root, (head, head), result["supporting_inputs"])
        ):
            raise ValueError("Database snapshot changed during capture")


def _verify_support(root, deadline, snapshot, result, verify):
    from .service_boundaries import _db_adapter_support

    paths = snapshot.get("paths", [])
    config = "factory.database.json"
    pins = result.get("supporting_inputs") or {}
    if pins:
        if result["supporting_head"] != snapshot["head"]:
            raise ValueError("Git HEAD changed")
        allowed = set(_db_adapter_support(paths))
        _db_stage_paths([n for n in pins if n != config and n not in allowed])
        verify(root, deadline, sorted(_db_stage_rows(root, None, pins, deadline)), pins)
    if result.get("staged_scope") and config not in pins and config not in paths:
        if any(p.lower().endswith((".sql", ".py")) for p in paths):
            if _db_stage_rows(root, None, [config], deadline):
                raise ValueError("Database configuration changed")


def _input_snapshot(result):
    """Only compare the measured Python and configuration inputs of a sealed scan."""
    core = dict(result)
    receipt = core.pop("run_receipt_sha256", None)
    core.pop("gate", None)
    core.pop("fast_checks", None)
    if receipt != compat_sha(core):
        return None
    static = result["static_security"]
    lane = static.get("python_ast_security", static)
    if lane.get("audit_coverage", {}).get("complete") is not True:
        return None
    sources = lane.get("sources")
    if not isinstance(sources, list):
        return None
    inputs = {}
    for category, records in (
        ("source", sources),
        (
            "configuration",
            lane.get("oracle_context", {}).get("configuration_sources", []),
        ),
        (
            "configuration",
            lane.get("database_context", {}).get("configuration_sources", []),
        ),
    ):
        for record in records:
            name, digest = record.get("path"), record.get("sha256")
            if (
                not _safe_input(name)
                or not is_sha256_hex(digest)
                or name in inputs
                or len(inputs) >= 4096
            ):
                return None
            inputs[name] = [category, digest]
    return {"scope": result["scope"], "inputs": inputs}


def _input_changes(previous, current, timing):
    """Explain differences, without inferring deletion from a partial inventory."""
    if not previous or not current:
        return {"reason": "input_history_unavailable", "scope": "unknown", "edits": []}
    prior, now = previous["inputs"], current["inputs"]
    if not isinstance(prior, dict) or any(
        not _safe_input(path)
        or not isinstance(binding, list)
        or len(binding) != 2
        or binding[0] not in ("configuration", "source")
        or not is_sha256_hex(binding[1])
        for path, binding in prior.items()
    ):
        return {"reason": "input_history_unavailable", "scope": "unknown", "edits": []}
    full = previous["scope"] == current["scope"] == "full"
    paths = prior.keys() | now.keys() if full else prior.keys() & now.keys()
    edits = []
    for path in sorted(paths):
        if prior.get(path) == now.get(path):
            continue
        operation = (
            "added"
            if path not in prior
            else "removed"
            if path not in now
            else "modified"
        )
        edits.append(
            {
                "path": path,
                "kind": (now.get(path) or prior[path])[0],
                "change": operation,
            }
        )
    if not paths and not full:
        return {"reason": "no_shared_inputs", "scope": "overlap", "edits": []}
    result = {
        "reason": "inputs_changed" if edits else "same_measured_inputs",
        "scope": "full" if full else "overlap",
        "edits": edits,
    }
    scanned, reused = (
        timing.get("python_files_scanned"),
        timing.get("python_files_reused"),
    )
    if type(scanned) is type(reused) is int and 0 <= reused <= scanned:
        result["python_files_rechecked"] = scanned - reused
    return result


def _compare(previous, result):
    static = result["static_security"]
    lane = static.get("python_ast_security", static)
    coverage = lane.get("audit_coverage", {})
    if not coverage.get("complete") and lane.get("state") != "NO_SOURCES":
        raise ValueError("Static source observations are incomplete.")
    if result.get("divergent_index_paths"):
        raise ValueError("The working snapshot differs from staged bytes.")
    if result["assessment"]["files_truncated"]:
        raise ValueError("The source inventory is truncated.")
    findings = sorted(
        ({"path": r["path"], "sha256": r["finding_id"]} for r in result["results"]),
        key=lambda row: (row["path"], row["sha256"]),
    )
    old = (previous or {}).get("findings", [])
    measured = {r["path"] for r in lane.get("sources", [])}
    measured.update(r["path"] for r in findings)
    measured.update(result.get("unavailable_paths", []))
    if result.get("scope") == "full":
        # An omitted directory cannot prove that its previously observed children disappeared.
        inventory = {r["path"]: r for r in result["file_policy"]["files"]}
        directories = {p for p, row in inventory.items() if row.get("directory")}
        for row in old:
            path = row["path"]
            if path not in inventory and all(
                p.as_posix() not in directories for p in Path(path).parents
            ):
                measured.add(path)
    compared = [r for r in old if r["path"] in measured]
    untouched = [r for r in old if r["path"] not in measured]
    added = _new_evidence(compared, findings)
    disappeared = _new_evidence(findings, compared)
    added_ids = {r["sha256"] for r in added}
    persistent = [r for r in findings if r["sha256"] not in added_ids]
    groups = {
        "new": added,
        "still_present": persistent,
        "no_longer_observed": disappeared,
    }
    delta = {
        "state": "compared" if previous is not None else "first_observation",
        "prior_receipt_sha256": (previous or {}).get("receipt_sha256"),
        "scope": "static findings at measured paths",
        "counts": {name: len(rows) for name, rows in groups.items()},
        **{
            name: [{"path": r["path"], "finding_id": r["sha256"]} for r in rows]
            for name, rows in groups.items()
        },
    }
    return delta, untouched + findings


def _receipt(result, delta):
    receipt = {**result, "schema": "factory.repo-scan.v2", "delta": delta}
    receipt["observation_receipt_sha256"] = result["run_receipt_sha256"]
    receipt.pop("run_receipt_sha256")
    receipt["run_receipt_sha256"] = compat_sha(receipt)
    return receipt


def observation(result):
    """Recover the original scan identity after validating the delta wrapper."""
    if result.get("schema") != "factory.repo-scan.v2":
        return result
    scan = dict(result)
    digest = scan.pop("run_receipt_sha256", None)
    if digest != compat_sha(scan) or not isinstance(scan.get("delta"), dict):
        raise ValueError("Invalid comparison receipt. Re-run factory scan.")
    scan.pop("delta")
    scan["schema"] = "factory.repo-scan.v1"
    scan["run_receipt_sha256"] = scan.pop("observation_receipt_sha256", None)
    return scan


def _validate_history_lock(path):
    lock = path.with_suffix(path.suffix + ".lock")
    if path.resolve() != path or lock.resolve() != lock:
        raise ValueError("Scan history is redirected.")
    if lock.exists() and lock.stat().st_nlink != 1:
        raise ValueError("Scan history lock is hard-linked.")


def _update_scan_history(path, key, scope, result, explicit):
    from .security_sensors.core import _disk_cache_file_lock

    with _disk_cache_file_lock(path) as acquired:
        if not acquired:
            raise ValueError("Scan history is busy.")
        previous = _read_python_scan(path, key, scope)
        if path.exists() and previous is None:
            raise ValueError("Previous scan history could not be authenticated.")
        delta, findings = _compare(previous, result)
        snapshot = _input_snapshot(result)
        changes = _input_changes(
            (previous or {}).get("snapshot"), snapshot, result.get("timing", {})
        )
        if previous is not None:
            delta["invalidation"] = changes
        receipt = (
            _receipt(result, delta) if explicit or previous is not None else result
        )
        state = {
            "findings": findings,
            "receipt_sha256": receipt["run_receipt_sha256"],
        }
        if snapshot and _seal_python_scan(
            path, key, scope, json.dumps({**state, "snapshot": snapshot})
        ):
            return receipt
        if not _seal_python_scan(path, key, scope, json.dumps(state)):
            raise ValueError("Scan history exceeds its byte budget.")
        return receipt


def compare_scan(args, result, code):
    """Advance only complete observations; leave verification and exit decisions intact."""
    if result.get("scope") not in {"full", "changed"}:
        return result, code
    explicit = getattr(args, "since_last", False)
    try:
        path, key, scope = _history(Path(args.root).resolve())
        _validate_history_lock(path)
        return _update_scan_history(path, key, scope, result, explicit), code
    except (ValueError, OSError, KeyError, TypeError) as exc:
        receipt = _receipt(result, {"state": "unavailable", "reason": str(exc)})
        return receipt, (code or 2) if explicit else code


def output_contract(discovery):
    """Extend a fresh v1 discovery document, including its existing error alternative."""
    schema = discovery["output_schema"]
    schema["$id"] = "urn:code-factory:repo-scan:v2"
    schema["title"] = "Code Factory scan with static finding comparisons"
    schema["description"] = "The comparison covers only the measured static findings."
    receipt = schema["oneOf"][0]
    digest = {"$ref": "#/$defs/sha256"}
    receipt["required"].extend(["delta", "observation_receipt_sha256"])
    names = ("new", "still_present", "no_longer_observed")
    member = {
        "type": "object",
        "required": ["path", "finding_id"],
        "properties": {"path": {"type": "string"}, "finding_id": digest},
    }
    schema["$defs"]["finding_list"] = {"type": "array", "items": member}
    comparison = {
        "type": "object",
        "required": ["state", "counts", "scope", "prior_receipt_sha256", *names],
        "properties": {
            "state": {"enum": ["compared", "first_observation"]},
            "scope": {"type": "string"},
            "invalidation": {
                "type": "object",
                "required": ["reason", "scope", "edits"],
                "properties": {
                    "reason": {
                        "enum": [
                            "inputs_changed",
                            "same_measured_inputs",
                            "input_history_unavailable",
                            "no_shared_inputs",
                        ]
                    },
                    "scope": {"enum": ["full", "overlap", "unknown"]},
                    "python_files_rechecked": {"type": "integer", "minimum": 0},
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["path", "kind", "change"],
                            "properties": {
                                "path": {"type": "string"},
                                "kind": {"enum": ["source", "configuration"]},
                                "change": {"enum": ["added", "modified", "removed"]},
                            },
                        },
                    },
                },
            },
            "prior_receipt_sha256": {"anyOf": [digest, {"type": "null"}]},
            "counts": {
                "type": "object",
                "required": list(names),
                "properties": {n: {"type": "integer", "minimum": 0} for n in names},
            },
            **{n: {"$ref": "#/$defs/finding_list"} for n in names},
        },
    }
    unavailable = {
        "type": "object",
        "required": ["state", "reason"],
        "properties": {"state": {"const": "unavailable"}, "reason": {"type": "string"}},
    }
    receipt["properties"].update(
        schema={"const": "factory.repo-scan.v2"},
        observation_receipt_sha256=digest,
        delta={"oneOf": [comparison, unavailable]},
    )
    return {**discovery, "contract_sha256": compat_sha(schema)}


def print_delta(result):
    """Print added and resolved findings, or explain why comparison is unavailable."""
    if delta := result.get("delta"):
        if "counts" not in delta:
            print("Scan comparison unavailable:", delta["reason"])
        else:
            print(
                "Since last scan:",
                ", ".join(
                    f"{name.replace('_', ' ')} {count}"
                    for name, count in delta["counts"].items()
                ),
            )

            if changes := delta.get("invalidation"):
                if changes["reason"] == "input_history_unavailable":
                    print("No verified input history for this comparison.")
                elif changes["reason"] == "no_shared_inputs":
                    print("No shared measured paths across these scans.")
                elif changes["edits"]:
                    print("Prior scan inputs changed:")
                    for edit in changes["edits"][:20]:
                        print(f"  {edit['change']} {edit['kind']}: {edit['path']}")
                    if len(changes["edits"]) > 20:
                        print(
                            "See JSON for all", len(changes["edits"]), "changed inputs."
                        )
                else:
                    print("No edits to shared measured inputs since the prior scan.")
                if "python_files_rechecked" in changes:
                    print("Python files rechecked:", changes["python_files_rechecked"])


def record_live_scan(args, result, code, live, verify_blobs):
    """Use Git-index proof only for an explicit staged scan with a passing exit."""

    def staged(path, result):
        operation = live.live_record(path.with_suffix(".json"))
        return staged_live_clean(Path.cwd(), operation, result, live, verify_blobs)

    live.record_scan_result(
        result,
        static_only=(args.staged or not args.deep)
        and not (args.require_complete or code),
        staged=staged if args.staged else None,
    )


def _same_count(value, expected=0):
    return type(value) is int and value == expected


def _staged_source_proof(result):
    core = {
        k: v
        for k, v in result.items()
        if k not in ("scan_sha256", "run_receipt_sha256", "timing")
    }
    return result["scan_sha256"] == compat_sha(core)


def _staged_fast_checks():
    from .security_sensors.fast_checks import _pattern_inputs, _text_kind, _TEXT_KINDS

    return _pattern_inputs, _text_kind, _TEXT_KINDS


def _staged_observer(root, expected, patterns):
    pattern_inputs, _, _ = _staged_fast_checks()
    names = pattern_inputs(root, expected)
    pins = {sha256(name.encode()).hexdigest(): expected[name] for name in names}
    observer = patterns["observer"]
    rows = observer["files"]
    return (
        observer["state"] == "OK"
        and _same_count(observer["omitted_count"])
        and _same_count(patterns["files_matched"], len(names))
        and _same_count(patterns["files_scanned"], len(names))
        and len(rows) == len(names)
        and {r["path_sha256"]: r["source_sha256"] for r in rows} == pins
        and all(r["leads"] == [] for r in rows)
    )


def _staged_language_proof(root, deadline, result, paths):
    from .first_lap import staged_language_gaps

    _, text_kind, _ = _staged_fast_checks()
    unsupported = sorted(
        {
            Path(p).suffix.lower() or "(no extension)"
            for p in paths
            if text_kind(p) in (None, "source") and not p.lower().endswith(".py")
        }
    )
    if unsupported != result["text_integrity"]["unsupported_extensions"]:
        return False
    patterns = result["fast_checks"]["patterns"]
    row = dict(
        omitted=0,
        pattern_state=patterns["state"],
        pattern_files=patterns["files_scanned"],
    )
    return not unsupported or not staged_language_gaps(
        unsupported, paths, row, result, (root, deadline)
    )


def _staged_live_checks(result, live):
    scope = result["staged_scope"]
    packets = scope["captured"]
    if not (
        scope["kind"] == "git_index"
        and 0 < len(packets) <= 2000
        and all(
            scope[k] == []
            for k in ("excluded", "excluded_factory_paths", "deleted_or_nonregular")
        )
        and result["gate"]["decision"] == "PASS"
        and result["text_integrity"]["findings"] == []
    ):
        return None
    if (
        not _staged_source_proof(result)
        or not live._static_scope_clean(result)
        or result.get("commit_scope") is not None
    ):
        return None
    gate = result["gate"]
    if (
        not _same_count(gate["failing"])
        or gate["block"] != []
        or gate["reasons"] != []
        or gate["advisory"] != []
        or not _same_count(gate["accepted"])
        or gate["semantic_coverage"]["status"] != "complete"
        or gate["semantic_coverage"]["partial_lanes"] != []
    ):
        return None
    if result["assessment"]["files_truncated"] is not False:
        return None
    fast = result["fast_checks"]
    patterns, launch = fast["patterns"], fast["launch"]
    if not (
        patterns["state"] == launch["state"] == "OK"
        and _same_count(patterns["finding_count"])
        and _same_count(launch["finding_count"])
        and patterns["omitted"] == []
        and _same_count(launch["omitted_count"])
        and fast["findings"] == []
    ):
        return None
    text = result["text_integrity"]
    if text["omitted"] != []:
        return None
    _, text_kind, kinds = _staged_fast_checks()
    if set(text["coverage"]) != {
        *kinds.values(),
        "workflow",
        "sql",
    } or not _same_count(text["omitted_count"]):
        return None
    names = [row["path"] for row in packets]
    expected = Counter(kind for name in names if (kind := text_kind(name)))
    for kind, row in text["coverage"].items():
        if (
            not _same_count(row["matched"], expected.pop(kind, 0))
            or not _same_count(row["checked"], row["matched"])
            or not _same_count(row["failed"])
        ):
            return None
    return None if expected else packets


def _staged_live_bindings(result, packets):
    expected = {row["path"]: row["sha256"] for row in packets}
    if len(expected) != len(packets) or not all(map(is_sha256_hex, expected.values())):
        return None
    policy = result["file_policy"]
    if (
        policy["leads"] != []
        or not _same_count(policy["total"], len(expected))
        or not _same_count(policy["gaps"])
    ):
        return None
    files = policy["files"]
    if (
        len(files) != len(expected)
        or {row["path"]: row["sha256"] for row in files} != expected
    ):
        return None
    audit = result["static_security"]
    coverage = audit["audit_coverage"]
    python = {name: digest for name, digest in expected.items() if name.endswith(".py")}
    supporting = result.get("supporting_inputs", {})
    if supporting:
        from .service_boundaries import _db_adapter_support

        python.update(
            {p: supporting[p] for p in _db_adapter_support(expected) if p in supporting}
        )
    sources = audit["sources"]
    if (
        any(
            not _same_count(coverage[k], len(python))
            for k in ("files_discovered", "files_attempted", "files_audited")
        )
        or len(sources) != len(python)
        or {row["path"]: row["sha256"] for row in sources} != python
        or any(
            not _same_count(audit[key])
            for key in ("parse_errors", "unreadable_sources", "oversized_sources")
        )
        or audit["database_context"]["gaps"] != []
    ):
        return None
    return expected


def _staged_live_target(root, operation, live):
    if operation.get("brick") != "factory" or operation.get("action") != "scan":
        return False
    forms = (
        ["scan", "--staged"],
        ["scan", "--root", ".", "--staged"],
        ["scan", "--staged", "--root", "."],
    )
    return any(
        operation.get("target_sha256")
        == compat_sha(live.retry_target(root, "factory", "scan", args))
        for args in forms
    )


def staged_live_clean(root, operation, result, live, verify_blobs):
    """Credit this exact staged operation only while its verified blobs still match."""

    try:
        if not _staged_live_target(root, operation, live):
            return False
        packets = _staged_live_checks(result, live)
        expected = packets and _staged_live_bindings(result, packets)
        if not expected or not _staged_observer(
            root, expected, result["fast_checks"]["patterns"]
        ):
            return False
        rows = []
        deadline = monotonic() + 5
        snapshot = _check_snapshot(root, deadline, None, False, rows)
        if snapshot["change_sha256"] != result["staged_scope"][
            "change_sha256"
        ] or snapshot["paths"] != sorted(expected):
            return False
        verify_blobs(root, deadline, rows, expected)
        _verify_support(root, deadline, snapshot, result, verify_blobs)
        return _staged_language_proof(
            root, deadline, result, snapshot["paths"]
        ) and snapshot == _check_snapshot(root, deadline, None, False)
    except (
        KeyError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
        AttributeError,
        OverflowError,
    ):
        return False


def _semantic_lanes(py, counts):
    lanes = dict(py.get("lane_statuses") or {})
    if any(
        row.get("code")
        in {"SECURITY_SQL_INJECTION", "SECURITY_SQL_RECEIVER_UNRESOLVED"}
        and row.get("severity") == "MEDIUM"
        for row in py.get("findings", [])
    ):
        lanes["sql_injection"] = "unresolved"
    # Legacy receipts can carry a scan-wide flag without a measured Python lane.
    if counts.get("complete") is False and "files_discovered" in counts:
        lanes["python_ast_security"] = "partial"
    return lanes


def bind_semantic_coverage(result, gate, strict):
    """Keep the measured Python lane separate from optional deep checks."""
    static = result.get("static_security") or {}
    py = static.get("python_ast_security", static)
    counts = py.get("audit_coverage") or {}
    db = py.get("database_context") or {}
    lanes = _semantic_lanes(py, counts)
    if not any((counts.get("files_discovered"), db, lanes)):
        return
    status = db.get("status", "NOT_APPLICABLE" if not db else "UNKNOWN")
    report = summarize_scan_coverage(
        language="Python",
        files_audited=counts.get("files_audited", 0),
        files_total=counts.get("files_discovered", 0),
        lane_statuses=lanes,
        database_context="INCOMPLETE" if db.get("gaps") else status,
        blocking_findings=gate["failing"],
        strict=strict,
    )
    if report.partial_lanes and gate["decision"] == "PASS":
        gate["decision"] = "BLOCKED"
        gate["reasons"].append("semantic_coverage")
    gate["semantic_coverage"] = {
        "files": report.files_line,
        "status": report.semantic_status,
        "partial_lanes": list(report.partial_lanes),
        "summary": report.semantic_line,
    }


def _table_review(database):
    """Keep unsupported DDL advisory only for a known local schema miss."""
    gaps = database.get("gaps") or []
    misses = {
        q["source"]["path"]
        for q in database.get("queries", [])
        if q.get("local_schema_miss")
    }
    related = {
        f"{kind}:{path}"
        for path in misses
        for kind in (
            "python_executed_non_query_unsupported",
            "python_connection_method_unsupported",
        )
    }
    kinds = {gap.partition(":")[0] for gap in gaps if gap not in related}
    return kinds - {"database_dialect_confirmation_required"} == {
        "query_table_unresolved"
    }


def _semantic_block(scan, row, actions, policy):
    """Retain daily table notes or review actions without changing the scan gate."""
    gate = scan.get("gate") or {}
    if gate.get("reasons") != ["semantic_coverage"]:
        return False
    coverage = row["semantic_coverage"] = gate["semantic_coverage"]
    database = scan["static_security"].get("database_context") or {}
    if (
        policy != "block"
        and coverage["partial_lanes"] == ["database_context"]
        and (row.get("database_note") or actions)
        and _table_review(database)
    ):
        return False
    actions.append(coverage["summary"])
    return True


def print_semantic_coverage(result):
    """Show the gate's semantic coverage summary when the scan recorded one."""
    if semantic := (result.get("gate") or {}).get("semantic_coverage"):
        print(semantic["summary"])


def scan_heartbeat(stats, elapsed):
    """Describe provisional file visits without implying semantic completion."""
    reused = stats["python_files_reused"]
    text = (
        f"Scanning · {elapsed:.0f}s · {stats['phase']} · {reused} Python files reused"
    )
    done, total = stats.get("visited", (0, None))
    if type(total) is not int or not 0 < done <= total:
        return text
    text += f" · {done}/{total} visited"
    if done == total:
        return text + " · verifying results"
    # Exclude setup, replayed files and the first burst of buffered completions.
    fresh = done - reused
    if fresh > 0:
        start, first = stats.setdefault("_rate_origin", (elapsed, fresh))
        if elapsed > start and fresh - first >= 5:
            remaining = (elapsed - start) * (total - done) / (fresh - first)
            text += f" · ~{remaining:.0f}s of file checks left"
    return text
