"""Source-free, read-only contracts for local audit progress and reports."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import time

WORKSPACE_SECONDS = 270


def _daily_options(words):
    """Parse just the options whose inputs the daily check ledger can bind."""
    options = {}
    stream = iter(words)
    for word in stream:
        key, sep, value = word.partition("=")
        if key == "--budget-seconds":
            key = "--budget"
        if key in options:
            return None
        if key in ("--root", "--since", "--budget"):
            value = value if sep else next(stream, "")
            if not value or value.startswith("-"):
                return None
        elif sep or key not in ("--staged", "--solo", "--team", "--json", "--strict"):
            return None
        options[key] = value
    return options


def _plain_check(args):
    """Bind equivalent daily profiles only after checking all flags and bounds."""
    if not args or args[0] != "check" or not all(isinstance(a, str) for a in args):
        return None
    opts = _daily_options(args[1:])
    if (
        opts is None
        or len(opts.keys() & {"--since", "--team", "--staged", "--solo"}) > 1
    ):
        return None
    team = "--team" in opts
    value = opts.get("--budget", "1")
    if not re.fullmatch("[0-9]{1,3}", value) or not 0 < int(value) <= (
        WORKSPACE_SECONDS if team else 300
    ):
        return None
    root = opts.get("--root", ".")
    base = "origin/main" if team else opts.get("--since")
    result = ["check"] if root == "." else ["check", "--root", root]
    result.extend(["--since", base] if base else ["--staged"])
    if team or "--strict" in opts:
        result.append("--strict")
    return result


def _strict_workspace(report):
    return (
        report.get("policy") == "block"
        and report["verdict"] == "PASS"
        and any(
            lane.get("lane") == "scan"
            and lane.get("scan_scope") == "workspace"
            and lane.get("state") == "PASS"
            for lane in report["lanes"]
        )
    )


def _retry_plan(argv):
    """Moved-base recovery accepts only the two daily PR checks or exact trusted form."""
    base = ["check", "--since", "origin/main"]
    valid = [base, ["check", "--root", ".", *base[1:]]]
    if isinstance(argv, list):
        plain = _plain_check(argv)
        if plain == [*base, "--strict"]:
            return plain, False, True
        if argv in valid:
            return argv, False, False
        if (
            argv[:-3] in valid
            and argv[-3:-1] == ["--trust-tests", "--python"]
            and isinstance(argv[-1], str)
            and argv[-1]
            and not argv[-1].startswith("-")
        ):
            return argv, True, False
    raise ValueError("Need the original plain PR check arguments.")


def _retry_arguments(action, arguments, strip_budget):
    """Normalize only valid profiles. Never turn a rejected Team budget into a retry."""
    args = list(arguments)
    if action == "check" and (plain := _plain_check(args)):
        return tuple(plain)
    if action in ("check", "scan") and "--team" not in args:
        strip_budget(args, action)
    return tuple(arg for arg in args if arg != "--json")


def _live_targets(root, argv, digest):
    """Match the canonical invocation and historical default-root spellings."""
    action, *flags = _plain_check(argv) or argv
    folder = str(root.resolve())
    if "--trust-tests" in flags:
        return {digest((folder, tuple(argv)))}
    forms = [flags]
    if flags == ["--since", "origin/main", "--strict"]:
        forms.extend((["--team"], ["--team", "--strict"]))
    return {
        digest((folder, (action, *words)))
        for args in forms
        for words in (args, ["--root", ".", *args], [*args, "--root", "."])
    }


def _hook_command(command):
    """Preserve spaces inside path arguments while accepting quoted scope switches."""
    text = re.sub(
        r"""(?<!\S)(["'])(--(?:team|solo|staged|strict|since|root))\1(?!\S)""",
        r"\2",
        command,
    )
    return text if '"' in text or "'" in text else " ".join(text.split())


def _check_identity(argv, command):
    """Keep host routing intact when matching equivalent profile commands."""
    if argv is not None:
        return json.dumps(_plain_check(argv) or argv)
    before, marker, tail = command.partition("factory check")
    if (
        marker
        and (not before or before.endswith(" -- "))
        and (not tail or tail.startswith(" "))
    ):
        if '"' in tail or "'" in tail:
            return command
        plain = _plain_check(["check", *tail.split()])
        if plain is not None:
            return json.dumps([before, plain])
    return command


def audit_scope(app=None) -> tuple[str, str]:
    """Derive the same local channel for the daemon and standalone tools."""
    if app is None:
        app = os.environ.get("FACTORY_LIVE_APP", "")
    if app and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", app):
        raise ValueError("Invalid live application")
    thread = os.environ.get("T3CODE_THREAD_ID", "")
    if not (thread or app):
        return "", ""
    identity = sha256(json.dumps([app, thread]).encode()).hexdigest()
    label = " · ".join(
        filter(None, (app or "Workspace", "T3 " + identity[:8] if thread else ""))
    )
    return "-" + identity[:24], label


def _unique_fields(pairs):
    row = dict(pairs)
    if len(pairs) != len(row):
        raise ValueError("Duplicate telemetry field")
    return row


def hook_object(text):
    """Read exactly one JSON object without ambiguous keys or nonfinite numbers."""
    import math

    def number(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("Nonfinite hook data")
        return value

    row = json.loads(
        text,
        object_pairs_hook=_unique_fields,
        parse_constant=number,
        parse_float=number,
    )
    if not isinstance(row, dict):
        raise ValueError("Expected a hook object")
    return row


def _valid_digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def _safe_relative(value):
    path = Path(value)
    return not path.anchor and ".." not in path.parts


_AUTO_ACTIONS = {
    "WARN": "Review coverage and findings with factory check --staged.",
    "BLOCK": "Fix the staged change and stage the repair to recheck it.",
    "INCOMPLETE": "Coverage is incomplete. Review the affected files and rerun the check.",
    "STALE": "Refresh this workspace with factoryd --once.",
    "ERROR": "Check the repository and restart factoryd.",
}
_ASSEMBLY_STATES = {"WAITING", "RUNNING", "FINISHED", "BLOCKED"}
_AUTO_STATES = {"PASS", "NO_CHANGES", "WATCHING", "CHECKING", "OFF", *_AUTO_ACTIONS}


def _audit_mutants(values):
    """Expose locations and operator names only. Never return source or test output."""
    if not isinstance(values, list):
        return []
    result = []
    for row in values[:8]:
        if not isinstance(row, dict):
            continue
        path, line = row.get("path"), row.get("line")
        if not isinstance(path, str) or not re.fullmatch(r"[\w./ -]{1,200}", path):
            continue
        if not _safe_relative(path) or not path.endswith(".py"):
            continue
        if type(line) is int and 0 < line < 100_000_000:
            op = str(row.get("mutation", ""))
            if not re.fullmatch(r"[<>=!+\-*/%]{1,3} -> [<>=!+\-*/%]{1,3}", op):
                op = "survived"
            result.append({"path": path, "line": line, "mutation": op})
    return result


def _audit_projection(row):
    state = row["state"]
    scope = row.get("scope", "staged")
    if state not in _AUTO_STATES or scope not in {"save", "staged"}:
        raise ValueError("Invalid automatic audit state")
    actions = [_AUTO_ACTIONS[state]] if state in _AUTO_ACTIONS else []
    result = dict(state=state, scope=scope, actions=actions)
    for key in ("files", "elapsed_ms", "security_findings"):
        value = row.get(key)
        if type(value) is int and 0 <= value <= 2**31:
            result[key] = value
    if _valid_digest(row.get("receipt_sha256")):
        result["receipt_sha256"] = row["receipt_sha256"]
    if row.get("first_proof") in {
        "HOLLOW_TEST_DETECTED",
        "TEST_CAUGHT_BREAK",
        "NOT_RUN",
    }:
        result["first_proof"] = row["first_proof"]
    result["reused_scan"] = row.get("reused_scan") is True
    result["surviving_mutants"] = _audit_mutants(row.get("surviving_mutants"))
    if state == "PASS" and (
        row.get("first_proof") == "HOLLOW_TEST_DETECTED"
        or row.get("surviving_mutants", []) != []
        or ("assembly" in row and row["assembly"] not in _ASSEMBLY_STATES)
    ):
        raise ValueError("Contradictory passing audit")
    if result["surviving_mutants"]:
        actions.insert(0, "Strengthen the assertion and re-run First Proof.")
    if row.get("assembly") in _ASSEMBLY_STATES:
        result["assembly"] = row["assembly"]
    return result


def _audit_read(path, suffix):
    for name in (".factory", "live" + suffix, "auto-audit", "status.json"):
        path = path / name
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked telemetry path")
    if not stat.S_ISREG(info.st_mode) or info.st_size > 16384 or info.st_nlink != 1:
        raise ValueError("Invalid telemetry record")
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Replaced telemetry record")
        data = stream.read(16385)
    if len(data) != info.st_size:
        raise ValueError("Changed telemetry record")
    return json.loads(data, object_pairs_hook=_unique_fields)


def auto_audit_status(root: Path, suffix=None) -> dict:
    """Read bounded local telemetry. No project code, Git, registration or writes."""

    try:
        if suffix is None:
            suffix = audit_scope()[0]
        if not re.fullmatch(r"(?:-[a-f0-9]{24})?", suffix):
            raise ValueError("Invalid workspace scope")
        row = _audit_read(Path(root).resolve(), suffix)
        if row["state"] != "OFF" and not 0 <= time.time() - row["observed"] <= 15:
            row = {"state": "STALE"}
        view = _audit_projection(row)
        if view["scope"] == "save" and isinstance(row.get("staged"), dict):
            view["staged"] = _audit_projection(row["staged"])
        return {**view, "authority": "advisory"}
    except FileNotFoundError:
        return {"state": "OFF", "authority": "advisory"}
    except (KeyError, OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {"state": "INCOMPLETE", "authority": "advisory"}


def _daily_milestone(report):
    """Keep only a bounded result from the local check, never incident details."""
    if report["verdict"] == "BLOCK":
        if any(
            row.get("lane") == "assembly"
            and (row.get("build") or {}).get("status") == "waiting_for_human"
            for row in report["lanes"]
        ):
            return "checkpoint"
        return "blocked"
    if report["verdict"] != "PASS":
        return "review"
    proof = report.get("regression") or {}
    pins = ("patch_sha256", "proof_sha256", "rehearsal_sha256", "contract_sha256")
    if proof.get("state") == "VERIFIED" and all(
        _valid_digest(str(proof.get(key))) for key in pins
    ):
        return "repair"
    return "passed"


_GATE_ACTIONS = frozenset(
    "architecture audit check scan verify-workers qa strict challenge verify gate".split()
)


def _last_gates(operations):
    """Do not let an older failure take over after the recent list rolls over."""
    gates = {}
    for row in operations:
        if row.get("verdict") == "NO_CHANGES" or row.get("not_run") == "usage":
            continue
        if row["action"] in _GATE_ACTIONS and row["status"] == "finished":
            prior = gates.get(row["brick"])
            if not prior or row["heartbeat_at"] > prior["heartbeat_at"]:
                gates[row["brick"]] = row
    return gates


def _jev_counts(report):
    if (
        report["schema"] != "factory.jev-experimental-trial.v1"
        or report["model"] != "typesafe-ai/jev"
    ):
        raise ValueError
    flags = report["authority"]
    if any(
        flags[key] is not False for key in ("release", "approval", "scanner_override")
    ):
        raise ValueError
    if report["mode"] not in ("live", "dry_run") or not isinstance(
        report["results"], list
    ):
        raise ValueError
    counts = {"actionable": 0, "other": 0, "unresolved": 0}
    for row in report["results"]:
        label, key = _jev_label(row["prediction"])
        if row["advisory_label"] != label:
            raise ValueError
        counts[key] += 1
    return _jev_summary(report, counts)


def _jev_label(prediction):
    if prediction is True:
        return "ACTIONABLE", "actionable"
    if prediction is False:
        return "NOT_ACTIONABLE", "other"
    if prediction is None:
        return "INSUFFICIENT_EVIDENCE", "unresolved"
    raise ValueError


def _jev_summary(report, counts):
    metrics, state = report["metrics"], report["state"]
    total, unresolved = sum(counts.values()), counts["unresolved"]
    expected = dict(total=total, unresolved=unresolved, decided=total - unresolved)
    if not total or any(
        type(metrics[k]) is not int or metrics[k] != v for k, v in expected.items()
    ):
        raise ValueError
    if report["mode"] == "dry_run":
        if (
            state != "NOT_RUN"
            or unresolved != total
            or any(
                row["status"] != "not_run" or row["admission"] != "not_run"
                for row in report["results"]
            )
        ):
            raise ValueError
        return {"state": "NOT_RUN"}
    if state not in ("INCOMPLETE", "MEASURED_TRIAL", "ADVISORY_REVIEW") or (
        unresolved and state != "INCOMPLETE"
    ):
        raise ValueError
    return {"state": state, **counts}


def _jev_stamp(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & 0x400
        or info.st_size > 1048576
    ):
        raise ValueError
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size


def _provisional_polyglot(event, validate_rows):
    """Only bounded local observations survive an interrupted scan."""
    raw = event["polyglot"]
    rows = validate_rows(raw)
    digest, leads = event.get("policy_digest"), event.get("policy_leads")
    if not rows or len(rows) != len(raw):
        return None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    if type(leads) is not int or not 0 <= leads <= 256:
        return None
    fields = ("language", "sources", "local_checked")
    return {
        "state": "INCOMPLETE",
        "policy_sha256": digest,
        "local_leads": leads,
        "languages": [{k: v for k, v in row.items() if k in fields} for row in rows],
    }


class ScanProgress:
    """Retain only completed observations. No partial batch is proof of clean code."""

    def __init__(self, stats, validate_rows=None):
        self.stats, self.validate_rows = stats, validate_rows
        self.total = self.finished = None
        self.files = {}
        self.pending_bytes = 0
        self.dispatch = {}
        self.polyglot = None

    _polyglot = staticmethod(_provisional_polyglot)

    def _observe_dispatch(self, event):
        for key in (
            "jobs",
            "slots",
            "retained_bytes",
            "replicas",
            "checkpoint",
            "warm_slots",
        ):
            if type(event.get(key)) is int and event[key] >= 0:
                self.dispatch[key] = event[key]

    def observe(self, line):
        """Keep dispatch updates after the final file totals have been received."""
        if not line.startswith(b"CF_SCAN "):
            return False
        event = json.loads(line[8:])
        if "polyglot" in event and self.validate_rows:
            self.polyglot = self._polyglot(event, self.validate_rows)
        known = ("phase", "kept", "python_files_reused", "checkpoint_gain")
        self.stats.update((k, event[k]) for k in known if k in event)
        self._observe_dispatch(event)
        if self.finished is not None:
            return True
        self.total = event.get("total", self.total)
        if "file" in event:
            self.pending_bytes += len(line)
            if self.pending_bytes > 16 * 1024 * 1024:
                raise ValueError(
                    "Pending file observations exceeded the capture limit."
                )
            self.files[event["file"]] = event
            self.stats["visited"] = len(self.files), self.total
        if "coverage" in event:
            self.finished = event
            self.stats.pop("visited", None)
            self.files.clear()
            self.stats["python_files_reused"] = event.get("reused", 0)
        return True

    def partial(self, budget, cleanup):
        completed = self.finished or {}
        coverage = completed.get("coverage", {})
        total = coverage.get("files_discovered", self.total)
        audited = coverage.get(
            "files_audited", sum(row["audited"] for row in self.files.values())
        )
        rows = completed.get("findings")
        if rows is None:
            rows = [item for row in self.files.values() for item in row["findings"]]
        remaining = None if total is None else max(0, total - audited)
        return {
            "schema": "factory.repo-scan.error.v1",
            "state": "INCOMPLETE",
            "verdict": "INCOMPLETE",
            **({"polyglot_progress": self.polyglot} if self.polyglot else {}),
            "deadline": {
                "seconds": budget,
                "phase": self.stats["phase"],
                "cleanup_confirmed": cleanup,
                **({"dispatch": self.dispatch.copy()} if self.dispatch else {}),
            },
            "static_security": {
                "state": "INCOMPLETE",
                "findings": rows,
                "audit_coverage": {
                    "reason": "DEADLINE",
                    "complete": False,
                    "files_audited": audited,
                    "files_discovered": total,
                    "files_remaining": remaining,
                },
            },
        }

    def worker_exit(self, budget, child):
        """Keep partial evidence and identify the failed worker exit."""
        cleaned = child["cleanup_confirmed"]
        result = self.partial(budget, cleaned)
        cause = "WORKER_EXIT" if cleaned else "CLEANUP_UNCONFIRMED"
        result["static_security"]["audit_coverage"]["reason"] = cause
        result["state"] = "INVALID"
        failure = result.pop("deadline")
        failure.update(exit_code=child["exit_code"], reason=child["reason"] or cause)
        result["worker_failure"] = failure
        return result


def seal_deadline(result, stats, digest):
    """A partial result has a separate schema and cannot authorize a baseline or a pass."""
    failure = result.get("worker_failure")
    deadline = failure or result["deadline"]
    coverage = result["static_security"]["audit_coverage"]
    audited, total = coverage["files_audited"], coverage["files_discovered"]
    remainder = (
        "inventory unfinished, remaining count unknown"
        if total is None
        else f"{audited} of {total} Python files audited, {coverage['files_remaining']} remaining"
    )
    if failure:
        stop = f"Scan worker stopped unexpectedly (exit {failure['exit_code']})"
        action = "Free memory and retry with FACTORY_SCAN_WORKERS=1 or scan a smaller folder."
        if failure["exit_code"] in (-9, 137):
            action = "The system may have run out of memory. " + action
    else:
        stop = f"BUDGET · stopped at {deadline['seconds']:g}s"
        again = "on a subfolder"
        if kept := stats.get("kept"):
            again = f"unchanged to continue after {kept} finished file(s),"
        action = f"Rerun {again} or set --time-budget SECONDS."
    if progress := result.get("polyglot_progress"):
        rows = progress["languages"]
        seen = sum(row.get("local_checked", 0) for row in rows)
        count = sum(row["sources"] for row in rows)
        remainder += (
            f". Polyglot local checks {seen}/{count}, worker coverage unverified"
        )
    result["message"] = f"{stop} during {deadline['phase']}. {remainder}. {action}"
    if not deadline["cleanup_confirmed"]:
        result["message"] += " Worker cleanup could not be confirmed."
    result["timing"] = {
        "elapsed_ms": stats["elapsed_ms"],
        "python_files_scanned": audited,
        "python_files_reused": stats["python_files_reused"],
    }
    result.pop("run_receipt_sha256", None)
    result.pop("scan_sha256", None)
    result["run_receipt_sha256"] = digest(result)
    return result


def _t3_changes(root):
    if not (root / ".git").exists():
        return []
    raw = subprocess.check_output(
        [
            "git",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
        ],
        cwd=root,
        env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        stderr=subprocess.DEVNULL,
        timeout=2,
    )
    return [row[3:] for row in raw.decode().split("\0") if row]


def _app_folder(root, name):
    if not isinstance(name, str):
        return ""
    parts = name.split("/")
    if any(not re.fullmatch(r"[\w. @+-]+", p) or p.endswith((" ", ".")) for p in parts):
        return ""
    depth = 2 if parts[0] == "apps" else 1
    if len(parts) <= depth or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", parts[depth - 1]
    ):
        return ""
    path = root
    for part in parts:
        path /= part
        if path.is_symlink() or path.resolve() != path:
            return ""
    folder = root.joinpath(*parts[:depth])
    manifests = ("package.json", "pyproject.toml", "Cargo.toml", "go.mod", "app.json")
    if depth == 1 and not any(
        (folder / m).is_file() and not (folder / m).is_symlink() for m in manifests
    ):
        return ""
    return folder if folder.is_dir() else ""


def _single_app(root, names):
    if len(names) > 256:
        return ""
    folder = None
    for name in names:
        current = _app_folder(root, name)
        if not current or folder and current != folder:
            return ""
        folder = current
    return folder.name if folder else ""


def t3_app(root: Path, paths=None, app=None) -> str:
    """Select only an activity label. Never filter audit inputs."""
    selected = app or os.environ.get("FACTORY_LIVE_APP", "")
    if selected or not os.environ.get("T3CODE_THREAD_ID", "").strip():
        return selected
    try:
        if root.is_symlink():
            return ""
        root = root.resolve(strict=True)
        names = _t3_changes(root) if paths is None else paths
        return _single_app(root, names)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return ""


# Shared labels and output ordering keep CLI and daemon reports deterministic.
EXT_LANG = {
    suffix: lang
    for lang, extensions in (
        ("python", ".py .pyw"),
        ("java", ".java"),
        ("swift", ".swift"),
        ("c", ".c .h"),
        ("cpp", ".cc .cpp .cxx .c++ .hpp"),
        ("csharp", ".cs"),
        ("kotlin", ".kt .kts"),
        ("rust", ".rs"),
        ("shell", ".sh .bash .zsh"),
        ("powershell", ".ps1 .psm1 .psd1"),
        ("php", ".php .phtml .inc"),
        ("ts_js", ".ts .cts .mts .tsx .js .jsx .mjs .cjs"),
        ("ruby", ".rb .gemspec .erb"),
        ("go", ".go"),
    )
    for suffix in extensions.split()
}


def sensor_counts(findings) -> dict:
    """Count rendered rows and grouped observations by language."""
    counts = dict.fromkeys(EXT_LANG.values(), 0)
    for item in findings:
        if isinstance(item, dict) and "leads" in item:
            counts[item["language"]] += len(item["leads"])
            continue
        path = item["uri"] if isinstance(item, dict) else item.uri
        if lang := EXT_LANG.get(Path(path).suffix.lower()):
            counts[lang] += 1
    return counts


_LEVEL_ORDER = {"error": 0, "warning": 1, "note": 2}


def ordered_findings(findings):
    """Drop exact duplicates (same file, line, rule); order by severity, then
    file, line and rule so output and SARIF are stable and errors come first."""
    unique = {(f.uri, f.line, f.rule_id): f for f in findings}
    return sorted(
        unique.values(),
        key=lambda f: (_LEVEL_ORDER.get(f.level, 3), f.uri, f.line, f.rule_id),
    )


def sensor_sarif(report: dict, ruleset: dict) -> dict:
    """Keep source positions and omitted files visible in the exported results."""
    rules_by_lang = {r["rule_id"]: r for rules in ruleset.values() for r in rules}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "code-factory-security-sensors",
                        "informationUri": "https://github.com/zrk222/code-factory",
                        "rules": [
                            {
                                "id": rid,
                                "shortDescription": {"text": r["message"]},
                                "properties": {"cwe": r["cwe"]},
                            }
                            for rid, r in sorted(rules_by_lang.items())
                        ],
                    }
                },
                "invocations": [{"executionSuccessful": not report.get("omitted")}],
                "properties": {"omitted": report.get("omitted", [])},
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": f["level"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["uri"]},
                                    "region": {"startLine": f["line"]},
                                }
                            }
                        ],
                    }
                    for f in report["findings"]
                ],
            }
        ],
    }
