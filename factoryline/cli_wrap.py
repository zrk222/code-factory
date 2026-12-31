"""CLI boundary for observed agent sessions."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import subprocess
import time
from functools import partial
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from .agent_contract import (
    run_contract_command as run_contract_command,
    session_relative,
)
from .factory_core.contracts import hook_object as _hook_object
from .runtime_audit_policy import (
    _cache_bytes,
    _cache_parent,
    _check_ide_health as _check_ide_health,
    _ide_marker as _ide_marker,
    _store_ide_result,
    probes,
)
from .repo_coordination import (
    _check_digest,
    _check_dirty,
    _check_git,
    _check_snapshot,
    _staged_blob_digests,
    workspace_path_without_links,
)


probe_factory_hygiene = probes.probe_factory_hygiene


def _ide_coordination(root):
    from .cli_setup import _coordination

    return _coordination(root)


def _ide_viewer(root, studio, live):
    try:
        return studio._activity_url(root, live.live_directory(root))
    except (OSError, ValueError):
        return None


def _refresh_ide(
    load_studio, load_live, root, marker, verify, state, recent, automatic
):
    """Serialize wrapped checks and verify a lost Live pane before reusing it."""
    studio = load_studio()
    with contextlib.ExitStack() as stack:
        try:
            base = _cache_parent(marker)
            lock = studio._claim_staged_check(base, marker.stem + ".lock", unlink=True)
            if not stack.enter_context(lock):
                return False, dict(ok=False, url=None, detail="Doctor in progress")
        except (OSError, ValueError):
            pass
        if state == b"live":
            if _ide_viewer(root, studio, load_live()):
                _cache_bytes(marker.with_suffix(".pulse"), b"ok")
                return True, dict(ok=True, url=None)
            _cache_bytes(marker, b"lost")
        result = verify()
        if automatic and state in (b"live", b"lost") and result["ok"] is True:
            result["url"] = _ide_viewer(root, studio, load_live())
            if not result["url"]:
                result = dict(ok=False, url=None, detail="Live did not reconnect")
        return _store_ide_result(marker, result, recent, automatic)


_SHELL_TOOLS = frozenset({"Bash", "PowerShell"})

_HARNESS_GUIDANCE = (
    "Initialize with hsf harness init NAME, then use hsf harness seed --from all --feature NAME for reviewed plans.",
    "Set cache: factory-proofs and repair.verify_with: factory-journey in harness/harness.yaml.",
    "Validate factory agent contract .factory/agent-contract.json and review factory first-proof --print-hooks.",
    "Include hsf harness check in the pinned validators for factory wrap.",
    "Use hsf harness heal for reviewed failures, record a pass with hsf harness pass, and reserve hsf harness seal for owner-approved changes.",
    "Keep the admitted run, validator pin, and verified session receipt together. Ingest a reviewed HSF heal receipt separately with factory proofs ingest-harness.",
)


def _policy_file(root, name):
    path, _ = session_relative(root, root / name, name)
    if path != root / name or not path.is_file():
        raise ValueError
    return path


def agent_policy(root: Path) -> dict[str, str]:
    """Bind the reviewed agent contract and current HSF seals without executing gates."""
    from hashlib import sha256
    from .agent_contract import (
        SessionRecorderError,
        validate_agent_contract,
    )

    try:
        from hsf.harness.ledger import Ledger
        from hsf.harness.scaffold import ledger_paths, protected_drift
        from hsf.harness.spec import load_harness
        from yaml import YAMLError
    except ImportError as exc:
        raise SessionRecorderError(
            "SESSION_HSF_MISSING", "Run factory doctor --strict to check HSF."
        ) from exc
    try:
        contract = validate_agent_contract(
            _policy_file(root, ".factory/agent-contract.json")
        )
        harness = _policy_file(root, "harness/harness.yaml")
        lock = _policy_file(root, "harness/protected.lock.json")
        spec = load_harness(root)
        ledger, seal = (_policy_file(root, name) for name in ledger_paths(spec))
        if not Ledger(ledger).verify() or protected_drift(root, spec):
            raise ValueError
        if not any(g.required for g in spec.gates) or not spec.protected:
            raise ValueError
        if (
            spec.cache != "factory-proofs"
            or spec.repair.verify_with != "factory-journey"
        ):
            raise ValueError
        return {
            "contract_sha256": contract["contract_digest"],
            "harness_sha256": sha256(harness.read_bytes()).hexdigest(),
            "protected_sha256": sha256(lock.read_bytes()).hexdigest(),
            "ledger_sha256": sha256(seal.read_bytes()).hexdigest(),
        }
    except (OSError, ValueError, TypeError, KeyError, AttributeError, YAMLError) as exc:
        raise SessionRecorderError(
            "SESSION_POLICY_INCOMPLETE",
            "Check factory agent contract .factory/agent-contract.json, hsf harness status, factory-proofs cache and factory-journey repair verification.",
        ) from exc


def _session_policy(workspace, args, command):
    from .session_recorder import SessionRecorderError, _validators

    if not command or Path(command[0]).stem.casefold() not in {
        "claude",
        "codex",
        "cursor",
        "cursor-agent",
        "agent",
    }:
        return None
    _, validators, _, _ = _validators(
        workspace, workspace / args.validators, args.validators_sha256
    )
    if not any(v["argv"] == ["hsf", "harness", "check"] for v in validators):
        raise SessionRecorderError(
            "SESSION_HARNESS_REQUIRED",
            "Review and pin a validator running hsf harness check.",
        )
    return agent_policy(workspace)


def add_parser(sub: Any) -> None:
    """Register the observed-session wrapper command."""
    wrap = sub.add_parser(
        "wrap",
        help="run any admitted local agent CLI as an observed, validated evidence session",
        epilog=" ".join(_HARNESS_GUIDANCE),
    )
    wrap.add_argument("--root", default=".")
    wrap.add_argument(
        "--admission", required=True, help="READY factory.run-admission.packet.v1 path"
    )
    wrap.add_argument(
        "--validators",
        required=True,
        help="factory.session-recorder.validators.v1 path",
    )
    wrap.add_argument(
        "--run-id", required=True, help="unique lowercase immutable event id"
    )
    wrap.add_argument(
        "--execute",
        action="store_true",
        help="approve the explicit agent argv and pinned validators in this trusted host",
    )
    wrap.add_argument(
        "--validators-sha256",
        help="independently reviewed SHA-256 of the exact validator manifest bytes",
    )
    wrap.add_argument("--json", action="store_true")
    wrap.add_argument(
        "command", nargs=argparse.REMAINDER, help="agent command argv after --"
    )


def _observed_session(args):
    from .session_recorder import (
        SessionRecorderError,
        run_observed_session,
        verify_session_receipt,
    )

    workspace = Path(args.root).resolve()
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not args.execute or not re.fullmatch(
        r"[0-9a-f]{64}", args.validators_sha256 or ""
    ):
        raise SessionRecorderError(
            "SESSION_APPROVAL_REQUIRED",
            "Review the agent argv and validator manifest independently, then supply --execute and --validators-sha256 with the approved digest.",
        )
    policy = _session_policy(workspace, args, command)
    payload = run_observed_session(
        workspace,
        workspace / args.admission,
        workspace / args.validators,
        command,
        args.run_id,
        validators_sha256=args.validators_sha256,
    )
    proof = verify_session_receipt(workspace, Path(payload["path"]))
    if (
        not proof.get("ok")
        or proof.get("session_sha256") != payload["session"]["session_sha256"]
    ):
        raise SessionRecorderError(
            "SESSION_PROOF_INCOMPLETE",
            "the recorded session or its bound evidence failed verification",
        )
    if policy:
        if policy != agent_policy(workspace):
            raise SessionRecorderError(
                "SESSION_POLICY_CHANGED",
                "Review the changed agent contract or HSF seals.",
            )
        payload["agent_policy"] = policy
    payload["proof_verification"] = proof
    return payload


def run(args: Any) -> int:
    """Execute an admitted observed session and print its receipt."""
    from .session_recorder import SessionRecorderError
    from .agent_license import AgentLicenseError

    try:
        payload = _observed_session(args)
    except (SessionRecorderError, AgentLicenseError) as exc:
        code = getattr(exc, "code", "SESSION_FAILED")
        error = {
            "schema": "factory.observed-session.error.v1",
            "marker": code,
            "code": code,
            "message": str(exc),
        }
        if code == "SESSION_APPROVAL_REQUIRED":
            error.update(verdict="INCOMPLETE", harness_guidance=list(_HARNESS_GUIDANCE))
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else "\n".join([f"wrap incomplete: {exc}", *_HARNESS_GUIDANCE])
            if code == "SESSION_APPROVAL_REQUIRED"
            else f"wrap failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory wrap")
        print("=" * 44)
        print(f"result   : {'PASSED' if payload['session']['passed'] else 'FAILED'}")
        print(f"receipt  : {payload['path']}")
        print(
            "authority: observed local execution and declared validators; not a sandbox, approval, repair, merge, publication, or deployment"
        )
    return 0 if payload["session"]["passed"] else 1


def add_contract_parsers(commands, hosts):
    """Register proof and routing commands before adding IDE hooks."""
    command = commands.add_parser
    repair = command(
        "repair",
        allow_abbrev=False,
        help="name exact files to repair an open Live failure",
    )
    repair.add_argument("failure", help="current P0 reference from the hook")
    repair.add_argument(
        "--correct-protected",
        action="append",
        nargs=2,
        metavar=("OLD_REF", "OLD_PATH"),
        help="Identify a rejected single protected path declaration. Never grants access to it.",
    )
    repair.add_argument(
        "paths", nargs="+", help="affected files in the failed checkout"
    )
    contract = command("contract", help="validate a hash-bound Core-5 contract")
    contract.add_argument("manifest")
    attestation = command("attestation", help="verify a creator/verifier attestation")
    attestation.add_argument("receipt")
    attestation.add_argument("--mission-digest")
    attestation.add_argument("--contract-digest")
    control = command("control", help="show agent access policy")
    control.add_argument("--root", default=".")
    compat = "accepted for compatibility; output is always JSON"
    control.add_argument("--json", action="store_true", help=compat)
    plan = command("plan", help="prepare a routing plan for human approval")
    plan.add_argument(
        "request", help="JSON with intent, workflows, recipes and task IDs"
    )
    plan.add_argument("--out", help="write the sealed plan to a workspace path")
    route = command("route", help="seal a read-only model routing decision")
    route.add_argument("task_class", choices=("routine", "standard", "critical"))
    route.add_argument(
        "--risk", choices=("low", "medium", "high", "critical"), default="medium"
    )
    route.add_argument("--latency-budget-ms", type=int)
    route.add_argument("--token-budget", type=int)
    route_audit = command("route-audit", help="check a route against current policy")
    route_audit.add_argument("receipt", help="factory.model-route.v1 JSON receipt")
    card_audit = command("card-audit", help="validate an A2A v0.3 Agent Card offline")
    card_audit.add_argument("card", help="local JSON Agent Card file")
    drift = command("drift", help="compare previous and current access policies")
    drift.add_argument("baseline", nargs="?")
    drift.add_argument("--current", help="projection JSON (default: live projection)")
    drift.add_argument("--root", default=".")
    drift.add_argument("--out", help="write the hash-bound drift receipt")
    drift.add_argument("--verify", help="verify an existing drift receipt")
    extended = command("extended", help="verify Receipt v2 lanes 7 and 8")
    extended.add_argument("feature")
    extended.add_argument("--root", default=".")
    extended.add_argument("--evidence", help="JSON evidence for both extended lanes")
    extended.add_argument("--extended-assurance", action="store_true")
    extended.add_argument("--required-lane", action="append", default=[])
    extended.add_argument("--tenant-id", default="local")
    extended.add_argument("--run-id", default="extended-assurance")
    extended.add_argument("--timestamp")
    extended.add_argument("--verify", help="verify an existing Receipt v2 payload")
    prove = command("prove", help="run an approved, signed six-lane proof plan")
    required = "plan trust-root trust-root-sha256 environment-digest mission-binding"
    for name in (*required.split(), "mission-root", "owner", "confirmation"):
        prove.add_argument("--" + name, required=True)
    prove.add_argument("--root", default=".")
    prove.add_argument("--out", default=".factory/runtime-audits")
    for parser in commands.choices.values():
        if parser is not control:
            parser.add_argument("--json", action="store_true")

    command("claude-start", help="link Claude Code to local checks")
    command("claude-prompt", help="keep the Live pane attached before each prompt")
    command("claude-pre-tool", help="route via Live and check setup before editing")
    command("claude-post-tool", help="show CF VERIFIED after a successful check")
    host_hook = command("host-hook", help="run native host lifecycle hooks")
    host_hook.add_argument("--host", choices=(*hosts, "opencode"), required=True)
    host_hook.add_argument(
        "--event", choices=("start", "pre-tool", "post-tool", "stop")
    )
    host_hook.add_argument(
        "--install",
        action="store_true",
        help="install host hooks and, for Codex, the Plan Mode intake skill",
    )
    host_hook.add_argument("--root", default=".")
    host_hook.add_argument("--user", action="store_true", help="install for this user")
    stop_gate = command("stop-gate", help="require proof of completion after edits")
    stop_gate.add_argument(
        "--install",
        action="store_true",
        help="add this hook to the project's .claude/settings.json",
    )
    stop_gate.add_argument("--root", default=".")
    stop_gate.add_argument(
        "--strict",
        action="store_true",
        help="also block a stop when code changed and no Code Factory check "
        "passed after the last edit, whatever the final message says",
    )


_TRANSCRIPT_LIMIT = 64 * 1024 * 1024
_CLAIMS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:all\s+)?(?:the\s+)?(?:unit\s+|integration\s+)?tests?\s+"
        r"(?:(?:now|all|are|still)\s+)*(?:pass(?:es|ed|ing)?|green)\b",
        r"\b(?:all\s+)?(?:checks|ci|builds?)\s+(?:(?:now|are|is)\s+)*"
        r"(?:pass(?:es|ed|ing)?|green)\b",
        r"\bshould\s+(?:now\s+)?(?:work|pass|be\s+fixed)\b",
        r"\bready\s+(?:to|for)\s+(?:merge|ship|release|review)\b",
        r"\b(?:is|are|now|been|it's|that's)\s+(?:now\s+|all\s+)?"
        r"(?:fixed|resolved|working|done|complete|verified)\b",
        r"^\s*(?:i\s+|i've\s+)?(?:fixed|resolved|implemented|done|verified)\b",
        r"^\s*(?:all\s+(?:fixed|resolved|verified|green|done)|ship\s+it|"
        r"looks\s+good\s+to\s+me|(?:this|that|the\s+(?:fix|patch|change))\s+"
        r"(?:fixes|resolves|addresses)\s+(?:the\s+)?(?:issue|bug|problem|failure))\b"
        r"(?![^.!?]*\?)",
        "\u2705",
    )
)
_NEGATION = re.compile(
    r"\b(?:not|no|never|unverified|untested|without|unable|fail\w*)\b|n't\b",
    re.IGNORECASE,
)
_CONDITIONAL = re.compile(
    r"\b(?:if|once|when|whenever|until|unless|will|would)\b", re.IGNORECASE
)
_VERIFY = re.compile(
    r"\bfactory(?:\.exe|\.cmd)?\s+(?:check|scan|audit\s+(?:patterns|guard-paths|all|"
    r"fingerprint|security|evals|governance|workflows|data))\b|\bpytest\b|\b(?:npm|pnpm|yarn|bun)\s+"
    r"(?:run\s+)?test\b|\bgo\s+test\b|\bcargo\s+(?:test|nextest)\b"
    r"|\b(?:gradlew|mvnw|gradle|mvn)\b[^|;&]*\b(?:test|check|verify)\b"
    r"|\bdotnet\s+test\b|\bmake\s+(?:test|check)\b|\bforge\s+qa\b"
    r"|\b(?:jest|vitest|mocha|phpunit|rspec|tox|nox|ctest|Invoke-Pester)\b",
    re.IGNORECASE,
)
_STDERR_JOIN = re.compile(r"[ \t]+2>&1\s*$")  # keeps the exit code and the output


def _git_out(root: Path, *args: str) -> bytes:
    done = subprocess.run(
        ["git", *args], cwd=root, capture_output=True, timeout=10, check=False
    )
    if done.returncode:
        raise ValueError(f"git {args[0]} exited {done.returncode}")
    return done.stdout


def _failed_check_label(name: str, output: str) -> str:
    """Add the verdict and first next step of a finished check to its label."""
    try:
        report = json.JSONDecoder().raw_decode(output, output.index("{"))[0]
        verdict, actions = report["verdict"], report.get("actions") or [""]
        step = " ".join(str(actions[0]).split())[:200]
    except (ValueError, LookupError, TypeError, AttributeError):
        return name
    except RecursionError:  # deeply nested output must not break the Stop gate
        return name
    if verdict not in ("WARN", "BLOCK", "INCOMPLETE"):
        return name
    return f"{name}: {verdict}" + (f", next: {step}" if step else "")


def _read_session(path: object) -> list[dict[str, Any]]:
    """Return the transcript rows, reading at most its last 64 MiB."""
    transcript = Path(str(path or "")).expanduser()
    if not transcript.is_absolute() or not transcript.is_file():
        raise OSError("no transcript")
    with transcript.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        handle.seek(max(0, size - _TRANSCRIPT_LIMIT))
        lines = handle.read(_TRANSCRIPT_LIMIT).split(b"\n")
    if size > _TRANSCRIPT_LIMIT:
        lines = lines[1:]
    rows = []
    for line in lines:
        if not line.strip():
            continue
        row = _hook_object(line.decode("utf-8"))
        if type(row.get("isSidechain", False)) is not bool:
            raise ValueError("Invalid transcript branch")
        if not row.get("isSidechain"):
            rows.append(row)
    if not rows:
        raise OSError("No readable transcript")
    return rows


def _claims(text: str) -> list[str]:
    """Return completion claims outside code and negated sentences."""
    prose = re.sub(r"```.*?```|`[^`\n]*`", " ", text, flags=re.DOTALL)
    sentences = [
        part
        for part in re.split(r"(?<=[.!?])\s+|\n+", prose)
        if part.strip() and not _NEGATION.search(part)
    ]
    found: list[str] = []
    for pattern in _CLAIMS:
        for sentence in sentences:
            match = pattern.search(sentence)
            if match and _CONDITIONAL.search(sentence[: match.start()]):
                continue  # "once CI passes", "if the tests pass": not a claim
            if match and match.group(0).strip() not in found:
                found.append(match.group(0).strip())
    return found[:3]


def _verification_name(command: str) -> str | None:
    """Accept direct checks only. Never echo raw shell arguments into chat."""
    command = _STDERR_JOIN.sub("", command)
    if re.search(
        r"[\n\r;&\x60]|\|\||\$\(|(?:^|\s)(?:--help|-h|--version|--collect-only|--dry-run)\b",
        command,
    ):
        return None
    head = re.sub(
        r"^(?:timeout\s+\d+\s+)?(?:rtk\s+(?:proxy\s+)?)?"
        r'(?:(?:"[^"]*[\\/]|[^\s"]*[\\/])?factory(?:-|\s+)live(?:\.cmd|\.exe)?"?(?=\s)'
        r"[^|]*?\s--\s+)?",
        "",
        command.strip(),
    )
    head = re.sub(r"^(?:uv\s+run\s+|npx\s+|python(?:3(?:\.\d+)?)?\s+-m\s+)+", "", head)
    head = re.sub(r"^factoryline\.cli(?=\s)", "factory", head)
    match = _VERIFY.match(head)
    if not match:
        return None
    label = re.sub(r"(?i)^factory(?:\.exe|\.cmd)?", "factory", match.group(0).lower())
    tool = label.split()[0]
    return " ".join(label.split()) if tool in {"factory", "forge"} else tool


def unchanged_check(output: str, message) -> bool:
    """A pointer to an earlier receipt carries no new verification credit."""
    text = output.strip()
    if text in (message(False), message(True)):
        return True
    if match := re.search(r" Prior (PASS|WARN) receipt ([0-9a-f]{64})\.$", text):
        return text == message(False, match.groups())
    if not text.startswith("{") or "factory.check-unchanged.v1" not in text:
        return False
    try:
        row = _hook_object(text)
    except (ValueError, RecursionError):
        return False
    prior = row.get("prior_verdict"), row.get("prior_receipt_sha256")
    return (
        prior[0] in ("PASS", "WARN")
        and re.fullmatch("[0-9a-f]{64}", str(prior[1])) is not None
        and row == json.loads(message(True, prior))
    )


def _result_text(block: dict[str, Any]) -> str:
    content = block.get("content")
    if isinstance(content, list):
        content = "\n".join(
            str(item.get("text", "")) for item in content if isinstance(item, dict)
        )
    return str(content or "")[-200_000:]


def _found_nothing(name: str, output: str) -> bool:
    """A `factory check` that reported NO_CHANGES, which verifies no code."""
    with contextlib.suppress(ValueError, AttributeError, RecursionError):
        report = _hook_object(output[output.find("{") :])
        return name == "factory check" and report.get("verdict") == "NO_CHANGES"
    return False


def repo_untouched(git_out, edit: tuple, root: Path) -> bool:
    """A shell edit that left no tracked, untracked or unpushed change behind."""
    if edit[2] or edit[1].split()[0] not in _SHELL_TOOLS:
        return False  # an editor tool, or a redirect into a project file
    git = partial(git_out, root)
    with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
        ahead = git("rev-list", "-n1", "HEAD", "--not", "--remotes")
        return not (ahead or _check_dirty(git, "HEAD"))
    return False


# Track unsupported family members too. They cannot borrow a sibling's proof.
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts")


def js_edits(root, events, code_edit):
    """Include shell changes even when the command gives no literal target."""
    edits = {}
    shell = False
    for index, event in enumerate(events):
        if not code_edit(event, root):
            continue
        shell |= event[1].split()[0] in _SHELL_TOOLS
        for path in (event[2],) if isinstance(event[2], str) else event[2]:
            if Path(path).suffix.lower() in _JS_SUFFIXES:
                with contextlib.suppress(ValueError):
                    edits[(root / path).relative_to(root).as_posix()] = index
    if edits or shell:
        try:
            status = _check_git(
                root,
                time.monotonic() + 5,
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
                "--",
                *(":(icase)*" + suffix for suffix in _JS_SUFFIXES),
            )
            edits.update(
                (row[3:].decode(), len(events)) for row in status.split(b"\0") if row
            )
        except (ValueError, OSError):
            edits[""] = len(
                events
            )  # unreadable scope cannot prove an unidentified edit
    return edits


def _js_worktree_matches(root, inputs):
    from .first_lap import _isolated_js_source, _isolated_ts_source

    for name, digest in inputs.items():
        path = workspace_path_without_links(root, Path(name))
        if not path.is_file() or path.stat().st_size > 262144:
            return False
        with path.open("rb") as stream:
            data = stream.read(262145)
            eligible = (
                _isolated_ts_source if name.endswith(".ts") else _isolated_js_source
            )
            if not eligible(name, data) or hashlib.sha256(data).hexdigest() != digest:
                return False
    return True


def _staged_profile(key, evidence):
    from .first_lap import _TS_LIB_DIGEST

    if key == "javascript":
        return "isolated-syntax-check"
    if evidence.get("compiler_sha256") != _TS_LIB_DIGEST:
        raise ValueError("Unrecognized TypeScript compiler")
    dom = any(p.endswith(".d.ts") for p in evidence["inputs"])
    return "isolated-strict-es2022-dom" if dom else "isolated-strict-es2022"


def _js_receipt(output, pin):
    from .agentic_control import _javascript_evidence_passed

    report = _hook_object(output[output.index("{") :])
    if report.get("scope") != "staged" or report.get("schema") != "factory.check.v1":
        raise ValueError("Expected staged check")
    _check_digest(report, "receipt_sha256")
    # Validate disjoint suffix sets before merging the per-language input maps.
    if not _javascript_evidence_passed(report["lanes"]):
        raise ValueError("Invalid staged language inputs")
    (scan,) = [lane for lane in report["lanes"] if lane.get("lane") == "scan"]
    if (
        type(scan.get("omitted")) is not int
        or scan["omitted"]
        or scan.get("pattern_state") != "OK"
    ):
        raise ValueError("Incomplete JavaScript or TypeScript evidence")
    paths = set(report["snapshot"]["paths"])
    names = {p for p in paths if Path(p).suffix.lower() in _JS_SUFFIXES}
    inputs = {}
    for key in ("javascript", "typescript"):
        if key not in scan:
            continue
        evidence = scan[key]
        profile = _staged_profile(key, evidence)
        if evidence.get("profile") != profile or evidence.get("node_sha256") != pin:
            raise ValueError("Unrecognized staged compiler evidence")
        inputs.update(evidence["inputs"])
    if (
        not 0 < len(names) <= 32
        or names != inputs.keys()
        or type(scan.get("pattern_files")) is not int
        or scan["pattern_files"] < len(names)
        or (names != paths and scan.get("complete") is not True)
    ):
        raise ValueError("Incomplete staged coverage")
    return report["snapshot"], inputs


def _committed_js(root, missing, edits, checks, head, deadline, pin):
    """Earlier receipts cover only unchanged, committed bytes after the last edit."""
    covered = {}
    for index, output in reversed(checks):
        with contextlib.suppress(ValueError, TypeError, LookupError, RecursionError):
            snapshot, inputs = _js_receipt(output, pin)
            if snapshot["head"] != head:
                covered.update(
                    {p: inputs[p] for p in missing & inputs.keys() if edits[p] < index}
                )
                missing -= covered.keys()
        if not missing:
            break
    if missing or not _js_worktree_matches(root, covered):
        return False
    raw = _check_git(
        root, deadline, "--literal-pathspecs", "ls-tree", "-z", head, "--", *covered
    )
    rows = []
    for entry in raw.split(b"\0")[:-1]:
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if mode in (b"100644", b"100755") and kind == b"blob":
            rows.append((path.decode(), oid.decode()))
    hashes = _staged_blob_digests(root, deadline, rows, 262144, 32 * 262144)
    return covered == {path: hashes[oid] for path, oid in rows}


def _current_js_check(root, output, edits, checks):
    """Bind Claude's staged JS/TS proof to the trusted tool, index and edited paths."""
    from .assembly_process import _pinned_staged_node

    with contextlib.suppress(
        OSError, ValueError, TypeError, LookupError, RecursionError
    ):
        _, pin = _pinned_staged_node(root)
        reported, inputs = _js_receipt(output, pin)
        deadline, rows = time.monotonic() + 5, []
        snapshot = _check_snapshot(root, deadline, None, False, rows)
        if snapshot != reported:
            return False
        missing = edits.keys() - inputs.keys()
        if missing and not _committed_js(
            root, missing, edits, checks, snapshot["head"], deadline, pin
        ):
            return False
        selected = [(path, oid) for path, oid in rows if path in inputs]
        hashes = _staged_blob_digests(root, deadline, selected, 262144, 32 * 262144)
        return inputs == {
            path: hashes[oid] for path, oid in selected
        } and _js_worktree_matches(root, inputs)
    return False
