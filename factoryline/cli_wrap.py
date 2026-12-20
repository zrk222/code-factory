"""CLI boundary for observed agent sessions."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


_HARNESS_GUIDANCE = (
    "Initialize with hsf harness init NAME, then use hsf harness seed --from all --feature NAME for reviewed plans.",
    "Set cache: factory-proofs and repair.verify_with: factory-journey in harness/harness.yaml.",
    "Validate factory agent contract .factory/agent-contract.json and review factory first-proof --print-hooks.",
    "Include hsf harness check in the pinned validators for factory wrap.",
    "Use hsf harness heal for reviewed failures, record a pass with hsf harness pass, and reserve hsf harness seal for owner-approved changes.",
    "Keep the admitted run, validator pin, and verified session receipt together. Ingest a reviewed HSF heal receipt separately with factory proofs ingest-harness.",
)


def _policy_file(root, name):
    from .agent_contract import session_relative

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
