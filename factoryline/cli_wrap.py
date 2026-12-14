"""CLI boundary for observed agent sessions."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


_HARNESS_GUIDANCE = (
    "Seed reviewed plans with hsf harness seed, then run hsf harness check.",
    "Use hsf harness heal for reviewed failures, record a pass with hsf harness pass, and reserve hsf harness seal for owner-approved changes.",
    "Keep the admitted run, validator pin, and verified session receipt together. Ingest a reviewed HSF heal receipt separately with factory proofs ingest-harness.",
)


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


def run(args: Any) -> int:
    """Execute an admitted observed session and print its receipt."""
    from .session_recorder import (
        SessionRecorderError,
        run_observed_session,
        verify_session_receipt,
    )
    from .agent_license import AgentLicenseError

    workspace = Path(args.root).resolve()
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    try:
        if not args.execute or not re.fullmatch(
            r"[0-9a-f]{64}", args.validators_sha256 or ""
        ):
            raise SessionRecorderError(
                "SESSION_APPROVAL_REQUIRED",
                "Review the agent argv and validator manifest independently, then supply --execute and --validators-sha256 with the approved digest.",
            )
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
        payload["proof_verification"] = proof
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
