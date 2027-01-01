"""CLI commands for evidence chain, artifacts, pr, verifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def add_parser(sub) -> None:
    """Register change, proof-operations, and proof-review CLI commands."""
    change = sub.add_parser(
        "change", help="prepare a deterministic, analysis-only diff-to-proof review"
    )
    change_sub = change.add_subparsers(required=True, dest="change_cmd")
    pre_pr = change_sub.add_parser(
        "pre-pr", help="reconcile current local pre-PR evidence"
    )
    pre_pr.add_argument("manifest")
    pre_pr.add_argument("--root", default=".")
    pre_pr.add_argument("--execute", action="store_true")
    pre_pr.add_argument("--out")
    pre_pr.add_argument("--json", action="store_true")
    change_review = change_sub.add_parser(
        "review", help="join diff impact, coverage gaps, and plan-only reruns"
    )
    change_review.add_argument("--root", default=".")
    change_review.add_argument("--base", default="main")
    change_review.add_argument(
        "--audit-policy",
        help="Workspace-relative policy. Defaults to .factory/review-audits.json, then review-audits.json.",
    )
    change_review.add_argument(
        "--changed",
        action="append",
        default=[],
        help="workspace-relative changed path; repeat as needed",
    )
    change_review.add_argument(
        "--out-dir",
        help="explicit local directory for JSON, Markdown, and Mermaid review artifacts",
    )
    change_review.add_argument("--json", action="store_true")

    scope_check = change_sub.add_parser(
        "scope-check",
        help="block changed paths that cross a trusted repository product boundary",
    )
    scope_check.add_argument("--root", default=".")
    scope_check.add_argument(
        "--base",
        help="Git base ref; added and modified paths are collected automatically",
    )
    scope_check.add_argument(
        "--head",
        default="HEAD",
        help="Git candidate ref; defaults to the checked-out HEAD",
    )
    scope_check.add_argument("--policy", default=".factory/repository-scope.json")
    scope_check.add_argument(
        "--policy-ref",
        help="read the scope policy from a trusted Git ref, such as the PR base SHA",
    )
    scope_check.add_argument(
        "--changed",
        action="append",
        default=None,
        help="explicit added or modified path; repeat for multiple paths",
    )
    scope_check.add_argument("--json", action="store_true")

    proof_ops = sub.add_parser(
        "proof-ops",
        help="join intent, change, observed-session, and repair evidence into one local record",
    )
    proof_ops_sub = proof_ops.add_subparsers(required=True, dest="proof_ops_cmd")
    proof_ops_assess = proof_ops_sub.add_parser(
        "assess",
        help="write one fail-closed Continuous Proof Operations record without execution",
    )
    proof_ops_assess.add_argument("--root", default=".")
    proof_ops_assess.add_argument("--workflow-id", required=True)
    proof_ops_assess.add_argument(
        "--intent",
        required=True,
        help="workspace-contained human-authored intent artifact",
    )
    proof_ops_assess.add_argument(
        "--changed",
        action="append",
        required=True,
        help="exact workspace-relative changed path; repeat as needed",
    )
    proof_ops_assess.add_argument(
        "--session", help="optional workspace-contained observed-session receipt"
    )
    proof_ops_assess.add_argument(
        "--session-phase", choices=["change", "post_repair"], default="change"
    )
    proof_ops_assess.add_argument(
        "--repair-scope",
        help="optional workspace-contained sealed repair scope; requires --repair-patch",
    )
    proof_ops_assess.add_argument(
        "--repair-patch",
        help="optional workspace-contained textual patch; requires --repair-scope",
    )
    proof_ops_assess.add_argument(
        "--prior-receipt",
        help="prior scoped-repair record for a post-repair verification cycle",
    )
    proof_ops_assess.add_argument(
        "--out-dir", help="optional workspace-contained artifact directory"
    )
    proof_ops_assess.add_argument("--json", action="store_true")
    proof_ops_verify = proof_ops_sub.add_parser(
        "verify",
        help="verify one Continuous Proof Operations receipt and all bound bytes",
    )
    proof_ops_verify.add_argument("receipt")
    proof_ops_verify.add_argument("--root", default=".")
    proof_ops_verify.add_argument("--json", action="store_true")
    proof_ops_history = proof_ops_sub.add_parser(
        "history",
        help="aggregate verified local proof routes without user or savings inference",
    )
    proof_ops_history.add_argument("--root", default=".")
    proof_ops_history.add_argument("--json", action="store_true")

    proof_review = sub.add_parser(
        "proof-review",
        help="seal intent, review agent work, and route one human-controlled proof workflow",
    )
    proof_review_sub = proof_review.add_subparsers(
        required=True, dest="proof_review_cmd"
    )
    proof_review_contract = proof_review_sub.add_parser(
        "contract", help="seal one complete, named-human-confirmed intent contract"
    )
    proof_review_contract.add_argument("--root", default=".")
    proof_review_contract.add_argument("--id", required=True)
    proof_review_contract.add_argument("--draft", required=True)
    proof_review_contract.add_argument("--confirmed-by", required=True)
    proof_review_contract.add_argument("--json", action="store_true")
    proof_review_quick = proof_review_sub.add_parser(
        "quick", help="join intent and current evidence into a four-route review"
    )
    proof_review_quick.add_argument("--root", default=".")
    proof_review_quick.add_argument("--id", required=True)
    proof_review_quick.add_argument("--contract", required=True)
    proof_review_quick.add_argument("--changed", action="append", required=True)
    proof_review_quick.add_argument("--session")
    proof_review_quick.add_argument("--trajectory")
    proof_review_quick.add_argument("--repair-scope")
    proof_review_quick.add_argument("--repair-patch")
    proof_review_quick.add_argument("--prior-receipt")
    proof_review_quick.add_argument(
        "--session-phase", choices=["change", "post_repair"], default="change"
    )
    proof_review_quick.add_argument(
        "--intake-parameters",
        help="optional authoritative intake-parameter envelope bound to changed paths",
    )
    proof_review_quick.add_argument(
        "--require-intake",
        action="store_true",
        help="require an authoritative intake-parameter envelope",
    )
    proof_review_quick.add_argument("--json", action="store_true")
    proof_review_verify = proof_review_sub.add_parser(
        "verify", help="verify a proof review and every bound receipt"
    )
    proof_review_verify.add_argument("review")
    proof_review_verify.add_argument("--root", default=".")
    proof_review_verify.add_argument("--json", action="store_true")
    proof_review_hooks = proof_review_sub.add_parser(
        "hooks",
        help="write five reviewable agent-hook templates without installing them",
    )
    proof_review_hooks.add_argument("--root", default=".")
    proof_review_hooks.add_argument("--json", action="store_true")
    proof_review_trajectory = proof_review_sub.add_parser(
        "trajectory", help="seal and independently audit a bounded agent trajectory"
    )
    proof_review_trajectory.add_argument("--root", default=".")
    proof_review_trajectory.add_argument("--id", required=True)
    proof_review_trajectory.add_argument("--trace", required=True)
    proof_review_trajectory.add_argument("--policy", required=True)
    proof_review_trajectory.add_argument("--json", action="store_true")
    proof_review_trajectory_verify = proof_review_sub.add_parser(
        "trajectory-verify", help="verify a trajectory proof and its bound inputs"
    )
    proof_review_trajectory_verify.add_argument("trajectory")
    proof_review_trajectory_verify.add_argument("--root", default=".")
    proof_review_trajectory_verify.add_argument("--json", action="store_true")
    proof_review_learn = proof_review_sub.add_parser(
        "learn",
        help="promote one confirmed causal failure into an immutable regression capsule",
    )
    proof_review_learn.add_argument("--root", default=".")
    proof_review_learn.add_argument("--id", required=True)
    proof_review_learn.add_argument("--review", required=True)
    proof_review_learn.add_argument("--confirmed-by", required=True)
    proof_review_learn.add_argument("--title", required=True)
    proof_review_learn.add_argument("--json", action="store_true")
    proof_review_inbox = proof_review_sub.add_parser(
        "inbox", help="read the bounded team proof inbox"
    )
    proof_review_inbox.add_argument("--root", default=".")
    proof_review_inbox.add_argument("--json", action="store_true")
    proof_review_card = proof_review_sub.add_parser(
        "card", help="export an offline-verifiable public-safe proof card"
    )
    proof_review_card.add_argument("--root", default=".")
    proof_review_card.add_argument("--id", required=True)
    proof_review_card.add_argument("--review", required=True)
    proof_review_card.add_argument("--json", action="store_true")
    proof_review_card_verify = proof_review_sub.add_parser(
        "card-verify", help="verify a proof card offline"
    )
    proof_review_card_verify.add_argument("card")
    proof_review_card_verify.add_argument("--json", action="store_true")


def _run_change(a) -> int:
    """Handle one evidence-chain command family with lazy imports."""
    if a.change_cmd == "pre-pr":
        return _run_pre_pr(a)
    if a.change_cmd == "scope-check":
        return _run_scope_check(a)

    from .change_review import (
        ChangeReviewError,
        review_change,
        write_review_artifacts,
    )

    try:
        review = review_change(
            Path(a.root),
            base=a.base,
            changed=a.changed or None,
            audit_policy=a.audit_policy,
        )
        if a.out_dir:
            review["artifacts"] = write_review_artifacts(review, Path(a.out_dir))
    except ChangeReviewError as exc:
        payload = {
            "schema": "factory.change_review.error.v1",
            "marker": "DIFF_TO_PROOF_PATH_REJECTED"
            if exc.code in {"CHANGED_PATH_INVALID", "CHANGED_PATH_LIMIT"}
            else "DIFF_TO_PROOF_INPUT_UNAVAILABLE",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(payload, indent=2)
            if a.json
            else f"change review failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(review, indent=2, sort_keys=True))
    else:
        print("factory change review (analysis only)")
        print("=" * 44)
        print(f"changed paths: {len(review['changed_paths'])}")
        print(f"next action : {review['next_action']['action']}")
        print(f"findings    : {len(review['findings'])}")
        if review.get("artifacts"):
            print(f"packet      : {review['artifacts']['paths']['markdown']}")
        print(
            "authority   : no execution, merge, publication, deployment, or credential access"
        )
    return 0


def _run_pre_pr(a) -> int:
    import subprocess

    from .change_review import _atomic_text
    from .incremental_scheduler import run_pre_pr
    from .live_feedback import load_live_json
    from .migration import RepositoryHistoryError

    try:
        result = run_pre_pr(
            Path(a.root), load_live_json(Path(a.manifest)), execute=a.execute
        )
        if a.out:
            _atomic_text(Path(a.out), json.dumps(result, sort_keys=True) + "\n")
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        RepositoryHistoryError,
    ) as exc:
        result = {
            "state": "BLOCKED",
            "code": getattr(exc, "code", "PRE_PR_INPUT"),
            "message": str(exc),
            "authority": "none",
            "release_approval": False,
        }
    print(
        json.dumps(result, indent=2)
        if a.json
        else f"Pre-PR: {result['state']}; no merge authority."
    )
    return 0 if result["state"] == "PASS" else 2


def _run_scope_check(a) -> int:
    """Check a candidate diff against the trusted repository scope policy."""
    from .change_review import RepositoryScopeError, check_repository_scope

    try:
        review = check_repository_scope(
            Path(a.root),
            policy_path=a.policy,
            policy_ref=a.policy_ref,
            base=a.base,
            head=a.head,
            changed_paths=a.changed,
        )
    except RepositoryScopeError as exc:
        payload = {
            "schema": "factory.repository_scope_review.error.v1",
            "marker": "REPOSITORY_SCOPE_REJECTED",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(payload, indent=2, sort_keys=True)
            if a.json
            else f"repository scope check failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(review, indent=2, sort_keys=True))
    else:
        print(f"repository scope: {review['state']}")
        print(f"changed paths : {len(review['changed_paths'])}")
        print(f"blocked paths : {len(review['blocked_paths'])}")
        for item in review["blocked_paths"]:
            print(f"  {item['path']} (reserved: {item['matched_segment']})")
        print(f"next action   : {review['next_action']['action']}")
    return 2 if review["state"] == "blocked" else 0


def _proof_ops_payload(a):
    """Execute the selected continuous-proof operation."""
    from .continuous_proof import (
        assess_continuous_proof,
        continuous_proof_history,
        verify_continuous_proof,
    )

    if a.proof_ops_cmd == "assess":
        return assess_continuous_proof(
            Path(a.root),
            a.workflow_id,
            Path(a.intent),
            a.changed,
            session_path=Path(a.session) if a.session else None,
            session_phase=a.session_phase,
            repair_scope_path=Path(a.repair_scope) if a.repair_scope else None,
            repair_patch_path=Path(a.repair_patch) if a.repair_patch else None,
            prior_receipt_path=Path(a.prior_receipt) if a.prior_receipt else None,
            out_dir=Path(a.out_dir) if a.out_dir else None,
        )
    if a.proof_ops_cmd == "verify":
        return verify_continuous_proof(Path(a.root), Path(a.receipt))
    return continuous_proof_history(Path(a.root))


def _print_proof_ops(a, payload) -> None:
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif a.proof_ops_cmd == "assess":
        print("factory continuous proof operations")
        print("=" * 44)
        print(f"route       : {payload['route']}")
        print(f"next action : {payload['next_action']['action']}")
        print(f"receipt     : {payload['artifacts']['json']}")
        print(
            "authority   : no execution, patch apply, approval, merge, publication, deployment, credential, connector, or network action"
        )
    elif a.proof_ops_cmd == "verify":
        print(f"{payload['marker']} {payload.get('path', '')}")
    else:
        print("factory continuous proof history (read-only)")
        print("=" * 44)
        print(f"verified records : {payload['verified_record_count']}")
        print(f"invalid or stale : {payload['invalid_or_stale_count']}")
        print(f"latest route     : {(payload['latest'] or {}).get('route', 'none')}")
        print(
            "claim boundary   : records are not unique users; no savings are inferred"
        )


def _run_proof_ops(a) -> int:
    """Handle one evidence-chain command family with lazy imports."""
    from .continuous_proof import ContinuousProofError

    try:
        payload = _proof_ops_payload(a)
    except (ContinuousProofError, OSError) as exc:
        error = {
            "schema": "factory.continuous-proof.error.v1",
            "marker": "CONTINUOUS_PROOF_REFUSED",
            "code": getattr(exc, "code", "CONTINUOUS_PROOF_INPUT_UNAVAILABLE"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"proof-ops {a.proof_ops_cmd} refused: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    _print_proof_ops(a, payload)
    if a.proof_ops_cmd == "verify" and not payload["ok"]:
        return 1
    return 0


def _quick_review_payload(a, root):
    from .proof_review_workflow import create_quick_review

    return create_quick_review(
        root,
        a.id,
        Path(a.contract),
        a.changed,
        session_path=Path(a.session) if a.session else None,
        trajectory_path=Path(a.trajectory) if a.trajectory else None,
        repair_scope_path=Path(a.repair_scope) if a.repair_scope else None,
        repair_patch_path=Path(a.repair_patch) if a.repair_patch else None,
        prior_receipt_path=Path(a.prior_receipt) if a.prior_receipt else None,
        session_phase=a.session_phase,
        intake_parameters_path=Path(a.intake_parameters)
        if a.intake_parameters
        else None,
        require_intake=a.require_intake,
    )


def _proof_review_payload(a, root):
    from .proof_review_workflow import (
        create_intent_contract,
        create_proof_card,
        install_hook_pack,
        promote_regression,
        prove_trajectory,
        team_proof_inbox,
        verify_proof_card,
        verify_quick_review,
        verify_trajectory,
    )

    if a.proof_review_cmd == "contract":
        return create_intent_contract(root, a.id, Path(a.draft), a.confirmed_by)
    if a.proof_review_cmd == "quick":
        return _quick_review_payload(a, root)
    if a.proof_review_cmd == "verify":
        return verify_quick_review(root, Path(a.review))
    if a.proof_review_cmd == "hooks":
        return install_hook_pack(root)
    if a.proof_review_cmd == "trajectory":
        return prove_trajectory(root, Path(a.trace), Path(a.policy), a.id)
    if a.proof_review_cmd == "trajectory-verify":
        return verify_trajectory(root, Path(a.trajectory))
    if a.proof_review_cmd == "learn":
        return promote_regression(root, Path(a.review), a.id, a.confirmed_by, a.title)
    if a.proof_review_cmd == "inbox":
        return team_proof_inbox(root)
    if a.proof_review_cmd == "card":
        return create_proof_card(root, Path(a.review), a.id)
    return verify_proof_card(Path(a.card))


def _run_proof_review(a) -> int:
    """Handle one evidence-chain command family with lazy imports."""
    from .proof_review_workflow import ProofReviewError

    root = Path(getattr(a, "root", "."))
    try:
        payload = _proof_review_payload(a, root)
    except (ProofReviewError, OSError) as exc:
        error = {
            "schema": "factory.proof-review.error.v1",
            "marker": "PROOF_REVIEW_REFUSED",
            "code": getattr(exc, "code", "PROOF_REVIEW_INPUT_UNAVAILABLE"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"proof-review {a.proof_review_cmd} refused: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"{payload.get('marker', 'PROOF_REVIEW_OK')}")
        if payload.get("route"):
            print(f"route       : {payload['route']}")
        if payload.get("artifact"):
            print(f"artifact    : {payload['artifact']}")
        print(
            "authority   : human review remains required; no execution, approval, merge, publication, deployment, credential, connector, or network action"
        )
    if a.proof_review_cmd in {
        "verify",
        "trajectory-verify",
        "card-verify",
    } and not payload.get("ok"):
        return 1
    return 0


def run(a) -> int:
    """Dispatch one evidence-chain command without performing external actions."""
    if a.cmd == "change":
        return _run_change(a)
    if a.cmd == "proof-ops":
        return _run_proof_ops(a)
    if a.cmd == "proof-review":
        return _run_proof_review(a)
    raise ValueError(f"unsupported evidence-chain command: {a.cmd}")


def add_artifacts_parser(sub) -> None:
    """Register proof export, passport, challenge, coverage, and policy commands."""
    s = sub.add_parser(
        "attest", help="export in-toto/SLSA-shaped proof statements for a trace"
    )
    s.add_argument("trace")
    s.add_argument("--out-dir", default="dist/attestations")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser(
        "passport", help="build a Factory Passport and Mermaid proof graph"
    )
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument("--trace", required=True)
    s.add_argument("--challenge", action="append", default=[], required=True)
    s.add_argument("--json", action="store_true")
    s = sub.add_parser(
        "verify-passport", help="verify passport, trace, and challenge hashes"
    )
    s.add_argument("passport")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser(
        "challenge", help="prove trace verification rejects integrity sabotage"
    )
    s.add_argument("feature")
    s.add_argument("--trace", required=True)
    s.add_argument("--root", default=".")
    s.add_argument("--out", default=None)
    s = sub.add_parser(
        "coverage", help="verify every requirement has a non-hollow test"
    )
    s.add_argument("--root", default=".")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("policy", help="write or show factory.policy.json")
    s.add_argument("--root", default=".")
    s.add_argument("--force", action="store_true")
    s.add_argument("--json", action="store_true")


def _run_attest(a) -> int:
    from .proof import export_attestations, load_trace

    outputs = export_attestations(load_trace(Path(a.trace)), out_dir=Path(a.out_dir))
    if a.json:
        print(json.dumps(outputs, indent=2))
    else:
        print("proof attestations written")
        for name, path in outputs.items():
            print(f"  {name}: {path}")
    return 0


def _run_passport(a) -> int:
    from .proof import build_passport

    try:
        passport = build_passport(
            Path(a.root),
            a.feature,
            Path(a.trace),
            [Path(path) for path in a.challenge],
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"passport failed: {exc}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(passport, indent=2))
    else:
        print(f"Factory Passport: {'VERIFIED' if passport['verified'] else 'BLOCKED'}")
        for name, path in passport["paths"].items():
            print(f"  {name:<8}: {path}")
    return 0 if passport["verified"] else 1


def _run_verify_passport(a) -> int:
    from .proof import verify_passport

    result = verify_passport(Path(a.passport))
    print(
        json.dumps(result, indent=2) if a.json else f"passport valid: {result['valid']}"
    )
    return 0 if result["valid"] else 1


def _run_challenge(a) -> int:
    from .proof import challenge_trace

    payload = challenge_trace(Path(a.trace), root=Path(a.root))
    out = (
        Path(a.out)
        if a.out
        else Path(a.root) / ".factory" / "challenges" / f"{a.feature}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(payload | {"receipt_path": str(out)}, indent=2))
    return 0 if payload["passed"] else 1


def _run_coverage(a) -> int:
    from .attribution import requirement_coverage

    result = requirement_coverage(Path(a.root))
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print("factory requirement coverage")
        print("=" * 44)
        print(f"covered   : {len(result['covered'])}")
        print(f"uncovered : {len(result['uncovered'])}")
        for req_id in result["uncovered"]:
            print(f"  - {req_id}")
    return 0 if result["ok"] else 1


def _run_policy(a) -> int:
    from .proof import write_policy

    path = write_policy(Path(a.root), force=a.force)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if a.json:
        print(json.dumps({"path": str(path), "policy": payload}, indent=2))
    else:
        print(f"factory policy: {path}")
        print(f"risk default      : {payload['risk']['default']}")
        print(f"hollow tests      : {payload['quality']['require_hollow_tests']}")
        print(f"hollow validators : {payload['quality']['require_hollow_validators']}")
    return 0


_COMMAND_RUNNERS = {
    "attest": _run_attest,
    "passport": _run_passport,
    "verify-passport": _run_verify_passport,
    "challenge": _run_challenge,
    "coverage": _run_coverage,
    "policy": _run_policy,
}


def _input_error(
    a, command: str, exc: Exception, schema="factory.proof-error.v1"
) -> int:
    """Report an unreadable or malformed input file as a coded error."""
    code = getattr(exc, "code", "E_INPUT")
    if getattr(a, "json", False):
        error = {"schema": schema, "code": code, "message": str(exc)}
        print(json.dumps(error, indent=2), file=sys.stderr)
    else:
        print(f"{command} failed: {code}: {exc}", file=sys.stderr)
    return 2


def run_artifacts(a) -> int:
    """Dispatch local proof artifacts without network, merge, or deployment authority."""
    handler = _COMMAND_RUNNERS.get(a.cmd)
    if handler is None:
        raise ValueError(f"unsupported artifact command: {a.cmd}")
    try:
        return handler(a)
    except (OSError, ValueError) as exc:  # includes JSON and Unicode decode errors
        return _input_error(a, a.cmd, exc)


def add_pr_parser(sub) -> None:
    """Register reviewer packet and bounded PR optimization commands."""
    s = sub.add_parser("pr-pack", help="write a reviewer-ready PR evidence packet")
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument(
        "--trace", help="trace path; defaults to .factory/traces/<feature>.trace.json"
    )
    s.add_argument("--out", help="markdown output path")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser(
        "optimize-pr", help="plan bounded PR hardening from the current diff"
    )
    s.add_argument("--root", default=".")
    s.add_argument("--base", default="main")
    s.add_argument("--changed", action="append", default=[])
    s.add_argument("--feature")
    s.add_argument("--json", action="store_true")


def run_pr(a) -> int:
    """Dispatch PR evidence planning without merging, publishing, or deployment."""
    from .proof import optimize_pr, pr_pack

    if a.cmd == "pr-pack":
        try:
            packet = pr_pack(
                Path(a.root),
                a.feature,
                trace_path=Path(a.trace) if a.trace else None,
                out=Path(a.out) if a.out else None,
            )
        except FileNotFoundError as exc:
            print(f"pr-pack failed: {exc}", file=sys.stderr)
            return 1
        print(
            json.dumps(packet, indent=2)
            if a.json
            else f"PR evidence packet written: {packet['packet_path']}"
        )
        return 0 if packet["evidence"]["verified"] else 1
    plan = optimize_pr(Path(a.root), base=a.base, changed=a.changed, feature=a.feature)
    if a.json:
        print(json.dumps(plan, indent=2))
    else:
        print("factory PR optimization plan")
        print("=" * 44)
        print(f"base: {plan['base']}")
        print(f"changed paths: {len(plan['changed_paths'])}")
        for stage in plan["recommended_stages"]:
            print(f"  - {stage}")
        print("loop: max 5 iterations; no merge/publish/deploy without approval")
    return 0


VERIFIER_COMMAND_GROUP = "verifier"
VERIFIER_OWNER = "verification-plane-maintainers"


def add_verifier_parser(sub: Any) -> None:
    """Register verifier commands without importing the verifier engine."""
    verifier = sub.add_parser(
        "verifier",
        help="bind independent verifier evidence without execution, merge, or publish authority",
    )
    verifier_sub = verifier.add_subparsers(dest="verifier_cmd", required=True)
    verifier_session = verifier_sub.add_parser(
        "session", help="create a hash-bound verifier session contract"
    )
    verifier_session.add_argument("mission", help="factory.mission.v1 mission receipt")
    verifier_session.add_argument(
        "candidate_root", help="candidate tree the worker may change"
    )
    verifier_session.add_argument(
        "--bundle",
        action="append",
        required=True,
        help="immutable verifier bundle file; repeatable",
    )
    verifier_session.add_argument(
        "--owner", required=True, help="human owner responsible for review"
    )
    verifier_session.add_argument("--root", default=".")
    verifier_session.add_argument("--max-attempts", type=int, default=5)
    verifier_session.add_argument("--max-wall-seconds", type=int, default=3600)
    verifier_session.add_argument("--max-tokens", type=int, default=100000)
    verifier_session.add_argument("--max-cost-usd", type=float, default=25.0)
    verifier_session.add_argument("--force", action="store_true")
    verifier_session.add_argument("--json", action="store_true")
    verifier_verify = verifier_sub.add_parser(
        "verify",
        help="validate one independent verifier result against its bound session",
    )
    verifier_verify.add_argument("session", help="verifier session receipt")
    verifier_verify.add_argument(
        "worker_result", help="factory.verifier-worker-result.v1 receipt"
    )
    verifier_verify.add_argument(
        "verifier_result", help="factory.verifier-result.v1 receipt"
    )
    verifier_verify.add_argument("--root", default=".")
    verifier_verify.add_argument("--json", action="store_true")
    verifier_progress = verifier_sub.add_parser(
        "progress",
        help="halt repeated deterministic failures without using an LLM judgment",
    )
    verifier_progress.add_argument(
        "attempts", help="JSON array of worker attempt observations"
    )
    verifier_progress.add_argument("--json", action="store_true")


def run_verifier(args: Any) -> int:
    """Execute one verifier-plane command and emit its receipt."""
    from .verifier_plane import (
        VerifierPlaneError,
        create_verifier_session,
        evaluate_progress,
        verify_verifier_result,
    )

    try:
        if args.verifier_cmd == "session":
            result = create_verifier_session(
                Path(args.root),
                Path(args.mission),
                Path(args.candidate_root),
                [Path(item) for item in args.bundle],
                args.owner,
                max_attempts=args.max_attempts,
                max_wall_seconds=args.max_wall_seconds,
                max_tokens=args.max_tokens,
                max_cost_usd=args.max_cost_usd,
                force=args.force,
            )
        elif args.verifier_cmd == "verify":
            result = verify_verifier_result(
                Path(args.session),
                Path(args.worker_result),
                Path(args.verifier_result),
                Path(args.root),
            )
        else:
            attempts = json.loads(Path(args.attempts).read_text(encoding="utf-8"))
            result = evaluate_progress(attempts)
    except VerifierPlaneError as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.workflow_error.v1",
                    "status": "failed",
                    "code": exc.code,
                    "message": exc.message,
                    "marker": getattr(exc, "marker", "WORKFLOW_REJECTED"),
                },
                indent=2,
            )
        )
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.workflow_error.v1",
                    "status": "failed",
                    "code": "E_INPUT",
                    "message": str(exc),
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.verifier_cmd == "verify":
        return 0 if result.get("valid", result.get("verdict") == "VERIFIED") else 1
    return 0
