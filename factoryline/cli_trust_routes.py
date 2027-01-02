"""CLI routes for receipts, trust policy, compliance, privacy, CI and loop."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from functools import partial
from io import StringIO
from subprocess import SubprocessError
from time import monotonic
from importlib import import_module
from pathlib import Path, PureWindowsPath
from typing import Any

_UNHANDLED = object()


def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def add_receipt_parsers(sub: Any) -> None:
    """Register `override`, `receipt`, and `verify-receipts`."""
    s = sub.add_parser(
        "override",
        help="record an owned, expiring exception without hiding a failed gate",
    )
    s.add_argument("issue")
    s.add_argument("--root", default=".")
    s.add_argument("--reason", required=True)
    s.add_argument("--approved-by", required=True)
    s.add_argument("--expires", default=None)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "receipt", help="sign or verify factory receipts with Sigstore identity"
    )
    receipt_sub = s.add_subparsers(required=True, dest="receipt_cmd")
    receipt_sign = receipt_sub.add_parser(
        "sign", help="keylessly sign a receipt with Sigstore"
    )
    receipt_sign.add_argument("path")
    receipt_sign.add_argument("--overwrite", action="store_true")
    receipt_sign.add_argument("--timeout", type=int, default=300)
    receipt_verify = receipt_sub.add_parser(
        "verify", help="verify receipt bytes and expected OIDC identity"
    )
    receipt_verify.add_argument("path")
    receipt_verify.add_argument("--cert-identity", required=True)
    receipt_verify.add_argument("--cert-oidc-issuer", required=True)
    receipt_verify.add_argument("--timeout", type=int, default=300)
    receipt_status = receipt_sub.add_parser(
        "status",
        help="report signature presence or UNSIGNED without claiming verification",
    )
    receipt_status.add_argument("path")
    receipt_status.add_argument(
        "--compare",
        metavar="PATH",
        help="compare scope and provenance offline without verifying signatures",
    )

    s = sub.add_parser(
        "verify-receipts", help="challenge the offline Receipt v2 verification chain"
    )
    s.add_argument("--root", default=".")
    s.add_argument("--out")
    s.add_argument("--json", action="store_true")


def add_policy_parsers(sub: Any) -> None:
    """Register `verify-policy`, `compliance`, `privacy`, `loop`, and `ci`."""
    s = sub.add_parser(
        "verify-policy",
        help="prove a policy evaluator catches every delete/invert mutation",
    )
    s.add_argument("--root", default=".")
    s.add_argument("--policy", default="factory.policy.json")
    s.add_argument(
        "--challenge",
        required=True,
        help="JSON manifest with argv command containing {policy}",
    )
    s.add_argument(
        "--out", help="receipt output; defaults under .factory/policy-challenges"
    )

    s = sub.add_parser(
        "compliance", help="export versioned non-certifying compliance evidence"
    )
    compliance_sub = s.add_subparsers(required=True, dest="compliance_cmd")
    compliance_sub.add_parser("packs", help="list available control packs")
    compliance_export = compliance_sub.add_parser(
        "export", help="write an OSCAL-shaped assessment"
    )
    compliance_export.add_argument("pack")
    compliance_export.add_argument("evidence")
    compliance_export.add_argument("--tenant", required=True)
    compliance_export.add_argument("--out", required=True)
    compliance_export.add_argument(
        "--controls", help="reviewed customer control JSON array"
    )

    s = sub.add_parser(
        "privacy",
        help="create selective-disclosure proofs and report optional backend status",
    )
    privacy_sub = s.add_subparsers(required=True, dest="privacy_cmd")
    privacy_sub.add_parser("status", help="report BBS and zkVM backend availability")
    privacy_merkle = privacy_sub.add_parser(
        "merkle", help="write a one-leaf Merkle disclosure"
    )
    privacy_merkle.add_argument("leaves")
    privacy_merkle.add_argument("--disclose", required=True)
    privacy_merkle.add_argument("--out", required=True)

    _lazy("cli_runtime_proof", "add_loop_parser")(sub)

    s = sub.add_parser("ci", help="write an opt-in GitHub PR-comment workflow")
    ci_sub = s.add_subparsers(required=True, dest="ci_cmd")
    ci_init = ci_sub.add_parser("init", help="write the opt-in PR-comment workflow")
    ci_init.add_argument(
        "--feature", required=True, help="feature whose proof evidence it verifies"
    )
    ci_init.add_argument("--out", default=".github/workflows/factory-proof.yml")


def _run_override(a) -> int:
    payload = _lazy("guardrails", "record_override")(
        Path(a.root),
        a.issue,
        reason=a.reason,
        approved_by=a.approved_by,
        expires=a.expires,
    )
    print(
        json.dumps(payload, indent=2)
        if a.json
        else f"override receipt written: {payload['path']}"
    )
    return 0


def _run_receipt(a) -> int:
    return _lazy("cli_authority", "run_receipt")(a)


def _run_verify_receipts(a) -> int:
    error_type = _lazy("enterprise_receipts", "EnterpriseReceiptError")
    schema = _lazy("signed_receipts", "MUTATION_GATE_SCHEMA")
    try:
        result = _lazy("signed_receipts", "verify_receipt_mutations")(
            Path(a.root), Path(a.out) if a.out else None
        )
    except (error_type, OSError) as exc:
        code = exc.code if isinstance(exc, error_type) else "E_INPUT"
        message = exc.message if isinstance(exc, error_type) else str(exc)
        print(
            json.dumps(
                {
                    "schema": schema,
                    "passed": False,
                    "error": {"code": code, "message": message},
                },
                indent=2,
            )
        )
        return 1
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{result['marker']}: {result['rejected']}/{result['attempted']} "
            f"receipt mutations rejected; receipt={result['path']}"
        )
    return 0 if result["passed"] else 1


def _run_verify_policy(a) -> int:
    root = Path(a.root)
    try:
        policy = json.loads((root / a.policy).read_text(encoding="utf-8"))
        challenge = json.loads(Path(a.challenge).read_text(encoding="utf-8"))
        result = _lazy("assurance", "verify_policy_command")(
            policy,
            challenge.get("command"),
            root=root,
            cwd=str(challenge.get("cwd", ".")),
            timeout=int(challenge.get("timeout", 60)),
        )
        out = (
            Path(a.out)
            if a.out
            else root / ".factory" / "policy-challenges" / "verify-policy.json"
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    except (
        _lazy("assurance", "AssuranceError"),
        OSError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        error = {
            "code": getattr(exc, "code", "E_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.policy.verify.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps(result | {"receipt_path": str(out)}, indent=2, sort_keys=True))
    return 0 if result["status"] == "VERIFIED" else 1


def _run_compliance(a) -> int:
    try:
        if a.compliance_cmd == "packs":
            print(
                json.dumps(
                    {
                        "schema": "factory.compliance.packs.v1",
                        "packs": sorted(_lazy("privacy", "CONTROL_PACKS")),
                    },
                    indent=2,
                )
            )
            return 0
        evidence = json.loads(Path(a.evidence).read_text(encoding="utf-8"))
        controls = (
            json.loads(Path(a.controls).read_text(encoding="utf-8"))
            if a.controls
            else None
        )
        result = _lazy("privacy", "build_oscal_assessment")(
            a.pack, tenant_id=a.tenant, evidence=evidence, custom_controls=controls
        )
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.compliance.result.v1",
                    "verdict": "ERROR",
                    "error": {"code": "E_INPUT", "message": str(exc)},
                },
                indent=2,
            )
        )
        return 1
    except Exception as exc:
        error = {
            "code": getattr(exc, "code", "E_COMPLIANCE"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.compliance.result.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(
        json.dumps(
            {
                "schema": "factory.compliance.result.v1",
                "verdict": "WRITTEN",
                "path": str(Path(a.out).resolve()),
            },
            indent=2,
        )
    )
    return 0


def _run_privacy(a) -> int:
    try:
        if a.privacy_cmd == "status":
            print(
                json.dumps(
                    {
                        "schema": "factory.privacy.status.v1",
                        "bbs": _lazy("privacy", "bbs_status")(),
                        "zkvm": _lazy("privacy", "zkvm_pilot_status")(),
                    },
                    indent=2,
                )
            )
            return 0
        leaves = json.loads(Path(a.leaves).read_text(encoding="utf-8"))
        result = _lazy("privacy", "merkle_disclosure")(leaves, a.disclose)
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.privacy.result.v1",
                    "verdict": "ERROR",
                    "error": {"code": "E_INPUT", "message": str(exc)},
                },
                indent=2,
            )
        )
        return 1
    except Exception as exc:
        error = {
            "code": getattr(exc, "code", "E_PRIVACY"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.privacy.result.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(
        json.dumps(
            {
                "schema": "factory.privacy.result.v1",
                "verdict": "WRITTEN",
                "path": str(Path(a.out).resolve()),
            },
            indent=2,
        )
    )
    return 0


def _run_ci(a) -> int:
    path = Path(a.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_lazy("guardrails", "ci_template")(a.feature), encoding="utf-8")
    print(f"GitHub PR-comment workflow written: {path}")
    return 0


def _loop_action(a) -> tuple[dict, int]:
    if a.loop_cmd == "init":
        return (
            _lazy("loop_passport", "init_loop")(
                Path(a.root), a.loop_id, a.owner, force=a.force
            ),
            0,
        )
    if a.loop_cmd == "validate":
        result = _lazy("loop_passport", "validate_manifest")(Path(a.manifest))
        return result, 0 if result["valid"] else 1
    if a.loop_cmd == "passport":
        result = _lazy("loop_passport", "build_loop_passport")(
            Path(a.root), Path(a.manifest)
        )
        return result, 0 if result["verdict"] == "VERIFIED" else 1
    if a.loop_cmd == "verify":
        result = _lazy("loop_passport", "verify_loop_passport")(Path(a.passport))
        return result, 0 if result["valid"] else 1
    result = _lazy("loop_passport", "evaluate_budget")(
        Path(a.root), Path(a.manifest), Path(a.usage)
    )
    return result, 0 if result["ok"] else 1


def _run_loop(a) -> int:
    if a.loop_cmd == "runtime":
        return _lazy("cli_runtime_proof", "run_loop_runtime")(a)
    try:
        result, code = _loop_action(a)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result = {
            "schema": "factory.loop.result.v1",
            "verdict": "ERROR",
            "error": {"code": "E_INPUT", "message": str(exc)},
        }
        code = 1
    if a.json:
        print(json.dumps(result, indent=2))
    elif code == 0:
        print(f"Loop Passport: {result.get('verdict', 'WRITTEN')}")
        for name, path in result.get("paths", {}).items():
            print(f"  {name:<8}: {path}")
    else:
        print(json.dumps(result, indent=2), file=sys.stderr)
    return code


_ROUTES = {
    "override": _run_override,
    "receipt": _run_receipt,
    "verify-receipts": _run_verify_receipts,
    "verify-policy": _run_verify_policy,
    "compliance": _run_compliance,
    "privacy": _run_privacy,
    "ci": _run_ci,
    "loop": _run_loop,
}


def run(a: Any, p: Any = None):
    """Dispatch receipt, policy, compliance, privacy, CI, and loop commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a) if handler is not None else _UNHANDLED


_LEDGER = ".factory/rule_precision_ledger.json"


def _ledger(path):
    if not path.exists():
        return {"rules": {}, "branches": {}}
    if path.stat().st_size > 4_000_000 or not path.is_file():
        raise ValueError("Invalid ledger")
    data = json.loads(path.read_bytes())
    if type(data) is not dict or not all(
        isinstance(data.get(k), dict) for k in ("rules", "branches")
    ):
        raise ValueError("Invalid ledger schema")
    return data


def _counts(row):
    seen, fixed, ignored = (row[k] for k in ("seen", "fixed", "ignored"))
    if any(type(n) is not int or n < 0 for n in (seen, fixed, ignored)):
        raise ValueError("Invalid rule counters")
    if fixed + ignored > seen:
        raise ValueError("Duplicate attribution")
    return dict(
        seen=seen,
        fixed=fixed,
        ignored=ignored,
        action_rate=fixed / seen if seen else 0.0,
    )


def _rule_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[\w.:/-]{1,100}", name):
        raise ValueError("Invalid rule identifier")
    return name


def precision_report(root):
    data = _ledger(_tier_path(Path(root).resolve(), _LEDGER))
    rules = {_rule_name(k): _counts(v) for k, v in data["rules"].items()}
    totals = {
        k: sum(r[k] for r in rules.values()) for k in ("seen", "fixed", "ignored")
    }
    return {"aggregate": _counts(totals), "rules": rules}


def _observation(row):
    rule = _rule_name(row.get("rule_id") or row.get("code"))
    path, line = row.get("path") or row.get("file"), row.get("line")
    end = row.get("end_line") or line
    if not isinstance(path, str) or type(line) is not int or type(end) is not int:
        raise ValueError("Invalid finding coordinates")
    if not 0 < line <= end:
        raise ValueError("Invalid finding span")
    return rule, path, line, end


def _attribute(data, branch, commit, rows, ranges, suppressed):
    rule_action = _lazy("runtime_audit_stateful", "rule_action")

    rules = data["rules"]
    prior = data["branches"].get(branch, {})
    advanced = prior.get("commit") != commit
    old = {tuple(x) for x in prior.get("open", [])}
    pending = set()
    settled = set()
    for row in sorted(old):
        outcome = rule_action(row, rows, ranges, advanced, suppressed)
        if outcome and row[:2] not in settled:
            settled.add(row[:2])
            rules[row[0]][outcome] += 1
        elif not outcome and row not in rows:
            pending.add(row)
    # A moved line is still one observation for this rule, path and commit.
    seen = set() if advanced else {tuple(k) for k in prior.get("seen", [])}
    fresh = {row[:2] for row in rows}
    pending = {row for row in pending if row[:2] not in fresh}
    for rule, _ in sorted(fresh - seen):
        count = rules.setdefault(rule, dict(seen=0, fixed=0, ignored=0))
        count["seen"] += 1
    data["branches"][branch] = dict(
        commit=commit, open=sorted(rows | pending), seen=sorted(seen | fresh)
    )
    data["rules"] = {k: _counts(v) for k, v in rules.items()}


def update_ledger(
    root, branch, commit, findings, ranges, *, complete=True, suppressed=()
):
    """Serialize branch updates and retain only rule IDs and location metadata."""
    write_atomic_json = _lazy("contract", "write_atomic_json")
    _issue_file_lock = _lazy("integrations", "_issue_file_lock")

    root = Path(root).resolve()
    path = _tier_path(root, _LEDGER)
    path.parent.mkdir(exist_ok=True)
    lock = _tier_path(root, _LEDGER + ".lock")
    if lock.exists() and (not lock.is_file() or lock.stat().st_nlink != 1):
        raise ValueError("Unsafe ledger lock")
    with _issue_file_lock(lock, "Ledger busy"):
        data = _ledger(path)
        if complete:
            rows = {_observation(row) for row in findings}
            _attribute(data, branch, commit, rows, ranges, suppressed)
            write_atomic_json(path, data, durable=True)
        return data["rules"]


def _collapsible(row, rules):
    severity = str(row.get("severity", "")).upper()
    category = str(row.get("category", "")).upper()
    if "ADVISORY" not in {severity, category}:
        return False
    if severity in {"HIGH", "MEDIUM", "CRITICAL", "BLOCK", "ERROR"} or row.get(
        "blocking"
    ):
        return False
    key = row.get("rule_id") or row.get("code")
    label = "".join(
        ch for ch in f"{key}{category}{row.get('lane', '')}".upper() if ch.isalnum()
    )
    locked = (
        "SECUR CREDENTIAL SECRET FIRSTPROOF MUTATION RECEIPT ARCHITECT BOUNDARY "
        "LAYER INTEGRITY AUTH TOKEN PASSWORD POLICY"
    ).split()
    if category not in {"", "ADVISORY", "STYLE", "DOCUMENTATION", "LINT"}:
        return False
    if row.get("lane", "") not in ("", "style", "lint", "documentation"):
        return False
    if any(word in label for word in locked):
        return False
    counts = rules.get(key, {})
    return counts.get("seen", 0) >= 10 and _counts(counts)["action_rate"] < 0.2


def advisory_display(findings, counters):
    visible = [r for r in findings if not _collapsible(r, counters)]
    hidden = len(findings) - len(visible)
    return (
        visible,
        f"{hidden} advisory notices suppressed by local ledger" if hidden else "",
    )


_TIER_ORDER = ("lite", "base", "apex")


def _tier_path(root, name):
    if (
        not name
        or PureWindowsPath(name).drive
        or "\\" in name
        or ":" in name
        or PureWindowsPath(name).is_reserved()
        or any(part in ("", ".", "..") for part in name.split("/"))
    ):
        raise ValueError("Invalid tier path")
    path = root / name
    if path.resolve() != path or any(
        part.is_symlink() for part in (path, *path.parents) if part.is_relative_to(root)
    ):
        raise ValueError("Linked tier paths are forbidden")
    return path


_EXPAND = ("ignore_paths", "exclude", "skip_paths", "disabled_rules", "suppress_rules")
_LISTS = (*_EXPAND, "required_lanes")
_AUTO = {"enabled": False, "max_files": 0, "max_caller_impact": 0, "exclude_paths": []}
_DEFAULT = {
    "tier": "base",
    "strict_ai_provenance": False,
    "auto_approve": _AUTO,
    **dict.fromkeys(_LISTS, []),
}


def _unique(fields):
    if len(fields) != len(dict(fields)):
        raise ValueError("Duplicate policy field")
    return dict(fields)


def _strings(values):
    return type(values) is list and all(type(s) is str and s.strip() for s in values)


def _parse_policy(raw):
    if len(raw) > 4096:
        raise ValueError("Tier policy exceeds 4096 bytes")
    data = json.loads(raw, object_pairs_hook=_unique)
    if type(data) is not dict or data.pop("schema_version", "1") != "1":
        raise ValueError("Invalid policy version")
    if not data or data.keys() - _DEFAULT.keys():
        raise ValueError("Invalid policy fields")
    rule = _DEFAULT | data
    if rule["tier"] == "auto":
        rule["tier"] = "base"
    if rule["tier"] not in _TIER_ORDER or not all(_strings(rule[k]) for k in _LISTS):
        raise ValueError("Invalid tier or policy list")
    auto = rule["auto_approve"]
    if type(auto) is not dict or auto.keys() - _AUTO.keys():
        raise ValueError("Invalid auto-approval fields")
    rule["auto_approve"] = _AUTO | auto
    _validate_limits(rule)
    return rule


def _validate_limits(rule):
    auto = rule["auto_approve"]
    if (
        type(rule["strict_ai_provenance"]) is not bool
        or type(auto["enabled"]) is not bool
    ):
        raise ValueError("Expected policy boolean")
    for key in ("max_files", "max_caller_impact"):
        if type(auto[key]) is not int or auto[key] < 0:
            raise ValueError("Expected non-negative limit")
    if not _strings(auto["exclude_paths"]):
        raise ValueError("Invalid approval exclusions")


def _strict_union(base, head):
    result = {k: sorted(set(base[k]) & set(head[k])) for k in _EXPAND}
    result["required_lanes"] = sorted(
        set(base["required_lanes"]) | set(head["required_lanes"])
    )
    result["tier"] = max(base["tier"], head["tier"], key=_TIER_ORDER.index)
    result["strict_ai_provenance"] = (
        base["strict_ai_provenance"] or head["strict_ai_provenance"]
    )
    a, b = base["auto_approve"], head["auto_approve"]
    result["auto_approve"] = {
        **{k: min(a[k], b[k]) for k in ("enabled", "max_files", "max_caller_impact")},
        "exclude_paths": sorted(set(a["exclude_paths"]) | set(b["exclude_paths"])),
    }
    return result


def _weakening(original, proposed, merged):
    if proposed["tier"] != merged["tier"]:
        yield "tier_downgrade"
    if any(set(proposed[k]) - set(original[k]) for k in _EXPAND[:3]):
        yield "ignore_expanded"
    if (
        any(set(proposed[k]) - set(original[k]) for k in _EXPAND[3:])
        or set(original["required_lanes"]) - set(proposed["required_lanes"])
        or original["strict_ai_provenance"] > proposed["strict_ai_provenance"]
    ):
        yield "rule_disabled"
    a, b = proposed["auto_approve"], merged["auto_approve"]
    if any(a[k] > b[k] for k in ("enabled", "max_files", "max_caller_impact")) or (
        set(b["exclude_paths"]) - set(a["exclude_paths"])
    ):
        yield "auto_approve_loosened"


def _merge_base(git, ref):
    supplied = ref or os.getenv("GITHUB_BASE_REF", "")
    if supplied and not re.fullmatch(r"[a-zA-Z0-9_][\w./-]{0,254}", supplied):
        raise ValueError("Invalid policy base reference")
    refs = (
        [ref]
        if ref
        else list(
            dict.fromkeys(
                [f"origin/{supplied}", supplied, "origin/main", "main"]
                if supplied
                else ["origin/main", "main"]
            )
        )
    )
    head = git("rev-parse", "--verify", "--quiet", "HEAD").decode().strip()
    for candidate in refs:
        try:
            base = git("merge-base", candidate, head).decode().strip()
        except ValueError as exc:
            if getattr(exc.__cause__, "returncode", None) not in (1, 128):
                raise
            continue
        return candidate, base, head
    return supplied, "", head


def _policy_index(git, revision):
    args = ("ls-tree", "-rz", revision) if revision else ("ls-files", "--stage", "-z")
    rows = {}
    for line in git(*args).split(b"\0"):
        meta, _, name = line.partition(b"\t")
        if not (b"/" + name.lower()).endswith(b"/.factory/tiers.json"):
            continue
        key = name.decode().casefold()
        mode, second, third = meta.split()
        if key in rows or (not revision and third != b"0"):
            raise ValueError("Ambiguous policy paths")
        rows[key] = (mode, third if revision else second)
    return rows


def _policy_blob(git, entry):
    mode, oid = entry
    if mode not in (b"100644", b"100755"):
        raise ValueError("Linked policy")
    if int(git("cat-file", "-s", oid.decode())) > 4096:
        raise ValueError("Policy size")
    return _parse_policy(git("cat-file", "blob", oid.decode()))


def _inherited(policies, name):
    for parent in Path(name).parent.parent.parents:
        key = (parent / ".factory/tiers.json").as_posix().casefold()
        if key in policies:
            return policies[key]
    return _DEFAULT


def _compare_pins(root, git, name, old, new, base_rules):
    before = base_rules.get(name, _inherited(base_rules, name))
    if not new:
        return before, ["policy_deleted"]
    try:
        _tier_path(root, name)
    except (OSError, ValueError, RuntimeError):
        return before, ["POLICY_SYMLINK_REJECTED"]
    if new[0] == b"120000":
        return before, ["POLICY_SYMLINK_REJECTED"]
    try:
        after = _policy_blob(git, new) if new != old else before
    except (ValueError, RecursionError):
        return before, ["POLICY_PARSE_ERROR"]
    if not old and before is _DEFAULT:
        before = dict(before, tier="lite")
    if old == new:
        return after, []
    merged = _strict_union(before, after)
    return merged, list(_weakening(before, after, merged))


def pin_policies(root, base_ref=None, strict=False, approved_sha=None):
    """Read policy objects by immutable ID. A branch declaration grants no authority."""
    root = Path(root).resolve()
    git = _git_reader(root)
    try:
        ref, base, head = _merge_base(git, base_ref)
    except ValueError as exc:
        if getattr(exc.__cause__, "returncode", None) != 1:
            raise
        ref, base, head = base_ref, "", ""
    if strict and base_ref and not base:
        raise ValueError("no_base_ref")
    current = _policy_index(git, "")
    prior = _policy_index(git, base) if base else {}
    rules = {name: _policy_blob(git, row) for name, row in prior.items()}
    effective, findings = {}, []
    for name in sorted(current.keys() | prior.keys()):
        row, issues = _compare_pins(
            root, git, name, prior.get(name), current.get(name), rules
        )
        effective[name] = row
        for kind in issues:
            findings.append(
                dict(
                    rule_id=kind
                    if kind.startswith("POLICY_")
                    else "POLICY_SELF_WEAKENING",
                    severity="HIGH",
                    category="policy_integrity",
                    file=name,
                    detail=f"{name} {kind} against {base[:8] or 'no base'}",
                    base_ref=ref,
                    merge_base_sha=base,
                    weakening_kind=kind,
                )
            )
    return dict(
        policy_pin_status="pinned" if base else "no_base_ref",
        merge_base_sha=base,
        head_sha=head,
        findings=findings,
        approval_current=bool(head and head == approved_sha and not findings),
        effective=effective,
    )


def _tier_policy(root, name, read_policy):
    if read_policy is not None:
        raw = read_policy(name)
        return _parse_policy(raw)["tier"] if raw is not None else None
    path = _tier_path(root, name)
    try:
        if path.exists() and not path.is_file():
            raise ValueError("Tier policy must be a regular file")
        with path.open("rb") as stream:
            return _parse_policy(stream.read(4097))["tier"]
    except FileNotFoundError:
        return None


def _tier_for_path(root, name, read_policy, cache):
    directory = _tier_path(root, name).parent
    while True:
        policy = (directory / ".factory/tiers.json").relative_to(root).as_posix()
        if policy not in cache:
            cache[policy] = _tier_policy(root, policy, read_policy)
        if cache[policy] is not None:
            return cache[policy]
        if directory == root:
            return "base"
        directory = directory.parent


def _apex_path(name):
    path = name.casefold()
    return (
        bool({"auth", "crypto", "billing", "payments"} & set(path.split("/")[:-1]))
        or path.startswith(".github/workflows/")
        or path == "factoryline/enterprise_receipts.py"
    )


def resolve_tier(root, paths, requested=None, strict=False, ref="", read_policy=None):
    """Use nearest trusted policies and enforce risk floors across the whole run."""

    if requested is not None and requested not in _TIER_ORDER:
        raise ValueError("Invalid requested tier")
    root = Path(root).resolve(strict=True)
    names = set(paths)
    cache = {}
    levels = [_tier_for_path(root, n, read_policy, cache) for n in sorted(names)]
    if (
        len(names) > 30
        or any(map(_apex_path, names))
        or re.match(
            r"^(?:refs/(?:heads|tags)/)?(?:origin/)?(?:release(?:[/._-]|$)|v?\d+\.)",
            ref,
            re.IGNORECASE,
        )
    ):
        tier = "apex"
    else:
        tier = max(levels, key=_TIER_ORDER.index, default="base")
    notice = ""
    if requested and _TIER_ORDER.index(requested) < _TIER_ORDER.index(tier):
        notice = f"Requested {requested} is below required {tier}. Using {tier}."
    elif requested:
        tier = requested
    return dict(tier=tier, notice=notice, blocked=bool(strict and notice))


def _caller_bindings(path, tree, targets):
    module = path[:-3].replace("/", ".")
    bindings = {name: (module, name) for file, name in targets if file == path}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            package = module.split(".")[: -node.level] if node.level else []
            origin = ".".join([*package, node.module or ""]).strip(".")
            for alias in node.names:
                bindings[alias.asname or alias.name] = (origin, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                bindings[name] = (alias.name if alias.asname else name, "")
    return bindings


def _call_target(node, bindings):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in bindings:
        return None
    module, name = bindings[node.id]
    if not parts:
        return module, name
    if name:
        module = ".".join(filter(None, (module, name)))
    return ".".join([module, *reversed(parts[1:])]), parts[0]


def caller_sites(files, targets):
    wanted = {(path[:-3].replace("/", "."), name) for path, name in targets}
    sites = []
    for path, source in files.items():
        tree = source if isinstance(source, ast.AST) else ast.parse(source)
        bindings = _caller_bindings(path, tree, targets)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and _call_target(node.func, bindings) in wanted
            ):
                sites.append((path, node.lineno))
    return tuple(sorted(sites))


def _impact_trees(git, index, paths, budget):
    repo = import_module(".repo_coordination", __package__)
    rows = [(path, index[path]) for path in sorted(paths)]
    root, deadline = git.args
    trees = {}
    if not rows:
        return trees
    with repo._blob_reader(root, deadline, "--batch-command") as proc:
        sizes = repo._blob_sizes(proc, rows, deadline, 1048576, budget[0])
        budget[0] -= sum(sizes[oid] for _, oid in rows)
        for oid, header in repo._blob_responses(proc, sizes, "contents", deadline):
            size = sizes[oid]
            if header != f"{oid} blob {size}\n".encode("ascii"):
                raise ValueError("Invalid caller blob")
            source = proc.stdout.read(size)
            if len(source) != size or proc.stdout.read(1) != b"\n":
                raise ValueError("Truncated caller blob")
            trees[oid] = ast.parse(source)
    return {path: trees[oid] for path, oid in rows}


def _impact_index(git):
    index = {}
    for line in git("ls-files", "--stage", "-z", "--", "*.py").split(b"\0"):
        if not line:
            continue
        meta, name = line.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0" or mode not in (b"100644", b"100755"):
            raise ValueError("Non-regular or unmerged Python path")
        index[name.decode()] = oid.decode("ascii")
    return index


def _importers(git, item):
    path, names = item
    stem = Path(path).stem
    if not stem.isidentifier() or not stem.isascii():
        raise ValueError("Unsupported module name")
    pattern = "(" + "|".join(sorted(names)) + ")"
    try:
        raw = git(
            "grep",
            "--cached",
            "-lz",
            "-w",
            "-E",
            "--all-match",
            "-e",
            stem,
            "-e",
            pattern,
            "--",
            "*.py",
        )
    except ValueError as exc:
        if getattr(exc.__cause__, "returncode", None) != 1:
            raise
        return set()
    return set(raw.decode().split("\0")) - {""}


def _changed_functions(tree, spans):
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = (node.decorator_list or [node])[0].lineno
            if any(a <= node.end_lineno and b >= start for a, b in spans):
                yield node.name


def staged_impact(git, paths, base=None):
    changed = {path for path in paths if path.endswith(".py")}
    if not changed or len(changed) > 32:
        return (), bool(changed)
    try:
        index, budget = _impact_index(git), [4194304]
        files = _impact_trees(git, index, changed, budget)
        groups = {}
        for path, tree in files.items():
            names = set(_changed_functions(tree, _changes(git, path, base=base)))
            if names:
                groups[path] = names
        targets = {(path, n) for path, names in groups.items() for n in names}
        if not targets or len(targets) > 256:
            return (), bool(targets)
        with ThreadPoolExecutor(4) as pool:
            matches = pool.map(partial(_importers, git), groups.items())
            candidates = set().union(*matches)
        if len(candidates | changed) > 64:
            return (), True
        files.update(_impact_trees(git, index, candidates - changed, budget))
        sites = caller_sites(files, targets)
        if index != _impact_index(git):
            return (), True
        return sites, False
    except (
        OSError,
        KeyError,
        ValueError,
        SyntaxError,
        RecursionError,
        SubprocessError,
    ):
        return (), True


def _git_reader(root, seconds=2):
    return partial(
        _lazy("repo_coordination", "_check_git"),
        root,
        monotonic() + seconds,
        offline=True,
    )


def _changes(git, path, *, old=False, base=None):
    raw = git(
        "diff",
        *([base, "HEAD"] if base else ["--cached"]),
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "-U0",
        "--",
        ":(literal)" + path,
    )
    side = 0 if old else 1
    spans = []
    for line in re.finditer(rb"^@@ -([\d,]+) \+([\d,]+) @@", raw, re.M):
        start, _, size = line[side + 1].partition(b",")
        if size != b"0":
            spans.append((int(start), int(start) + int(size or b"1") - 1))
    return spans


def _branch(git):
    branch = git("branch", "--show-current").decode().strip()
    return branch or git("rev-parse", "HEAD").decode().strip()


def _preflight(root, args, requested, base_ref):
    git = _git_reader(root)
    pin = pin_policies(root, base_ref, args.strict)
    branch = _branch(git)
    head = pin["head_sha"]
    tags = git("tag", "--points-at", head).decode().splitlines() if head else []
    ref = "release" if any(t.startswith(("v", "release")) for t in tags) else branch
    if args.since:
        args.since = (
            git("rev-parse", "--verify", "--end-of-options", args.since + "^{commit}")
            .decode()
            .strip()
        )
    revisions = [args.since, head] if args.since else ["--cached"]
    raw = git(
        "diff",
        "--no-renames",
        "--name-only",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
        *revisions,
        "--",
    )
    paths = set(raw.decode().split("\0")) - {""}
    lanes = set()

    def policy(path):
        row = pin["effective"].get(path.casefold())
        if row:
            lanes.update(row["required_lanes"])
            return json.dumps(row)
        return None

    selection = resolve_tier(root, paths, requested, args.strict, ref, policy)
    if selection["blocked"]:
        raise ValueError(selection["notice"])
    selection.update(
        policy_pin_status=pin["policy_pin_status"],
        merge_base_sha=pin["merge_base_sha"],
        findings=pin["findings"],
    )
    if selection["tier"] == "apex" or pin["findings"]:
        args.strict = True
    return branch, selection, paths, lanes, head


def _pin_result(report, selection, paths, lanes, head):
    actual = report.get("snapshot")
    issues = selection["findings"]
    failures = [f"{f['rule_id']} {f['detail']}" for f in issues]
    if actual and (set(actual["paths"]) != paths or (actual["head"] or "") != head):
        failures.append("Policy inputs changed during capture")
    verified = {r["lane"] for r in report["lanes"] if r["state"] == "PASS"}
    if missing := sorted(lanes - verified):
        failures.append("Required lanes lack proof: " + ", ".join(missing))
    if failures:
        report["verdict"] = "BLOCK"
        report["actions"][:0] = failures
        selection["blocked"] = True


def _assess(report, scan, tier, strict, impact):
    summarize_scan_coverage = _lazy("runtime_audit_stateful", "summarize_scan_coverage")

    callers, limited = impact
    semantic = scan.get("semantic_coverage", {})
    lanes = {k: "partial" for k in semantic.get("partial_lanes", ())}
    if limited:
        lanes["caller_impact"] = "limited"
    if not scan.get("complete") or scan.get("omitted"):
        lanes["inventory"] = "partial"
    if report["verdict"] == "INCOMPLETE":
        lanes["check"] = "partial"
    other = any(r["state"] == "BLOCK" for r in report["lanes"] if r is not scan)
    blocked = report["verdict"] == "BLOCK" and (
        not semantic
        or other
        or scan.get("pattern_blocks")
        or scan["static_findings"]
        or report.get("security_controls", {}).get("missing_required")
        or report.get("snapshot_changed")
        or report.get("timed_out_lane")
    )
    paths = report["snapshot"]["paths"]
    total = sum(p.endswith((".py", ".pyi")) for p in paths)
    return summarize_scan_coverage(
        language="Python" if total else "Other",
        files_audited=scan["audited"] if total else scan["pattern_files"],
        files_total=total or len(paths),
        lane_statuses=lanes,
        blocking_findings=bool(blocked),
        strict=strict,
        tier=tier,
        callers=callers,
    )


def _record(root, branch, snapshot, raw):
    rows = [
        *raw["static_security"]["findings"],
        *(raw.get("fast_checks") or {}).get("findings", []),
    ]
    prior = _ledger(_tier_path(root, _LEDGER))["branches"].get(branch, {})
    if not (rows or prior):
        return [], ""
    git = _git_reader(root)
    try:
        ignored = git("check-ignore", "-z", "--", _LEDGER, _LEDGER + ".lock")
        if ignored.count(b"\0") != 2:
            raise ValueError
    except ValueError:
        return rows, "Ledger inactive. Ignore .factory/rule_precision_ledger.json*."
    touched = set(snapshot["paths"])
    ranges = {
        p: _changes(git, p, old=True)
        for p in sorted(
            {item[1] for item in prior.get("open", []) if item[1] in touched}
        )
    }
    counters = update_ledger(root, branch, snapshot["head"], rows, ranges)
    return advisory_display(rows, counters)


def _evaluate(lap, args):
    if args.since or args.check_deps or args.worker_config:
        return lap._evaluate_check(args), None
    # Reuse the watcher's captured staged result without running a second scan.
    with ThreadPoolExecutor(1) as args._watch_pool:
        args._warm = {}
        report = lap._evaluate_check(args)
        return report, args._warm.get("scan")


def _present(lap, args, report, policy, summary, display, explicit):
    rows, note = display
    owner = {"BLOCKED": "agent", "VERIFIED_LOW_RISK": "none"}.get(
        summary.readiness_tier, "human"
    )
    header = dict(policy, **summary._asdict(), advisory_summary=note, owner=owner)
    if policy["notice"]:
        print(policy["notice"], file=sys.stderr)
    if not args.json:
        print(summary.readiness_tier, policy["tier"], owner)
        print(summary.files_line, summary.semantic_line, summary.blast_radius, sep="\n")
        for row in rows:
            if row.get("severity") == "ADVISORY":
                print(*_observation(row)[:3])
        if note:
            print(note)
    receipt = lap._seal_check(report)
    if args.json and explicit:
        with redirect_stdout(StringIO()):
            lap._emit_check(args, receipt)
        print(json.dumps({"triage": header, "receipt": receipt}, sort_keys=True))
    else:
        lap._emit_check(args, receipt)
    return summary.exit_code


def _policy_check(args, requested, base_ref):
    lap = import_module(".cli_first_lap", __package__)
    if any(
        (
            args.diff,
            args.lanes,
            args.install_hooks,
            args.watch,
            args.skip,
            args.autopilot,
        )
    ):
        if requested or base_ref:
            raise ValueError("Choose a tier or a separate workflow")
        return lap.run(args)
    if args.team:
        args.since, args.strict = "origin/main", True
    root = Path(args.root).resolve()
    try:
        branch, policy, paths, lanes, head = _preflight(root, args, requested, base_ref)
    except ValueError as exc:
        if not (requested or base_ref) and "not a Git repository" in str(exc):
            return lap.run(args)
        raise
    # Overlap bounded, read-only Git/AST work with the check. Revalidate
    # the Python index before using the result, including unchanged callers.
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(staged_impact, _git_reader(root, 12), paths, args.since)
        report, raw = _evaluate(lap, args)
        impact = pending.result()
    _pin_result(report, policy, paths, lanes, head)
    snapshot = report.get("snapshot", {})
    scan = next((r for r in report["lanes"] if r["lane"] == "scan"), None)
    if not snapshot.get("paths") or not scan:
        return lap._emit_check(args, lap._seal_check(report))
    summary = _assess(report, scan, policy["tier"], args.strict, impact)
    display = [], ""
    if policy["blocked"]:
        summary = summary._replace(exit_code=2, readiness_tier="BLOCKED")
    elif raw and not summary.partial_lanes and not report.get("snapshot_changed"):
        display = _record(root, branch, snapshot, raw)
    return _present(lap, args, report, policy, summary, display, requested or base_ref)


def policy_cli(argv, parse):
    try:
        if argv[0] == "audit":
            p = argparse.ArgumentParser(prog="factory audit precision-report")
            p.add_argument("--root", default=".")
            p.add_argument("--json", action="store_true")
            print(
                json.dumps(
                    precision_report(p.parse_args(argv[2:]).root), sort_keys=True
                )
            )
            return 0
        p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        p.add_argument("--tier", choices=_TIER_ORDER, action="append")
        p.add_argument("--base-ref")
        opt, rest = p.parse_known_args(argv)
        if opt.tier and len(opt.tier) > 1:
            raise ValueError("Choose exactly one tier")
        return _policy_check(
            parse(rest)[1], opt.tier[0] if opt.tier else None, opt.base_ref
        )
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        print(
            str(exc) if type(exc) is ValueError else "Invalid policy evidence",
            file=sys.stderr,
        )
        return 2
