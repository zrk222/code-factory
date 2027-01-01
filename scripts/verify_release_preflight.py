"""Fail-closed verifier for a sealed release preflight receipt.

The workflow must validate the structured receipt rather than grepping a
human-facing marker.  This keeps a written-but-failed receipt from entering a
Marketplace candidate and bounds parsing so a malformed artifact cannot
consume unbounded runner memory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

MAX_RECEIPT_BYTES = 4 * 1024 * 1024


def verify(path: str | Path) -> dict[str, object]:
    receipt_path = Path(path)
    with receipt_path.open("rb") as receipt_file:
        raw = receipt_file.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("release preflight receipt exceeds 4 MiB")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("release preflight receipt must be a JSON object")
    if payload.get("ok") is not True:
        raise ValueError("release preflight receipt is not approved (ok must be true)")
    if payload.get("schema") != "factory.release-candidate-preflight.v1":
        raise ValueError("release preflight receipt has an unexpected schema")
    if payload.get("marker") != "RELEASE_CANDIDATE_PREFLIGHT_WRITTEN":
        raise ValueError("release preflight receipt has an unexpected marker")
    return payload


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1 and args[0] == "ci-receipt":
        return ci_receipt_main(args[1:])
    if args and args[0] in {"ci-receipt-digest", "continuity-history", "proof-card"}:
        return interchange_main(args[0], args[1:])
    if len(args) != 1:
        print("usage: verify_release_preflight.py RECEIPT", file=sys.stderr)
        return 2
    try:
        verify(args[0])
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
        print(f"release preflight verification failed: {exc}", file=sys.stderr)
        return 1
    print("RELEASE_PREFLIGHT_OK")
    return 0


SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "docs/schemas/factory.receipt.ci.v1.schema.json"
)
CI_RECEIPT_MAX_BYTES = 1_000_000
MAIN = "refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"


def _reject_constant(value):
    raise ValueError("Invalid JSON constant")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number exceeds the finite range")
    return number


def _pairs(items):
    output = {}
    for key, value in items:
        if key in output:
            raise ValueError("Duplicate JSON key")
        output[key] = value
    return output


def _read_json(path, limit):
    if not path.is_file():
        raise ValueError("Receipt must be a regular file")
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("Receipt size is outside the protocol bound")
    payload = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_pairs,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )
    return raw, payload


def _read_receipt(path, validator, *, repository, commit):
    raw, payload = _read_json(path, CI_RECEIPT_MAX_BYTES)
    if not validator.is_valid(payload):
        raise ValueError("Receipt violates the published schema")
    names = [command["name"] for command in payload["commands"]]
    check_keys = set(names)
    fields = ["check_receipt_sha256", "environment", "dependencies"]
    if "check_producers" in payload:
        fields.append("check_producers")
    if len(check_keys) != len(names) or any(
        set(payload[key]) != check_keys for key in fields
    ):
        raise ValueError("Check names do not match the evidence maps")
    identity = payload["identity"]
    if (
        identity["repository"].lower() != repository.lower()
        or identity["commit"] != commit
    ):
        raise ValueError("Receipt source differs from expected source")
    return raw, identity


def _expected_pins_valid(repository, workflow, commit, bundle, trusted_root):
    return (
        re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
        and re.fullmatch(r"\.github/workflows/[A-Za-z0-9_.-]+\.(?:yml|yaml)", workflow)
        and re.fullmatch(r"[a-f0-9]{40}", commit)
        and (bundle is None) == (trusted_root is None)
    )


def _receipt_validator():
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from jsonschema.exceptions import SchemaError
    except ImportError:
        return None
    try:
        schema = json.loads(SCHEMA.read_bytes())
        Draft202012Validator.check_schema(schema)
        return Draft202012Validator(schema, format_checker=FormatChecker())
    except (OSError, ValueError, SchemaError):
        return None


def verify_receipt(
    receipt, *, repository, workflow, commit, bundle=None, trusted_root=None
):
    """Return an exit code and a receipt verdict. Policy pins come from the caller."""
    if not _expected_pins_valid(repository, workflow, commit, bundle, trusted_root):
        return 2, {"verdict": "INVALID_RECEIPT"}
    validator = _receipt_validator()
    if validator is None:
        return 2, {"verdict": "VERIFIER_UNAVAILABLE"}
    try:
        raw, identity = _read_receipt(
            Path(receipt), validator, repository=repository, commit=commit
        )
    except (OSError, ValueError, RecursionError):
        return 2, {"verdict": "INVALID_RECEIPT"}

    gh = shutil.which("gh")
    if not gh:
        return 2, {"verdict": "VERIFIER_UNAVAILABLE"}
    digest = hashlib.sha256(raw).hexdigest()
    try:
        with TemporaryDirectory(prefix="cf-receipt-") as directory:
            snapshot = Path(directory) / "receipt.json"
            snapshot.write_bytes(raw)
            argv = [
                gh,
                "attestation",
                "verify",
                str(snapshot),
                "--repo",
                repository,
                "--signer-workflow",
                f"{repository}/{workflow}",
                "--cert-oidc-issuer",
                ISSUER,
                "--source-ref",
                MAIN,
                "--source-digest",
                identity["workflow_commit"],
                "--deny-self-hosted-runners",
            ]
            if bundle is not None:
                argv.extend(
                    [
                        "--bundle",
                        str(Path(bundle).resolve()),
                        "--custom-trusted-root",
                        str(Path(trusted_root).resolve()),
                    ]
                )
            verified = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=False,
            )
    except OSError:
        return 2, {"verdict": "VERIFIER_UNAVAILABLE"}
    except subprocess.TimeoutExpired:
        return 1, {"verdict": "UNVERIFIED", "receipt_sha256": digest}
    if verified.returncode:
        return 1, {"verdict": "UNVERIFIED", "receipt_sha256": digest}
    return 0, {
        "verdict": "VERIFIED",
        "receipt_sha256": digest,
        "repository": repository,
        "commit": commit,
    }


def ci_receipt_main(argv):
    parser = argparse.ArgumentParser(
        prog="verify_release_preflight.py ci-receipt",
        description="Independently verify a factory.receipt.ci.v1 GitHub artifact attestation.",
    )
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--trusted-root", type=Path)
    args = parser.parse_args(argv)
    status, result = verify_receipt(**vars(args))
    print(json.dumps(result, sort_keys=True))
    return status


_HISTORY_SCHEMA = "factory.proof-continuity-history.v1"
_CONTRACT_SCHEMA = "factory.proof-continuity-contract.v1"
_OBSERVATION_SCHEMA = "factory.proof-continuity-observation.v1"
_HISTORY_LIMIT = 200


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _require_digest(raw, expected):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("Expected a 64-digit hexadecimal SHA-256")
    if _digest(raw) != expected.lower():
        raise ValueError("Bytes differ from the independently supplied SHA-256")


def _continuity_receipt(value, *, schema, id_field):
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise ValueError(f"Expected {schema}")
    body = {key: item for key, item in value.items() if key != "receipt_sha256"}
    canonical = json.dumps(
        body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    digest = _digest(canonical)
    receipt_id = value.get(id_field)
    if (
        value.get("receipt_sha256") != digest
        or not isinstance(receipt_id, str)
        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,95}", receipt_id)
    ):
        raise ValueError("Continuity receipt seal or identity is invalid")
    return digest, receipt_id


def _valid_hex(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _bounded_text(value, limit):
    return isinstance(value, str) and 0 < len(value.strip()) <= limit


def _continuity_subject(contract):
    oracle = contract.get("oracle")
    subject = contract.get("subject")
    if (
        contract.get("marker") != "PROOF_CONTINUITY_SEALED"
        or not isinstance(oracle, dict)
        or not _valid_hex(oracle.get("contract_sha256"), r"[a-f0-9]{64}")
        or not isinstance(subject, dict)
        or set(subject) != {"repository", "revision", "scope"}
        or not _valid_hex(subject["revision"], r"[a-fA-F0-9]{7,64}")
        or not _bounded_text(subject["repository"], 160)
        or not _bounded_text(subject["scope"], 512)
    ):
        raise ValueError("Continuity contract metadata is invalid")
    return subject, oracle["contract_sha256"]


def _check_history(history):
    if not isinstance(history, dict) or history.get("schema") != _HISTORY_SCHEMA:
        raise ValueError("Expected continuity history v1")
    contract = history.get("contract")
    contract_sha256, _ = _continuity_receipt(
        contract, schema=_CONTRACT_SCHEMA, id_field="id"
    )
    subject, oracle_sha256 = _continuity_subject(contract)
    entries = history.get("observations")
    if not isinstance(entries, list) or not 1 <= len(entries) <= _HISTORY_LIMIT:
        raise ValueError("Continuity history requires 1 through 200 observations")
    seen = set()
    for position, entry in enumerate(entries, 1):
        receipt = _history_entry(entry, position)
        _, observation_id = _continuity_receipt(
            receipt, schema=_OBSERVATION_SCHEMA, id_field="observation_id"
        )
        _check_observation_state(receipt)
        link = receipt.get("contract")
        if (
            not isinstance(link, dict)
            or link.get("receipt_sha256") != contract_sha256
            or link.get("oracle_contract_sha256") != oracle_sha256
            or receipt.get("subject") != subject
            or observation_id in seen
        ):
            raise ValueError(
                "Continuity history has a duplicate or foreign observation"
            )
        seen.add(observation_id)
    return len(entries)


def _check_observation_state(receipt):
    expected = {
        "confirmed": ("PROOF_CONTINUITY_OBSERVATION_CONFIRMED", "CURRENT", False),
        "contradicted": ("E_PROOF_CONTINUITY_REOPENED", "BLOCKED", True),
        "inconclusive": ("PROOF_CONTINUITY_REVIEW_REQUIRED", "REVIEW_REQUIRED", False),
    }
    observation = receipt.get("observation")
    incident = receipt.get("incident")
    outcome = observation.get("outcome") if isinstance(observation, dict) else None
    if (
        not isinstance(outcome, str)
        or outcome not in expected
        or not isinstance(incident, dict)
    ):
        raise ValueError("Continuity observation state is invalid")
    marker, verdict, opened = expected[outcome]
    if (
        receipt.get("marker") != marker
        or receipt.get("verdict") != verdict
        or incident.get("open") is not opened
    ):
        raise ValueError(
            "Continuity observation marker, verdict, and incident disagree"
        )


def _history_entry(entry, position):
    if (
        not isinstance(entry, dict)
        or set(entry) != {"position", "receipt"}
        or type(entry.get("position")) is not int
        or entry["position"] != position
    ):
        raise ValueError("Continuity history has an observation gap or order mismatch")
    return entry.get("receipt")


def _export_history(contract_path, observation_paths):
    if not 1 <= len(observation_paths) <= _HISTORY_LIMIT:
        raise ValueError("Continuity history requires 1 through 200 observations")
    contract_bytes, contract = _read_json(contract_path, CI_RECEIPT_MAX_BYTES)
    remaining = MAX_RECEIPT_BYTES - len(contract_bytes)
    history = {"schema": _HISTORY_SCHEMA, "contract": contract, "observations": []}
    for position, path in enumerate(observation_paths, 1):
        raw, receipt = _read_json(path, min(CI_RECEIPT_MAX_BYTES, remaining))
        remaining -= len(raw)
        history["observations"].append({"position": position, "receipt": receipt})
    _check_history(history)
    raw = (
        json.dumps(history, sort_keys=True, separators=(",", ":")).encode("ascii")
        + b"\n"
    )
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("Continuity history exceeds 4 MiB")
    return raw


def _proof_card(path, expected):
    """Verify a public summary, granting no authority over the underlying run."""
    _, card = _read_json(path, 16384)
    if not isinstance(card, dict) or card.get("schema") != "factory.proof-card.v1":
        raise ValueError("Expected a First Proof card")
    seal = card.pop("card_sha256", None)
    canonical = json.dumps(
        card, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()
    _require_digest(canonical, expected)
    if seal != _digest(canonical):
        raise ValueError("Invalid card seal")
    marker = card.get("marker")
    checks = {
        "E2E_PROOF_PASS": ("FAILURE_CASE_REJECTED", True, True),
        "HOLLOW_E2E_TEST": ("HOLLOW_TEST_DETECTED", True, False),
        "E2E_POSITIVE_FAILED": ("PROOF_BLOCKED", False, None),
        "E2E_POSITIVE_TIMEOUT": ("PROOF_BLOCKED", False, None),
        "E2E_NEGATIVE_TIMEOUT": ("PROOF_BLOCKED", True, None),
        "E2E_ARTIFACT_MISSING": ("PROOF_BLOCKED", True, True),
    }
    if not isinstance(marker, str) or marker not in checks:
        raise ValueError("Unknown proof outcome")
    outcome, positive, negative = checks[marker]
    if (
        card.get("outcome") != outcome
        or card.get("positive_check_passed") is not positive
        or card.get("hollow_test_detected") is not (marker == "HOLLOW_E2E_TEST")
        or type(card.get("negative_case_rejected")) is not bool
        or (negative is not None and card["negative_case_rejected"] is not negative)
    ):
        raise ValueError("Inconsistent proof outcome")
    _card_boundary(card)
    return {
        "verdict": "CARD_DIGEST_MATCH",
        "outcome": outcome,
        "card_sha256": seal,
        "authority": "none",
    }


def _card_boundary(card):
    fields = "schema evidence_schema source_receipt_sha256 marker outcome headline positive_check_passed negative_case_rejected hollow_test_detected privacy authority scope_limit"
    privacy = dict.fromkeys(
        "contains_commands contains_paths contains_repository_name contains_prompts_or_logs contains_user_identity".split(),
        False,
    )
    authority = dict(
        share=True, approval=False, merge=False, publication=False, deployment=False
    )
    if (
        set(card) != set(fields.split())
        or card["evidence_schema"] != "factory.e2e_proof_receipt.v1"
        or not isinstance(card["source_receipt_sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", card["source_receipt_sha256"])
        or not isinstance(card["headline"], str)
        or not isinstance(card["scope_limit"], str)
    ):
        raise ValueError("Invalid card contract")
    for name, policy in (("privacy", privacy), ("authority", authority)):
        values = card[name]
        if (
            not isinstance(values, dict)
            or set(values) != set(policy)
            or any(values[k] is not v for k, v in policy.items())
        ):
            raise ValueError("Invalid card permissions")


def _interchange_parser(command):
    parser = argparse.ArgumentParser(prog=f"verify_release_preflight.py {command}")
    if command == "continuity-history":
        operations = parser.add_subparsers(dest="operation", required=True)
        export = operations.add_parser("export")
        export.add_argument("contract", type=Path)
        export.add_argument("observations", type=Path, nargs="+")
        export.add_argument("--out", type=Path, required=True)
        verify_history = operations.add_parser("verify")
        verify_history.add_argument("history", type=Path)
        verify_history.add_argument("--expected-sha256", required=True)
    else:
        parser.add_argument("receipt", type=Path)
        if command == "ci-receipt-digest":
            parser.add_argument("--repository", required=True)
            parser.add_argument("--commit", required=True)
        parser.add_argument("--expected-sha256", required=True)
    return parser


def _interchange_result(command, args):
    if command == "proof-card":
        return _proof_card(args.receipt, args.expected_sha256)
    if command == "ci-receipt-digest":
        validator = _receipt_validator()
        if validator is None:
            raise ValueError("JSON Schema verifier is unavailable")
        raw, _ = _read_receipt(
            args.receipt, validator, repository=args.repository, commit=args.commit
        )
        _require_digest(raw, args.expected_sha256)
        return {"verdict": "DIGEST_MATCH", "receipt_sha256": _digest(raw)}
    if args.operation == "export":
        raw = _export_history(args.contract, args.observations)
        with args.out.open("xb") as output:
            output.write(raw)
        return {"verdict": "HISTORY_EXPORTED", "history_sha256": _digest(raw)}
    raw, history = _read_json(args.history, MAX_RECEIPT_BYTES)
    _require_digest(raw, args.expected_sha256)
    return {
        "verdict": "HISTORY_DIGEST_MATCH",
        "history_sha256": _digest(raw),
        "observation_count": _check_history(history),
    }


def interchange_main(command, argv):
    args = _interchange_parser(command).parse_args(argv)
    try:
        result = _interchange_result(command, args)
    except (OSError, ValueError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
