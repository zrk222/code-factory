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


def _pairs(items):
    output = {}
    for key, value in items:
        if key in output:
            raise ValueError("Duplicate JSON key")
        output[key] = value
    return output


def _read_receipt(path, validator, *, repository, commit):
    if not path.is_file():
        raise ValueError("Receipt must be a regular file")
    with path.open("rb") as source:
        raw = source.read(CI_RECEIPT_MAX_BYTES + 1)
    if not raw or len(raw) > CI_RECEIPT_MAX_BYTES:
        raise ValueError("Receipt size is outside the protocol bound")
    payload = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant
    )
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


if __name__ == "__main__":
    raise SystemExit(main())
