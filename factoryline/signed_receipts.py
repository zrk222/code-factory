"""Sigstore identity signatures for existing factory receipt files."""

from __future__ import annotations

import base64
import copy
import tempfile
from typing import Any

from .enterprise_receipts import (
    EnterpriseReceiptError,
    canonical_json,
    generate_key_material,
    seal_receipt_v2,
    sign_revocations,
    verify_receipt_v2,
)

from dataclasses import dataclass
import importlib.util
import json
import hashlib
import os
import platform
import re
import time
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Sequence

from .enterprise_receipts import _json_loads
from .verifier_plane import compare_receipt_metadata
from .repo_coordination import (
    _janitor_head,
    _janitor_selected,
    run_workspace_git,
    workspace_path_without_links,
)
from .the_janitor_core import (
    SCHEMA_BASE as JANITOR_SCHEMA_BASE,
    _janitor_complete_guard,
    _janitor_release_findings,
    _janitor_scope_binding,
    receipt_payload,
)
from . import PrefixedCodedRuntimeError
from . import CodedRuntimeError
from . import sha256_hex
from .enterprise_receipts import _load_public_key

RESULT_SCHEMA = "factory.sigstore.result.v1"
DEFAULT_TIMEOUT_SECONDS = 300
CI_RECEIPT_SCHEMA = "factory.receipt.ci.v1"
CI_CHECK_SCHEMA = "factory.receipt.ci.check.v1"
MAX_RECEIPT_BYTES = 1_000_000
CI_COMMANDS = (
    ("tests", ("python", "-m", "pytest", "-n", "2", "-q", "--junitxml=ci-tests.xml")),
    (
        "architecture",
        (
            "python",
            "-m",
            "factoryline.cli",
            "architecture",
            "health",
            "--root",
            ".",
            "--json",
        ),
    ),
    ("quality", ("forge", "qa", "--repo-wide", "--root", ".", "--strict")),
    (
        "scanner_controls",
        ("python", "-m", "factoryline.cli", "audit", "evals", "--json"),
    ),
)


def _ci_identity(root: Path) -> dict:
    env = os.environ
    if (
        env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_REF") != "refs/heads/main"
    ):
        raise SignedReceiptError(
            "E_CI_IDENTITY", "release receipts require protected-main GitHub Actions"
        )
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", head) or env.get("GITHUB_SHA") != head:
        raise SignedReceiptError(
            "E_CI_IDENTITY", "checkout and Actions commit must match"
        )
    required = ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")
    if any(not env.get(key) for key in required):
        raise SignedReceiptError("E_CI_IDENTITY", "runner identity is incomplete")
    return {
        "commit": head,
        "repository": env["GITHUB_REPOSITORY"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "ref": env["GITHUB_REF"],
        "runner_os": env["RUNNER_OS"],
    }


def _ci_pristine(root: Path) -> None:
    tree = subprocess.check_output(
        ["git", "ls-tree", "-rz", "HEAD"],
        cwd=root,
        timeout=15,
    )
    if any(
        not _ci_tree_entry_matches(root, entry) for entry in tree.split(b"\0") if entry
    ):
        raise SignedReceiptError(
            "E_CI_SOURCE_CHANGED", "checkout bytes differ from committed tree"
        )


def _ci_tree_entry_matches(root: Path, entry: bytes) -> bool:
    metadata, relative = entry.split(b"\t", 1)
    mode, kind, oid = metadata.split()
    path = root / os.fsdecode(relative)
    try:
        if kind != b"blob":
            return False
        content = (
            os.fsencode(os.readlink(path)) if mode == b"120000" else path.read_bytes()
        )
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        digest = hashlib.new(algorithm, usedforsecurity=False)
        digest.update(b"blob " + str(len(content)).encode("ascii") + b"\0" + content)
        return digest.hexdigest().encode("ascii") == oid
    except OSError:
        return False


def _ci_run(root: Path, name: str, argv: tuple[str, ...]) -> dict:
    _ci_pristine(root)
    started = time.monotonic()
    process = subprocess.run(
        list(argv), cwd=root, capture_output=True, text=True, timeout=1200, check=False
    )
    _ci_pristine(root)
    log = (process.stdout + "\n" + process.stderr).encode("utf-8")
    (root / f"ci-{name}.log").write_bytes(log)
    return {
        "name": name,
        "argv": list(argv),
        "exit_code": process.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "log_sha256": hashlib.sha256(log).hexdigest(),
    }


def produce_ci_receipt(root: Path, output: Path, check_name: str | None = None) -> dict:
    """Run one fixed check per isolated Actions job; require CI attestation."""
    root = Path(root).resolve()
    identity = _ci_identity(root)
    checks = dict(CI_COMMANDS)
    if check_name not in checks:
        raise SignedReceiptError(
            "E_CI_CHECK", "exactly one named check is required per runner"
        )
    _ci_pristine(root)
    commands = [_ci_run(root, check_name, checks[check_name])]
    passed = all(item["exit_code"] == 0 for item in commands)
    payload = {
        "schema": CI_CHECK_SCHEMA,
        "ok": passed,
        "identity": identity,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": sys.version, "platform": platform.platform()},
        "commands": commands,
        "authority": "none",
        "signature_status": "requires_verified_ci_attestation",
    }
    packages = subprocess.check_output(
        [sys.executable, "-m", "pip", "freeze"], text=True
    )
    payload["dependencies"] = packages.splitlines()
    junit = root / "ci-tests.xml"
    payload["junit_sha256"] = (
        hashlib.sha256(junit.read_bytes()).hexdigest() if junit.is_file() else None
    )
    _ci_pristine(root)
    if _ci_identity(root) != identity:
        raise SignedReceiptError(
            "E_CI_IDENTITY", "runner identity changed during checks"
        )
    output.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return payload


def combine_ci_receipts(root: Path, directory: Path, output: Path) -> dict:
    """Combine check receipts after the workflow verifies every attestation."""
    identity = _ci_identity(root)
    _ci_pristine(root)
    receipts = [
        _ci_check_receipt(directory / f"ci-{name}.json", identity, name, argv)
        for name, argv in CI_COMMANDS
    ]
    payload = {
        "schema": CI_RECEIPT_SCHEMA,
        "ok": True,
        "identity": identity,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "commands": [r["commands"][0] for r in receipts],
        "environment": {
            name: r["environment"] for (name, _), r in zip(CI_COMMANDS, receipts)
        },
        "dependencies": {
            name: r["dependencies"] for (name, _), r in zip(CI_COMMANDS, receipts)
        },
        "junit_sha256": receipts[0]["junit_sha256"],
        "check_receipt_sha256": {
            name: hashlib.sha256(
                (directory / f"ci-{name}.json").read_bytes()
            ).hexdigest()
            for name, _ in CI_COMMANDS
        },
        "authority": "none",
        "signature_status": "requires_verified_ci_attestation",
    }
    validate_ci_payload(payload, identity["commit"])
    output.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return payload


def _ci_check_receipt(
    path: Path, identity: dict, name: str, argv: tuple[str, ...]
) -> dict:
    receipt = validate_receipt(path)
    commands = receipt.get("commands", [])
    if (
        receipt.get("schema") != CI_CHECK_SCHEMA
        or receipt.get("ok") is not True
        or receipt.get("identity") != identity
        or len(commands) != 1
    ):
        raise SignedReceiptError(
            "E_CI_RECEIPT", "check receipt identity or result is invalid"
        )
    command = commands[0]
    if (
        command.get("name") != name
        or command.get("argv") != list(argv)
        or command.get("exit_code") != 0
    ):
        raise SignedReceiptError(
            "E_CI_RECEIPT", "check command does not match its fixed contract"
        )
    return receipt


def validate_ci_receipt(path: Path, commit: str) -> dict:
    """Check exact executed-command and commit bindings after attestation verification."""
    payload = validate_receipt(path)
    return validate_ci_payload(payload, commit)


def validate_ci_payload(payload: dict, commit: str) -> dict:
    """Validate the exact source and fixed-command bindings of an aggregate."""
    identity = payload.get("identity", {})
    commands = payload.get("commands", [])
    actual = [(item.get("name"), tuple(item.get("argv", []))) for item in commands]
    if (
        payload.get("schema") != CI_RECEIPT_SCHEMA
        or payload.get("ok") is not True
        or identity.get("commit") != commit
        or identity.get("ref") != "refs/heads/main"
        or actual != list(CI_COMMANDS)
        or not payload.get("junit_sha256")
        or any(item.get("exit_code") != 0 for item in commands)
    ):
        raise SignedReceiptError(
            "E_CI_RECEIPT", "missing, failed, or candidate-mismatched CI evidence"
        )
    return payload


def ci_receipt_main(argv: Sequence[str] | None = None) -> int:
    """Generate CI-only evidence or validate a receipt already verified cryptographically."""
    values = list(sys.argv[1:] if argv is None else argv)
    routes = {
        "verify-ci": (3, _ci_verify_main),
        "run-ci": (2, _ci_generate_main),
        "combine-ci": (2, _ci_combine_main),
        "fetch-ci": (3, _ci_fetch_main),
    }
    route = routes.get(values[0]) if values else None
    if route is None or len(values) != route[0]:
        raise SignedReceiptError(
            "E_CI_RECEIPT", "invalid CI receipt command or arguments"
        )
    return route[1](values)


def _ci_verify_main(values: list[str]) -> int:
    validate_ci_receipt(Path(values[1]), values[2])
    return 0


def _ci_generate_main(values: list[str]) -> int:
    output = Path(f"ci-{values[1]}.json")
    return 0 if produce_ci_receipt(Path.cwd(), output, values[1])["ok"] else 1


def _ci_combine_main(values: list[str]) -> int:
    combine_ci_receipts(Path.cwd(), Path(values[1]), Path("ci-receipt.json"))
    return 0


def _ci_fetch_main(values: list[str]) -> int:
    fetch_ci_receipt(values[1], Path(values[2]))
    return 0


def _ci_successful_runs(repository: str) -> list[dict]:
    return json.loads(
        subprocess.check_output(
            [
                "gh",
                "run",
                "list",
                "--repo",
                repository,
                "--workflow",
                "signed-receipts.yml",
                "--branch",
                "main",
                "--status",
                "success",
                "--limit",
                "50",
                "--json",
                "databaseId,headSha,event",
            ],
            text=True,
            timeout=30,
        )
    )


def _ci_run_details(repository: str, run: dict, commit: str) -> dict:
    workflow = run.get("headSha", "")
    if not re.fullmatch(r"[a-f0-9]{40}", workflow):
        raise SignedReceiptError("E_CI_RECEIPT", "invalid workflow commit")
    trusted = os.environ.get("GITHUB_SHA", "")
    if os.environ.get("GITHUB_REF") != "refs/heads/main" or not re.fullmatch(
        r"[a-f0-9]{40}", trusted
    ):
        raise SignedReceiptError(
            "E_CI_RECEIPT", "trusted workflow identity is required"
        )
    for ancestor, descendant in ((workflow, trusted), (commit, workflow)):
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],
            check=True,
            timeout=30,
        )
    details = json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{repository}/actions/runs/{run['databaseId']}"],
            text=True,
            timeout=30,
        )
    )
    expected = {
        "head_sha": workflow,
        "head_branch": "main",
        "conclusion": "success",
        "path": ".github/workflows/signed-receipts.yml",
    }
    if any(details.get(key) != value for key, value in expected.items()):
        raise SignedReceiptError("E_CI_RECEIPT", "selected run is not trusted-main CI")
    if details.get("event") not in {"push", "workflow_dispatch"}:
        raise SignedReceiptError("E_CI_RECEIPT", "unsupported CI event")
    return details


def _ci_verify_run_payload(payload: dict, repository: str, details: dict) -> None:
    identity = payload["identity"]
    workflow = identity.get("workflow_commit")
    if workflow is None and identity.get("commit") == details["head_sha"]:
        workflow = identity["commit"]
    if workflow != details["head_sha"]:
        raise SignedReceiptError(
            "E_CI_RECEIPT", "receipt workflow commit does not match"
        )
    expected = {
        "repository": repository,
        "run_id": str(details["id"]),
        "run_attempt": str(details["run_attempt"]),
        "runner_os": "Linux",
    }
    if any(identity.get(key) != value for key, value in expected.items()):
        raise SignedReceiptError("E_CI_RECEIPT", "receipt run identity does not match")
    try:
        issued = datetime.fromisoformat(payload["issued_at"].replace("Z", "+00:00"))
        start = datetime.fromisoformat(details["run_started_at"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(details["updated_at"].replace("Z", "+00:00"))
        valid = start <= issued <= end
    except (KeyError, TypeError, ValueError) as exc:
        raise SignedReceiptError(
            "E_CI_RECEIPT", "invalid receipt issuance time"
        ) from exc
    if not valid:
        raise SignedReceiptError(
            "E_CI_RECEIPT", "receipt predates or postdates selected run"
        )


def _ci_download_run(
    repository: str, run_id: str, attempt: int, directory: Path
) -> Path:
    directory.mkdir()
    args = [
        "gh",
        "run",
        "download",
        run_id,
        "--repo",
        repository,
        "--dir",
        str(directory),
    ]
    try:
        subprocess.run(
            [*args, "--name", f"signed-factory-receipt-attempt-{attempt}"],
            check=True,
            timeout=120,
            text=True,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        if not (exc.stderr or "").startswith("no artifact matches"):
            raise
        subprocess.run(
            [*args, "--name", "signed-factory-receipt"], check=True, timeout=120
        )
    return directory / "ci-receipt.json"


def _ci_verify_attestation(path: Path, repository: str, workflow: str) -> None:
    subprocess.run(
        [
            "gh",
            "attestation",
            "verify",
            str(path),
            "--repo",
            repository,
            "--signer-workflow",
            f"{repository}/.github/workflows/signed-receipts.yml",
            "--signer-digest",
            workflow,
            "--source-digest",
            workflow,
            "--source-ref",
            "refs/heads/main",
            "--deny-self-hosted-runners",
        ],
        check=True,
        timeout=120,
    )


def fetch_ci_receipt(commit: str, output: Path) -> dict:
    """Verify a current trusted-main workflow audit of one protected ancestor."""
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or not re.fullmatch(
        r"[\w.-]+/[\w.-]+", repository
    ):
        raise SignedReceiptError(
            "E_CI_RECEIPT", "candidate or repository identity is invalid"
        )
    output.mkdir(parents=True, exist_ok=False)
    for run in _ci_successful_runs(repository):
        run_id = str(run["databaseId"])
        try:
            details = _ci_run_details(repository, run, commit)
            path = _ci_download_run(
                repository, run_id, details["run_attempt"], output / run_id
            )
            payload = validate_ci_receipt(path, commit)
            _ci_verify_run_payload(payload, repository, details)
            _ci_verify_attestation(path, repository, details["head_sha"])
        except (SignedReceiptError, subprocess.CalledProcessError):
            continue
        return payload
    raise SignedReceiptError(
        "E_CI_RECEIPT", "no verified successful main audit for candidate"
    )


class SignedReceiptError(PrefixedCodedRuntimeError):
    pass


@dataclass(frozen=True)
class SigstoreResult:
    receipt_path: str
    bundle_path: str
    verdict: str
    expected_identity: str | None = None
    expected_issuer: str | None = None
    verification_method: str | None = None
    schema: str = RESULT_SCHEMA

    def to_dict(self) -> dict:
        """Return the Sigstore operation result as a stable serializable dictionary."""
        return {
            "schema": self.schema,
            "receipt_path": self.receipt_path,
            "bundle_path": self.bundle_path,
            "expected_identity": self.expected_identity,
            "expected_issuer": self.expected_issuer,
            "verification_method": self.verification_method,
            "verdict": self.verdict,
        }


def bundle_path_for(receipt_path: Path) -> Path:
    """Return the conventional Sigstore bundle path for a receipt file."""
    return Path(f"{Path(receipt_path)}.sigstore.json")


def _read_receipt(receipt_path: Path) -> dict:
    """Share the bounded strict JSON reader without broadening signable schemas."""
    path = Path(receipt_path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_RECEIPT_BYTES + 1)
        if len(raw) > MAX_RECEIPT_BYTES:
            raise SignedReceiptError("E_RECEIPT_SIZE", "receipt exceeds byte limit")
        payload = _json_loads(raw.decode("utf-8"))
    except SignedReceiptError:
        raise
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise SignedReceiptError("E_INVALID_RECEIPT", str(exc)) from exc
    if not isinstance(payload, dict):
        raise SignedReceiptError("E_INVALID_RECEIPT", "receipt must be a JSON object")
    return payload


def validate_receipt(receipt_path: Path) -> dict:
    """Validate receipt structure or raise SignedReceiptError with a stable code."""
    payload = _read_receipt(receipt_path)
    schema = payload.get("schema")
    if not isinstance(schema, str) or not schema.startswith("factory.receipt."):
        raise SignedReceiptError(
            "E_INVALID_RECEIPT", "receipt schema must begin with factory.receipt."
        )
    return payload


def resolve_sigstore_command(command: Sequence[str] | None = None) -> list[str]:
    """Resolve a safe Sigstore argv prefix or raise SignedReceiptError if unavailable."""
    if command:
        return list(command)
    executable = shutil.which("sigstore")
    if executable:
        return [executable]
    if importlib.util.find_spec("sigstore") is not None:
        return [sys.executable, "-m", "sigstore"]
    raise SignedReceiptError(
        "E_SIGSTORE_UNAVAILABLE",
        "install with: pip install factoryline-code-factory[sigstore]",
    )


def _run(command: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SignedReceiptError("E_SIGNING_FAILED", str(exc)) from exc


def compare_receipts(left: Path, right: Path) -> dict:
    """Compare declared inputs without exposing paths or invoking signing tools."""
    return compare_receipt_metadata(
        left, right, _read_receipt, CI_RECEIPT_SCHEMA, CI_CHECK_SCHEMA
    )


def receipt_status(receipt_path: Path) -> SigstoreResult:
    """Report whether a receipt and its detached Sigstore bundle are present."""
    validate_receipt(receipt_path)
    receipt_path = Path(receipt_path).resolve()
    bundle_path = bundle_path_for(receipt_path)
    verdict = "SIGNATURE_PRESENT_UNVERIFIED" if bundle_path.is_file() else "UNSIGNED"
    return SigstoreResult(str(receipt_path), str(bundle_path), verdict)


def sign_receipt(
    receipt_path: Path,
    *,
    command: Sequence[str] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    overwrite: bool = False,
) -> SigstoreResult:
    """Sign one validated receipt or raise SignedReceiptError on any tool failure."""
    validate_receipt(receipt_path)
    receipt_path = Path(receipt_path).resolve()
    bundle_path = bundle_path_for(receipt_path)
    if bundle_path.exists():
        if not overwrite:
            raise SignedReceiptError(
                "E_SIGNING_FAILED", f"bundle already exists: {bundle_path}"
            )
        bundle_path.unlink()
    proc = _run(
        resolve_sigstore_command(command) + ["sign", str(receipt_path)], timeout=timeout
    )
    if proc.returncode != 0 or not bundle_path.is_file():
        diagnostic = (
            proc.stderr or proc.stdout or "Sigstore produced no bundle"
        ).strip()
        raise SignedReceiptError("E_SIGNING_FAILED", diagnostic)
    return SigstoreResult(str(receipt_path), str(bundle_path), "SIGNED")


def verify_receipt(
    receipt_path: Path,
    *,
    cert_identity: str,
    cert_oidc_issuer: str,
    command: Sequence[str] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> SigstoreResult:
    """Verify a receipt bundle and exact identity or raise SignedReceiptError."""
    validate_receipt(receipt_path)
    if not cert_identity.strip() or not cert_oidc_issuer.strip():
        raise SignedReceiptError(
            "E_IDENTITY_REQUIRED",
            "expected certificate identity and OIDC issuer are required",
        )
    receipt_path = Path(receipt_path).resolve()
    bundle_path = bundle_path_for(receipt_path)
    if not bundle_path.is_file():
        return SigstoreResult(str(receipt_path), str(bundle_path), "UNSIGNED")
    args = resolve_sigstore_command(command) + [
        "verify",
        "identity",
        str(receipt_path),
        "--cert-identity",
        cert_identity,
        "--cert-oidc-issuer",
        cert_oidc_issuer,
    ]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SignedReceiptError("E_VERIFICATION_FAILED", str(exc)) from exc
    if proc.returncode != 0:
        diagnostic = (
            proc.stderr or proc.stdout or "Sigstore verification failed"
        ).strip()
        raise SignedReceiptError("E_VERIFICATION_FAILED", diagnostic)
    return SigstoreResult(
        str(receipt_path),
        str(bundle_path),
        "SIGSTORE_IDENTITY_VERIFIED",
        expected_identity=cert_identity,
        expected_issuer=cert_oidc_issuer,
        verification_method="sigstore_identity",
    )


if __name__ == "__main__":
    raise SystemExit(ci_receipt_main())


MUTATION_GATE_SCHEMA = "factory.enterprise.receipt-mutation-gate.v1"
IDENTITY = "urn:code-factory:offline-receipt-challenge"
ISSUER = "urn:code-factory:local-ephemeral-issuer"


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode((value + "=" * (-len(value) % 4)).encode("ascii"))


def _write(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(value) + b"\n")


def _receipt_payload() -> dict[str, Any]:
    return {
        "schema": "factory.receipt.v2",
        "module": "factoryline",
        "stage": "verify-receipts",
        "feature": "receipt-mutation-gate",
        "ok": True,
        "tenant_id": "local-challenge",
        "run_id": "receipt-mutation-control",
        "ts": "2026-07-18T00:00:00+00:00",
    }


def _challenge(
    name: str,
    expected_code: str,
    verifier: Any,
) -> dict[str, Any]:
    observed_code: str
    message = ""
    try:
        verifier()
        observed_code = "VERIFIED"
    except EnterpriseReceiptError as exc:
        observed_code = exc.code
        message = exc.message
    except Exception as exc:  # The gate must record an unexpected verifier failure, never call it a pass.
        observed_code = f"UNCLASSIFIED:{type(exc).__name__}"
        message = str(exc)
    return {
        "name": name,
        "expected_code": expected_code,
        "observed_code": observed_code,
        "rejected": observed_code == expected_code,
        "message": message,
    }


def verify_receipt_mutations(root: Path, out: Path | None = None) -> dict[str, Any]:
    """Challenge Receipt v2 digest, signature, identity, and revocation checks offline."""
    root = Path(root).resolve()
    output = (
        Path(out)
        if out is not None
        else root / ".factory" / "challenges" / "verify-receipts.json"
    )
    if not output.is_absolute():
        output = root / output

    with tempfile.TemporaryDirectory(prefix="factory-receipt-challenge-") as temporary:
        workspace = Path(temporary)
        keys = generate_key_material(
            out_dir=workspace / "keys",
            keyid="receipt-mutation-key",
            identity=IDENTITY,
            issuer=ISSUER,
        )
        control_path = workspace / "control.dsse.json"
        seal_receipt_v2(
            _receipt_payload(),
            private_key_path=Path(keys["private_key"]),
            keyid=keys["keyid"],
            identity=keys["identity"],
            issuer=keys["issuer"],
            out=control_path,
        )
        trust_root = Path(keys["trust_root"])
        control = verify_receipt_v2(control_path, trust_root_path=trust_root)
        envelope = json.loads(control_path.read_text(encoding="utf-8"))

        flipped = copy.deepcopy(envelope)
        flipped_payload = bytearray(_b64d(flipped["payload"]))
        flipped_payload[len(flipped_payload) // 2] ^= 1
        flipped["payload"] = _b64e(bytes(flipped_payload))
        flipped_path = workspace / "payload-byte-flip.dsse.json"
        _write(flipped_path, flipped)

        rebound = copy.deepcopy(flipped)
        rebound["payload_sha256"] = hashlib.sha256(bytes(flipped_payload)).hexdigest()
        rebound_path = workspace / "digest-rebound.dsse.json"
        _write(rebound_path, rebound)

        swapped = copy.deepcopy(envelope)
        swapped["signatures"][0]["identity"] = (
            "https://example.invalid/swapped-identity"
        )
        swapped_path = workspace / "identity-swap.dsse.json"
        _write(swapped_path, swapped)

        revocations_path = workspace / "backdated-revocations.dsse.json"
        sign_revocations(
            [
                {
                    "keyid": keys["keyid"],
                    "revoked_at": "2026-07-17T00:00:00+00:00",
                    "reason": "mutation challenge",
                }
            ],
            private_key_path=Path(keys["private_key"]),
            keyid=keys["keyid"],
            identity=keys["identity"],
            issuer=keys["issuer"],
            out=revocations_path,
        )

        mutations = [
            _challenge(
                "payload_byte_flip",
                "E_PAYLOAD_DIGEST_MISMATCH",
                lambda: verify_receipt_v2(flipped_path, trust_root_path=trust_root),
            ),
            _challenge(
                "digest_rebound_without_signature",
                "E_SIGNATURE_INVALID",
                lambda: verify_receipt_v2(rebound_path, trust_root_path=trust_root),
            ),
            _challenge(
                "identity_swap",
                "E_IDENTITY_MISMATCH",
                lambda: verify_receipt_v2(swapped_path, trust_root_path=trust_root),
            ),
            _challenge(
                "backdated_revocation",
                "E_SIGNER_REVOKED",
                lambda: verify_receipt_v2(
                    control_path,
                    trust_root_path=trust_root,
                    revocations_path=revocations_path,
                ),
            ),
        ]

    rejected = sum(item["rejected"] for item in mutations)
    passed = rejected == len(mutations)
    receipt = {
        "schema": MUTATION_GATE_SCHEMA,
        "passed": passed,
        "marker": "RECEIPT_MUTATIONS_REJECTED"
        if passed
        else "RECEIPT_MUTATION_SURVIVED",
        "control": {
            "verdict": control["verdict"],
            "receipt_sha256": control["receipt_sha256"],
            "verification": control["verification"],
        },
        "mutations": mutations,
        "attempted": len(mutations),
        "rejected": rejected,
        "offline_marker": "RECEIPT_CHALLENGE_OFFLINE",
        "ephemeral_private_keys_preserved": False,
        "authority": {
            "sign": False,
            "merge": False,
            "publish": False,
            "deploy": False,
            "connector_grant": False,
            "credential_access": False,
            "external_message": False,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    _write(output, receipt)
    return {**receipt, "path": str(output.resolve())}


def _janitor_public(key: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _janitor_trust(path: Path | None) -> Any:
    if path is None:
        raise ValueError("An independently pinned Ed25519 public key is required")
    return _load_public_key(path.read_text(encoding="ascii").strip())


def _janitor_verify(envelope: dict, key: Any, kind: str) -> dict:
    from cryptography.exceptions import InvalidSignature

    from .enterprise_receipts import _b64d, _b64e

    body = envelope["body"]
    receipt = envelope["receipt"]
    signature = envelope["signature"]
    public = _janitor_public(key)
    expected = receipt_payload(body, actor=body["actor"])
    schema = f"{JANITOR_SCHEMA_BASE}.{kind}.v1"
    if (
        envelope["schema"] != schema
        or body["schema"] != schema
        or receipt["schema"] != expected["schema"]
        or receipt["actor"] != expected["actor"]
        or receipt["signable_input"] != expected["signable_input"]
        or receipt["payload_digest"] != expected["payload_digest"]
        or receipt["payload_bytes"] != expected["payload_bytes"]
        or signature["algorithm"] != "ed25519"
        or signature["keyid"] != sha256_hex(public)
        or signature["public_key"] != _b64e(public)
    ):
        raise ValueError("Janitor receipt binding differs from the trusted input")
    try:
        key.verify(
            _b64d(signature["sig"], "signature"),
            expected["signable_input"].encode("utf-8"),
        )
    except InvalidSignature:
        raise ValueError("Janitor signature verification failed") from None
    return body


def _janitor_release_worktree_clean(root: Path) -> bool:
    if run_workspace_git(root, "status", "--porcelain", "-z", "--untracked-files=no"):
        return False
    entries = run_workspace_git(root, "ls-files", "-v", "-z").split(b"\0")
    return not any(entry[:1].islower() or entry.startswith(b"S ") for entry in entries)


def _janitor_release_receipt(
    root: Path, path: Path, expected_sha256: str
) -> tuple[dict, str]:
    from . import CodedRuntimeError, sha256_hex

    configured = os.getenv("FACTORY_JANITOR_PUBLIC_KEY")
    public_key = _janitor_trust(Path(configured) if configured else None)
    if sha256_hex(_janitor_public(public_key)) != os.getenv(
        "FACTORY_JANITOR_PUBLIC_KEY_SHA256"
    ):
        raise ValueError(
            "Janitor release evidence requires the operator-pinned public key digest"
        )
    with workspace_path_without_links(root, path).open("rb") as handle:
        raw = handle.read(32_000_001)
    if len(raw) > 32_000_000:
        raise ValueError("Janitor release evidence exceeds its size limit")
    digest = sha256_hex(raw)
    if digest != expected_sha256:
        raise CodedRuntimeError(
            "JANITOR_RELEASE_RECEIPT_CHANGED",
            "Restore the approved Janitor receipt or review and reseal the release contract.",
        )
    return _janitor_verify(_json_loads(raw), public_key, "guard"), digest


def verify_janitor_release_guard(
    root: Path, path: Path, commit: str, expected_sha256: str
) -> dict:
    """Verify a signed observation of the release candidate's committed tree."""

    body, digest = _janitor_release_receipt(root, path, expected_sha256)
    if (body.get("root"), body.get("head"), _janitor_head(root)) != (
        str(root),
        commit,
        commit,
    ):
        raise ValueError(
            "Janitor release evidence does not match the checkout and candidate"
        )
    if not _janitor_release_worktree_clean(root):
        raise CodedRuntimeError(
            "JANITOR_RELEASE_WORKTREE_CHANGED",
            "Use a clean, fully checked-out candidate with no hidden Git index entries.",
        )
    if body.get("source") != "committed" or body.get("scope") != "tree":
        raise ValueError(
            "Janitor release evidence requires a committed tree observation"
        )
    selection = _janitor_selected(root, staged=False, base=None)
    binding = _janitor_scope_binding(selection, staged=False, base=None)
    if any(body.get(field) != value for field, value in binding.items()):
        raise ValueError("Janitor release evidence selection or policy has changed")
    complete = _janitor_complete_guard(body, selection)
    return {
        "complete": complete,
        "blocked": _janitor_release_findings(body),
        "receipt_sha256": digest,
    }
