"""Installed-command five-brick ProofLab smoke used by integration CI."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile

from factoryline.contract import Receipt, ensure_layout
from factoryline.proof import (
    build_passport,
    build_trace,
    challenge_trace,
    verify_passport,
)
from factoryline.protocol import CHALLENGE_SCHEMA


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "prooflab"


def run(command: list[str], cwd: Path, *, expected_exit: int = 0) -> str:
    proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    if proc.returncode != expected_exit:
        raise RuntimeError(f"{' '.join(command)} failed\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def run_module(
    module: str, arguments: list[str], cwd: Path, *, expected_exit: int = 0
) -> str:
    return run(
        [sys.executable, "-I", "-m", module, *arguments],
        cwd,
        expected_exit=expected_exit,
    )


def challenge_decision_artifact(root: Path, receipt_path: Path) -> dict:
    spec = root / "specs/prooflab.yaml"
    cases = root / "goldens/prooflab/cases.jsonl"
    boundary = {
        "case_id": "approval-at-threshold",
        "input_text": "exactly at the approval threshold",
        "extracted": {"condition_met": False, "score": 75.0},
        "expected": {"status": "APPROVED", "reason": "High Score"},
    }
    with cases.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(boundary) + "\n")
    input_hashes = [sha256(path.read_bytes()).hexdigest() for path in (spec, cases)]
    run_module("hsf.cli", ["compile", str(spec)], root)
    (compiled,) = (root / "registry_store").glob("prooflab-*.py")
    compile_receipt = root / "receipts" / f"{compiled.stem}.receipt.json"
    compile_evidence = json.loads(compile_receipt.read_text(encoding="utf-8"))
    artifact = compiled.read_bytes()
    digest = sha256(artifact).hexdigest()
    # Published HSF hashes compiler text before platform newline conversion.
    compiler_digest = sha256(artifact.replace(b"\r\n", b"\n")).hexdigest()
    if compile_evidence.get("shipped") is not True or compile_evidence.get(
        "artifact_sha"
    ) not in (digest, compiler_digest):
        raise RuntimeError("HSF compile receipt does not bind the staged artifact")

    with tempfile.TemporaryDirectory(prefix="prooflab-installed-") as temp:
        installed = Path(temp)
        shutil.copytree(root / "goldens", installed / "goldens")
        (installed / "decision.py").write_bytes(artifact)
        baseline = json.loads(
            run_module("hsf.cli", ["goldens", "decision.py", "prooflab"], installed)
        )
        before = b"extracted['score'] >= 75.0"
        if artifact.count(before) != 1:
            raise RuntimeError("Expected exactly one compiled approval threshold")
        mutant = artifact.replace(before, b"extracted['score'] > 75.0", 1)
        (installed / "regression.py").write_bytes(mutant)
        regression = json.loads(
            run_module(
                "hsf.cli",
                ["goldens", "regression.py", "prooflab"],
                installed,
                expected_exit=1,
            )
        )
    expected_cases = len(cases.read_text(encoding="utf-8").splitlines())
    counts = baseline["n"], baseline["correct"], regression["n"], regression["correct"]
    divergence = {
        "case_id": boundary["case_id"],
        "expected": boundary["expected"],
        "got": {"status": "DENIED", "reason": "Below Threshold"},
    }
    if (
        [sha256(path.read_bytes()).hexdigest() for path in (spec, cases)]
        != input_hashes
        or counts
        != (expected_cases, expected_cases, expected_cases, expected_cases - 1)
        or regression["first_divergence"] != divergence
    ):
        raise RuntimeError(
            "Staged artifact acceptance did not isolate the threshold regression"
        )
    receipt = {
        "schema": CHALLENGE_SCHEMA,
        "feature": "prooflab",
        "brick": "hsf",
        "stage": "artifact_acceptance",
        "passed": True,
        "mutants_total": 1,
        "mutants_killed": 1,
        "spec_file_sha256": input_hashes[0],
        "goldens_sha256": input_hashes[1],
        "artifact_sha256": digest,
        "compiler_artifact_sha256": compile_evidence["artifact_sha"],
        "compile_receipt_sha256": sha256(compile_receipt.read_bytes()).hexdigest(),
        "mutant_sha256": sha256(mutant).hexdigest(),
        "cases_passed": baseline["correct"],
        "divergence": regression["first_divergence"],
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="prooflab-e2e-") as temp:
        root = Path(temp)
        shutil.copytree(EXAMPLE, root, dirs_exist_ok=True)
        challenges = root / ".factory" / "challenges"
        challenges.mkdir(parents=True)
        run_module(
            "specline.cli",
            [
                "challenge",
                "prooflab",
                "--root",
                str(root),
                "--out",
                str(challenges / "specline.json"),
            ],
            root,
        )
        run_module(
            "forgeline.cli",
            [
                "challenge",
                "prooflab",
                str(root / "prooflab.ssat.yaml"),
                "--root",
                str(root),
                "--out",
                str(challenges / "forgeline.json"),
            ],
            root,
        )
        run_module("hsf.cli", ["init", "prooflab"], root)
        decision_artifact = challenge_decision_artifact(
            root, challenges / "hsf-artifact.json"
        )
        run_module(
            "hsf.cli",
            [
                "challenge",
                "specs/prooflab.yaml",
                "--output",
                str(challenges / "hsf.json"),
            ],
            root,
        )
        run_module(
            "prestige_design.cli",
            [
                "challenge",
                str(root / "prooflab.html"),
                "--purpose",
                "developer",
                "--workflow",
                "product",
                "--feature",
                "prooflab",
                "--out",
                str(challenges / "prestige.json"),
            ],
            root,
        )
        run_module(
            "prestige_design.cli",
            [
                "tokens",
                "lint",
                str(root / "prooflab.html"),
                "--design",
                str(root / "DESIGN.md"),
                "--strict",
            ],
            root,
        )
        run_module(
            "prestige_design.cli",
            [
                "verify-tokens",
                str(root / "prooflab.html"),
                "--design",
                str(root / "DESIGN.md"),
                "--out",
                str(challenges / "prestige-tokens.json"),
            ],
            root,
        )

        ensure_layout(root)
        for brick, filename, stage in (
            ("specline", "specline.json", "challenge"),
            ("forgeline", "forgeline.json", "challenge"),
            ("hsf", "hsf.json", "challenge"),
            ("hsf", "hsf-artifact.json", "artifact_acceptance"),
            ("prestige", "prestige.json", "challenge"),
            ("prestige", "prestige-tokens.json", "design_tokens"),
        ):
            challenge = challenges / filename
            Receipt(
                module=brick,
                stage=stage,
                feature="prooflab",
                ok=json.loads(challenge.read_text())["passed"],
                outputs={"paths": [str(challenge)]},
            ).write(root)
        trace = build_trace(root, "prooflab")
        factory_challenge = challenge_trace(root / trace["trace_path"], root=root)
        factory_path = challenges / "factoryline.json"
        factory_path.write_text(
            json.dumps(factory_challenge, indent=2), encoding="utf-8"
        )
        challenge_paths = sorted(challenges.glob("*.json"))
        passport = build_passport(
            root, "prooflab", root / trace["trace_path"], challenge_paths
        )
        result = verify_passport(Path(passport["paths"]["json"]))
        if not result["valid"]:
            raise RuntimeError(json.dumps(result, indent=2))
        print(
            json.dumps(
                {
                    "verified": True,
                    "source_revision": run(
                        ["git", "rev-parse", "HEAD"], EXAMPLE.parents[1]
                    ).strip(),
                    "prooflab_runner_sha256": sha256(
                        Path(__file__).read_bytes()
                    ).hexdigest(),
                    "decision_artifact": decision_artifact,
                    "trace_nodes": passport["trace_nodes"],
                    "challenge_stages": [
                        f"{item['brick']}:{item['stage']}"
                        for item in passport["challenges"]
                    ],
                    "mermaid": passport["paths"]["mermaid"],
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
