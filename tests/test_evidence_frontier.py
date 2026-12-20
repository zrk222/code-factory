from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from factoryline.evidence_frontier import (
    EvidenceFrontierError,
    plan_evidence_frontier,
    verify_evidence_frontier,
)
from factoryline.cli import main
from factoryline.proofsearch import evaluate_proofsearch

from test_e2e_proof import (
    _candidate_continuous_proof as _candidate,
    _plan_continuous_proof as _plan,
    _request as _proofsearch_request,
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluation(root: Path) -> Path:
    plan = _plan(root)
    request = _proofsearch_request(
        root,
        plan,
        [
            _candidate(root, "repair-a", risk=4, lines=9),
            _candidate(root, "repair-b", risk=5, lines=10),
            _candidate(root, "repair-c", risk=6, lines=11),
        ],
    )
    output = root / ".factory" / "proofsearch" / "comparison.evaluation.json"
    evaluate_proofsearch(root, request, output)
    return output


def _request(
    root: Path, evaluation: Path, experiments: list[dict], maximum: int = 8
) -> Path:
    value = {
        "schema": "factory.evidence-frontier-request.v1",
        "evaluation": {
            "path": evaluation.relative_to(root).as_posix(),
            "sha256": _sha(evaluation),
        },
        "max_experiments": maximum,
        "experiments": experiments,
    }
    path = root / "frontier.request.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _experiment(
    identifier: str,
    predictions: dict[str, str],
    *,
    elapsed: int | None = None,
    root: Path | None = None,
) -> dict:
    measurement = None
    if elapsed is not None:
        assert root is not None
        receipt = root / f"{identifier}.measurement.json"
        receipt.write_text(
            json.dumps({"historical": True, "elapsed_ms": elapsed}), encoding="utf-8"
        )
        measurement = {
            "elapsed_ms": elapsed,
            "receipt": {
                "path": receipt.relative_to(root).as_posix(),
                "sha256": _sha(receipt),
            },
        }
    return {
        "experiment_id": identifier,
        "kind": "test",
        "description": f"Run {identifier} only.",
        "predictions": predictions,
        "measurement": measurement,
    }


def test_frontier_selects_largest_separation_then_measured_elapsed_and_seals_output(
    tmp_path: Path,
):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "b-slower",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                elapsed=90,
                root=tmp_path,
            ),
            _experiment(
                "a-faster",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                elapsed=40,
                root=tmp_path,
            ),
            _experiment(
                "low-value",
                {"repair-a": "pass", "repair-b": "pass", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    output = tmp_path / ".factory" / "proofsearch" / "comparison.frontier.json"

    result = plan_evidence_frontier(tmp_path, request, output)

    assert result["marker"] == "EVIDENCE_FRONTIER_NEXT_EXPERIMENT_SELECTED"
    assert result["next_experiment"] == "a-faster"
    assert [item["experiment_id"] for item in result["experiments"]] == [
        "a-faster",
        "b-slower",
        "low-value",
    ]
    assert result["experiments"][0]["separation_count"] == 2
    assert result["savings"] == {
        "elapsed_ms": None,
        "tokens": None,
        "cost_usd": None,
        "productivity": None,
        "evidence": "unavailable",
    }
    assert all(value is False for value in result["authority"].values())
    assert verify_evidence_frontier(tmp_path, output)["valid"] is True


def test_frontier_halts_when_no_experiment_discriminates(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "same",
                {"repair-a": "pass", "repair-b": "pass", "repair-c": "unknown"},
                root=tmp_path,
            ),
        ],
    )

    result = plan_evidence_frontier(tmp_path, request, tmp_path / "frontier.json")

    assert result["marker"] == "EVIDENCE_FRONTIER_NO_DISCRIMINATING_EXPERIMENT"
    assert result["next_experiment"] is None
    assert result["decision"] == "no_discriminating_experiment"


def test_frontier_rejects_prediction_drift_and_evaluation_tampering(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    bad = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "incomplete", {"repair-a": "pass", "repair-b": "fail"}, root=tmp_path
            ),
        ],
    )
    with pytest.raises(EvidenceFrontierError) as prediction_error:
        plan_evidence_frontier(tmp_path, bad, tmp_path / "frontier.json")
    assert prediction_error.value.code == "EVIDENCE_FRONTIER_PREDICTION_INVALID"

    good = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    evaluation.write_text("{}", encoding="utf-8")
    with pytest.raises(EvidenceFrontierError) as tamper_error:
        plan_evidence_frontier(tmp_path, good, tmp_path / "frontier.json")
    assert tamper_error.value.code == "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH"


def test_frontier_verification_detects_changed_bound_evaluation(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    output = tmp_path / "frontier.json"
    plan_evidence_frontier(tmp_path, request, output)
    evaluation.write_text(
        evaluation.read_text(encoding="utf-8") + " ", encoding="utf-8"
    )

    result = verify_evidence_frontier(tmp_path, output)

    assert result["valid"] is False
    assert result["marker"] == "EVIDENCE_FRONTIER_INVALID"
    assert any(
        "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH" in item for item in result["errors"]
    )


def test_frontier_cli_plans_and_verifies_without_execution(tmp_path: Path, capsys):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    frontier = tmp_path / ".factory" / "proofsearch" / "comparison.frontier.json"

    assert (
        main(
            [
                "proofsearch",
                "frontier",
                "plan",
                str(request),
                "--root",
                str(tmp_path),
                "--out",
                str(frontier),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["next_experiment"] == "targeted"
    assert (
        main(
            [
                "proofsearch",
                "frontier",
                "verify",
                str(frontier),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["marker"] == "EVIDENCE_FRONTIER_VERIFIED"


def test_frontier_shared_writer_preserves_atomic_replace_failure_cleanup(
    tmp_path, monkeypatch
):
    import ast
    import inspect
    import os
    import factoryline.evidence_frontier as frontier
    import factoryline.proofsearch as search

    assert frontier._write is search._write
    owners = [
        module
        for module in (frontier, search)
        for n in ast.parse(inspect.getsource(module)).body
        if isinstance(n, ast.FunctionDef) and n.name == "_write"
    ]
    assert owners == [frontier]
    target = tmp_path / "nested" / "receipt.json"
    frontier._write({"z": "é", "a": 1}, target)
    before = target.read_bytes()
    assert before == '{\n  "a": 1,\n  "z": "é"\n}\n'.replace("\n", os.linesep).encode(
        "utf-8"
    )

    def refused_replace(self, destination):
        raise OSError("controlled replacement failure")

    monkeypatch.setattr(Path, "replace", refused_replace)
    with pytest.raises(OSError, match="controlled replacement failure"):
        frontier._write({"new": True}, target)
    assert target.read_bytes() == before
    assert list(target.parent.glob(".*.tmp")) == []


def test_frontier_ranks_only_the_bytes_verified(tmp_path, monkeypatch):
    from factoryline import evidence_frontier as frontier

    path = _evaluation(tmp_path)
    ref = {"path": path.relative_to(tmp_path).as_posix(), "sha256": _sha(path)}
    original = frontier.read_bounded
    reads = 0

    def replace_after_read(handle, limit):
        nonlocal reads
        data = original(handle, limit)
        if Path(handle.name) == path.resolve():
            reads += 1
            path.write_bytes(b"{}")
        return data

    monkeypatch.setattr(frontier, "read_bounded", replace_after_read)
    value, binding, eligible = frontier._evaluation(tmp_path.resolve(), ref)
    assert reads == 1
    assert value["schema"] == frontier.EVALUATION_SCHEMA
    assert binding == ref
    assert eligible == ["repair-a", "repair-b", "repair-c"]
    with pytest.raises(EvidenceFrontierError) as exc:
        frontier._evaluation(tmp_path.resolve(), ref)
    assert exc.value.code == "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH"


def test_proof_reads_bound_oversized_files_and_keep_error_contract(tmp_path):
    from factoryline import proofsearch, evidence_frontier

    path = tmp_path / "large.json"
    size = proofsearch.MAX_SOURCE_BYTES
    path.write_bytes(b"{}" + b" " * (size - 2))
    assert proofsearch._load(path) == evidence_frontier._load(path) == {}
    with path.open("ab") as handle:
        handle.write(b" ")
    for module, err, code in [
        (proofsearch, proofsearch.ProofSearchError, "PROOFSEARCH"),
        (evidence_frontier, EvidenceFrontierError, "EVIDENCE_FRONTIER"),
    ]:
        with pytest.raises(err) as exc:
            module._load(path)
        assert exc.value.code == code + "_SOURCE_UNREADABLE"
