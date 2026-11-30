import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import arm_r  # noqa: E402


def write(path, value):
    path.write_text(json.dumps(value))


def test_decision_rule_needs_coverage_and_precision():
    tiers = {"hit_cases": 4, "tp": 13, "fp": 10, "precision": 0.565}
    assert (
        arm_r.decide({"hit_cases": 12, "tp": 32, "fp": 12, "precision": 0.727}, tiers)
        == "met"
    )
    assert (
        arm_r.decide({"hit_cases": 6, "tp": 32, "fp": 12, "precision": 0.727}, tiers)
        == "not met"
    )
    assert (
        arm_r.decide({"hit_cases": 12, "tp": 30, "fp": 40, "precision": 0.43}, tiers)
        == "not met"
    )
    assert (
        arm_r.decide({"hit_cases": 12, "tp": 2, "fp": 1, "precision": 0.67}, tiers)
        == "inconclusive"
    )
    assert (
        arm_r.decide(
            {"hit_cases": 12, "tp": 9, "fp": 1, "precision": 0.9},
            {**tiers, "hit_cases": 1},
        )
        == "inconclusive"
    )


def test_parts_and_verifier_fail_closed(tmp_path):
    items = [{"item": f"i{n}", "line": 1} for n in range(70)]
    write(
        tmp_path / "packet.json",
        {"schema": "s", "cohort": "c", "instructions": "x", "items": items},
    )
    assert arm_r.parts(tmp_path)["parts"] == 2
    _, sha = arm_r.arm_g_json(tmp_path / "packet.json")
    labels = [
        {"item": f"i{n}", "verdict": "TP", "reason": f"line of i{n}"} for n in range(64)
    ]
    write(
        tmp_path / "arm-r" / "verifier-R1.json",
        {"packet_sha256": sha, "labels": labels},
    )
    write(
        tmp_path / "arm-r" / "verifier-R2.json",
        {"packet_sha256": sha, "labels": labels[:3]},
    )
    verdicts = arm_r.verifier(tmp_path, sha, arm_r.arm_g_index(items))
    assert sum(v == "TP" for v in verdicts.values()) == 64
    assert sum(v is None for v in verdicts.values()) == 6


def test_read_out_counts_cases_and_unclear():
    key = {
        "a": {"case": "C1", "on_fix_hunk": True},
        "b": {"case": "C1", "on_fix_hunk": False},
        "c": {"case": "C2", "on_fix_hunk": True},
    }
    final = {"a": "TP", "b": "FP", "c": "UNCLEAR"}
    out = arm_r.read_out(["a", "b", "c"], key, final, scored=10)
    assert (out["tp"], out["fp"], out["hit_cases"], out["tp_hit_cases"]) == (1, 1, 2, 1)
    assert arm_r.read_out(["a", "b", "c"], key, final, 10, unclear_fp=True)["fp"] == 2
