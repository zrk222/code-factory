import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

import pytest

from factoryline.evidence_frontier import rank_source_spans
from factoryline.senior_assurance import evaluate_source_bound_recall

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from factoryline.benchmark_lab import (
    BenchmarkError,
    CLEAN_FINDING,
    SCHEMA,
    evaluate_benchmark,
    validate_benchmark_manifest,
    run_public_benchmark,
)
from factoryline.context_efficiency import (
    EXPERIMENT_SCHEMA,
    context_efficiency_status,
    evaluate_context_experiment,
    record_context_experiment,
)

_gain = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/verify_precision_gain.py")
)


def test_paired_study_rejects_changed_receipt_before_opening_evidence(tmp_path, capsys):
    receipt = tmp_path / "paired.json"
    receipt.write_bytes(b"{}")
    expected = hashlib.sha256(receipt.read_bytes()).hexdigest()
    receipt.write_bytes(b"invalid JSON")
    absent = tmp_path / "missing"
    with pytest.raises(ValueError, match="Unexpected paired receipt digest"):
        _gain["audit_paired_study"](receipt, absent, absent, expected)
    with pytest.raises(SystemExit) as failed:
        _gain["study_main"](
            [
                "audit",
                str(receipt),
                str(absent),
                str(absent),
                "--receipt-sha256",
                expected,
            ]
        )
    assert failed.value.code == 2
    assert "Invalid or missing study evidence" in capsys.readouterr().err
    assert not absent.exists()


def test_study_read_handoff_is_exact_and_bounded(tmp_path):
    def pin(x):
        return hashlib.sha256(x.encode()).hexdigest()

    def freeze(name, data):
        path = tmp_path / name
        path.write_bytes(_gain["_study_json"](data, sort=True))
        return str(path), hashlib.sha256(path.read_bytes()).hexdigest()

    ids = ["case-1", "case-2"]
    cohort, runner, out = pin("scope"), pin("runner"), pin("output")
    roster = [
        dict(
            id=pin(i),
            case_ref=_gain["_case_ticket"](cohort, i),
            input_sha256=pin(i + " bytes"),
        )
        for i in ids
    ]
    dispatch = dict(
        schema="factory.blind-dispatch.v1",
        cohort_sha256=cohort,
        runner_sha256=runner,
        role="hunter",
        start_ms=100,
        deadline_ms=200,
        items=roster,
    )
    path, sha = freeze("dispatch.json", dispatch)
    log = dict(
        schema="factory.blind-read-log.v1",
        dispatch_sha256=sha,
        output_sha256=out,
        runner_sha256=runner,
        items=[
            dict(id=r["id"], input_sha256=r["input_sha256"], read_ms=199)
            for r in reversed(roster)
        ],
    )
    verify = _gain["_verify_study_reads"]

    def audit(value):
        return verify((path, sha, *freeze("log.json", value)), ids, cohort, runner, out)

    assert audit(log)["acknowledgements"] == 2
    name = "caller-verdicts-v4.json"
    _, artifact_hash = freeze(name, log["items"])
    assert _gain["_study_file"](tmp_path, name, artifact_hash) == log["items"]
    garbled = b'[{"vote":1,"vote":2}]'
    (tmp_path / name).write_bytes(garbled)
    with pytest.raises(ValueError):
        _gain["_study_file"](tmp_path, name, hashlib.sha256(garbled).hexdigest())
    for key, val in (
        ("runner_sha256", pin("another")),
        ("dispatch_sha256", pin("other")),
        ("output_sha256", pin("old")),
        ("items", log["items"][:1]),
        ("items", log["items"] * 2),
        ("results", []),
    ):
        with pytest.raises(ValueError):
            audit({**log, key: val})
    for key, val in (
        ("read_ms", True),
        ("read_ms", 99),
        ("read_ms", 200),
        ("read_ms", 201),
        ("input_sha256", pin("other")),
        ("verdict", "TP"),
    ):
        tamper = copy.deepcopy(log)
        tamper["items"][0][key] = val
        with pytest.raises(ValueError):
            audit(tamper)
    f, h = freeze("valid.json", log)
    for bad in [(path, pin("wrong"), f, h), (path, sha, f, pin("wrong"))]:
        with pytest.raises(ValueError, match="digest"):
            verify(bad, ids, cohort, runner, out)


def test_study_case_trace_preserves_scope_and_no_credit():
    seen = {
        "first-private": dict(
            hunter={"hit": True}, baseline={"hit": False}, sink={"hit": True}
        )
    }
    cases = {"first-private": {}, "missing-private": {}}
    origin = dict(
        case="first-private",
        true=True,
        agreed=False,
        fix_hunk=True,
        first_pass=False,
        path="private-path",
        id="private-line",
        label="TP",
    )
    receipt = dict(
        M2=dict(hunter={"hits": 1}, union={"hits": 1}),
        M3=dict(baseline={"hits": 0}, sink_coverage={"hits": 1}),
    )

    def trace():
        return _gain["_study_traces"](cases, seen, [], [origin], receipt, "a" * 64)

    one = trace()
    assert one == trace() and one["scoring_authority"] is False
    rows = one["cases"]
    assert len(rows) == len(
        {r["case_ref"] for r in rows}
    ) == 2 and "private" not in json.dumps(rows)
    reviewed = next(r for r in rows if r["evaluation"] == "OBSERVED")
    assert (
        reviewed["v4"]["labelled_cases"] == 1
        and reviewed["v4"]["second_pass_lines"] == 1
    )
    assert reviewed["v2"]["confirmed_cases"] == 0
    assert next(r for r in rows if r["evaluation"] == "MISSING")["v4"] is None
    assert (
        one["trace_sha256"]
        == hashlib.sha256(_gain["_study_json"](rows, sort=True)).hexdigest()
    )
    for value in (1, None, False):
        seen["first-private"]["hunter"]["hit"] = value
        with pytest.raises(ValueError):
            trace()
    seen["first-private"]["hunter"]["hit"] = True
    origin["case"] = "missing-private"
    with pytest.raises(ValueError):
        trace()
    origin["case"] = "first-private"
    receipt["M2"]["union"]["hits"] = 2
    with pytest.raises(ValueError):
        trace()


def test_study_observer_reconciles_registered_funnel(tmp_path, capsys):
    root = Path(__file__).resolve().parents[1]
    evidence = root / "docs/evidence"
    receipt = evidence / "heldout-recall-result-q15-2023q23.json"
    pin = "6c085d778b4b177c44e15f593988f54df561ebf498580c07bf819e3890009fad"
    argv = ["funnel", str(receipt), str(evidence), "--receipt-sha256", pin]
    assert _gain["study_main"](argv) == 0
    summary = json.loads(capsys.readouterr().out)
    assert (
        summary["qualification"] == "aggregate_only"
        and not summary["scoring_authority"]
    )
    assert summary["registered"] == 60 and summary["unique_lines"] == 182
    assert summary["lead_cases"] == dict(
        baseline=6, sink_coverage=25, hunter=45, union=51
    )
    assert summary["paired_confirmed"] == dict(both=24, gained=9, lost=0, neither=27)
    assert summary["v4"]["labelled_cases"] == 31
    assert summary["v4"]["joint_tp_lines"] == 149
    assert summary["v4"]["unclear"] == 1
    goals = summary["v4"]["goals"]
    assert goals["minimum_cases_over_80_percent"] == 49
    assert goals["additional_cases_without_losses"] == 18
    assert (
        not goals["case_rate_over_80_percent"]
        and goals["line_precision_at_least_95_percent"]
    )
    check = _gain["_study_goals"]
    assert not check(96, 120, 80, 100)["line_precision_over_80_percent"]
    assert check(96, 120, 0, 0)["line_precision_at_least_95_percent"] is None
    assert check(97, 120, 95, 100)["case_rate_over_80_percent"]
    assert summary["v4"]["precision"] == pytest.approx(172 / 180)
    assert summary["v4"]["labelled_case_rate"] == pytest.approx(31 / 60)
    assert summary["v4"]["unconfirmed_lead_cases"] == 12
    assert summary["v2"]["unconfirmed_lead_cases"] == 21
    assert summary["v4"]["confirmed_cases"] == 33
    assert _gain["_half_error_targets"](1, 3, 2, 3)["precision_floor"] == 1
    with pytest.raises(ValueError, match="digest"):
        _gain["study_funnel"](receipt, evidence, "0" * 64)

    raw = json.loads(receipt.read_bytes())
    for path, value in (
        ("primary.PREC.v4_all.labels", {"TP": 172, "FP": 6, "UNCLEAR": 2}),
        ("primary.PREC.v4_all.rate", 1.0),
        ("primary.PREC.v2_only.rate", True),
        ("primary.denominator", 60.0),
        ("stages.v4.caller.TP", 14),
        ("stages.v4.falsify.UNCLEAR", None),
        ("stages.v2.verify.FP", -1),
        ("stages.labelling.lines", 183),
        ("primary.PREC.both.tp", 121),
        ("primary.PREC.v4_only.labels.UNCLEAR", True),
        ("funnel.v4.lost.verify_fp", 6),
        ("primary.labelled_recall_v4.of", 58),
        ("primary.v2_only_cases", [raw["primary"]["v4_only_cases"][0]]),
        ("cases_without_evaluation_row", 1),
        ("M2.union.hits", 44),
        ("M3.baseline.of", 59),
    ):
        sample = copy.deepcopy(raw)
        keys = path.split(".")
        target = sample
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
        bad = tmp_path / "altered.json"
        bad.write_text(json.dumps(sample), encoding="utf8")
        with pytest.raises(ValueError):
            _gain["study_funnel"](
                bad, evidence, hashlib.sha256(bad.read_bytes()).hexdigest()
            )


def test_blind_overlap_compares_unique_cases_and_counts_all_tokens(tmp_path, capsys):
    packet = dict(
        schema="factory.blind-overlap.v1",
        cases=["one", "two", "three"],
        arms=[
            dict(id=name, cases=["one", "two", "three"], items=ids, tokens=10)
            for name, ids in (
                ("A", ["shared", "wrong"]),
                ("B", ["shared", "extra"]),
                ("C", ["unclear"]),
            )
        ],
        labels=[
            dict(id=item, case=case, label=label, hit=True)
            for item, case, label in (
                ("shared", "one", "TP"),
                ("extra", "two", "TP"),
                ("wrong", "three", "FP"),
                ("unclear", "three", "UNCLEAR"),
            )
        ],
    )
    path = tmp_path / "blind.json"
    path.write_text(json.dumps(packet), encoding="utf8")
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    assert _gain["study_main"](["overlap", str(path), "--packet-sha256", pin]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (
        len(result["comparisons"]) == 7
        and result["qualification"] == "descriptive_only"
    )
    union = result["comparisons"][-1]
    assert union["duplicate_lines"] == 1 and union["tokens"] == 30
    assert union["paired_vs_reference"] == dict(gained=1, lost=0, retained=1, neither=1)
    assert result["comparisons"][2]["paired_vs_reference"]["lost"] == 1
    assert union["labelled_cases"] == 2 and union["precision"] == 0.5
    assert union["unclear"] == 1 and union["recall"] == pytest.approx(2 / 3)
    assert _gain["_half_error_targets"](31, 60, 172, 180) == dict(
        minimum_hits=46,
        maximum_non_tp_at_same_volume=4,
        precision_floor=pytest.approx(176 / 180),
    )
    packet["arms"].pop()
    packet["labels"].pop()
    packet["arms"][0]["items"] = []
    packet["labels"].pop()
    path.write_text(json.dumps(packet), encoding="utf8")
    compare = _gain["compare_study_overlap"]
    with pytest.raises(ValueError, match="digest mismatch"):
        compare(path, pin)
    assert (
        compare(path, hashlib.sha256(path.read_bytes()).hexdigest())["comparisons"][0][
            "precision"
        ]
        is None
    )
    for key, value in (
        ("cases", ["one"]),
        ("tokens", True),
        ("items", ["extra", "extra"]),
        ("items", ["absent"]),
    ):
        bad = json.loads(json.dumps(packet))
        bad["arms"][0][key] = value
        path.write_text(json.dumps(bad), encoding="utf8")
        with pytest.raises(ValueError):
            compare(path, hashlib.sha256(path.read_bytes()).hexdigest())


def test_study_review_order(tmp_path):
    digest = "a" * 64
    first = {
        "schema": "factory.lead-hunter-confirmed.v2",
        "inputs": {"packets": digest, "score": digest},
        "hunter": "v5",
        "consensus": False,
        "unreadable_cases": [],
        "needs_caller": 6,
        "labels": {"UNCLEAR": 6},
        "needs_caller_lines": [
            {
                "id": str(i),
                "case": name,
                "path": "private",
                "line": 5,
                "fix_hunk": i % 2 == 0,
            }
            for i, name in enumerate("aaabcc")
        ],
    }
    body = dict(stage="elephant", path="private", line=5)
    packets = [
        {
            **body,
            "parent_id": str(i),
            "id": _gain["digest"](
                _gain["_study_json"](["caller", digest, str(i), body])
            ),
        }
        for i in range(6)
    ]
    a, b = tmp_path / "first.json", tmp_path / "packets.json"
    a.write_bytes(_gain["_study_json"](first))
    batch = {
        "schema": "factory.lead-router-packets.v1",
        "stage": "elephant",
        "pass": 2,
        "hunter": "v5",
        "unreadable_cases": [],
        "unreadable_lines": [],
        "manifest_cases_sha256": digest,
        "inputs": {
            "confirmed": _gain["digest"](a.read_bytes()),
            "packets": digest,
            "score": digest,
        },
        "packets": packets,
    }
    b.write_bytes(_gain["_study_json"](batch))
    result = _gain["study_review_order"](a, b)
    assert result["order"] == [packets[i]["id"] for i in [0, 3, 4, 1, 5, 2]]
    assert "private" not in str(result)
    saved = tmp_path / "schedule.json"
    saved.write_bytes(_gain["_study_json"](result))
    pin = _gain["digest"](saved.read_bytes())
    verify = _gain["verify_study_order"]
    assert verify(a, b, saved, pin)["required"] == 6
    saved.write_bytes(_gain["_study_json"]({**result, "order": result["order"][::-1]}))
    for bad_pin in [pin, _gain["digest"](saved.read_bytes())]:
        with pytest.raises(ValueError):
            verify(a, b, saved, bad_pin)
    for changes in (
        {"unreadable_lines": ["omitted"]},
        {"unreadable_cases": None},
        {"hunter": "v3"},
        {"inputs": {**batch["inputs"], "score": "c" * 64}},
    ):
        with pytest.raises(ValueError):
            _gain["_caller_order"](
                first, {**batch, **changes}, batch["inputs"]["confirmed"]
            )
    for row in first["needs_caller_lines"]:
        row["fix_hunk"] = not row["fix_hunk"]
    a.write_bytes(_gain["_study_json"](first))
    with pytest.raises(ValueError):
        _gain["study_review_order"](a, b)
    batch["inputs"]["confirmed"] = _gain["digest"](a.read_bytes())
    assert (
        _gain["_caller_order"](first, batch, batch["inputs"]["confirmed"])
        == result["order"]
    )
    for changes in ({"extra": 1}, {"parent_id": "1"}, {"id": packets[1]["id"]}):
        changed = copy.deepcopy(batch)
        changed["packets"][0].update(changes)
        with pytest.raises(ValueError):
            _gain["_caller_order"](first, changed, batch["inputs"]["confirmed"])
    packets.pop()
    with pytest.raises(ValueError):
        _gain["_caller_order"](first, batch, batch["inputs"]["confirmed"])


def test_order_control_matches_exhaustive_permutations():
    from itertools import permutations, product, zip_longest

    pending = {i: {"case": name} for i, name in enumerate("aaabbc")}
    rows = [
        dict(id=i, case=x["case"], true=i in (1, 3, 5), fix_hunk=True)
        for i, x in pending.items()
    ]
    rows += [dict(id=6, case="c", true=True, fix_hunk=True)]
    groups = [[0, 1, 2], [3, 4], [5]]
    uniform = list(permutations(pending))
    balanced = [
        [i for wave in zip_longest(*order) for i in wave if i is not None]
        for internal in product(*(permutations(g) for g in groups))
        for order in permutations(internal)
    ]
    for n in range(7):
        expected = _gain["_order_control"](pending, rows, n)
        for mode, orders in [("uniform", uniform), ("balanced", balanced)]:
            distinct = [
                len({pending[i]["case"] for i in order[:n]}) for order in orders
            ]
            hits = [1 + int(1 in order[:n]) + int(3 in order[:n]) for order in orders]
            assert expected[mode + "_cases_reviewed"] == round(
                statistics.mean(distinct), 6
            )
            assert expected[mode + "_labelled_cases"] == round(statistics.mean(hits), 6)
    assert _gain["_order_control"]({}, rows, 0)["balanced_cases_reviewed"] == 0


def test_study_counts_preserve_losses_and_unclear_lines():
    def line(case, label="TP", hit=True):
        return dict(
            case=case, label=label, true=label == "TP", agreed=False, fix_hunk=hit
        )

    before = [line("a"), line("a"), line("b")]
    after = [line("a"), line("b", "UNCLEAR"), line("c"), line("d", hit=False)]
    assert _gain["_study_paired"](before, after) == dict(gained=1, lost=1, retained=1)
    assert _gain["_study_counts"](after) == dict(
        lines=4,
        true_lines=3,
        unclear=1,
        agreed_true_lines=0,
        confirmed_cases=3,
        labelled_cases=2,
        agreed_cases=0,
    )
    assert _gain["_study_targets"](
        dict(lines=180, true_lines=172, labelled_cases=31), 60
    ) == dict(
        target_cases=42,
        additional_distinct_cases=11,
        minimum_additional_true_lines=11,
        max_other_lines_at_minimum=1,
    )
    assert (
        _gain["_study_targets"](dict(lines=100, true_lines=90, labelled_cases=43), 61)[
            "minimum_additional_true_lines"
        ]
        == 100
    )


def test_frozen_selection_evaluation_binds_roster_key_and_outputs(tmp_path):
    digest = _gain["digest"]
    repos = [f"{index:032x}" for index in range(4)]
    positive, other = "a" * 32, "b" * 32
    packet = {
        "schema": "factory.selection-packets.v1",
        "repositories": [
            {"repo_id": repo, "options": [positive, other]} for repo in repos
        ],
    }
    key = {
        "schema": "factory.selection-answer-key.v1",
        "repositories": [{"repo_id": repo, "positives": [positive]} for repo in repos],
    }

    def save(name, value):
        path = tmp_path / name
        raw = json.dumps(value).encode()
        path.write_bytes(raw)
        return path, digest(raw)

    packet_path, packet_sha = save("packet.json", packet)
    key_path, key_sha = save("key.json", key)
    pin = dict(
        provider="fixture",
        model="fixture-2026-12-14",
        revision="2026-12-14",
        prompt_sha256="f" * 64,
    )
    roles = {
        role: pin
        for role in (
            "hunter",
            "verify",
            "caller",
            "falsify",
            "labeller_a",
            "labeller_b",
            "adjudicator",
        )
    }
    model_roles = {"baseline": roles, "candidate": roles}
    plan = dict(
        schema="factory.frozen-selection-plan.v1",
        packets_sha256=packet_sha,
        answer_key_sha256=key_sha,
        max_selected_per_repository=1,
        registered_roles=model_roles,
    )
    plan_path, plan_sha = save("plan.json", plan)
    output = dict(
        schema="factory.frozen-selection-outputs.v1",
        registration_sha256=plan_sha,
        packets_sha256=packet_sha,
        observed_roles=copy.deepcopy(model_roles),
        arms={
            "baseline": [],
            "candidate": [
                dict(
                    repo_id=repos[0],
                    status="completed",
                    selected=[positive],
                    reported=[positive],
                ),
                dict(
                    repo_id=repos[1],
                    status="completed",
                    selected=[positive],
                    reported=[],
                ),
                dict(repo_id=repos[2], status="error", selected=[], reported=[]),
            ],
        },
    )
    output_path, output_sha = save("output.json", output)
    score = _gain["score_frozen_selections"]
    args = (plan_path, packet_path, output_path, key_path, plan_sha)
    report = score(*args, output_sha)["arms"]
    candidate = report["candidate"]
    assert candidate["registered_repositories"] == 4
    assert (candidate["completed"], candidate["errors"], candidate["missing"]) == (
        2,
        1,
        1,
    )
    assert candidate["completed_without_reports"] == 1
    assert candidate["selection"]["recall"] == 0.5
    assert candidate["downstream"]["recall"] == 0.25
    assert candidate["downstream"]["precision"] == 1.0
    assert report["baseline"]["downstream"]["precision"] is None
    with pytest.raises(ValueError, match="digest mismatch"):
        score(plan_path, packet_path, output_path, key_path, "f" * 64, output_sha)
    with pytest.raises(ValueError, match="digest mismatch"):
        score(*args, "f" * 64)
    key["repositories"][0]["positives"] = [other]
    save("key.json", key)
    with pytest.raises(ValueError, match="digest mismatch"):
        score(*args, output_sha)
    output["observed_roles"]["candidate"]["verify"]["revision"] = "2026-12-15"
    _, changed_sha = save("output.json", output)
    with pytest.raises(ValueError, match="Changed role"):
        score(*args, changed_sha)
    packet["repositories"][0]["answer_hint"] = positive
    with pytest.raises(ValueError, match="Unexpected opaque roster metadata"):
        _gain["_selection_rosters"](packet, key)


def test_prospective_study_pins_require_observed_roles():
    roles = (
        "hunter",
        "verify",
        "caller",
        "falsify",
        "labeller_a",
        "labeller_b",
        "adjudicator",
    )
    pin = dict(
        provider="test",
        model="fixture-2026-12-14",
        revision="2026-12-14",
        prompt_sha256="a" * 64,
    )
    registered = {arm: {role: dict(pin) for role in roles} for arm in ("v2", "v4")}
    plan = dict(schema="factory.recall-heldout-plan.v2", registered_roles=registered)
    observed = copy.deepcopy(registered)
    verify = _gain["_study_registered_roles"]
    assert set(verify(plan, {"observed_roles": observed})) == {"v2", "v4"}
    assert verify({"schema": "factory.recall-heldout-plan.v1"}, {}) is None
    with pytest.raises(KeyError):
        verify(plan, {})
    observed["v4"]["verify"]["revision"] = "2026-12-15"
    with pytest.raises(ValueError, match="Changed role"):
        verify(plan, {"observed_roles": observed})
    registered["v4"]["verify"]["model"] = "fixture-latest"
    with pytest.raises(ValueError, match="Unpinned role model"):
        verify(plan, {"observed_roles": registered})


def test_signed_human_calibration_requires_complete_bound_reviews(tmp_path):
    from base64 import urlsafe_b64encode

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from factoryline.enterprise_receipts import TRUST_ROOT_SCHEMA, sign_payload

    digest = _gain["digest"]
    queue_key, review_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    packet = tmp_path / "packet"
    packet.mkdir()
    ids = [f"{i:032x}" for i in range(60)]
    header = (",".join(_gain["_CALIBRATION_FIELDS"]) + "\n").encode()
    roster = header + "".join(f"{key},,,,\n" for key in ids).encode()
    labels = (
        header
        + "".join(
            f"{key},{'TP' if i < 57 else 'UNCLEAR'},reviewed,Ada,2026-12-14T12:00:00Z\n"
            for i, key in enumerate(ids)
        ).encode()
    )
    seed = "a" * 64
    custody = json.dumps(
        dict(
            mapping={key: f"item-{i}" for i, key in enumerate(ids)},
            seed=seed,
            source_sha256="b" * 64,
        )
    ).encode()
    protocol = dict(
        separate_calibration=dict(
            custodian_commitment=digest(custody),
            seed_commitment=digest(bytes.fromhex(seed)),
            source_sha256="b" * 64,
        )
    )
    assets = {
        "calibration-60.csv": roster,
        "protocol.json": json.dumps(protocol).encode(),
        "public.ed25519": queue_key.public_key().public_bytes_raw(),
        "README.txt": b"fixture",
    }
    for name, payload in assets.items():
        (packet / name).write_bytes(payload)
    seal = "".join(
        f"{digest(payload)}  {name}\n" for name, payload in assets.items()
    ).encode()
    (packet / "SHA256SUMS").write_bytes(seal)
    (packet / "SHA256SUMS.sig").write_bytes(queue_key.sign(seal))
    trust = dict(
        schema=TRUST_ROOT_SCHEMA,
        keys=[
            dict(
                keyid="ada",
                identity="Ada",
                issuer="fixture",
                roles=["human-calibration-reviewer"],
                public_key=urlsafe_b64encode(review_key.public_key().public_bytes_raw())
                .decode()
                .rstrip("="),
            )
        ],
    )
    claims = dict(
        schema=_gain["_CALIBRATION_ATTESTATION"],
        purpose="independent-human-calibration",
        queue_sha256=digest(roster),
        labels_sha256=digest(labels),
        custodian_sha256=digest(custody),
        origin="human",
        reviewer="Ada",
    )
    signer = dict(
        payload_type=_gain["_CALIBRATION_PAYLOAD"],
        private_key_path=urlsafe_b64encode(review_key.private_bytes_raw()).rstrip(b"="),
        keyid="ada",
        identity="Ada",
        issuer="fixture",
    )

    def write(name, raw):
        path = tmp_path / name
        path.write_bytes(raw)
        return path

    files = [
        write("custodian.json", custody),
        write("labels.csv", labels),
        write(
            "attestations.json",
            json.dumps({"reviewers": [sign_payload(claims, **signer)]}).encode(),
        ),
        write("trust.json", json.dumps(trust).encode()),
    ]
    args = (packet, *files, digest(seal), digest(files[-1].read_bytes()))
    from types import SimpleNamespace

    prepared = _gain["_study_calibration_command"](
        SimpleNamespace(
            command="prepare-calibration", packet=packet, seal_sha256=digest(seal)
        )
    )
    assert prepared == _gain["prepare_human_calibration_pack"](packet, digest(seal))
    assert prepared["status"] == "AWAITING_HUMAN_CALIBRATION"
    assert prepared["reviewed"] == 0 and prepared["precision"] is None
    assert [row["id"] for row in prepared["review_items"]] == ids
    assert all(set(row) == {"id"} for row in prepared["review_items"])
    with pytest.raises(ValueError, match="seal digest"):
        _gain["prepare_human_calibration_pack"](packet, "0" * 64)
    score = _gain["score_study_calibration"]
    report = score(*args)
    assert report["precision"] == 0.95 and report["reviewed"] == 60
    assert report["wilson95"] == _gain["review_wilson"](57, 60)
    assert not report["point_target_met"] and report["precision_target"] == 0.98
    assert sum(report["counts"].values()) == report["reviewed"]
    with pytest.raises(ValueError, match="pinned trust root"):
        score(*args[:-1], None)
    files[1].write_bytes(labels.splitlines(keepends=True)[0])
    with pytest.raises(ValueError, match="all 60"):
        score(*args)
    files[1].write_bytes(labels)
    files[2].write_bytes(
        json.dumps(
            {"reviewers": [sign_payload({**claims, "origin": "model"}, **signer)]}
        ).encode()
    )
    with pytest.raises(ValueError, match="Unbound human"):
        score(*args)
    files[0].write_bytes(custody + b" ")
    with pytest.raises(ValueError, match="Custodian map"):
        score(*args)


@pytest.mark.parametrize("duplicate", ["identity", "key"])
def test_calibration_rejects_reviewer_aliases(duplicate):
    from base64 import urlsafe_b64encode

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from factoryline.enterprise_receipts import TRUST_ROOT_SCHEMA, sign_payload

    def encode(raw):
        return urlsafe_b64encode(raw).decode().rstrip("=")

    keys, attestations = [], []
    expected = {"schema": _gain["_CALIBRATION_ATTESTATION"], "origin": "human"}
    first_key = Ed25519PrivateKey.generate()
    for key_id, identity, key in [
        ("first", "Ada", first_key),
        (
            "second",
            "ADA" if duplicate == "identity" else "Bea",
            first_key if duplicate == "key" else Ed25519PrivateKey.generate(),
        ),
    ]:
        signer = dict(keyid=key_id, identity=identity, issuer="fixture")
        keys.append(
            dict(
                **signer,
                public_key=encode(key.public_key().public_bytes_raw()),
                roles=["human-calibration-reviewer"],
            )
        )
        attestations.append(
            sign_payload(
                {**expected, "reviewer": identity},
                payload_type=_gain["_CALIBRATION_PAYLOAD"],
                private_key_path=urlsafe_b64encode(key.private_bytes_raw()).rstrip(
                    b"="
                ),
                **signer,
            )
        )
    trust = {"schema": TRUST_ROOT_SCHEMA, "keys": keys}
    with pytest.raises(ValueError, match="Unbound human reviewer attestation"):
        _gain["_calibration_reviewers"](attestations, trust, expected, b"queue-key")


def test_study_role_pins_and_artifacts(tmp_path):
    roles = "hunter verify caller falsify labeller_a labeller_b adjudicator".split()
    plan = {
        k: dict(
            provider="test",
            model="fixture-2026-12-01",
            revision="2026-12-01",
            prompt_sha256="a" * 64,
        )
        for k in roles
    }
    assert _gain["verify_study_roles"](plan, plan)["provider_attested"] is False
    for key in plan["verify"]:
        observed = copy.deepcopy(plan)
        observed["verify"][key] = "f" * 64
        with pytest.raises(ValueError):
            _gain["verify_study_roles"](plan, observed)
    for model in ("fixture", "fixture-2026-12-02"):
        unpinned = copy.deepcopy(plan)
        unpinned["verify"]["model"] = model
        with pytest.raises(ValueError, match="Model ID differs from pinned snapshot"):
            _gain["verify_study_roles"](unpinned, unpinned)
    plan["caller"]["revision"] = "latest"
    with pytest.raises(ValueError):
        _gain["verify_study_roles"](plan, plan)
    path = tmp_path / "record.json"
    path.write_bytes(b"{}")
    digest = hashlib.sha256(b"{}").hexdigest()
    assert _gain["_study_file"](tmp_path, path.name, digest) == {}
    path.write_bytes(b"{} ")
    for name in [path.name, "../record.json"]:
        with pytest.raises(ValueError):
            _gain["_study_file"](tmp_path, name, digest)


def test_generated_scan_corpus_and_incomplete_measurement(tmp_path, monkeypatch):
    from factoryline import compat_sha
    from factoryline import runtime_audit_performance as lab

    root = tmp_path / "corpus"
    lab.generate_scan_corpus(root, 3)
    assert len(list(root.glob("*.py"))) == 3
    with pytest.raises(FileExistsError):
        lab.generate_scan_corpus(root, 3)
    with pytest.raises(ValueError):
        lab.generate_scan_corpus(root, 0)
    report = {
        "state": "INCOMPLETE",
        "static_security": {"audit_coverage": {"complete": False, "files_audited": 3}},
    }

    def sample(*args, **kwargs):
        assert kwargs["env"]["FACTORY_SCAN_WORKERS"] == "1"
        return subprocess.CompletedProcess(
            [], 0, json.dumps(report).encode(), b"CF_PEAK_BYTES 2048 3.11.9\n"
        )

    monkeypatch.setattr(subprocess, "run", sample)
    with pytest.raises(ValueError, match="incomplete"):
        lab._cold_scan(root, 1)
    report["static_security"]["audit_coverage"]["complete"] = True
    report["timing"] = {
        "elapsed_ms": 100,
        "python_files_reused": 0,
        "python_files_scanned": 3,
    }
    report["run_receipt_sha256"] = compat_sha(report)
    run = lab._cold_scan(root, 1)
    assert run["peak"] == 2048 and run["audited"] == 3 and run["state"] == "INCOMPLETE"
    report["timing"]["elapsed_ms"] = 200
    with pytest.raises(ValueError, match="receipt"):
        lab._cold_scan(root, 1)
    del report["run_receipt_sha256"]
    report["run_receipt_sha256"] = compat_sha(report)
    assert lab._cold_scan(root, 1)["digest"] == run["digest"]
    report["timing"].update(pattern_slots=4, pattern_processes=3)
    with pytest.raises(ValueError, match="receipt"):
        lab._cold_scan(root, 1)
    del report["run_receipt_sha256"]
    report["run_receipt_sha256"] = compat_sha(report)
    assert lab._cold_scan(root, 1)["digest"] == run["digest"]
    report["fast_checks"] = {"findings": [{"line": 12}]}
    assert lab._cold_scan(root, 1)["digest"] != run["digest"]
    del report["fast_checks"]
    report["gate"] = {"state": "BLOCK"}
    assert lab._cold_scan(root, 1)["digest"] != run["digest"]
    report["fast_checks"] = {"patterns": {"cache_hits": 1}}
    with pytest.raises(ValueError, match="pattern cache reuse"):
        lab._cold_scan(root, 1)
    del report["fast_checks"]
    report["timing"]["python_files_reused"] = 1
    with pytest.raises(ValueError, match="reuse"):
        lab._cold_scan(root, 1)


def test_cold_scan_disables_disk_reuse_and_bounds_child(tmp_path, monkeypatch):
    from factoryline import runtime_audit_performance as lab

    def sample(*args, **kwargs):
        assert kwargs["timeout"] <= 90
        assert kwargs["env"]["FACTORY_SCAN_CACHE_DIR"] == "0"
        raise subprocess.TimeoutExpired("scan", kwargs["timeout"])

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(subprocess, "run", sample)
    with pytest.raises(subprocess.TimeoutExpired):
        lab._cold_scan(tmp_path, 2)


def _precision_pair():
    cases = [
        {"id": key, "source_sha256": _digest(key), "label": label}
        for key, label in (("a", "TP"), ("b", "FP"), ("c", "UNCLEAR"))
    ]
    seal = _gain["digest"](
        json.dumps(cases, sort_keys=True, separators=(",", ":")).encode()
    )
    contract = {
        "schema": _gain["SCHEMA"],
        "scope": "fixed_panel",
        "policy": "same",
        "context_sha256": _digest("context"),
        "assumptions_sha256": _digest("profile"),
        "labels_sha256": seal,
        "cases": cases,
        "expected_changes": {},
    }
    version = {
        key: contract[key]
        for key in ("policy", "context_sha256", "assumptions_sha256", "labels_sha256")
    }
    version.update(
        scanner_sha256=_digest("scanner"),
        unlabelled_outputs=0,
        cases=[
            dict(
                row,
                raw=True,
                active=True,
                review=False,
                supported=False,
                scan_complete=True,
            )
            for row in cases
        ],
    )
    return contract, version, copy.deepcopy(version)


def test_precision_gate_recomputes_and_rejects_unchanged_aggregate_claim():
    contract, before, after = _precision_pair()
    after["precision"] = 1.0
    result = _gain["evaluate"](contract, before, after)
    assert result["state"] == "NO_PRECISION_GAIN"
    assert result["metrics"]["candidate"]["active"]["precision"] == 0.5
    assert result["metrics"]["candidate"]["active"]["unclear_inclusive_rate"] == 1 / 3
    assert result["metrics"]["candidate"]["active"]["precision_label_bounds"] == [
        1 / 3,
        2 / 3,
    ]


def test_development_precision_gate_requires_raw_gain_and_completed_scans():
    contract, before, after = _precision_pair()
    evaluate = _gain["evaluate"]
    assert (
        evaluate(contract, before, after, development_gate=True)["state"] == "BLOCKED"
    )
    after["cases"][1].update(raw=False, active=False)
    contract["expected_changes"] = {"b": {"before": ["raw", "active"], "after": []}}
    passed = evaluate(contract, before, after, development_gate=True)
    assert passed["state"] == "DEVELOPMENT_GATE_PASS"
    assert passed["metrics"]["candidate"]["supported"]["precision"] is None
    after["cases"][0]["scan_complete"] = False
    assert (
        evaluate(contract, before, after, development_gate=True)["state"] == "BLOCKED"
    )


def test_precision_gate_requires_registered_delta_and_keeps_abstentions_visible():
    contract, before, after = _precision_pair()
    after["cases"][1].update(active=False, review=True)
    assert _gain["evaluate"](contract, before, after)["state"] == "BLOCKED"
    contract["expected_changes"] = {
        "b": {"before": ["raw", "active"], "after": ["raw", "review"]}
    }
    result = _gain["evaluate"](contract, before, after)
    assert result["state"] == "ACTIVE_PRECISION_GAIN_FIXED_PANEL"
    assert result["change_kind"] == "SELECTION_WITH_ABSTENTION"
    assert result["metrics"]["candidate"]["active_or_review"]["precision"] == 0.5
    assert result["metrics"]["candidate"]["review"]["FP"] == 1
    assert result["metrics"]["candidate"]["raw"]["FP"] == 1
    assert result["publication_eligible"] is False
    after["unlabelled_outputs"] = 75
    blocked = _gain["evaluate"](contract, before, after)
    assert blocked["state"] == "BLOCKED"
    assert blocked["unlabelled_outputs"]["candidate"] == 75
    assert blocked["reasons"] == ["candidate: reconcile 75 unlabelled outputs"]


@pytest.mark.parametrize(
    "change",
    [
        "source",
        "label",
        "context",
        "policy",
        "assumptions",
        "missing",
        "duplicate",
        "boolean",
        "derived",
        "empty",
    ],
)
def test_precision_gate_rejects_incomparable_or_malformed_observations(change):
    contract, before, after = _precision_pair()
    if change == "source":
        after["cases"][0]["source_sha256"] = _digest("different")
    elif change == "label":
        after["cases"][0]["label"] = "FP"
    elif change in {"context", "policy", "assumptions"}:
        after[change + ("_sha256" if change != "policy" else "")] = "changed"
    elif change == "missing":
        after["cases"].pop()
    elif change == "duplicate":
        after["cases"].append(after["cases"][0])
    elif change == "boolean":
        after["cases"][0]["active"] = 1
    elif change == "derived":
        after["cases"][0]["raw"] = False
    else:
        contract["cases"] = []
    with pytest.raises(ValueError):
        _gain["evaluate"](contract, before, after)


@pytest.mark.parametrize("change", ["timeout", "lost_tp", "stronger_proof"])
def test_precision_gate_distinguishes_blockers_from_evidence_strength(change):
    contract, before, after = _precision_pair()
    if change == "timeout":
        after["cases"][0]["scan_complete"] = False
    elif change == "lost_tp":
        after["cases"][0].update(active=False, review=True)
        contract["expected_changes"] = {
            "a": {"before": ["raw", "active"], "after": ["raw", "review"]}
        }
    else:
        after["cases"][0]["supported"] = True
        contract["expected_changes"] = {
            "a": {"before": ["raw", "active"], "after": ["raw", "active", "supported"]}
        }
    result = _gain["evaluate"](contract, before, after)
    assert result["state"] == (
        "NO_PRECISION_GAIN" if change == "stronger_proof" else "BLOCKED"
    )


def test_precision_bound_reader_rejects_stale_and_escaping_artifact(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text("{}")
    reference = {"path": path.name, "sha256": _gain["digest"](b"{}")}
    assert _gain["_read_bound"](tmp_path, reference) == {}
    path.write_text('{"changed": true}')
    with pytest.raises(ValueError, match="digest mismatch"):
        _gain["_read_bound"](tmp_path, reference)
    with pytest.raises(ValueError, match="escapes"):
        _gain["_read_bound"](
            tmp_path, {"path": "../elsewhere", "sha256": reference["sha256"]}
        )


@pytest.mark.parametrize(
    "payload",
    [[], {"schema": _gain["SCHEMA"], "scope": "fixed_panel", "cases": [None]}],
)
def test_precision_gate_rejects_invalid_document_shape(payload):
    with pytest.raises(ValueError):
        _gain["evaluate"](payload, {}, {})


@pytest.mark.parametrize("valid", [True, False])
def test_precision_cli_writes_receipt_and_operator_summary(tmp_path, valid):
    contract, before, after = _precision_pair()
    before["elapsed_seconds"] = 4
    after["elapsed_seconds"] = 3.5
    after["cases"][0].update(active=False, review=True)
    contract["expected_changes"] = {
        "a": {"before": ["raw", "active"], "after": ["raw", "review"]}
    }
    for name, value in (("baseline", before), ("candidate", after)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(value))
        contract[name] = {
            "path": path.name,
            "sha256": _gain["digest"](path.read_bytes()),
        }
    path = tmp_path / "contract.json"
    path.write_text(json.dumps(contract) if valid else "{broken")
    output = tmp_path / "result.json"
    script = Path(__file__).resolve().parents[1] / "scripts/verify_precision_gain.py"
    result = subprocess.run(
        [sys.executable, str(script), str(path), "--out", str(output), "--summary"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 2
    receipt = json.loads(output.read_text())
    assert receipt["state"] == ("BLOCKED" if valid else "INVALID")
    if valid:
        assert "Known TP losses: a" in result.stdout
        assert "1 known TPs outside active, 1 for review" in result.stdout
        assert "Recorded runtime: 4.00s -> 3.50s" in result.stdout
        assert receipt["elapsed_seconds"]["delta"] == -0.5
        assert receipt["contract_sha256"] == _gain["digest"](path.read_bytes())
        assert receipt["evidence"] == {
            name: contract[name] for name in ("baseline", "candidate")
        }
    else:
        assert result.stdout.startswith("INVALID")


def test_precision_cli_cannot_overwrite_bound_observation(tmp_path, capsys):
    contract, before, _after = _precision_pair()
    observation = tmp_path / "baseline.json"
    payload = json.dumps(before).encode()
    observation.write_bytes(payload)
    contract["baseline"] = {
        "path": observation.name,
        "sha256": _gain["digest"](payload),
    }
    path = tmp_path / "contract.json"
    path.write_text(json.dumps(contract))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "argv", ["verify", str(path), "--out", str(observation)])
        with pytest.raises(SystemExit, match="2"):
            _gain["main"]()
    assert "must not replace an observation" in capsys.readouterr().err
    assert observation.read_bytes() == payload


def _single_arm_precision_panel(admission=False):
    scope = {
        key: _digest(key)
        for key in ("scanner_sha256", "registration_sha256", "configuration_sha256")
    }
    contract = {"schema": _gain["SINGLE_ARM_SCHEMA"], **scope, "sample_target": 3}
    selection = {
        **scope,
        "collection": {"registered": 2, "complete": 2},
        "observed_raw": 5,
        "sample_target": 3,
        "admission_available": admission,
        "cases": [
            {
                "id": key,
                "source_sha256": _digest(key + " source"),
                "packet_sha256": _digest(key + " packet"),
                "report_sha256": _digest("normal report"),
                "finding_sha256": _digest(key + " finding"),
                "admitted": key != "c" if admission else None,
            }
            for key in "abc"
        ],
    }
    reviews = [
        {
            "reviewer_id": reviewer,
            "cases": [
                {
                    **{
                        key: row[key]
                        for key in ("id", "source_sha256", "packet_sha256")
                    },
                    "label": label,
                }
                for row, label in zip(selection["cases"], labels)
            ],
        }
        for reviewer, labels in (
            ("one", ("TP", "FP", "FP")),
            ("two", ("TP", "TP", "FP")),
        )
    ]
    _seal_single_arm_selection(contract, selection, reviews)
    return contract, selection, reviews


def _seal_single_arm_selection(contract, selection, reviews):
    seal = _gain["digest"](_gain["canonical_bytes"](selection))
    contract["selection_sha256"] = seal
    for review in reviews:
        review["selection_sha256"] = seal


@pytest.mark.parametrize("admission", [False, True])
def test_single_arm_precision_uses_only_decided_raw_alerts(admission):
    contract, selection, reviews = _single_arm_precision_panel(admission)
    result = _gain["evaluate_single_arm"](contract, selection, reviews)
    raw = result["metrics"]["raw"]
    assert result["state"] == "SCORED_SINGLE_ARM"
    assert result["consensus"] == {"a": "TP", "b": "UNCLEAR", "c": "FP"}
    assert result["disagreements"] == ["b"]
    assert (raw["TP"], raw["FP"], raw["UNCLEAR"]) == (1, 1, 1)
    assert (raw["emitted"], raw["decided"], raw["precision"]) == (3, 2, 0.5)
    assert raw["precision_label_bounds"] == pytest.approx([1 / 3, 2 / 3])
    assert (result["observed_raw"], result["unselected_raw"]) == (5, 2)
    assert result["publication_eligible"] is False
    admitted = result["metrics"]["admitted"]
    if admission:
        assert (admitted["emitted"], admitted["decided"], admitted["precision"]) == (
            2,
            1,
            1,
        )
    else:
        assert admitted is None


def test_single_arm_keeps_failed_captures_and_remaining_selection_visible():
    contract, selection, reviews = _single_arm_precision_panel()
    selection["collection"]["complete"] = 1
    contract["sample_target"] = selection["sample_target"] = 4
    _seal_single_arm_selection(contract, selection, reviews)
    result = _gain["evaluate_single_arm"](contract, selection, reviews)
    assert result["state"] == "INCOMPLETE"
    assert result["collection"] == {"registered": 2, "complete": 1, "unobserved": 1}
    assert (result["sample_target"], result["selected_raw"]) == (4, 3)
    assert result["metrics"]["raw"]["decided"] == 2
    assert result["metrics"]["admitted"] is None


def test_single_arm_zero_observed_alerts_have_no_precision():
    contract, selection, reviews = _single_arm_precision_panel(admission=True)
    selection.update(observed_raw=0, cases=[])
    for review in reviews:
        review["cases"] = []
    _seal_single_arm_selection(contract, selection, reviews)
    result = _gain["evaluate_single_arm"](contract, selection, reviews)
    assert result["state"] == "INCOMPLETE"
    for metrics in result["metrics"].values():
        assert metrics["emitted"] == metrics["decided"] == 0
        assert metrics["precision"] is None
        assert metrics["precision_label_bounds"] is None


def test_single_arm_rejects_double_weighting_a_raw_observation():
    contract, selection, reviews = _single_arm_precision_panel()
    first, duplicate = selection["cases"][:2]
    for field in ("finding_sha256", "report_sha256", "source_sha256"):
        duplicate[field] = first[field]
    for review in reviews:
        review["cases"][1]["source_sha256"] = first["source_sha256"]
    _seal_single_arm_selection(contract, selection, reviews)
    with pytest.raises(ValueError, match="repeat one raw observation"):
        _gain["evaluate_single_arm"](contract, selection, reviews)


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ("selection", "selection seal"),
        ("configuration", "frozen candidate"),
        ("duplicate_reviewer", "distinct reviewer"),
        ("missing_packet", "omitted or added"),
        ("packet_binding", "reviewer source/packet"),
        ("admission", "contradicts availability"),
        ("denominator", "selection denominator"),
        ("target", "sample target differs"),
    ],
)
def test_single_arm_precision_rejects_drift(mutation, reason):
    contract, selection, reviews = _single_arm_precision_panel()
    if mutation == "selection":
        selection["observed_raw"] += 1
    elif mutation == "configuration":
        selection["configuration_sha256"] = _digest("changed profile")
    elif mutation == "duplicate_reviewer":
        reviews[1]["reviewer_id"] = reviews[0]["reviewer_id"].upper()
    elif mutation == "missing_packet":
        reviews[1]["cases"].pop()
    elif mutation == "packet_binding":
        reviews[1]["cases"][0]["packet_sha256"] = _digest("other packet")
    elif mutation == "admission":
        selection["cases"][0]["admitted"] = False
    elif mutation == "target":
        contract["sample_target"] += 1
    else:
        selection["observed_raw"] = 1
    if mutation != "selection":
        _seal_single_arm_selection(contract, selection, reviews)
    with pytest.raises(ValueError, match=reason):
        _gain["evaluate_single_arm"](contract, selection, reviews)


def test_single_arm_cli_seals_receipt_and_protects_reviewer_input(tmp_path):
    contract, selection, reviews = _single_arm_precision_panel()
    refs = []
    for name, value in zip(
        ("selection", "reviewer-one", "reviewer-two"), [selection, *reviews]
    ):
        path = tmp_path / (name + ".json")
        payload = _gain["canonical_bytes"](value)
        path.write_bytes(payload)
        refs.append({"path": path.name, "sha256": _gain["digest"](payload)})
    contract.update(selection=refs[0], reviewers=refs[1:])
    manifest = tmp_path / "contract.json"
    contract_bytes = _gain["canonical_bytes"](contract)
    manifest.write_bytes(contract_bytes)
    receipt = tmp_path / "receipt.json"
    script = Path(__file__).resolve().parents[1] / "scripts/verify_precision_gain.py"
    command = [sys.executable, str(script), str(manifest), "--out"]
    scored = subprocess.run(
        [*command, str(receipt), "--summary"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert scored.returncode == 0, scored.stderr
    assert "admitted: unavailable" in scored.stdout
    assert json.loads(receipt.read_bytes())["evidence"] == {
        "selection": refs[0],
        "reviewers": refs[1:],
    }
    reviewer = tmp_path / refs[1]["path"]
    before = reviewer.read_bytes()
    rejected = subprocess.run(
        [*command, str(reviewer)], capture_output=True, text=True, timeout=20
    )
    assert rejected.returncode == 2
    assert "must not replace an observation" in rejected.stderr
    assert reviewer.read_bytes() == before
    ambiguous_manifests = (
        b'{"sample_target": 3,' + contract_bytes[1:],
        contract_bytes.rstrip()[:-1]
        + b',"schema":"factory.precision-gain.v1","reviewers":[]}',
    )
    for ambiguous in ambiguous_manifests:
        manifest.write_bytes(ambiguous)
        rejected = subprocess.run(
            [*command, str(reviewer)], capture_output=True, text=True, timeout=20
        )
        assert rejected.returncode == 2
        assert "duplicate JSON key" in rejected.stderr
        assert reviewer.read_bytes() == before


@pytest.mark.parametrize("label", ["TP", "UNCLEAR"])
def test_precision_gate_blocks_lost_reviewed_claim_even_when_active_precision_rises(
    label,
):
    contract, before, after = _precision_pair()
    key = "a" if label == "TP" else "c"
    index = 0 if label == "TP" else 2
    before["cases"][index].update(active=False, review=True)
    after["cases"][index].update(active=False, review=False)
    after["cases"][1].update(active=False, review=True)
    contract["expected_changes"] = {
        key: {"before": ["raw", "review"], "after": ["raw"]},
        "b": {"before": ["raw", "active"], "after": ["raw", "review"]},
    }
    assert _gain["evaluate"](contract, before, after)["state"] == "BLOCKED"


def test_precision_gate_rejects_supported_defect_outside_active_population():
    contract, before, after = _precision_pair()
    after["cases"][0].update(active=False, review=True, supported=True)
    with pytest.raises(ValueError, match="supported defect must be active"):
        _gain["evaluate"](contract, before, after)


def _digest(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _case(case_id: str, *, clean: bool = False, category: str = "stateful_invariant"):
    return {
        "id": case_id,
        "category": category,
        "source": f"fixtures/{case_id}",
        "source_sha256": _digest("a" + case_id[0]),
        "expected_finding": CLEAN_FINDING if clean else "refund-over-capture",
        "replay_argv": ["python", "-m", "pytest", f"tests/{case_id}.py"],
        "buggy_sha256": _digest("b" + case_id[0]),
        "fixed_sha256": _digest("c" + case_id[0]),
    }


def test_benchmark_passes_real_defect_and_clean_control_with_metrics():
    manifest = {
        "schema": SCHEMA,
        "benchmark_id": "senior-fixtures",
        "version": "1",
        "cases": [
            _case("refund"),
            _case("clean", clean=True, category="tenant_isolation"),
        ],
    }
    observations = {
        "refund": {
            "buggy": {"state": "FAIL", "finding": "refund-over-capture"},
            "fixed": {"state": "PASS", "finding": ""},
        },
        "clean": {
            "buggy": {"state": "PASS", "finding": ""},
            "fixed": {"state": "PASS", "finding": ""},
        },
    }
    receipt = evaluate_benchmark(manifest, observations)
    assert receipt["decision"] == "PASS"
    assert receipt["metrics"]["stateful_invariant"]["recall"] == 1.0
    assert receipt["metrics"]["tenant_isolation"]["tn"] == 1
    assert receipt["authority"] == "none"


def test_wrong_finding_blocks_with_replay_data():
    manifest = {
        "schema": SCHEMA,
        "benchmark_id": "senior-fixtures",
        "version": "1",
        "cases": [_case("refund")],
    }
    observations = {
        "refund": {
            "buggy": {"state": "PASS", "finding": ""},
            "fixed": {"state": "PASS", "finding": ""},
        }
    }
    receipt = evaluate_benchmark(manifest, observations)
    assert receipt["decision"] == "BLOCKED"
    assert receipt["cases"][0]["replay_argv"][0] == "python"
    assert receipt["metrics"]["stateful_invariant"]["fn"] == 1


def test_pair_metrics_expose_fixed_residuals_and_control_denominators():
    manifest = {
        "schema": SCHEMA,
        "benchmark_id": "paired-scope",
        "version": "1",
        "cases": [
            _case("detected-but-not-fixed"),
            _case("clean-control", clean=True, category="tenant_isolation"),
        ],
    }
    observations = {
        "detected-but-not-fixed": {
            "buggy": {"state": "FAIL", "finding": "refund-over-capture"},
            "fixed": {"state": "FAIL", "finding": "refund-over-capture"},
        },
        "clean-control": {
            "buggy": {"state": "PASS", "finding": ""},
            "fixed": {"state": "PASS", "finding": ""},
        },
    }

    receipt = evaluate_benchmark(manifest, observations)

    assert receipt["decision"] == "BLOCKED"
    assert receipt["metrics_scope"] == {
        "detection": "buggy",
        "pair": "both pass",
        "fixed_side": "fixed flags",
        "control_fpr": "buggy clean controls",
    }
    metrics = receipt["metrics"]["stateful_invariant"]
    assert metrics["detection"]["tp"] == 1
    assert metrics["detection"]["recall"] == 1.0
    assert metrics["pair"]["pass_count"] == 0
    assert metrics["pair"]["denominator"] == 1
    assert metrics["pair"]["pass_rate"] == 0.0
    assert metrics["fixed_side"]["residual_count"] == 1
    assert metrics["fixed_side"]["denominator"] == 1
    assert metrics["fixed_side"]["residual_rate"] == 1.0
    control = receipt["metrics"]["overall"]["control_fpr"]
    assert control == {"false_positive_count": 0, "denominator": 1, "rate": 0.0}
    assert receipt["metrics"]["failure_recovery"]["control_fpr"] == {
        "false_positive_count": 0,
        "denominator": 0,
        "rate": None,
    }
    assert receipt["observation_provenance"] == "supplied; execution not verified"


def test_metric_aggregation_does_not_mutate_case_totals():
    from factoryline.benchmark_lab import _metrics

    totals = {
        "stateful_invariant": {
            "cases": 1,
            "correct_cases": 0,
            "fixed_residuals": 1,
            "tp": 1,
            "fn": 0,
            "tn": 0,
            "fp": 0,
        }
    }
    original = {category: dict(counts) for category, counts in totals.items()}

    _metrics(totals)

    assert totals == original


def test_manifest_rejects_urls_duplicates_and_unknown_category():
    base = {
        "schema": SCHEMA,
        "benchmark_id": "x",
        "version": "1",
        "cases": [_case("a")],
    }
    bad_url = {**base, "cases": [{**_case("a"), "source": "https://example.test/bug"}]}
    with pytest.raises(BenchmarkError, match="E_BENCHMARK_SOURCE"):
        validate_benchmark_manifest(bad_url)
    with pytest.raises(BenchmarkError, match="duplicate case"):
        validate_benchmark_manifest({**base, "cases": [_case("a"), _case("a")]})
    with pytest.raises(BenchmarkError, match="E_BENCHMARK_CATEGORY"):
        validate_benchmark_manifest(
            {**base, "cases": [{**_case("a"), "category": "fuzz"}]}
        )


@pytest.mark.parametrize(
    "fault",
    ["duplicate", "blank", "malformed", "stale", "lost", "empty_map", "invalid_code"],
)
def test_public_benchmark_refuses_incomplete_measurements(tmp_path, monkeypatch, fault):
    from factoryline import review_audits

    case = dict(
        id="one",
        category="tenant_isolation",
        expected_finding=CLEAN_FINDING,
        source="x = 1",
        fixed_source="x = 2",
    )
    if fault == "blank":
        case["id"] = " "
    if fault == "malformed":
        case["fixed_source"] = "x = "
    corpus = tmp_path / "public.json"
    corpus.write_text(
        json.dumps({"cases": [case] * (2 if fault == "duplicate" else 1)})
    )
    scan = review_audits.security_scan

    def simulate(path, **kwargs):
        result = scan(path, **kwargs)
        if fault == "stale":
            result["sources"][0]["sha256"] = "0" * 64
        if fault == "lost":
            result["audit_coverage"]["complete"] = False
        if fault == "empty_map":
            result["findings"] = {}
        if fault == "invalid_code":
            result["findings"] = [{"path": result["sources"][0]["path"], "code": " "}]
        return result

    monkeypatch.setattr(review_audits, "security_scan", simulate)
    with pytest.raises(BenchmarkError):
        run_public_benchmark(corpus)


def test_public_benchmark_empty_categories_are_unmeasured(
    tmp_path, monkeypatch, capsys
):
    from factoryline import benchmark_lab as lab

    path = tmp_path / "clean.json"
    case = dict(
        id="clean",
        category="tenant_isolation",
        expected_finding=CLEAN_FINDING,
        source="x = 1",
        fixed_source="x = 1",
    )
    path.write_text(json.dumps({"cases": [case]}))
    receipt = run_public_benchmark(path)
    for row in receipt["measured_unsupported_behaviors"].values():
        assert row["state"] == "UNMEASURED" and row["recall"] is None
    monkeypatch.setattr(sys, "argv", ["benchmark_lab"])
    monkeypatch.setattr(lab, "run_public_benchmark", lambda: {"decision": "BLOCKED"})
    assert lab.main() == 1
    assert json.loads(capsys.readouterr().out)["decision"] == "BLOCKED"


def test_public_seeded_corpus_executes_real_scanner_and_declared_tenant_contract():
    receipt = run_public_benchmark()
    assert receipt["scanner"] == "factoryline.review_audits.security_scan"
    assert receipt["decision"] == "PASS"
    assert receipt["metrics"]["stateful_invariant"]["tp"] == 1
    assert receipt["metrics"]["stateful_invariant"]["tn"] == 1
    assert receipt["metrics"]["tenant_isolation"]["tp"] == 1
    assert receipt["metrics"]["test_oracle_strength"]["tp"] == 3
    assert receipt["metrics"]["overall"]["tp"] == 6
    assert receipt["metrics"]["overall"]["fn"] == 0
    assert receipt["metrics"]["overall"]["recall"] == 1.0
    assert receipt["scanner_contract"]["tenant_read_calls"] == ["db.get"]
    assert receipt["scanner_contract"]["tenant_read_bindings"] == [
        "db.get=keyword:tenant_id:tenant_id"
    ]
    assert all(row["fixed_clean"] for row in receipt["cases"])
    assert receipt["metrics"]["tenant_isolation"]["fp"] == 0
    assert receipt["metrics"]["tenant_isolation"]["recall_ci95_wilson"] is not None
    assert receipt["measured_unsupported_behaviors"]["test_oracle_strength"] == {
        "state": "MEASURED",
        "positive_cases": 3,
        "true_positives": 3,
        "false_negatives": 0,
        "recall": 1.0,
        "recall_ci95_wilson": [0.438494, 1],
    }
    assert receipt["corpus_sha256"] and receipt["scanner_version"]
    source = Path(__file__).resolve().parents[1] / "factoryline/run_metrics.py"
    assert {
        "path": "run_metrics.py",
        "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    } in receipt["scanner_sources"]
    assert len(receipt["source_bindings"]) == 16
    assert "not independently held out" in receipt["claim_boundary"]


def test_versioned_seeded_corpus_keeps_unresolved_calls_in_unknown_tier(tmp_path):
    from factoryline.review_audits import security_scan

    corpus_path = (
        Path(__file__).parents[1] / "factoryline/data/public_defect_corpus.json"
    )
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    assert corpus["version"] == "2"
    assert corpus["changes_from_version_1"]
    source = tmp_path / "test_control.py"
    for case in corpus["unknown_controls"]:
        source.write_text(case["source"], encoding="utf-8")
        result = security_scan(tmp_path, cache_enabled=False)
        assert result["finding_counts"] == {case["expected_finding"]: 1}
        assert result["findings"][0]["severity"] == "INFO"
        assert result["state"] == "INCOMPLETE"


def _recall_pair():
    """Entirely synthetic source bindings; no external corpus is consulted."""
    from factoryline.runtime_audit_common import canonical_bytes

    cases = []
    rows = {}
    for key, truth in (
        ("positive", "POSITIVE"),
        ("clean", "CLEAN"),
        ("unclear", "UNCLEAR"),
    ):
        path = f"synthetic/{key}.py"
        source_hash = _digest(f"synthetic source {key}")
        cases.append(
            {
                "id": key,
                "category": "stateful_invariant",
                "path": path,
                "source_sha256": source_hash,
                "truth": truth,
                "expected": {"rule": "synthetic-rule", "line": 3}
                if truth == "POSITIVE"
                else None,
            }
        )
        finding = [{"rule": "synthetic-rule", "line": 3}] if truth == "POSITIVE" else []
        rows[key] = {
            "path": path,
            "source_sha256": source_hash,
            "report_sha256": _digest(f"synthetic report {key}"),
            "raw": finding,
            "admitted": copy.deepcopy(finding),
        }
    observations = {
        "schema": "factory.defect-recall-observations.v1",
        "scanner_sha256": _digest("scanner"),
        "configuration_sha256": _digest("configuration"),
        "cases": rows,
    }
    manifest = {
        "schema": "factory.defect-recall.v1",
        "benchmark_id": "synthetic-recall",
        "version": "1",
        "partition": "public",
        "scanner_sha256": observations["scanner_sha256"],
        "configuration_sha256": observations["configuration_sha256"],
        "observations_sha256": hashlib.sha256(
            canonical_bytes(observations)
        ).hexdigest(),
        "cases": cases,
    }
    return manifest, observations


def _seal_recall(manifest, observations):
    from factoryline.runtime_audit_common import canonical_bytes

    manifest["observations_sha256"] = hashlib.sha256(
        canonical_bytes(observations)
    ).hexdigest()


def test_source_bound_recall_keeps_admission_denominator_and_deduplicates():
    manifest, observations = _recall_pair()
    observations["cases"]["positive"]["raw"] *= 2
    observations["cases"]["positive"]["admitted"] = []
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    metric = result["metrics"]["overall"]
    assert result["decision"] == "MEASURED"
    assert metric["known_positives"] == 1
    assert metric["unclear_truth"] == 1
    assert metric["raw"]["denominator"] == metric["admitted"]["denominator"] == 1
    assert metric["raw"]["detected"] == 1
    assert metric["raw"]["recall"] == 1.0
    assert metric["admitted"]["false_negatives"] == 1
    assert metric["admitted"]["recall"] == 0.0
    assert metric["raw"]["clean_controls"] == {
        "denominator": 1,
        "flagged": 0,
        "clean": 1,
        "unobserved": 0,
    }
    assert result["metrics"]["by_category"]["stateful_invariant"] == metric


def test_source_bound_recall_preserves_unobserved_and_bounds():
    manifest, observations = _recall_pair()
    del observations["cases"]["positive"]
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    assert result["decision"] == "INCOMPLETE"
    for arm in ("raw", "admitted"):
        metric = result["metrics"]["overall"][arm]
        assert metric["denominator"] == 1
        assert metric["unobserved"] == 1
        assert metric["false_negatives"] == 0
        assert metric["recall"] is None
        assert metric["recall_lower_bound"] == 0.0
        assert metric["recall_upper_bound"] == 1.0
        assert metric["recall_ci95_wilson"] is None


def test_aggregate_metrics_do_not_load_benchmark_or_deep_audit():
    script = """
import sys
from factoryline.senior_assurance import _recall_binding
from factoryline.run_metrics import classification_metrics
assert _recall_binding(dict(path='src/entry.py', source_sha256='a'*64)) == ('src/entry.py', 'a'*64)
assert classification_metrics(dict(tp=3, fp=1, fn=2, tn=5))['precision'] == .75
for name in ('benchmark_lab', 'deep_audit_io', 'review_audits'):
    assert 'factoryline.' + name not in sys.modules, name
print("AGGREGATE_METRICS_VERIFIED")
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.stdout.strip() == "AGGREGATE_METRICS_VERIFIED"


def test_shared_metrics_preserve_denominators_and_legacy_api():
    from factoryline import benchmark_lab, run_metrics, senior_assurance

    assert benchmark_lab.BenchmarkError is senior_assurance.BenchmarkError
    assert benchmark_lab._public_metrics is run_metrics.classification_metrics
    counts = dict(tp=3, fp=1, fn=2, tn=5)
    result = run_metrics.classification_metrics(counts)
    assert result == {
        **counts,
        "n_positive": 5,
        "n_predicted_positive": 4,
        "n_negative": 6,
        "precision": 0.75,
        "recall": 0.6,
        "precision_ci95_wilson": [0.300636, 0.954414],
        "recall_ci95_wilson": [0.23072, 0.882382],
    }
    empty = run_metrics.classification_metrics(dict.fromkeys(counts, 0))
    assert all(
        empty[k] is None
        for k in ("precision", "recall", "precision_ci95_wilson", "recall_ci95_wilson")
    )


@pytest.mark.parametrize(
    "bad",
    ["../outside", "C:/source", "src/%2f", "src/CON.txt", "src/a\u202eb", "src/name."],
)
def test_shared_receipt_path_policy(bad):
    from factoryline import runtime_audit_common, deep_audit_io
    from factoryline.runtime_audit_common import RuntimeAuditError

    assert deep_audit_io.relative_path is runtime_audit_common.relative_path
    with pytest.raises(RuntimeAuditError) as error:
        deep_audit_io.relative_path(bad)
    assert error.value.code == "E_PATH_ESCAPE"


def test_source_bound_recall_absent_admission_and_wrong_site():
    manifest, observations = _recall_pair()
    observations["cases"]["positive"].update(
        raw=[{"rule": "synthetic-rule", "line": 4}],
        admitted=None,
    )
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    metric = result["metrics"]["overall"]
    assert result["decision"] == "INCOMPLETE"
    assert metric["raw"]["false_negatives"] == 1
    assert metric["raw"]["recall"] == 0.0
    assert metric["admitted"]["recall"] is None
    assert metric["admitted"]["unobserved"] == 1


@pytest.mark.parametrize("conflict", ["raw", "admitted"])
def test_source_bound_recall_rejects_conflicting_populations_for_one_report(conflict):
    manifest, observations = _recall_pair()
    positive = manifest["cases"][0]
    manifest["cases"].append(
        {
            **positive,
            "id": "second",
            "expected": {"rule": "synthetic-rule", "line": 4},
        }
    )
    capture = observations["cases"]["positive"]
    capture["raw"].append({"rule": "synthetic-rule", "line": 4})
    capture["admitted"] = copy.deepcopy(capture["raw"])
    observations["cases"]["second"] = copy.deepcopy(capture)
    observations["cases"]["second"][conflict] = None
    if conflict == "raw":
        observations["cases"]["second"]["admitted"] = None
    _seal_recall(manifest, observations)
    with pytest.raises(BenchmarkError, match="Conflicting populations"):
        evaluate_source_bound_recall(manifest, observations)
    observations["cases"]["second"] = copy.deepcopy(capture)
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    assert result["metrics"]["overall"]["raw"]["detected"] == 2


@pytest.mark.parametrize("existing", [0, 1])
def test_source_bound_recall_rejects_reused_clean_control_scope(existing):
    manifest, observations = _recall_pair()
    manifest["cases"].append(
        {
            **manifest["cases"][existing],
            "id": "second",
            "truth": "CLEAN",
            "expected": None,
        }
    )
    with pytest.raises(
        BenchmarkError, match="Duplicate or contradictory clean control"
    ):
        evaluate_source_bound_recall(manifest, observations)


def test_source_bound_recall_requires_consistent_report_and_source_identity():
    manifest, observations = _recall_pair()
    positive = manifest["cases"][0]
    capture = observations["cases"]["positive"]
    second = {**positive, "id": "second", "expected": {"rule": "other", "line": 4}}
    second_capture = copy.deepcopy(capture)
    manifest["cases"].append(second)
    observations["cases"]["second"] = second_capture

    second_capture["report_sha256"] = _digest("alternate report for the same source")
    _seal_recall(manifest, observations)
    with pytest.raises(BenchmarkError, match="Conflicting populations or reports"):
        evaluate_source_bound_recall(manifest, observations)

    second["source_sha256"] = second_capture["source_sha256"] = _digest("variant")
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    assert result["metrics"]["overall"]["raw"]["denominator"] == 2

    second_capture["report_sha256"] = capture["report_sha256"]
    _seal_recall(manifest, observations)
    with pytest.raises(BenchmarkError, match="multiple source digests for one path"):
        evaluate_source_bound_recall(manifest, observations)


@pytest.mark.parametrize(
    "mutation",
    ["seal", "scanner", "configuration", "source", "path", "extra", "subset"],
)
def test_source_bound_recall_rejects_drift_and_invalid_observations(mutation):
    manifest, observations = _recall_pair()
    if mutation == "seal":
        manifest["observations_sha256"] = _digest("incorrect seal")
    elif mutation in {"scanner", "configuration"}:
        observations[f"{mutation}_sha256"] = _digest("drift")
    elif mutation == "source":
        observations["cases"]["positive"]["source_sha256"] = _digest("drift")
    elif mutation == "path":
        observations["cases"]["positive"]["path"] = "synthetic/other.py"
    elif mutation == "extra":
        observations["cases"]["extra"] = copy.deepcopy(
            observations["cases"]["positive"]
        )
    else:
        observations["cases"]["positive"]["admitted"] = [{"rule": "other", "line": 3}]
    if mutation != "seal":
        _seal_recall(manifest, observations)
    with pytest.raises(BenchmarkError):
        evaluate_source_bound_recall(manifest, observations)


def test_source_bound_recall_zero_positive_is_not_measured():
    manifest, observations = _recall_pair()
    manifest["cases"] = manifest["cases"][1:]
    del observations["cases"]["positive"]
    _seal_recall(manifest, observations)
    result = evaluate_source_bound_recall(manifest, observations)
    assert result["decision"] == "INCOMPLETE"
    for arm in ("raw", "admitted"):
        metric = result["metrics"]["overall"][arm]
        assert metric["denominator"] == 0
        assert metric["recall"] is None
        assert metric["recall_ci95_wilson"] is None


def test_source_bound_recall_keeps_measured_misses_and_missing_captures_separate():
    manifest, observations = _recall_pair()
    positive = manifest["cases"][0]
    capture = observations["cases"]["positive"]
    for key in ("observed-miss", "unobserved"):
        path, source = f"synthetic/{key}.py", _digest(key)
        manifest["cases"].append(
            {**positive, "id": key, "path": path, "source_sha256": source}
        )
        if key == "observed-miss":
            observations["cases"][key] = {
                **capture,
                "path": path,
                "source_sha256": source,
                "report_sha256": _digest("empty report"),
                "raw": [],
                "admitted": [],
            }
    _seal_recall(manifest, observations)
    metrics = evaluate_source_bound_recall(manifest, observations)["metrics"]["overall"]
    for arm in ("raw", "admitted"):
        row = metrics[arm]
        assert row["denominator"] == 3
        assert (row["detected"], row["false_negatives"], row["unobserved"]) == (1, 1, 1)
        assert row["recall"] is None
        assert row["recall_lower_bound"] == pytest.approx(1 / 3)
        assert row["recall_upper_bound"] == pytest.approx(2 / 3)


@pytest.mark.parametrize("missing,expected_exit", [(False, 0), (True, 1)])
def test_senior_benchmark_routes_source_bound_recall(
    tmp_path, capsys, missing, expected_exit
):
    from factoryline.cli import main

    manifest, observations = _recall_pair()
    if missing:
        del observations["cases"]["positive"]
        _seal_recall(manifest, observations)
    contract_path = tmp_path / "manifest.json"
    capture_path = tmp_path / "capture.json"
    output_path = tmp_path / "receipt.json"
    contract_path.write_text(json.dumps(manifest), encoding="utf-8")
    capture_path.write_text(json.dumps(observations), encoding="utf-8")
    assert (
        main(
            [
                "senior",
                "benchmark",
                str(contract_path),
                "--observations",
                str(capture_path),
                "--out",
                str(output_path),
                "--json",
            ]
        )
        == expected_exit
    )
    receipt = json.loads(output_path.read_bytes())
    assert receipt["schema"] == "factory.defect-recall-receipt.v1"
    assert receipt["authority"] == "none" and receipt["release_approval"] is False
    assert json.loads(capsys.readouterr().out)["decision"] == receipt["decision"]


def _paired_context_observation():
    return {
        "schema": EXPERIMENT_SCHEMA,
        "task_sha256": _digest("task"),
        "revision_sha256": _digest("revision"),
        "model_id": "operator-recorded-model",
        "tools_sha256": _digest("tools"),
        "budget_sha256": _digest("budgets"),
        "rubric_sha256": _digest("rubric"),
        "cost_unit": "USD",
        "evidence_level": "operator_supplied_unverified",
        "samples": [
            {
                "id": f"pair-{index}",
                "baseline": {
                    "phases_seconds": {
                        "context_gathering": 1,
                        "coding": 7,
                        "repair": 2,
                    },
                    "quality": 90,
                    "cost": 1.0,
                    "tokens": 1000,
                },
                "context": {
                    "phases_seconds": {
                        "context_gathering": 1,
                        "coding": 2,
                        "repair": 1,
                    },
                    "quality": 90,
                    "cost": 0.8,
                    "tokens": 800,
                },
            }
            for index in range(3)
        ],
    }


def test_context_engine_pair_counts_all_phases_and_ui_is_explicitly_unverified(
    tmp_path,
):
    observed = _paired_context_observation()
    result = evaluate_context_experiment(observed)
    assert result["state"] == "TARGET_MET"
    assert result["observed_latency_reduction"] == pytest.approx(0.6)
    assert result["observed_cost_delta"] == pytest.approx(-0.2)
    assert result["observed_cost_delta_unit"] == "USD"
    assert result["observed_token_delta"] == pytest.approx(-200)
    assert result["observed_token_delta_unit"] == "tokens"
    assert result["evidence_level"] == "operator_supplied_unverified"
    assert record_context_experiment(tmp_path, observed)["state"] == "TARGET_MET"
    status = context_efficiency_status(tmp_path)
    assert status["paired_sample_count"] == 3
    assert status["experiment_status"] == "TARGET_MET"
    assert status["experiment_freshness"] == "UNVERIFIED"
    assert status["observed_latency_reduction"] == pytest.approx(0.6)


def test_context_engine_pair_rejects_incomplete_or_tampered_evidence(tmp_path):
    malformed = _paired_context_observation()
    del malformed["samples"][0]["context"]["phases_seconds"]["repair"]
    with pytest.raises(ValueError, match="E_EXPERIMENT_PHASES"):
        evaluate_context_experiment(malformed)
    unpaired = _paired_context_observation()
    del unpaired["samples"][0]["context"]["cost"]
    with pytest.raises(ValueError, match="E_EXPERIMENT_METRIC"):
        evaluate_context_experiment(unpaired)
    record_context_experiment(tmp_path, _paired_context_observation())
    path = tmp_path / ".factory" / "context-efficiency" / "experiment.json"
    stored = json.loads(path.read_text(encoding="utf-8"))
    stored["results"][-1]["result"]["observed_latency_reduction"] = 0.99
    path.write_text(json.dumps(stored), encoding="utf-8")
    assert context_efficiency_status(tmp_path)["experiment_status"] == "BLOCKED"


def test_public_benchmark_hashes_and_parses_one_corpus_snapshot(tmp_path, monkeypatch):
    source = (
        Path(__file__).parents[1] / "factoryline" / "data" / "public_defect_corpus.json"
    )
    corpus = tmp_path / "corpus.json"
    snapshot = source.read_bytes()
    corpus.write_bytes(snapshot)
    from factoryline import benchmark_lab

    real_read = benchmark_lab.read_bounded
    reads = 0

    def read_then_replace(stream, limit) -> bytes:
        nonlocal reads
        payload = real_read(stream, limit)
        path = Path(stream.name)
        if path.resolve() == corpus.resolve():
            reads += 1
            path.write_text(json.dumps({"cases": []}), encoding="utf-8")
        return payload

    monkeypatch.setattr(benchmark_lab, "read_bounded", read_then_replace)
    receipt = run_public_benchmark(corpus)

    assert reads == 1
    assert receipt["corpus_sha256"] == hashlib.sha256(snapshot).hexdigest()
    assert receipt["metrics"]["overall"]["tp"] == 6


# Optional reproducible paired performance runner.
# Invoke: python tests/test_benchmark_lab.py --prestige-root <checkout>


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        default=lambda item: item.__dict__,
    )


def _measure(operation: Callable[[], Any], runs: int = 11) -> dict[str, Any]:
    expected = _canonical(operation())
    samples = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        result = operation()
        samples.append((time.perf_counter_ns() - start) / 1_000_000)
        if _canonical(result) != expected:
            raise RuntimeError("deterministic output parity failed")
    return {
        "median_ms": round(statistics.median(samples), 3),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
        "runs": runs,
        "output_parity": True,
        "output_sha256": hashlib.sha256(expected.encode("utf-8")).hexdigest(),
    }


def _old_json_write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _old_text_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Paired repeat-run benchmark for Code Factory and Prestige optimizations."
    )
    parser.add_argument(
        "--prestige-root", type=Path, required=True, help="Prestige checkout path"
    )
    parser.add_argument("--runs", type=int, default=11)
    args = parser.parse_args()
    if args.runs < 3:
        parser.error("--runs must be at least 3")

    cf_root = Path.cwd().resolve()
    prestige_root = args.prestige_root.resolve()
    sys.path.insert(0, str(cf_root))
    sys.path.insert(0, str(prestige_root))

    import factoryline.appforge_design as appforge_module
    import factoryline.revenue_evidence as evidence_module
    import factoryline.revenueforge as revenueforge_module
    import prestige_design.purpose as purpose_module
    from factoryline.appforge_design import compile_appforge_design
    from factoryline.revenueforge import build_revenue_bundle
    from prestige_design.score import score_design

    brief = cf_root / "examples/revenueforge/appforge-design-brief.json"
    products = cf_root / "examples/revenueforge/products.yaml"
    appforge_output = Path(".factory/perf-benchmark/appforge")
    revenueforge_output = Path(".factory/perf-benchmark/revenueforge")
    compile_appforge_design(cf_root, brief, appforge_output)
    build_revenue_bundle(cf_root, products, revenueforge_output)

    original_writes = (
        evidence_module._atomic_json,
        appforge_module._atomic_json,
        revenueforge_module._atomic,
        Path.is_file,
    )
    original_is_file = Path.is_file

    def old_skill_probe(path: Path) -> bool:
        return (
            False
            if path.name == "APPFORGE_DESIGN_DIRECTOR.md"
            else original_is_file(path)
        )

    try:
        evidence_module._atomic_json = _old_json_write
        appforge_module._atomic_json = _old_json_write
        revenueforge_module._atomic = _old_text_write
        Path.is_file = old_skill_probe
        appforge_baseline = _measure(
            lambda: compile_appforge_design(cf_root, brief, appforge_output), args.runs
        )
        revenueforge_baseline = _measure(
            lambda: build_revenue_bundle(cf_root, products, revenueforge_output),
            args.runs,
        )
    finally:
        (
            evidence_module._atomic_json,
            appforge_module._atomic_json,
            revenueforge_module._atomic,
            Path.is_file,
        ) = original_writes

    appforge_candidate = _measure(
        lambda: compile_appforge_design(cf_root, brief, appforge_output), args.runs
    )
    revenueforge_candidate = _measure(
        lambda: build_revenue_bundle(cf_root, products, revenueforge_output), args.runs
    )

    html = (cf_root / "factoryline/graph_ops.html").read_text(encoding="utf-8")
    original_counter = purpose_module._count_terms

    def regex_reference(text: str, terms: tuple[str, ...]) -> int:
        return sum(
            1 for term in terms if re.search(rf"\b{re.escape(term.lower())}\b", text)
        )

    def score_with(counter: Callable[..., int]) -> dict[str, Any]:
        purpose_module._count_terms = counter
        try:
            return _measure(
                lambda: score_design(
                    html, workflow_key="product", purpose_key="developer"
                ),
                args.runs,
            )
        finally:
            purpose_module._count_terms = original_counter

    prestige_baseline = score_with(regex_reference)
    prestige_candidate = score_with(original_counter)
    for name, baseline, candidate in (
        ("AppForge", appforge_baseline, appforge_candidate),
        ("RevenueForge", revenueforge_baseline, revenueforge_candidate),
        ("Prestige", prestige_baseline, prestige_candidate),
    ):
        if baseline["output_sha256"] != candidate["output_sha256"]:
            raise RuntimeError(f"{name} baseline and candidate outputs differ")
    result = {
        "runtime": sys.version,
        "method": "paired same-process 11-run medians; exact serialized output parity",
        "baseline_definition": "Legacy unconditional atomic replacements for AppForge and RevenueForge, and the prior Python regex word-boundary matcher for Prestige.",
        "input": {
            "appforge": brief.relative_to(cf_root).as_posix(),
            "revenueforge": products.relative_to(cf_root).as_posix(),
            "prestige_html": "factoryline/graph_ops.html",
            "prestige_checkout": str(prestige_root),
        },
        "baseline": {
            "appforge": appforge_baseline,
            "revenueforge": revenueforge_baseline,
            "prestige_score": prestige_baseline,
        },
        "candidate": {
            "appforge": appforge_candidate,
            "revenueforge": revenueforge_candidate,
            "prestige_score": prestige_candidate,
        },
        "median_change_percent": {
            key: round(
                (candidate["median_ms"] / baseline["median_ms"] - 1) * 100,
                1,
            )
            for key, baseline, candidate in (
                ("appforge", appforge_baseline, appforge_candidate),
                ("revenueforge", revenueforge_baseline, revenueforge_candidate),
                ("prestige_score", prestige_baseline, prestige_candidate),
            )
        },
    }
    result_path = cf_root / ".factory/perf-benchmark/results.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

_ROOT = Path(__file__).resolve().parents[1]
_RECALL_RECORD = _ROOT / "docs/evidence/advisory-recall-factory-20261121.json"


def test_readme_precision_claims_name_model_reviewers_and_the_human_audit():
    receipt = _ROOT / "docs/evidence/heldout-recall-results-20261212-q9-model.json"
    precision = json.loads(receipt.read_text(encoding="utf-8"))["precision"]
    readme = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    done, required = (
        precision["human_audit_completed"],
        precision["human_audit_required"],
    )
    assert "Claude model reviewers judged 277 of 310" in readme
    assert f"human precision audit stands at {done} of {required} labels" in readme


@pytest.fixture(scope="module")
def recall_record():
    return json.loads(_RECALL_RECORD.read_text(encoding="utf-8"))


def test_advisory_recall_record_recomputes_lane_separated_summary(recall_record):
    summary = _gain["verify_recall"](recall_record)
    assert summary["total"] == {
        "cases": 161,
        "pattern_detected": 6,
        "codeql_detected": 15,
        "combined_detected": 20,
        "overlap": 1,
        "codeql_analyzed": 91,
        "codeql_state_extraction_failed": 10,
        "codeql_state_no_class_query": 2,
        "codeql_state_not_run": 33,
        "codeql_state_no_extractor": 25,
    }
    assert summary["codeql_untuned"]["wilson_95_over_analyzed"] == [0.102513, 0.254309]
    assert "wilson_95_descriptive_only" in summary["combined_not_held_out"]
    assert "NOT held out" in recall_record["claim"]
    assert recall_record["exposure"]["pattern"].startswith("Exposed")


def test_advisory_recall_record_binds_revisions_files_and_tools(recall_record):
    candidate = recall_record["candidate"]
    assert candidate["measured_commit"].startswith("dd6fc8ab")
    # The record measured the ruleset at dd6fc8ab; later rule additions change the
    # live profile digest, so bind the record to the digest it was measured with.
    assert (
        candidate["pattern_lane"]["ruleset_sha256"]
        == "34c22d94453328985d056ec34bbc3d61fb0a80c3df52c5b42a56af3ce247333c"
    )
    assert candidate["codeql_lane"]["cli_version"] == "2.27.1"
    assert all(
        case["fixes"] and case["prefix_files"] for case in recall_record["cases"]
    )
    detections = [
        hit for case in recall_record["cases"] for hit in case["pattern"]["detections"]
    ]
    assert {hit["rule"] for hit in detections} == {
        "java.disabled-hostname-verification",
        "ruby.disabled-tls-verification",
    }


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda case: case["codeql"]["detections"][0].update(line=10**6),
            "outside the fix hunks",
        ),
        (lambda case: case["codeql"].update(source_revision="0" * 40), "first parent"),
        (lambda case: case["codeql"].update(status="not_detected"), "disagrees"),
        (
            lambda case: case["prefix_files"][0].update(sha256="x"),
            "unbound pre-fix file",
        ),
    ],
)
def test_advisory_recall_record_rejects_altered_observations(
    recall_record, mutate, message
):
    altered = copy.deepcopy(recall_record)
    case = next(
        case for case in altered["cases"] if case["codeql"]["status"] == "detected"
    )
    mutate(case)
    with pytest.raises(ValueError, match=message):
        _gain["verify_recall"](altered)


def test_advisory_recall_record_rejects_inflated_summary(recall_record):
    altered = copy.deepcopy(recall_record)
    altered["summary"]["total"]["combined_detected"] = 21
    with pytest.raises(ValueError, match="does not match"):
        _gain["verify_recall"](altered)


def test_advisory_recall_prefix_cache_digest_mismatch_is_rejected(
    recall_record, tmp_path
):
    case = next(
        case for case in recall_record["cases"] if case["pattern"]["detections"]
    )
    subset = dict(recall_record, cases=[case])
    for item in case["prefix_files"]:
        target = _gain["_cache_path"](tmp_path, case, item)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"not the pre-fix source")
    with pytest.raises(ValueError, match="pre-fix bytes differ"):
        _gain["check_cache"](subset, tmp_path)


def test_advisory_recall_cli_reports_verified_record():
    assert _gain["recall_main"]([str(_RECALL_RECORD)]) == 0


def _synthetic_recall(tmp_path):
    """Owned synthetic provenance, never a claimed native scanner execution."""
    parent = "a" * 40
    case = {
        "ghsa": "GHSA-2345-6789-cfgh",
        "repository": "owner/repository",
        "ecosystem": "python",
        "cwes": ["CWE-295"],
        "fixes": [{"fix": "b" * 40, "parent": parent}],
        "prefix_files": [
            {
                "parent": parent,
                "path": "src/App.py",
                "sha256": _digest("source"),
                "hunk_lines": [[1, 3]],
            }
        ],
        "pattern": {"status": "not_detected", "detections": []},
        "codeql": {"status": "not_run", "detections": []},
    }
    binary = tmp_path / "opengrep.exe"
    binary.write_bytes(b"synthetic-not-executed")
    ruleset = tmp_path / "rules.yml"
    ruleset.write_text(
        "rules:\n- id: python.synthetic\n  metadata:\n    cwe: [CWE-295]\n"
    )
    record = {
        "schema": _gain["RECALL_SCHEMA"],
        "candidate": {
            "pattern_lane": {
                "ruleset_sha256": _gain["digest"](ruleset.read_bytes()),
                "opengrep_binary_sha256": _gain["digest"](binary.read_bytes()),
                "opengrep_version": "1.15.0",
            },
            "codeql_lane": {
                "bundle_sha256": _digest("bundle"),
                "query_sets_sha256": _digest("queries"),
            },
        },
        "detection_rule": {"class_families": {"CWE-295": "tls"}},
        "cases": [case],
    }
    record["summary"] = _gain["summarize_recall"](record)
    cache = tmp_path / "cache"
    target = cache / case["ghsa"] / parent[:12] / "src/App.py"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"source")
    return record, cache, target, binary, ruleset


@pytest.mark.parametrize(
    "mutation",
    [
        "status",
        "empty",
        "duplicate",
        "line_bool",
        "line_zero",
        "unordered",
        "path",
        "ghsa",
        "repo",
        "revision",
        "prefix_collision",
    ],
)
def test_advisory_synthetic_metadata_rejects_before_filesystem(tmp_path, mutation):
    record, _, _, _, _ = _synthetic_recall(tmp_path)
    case = record["cases"][0]
    item = case["prefix_files"][0]

    def collide():
        other = "a" * 12 + "c" * 28
        case["fixes"].append({"fix": "d" * 40, "parent": other})
        case["prefix_files"].append({**item, "parent": other})

    operations = {
        "status": lambda: case["pattern"].update(status="unknown"),
        "empty": lambda: case.update(prefix_files=[]),
        "duplicate": lambda: case["prefix_files"].extend([item]),
        "line_bool": lambda: item.update(hunk_lines=[[True, 3]]),
        "line_zero": lambda: item.update(hunk_lines=[[0, 3]]),
        "unordered": lambda: item.update(hunk_lines=[[3, 1]]),
        "path": lambda: item.update(path="../escape.py"),
        "ghsa": lambda: case.update(ghsa="../../outside"),
        "repo": lambda: case.update(repository="https://untrusted.example/repo"),
        "revision": lambda: item.update(parent="a" * 12),
        "prefix_collision": collide,
    }
    operations[mutation]()
    with pytest.raises((ValueError, TypeError)):
        _gain["verify_recall"](record)


@pytest.mark.parametrize(
    "path",
    [
        "../escape.py",
        "/absolute.py",
        "C:/drive.py",
        r"src\App.py",
        "%2e%2e/escape.py",
        "src/../App.py",
    ],
)
def test_advisory_cache_rejects_noncanonical_paths(tmp_path, path):
    record, cache, _, _, _ = _synthetic_recall(tmp_path)
    case = record["cases"][0]
    item = dict(case["prefix_files"][0], path=path)
    with pytest.raises((ValueError, OSError)):
        _gain["_cache_path"](cache, case, item)


def test_advisory_cache_rejects_existing_link_ancestor(tmp_path):
    record, cache, _, _, _ = _synthetic_recall(tmp_path)
    case = record["cases"][0]
    outside = tmp_path / "outside"
    outside.mkdir()
    link = cache / case["ghsa"] / ("a" * 12) / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("host does not grant creation of symbolic links")
    with pytest.raises((ValueError, OSError)):
        _gain["_cache_path"](
            cache, case, dict(case["prefix_files"][0], path="linked/file.py")
        )


@pytest.mark.parametrize("exit_code", [0, 1])
def test_advisory_synthetic_bounded_replay_accepts_complete_native_metadata(
    tmp_path, monkeypatch, exit_code
):
    import factoryline.assembly_process as process

    record, cache, target, binary, ruleset = _synthetic_recall(tmp_path)
    calls = []

    def runner(executable, argv, cwd, **kwargs):
        calls.append((executable, argv, kwargs))
        return {
            "exit_code": exit_code,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "reason": None,
            "stdout": json.dumps(
                {"results": [], "errors": [], "paths": {"scanned": [str(target)]}}
            ).encode(),
            "stderr": b"",
        }

    monkeypatch.setattr(process, "run_cli_detailed", runner)
    _gain["replay_pattern"](record, cache, str(binary), ruleset)
    assert len(calls) == 1 and calls[0][0] == str(binary.resolve())
    assert calls[0][2]["timeout"] == 180
    assert calls[0][2]["max_stream_bytes"] == 16 * 1024 * 1024
    assert calls[0][1][calls[0][1].index("--timeout") + 1] == "30"
    assert _gain["_recall_result_path"](str(target), cache) == (
        record["cases"][0]["ghsa"],
        "a" * 12,
        "src/App.py",
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "binary",
        "exit",
        "errors",
        "partial",
        "missing",
        "cleanup",
        "timeout",
        "overflow",
        "stderr",
        "json",
        "duplicate_json",
        "nonfinite",
        "drift",
        "scanned_traversal",
        "unknown_source",
        "skipped",
        "missing_errors",
        "missing_reason",
    ],
)
def test_advisory_synthetic_replay_rejects_incomplete_execution(
    tmp_path, monkeypatch, mutation
):
    import factoryline.assembly_process as process

    record, cache, target, binary, ruleset = _synthetic_recall(tmp_path)
    calls = []
    if mutation == "binary":
        binary.write_bytes(b"wrong binary")

    def runner(*args, **kwargs):
        calls.append(True)
        report = {"results": [], "errors": [], "paths": {"scanned": [str(target)]}}
        facts = {
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "reason": None,
            "stderr": b"",
        }
        operations = {
            "exit": lambda: facts.update(exit_code=2),
            "errors": lambda: report.update(errors=[{"type": "timeout"}]),
            "partial": lambda: report["paths"].update(scanned=[]),
            "missing": lambda: report.pop("paths"),
            "cleanup": lambda: facts.update(cleanup_confirmed=False),
            "timeout": lambda: facts.update(reason="timeout"),
            "overflow": lambda: facts.update(reason="output_limit"),
            "stderr": lambda: facts.update(stderr=b"x" * 65537),
            "drift": lambda: target.write_bytes(b"changed during invocation"),
            "scanned_traversal": lambda: report["paths"].update(
                scanned=["../outside.py"]
            ),
            "unknown_source": lambda: report.update(
                results=[
                    {
                        "path": str(target.parent / "Other.py"),
                        "check_id": "python.synthetic",
                        "start": {"line": 1},
                    }
                ]
            ),
            "skipped": lambda: report["paths"].update(skipped=[{"path": str(target)}]),
            "missing_errors": lambda: report.pop("errors"),
            "missing_reason": lambda: facts.pop("reason"),
        }
        operations.get(mutation, lambda: None)()
        facts["stdout"] = {
            "json": b"{",
            "duplicate_json": b'{"results":[],"results":[]}',
            "nonfinite": b'{"n":NaN}',
        }.get(mutation, json.dumps(report).encode())
        return facts

    monkeypatch.setattr(process, "run_cli_detailed", runner)
    with pytest.raises((ValueError, OSError, KeyError)):
        _gain["replay_pattern"](record, cache, str(binary), ruleset)
    assert len(calls) == (0 if mutation == "binary" else 1)


@pytest.mark.parametrize(
    "mutation", [None, "missing", "extra", "wrong_rule", "wrong_line"]
)
def test_advisory_nonempty_expected_detection_replay(tmp_path, monkeypatch, mutation):
    import factoryline.assembly_process as process

    record, cache, target, binary, ruleset = _synthetic_recall(tmp_path)
    case = record["cases"][0]
    hit = {
        "rule": "python.synthetic",
        "parent": "a" * 40,
        "path": "src/App.py",
        "line": 1,
    }
    case["pattern"].update(status="detected", detections=[hit])
    record["summary"] = _gain["summarize_recall"](record)
    result = {"path": str(target), "check_id": "python.synthetic", "start": {"line": 1}}
    results = [result]
    operations = {
        "missing": results.clear,
        "extra": lambda: results.append({**result, "start": {"line": 2}}),
        "wrong_rule": lambda: result.update(check_id="python.unknown"),
        "wrong_line": lambda: result.update(start={"line": 3}),
    }
    operations.get(mutation, lambda: None)()
    facts = {
        "exit_code": 0,
        "cleanup_confirmed": True,
        "streams_closed": True,
        "reason": None,
        "stderr": b"",
        "stdout": json.dumps(
            {"results": results, "errors": [], "paths": {"scanned": [str(target)]}}
        ).encode(),
    }
    monkeypatch.setattr(process, "run_cli_detailed", lambda *args, **kwargs: facts)
    if mutation is None:
        _gain["replay_pattern"](record, cache, str(binary), ruleset)
    else:
        with pytest.raises((ValueError, KeyError)):
            _gain["replay_pattern"](record, cache, str(binary), ruleset)


@pytest.mark.parametrize("mutation", [None, "download_digest", "existing_different"])
def test_advisory_fetch_admits_only_bound_nonoverwriting_bytes(
    tmp_path, monkeypatch, mutation
):
    import factoryline.assembly_process as process

    record, cache, target, _, _ = _synthetic_recall(tmp_path)
    target.unlink()
    if mutation == "existing_different":
        target.write_bytes(b"existing preserve")
    payload = b"wrong download" if mutation == "download_digest" else b"source"

    def runner(executable, argv, cwd, **kwargs):
        return {
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "reason": None,
            "stdout": payload if "show" in argv else b"",
            "stderr": b"",
        }

    monkeypatch.setattr(process, "run_cli_detailed", runner)
    if mutation is None:
        _gain["fetch_cache"](record, cache, tmp_path / "fetch")
        assert target.read_bytes() == b"source"
    else:
        with pytest.raises(ValueError):
            _gain["fetch_cache"](record, cache, tmp_path / "fetch")
        assert (
            target.read_bytes() == b"existing preserve"
            if mutation == "existing_different"
            else not target.exists()
        )


def _recall_detected_case(recall_record):
    case = next(c for c in recall_record["cases"] if c["pattern"]["detections"])
    return copy.deepcopy(case), dict(recall_record, cases=[case])


def test_advisory_recall_summarize_recall_counts_lanes_and_overlap(recall_record):
    case, _ = _recall_detected_case(recall_record)
    both = copy.deepcopy(case)
    both["codeql"].update(
        status="detected", detections=[{"rule": "q", "path": "p", "line": 1}]
    )
    neither = copy.deepcopy(case)
    neither["pattern"].update(status="not_detected", detections=[])
    neither["codeql"].update(status="no_extractor", detections=[])
    summary = _gain["summarize_recall"]({"cases": [both, neither]})
    total = summary["total"]
    assert (total["cases"], total["pattern_detected"], total["codeql_detected"]) == (
        2,
        1,
        1,
    )
    assert (total["combined_detected"], total["overlap"]) == (1, 1)
    assert (total["codeql_analyzed"], total["codeql_state_no_extractor"]) == (1, 1)
    assert summary["combined_not_held_out"]["overlap"] == 1


def test_advisory_recall_fetch_cache_writes_each_bound_prefix_file(
    recall_record, tmp_path, monkeypatch
):
    import factoryline.assembly_process as process

    subset, _, _, _, _ = _synthetic_recall(tmp_path)
    case = subset["cases"][0]
    calls = []

    def fake_run(executable, args, cwd, **kwargs):
        argv = [executable, *args]
        calls.append(argv)
        stdout = b""
        if argv[3] == "show":
            stdout = b"source"
        return {
            "exit_code": 0,
            "cleanup_confirmed": True,
            "reason": None,
            "stdout": stdout,
        }

    monkeypatch.setattr(process, "run_cli_detailed", fake_run)
    _gain["fetch_cache"](subset, tmp_path / "cache", tmp_path / "work")
    fetched = [argv for argv in calls if argv[3] == "fetch"]
    assert [argv[-1] for argv in fetched] == [fix["fix"] for fix in case["fixes"]]
    assert all(
        "--depth=2" in argv
        and argv[-2] == f"https://github.com/{case['repository']}.git"
        for argv in fetched
    )
    for item in case["prefix_files"]:
        written = _gain["_cache_path"](tmp_path / "cache", case, item)
        assert written.read_bytes() == b"source"


def test_advisory_recall_replays_native_paths_with_relative_cache(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    cache = Path("scan/cache")
    source = cache / "GHSA-test" / "abcdef" / "src" / "App.py"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"source")
    lookup = _gain["_recall_result_path"]
    expected = ("GHSA-test", "abcdef", "src/App.py")
    assert lookup(str(source), cache) == expected
    assert lookup(str(source.relative_to(cache)), cache) == expected
    assert lookup(str(source.absolute()), cache) == expected


def test_advisory_recall_replay_pattern_requires_identical_detections(
    recall_record, tmp_path, monkeypatch
):
    import factoryline.assembly_process as process

    subset, cache, _, binary, ruleset = _synthetic_recall(tmp_path)
    case = subset["cases"][0]
    case["pattern"].update(
        status="detected",
        detections=[
            {
                "rule": "python.synthetic",
                "parent": "a" * 40,
                "path": "src/App.py",
                "line": 1,
            }
        ],
    )
    subset["summary"] = _gain["summarize_recall"](subset)
    results = [
        {
            "path": str(cache / case["ghsa"] / hit["parent"][:12] / hit["path"]),
            "check_id": f"deploy.deep-adapters.rules.{hit['rule']}",
            "start": {"line": hit["line"]},
        }
        for hit in case["pattern"]["detections"]
    ]

    def fake_run(*args, **kwargs):
        scanned = [
            str(_gain["_cache_path"](cache, case, item))
            for item in case["prefix_files"]
        ]
        return {
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "reason": None,
            "stderr": b"",
            "stdout": json.dumps(
                {"results": results, "errors": [], "paths": {"scanned": scanned}}
            ).encode(),
        }

    monkeypatch.setattr(process, "run_cli_detailed", fake_run)
    _gain["replay_pattern"](subset, cache, str(binary), ruleset)
    results.append(
        dict(results[0], start={"line": results[0]["start"]["line"] + 10**6})
    )
    results[0] = dict(results[0], start={"line": results[0]["start"]["line"] + 10**6})
    with pytest.raises(ValueError, match="pattern replay differs"):
        _gain["replay_pattern"](subset, cache, str(binary), ruleset)
    altered = tmp_path / "ruleset.yml"
    altered.write_bytes(ruleset.read_bytes() + b"\n# altered\n")
    with pytest.raises(ValueError, match="ruleset bytes differ"):
        _gain["replay_pattern"](subset, cache, str(binary), altered)


def _benchmark_file(tmp_path, name, value):
    path = tmp_path / f"{name}.json"
    path.write_bytes(_gain["canonical_bytes"](value))
    return path, _gain["digest"](path.read_bytes())


def _signed_benchmark_fixture(
    tmp_path,
    execution_purpose,
    execution_hash,
    review_purpose,
    review_rows,
    *,
    duplicate_key=False,
    wrong_role=False,
):
    from factoryline.enterprise_receipts import generate_key_material, sign_payload

    entries, materials, signatures = [], [], []
    subjects = [("collector", execution_purpose, execution_hash, "benchmark-execution")]
    subjects.extend(
        (identity, review_purpose, subject, "benchmark-review")
        for identity, subject in review_rows
    )
    for index, (identity, purpose, subject, role) in enumerate(subjects):
        keyid = f"signer-{index}"
        if index == 2 and duplicate_key:
            material = materials[-1]
            root_key = {**entries[1], "keyid": keyid, "identity": identity}
        else:
            material = generate_key_material(
                out_dir=tmp_path / keyid,
                keyid=keyid,
                identity=identity,
                issuer="https://example.invalid/benchmark",
            )
            local_trust = json.loads(Path(material["trust_root"]).read_bytes())
            (root_key,) = local_trust["keys"]
        materials.append(material)
        root_key["roles"] = [
            "benchmark-execution" if index == 1 and wrong_role else role
        ]
        entries.append(root_key)
        signatures.append(
            sign_payload(
                {
                    "schema": _gain["STATEMENT_SCHEMA"],
                    "purpose": purpose,
                    "subject_sha256": subject,
                },
                payload_type=_gain["PAYLOAD_TYPE"],
                private_key_path=Path(material["private_key"]),
                keyid=keyid,
                identity=identity,
                issuer="https://example.invalid/benchmark",
            )
        )
    local_trust["keys"] = entries
    trust, pin = _benchmark_file(tmp_path, "benchmark-trust", local_trust)
    bundle, _ = _benchmark_file(
        tmp_path,
        "benchmark-attestations",
        {
            "schema": _gain["PROVENANCE_SCHEMA"],
            "execution": signatures[0],
            "reviewers": signatures[1:],
        },
    )
    return [
        "--provenance",
        str(bundle),
        "--trust-root",
        str(trust),
        "--trust-root-sha256",
        pin,
    ]


@pytest.mark.parametrize(
    "proof", ["valid", "wrong_role", "same_key", "bad_pin", "wrong_subject"]
)
def test_single_arm_cli_authenticates_execution_and_review_signatures(tmp_path, proof):
    contract, selection, reviewers = _single_arm_precision_panel()
    selection_path, selection_hash = _benchmark_file(tmp_path, "selection", selection)
    refs, subjects = [], []
    for review in reviewers:
        path, sha = _benchmark_file(tmp_path, review["reviewer_id"], review)
        refs.append({"path": path.name, "sha256": sha})
        subjects.append((review["reviewer_id"], sha))
    contract.update(
        selection={"path": selection_path.name, "sha256": selection_hash},
        reviewers=refs,
    )
    contract_path, _ = _benchmark_file(tmp_path, "contract", contract)
    options = _signed_benchmark_fixture(
        tmp_path,
        "precision-execution",
        "0" * 64 if proof == "wrong_subject" else selection_hash,
        "precision-labels",
        subjects,
        duplicate_key=proof == "same_key",
        wrong_role=proof == "wrong_role",
    )
    if proof == "bad_pin":
        options[-1] = "0" * 64
    output = tmp_path / "signed-precision.json"
    runner = subprocess.run(
        [
            sys.executable,
            str(_ROOT / "scripts/verify_precision_gain.py"),
            str(contract_path),
            "--out",
            str(output),
            *options,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    measured = json.loads(output.read_bytes())
    if proof == "valid":
        assert runner.returncode == 0, runner.stderr
        assert measured["provenance"]["state"] == "AUTHENTICATED_STATEMENTS"
        assert measured["provenance"]["review_independence"] == "UNESTABLISHED"
        assert measured["disagreements"] == ["b"]
        assert measured["publication_eligible"] is False
    else:
        assert runner.returncode == 2
        assert measured["state"] == "INVALID"
        assert {
            "wrong_role": "not authorized for benchmark-review",
            "same_key": "distinct signer identities and keys",
            "bad_pin": "evidence digest mismatch",
            "wrong_subject": "different subject or purpose",
        }[proof] in measured["reason"]


@pytest.mark.parametrize(
    "condition",
    [
        "linked",
        "disagree",
        "wrong_span",
        "ambiguous",
        "digest_drift",
        "missing_digest",
        "wrong_scope",
        "failed_run",
        "malformed_result",
        "source_drift",
        "tool_drift",
        "scan_gap",
        "native_missing",
        "native_gap",
        "native_diagnostic",
        "native_span_drift",
        "native_digest_drift",
        "dual_lane",
        "second_parent",
    ],
)
def test_advisory_linked_recall_requires_trusted_exact_finding(
    tmp_path, capsys, condition
):
    record, *_ = _synthetic_recall(tmp_path)
    absent = copy.deepcopy(record["cases"][0])
    absent.update(ghsa="GHSA-2345-6789-cfgg", ecosystem="PHP")
    absent.pop("cwes")
    record["cases"].append(absent)
    original = record["cases"][0]
    record["detection_rule"]["class_families"].update(
        {"CWE-297": "tls", "CWE-79": "xss"}
    )
    original["cwes"].extend(["CWE-297", "CWE-79"])
    if condition == "second_parent":
        original["fixes"].append({"fix": "d" * 40, "parent": "c" * 40})
        original["prefix_files"].append(
            {**original["prefix_files"][0], "parent": "c" * 40}
        )
    revision = original["fixes"][-1]["parent"]
    record["summary"] = _gain["summarize_recall"](record)
    record_path, record_sha = _benchmark_file(tmp_path, "strict-recall", record)
    result = {
        "ruleId": "fixture.arithmetic",
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/library.py"},
                    "region": {
                        "startLine": 42,
                        "startColumn": 4,
                        "endLine": 42,
                        "endColumn": 8,
                    },
                }
            }
        ],
    }
    capture, capture_sha = _benchmark_file(
        tmp_path,
        "owned-capture",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "invocations": [{"executionSuccessful": condition != "failed_run"}],
                    "results": {
                        "ambiguous": [result, result],
                        "malformed_result": ["invalid"],
                    }.get(condition, [result]),
                }
            ],
        },
    )
    source = tmp_path / "owned-source"
    source_files = {
        "src/App.py": b"source",
        "src/library.py": b"# harmless source evidence\\n" * 50,
    }
    for path, data in source_files.items():
        target = source / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    tree = _gain["digest"](
        _gain["canonical_bytes"](
            {path: _gain["digest"](data) for path, data in source_files.items()}
        )
    )
    scopes = [
        {
            "lane": "codeql",
            "scope": "changed_files" if condition == "wrong_scope" else "repository",
        },
        {"lane": "pattern", "scope": "repository"},
    ]
    keys, rows = [], []
    raw_path = None
    use_pattern = condition == "dual_lane" or condition.startswith("native_")
    for scope in scopes if use_pattern else scopes[:1]:
        lane = scope["lane"]
        key = {**scope, "ghsa": original["ghsa"], "source_revision": revision}
        profile = record["candidate"][lane + "_lane"]
        engine, rules = (
            ("bundle_sha256", "query_sets_sha256")
            if lane == "codeql"
            else ("opengrep_binary_sha256", "ruleset_sha256")
        )
        report_sha = None if condition == "missing_digest" else capture_sha
        native = {}
        if lane == "pattern" and condition != "native_missing":
            raw_path, raw_sha = _benchmark_file(
                tmp_path,
                "original-pattern-report",
                {
                    "paths": {
                        "scanned": ["src/App.py"]
                        if condition == "native_gap"
                        else sorted(source_files),
                        "skipped": [],
                    },
                    "errors": ["partial analysis"]
                    if condition == "native_diagnostic"
                    else [],
                    "results": [
                        {
                            "path": "src/library.py",
                            "check_id": result["ruleId"],
                            "start": {
                                "line": 42,
                                "col": 5 if condition == "native_span_drift" else 4,
                            },
                            "end": {"line": 42, "col": 8},
                        }
                    ],
                },
            )
            native["native_report"] = {"path": raw_path.name, "sha256": raw_sha}
        coverage_path, coverage_sha = _benchmark_file(
            tmp_path,
            lane + "-coverage",
            {
                "schema": "factory.advisory-engine-coverage.v1",
                "engine_sha256": _digest("other tool")
                if condition == "tool_drift"
                else profile[engine],
                "configuration_sha256": profile[rules],
                "source_revision": revision,
                "source_tree_sha256": tree,
                "sarif_sha256": report_sha,
                "expected_paths": sorted(source_files),
                "scanned_paths": ["src/App.py"]
                if condition == "scan_gap"
                else sorted(source_files),
                "skipped": [],
                "errors": [],
                **native,
            },
        )
        keys.append(key)
        rows.append(
            {
                **key,
                "state": "complete",
                "source_root": source.name,
                "source_tree_sha256": tree,
                "capture": {"path": capture.name, "sha256": report_sha},
                "coverage": {"path": coverage_path.name, "sha256": coverage_sha},
            }
        )
    observations, obs_sha = _benchmark_file(
        tmp_path,
        "linked-observations",
        {
            "schema": _gain["LINKS_SCHEMA"],
            "record_sha256": record_sha,
            "candidate_sha256": _gain["digest"](
                _gain["canonical_bytes"](record["candidate"])
            ),
            "registered_scopes": scopes,
            "rows": rows,
        },
    )
    finding = {
        "path": "src/library.py",
        "line": 42,
        "column": 5 if condition == "wrong_span" else 4,
        "end_line": 42,
        "end_column": 8,
        "rule": result["ruleId"],
    }
    review_paths, subjects = [], []
    for reviewer in ("one", "two"):
        labels = [{**key, "verdict": "linked", "finding": finding} for key in keys]
        if reviewer == "two" and condition == "disagree":
            labels = [{**key, "verdict": "unclear"} for key in keys]
        path, subject = _benchmark_file(
            tmp_path,
            reviewer,
            {
                "schema": _gain["LABELS_SCHEMA"],
                "observations_sha256": obs_sha,
                "reviewer_id": reviewer,
                "labels": labels,
            },
        )
        review_paths.extend(["--link-review", str(path)])
        subjects.append((reviewer, subject))
    options = _signed_benchmark_fixture(
        tmp_path,
        "advisory-execution",
        obs_sha,
        "advisory-link-labels",
        subjects,
    )
    tampered = {"digest_drift": capture, "native_digest_drift": raw_path}.get(condition)
    if tampered is not None:
        tampered.write_bytes(tampered.read_bytes() + b" ")
    if condition == "source_drift":
        (source / "src/library.py").write_bytes(b"# changed owned evidence")
    status = _gain["recall_main"](
        [
            str(record_path),
            "--linked-observations",
            str(observations),
            *review_paths,
            *options,
        ]
    )
    output = json.loads(capsys.readouterr().out)
    if condition in {"linked", "disagree", "dual_lane", "second_parent"}:
        assert status == 0
        assert output["measurement"] == "STRICT_OLD_SIDE_HUNK"
        assert output["summary"]["total"]["combined_detected"] == 0
        linked = output["advisory_linked_recall"]
        results, pattern = linked["scope_results"]
        assert pattern["total"]["unexecuted"] == (1 if condition == "dual_lane" else 2)
        assert linked["combined"]["unique_linked"] == (condition != "disagree")
        assert linked["combined"]["linked_by_both_lanes"] == (condition == "dual_lane")
        assert linked["publication_eligible"] is False
        assert results["by_ecosystem"]["PHP"]["unexecuted"] == 1
        assert results["by_family"] == {
            "tls": results["by_ecosystem"]["python"],
            "unclassified": results["by_ecosystem"]["PHP"],
            "xss": results["by_ecosystem"]["python"],
        }
        assert pattern["by_family"]["tls"]["executed"] == (condition == "dual_lane")
        total = results["total"]
        assert total["registered"] == 2
        assert total["executed"] == 1
        assert (
            total["linked"]
            == total["linked_outside_hunk"]
            == (total["linked_outside_changed_files"])
            == (condition != "disagree")
        )
        assert total["review_unresolved"] == (condition == "disagree")
    else:
        assert status == 1
        assert output["state"] == "REJECTED"
        assert {
            "wrong_span": "absent or ambiguous",
            "ambiguous": "absent or ambiguous",
            "missing_digest": "requires a SHA-256",
            "digest_drift": "evidence digest mismatch",
            "wrong_scope": "outside its changed-file scan scope",
            "failed_run": "no successful execution evidence",
            "malformed_result": "invalid SARIF result",
            "source_drift": "source snapshot byte fingerprints differ",
            "tool_drift": "unbound to the source, tool",
            "scan_gap": "incomplete registered scan coverage",
            "native_missing": "requires the original engine report",
            "native_gap": "original pattern report has incomplete or different coverage",
            "native_diagnostic": "original pattern report has incomplete or different coverage",
            "native_span_drift": "original pattern report and SARIF findings differ",
            "native_digest_drift": "evidence digest mismatch",
        }[condition] in output["error"]


def _saved_score_fixture(tmp_path, complete, case, pattern, condition):
    revision = complete["source_revision"]
    packets = copy.deepcopy(case["prefix_files"])
    if condition == "score_packet":
        packets[0]["sha256"] = "0" * 64
    score_case = {
        "ghsa": complete["ghsa"],
        "revisions": {"old": "0" * 40 if condition == "score_revision" else revision},
        "source_packets": {"old": packets},
        "captures": {
            "old": {
                key: complete[key] for key in ("source_root", "sarif", "native_report")
            }
        },
        "scan_sides": {
            "old": {
                "failed_exit": False,
                "exit_code": 0,
                "timeouts": int(condition == "score_timeout"),
                "blocking_parse_errors": 0,
                "other": 0,
                "report_sha256": "0" * 64
                if condition == "score_ref"
                else complete["sarif"]["sha256"],
                "coverage_report_sha256": complete["native_report"]["sha256"],
            }
        },
    }
    section = {
        "ruleset_sha256": "0" * 64
        if condition == "score_rules"
        else pattern["ruleset_sha256"],
        "cases": [score_case, score_case]
        if condition == "score_duplicate"
        else [score_case],
    }
    engine = {
        "executable_sha256": "0" * 64
        if condition in {"score_engine", "score_engine_plain"}
        else pattern["opengrep_binary_sha256"]
    }
    if condition in {"score_eval", "score_engine"}:
        score = {
            "schema": "factory.recall-evaluation.v1",
            "dev": [{"after_evidence": section}],
        }
    else:
        score = {"schema": "factory.recall-result.v1", **section}
    if condition != "score_engine_missing":
        score["engine"] = engine
    if condition == "score_large":
        score["padding"] = " " * 10_100_000
    path, checksum = _benchmark_file(tmp_path, "saved-score", score)
    return {"path": path.name, "sha256": checksum}


@pytest.mark.parametrize(
    ("condition", "error"),
    [
        ("valid", None),
        ("wrong_tool", "do not match the registered candidate"),
        ("wrong_version", "version differs from the candidate"),
        ("scanner_fingerprint", "differs from the recorded scanner fingerprint"),
        ("coverage_gap", "incomplete registered scan coverage"),
        ("other_finding", "report and SARIF findings differ"),
        ("source_drift", "differs from registered pre-fix bytes"),
        ("duplicate", "duplicate linked observation"),
        ("score_plain", None),
        ("score_large", None),
        ("score_eval", None),
        ("score_revision", "no capture at the registered revision"),
        ("score_rules", "saved score ruleset differs"),
        ("score_engine", "saved evaluation engine differs"),
        ("score_engine_plain", "saved score engine differs"),
        ("score_engine_missing", "saved score has no scanner fingerprint"),
        ("score_timeout", "old-side execution errors"),
        ("score_ref", "references disagree with scanner receipts"),
        ("score_packet", "differs from saved score packet fingerprints"),
        ("score_duplicate", "duplicate saved score case and revision"),
        ("score_conflict", "requires an unambiguous changed-file scope"),
    ],
)
def test_prepare_linked_capture_batch(tmp_path, capsys, condition, error):
    record, _, old_file, engine, rules = _synthetic_recall(tmp_path)
    case = record["cases"][0]
    revision = case["fixes"][0]["parent"]
    record_path, record_sha = _benchmark_file(tmp_path, "registered-record", record)
    source_file = tmp_path / "source" / "src" / "App.py"
    source_file.parent.mkdir(parents=True)
    source_file.write_bytes(
        b"changed" if condition == "source_drift" else old_file.read_bytes()
    )
    if condition == "wrong_tool":
        engine.write_bytes(b"different engine artifact")
    native, native_sha = _benchmark_file(
        tmp_path,
        "native",
        {
            "version": "mismatch" if condition == "wrong_version" else "1.15.0",
            "paths": {
                "scanned": [] if condition == "coverage_gap" else ["src/App.py"],
                "skipped": [],
            },
            "errors": [],
            "results": [
                {
                    "path": "src/App.py",
                    "check_id": "python.other"
                    if condition == "other_finding"
                    else "python.synthetic",
                    "start": {"line": 1, "col": 1},
                    "end": {"line": 1, "col": 7},
                }
            ],
        },
    )
    sarif, sarif_sha = _benchmark_file(
        tmp_path,
        "sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "invocations": [{"executionSuccessful": True}],
                    "results": [
                        {
                            "ruleId": "python.synthetic",
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/App.py"},
                                        "region": {
                                            "startLine": 1,
                                            "startColumn": 1,
                                            "endLine": 1,
                                            "endColumn": 7,
                                        },
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        },
    )
    pattern = {"lane": "pattern", "scope": "changed_files"}
    codeql = {"lane": "codeql", "scope": "repository"}
    key = {"ghsa": case["ghsa"], "source_revision": revision}
    complete = {
        **pattern,
        **key,
        "state": "complete",
        "source_root": "source",
        "native_report": {"path": native.name, "sha256": native_sha},
        "sarif": {
            "path": sarif.name,
            "sha256": "0" * 64 if condition == "scanner_fingerprint" else sarif_sha,
        },
    }
    rows = [complete, {**codeql, **key, "state": "unknown"}]
    if condition == "duplicate":
        rows.append(complete)
    plan_data = {
        "schema": "factory.advisory-capture-plan.v1",
        "record": record_path.name,
        "opengrep": engine.name,
        "ruleset": rules.name,
        "registered_scopes": [pattern, codeql],
        "rows": rows,
    }
    if condition.startswith("score_"):
        plan_data["score_result"] = _saved_score_fixture(
            tmp_path, complete, case, record["candidate"]["pattern_lane"], condition
        )
        if condition != "score_conflict":
            rows[0] = {**pattern, **key, "state": "complete"}
    plan, _ = _benchmark_file(tmp_path, "capture-plan", plan_data)
    status = _gain["prepare_captures_main"]([str(plan)])
    result = json.loads(capsys.readouterr().out)
    if error is not None:
        assert status == 1
        assert result["state"] == "REJECTED" and error in result["error"]
        assert not list(tmp_path.glob("linked-observations-*.json"))
        return

    assert status == 0
    assert result["state"] == "PREPARED"
    assert result["provenance"] == "UNATTESTED"
    assert result["complete_captures"] == 1
    reference = result["observations"]
    observations, _ = _gain["_benchmark_evidence"](
        tmp_path / reference["path"], reference["sha256"]
    )
    _, groups, findings = _gain["_observations"](
        record, record_sha, observations, tmp_path
    )
    assert groups == {("pattern", "changed_files"), ("codeql", "repository")}
    assert list(next(iter(findings.values()))) == [
        ("src/App.py", 1, 1, 1, 7, "python.synthetic")
    ]
    assert _gain["prepare_captures_main"]([str(plan)]) == 0
    assert json.loads(capsys.readouterr().out) == result
    if reference := plan_data.get("score_result"):
        assert observations["score_result"] == reference
        original = tmp_path / reference["path"]
        original.write_bytes(original.read_bytes() + b" ")
        with pytest.raises(ValueError, match="recorded scanner fingerprint"):
            _gain["_observations"](record, record_sha, observations, tmp_path)


REVIEW_RULES = """rules:
  - id: javascript.parameter-shell-command
    metadata:
      confidence: LOW
      cwe: ["CWE-78"]
  - id: python.unsafe-deserialization-unscoped
    metadata:
      confidence: HIGH
      cwe: ["CWE-502"]
"""


def test_wilson_matches_known_interval():
    assert _gain["review_wilson"](25, 54) == [0.3369, 0.5939]
    assert _gain["review_wilson"](0, 0) is None
    assert _gain["beta_mean"](0, 0) == 0.5


def test_tiers_need_enough_decided_alerts_and_a_lower_bound():
    assert _gain["tier_for"](19, 0) == "unqualified"
    assert _gain["tier_for"](40, 1) == "default"
    assert _gain["tier_for"](12, 8) == "review"
    assert _gain["tier_for"](2, 18) == "retire"


def _alerts(tmp_path: Path) -> Path:
    source = tmp_path / "case" / "app.js"
    source.parent.mkdir()
    source.write_text("\n".join(f"line {n}" for n in range(1, 21)) + "\n")
    rows = [
        {
            "case": "GHSA-aaaa-bbbb-cccc",
            "root": str(tmp_path / "case"),
            "path": "app.js",
            "line": n,
            "rule": "javascript.parameter-shell-command",
            "on_fix_hunk": n == 3,
        }
        for n in (3, 7, 9)
    ]
    rows.append(dict(rows[0]))  # a duplicate report of the same alert
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(rows))
    return path


def test_blind_packet_samples_each_rule_without_order_bias(tmp_path):
    rules = tmp_path / "review-rules.yml"
    rules.write_text(REVIEW_RULES + "  - id: fixture.unmapped\n", encoding="utf-8")
    _, review_rules = _gain["load_review_rules"](rules)
    cwes = _gain["rule_cwes"](review_rules)
    assert cwes == {
        "fixture.unmapped": [],
        "javascript.parameter-shell-command": ["CWE-78"],
        "python.unsafe-deserialization-unscoped": ["CWE-502"],
    }
    rows = _gain["read_json"](_alerts(tmp_path))[:-1]
    identify = _gain["item_id"]
    assert identify({**rows[0], "on_fix_hunk": False}) == identify(rows[0])
    assert len({identify(row) for row in rows}) == len(rows)
    other_rule = {**rows[0], "rule": "fixture.unmapped"}
    assert identify(other_rule) != identify(rows[0])
    rows.append(other_rule)
    choose = _gain["stratified"]
    selected = choose(rows, per_rule=2, seed=29)
    assert selected == choose(list(reversed(rows)), per_rule=2, seed=29)
    assert other_rule in selected
    assert len(selected) == 3
    malformed = tmp_path / "invalid.json"
    malformed.write_text("{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        _gain["read_json"](malformed)


def test_blind_packet_and_ledger_distinguish_exact_alert_spans(tmp_path):
    alerts = _alerts(tmp_path)
    first, second, *_ = _gain["read_json"](alerts)
    rows = [
        {**first, "span": [1, 0, 3]},
        {**first, "span": [4, 0, 6]},
        {**second, "span": [1, 0, 3]},
    ]
    alerts.write_text(json.dumps([*rows, rows[0]]), encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES, encoding="utf-8")
    packet_path, key_path = tmp_path / "packet.json", tmp_path / "key.json"
    _gain["build_packet"](
        argparse.Namespace(
            alerts=alerts,
            rules=rules,
            cohort="owned",
            seed=7,
            per_rule=30,
            out=packet_path,
            key=key_path,
        )
    )
    packet = _gain["read_json"](packet_path)
    key = _gain["read_json"](key_path)["key"]
    assert len(packet["items"]) == 3
    assert {(row["line"], tuple(row["span"])) for row in packet["items"]} == {
        (3, (1, 0, 3)),
        (3, (4, 0, 6)),
        (7, (1, 0, 3)),
    }
    joined = [{**item, **key[item["item"]]} for item in packet["items"]]
    assert len({_gain["_alert_identity"](item) for item in joined}) == 3
    assert all(
        "rule" not in item and "on_fix_hunk" not in item for item in packet["items"]
    )


@pytest.mark.parametrize("mismatch", [None, "source", "ruleset"])
def test_review_packet_binds_context_and_rules_from_single_reads(
    tmp_path, monkeypatch, mismatch
):
    alerts = _alerts(tmp_path)
    row = _gain["read_json"](alerts)[0]
    source = Path(row["root"]) / row["path"]
    source_sha = _gain["digest"](source.read_bytes())
    row["source_sha256"] = "0" * 64 if mismatch == "source" else source_sha
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES, encoding="utf-8")
    rules_sha = _gain["digest"](rules.read_bytes())
    row["rules_sha256"] = "0" * 64 if mismatch == "ruleset" else rules_sha
    alerts.write_text(json.dumps([row]), encoding="utf-8")
    args = argparse.Namespace(
        alerts=alerts,
        rules=rules,
        cohort="owned",
        seed=7,
        per_rule=1,
        out=tmp_path / "packet.json",
        key=tmp_path / "key.json",
    )
    reads = {source: 0, rules: 0}
    original_open = Path.open

    def tracked_open(path, mode="r", *positional, **named):
        if path in reads:
            reads[path] += 1
        return original_open(path, mode, *positional, **named)

    monkeypatch.setattr(Path, "open", tracked_open)
    if mismatch:
        with pytest.raises(ValueError, match=f"review {mismatch} digest mismatch"):
            _gain["build_packet"](args)
        assert not args.out.exists() and not args.key.exists()
        return

    _gain["build_packet"](args)
    packet = _gain["read_json"](args.out)
    key = _gain["read_json"](args.key)["key"][packet["items"][0]["item"]]
    assert reads == {source: 1, rules: 1}
    assert packet["rules_sha256"] == rules_sha
    assert key["source_sha256"] == source_sha
    assert "    3> line 3" in packet["items"][0]["context"]


def test_packet_is_blinded_deduplicated_and_sealed(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    _gain["build_packet"](
        argparse.Namespace(
            alerts=_alerts(tmp_path),
            rules=rules,
            cohort="t",
            seed=7,
            per_rule=30,
            out=tmp_path / "p.json",
            key=tmp_path / "k.json",
        )
    )
    packet = json.loads((tmp_path / "p.json").read_text())
    key = json.loads((tmp_path / "k.json").read_text())
    assert len(packet["items"]) == 3
    assert all(
        "rule" not in item and "on_fix_hunk" not in item for item in packet["items"]
    )
    assert {item["claimed_weakness"] for item in packet["items"]} == {
        "command injection"
    }
    assert key["packet_sha256"] == _gain["digest"]((tmp_path / "p.json").read_bytes())
    marked = [
        line for line in packet["items"][0]["context"].splitlines() if line[5] == ">"
    ]
    assert len(marked) == 1


def _labels(packet: dict, verdicts: list[str], name: str, tmp_path: Path) -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(
        json.dumps(
            {
                "reviewer": name,
                "packet_sha256": _gain["digest"]((tmp_path / "p.json").read_bytes()),
                "labels": [
                    {"item": item["item"], "verdict": verdict, "reason": "r"}
                    for item, verdict in zip(packet["items"], verdicts)
                ],
            }
        )
    )
    return path


def test_native_review_preserves_blinding_and_capture_identity(tmp_path):
    span = {"startLine": 12, "startColumn": 1, "endColumn": 6}
    packet = {
        "schema": "factory.recall-native-precision-packet.v1",
        "items": [
            {
                "item": "opaque-review-id",
                "file": "Example.java",
                "context": "parse(input)",
                "span": span,
            }
        ],
    }

    def write(name, document):
        path = tmp_path / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def sha(path):
        return _gain["digest"](path.read_bytes())

    packet_path = write("p.json", packet)
    capture = {
        "case": "synthetic-exposed-case",
        "side": "fixed",
        "rule": "java/example",
        "source_bytes": 32,
        "region": span,
        "revision": "a" * 40,
        **{
            f"{name}_sha256": "b" * 64
            for name in ("source", "alert", "observation", "sarif", "archive", "input")
        },
    }
    key = {"packet_sha256": sha(packet_path), "key": {"opaque-review-id": capture}}
    key_path = write("k.json", key)
    evidence = write(
        "evidence.json",
        {
            "schema": "factory.local-precision-evidence.v1",
            "scope": {"joined_sha256": "c" * 64, "bundle_sha256": "d" * 64},
            "packet_sha256": sha(packet_path),
            "answer_key_sha256": sha(key_path),
            "items": 1,
            "case_count": 1,
            "includes_fix_diff": False,
            "eligible_hits_added": 0,
        },
    )
    labels = [_labels(packet, ["FP"], name, tmp_path) for name in ("a", "b")]
    out = tmp_path / "adjudicated.json"
    args = [
        "adjudicate",
        "--packet",
        str(packet_path),
        "--key",
        str(key_path),
        "--labels",
        *map(str, labels),
        "--reviewer",
        "a",
        "b",
        "--out",
        str(out),
    ]
    with pytest.raises(SystemExit, match="native evidence"):
        _gain["review_main"](args)
    args += ["--native-evidence", str(evidence)]
    _gain["review_main"](args)
    result = json.loads(out.read_bytes())
    assert result["schema"] == "factory.adjudicated-native-precision.v1"
    assert result["inputs"]["native_evidence"]["sha256"] == sha(evidence)
    assert result["final_counts"] == {"FP": 1}
    assert result["rows"][0]["line"] == 12
    assert all(result["rows"][0][field] == value for field, value in capture.items())
    assert "case" not in json.loads(packet_path.read_bytes())["items"][0]
    with pytest.raises(SystemExit, match="pattern confidence"):
        _gain["compute_ledger"]([out])

    capture["region"] = {**span, "startLine": 13}
    write("k.json", key)
    with pytest.raises(SystemExit, match="native evidence"):
        _gain["review_main"](args)


def test_judge_and_adjudication_flow(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    _gain["review_main"](
        [
            "packet",
            "--alerts",
            str(_alerts(tmp_path)),
            "--rules",
            str(rules),
            "--cohort",
            "t",
            "--seed",
            "7",
            "--out",
            str(tmp_path / "p.json"),
            "--key",
            str(tmp_path / "k.json"),
        ]
    )
    packet = json.loads((tmp_path / "p.json").read_text())
    first = _labels(packet, ["TP", "FP", "TP"], "a", tmp_path)
    second = _labels(packet, ["TP", "UNCLEAR", "FP"], "b", tmp_path)
    packet_sha = _gain["digest"]((tmp_path / "p.json").read_bytes())
    first_labels, second_labels = _gain["review_label_pair"](
        [first, second], packet, packet_sha, ["a", "b"]
    )
    assert [row["verdict"] for row in first_labels] == ["TP", "FP", "TP"]
    assert [row["verdict"] for row in second_labels] == ["TP", "UNCLEAR", "FP"]
    transposed = {"packet_sha256": packet_sha, "labels": list(reversed(first_labels))}
    with pytest.raises(SystemExit, match="item order"):
        _gain["labels_by_position"](packet, transposed, packet_sha)
    _gain["build_judge"](
        argparse.Namespace(
            packet=tmp_path / "p.json",
            labels=[first, second],
            context=None,
            out=tmp_path / "j-in.json",
        )
    )
    disagreements = json.loads((tmp_path / "j-in.json").read_text())["disagreements"]
    assert [row["position"] for row in disagreements] == [1, 2]
    (tmp_path / "j.json").write_text(
        json.dumps(
            {
                "packet_sha256": _gain["digest"]((tmp_path / "p.json").read_bytes()),
                "judge_packet_sha256": _gain["digest"](
                    (tmp_path / "j-in.json").read_bytes()
                ),
                "verdicts": [
                    {"position": 1, "item": disagreements[0]["item"], "verdict": "FP"},
                    {"position": 2, "item": disagreements[1]["item"], "verdict": "TP"},
                ],
            }
        )
    )
    _gain["review_main"](
        [
            "adjudicate",
            "--packet",
            str(tmp_path / "p.json"),
            "--key",
            str(tmp_path / "k.json"),
            "--labels",
            str(first),
            str(second),
            "--reviewer",
            "a",
            "b",
            "--judge",
            str(tmp_path / "j.json"),
            "--judge-packet",
            str(tmp_path / "j-in.json"),
            "--judge-name",
            "j",
            "--out",
            str(tmp_path / "adj.json"),
        ]
    )
    adjudicated = json.loads((tmp_path / "adj.json").read_text())
    assert adjudicated["inputs"]["judge_assignment"]["sha256"] == _gain["digest"](
        (tmp_path / "j-in.json").read_bytes()
    )
    assert adjudicated["final_counts"] == {"TP": 2, "FP": 1}
    assert [row["final"] for row in adjudicated["rows"]] == ["TP", "FP", "TP"]
    _gain["review_main"](
        [
            "ledger",
            "--adjudicated",
            str(tmp_path / "adj.json"),
            "--out",
            str(tmp_path / "led.json"),
        ]
    )
    entry = json.loads((tmp_path / "led.json").read_text())["rules"][
        "javascript.parameter-shell-command"
    ]
    assert (entry["tp"], entry["fp"], entry["evidence_tier"]) == (2, 1, "unqualified")


def test_adjudication_refuses_unjudged_disagreement_and_foreign_key(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    _gain["review_main"](
        [
            "packet",
            "--alerts",
            str(_alerts(tmp_path)),
            "--rules",
            str(rules),
            "--cohort",
            "t",
            "--seed",
            "7",
            "--out",
            str(tmp_path / "p.json"),
            "--key",
            str(tmp_path / "k.json"),
        ]
    )
    packet = json.loads((tmp_path / "p.json").read_text())
    first = _labels(packet, ["TP", "FP", "TP"], "a", tmp_path)
    second = _labels(packet, ["TP", "TP", "TP"], "b", tmp_path)
    args = [
        "adjudicate",
        "--packet",
        str(tmp_path / "p.json"),
        "--key",
        str(tmp_path / "k.json"),
        "--labels",
        str(first),
        str(second),
        "--reviewer",
        "a",
        "b",
        "--out",
        str(tmp_path / "adj.json"),
    ]
    with pytest.raises(SystemExit, match="no judge verdict"):
        _gain["review_main"](args)
    labels = json.loads(first.read_text())
    original = labels["packet_sha256"]
    labels["packet_sha256"] = "0" * 64
    first.write_text(json.dumps(labels))
    with pytest.raises(
        SystemExit, match="reviewer labels belong to a different packet"
    ):
        _gain["review_main"](args)
    labels["packet_sha256"] = original
    labels["reviewer"] = "b"
    first.write_text(json.dumps(labels))
    with pytest.raises(SystemExit, match="distinct expected reviewers"):
        _gain["review_main"](args)
    labels["reviewer"] = "a"
    first.write_text(json.dumps(labels))
    key = json.loads((tmp_path / "k.json").read_text())
    key["packet_sha256"] = "0" * 64
    (tmp_path / "k.json").write_text(json.dumps(key))
    with pytest.raises(SystemExit, match="different packet"):
        _gain["review_main"](args)


def _adjudicated(tmp_path, rules, rows, name="adj.json"):
    revisions = _gain["rule_revisions"](rules)
    document = {
        "independence": "test",
        "rows": [
            {
                "case": "GHSA-aaaa-bbbb-cccc",
                "file": "app.js",
                "line": line,
                "source_sha256": "s" * 64,
                "rule": rule,
                "rule_revision": revisions[rule],
                "final": verdict,
            }
            for line, rule, verdict in rows
        ],
    }
    path = tmp_path / name
    path.write_text(json.dumps(document))
    return path


def test_tier_thresholds_use_full_precision_bounds():
    # Rounded to four places these lower bounds read 0.8000 and 0.3000.
    assert _gain["wilson_exact"](87, 99)[0] < 0.80
    assert _gain["tier_for"](87, 12) == "review"
    assert _gain["wilson_exact"](56, 150)[0] < 0.30
    assert _gain["tier_for"](56, 94) == "retire"


def test_ledger_is_order_independent_and_rejects_conflicts(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    shell = "javascript.parameter-shell-command"
    first = _adjudicated(
        tmp_path, rules, [(3, shell, "TP"), (7, shell, "FP")], "a.json"
    )
    second = _adjudicated(
        tmp_path, rules, [(7, shell, "FP"), (9, shell, "UNCLEAR")], "b.json"
    )
    revisions = _gain["rule_revisions"](rules)
    forward = _gain["compute_ledger"]([first, second], revisions)
    backward = _gain["compute_ledger"]([second, first], revisions)
    assert forward == backward
    entry = forward["rules"][shell]
    assert (entry["tp"], entry["fp"], entry["unclear"], entry["decided"]) == (
        1,
        1,
        1,
        2,
    )
    assert entry["decision_coverage"] == round(2 / 3, 4)
    assert len(entry["sample_origins"]) == 2
    conflict = _adjudicated(tmp_path, rules, [(7, shell, "TP")], "c.json")
    with pytest.raises(SystemExit, match="conflicting verdicts"):
        _gain["compute_ledger"]([first, conflict], revisions)


def test_revised_rule_does_not_inherit_older_confidence(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    shell = "javascript.parameter-shell-command"
    evidence = _adjudicated(tmp_path, rules, [(n, shell, "TP") for n in range(30)])
    revised = tmp_path / "revised.yml"
    revised.write_text(
        REVIEW_RULES.replace(
            "  - id: javascript.parameter-shell-command\n",
            "  - id: javascript.parameter-shell-command\n    languages: [javascript]\n",
        )
    )
    entry = _gain["compute_ledger"]([evidence], _gain["rule_revisions"](revised))[
        "rules"
    ][shell]
    assert (entry["decided"], entry["stale_rows_excluded"], entry["evidence_tier"]) == (
        0,
        30,
        "unqualified",
    )
    legacy = json.loads(evidence.read_text())
    for row in legacy["rows"]:
        del row["rule_revision"]
    evidence.write_text(json.dumps(legacy))
    unbound = _gain["compute_ledger"]([evidence], _gain["rule_revisions"](rules))
    assert unbound["rules"][shell]["stale_rows_excluded"] == 30


def test_check_recomputes_tiers_and_rejects_stale_or_inflated_ledgers(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    shell = "javascript.parameter-shell-command"
    pickle = "python.unsafe-deserialization-unscoped"
    weak = _adjudicated(
        tmp_path, rules, [(n, shell, "FP") for n in range(25)] + [(99, shell, "TP")]
    )
    args = ["check", "--adjudicated", str(weak), "--rules", str(rules)]
    # Retired shell evidence and HIGH confidence without evidence both fail.
    assert _gain["review_main"](args) == 1
    strong = _adjudicated(
        tmp_path,
        rules,
        [(n, pickle, "TP") for n in range(60)]
        + [(n, shell, "TP") for n in range(200, 260)],
        "strong.json",
    )
    assert (
        _gain["review_main"](
            ["check", "--adjudicated", str(strong), "--rules", str(rules)]
        )
        == 0
    )
    led = tmp_path / "led.json"
    _gain["review_main"](
        [
            "ledger",
            "--adjudicated",
            str(strong),
            "--rules",
            str(rules),
            "--out",
            str(led),
        ]
    )
    assert (
        _gain["review_main"](
            [
                *["check", "--adjudicated", str(strong)],
                "--rules",
                str(rules),
                "--ledger",
                str(led),
            ]
        )
        == 0
    )
    inflated = json.loads(led.read_text())
    inflated["rules"][pickle]["evidence_tier"] = "default"
    inflated["rules"][pickle]["tp"] = 61
    led.write_text(json.dumps(inflated))
    assert (
        _gain["review_main"](
            [
                "check",
                "--adjudicated",
                str(strong),
                "--rules",
                str(rules),
                "--ledger",
                str(led),
            ]
        )
        == 1
    )
    _gain["review_main"](
        ["ledger", "--adjudicated", str(weak), "--rules", str(rules), "--out", str(led)]
    )
    assert (
        _gain["review_main"](
            [
                "check",
                "--adjudicated",
                str(strong),
                "--rules",
                str(rules),
                "--ledger",
                str(led),
            ]
        )
        == 1
    )


def test_judge_from_a_different_label_pair_fails(tmp_path):
    rules = tmp_path / "rules.yml"
    rules.write_text(REVIEW_RULES)
    _gain["review_main"](
        [
            "packet",
            "--alerts",
            str(_alerts(tmp_path)),
            "--rules",
            str(rules),
            "--cohort",
            "t",
            "--seed",
            "7",
            "--out",
            str(tmp_path / "p.json"),
            "--key",
            str(tmp_path / "k.json"),
        ]
    )
    packet = json.loads((tmp_path / "p.json").read_text())
    first = _labels(packet, ["TP", "FP", "TP"], "a", tmp_path)
    second = _labels(packet, ["TP", "UNCLEAR", "FP"], "b", tmp_path)
    _gain["build_judge"](
        argparse.Namespace(
            packet=tmp_path / "p.json",
            labels=[first, second],
            context=None,
            out=tmp_path / "j-in.json",
        )
    )
    other = _labels(packet, ["TP", "UNCLEAR", "UNCLEAR"], "c", tmp_path)
    disagreements = json.loads((tmp_path / "j-in.json").read_text())["disagreements"]
    (tmp_path / "j.json").write_text(
        json.dumps(
            {
                "packet_sha256": _gain["digest"]((tmp_path / "p.json").read_bytes()),
                "judge_packet_sha256": _gain["digest"](
                    (tmp_path / "j-in.json").read_bytes()
                ),
                "verdicts": [
                    {"position": d["position"], "item": d["item"], "verdict": "FP"}
                    for d in disagreements
                ],
            }
        )
    )
    base = [
        "adjudicate",
        "--packet",
        str(tmp_path / "p.json"),
        "--key",
        str(tmp_path / "k.json"),
        "--judge",
        str(tmp_path / "j.json"),
        "--judge-packet",
        str(tmp_path / "j-in.json"),
        "--out",
        str(tmp_path / "adj.json"),
    ]
    with pytest.raises(SystemExit, match="different label pair"):
        _gain["review_main"](
            [*base, "--labels", str(first), str(other), "--reviewer", "a", "c"]
        )
    _gain["review_main"](
        [*base, "--labels", str(first), str(second), "--reviewer", "a", "b"]
    )


@pytest.mark.parametrize(
    ("replacement", "message"),
    [
        ({"packet_sha256": "foreign"}, "different packet"),
        (
            {"verdicts": [{"position": 0, "item": "other", "verdict": "TP"}]},
            "item or verdict",
        ),
        (
            {"verdicts": [{"position": 0, "item": "item", "verdict": "yes"}]},
            "item or verdict",
        ),
        (
            {"verdicts": [{"position": 1, "item": "item", "verdict": "TP"}]},
            "unassigned position",
        ),
        (
            {"verdicts": [{"position": 0, "item": "item", "verdict": "TP"}] * 2},
            "duplicate or unassigned",
        ),
    ],
)
def test_judge_rejects_unbound_or_ambiguous_verdicts(replacement, message):
    document = {"packet_sha256": "packet", "verdicts": [], **replacement}
    with pytest.raises(SystemExit, match=message):
        _gain["review_judge_verdicts"](document, "packet", {0: "item"})


def _part_fixture(tmp_path):
    packet = tmp_path / "packet.json"
    packet.write_text(json.dumps({"items": [{"item": f"i{n}"} for n in range(6)]}))
    parts = tmp_path / "parts"
    common = [
        "--packet",
        str(packet),
        "--reviewer",
        "opus",
        "--effort",
        "high",
        "--dir",
        str(parts),
    ]

    def seal(start, stop, verdict="FP", *, omit_pin=False, stale=False):
        labels = tmp_path / f"labels-{start}.json"
        rows = [
            {"item": f"i{n}", "verdict": verdict, "reason": "shown"}
            for n in range(start, stop)
        ]
        payload = {"labels": rows}
        if not omit_pin:
            data = packet.read_bytes()
            payload["packet_sha256"] = hashlib.sha256(
                data + b"\n" if stale else data
            ).hexdigest()
        labels.write_text(json.dumps(payload))
        _gain["seal_part"](
            argparse.Namespace(
                packet=packet,
                context=None,
                reviewer="opus",
                effort="high",
                dir=parts,
                labels=labels,
                range=(start, stop),
            )
        )

    return packet, parts, common, seal


def test_review_parts_resume_only_missing_and_merge_in_order(tmp_path, capsys):
    packet, parts, common, seal = _part_fixture(tmp_path)
    seal(0, 3, "TP")
    packet_data = json.loads(packet.read_bytes())
    pins = _gain["part_pins"](packet.read_bytes(), None, "opus", "high")
    assert pins["packet_sha256"] == hashlib.sha256(packet.read_bytes()).hexdigest()
    receipt_bytes = (parts / "part-00000-00003.receipt.json").read_bytes()
    receipt = json.loads(receipt_bytes)
    labels = _gain["validate_part"](parts, receipt, packet_data, pins)
    assert [row["item"] for row in labels] == ["i0", "i1", "i2"]
    # A crash after the labels but before the receipt leaves nothing sealed.
    (parts / "part-00003-00006.labels.json").write_text("{}")
    valid, rejected, missing = _gain["reconcile_parts"](parts, packet_data, pins)
    receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
    assert valid == {(0, 3): {"labels": labels, "receipt_sha256": receipt_sha256}}
    assert rejected == {} and missing == [[3, 6]]
    capsys.readouterr()
    assert (
        _gain["review_main"](
            ["merge-parts", *common, "--out", str(tmp_path / "m.json")]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().out)["missing"] == [[3, 6]]
    seal(3, 6)
    out = tmp_path / "m.json"
    args = argparse.Namespace(
        packet=packet,
        context=None,
        reviewer="opus",
        effort="high",
        dir=parts,
        conditions=None,
        out=str(out),
    )
    assert _gain["merge_parts"](args) == 0
    merged = json.loads(out.read_text())
    assert merged["parts"][0]["receipt_sha256"] == receipt_sha256
    assert [row["item"] for row in merged["labels"]] == [f"i{n}" for n in range(6)]
    assert [row["verdict"] for row in merged["labels"]] == ["TP"] * 3 + ["FP"] * 3


def test_review_parts_reject_tampering_drift_and_gaps(tmp_path, capsys):
    _, parts, common, seal = _part_fixture(tmp_path)
    seal(0, 3)
    seal(3, 6)
    sealed = parts / "part-00003-00006.labels.json"
    body = json.loads(sealed.read_text())
    body["labels"][0]["verdict"] = "TP"
    sealed.write_text(json.dumps(body))
    capsys.readouterr()
    assert _gain["review_main"](["merge-parts", *common]) == 2
    status = json.loads(capsys.readouterr().out)
    assert status["missing"] == [[3, 6]]
    assert "digest" in status["rejected"]["part-00003-00006.receipt.json"]
    drifted = [*common]
    drifted[drifted.index("high")] = "medium"
    assert _gain["review_main"](["merge-parts", *drifted]) == 2
    assert json.loads(capsys.readouterr().out)["missing"] == [[0, 6]]
    with pytest.raises(ValueError, match="packet order"):
        _gain["_part_counts"](
            {"items": [{"item": "a"}, {"item": "b"}]},
            0,
            2,
            [
                {"item": "a", "verdict": "FP", "reason": "x"},
            ],
        )


def test_seal_part_requires_the_reviewers_packet_pin(tmp_path):
    _, parts, _, seal = _part_fixture(tmp_path)
    for options in ({"omit_pin": True}, {"stale": True}):
        with pytest.raises(SystemExit, match="exact packet SHA-256"):
            seal(0, 3, **options)
        assert not parts.exists()


def test_reconcile_parts_rejects_legacy_and_misnamed_markers(tmp_path, capsys):
    _, parts, common, seal = _part_fixture(tmp_path)
    seal(0, 3)
    canonical = parts / "part-00000-00003.receipt.json"
    alias = canonical.rename(parts / "part-00000-00004.receipt.json")
    capsys.readouterr()
    assert _gain["review_main"](["merge-parts", *common]) == 2
    status = json.loads(capsys.readouterr().out)
    assert status["missing"] == [[0, 6]]
    assert "filename" in status["rejected"][alias.name]

    receipt = json.loads(alias.read_bytes())
    receipt["schema"] = "factory.review-part.v1"
    canonical.write_text(json.dumps(receipt))
    assert _gain["review_main"](["merge-parts", *common]) == 2
    assert "reseal" in json.loads(capsys.readouterr().out)["rejected"][canonical.name]


def test_recall_paths_accept_git_punctuation_but_never_escape(tmp_path):
    contained = _gain["_recall_contained"]
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "component#old%20.js").write_text("x")
    target = contained(tmp_path, "src/component#old%20.js")
    with pytest.raises(ValueError):
        contained(tmp_path, "src/%2E%2E/x.js")
    assert target.read_text() == "x"
    for bad in (
        "../x.js",
        "/etc/passwd",
        "src//x.js",
        "src/./x.js",
        "C:/x.js",
        "a\\b.js",
        "",
    ):
        with pytest.raises(ValueError):
            contained(tmp_path, bad)


def test_seeded_benchmark_isolates_every_observation_and_hashes_written_bytes(tmp_path):
    from factoryline.benchmark_lab import _public_pair

    seen = []

    def observe(workspace):
        (source,) = workspace.iterdir()
        data = source.read_bytes()
        seen.append((source, data))
        return {
            "audit_coverage": {"complete": True},
            "sources": [
                {
                    "path": source.name,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data),
                }
            ],
            "findings": [{"path": source.name, "code": "tag"}],
        }

    for i in range(3):
        pair, hashes, bindings = _public_pair(
            tmp_path,
            {
                "id": str(i),
                "source": "first\nsecond\n",
                "fixed_source": "single\r\n",
            },
            i,
            observe,
        )
        assert pair == [["tag"], ["tag"]]
        assert hashes == [hashlib.sha256(b).hexdigest() for _, b in seen[-2:]]
        assert hashes == [row["sha256"] for row in bindings]
    assert len({source.parent for source, _ in seen}) == 6
    assert [data for _, data in seen] == [b"first\nsecond\n", b"single\r\n"] * 3


def _confirmation_fixture(tmp_path):
    from factoryline import canonical_sha

    cohort = [{"ghsa": case} for case in ["one", "two", "three", "missing"]]
    manifest = {"cases": cohort, "cases_sha256": canonical_sha(cohort)}
    record = {
        "schema": "factory.q9-local-model-evidence.v1",
        "registered": 4,
        "sha256": {},
    }
    record["recall"] = {
        key: {"of": 4, "hits": n}
        for key, n in [
            ("union_leads", 3),
            ("hunter_first_pass", 1),
            ("hunter_after_caller_pass", 2),
            ("hunter_consensus", 1),
            ("router_confirmed", 2),
        ]
    }
    record["precision"] = {
        "combined_adjudicated": {"hits": 1, "of": 1},
        "both_labellers_tp": 0,
        "human_audit_completed": 0,
        "human_audit_required": 60,
    }
    inputs = {
        k: canonical_sha(k)
        for k in ("items", "findings", "packets", "score", "falsifier")
    }
    common = {
        "inputs": inputs,
        "registered": 4,
        "manifest_cases_sha256": manifest["cases_sha256"],
    }
    hunter = dict(
        common,
        schema="factory.lead-hunter-evaluation.v1",
        scope="source",
        hunter_version="hunter.v5",
        cases=[
            {
                "case": c["ghsa"],
                "baseline": {"hit": False},
                "sink": {"hit": i != 1},
                "hunter": {"hit": i != 2},
            }
            for i, c in enumerate(cohort[:3])
        ],
        baseline={"hits": 0, "of": 4},
        sink_coverage={"hits": 2, "of": 4},
        hunter={"hits": 2, "of": 4},
        union={"hits": 3, "of": 4},
    )

    def line(case):
        return {"case": case, "path": "bound", "line": 1, "fix_hunk": True}

    def stage(*cases, final=False):
        return dict(
            common,
            schema="factory.lead-hunter-confirmed.v1",
            hunter="hunter.v5",
            scope="source",
            verified=3,
            consensus=final,
            lines=list(map(line, cases)),
            confirmed=len(cases),
            fix_hunk_lines=len(cases),
            advisories_with_confirmed_fix_hunk=cases,
            falsifier_rejected=0,
            disputed=1,
        )

    router = dict(
        common,
        schema="factory.lead-router-evaluation.v2",
        cases=[{"case": c, "confirmed": [line(c)]} for c in ["one", "three"]],
        confirmed={
            "lines": 2,
            "fix_hunk_lines": 2,
            "advisories_with_confirmed_fix_hunk": {"hits": 2, "of": 4},
        },
    )
    precision = {
        "schema": "factory.lead-precision-result.v1",
        "population": 2,
        "drawn": 1,
        "confirmed": {"hits": 1, "of": 1, "unclear": 0},
    }
    inputs_by_name = {
        "q9-hunter-v5-evaluation.json": hunter,
        "q9-router-evaluation.json": router,
        "q9-confirm/hunter-confirmed-p1.json": stage("one"),
        "q9-confirm/hunter-confirmed-single.json": stage("one", "two"),
        "q9-confirm/hunter-confirmed-consensus.json": stage("one", final=True),
        "q9-confirm/confirmed-precision-consensus.json": precision,
    }
    (tmp_path / "q9-confirm").mkdir()
    for name, data in inputs_by_name.items():
        raw = json.dumps(data).encode()
        (tmp_path / name).write_bytes(raw)
        record["sha256"][Path(name).name] = hashlib.sha256(raw).hexdigest()
    for name, data in [("manifest", manifest), ("record", record)]:
        (tmp_path / name).write_text(json.dumps(data))
    return [tmp_path / "manifest", tmp_path / "record", tmp_path]


@pytest.mark.parametrize(
    "fault", ["router_total", "missing_of", "empty_stage", "wrong_lineage"]
)
def test_confirmation_rejects_inconsistent_stage_bindings(tmp_path, fault):
    from factoryline import run_metrics as metrics

    manifest, record, root = _confirmation_fixture(tmp_path)
    table = json.loads(record.read_bytes())
    path = root / "q9-router-evaluation.json"
    if fault == "empty_stage":
        path = root / "q9-confirm/hunter-confirmed-p1.json"
    if fault == "wrong_lineage":
        path = root / "q9-confirm/hunter-confirmed-single.json"
    row = json.loads(path.read_bytes())
    if fault == "router_total":
        row["confirmed"]["advisories_with_confirmed_fix_hunk"]["of"] = 3
    elif fault == "missing_of":
        del row["confirmed"]["advisories_with_confirmed_fix_hunk"]["of"]
    elif fault == "empty_stage":
        row["verified"] = 0
    else:
        row["manifest_cases_sha256"] = "f" * 64
    path.write_text(json.dumps(row))
    table["sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    record.write_text(json.dumps(table))
    with pytest.raises(metrics.BenchmarkError):
        metrics.confirmation_accounting(manifest, record, root)


def test_confirmation_accounting_preserves_denominators_and_deduplicates(
    tmp_path, capsys
):
    from factoryline import run_metrics as metrics

    paths = _confirmation_fixture(tmp_path)
    result = metrics.confirmation_accounting(*paths)
    assert (
        result["qualification"] == "unverified"
        and not result["label_identity_verified"]
    )
    assert result["both_labellers_tp_share"]["rate"] == 0
    assert result["human_review"]["human_audit_completed"] == 0
    assert result["caller_binding_declared"] is None
    assert result["reviewer_agreement"] is None
    assert result["outcomes"]["no_evaluation_row"] == 1
    assert result["outcomes"]["confirmed"] == result["union"]["recall"]["hits"]
    assert result["caller_added"] == result["consensus_lost"] == 1
    assert (
        result["shared_lines"] == result["shared_cases"] == result["router_only"] == 1
    )
    assert result["union"]["lines"] == result["union"]["reviewed"] == 2
    assert result["union"]["recall"]["rate"] == 0.5
    assert result["union"]["reported_model_precision"]["unlabelled"] == 1
    from factoryline.cli import main
    from factoryline import canonical_sha

    argv = [
        "senior",
        "benchmark",
        str(paths[0]),
        "--observations",
        str(paths[1]),
        "--confirmation-dir",
        str(tmp_path),
        "--json",
    ]
    stored = tmp_path / "summary.json"
    assert main([*argv, "--out", str(stored)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert json.loads(stored.read_bytes()) == result == payload
    assert payload.pop("receipt_sha256") == canonical_sha(payload)
    assert main([*argv, "--out", str(paths[0])]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "E_CONFIRMATION_OUTPUT"
    assert "bound" not in json.dumps(result)
    assert metrics._rate(0, 0)["rate"] is None
    target = tmp_path / "q9-router-evaluation.json"
    target.write_bytes(target.read_bytes() + b" ")
    assert main(argv) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "E_CONFIRMATION_EVIDENCE"


@pytest.mark.parametrize(
    "fault",
    [
        "manifest",
        "scope",
        "packet",
        "duplicate",
        "case",
        "membership",
        "aggregate",
        "declaration",
        "flag",
        "denominator",
        "precision",
        "consensus",
        "missing",
    ],
)
def test_confirmation_accounting_rejects_inconsistent_pinned_data(tmp_path, fault):
    from factoryline import run_metrics as metrics

    manifest, record, root = _confirmation_fixture(tmp_path)
    data = json.loads(record.read_bytes())
    target = root / "q9-confirm/hunter-confirmed-consensus.json"
    if fault == "precision":
        target = target.with_name("confirmed-precision-consensus.json")
    if fault == "missing":
        target.unlink()
        with pytest.raises(metrics.BenchmarkError):
            metrics.confirmation_accounting(manifest, record, root)
        return
    row = json.loads(target.read_bytes())
    if fault == "manifest":
        manifest.write_text(manifest.read_text().replace("missing", "extra"))
    elif fault == "declaration":
        data["provenance"] = {
            "second_pass_bound_in_original_confirmation_receipts": "yes"
        }
    elif fault == "aggregate":
        data["recall"]["hunter_consensus"]["hits"] = 2
    elif fault == "duplicate":
        row["lines"] *= 2
    elif fault in {"case", "membership", "flag"}:
        field, value = {
            "case": ("case", "outside"),
            "membership": ("line", 5),
            "flag": ("fix_hunk", 1),
        }[fault]
        row["lines"][0][field] = value
    elif fault == "packet":
        row["inputs"]["packets"] = "0" * 64
    else:
        field, value = {
            "scope": ("scope", "other"),
            "denominator": ("registered", 3),
            "consensus": ("disputed", 0),
            "precision": ("population", 1),
        }[fault]
        row[field] = value
    payload = json.dumps(row).encode()
    target.write_bytes(payload)
    data["sha256"][target.name] = hashlib.sha256(payload).hexdigest()
    record.write_text(json.dumps(data))
    with pytest.raises(metrics.BenchmarkError):
        metrics.confirmation_accounting(manifest, record, root)


@pytest.mark.parametrize(
    ("schema", "accepted"),
    [
        ("factory.lead-hunter-confirmed.v2", True),
        ("factory.lead-hunter-confirmed.v3", False),
    ],
)
def test_confirmation_accounting_reads_current_hunter_confirm_schema(
    tmp_path, schema, accepted
):
    from factoryline import run_metrics as metrics

    manifest, record, root = _confirmation_fixture(tmp_path)
    expected = metrics.confirmation_accounting(manifest, record, root)
    data = json.loads(record.read_bytes())
    for target in (root / "q9-confirm").glob("hunter-confirmed-*.json"):
        payload = json.dumps(dict(json.loads(target.read_bytes()), schema=schema))
        target.write_text(payload)
        data["sha256"][target.name] = hashlib.sha256(payload.encode()).hexdigest()
    record.write_text(json.dumps(data))

    if not accepted:
        with pytest.raises(metrics.BenchmarkError):
            metrics.confirmation_accounting(manifest, record, root)
        return
    result = metrics.confirmation_accounting(manifest, record, root)
    assert result["union"] == expected["union"]


def test_confirmation_partitions_every_registered_case_exactly_once(tmp_path):
    from factoryline import run_metrics as metrics
    from itertools import product

    # One case has no evidence, one is rescued by the router and one
    # has only router evidence. Every combination must still partition.
    for states in product(range(6), repeat=4):
        sets = [{i for i, x in enumerate(states) if x == j} for j in range(6)]
        final, lost, lead, missed, partial, absent = sets
        eligible = lost | lead | missed
        routed = final | partial | missed
        observed = metrics._case_flow(
            set(range(4)), eligible, routed, lost | lead, lost, final
        )
        assert list(observed.values()) == list(map(len, sets))
    rescued = metrics._case_flow({1, 2}, {1}, {1, 2}, {1}, {1}, {1, 2})
    assert rescued["confirmed"] == 2 and rescued["caller_match_not_retained"] == 0
    with pytest.raises(metrics.BenchmarkError):
        metrics._case_flow({1}, {1}, {1}, set(), {1}, set())
    manifest, record, root = _confirmation_fixture(tmp_path)
    data = json.loads(record.read_bytes())
    for declared in (True, False):
        data["provenance"] = {
            "second_pass_bound_in_original_confirmation_receipts": declared
        }
        record.write_text(json.dumps(data))
        result = metrics.confirmation_accounting(manifest, record, root)
        assert result["caller_binding_declared"] is declared
        assert result["caller_binding_verified"] is False


def test_confirmation_concurrent_publication_has_one_writer(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from factoryline.run_metrics import confirmation_accounting, BenchmarkError

    paths = _confirmation_fixture(tmp_path)
    receipt = tmp_path / "same.json"
    start = Barrier(2)

    def write(_):
        start.wait(timeout=10)
        try:
            return confirmation_accounting(*paths, out=receipt)["receipt_sha256"]
        except BenchmarkError as err:
            return err.code

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(write, range(2)))
    assert sorted(outcomes) == sorted(
        [json.loads(receipt.read_bytes())["receipt_sha256"], "E_CONFIRMATION_OUTPUT"]
    )
    assert not list(tmp_path.glob(".same.json.*.tmp"))


def test_study_paired_threshold_uses_discordance_and_guard():
    def rows(*cases):
        return [dict(case=str(i), fix_hunk=True, true=True) for i in cases]

    threshold = _gain["_paired_threshold"]
    old = rows(0, 1, 2, 3, 4)
    kept = rows(*range(10))
    shifted = rows(*range(5, 15))
    assert threshold(old, kept, True)["decision"] == "ADOPT_CLEAR"
    assert threshold(old, shifted, True)["decision"] == "ADOPT"
    assert threshold(old, kept, False)["decision"] == "REJECT"
    assert threshold(old, old, True)["mcnemar_one_sided_p"] == 1


def test_study_labels_reject_changed_consensus_and_missing_adjudication():
    item = dict(id="line", label_id="masked", case="case", arms=["v4"], fix_hunk=True)

    def vote(label):
        return {"masked": dict(id="masked", label=label)}

    labels = dict(
        final={"masked": "TP"},
        labeller_a=vote("TP"),
        labeller_b=vote("TP"),
        adjudicated={},
    )

    def read():
        return _gain["_study_labels"]({"items": [item.copy()]}, labels, {"case"})

    assert read()["line"]["true"]
    labels["final"]["masked"] = "FP"
    with pytest.raises(ValueError, match="Final adjudication"):
        read()
    labels["labeller_b"] = vote("FP")
    with pytest.raises(ValueError, match="Adjudication coverage"):
        read()
    labels["adjudicated"] = vote("FP")
    assert not read()["line"]["true"]


def test_study_runner_manifest_freezes_full_policy(tmp_path):
    protocol_path, manifest_path = tmp_path / "protocol.json", tmp_path / "runners.json"

    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    packet = "f" * 64
    prompts = {"scripts/lead_hunter_cli.mjs": packet}
    for name in ("labeller", "hunter", "adjudicator"):
        prompts[f"deploy/deep-adapters/hunter/{name}.md"] = "a" * 64
    arms = {"v2": "2" * 64, "v4": "4" * 64}
    plan = dict(
        candidate=dict(commit="c" * 40, sha256=prompts),
        eligible_from_utc="2026-12-15T00:00:00Z",
        arm_pins={
            k: {r: dict(sha256=h) for r in ("confirm", "falsify")}
            for k, h in arms.items()
        },
        shared_prompt={"hunter": "a" * 64},
    )
    protocol_path.write_text(json.dumps(plan), encoding="utf8")
    pin = digest(protocol_path.read_bytes())
    registered = {}
    for arm in arms:
        registered[arm] = {}
        for (
            role
        ) in "hunter verify caller falsify labeller_a labeller_b adjudicator".split():
            registered[arm][role] = dict(
                provider="openai",
                model="fixture-2026-03-05",
                revision="2026-03-05",
                prompt_sha256=arms[arm]
                if role in ("verify", "caller", "falsify")
                else "a" * 64,
                cutoff="2025-08-31",
                runner_id=role if role == "hunter" else arm + "-" + role,
                runner_sha256=packet,
                decoding=dict(
                    effort="medium", tools=False, sampling="provider-default"
                ),
                budget=dict(
                    max_attempts=1,
                    max_seconds=5,
                    max_input_tokens=3,
                    max_output_tokens=2,
                    total_tokens=5,
                ),
            )

    def check(settings, expected=None):
        manifest_path.write_text(
            json.dumps(
                dict(
                    schema="factory.study-runners.v1",
                    protocol_sha256=pin,
                    candidate_commit="c" * 40,
                    registered_roles=settings,
                )
            ),
            encoding="utf8",
        )
        return _gain["verify_runner_manifest"](
            manifest_path,
            protocol_path,
            expected or digest(manifest_path.read_bytes()),
            pin,
        )

    ok = check(registered)
    assert (
        ok["distinct_runners"] == 13
        and not ok["provider_attested"]
        and not ok["sampling_authorized"]
    )
    with pytest.raises(ValueError):
        check(registered, "0" * 64)
    for key, bad in (
        ("runner_id", "v2-verify"),
        ("cutoff", "2026-12-15"),
        ("runner_sha256", "0" * 64),
        ("prompt_sha256", "2" * 64),
        ("budget", dict(registered["v4"]["verify"]["budget"], max_attempts=True)),
        ("decoding", dict(registered["v4"]["verify"]["decoding"], effort="low")),
    ):
        changed = copy.deepcopy(registered)
        changed["v4"]["verify"][key] = bad
        with pytest.raises(ValueError):
            check(changed)
        with pytest.raises(ValueError):
            _gain["verify_study_roles"](registered["v4"], changed["v4"])


def test_launch_regression_receipt_and_mutations(monkeypatch):
    from factoryline import appforge_quality_audit, benchmark_lab

    run = benchmark_lab.run_launch_benchmark
    receipt = run()
    metrics = receipt["metrics"]
    assert metrics["n_positive"] >= 24 and metrics["n_negative"] >= 24
    assert metrics["tp"] + metrics["fn"] == metrics["n_positive"]
    assert metrics["precision"] == metrics["tp"] / metrics["n_predicted_positive"]
    assert metrics["fpr"] == 0 < metrics["fpr_ci95_wilson"][1]
    exact = all(row["expected"] == row["observed"] for row in receipt["cases"])
    assert receipt["decision"] == ("PASS" if exact else "BLOCKED")
    assert receipt["distinct_from_q16_heldout"]
    monkeypatch.setattr(
        appforge_quality_audit,
        "scan_launch_file_security",
        lambda *a, **kw: [{"id": "unrelated"}],
    )
    failed = run()
    assert failed["decision"] == "BLOCKED"
    assert failed["metrics"]["fp"] and failed["metrics"]["fn"]
    assert failed["corpus_sha256"] == receipt["corpus_sha256"]
    assert "unrelated" not in json.dumps(failed)
    assert any("unexpected_rule" in row["observed"] for row in failed["cases"])


@pytest.mark.parametrize(
    "name,expected",
    [
        ("NEXT_PUBLIC_SIGNING_PRIVATE_KEY", True),
        ("VITE_ACCOUNT_PASSWORD", True),
        ("REACT_APP_SIGNING_PUBLIC_KEY", False),
        ("VITE_PRIVATE_KEYBOARD_LAYOUT", False),
        ("SERVER_PRIVATE_KEY", False),
    ],
)
def test_client_environment_secret_name_boundaries(name, expected):
    from factoryline.appforge_quality_audit import scan_launch_file_security

    findings = scan_launch_file_security(
        "src/config.js", f"const value = process.env.{name};"
    )
    assert bool(findings) is expected


def test_launch_regression_rejects_changed_pin(monkeypatch):
    from factoryline import run_metrics

    monkeypatch.setattr(run_metrics, "LAUNCH_CORPUS_SHA256", "0" * 64)
    with pytest.raises(BenchmarkError, match="digest changed"):
        run_metrics.run_launch_benchmark()


def test_local_detector_requires_complete_receipts_and_preserves_scope():
    from evals.score_benchmark import summarize

    originals = [
        {"case_id": str(i), "kind": "original", "deleted_lines": {"src.py": [3]}}
        for i in range(7)
    ]
    repairs = [
        {
            "case_id": str(i),
            "kind": "gold_repair",
            "repair_of": str(i - 7),
            "deleted_lines": {},
        }
        for i in range(7, 10)
    ]
    cases = originals + repairs
    rows = [
        {"case_id": c["case_id"], "status": "COMPLETE", "findings": []} for c in cases
    ]
    rows[0]["findings"] = [{"file": "src.py", "line": 3}]
    rows[1]["findings"] = [{"file": "src.py", "line": 4}]
    rows[-1]["findings"] = [{"file": "src.py", "line": 3}]
    metrics = summarize(cases, rows)["metrics"]
    assert metrics["line_hit_rate"] == 1 / 7
    assert metrics["control_any_diagnostic_rate"] == 1 / 3
    assert metrics["matched_originals_with_diagnostics"] == 2
    assert metrics["confirmed_rate"] is metrics["false_positive_rate"] is None
    assert summarize(cases, rows[:-1])["metrics"]["missing"] == 1
    for status in ("INCOMPLETE", "ERROR"):
        failed = [dict(rows[0], status=status), *rows[1:]]
        assert summarize(cases, failed)["metrics"]["line_hit_rate"] is None
    with pytest.raises(ValueError):
        summarize(cases, [*rows, rows[0]])


@pytest.mark.parametrize("cleanup", [True, False])
def test_history_probe_timeout_records_phase_and_cleanup(
    tmp_path, monkeypatch, cleanup
):
    from types import SimpleNamespace
    from scripts import dogfood_batch_scan as batch

    (tmp_path / "test_a.py").write_text("def test_a(): pass", encoding="utf-8")
    window = SimpleNamespace(git=lambda *args: b"", snapshot=lambda head: tmp_path)
    args = SimpleNamespace(
        trust_tests=True,
        test="test_a.py::test_a",
        python=Path(sys.executable),
        budget=30,
    )
    child = dict(reason="stage timed out", cleanup_confirmed=cleanup)
    monkeypatch.setattr(batch, "_spawn_check_child", lambda *args: child)
    row = batch._attempt(tmp_path, ("parent", "head"), "test_a.py", args, window)
    assert row["state"] == "TIMEOUT"
    assert row["phase"] == "first-proof" and row["cleanup_confirmed"] is cleanup
    assert "survivors" not in row


def test_batch_history_exact_revisions_and_hollow_boundary(tmp_path, monkeypatch):
    import subprocess
    import sys
    from scripts import dogfood_batch_scan as batch

    # The disposable pricing project uses only pytest builtins. Unrelated
    # installed plugins otherwise consume the per-commit proof budget.
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    validate = batch._python_result

    def check_bound_exit(payload, node, code):
        result = validate(payload, node, code)
        with pytest.raises(ValueError, match="unbound proof"):
            validate(payload, node, 1 - code)
        return result

    monkeypatch.setattr(batch, "_python_result", check_bound_exit)
    root = tmp_path / "toy"
    root.mkdir()

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Local",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=" + str(tmp_path / "nohooks"),
                *args,
            ],
            cwd=root,
            text=True,
        ).strip()

    git("init", "--quiet", "--template=")
    commits = []
    for n, strong in ((50, False), (50, True)):
        (root / "pricing.py").write_text(
            f"def qualifies(total):\n    return total >= {n}\n"
        )
        body = "    assert isinstance(qualifies(90), bool)"
        if strong:
            body += f"\n    assert qualifies({n})"
        (root / "test_pricing.py").write_text(
            "from pricing import qualifies\n\ndef test_qualifies():\n" + body + "\n"
        )
        git("add", "pricing.py", "test_pricing.py")
        git("commit", "-qm", "Adjust minimum")
        commits.append(git("rev-parse", "HEAD"))
    (root / "pricing.py").write_text("# Uncommitted file must be left alone\n")

    def snapshot():
        return (
            git("rev-parse", "HEAD"),
            git("branch", "--show-current"),
            git("status", "--porcelain", "--untracked-files=all"),
            git("worktree", "list", "--porcelain"),
            {
                p.relative_to(root).as_posix(): p.read_bytes()
                for p in root.rglob("*")
                if p.is_file() and ".git" not in p.relative_to(root).parts
            },
        )

    before = snapshot()
    args = [
        "--workspace",
        str(tmp_path),
        "--repo",
        "toy",
        "--budget",
        "30",
        "--commits",
        "2",
        "--out-dir",
    ]
    assert batch.main([*args, str(tmp_path / "plan")]) == 0
    out = tmp_path / "evidence"
    code = batch.main(
        [
            *args,
            str(out),
            "--trust-tests",
            "--python",
            sys.executable,
            "--test",
            "test_pricing.py::test_qualifies",
        ]
    )
    result = json.loads((out / "dogfood_candidates.json").read_bytes())
    assert code == 0, result["rows"]
    assert result["counts"] == {"CAUGHT": 1, "MISSED": 1}
    assert [row["commit"] for row in result["rows"]] == commits[::-1]
    assert [row["parent"] for row in result["rows"]] == [commits[0], None]
    current, prior = result["rows"]
    assert prior["survivors"] == 1 and prior["rank"] == 90 and prior["line"] == 2
    assert current["survivors"] == 0 and current["scope"] == "test-only"
    assert current["source_sha256"] == prior["source_sha256"]
    assert current["mutation_sha256"] == prior["mutation_sha256"]
    assert not result["candidates"] and len(result["repairs"]) == 1
    assert result["repairs"][0]["missed"] == prior["proof_sha256"]
    assert result["repairs"][0]["caught"] == current["proof_sha256"]
    assert batch._report([prior], 15)[0]["candidates"] == [prior]
    assert not batch._repairs([prior, dict(current, mutation_sha256="changed")])
    assert not result["full_suite_verified"]
    assert snapshot() == before
    assert not (root / ".factory").exists() and not (root / "mutant.json").exists()
    assert (
        root / "pricing.py"
    ).read_text() == "# Uncommitted file must be left alone\n"
    assert git("rev-parse", "HEAD") == commits[-1]


def test_batch_history_missing_is_incomplete_and_execution_opt_in(tmp_path):
    from scripts import dogfood_batch_scan as batch

    args = [
        "--workspace",
        str(tmp_path),
        "--repo",
        "missing",
        "--out-dir",
        str(tmp_path / "plan"),
    ]
    for opt in (
        ["--trust-tests"],
        ["--test", "test_file.py::test_something"],
        ["--budget", "0"],
    ):
        with pytest.raises(SystemExit):
            batch.main(args + opt)
    assert batch.main(args) == 2
    saved = json.loads((tmp_path / "plan" / "dogfood_candidates.json").read_bytes())
    assert saved["counts"] == {"UNAVAILABLE": 1} and not saved["candidates"]
    out = tmp_path / "offline"
    assert (
        batch.main(["--workspace", str(tmp_path / "absent"), "--out-dir", str(out)])
        == 2
    )
    status = json.loads((out / "dogfood_candidates.json").read_bytes())
    assert status["measured"] == 0 and status["counts"] == {"UNAVAILABLE": 5}
    assert status["unavailable"] == list(batch.PROJECTS)
    md = (out / "dogfood_candidates.md").read_text(encoding="utf-8")
    for repo in batch.PROJECTS:
        assert f"UNAVAILABLE — {repo}" in md
    with pytest.raises(ValueError):
        batch._path("../outside.py")


def test_batch_history_requires_actual_typescript_edit_overlap(tmp_path):
    from scripts import dogfood_batch_scan as batch

    (tmp_path / "pricing.ts").write_text("// fee\nconst free = total >= 75;\n")
    item = dict(
        path="pricing.ts", replace_regex="total >= 75", replacement="total > 75"
    )
    manifest = tmp_path / "mutant.json"
    manifest.write_text(
        json.dumps(dict(schema="forgeline.typescript_mutants.v1", mutants=[item]))
    )
    assert batch._literal_location(tmp_path, manifest.name, "pricing.ts") == (2, True)
    trial = dict(file="pricing.ts", line=2)
    assert batch._scope(None, None, manifest.name, {"pricing.ts": {1}}, trial) is None
    assert (
        batch._scope(None, None, manifest.name, {"pricing.ts": {2}}, trial) == "source"
    )
    (tmp_path / "pricing.ts").write_text("total >= 75\ntotal >= 75\n")
    assert batch._literal_location(tmp_path, manifest.name, "pricing.ts") == (
        None,
        False,
    )
    assert (
        batch._scope(
            None, None, manifest.name, {"pricing.ts": {2}}, dict(trial, line=None)
        )
        is None
    )


def test_swe_source_alignment_uses_complete_unique_context_before_scoring():
    from evals.build_dataset import aligned_deletions

    patch = "--- a/a.py\n+++ b/a.py\n@@ -6,3 +6,3 @@\n before\n-bug\n+fix\n after\n"
    source = b"other\nbefore\nbug\nafter\n"
    assert aligned_deletions(patch, {"a.py": source}) == {"a.py": [3]}
    assert aligned_deletions(patch, {"a.py": b"\n\n\n\n" + source}) == {"a.py": [7]}
    for bad in (
        {},
        {"a.py": b"prefix\n" + source * 2},
        {"a.py": source.replace(b"after", b"x")},
    ):
        with pytest.raises(ValueError):
            aligned_deletions(patch, bad)
    with pytest.raises(ValueError):
        aligned_deletions(patch * 2, {"a.py": source})


def test_swe_alignment_ignores_additions_and_handles_old_side_escapes():
    from evals.build_dataset import aligned_deletions

    patch = (
        "--- a/a.py\n+++ b/a.py\n@@ -2 +2 @@\n--- mark\n+++ text\n"
        "\\ No newline at end of file\n"
        "diff --git a/b.py b/b.py\n--- /dev/null\n+++ b/b.py\n@@ -0,0 +1 @@\n+x\n"
    )
    assert aligned_deletions(patch, {"a.py": b"-- mark"}) == {"a.py": [1]}
    with pytest.raises(ValueError):
        aligned_deletions(patch.replace("-2 +2", "-2,3 +2"), {"a.py": b"-- mark"})


def test_swe_preflight_pins_original_sources_and_records_drift(tmp_path):
    from evals.build_dataset import preflight_coordinates

    data = b"correct line\n"
    key = hashlib.sha256(data).hexdigest()
    (tmp_path / key).write_bytes(data)
    manifest = tmp_path / "inputs.jsonl"
    entry = dict(
        case_id="case-1",
        sources={"file.py": key},
        patch="--- a/file.py\n+++ b/file.py\n@@ -3 +3 @@\n-correct line\n+replacement\n",
    )
    line = json.dumps(entry).encode() + b"\n"
    manifest.write_bytes(line)
    pin = hashlib.sha256(line).hexdigest()
    result = preflight_coordinates(manifest, pin)
    assert result["targets"]["case-1"] == {"file.py": [1]}
    assert result["drifted_cases"] == ["case-1"]
    assert result["input_sha256"] == pin and not result["scored"]
    manifest.write_bytes(line * 2)
    for bad in (pin, hashlib.sha256(line * 2).hexdigest()):
        with pytest.raises(ValueError):
            preflight_coordinates(manifest, bad)
    manifest.write_bytes(line)
    (tmp_path / key).write_bytes(b"wrong bytes")
    with pytest.raises(ValueError):
        preflight_coordinates(manifest, pin)


def test_swe_original_lines():
    from evals.build_dataset import _swe_lines

    patch = "--- a/a.py\n+++ b/a.py\n@@ -2,4 +2,3 @@\n x\n-a\n+b\n y\n-z\n"
    assert _swe_lines(patch) == {"a.py": [3, 5]}
    assert _swe_lines(patch + "--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+x\n") == {
        "a.py": [3, 5]
    }
    with pytest.raises(ValueError):
        _swe_lines(patch[:-3])


def test_swe_review_separates_diagnosis_and_location():
    from evals.score_benchmark import functional, predictions, _validate_lint

    cases = [
        dict(case_id="one", kind="original", deleted_lines={"f.py": [9]}),
        dict(case_id="two", kind="gold_repair", deleted_lines={}),
    ]
    keys = {k: dict(case_id=k, lines={"f.py": 12}) for k in ("one", "two")}
    hit = dict(
        packet="one",
        verdict="PRESENT",
        locations=[dict(file="f.py", line=9)],
        reason="wrong return",
    )
    clean = dict(packet="two", verdict="ABSENT", locations=[], reason="fixed")
    near = dict(hit, locations=[dict(file="f.py", line=10)])
    first = [hit, clean]
    second = [near, dict(clean, verdict="UNCLEAR")]
    m = functional(cases, keys, first, second)["metrics"]
    assert m["exact_line_hits"] == 0 and m["issue_agreement_recall"] == 1
    assert m["unclear"]["gold_repair"] == 1 and m["false_positive_rate"] is None
    assert (
        functional(cases, keys, first, [clean, hit])["metrics"]["exact_line_hits"] == 1
    )
    # A repaired control can retain the original patch coordinates.
    flagged = dict(hit, packet="two")
    for lines in ({}, {"f.py": [9]}):
        cases[1]["deleted_lines"] = lines
        for other, expected in ((near, 0), (hit, 1)):
            metrics = functional(cases, keys, [hit, flagged], [other, flagged])[
                "metrics"
            ]
            assert metrics["controls_both_present"] == 1
            assert metrics["exact_line_hits"] == expected
            assert metrics["exact_line_rate"] == expected
    for bad in ([hit], first + [hit], [clean, dict(hit, verdict="ABSENT")]):
        with pytest.raises(ValueError):
            predictions(bad, keys)
    for location in (
        dict(file=["f.py"], line=4),
        dict(file="../f.py", line=9),
        dict(file="f.py", line=13),
        dict(file="f.py", line=True),
    ):
        with pytest.raises(ValueError):
            predictions([clean, dict(hit, locations=[location])], keys)
    advisory = dict(
        status="COMPLETE",
        exit_code=1,
        findings=[dict(file="f.py", rule_id="B905", line=9)],
    )
    _validate_lint(advisory, keys["one"]["lines"])
    for invalid in (True, 0, 2):
        with pytest.raises(ValueError):
            _validate_lint(dict(advisory, exit_code=invalid), keys["one"]["lines"])


def test_swe_review_packets_hide_scoring_key(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import sys
    from evals import run_detector_outcomes as runner
    from evals.score_benchmark import read_rows

    args = SimpleNamespace(
        packets=tmp_path / "packet",
        out=tmp_path / "key.jsonl",
        dataset=tmp_path / "input",
        budget=1,
    )
    args.dataset.write_bytes(b"test")
    monkeypatch.setattr(runner.lab, "SWE_SOURCE", runner.sha(b"test"))
    rows = [
        dict(instance_id="original-id", problem_statement="Returns the wrong total")
    ]
    parquet = SimpleNamespace(
        read_table=lambda *a, **kw: SimpleNamespace(to_pylist=lambda: rows)
    )
    monkeypatch.setitem(sys.modules, "pyarrow", SimpleNamespace(parquet=parquet))
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", parquet)
    case = dict(
        case_id="original-id",
        kind="original",
        deleted_lines={"f.py": [1]},
        patch_sha256=runner.sha(b"patch"),
    )
    sources = ({("original-id", "f.py"): b"total = 1\n"}, {"original-id": b"patch"})
    runner.review_packets(args, [case], sources, {"original-id": case})
    keys, _ = read_rows(args.out)
    packet = args.packets / keys[0]["packet"]
    assert sorted(p.name for p in packet.iterdir()) == ["f.py.txt", "issue.txt"]
    assert (packet / "issue.txt").read_text() == "Returns the wrong total"
    assert (packet / "f.py.txt").read_bytes() == b"total = 1\n"
    # A malformed repair hash must fail before Ruff even starts.
    result = runner.run_one(
        dict(case, patch_sha256="bad"), sources, {"original-id": case}, args
    )
    assert result["status"] == "ERROR" and result["exit_code"] is None


def test_swe_local_files_replay_with_separate_lanes():
    from types import SimpleNamespace
    from evals.score_benchmark import (
        check_lint,
        check_sources,
        read_rows,
        score_reviews,
        manifest,
    )
    from evals.build_dataset import SWE_PATH

    folder = SWE_PATH.parents[1] / "results/v1.0.0"
    args = SimpleNamespace(
        outcomes=folder / "functional-join.jsonl",
        join_sha256="aac29f74ed3f17f8afc8562dd6a1a675222726156a729ac6dd1ea9b5013872ce",
        reviews=[folder / "functional-A.jsonl", folder / "functional-B.jsonl"],
    )
    cases = manifest(SWE_PATH)
    result = score_reviews(args, cases)
    assert result["decision"] == "LOCAL_ONLY"
    assert result["metrics"]["confirmed_recall"] is None
    assert result["metrics"]["exact_line_hits"] == 83
    assert result["metrics"]["controls_both_present"] == 2
    args.reviews[1] = args.reviews[0]
    with pytest.raises(ValueError, match="Identical"):
        score_reviews(args, cases)
    rows, _ = read_rows(folder / "outcomes_140.jsonl")
    detector = "cb9cbca043788c8c5714ebdbbda03ea2ea81bf9466ca74d7728f6125532e5a1c"
    check_lint(cases, rows, detector)
    with pytest.raises(ValueError, match="mismatch"):
        check_lint(cases, rows, "0" * 64)
    rows[0]["source_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="versions"):
        check_sources(rows)


def test_swe_symmetric_source_gap_audit():
    from evals.build_dataset import _scope_gaps

    patch = "+++ b/main.py\n+++ b/caller.py\n+++ b/notes.md\n"
    source = dict(
        case_id="source",
        deleted_lines={"main.py": [1]},
        patch_sha256=hashlib.sha256(patch.encode()).hexdigest(),
    )
    repair = dict(source, case_id="repair", repair_of="source", deleted_lines={})
    assert _scope_gaps([source, repair], {"source": patch}) == {
        "source": ["caller.py"],
        "repair": ["caller.py"],
    }
    with pytest.raises(ValueError, match="patch"):
        _scope_gaps([source, repair], {"source": patch + "wrong data"})


def test_swe_expanded_context_and_required_witness(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from evals import paired_review as panel
    from evals.paired_review import prepare_panel, replay_review
    from evals.run_detector_outcomes import sha

    patch = b"+++ b/src.py\n+++ b/caller.py\n"
    source = dict(
        case_id="old",
        kind="original",
        deleted_lines={"src.py": [1]},
        patch_sha256=sha(patch),
    )
    repair = dict(
        source, kind="gold_repair", case_id="new", repair_of="old", deleted_lines={}
    )
    monkeypatch.setattr(
        panel.runner, "inputs", lambda *a: ({("old", "src.py"): b"x"}, {"old": patch})
    )
    monkeypatch.setattr(
        panel.runner, "fetch", lambda cache, case, path: ("old", path, b"y")
    )
    args = SimpleNamespace(cache_dir=tmp_path)
    with pytest.raises(ValueError, match="scope"):
        prepare_panel(args, [source])
    expanded = panel._expanded([source], {"old": patch})
    assert expanded["old"]["deleted_lines"] == {"src.py": [1], "caller.py": []}
    assert source["deleted_lines"] == {"src.py": [1]}
    keys = [
        dict(
            packet=k, case_id=k, lines={"src.py": 2}, manifest_sha256=panel.lab.SWE_PIN
        )
        for k in ("old", "new")
    ]
    yes = dict(
        packet="old",
        verdict="PRESENT",
        reason="strict boundary",
        locations=[dict(file="src.py", line=1)],
        input="0",
        expected="true",
        actual="false",
    )
    no = dict(packet="new", verdict="ABSENT", reason="inclusive", locations=[])

    def table(name, rows):
        dest = tmp_path / name
        dest.write_bytes(b"".join(panel.lab.canonical_bytes(r) + b"\n" for r in rows))
        return dest

    for row in keys:
        row.update(source_sha256="a" * 64, issue_sha256="b" * 64)
    monkeypatch.setattr(panel, "FULL_PACKET_PIN", panel.lab._packet_pin(keys))
    key = table("key", keys)
    pin = sha(key.read_bytes())
    reviews = [table("a", [yes, no]), table("b", [dict(yes, reason="wrong limit"), no])]
    result = replay_review([source, repair], key, pin, reviews)
    for field, value in (
        ("source_sha256", "c" * 64),
        ("issue_sha256", "c" * 64),
        ("lines", {"src.py": 8}),
    ):
        other = table("altered", [dict(keys[0], **{field: value}), keys[1]])
        with pytest.raises(ValueError, match="mapping"):
            replay_review([source, repair], other, sha(other.read_bytes()), reviews)
    assert result["execution_verified"] is result["blocking_authority"] is False
    assert result["metrics"]["exact_line_hits"] == 1
    for changes in ({"actual": ""}, {"input": None}, {"actual": yes["expected"]}):
        table("a", [dict(yes, **changes), no])
        with pytest.raises(ValueError, match="witness|Identical"):
            replay_review([source, repair], key, pin, reviews)


def test_swe_disclosure_and_source_pins_survive_checkout(tmp_path):
    from evals import paired_review as panel
    from evals import score_benchmark as score

    root = panel.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    rows = panel.runner.manifest(panel.lab.SWE_PATH)
    expected = json.loads((root / "witness_receipt.json").read_bytes())
    reviews = [root / "witness-A.jsonl", root / "witness-B.jsonl"]
    ticket = root / "witness-join.jsonl"
    # Keep the historical receipt immutable. Only the scorer and receipt
    # digests can differ when the same witnesses run through the fixed scorer.
    replay = panel.replay_review(rows, ticket, expected["join_sha256"], reviews)
    for report, digest in (
        (expected, "20500222de03770ce9d12213a36e2cf42f7ee2821a0a8eed9ef7e60da30070b3"),
        (replay, "aac7468592bfb89ebc8f1710db24937dda6397c6e0e5759aaa911285edd94db1"),
    ):
        assert report.pop("receipt_sha256") == digest
        assert panel.runner.sha(panel.lab.canonical_bytes(report)) == digest
    assert replay.pop("scorer_sha256") == panel.runner.sha(
        Path(score.__file__).read_bytes()
    )
    expected.pop("scorer_sha256")
    assert replay == expected
    assert expected["isolation"] == "POSSIBLE_CROSS_PACKET_READ"
    assert expected["sensitivity"]["excluded_packets"] == 35
    shuffled = tmp_path / "reordered"
    shuffled.write_bytes(b"\n".join(reversed(ticket.read_bytes().splitlines())) + b"\n")
    digest = panel.runner.sha(shuffled.read_bytes())
    assert (
        panel.replay_review(rows, shuffled, digest, reviews)["sensitivity"]
        == expected["sensitivity"]
    )
    wrong = root / "functional-join.jsonl"
    with pytest.raises(ValueError, match="mapping"):
        panel.replay_review(rows, wrong, panel.runner.sha(wrong.read_bytes()), reviews)
    altered = tmp_path / "stripped"
    stripped = score.read_rows(reviews[1])[0]
    for item in stripped:
        item.pop("possible_cross_packet_read", None)
    altered.write_bytes(
        b"".join(panel.lab.canonical_bytes(row) + b"\n" for row in stripped)
    )
    with pytest.raises(ValueError, match="disclosure"):
        panel.replay_review(
            rows, ticket, expected["join_sha256"], [reviews[0], altered]
        )


def test_blind_dispatch_rejects_missing_and_reused_baseline_votes(tmp_path):
    from evals import run_detector_outcomes as panel, score_benchmark as score

    root = panel.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    key = root / "witness-join.jsonl"
    pin = score.read_rows(key)[1]
    adapter = tmp_path / "must-not-start.py"
    adapter.write_text("raise SystemExit(87)", encoding="utf-8")
    for files in ([], [root / f"witness-{arm}.jsonl" for arm in "AB"]):
        with pytest.raises(ValueError, match="qualification"):
            panel.run_qualified_blind(
                key, pin, files, adapter, panel.sha(adapter.read_bytes())
            )


def test_baseline_first_replays_the_original_before_adding_witnesses():
    from evals import run_detector_outcomes as panel

    result = panel.baseline_first()
    comparison = result["metrics"]["comparison"]
    assert comparison["baseline"] == 83 and comparison["baseline_controls"] == 2
    assert (comparison["retained"], comparison["added"], comparison["lost"]) == (
        83,
        2,
        0,
    )
    assert comparison["candidate_controls"] == 1
    assert result["positives"] == 100 and result["controls"] == 40
    assert not result["eligible_for_dispatch"] and not result["independent"]
    assert result["provider_calls"] == 0


def test_conditional_review_preserves_verified_sites_and_uses_only_agreement():
    from evals import run_detector_outcomes as panel

    def pair(*lines):
        vote = ("PRESENT", [("app.py", n) for n in lines])
        return vote, vote

    absent = (("ABSENT", []),) * 2
    unclear = (("UNCLEAR", []),) * 2
    first, second = pair(7), pair(12)
    assert panel._conditional_sites(first, second, pair(19, 23)) == (
        "PRESENT",
        {("app.py", 7), ("app.py", 12), ("app.py", 19)},
    )
    split = pair(19)[0], pair(20)[0]
    assert panel._conditional_sites(unclear, unclear, split) == ("UNCLEAR", set())
    assert panel._conditional_sites(first, absent, pair(19)) == ("UNCLEAR", set())
    assert panel._conditional_sites(unclear, unclear, pair(19)) == (
        "PRESENT",
        {("app.py", 19)},
    )
    for a, b, extra in (
        (first, first, pair(19)),
        (first, second, None),
        (absent, absent, first),
        (pair(3, 4, 5), second, first),
    ):
        with pytest.raises(ValueError, match="routing"):
            panel._conditional_sites(a, b, extra)


def test_conditional_review_rejects_unpinned_or_guided_votes(tmp_path):
    from evals import run_detector_outcomes as panel

    changed = tmp_path / "prediction-freeze.json"
    changed.write_text("{}")
    with pytest.raises(ValueError, match="conditional capture"):
        panel.baseline_first(conditional=changed)
    with pytest.raises(ValueError, match="guided"):
        panel.baseline_first(join=changed, conditional=changed)


def test_review_budget_accounts_for_spent_calls_and_unfinished_pairs():
    from evals import run_detector_outcomes as panel

    assert panel.review_capacity(140, 106, 109, 283) == 174
    for args in [
        (140, 106, 109, 273),
        (140, 0, 0, 279),
        (140, 281, 281, 300),
        (1, 2, 1, 3),
        (1, True, 1, 2),
        (0, 0, 0, 10),
    ]:
        with pytest.raises(ValueError):
            panel.review_capacity(*args)


def _synthetic_qualification(tmp_path, monkeypatch):
    """Synthetic gate boundaries. No provider, hidden tasks or accuracy credit."""
    from evals import run_detector_outcomes as panel, score_benchmark as score

    root = panel.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    rows, _ = score.read_rows(root / "witness-join.jsonl")
    join = tmp_path / "join.jsonl"
    for i, row in enumerate(rows):
        row["packet"] = f"{i + 100:024x}"
    join.write_bytes(b"".join(panel.lab.canonical_bytes(row) + b"\n" for row in rows))
    pin = panel.sha(join.read_bytes())
    cases = panel.manifest(panel.lab.SWE_PATH)
    lookup = {c["case_id"]: c for c in cases}
    prior = panel._functional_baseline(cases, {r["packet"]: r for r in rows})
    keep = [k for k in prior if prior[k]["hit"]]
    other = [k for k in prior if not prior[k]["hit"] and not prior[k]["control"]]
    repairs = [k for k in prior if prior[k]["control"]]
    adapter = tmp_path / "local_fixture.py"
    calls = tmp_path / "calls"
    ledger = tmp_path / "ledger"
    monkeypatch.setattr(panel, "LAUNCHES", ledger)
    monkeypatch.setattr(panel, "_source_inventory", lambda directory, keys: "f" * 64)
    adapter.write_text(
        "import hashlib, pathlib, sys, json\n"
        "request = pathlib.Path('request.json').read_bytes()\n"
        "assert sys.argv[1:] == ['--run-frozen', hashlib.sha256(request).hexdigest()]\n"
        "q = json.loads(request)['qualification']\n"
        "assert len(q['panel_sha256']) == 64 and len(q['prompt_sha256']) == 64\n"
        "assert [r['model'] for r in q['reviewers']] == ['fixture-A', 'fixture-B']\n"
        f"with pathlib.Path({str(calls)!r}).open('a') as f: f.write('x')\n"
        "print(json.dumps(dict(request_sha256=sys.argv[2], status='ACCEPTED')))\n",
        encoding="utf-8",
    )
    trusted = panel.sha(adapter.read_bytes())
    profile = panel.qualification_profile(adapter)
    files = [tmp_path / arm for arm in "AB"]
    (tmp_path / "prompt.txt").write_text(
        "Synthetic issue only.\n" + panel.WITNESS_FORMAT, encoding="utf-8"
    )
    prompt = panel.sha((tmp_path / "prompt.txt").read_bytes())
    receipt = tmp_path / "coordinates.json"
    raw = b"before\n"
    blob = panel.sha(raw)
    (tmp_path / blob).write_bytes(raw)
    source = tmp_path / "inputs.jsonl"
    source.write_bytes(
        panel.lab.canonical_bytes(
            dict(
                case_id="task",
                sources={"x.py": blob},
                patch="--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-before\n+after\n",
            )
        )
        + b"\n"
    )
    aligned = panel.lab.preflight_coordinates(source, panel.sha(source.read_bytes()))
    receipt.write_bytes(panel.lab.canonical_bytes(aligned) + b"\n")
    options = dict(alignment=panel.sha(receipt.read_bytes()), alignment_receipt=receipt)

    def dispatch(pin_code=trusted, **overrides):
        return panel.run_qualified_blind(
            join, pin, files, adapter, pin_code, **(options | overrides)
        )

    def simulate(
        hits, flags, guided=False, unclear=(), *, copy=False, split=False, **overrides
    ):
        selected = set(hits + repairs[:flags])
        for f in files:
            with f.open("wb") as stream:
                for k in rows:
                    ident = k["case_id"]
                    locations = []
                    # A one-sided lead keeps the two tables distinct without
                    # adding a shared hit or a control flag.
                    if (
                        ident in selected
                        or (f.name == "B" and ident == other[-1])
                        or (split and f.name == "A" and ident in repairs)
                    ):
                        targets = lookup[ident]["deleted_lines"]
                        name = next(iter(targets or k["lines"]))
                        locations.append(
                            dict(file=name, line=targets[name][0] if targets else 1)
                        )
                    vote = dict(
                        packet=k["packet"],
                        reviewer=f.name,
                        guided=guided,
                        verdict="PRESENT" if locations else "ABSENT",
                        locations=locations,
                        issue_sha256=k["issue_sha256"],
                        source_sha256=k["source_sha256"],
                        rubric_sha256=profile,
                        reason=f"Unit fixture reviewer checked {k['packet']}"
                        if copy or f.name == "A"
                        else f"Separate look at {k['packet']}",
                        model=f"fixture-{f.name}",
                        prompt_sha256=prompt,
                    )
                    if ident in unclear:
                        vote.update(verdict="UNCLEAR", locations=[])
                    if vote["verdict"] == "PRESENT":
                        vote.update(
                            input="total(amount=50)",
                            expected="returns 50",
                            actual="returns 49",
                        )
                    stream.write(panel.lab.canonical_bytes(vote) + b"\n")
            records = [
                dict(
                    request_id=f"{f.name}-{v['packet']}",
                    model=v["model"],
                    packet=v["packet"],
                    prompt_sha256=prompt,
                    response=panel._response(v),
                )
                for v in score.read_rows(f)[0]
            ]
            (tmp_path / f"raw-{f.name}.jsonl").write_bytes(
                b"".join(panel.lab.canonical_bytes(r) + b"\n" for r in records)
            )
        options["capture"] = panel._capture_pin(
            pin,
            profile,
            "f" * 64,
            prompt,
            [panel.sha(f.read_bytes()) for f in files],
            [panel.sha((tmp_path / f"raw-{arm}.jsonl").read_bytes()) for arm in "AB"],
        )

        return dispatch(**overrides)

    return simulate, dispatch, keep, other, repairs, calls, adapter, files


@pytest.mark.parametrize("extra", ["map.txt", "other", "nested/empty"])
def test_blind_packet_inventory_rejects_stray_entries(tmp_path, extra):
    from evals import run_detector_outcomes as panel

    token = "1" * 24
    base = tmp_path / token
    base.mkdir()
    (base / "issue.txt").write_bytes(b"issue")
    (base / "a.py.txt").write_bytes(b"source")
    key = dict(
        packet=token,
        lines={"a.py": 1},
        issue_sha256=panel.sha(b"issue"),
        source_sha256=panel.sha(
            panel.lab.canonical_bytes({"a.py": panel.sha(b"source")})
        ),
    )
    keys = {token: key}
    assert len(panel._source_inventory(tmp_path, keys)) == 64
    if extra == "map.txt":
        (tmp_path / extra).write_text("answer", encoding="utf-8")
    elif extra == "other":
        (tmp_path / extra).mkdir()
    else:
        (base / extra).mkdir(parents=True)
    with pytest.raises(ValueError, match="packet"):
        panel._source_inventory(tmp_path, keys)


def test_blind_response_rejects_undeclared_raw_fields():
    from evals import run_detector_outcomes as panel

    vote = dict(
        model="fixture",
        prompt_sha256="p",
        verdict="ABSENT",
        locations=[],
        reason="no issue",
    )
    raw = dict(
        packet="1" * 24,
        request_id="request",
        model="fixture",
        prompt_sha256="p",
        response=panel._response(vote),
    )
    panel._check_response(vote, raw, "p", set())
    for field, value in (("guided", True), ("hints", ["answer"])):
        with pytest.raises(ValueError, match="Unexpected raw review fields"):
            panel._check_response(vote, {**raw, field: value}, "p", set())


def test_qualification_rejects_hints_inside_locations():
    from evals import run_detector_outcomes as panel

    vote = dict.fromkeys(panel._BINDINGS | panel._RESPONSE, "bound")
    vote.update(verdict="PRESENT", guided=False, input="f(1)", expected="2")
    site = dict(file="a.py", line=1)
    panel._check_qualification_vote(dict(vote, locations=[site]))
    for extra in (dict(hint="line from map"), dict(guided=True)):
        with pytest.raises(ValueError, match="location"):
            panel._check_qualification_vote(dict(vote, locations=[site | extra]))


def test_blind_fresh_assignment_rejects_normalized_copies(monkeypatch):
    from evals import run_detector_outcomes as panel, score_benchmark as score

    monkeypatch.setattr(score, "read_rows", lambda path: ([], ""))
    monkeypatch.setattr(panel, "_check_qualification_vote", lambda vote: None)
    vote = dict(
        packet="1" * 24,
        reviewer="A",
        model="a",
        verdict="ABSENT",
        reason="No defect found",
    )
    second = dict(vote, reviewer="B", model="b", reason="ＮＯ  defect, found.")
    with pytest.raises(ValueError, match="Copied reviewer table"):
        panel._check_fresh_assignment({vote["packet"]: {}}, [[vote], [second]])
    second["reason"] = "The input is handled correctly"
    panel._check_fresh_assignment({vote["packet"]: {}}, [[vote], [second]])


def test_lightly_edited_copies_are_rejected_but_historical_pairs_are_not():
    from evals import run_detector_outcomes as panel, score_benchmark as score

    root = panel.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    for name in ("functional", "witness"):
        first, second = (
            score.read_rows(root / f"{name}-{arm}.jsonl")[0] for arm in "AB"
        )
        # Independent reviewers sometimes describe the same line in similar words.
        panel._check_table_independence([first, second])
        for suffix in ("", " x", " (second reviewer)"):
            copied = [dict(v, reason=v["reason"] + suffix) for v in reversed(first)]
            # Changing one vote does not make the rest of the table independent.
            changed = "ABSENT" if copied[0]["verdict"] != "ABSENT" else "UNCLEAR"
            copied[0] = dict(copied[0], verdict=changed, reason="Another view entirely")
            with pytest.raises(ValueError, match="Copied reviewer table"):
                panel._check_table_independence([first, copied])


def _public_votes(name, arm):
    from evals import run_detector_outcomes as panel, score_benchmark as score

    root = panel.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    return score.read_rows(root / f"{name}-{arm}.jsonl")[0]


def _replace_words(text, seed):
    import random

    words = text.split()
    chosen = random.Random(seed).sample(range(len(words)), round(len(words) * 0.3))
    return " ".join("thing" if i in chosen else w for i, w in enumerate(words))


def _swap_halves(text, seed):
    words = text.split()
    return " ".join(words[len(words) // 2 :] + words[: len(words) // 2])


def _append_sentence(text, seed):
    return (
        text + " I checked this carefully against the supplied source and issue text."
    )


@pytest.mark.parametrize("edit", [_replace_words, _swap_halves, _append_sentence])
@pytest.mark.parametrize("name", ["functional", "witness"])
def test_reworded_reviewer_tables_are_rejected(name, edit):
    from evals import run_detector_outcomes as panel

    first = _public_votes(name, "A")
    for seed in range(5):
        copied = [dict(v, reason=edit(v["reason"], seed)) for v in first]
        with pytest.raises(ValueError, match="Copied reviewer table"):
            panel._check_table_independence([first, copied])


@pytest.mark.parametrize("name", ["functional", "witness"])
def test_terse_and_detailed_reviewers_are_not_copies(name):
    from evals import run_detector_outcomes as panel

    detailed = _public_votes(name, "B")
    terse = [dict(v, reason="Correct.") for v in detailed]
    assert panel._check_table_independence([terse, detailed]) is None
    reasons = [v["reason"] for v in detailed]
    long = [
        dict(v, reason=" ".join(reasons[i - 8 : i] or reasons[-8:]))
        for i, v in enumerate(detailed)
    ]
    assert panel._check_table_independence([terse, long]) is None


def test_a_few_identical_reasons_do_not_reject_an_honest_pair(monkeypatch):
    from evals import run_detector_outcomes as panel, score_benchmark as score

    tables = [
        [dict(v, model=arm, reviewer=arm) for v in _public_votes("functional", arm)]
        for arm in "AB"
    ]
    second = {v["packet"]: v for v in tables[1]}
    same = [
        v
        for v in tables[0]
        if (v["verdict"], v["reason"].casefold())
        == (second[v["packet"]]["verdict"], second[v["packet"]]["reason"].casefold())
    ]
    assert same, "The public pair should contain an identical reason"
    monkeypatch.setattr(score, "read_rows", lambda path: ([], ""))
    monkeypatch.setattr(panel, "_check_qualification_vote", lambda vote: None)
    assert (
        panel._check_fresh_assignment({v["packet"]: {} for v in tables[0]}, tables)
        is None
    )


def test_blind_gate_applies_the_table_independence_check(monkeypatch):
    from evals import run_detector_outcomes as panel, score_benchmark as score

    monkeypatch.setattr(score, "read_rows", lambda path: ([], ""))
    monkeypatch.setattr(panel, "_check_qualification_vote", lambda vote: None)
    vote = dict(packet="1" * 24, reviewer="A", model="a", verdict="ABSENT")
    first = dict(vote, reason="The boundary is handled correctly")
    second = dict(first, reviewer="B", reason=first["reason"] + " x")
    with pytest.raises(ValueError, match="Copied reviewer table"):
        panel._check_fresh_assignment({vote["packet"]: {}}, [[first], [second]])


def test_blind_dispatch_replays_all_cases_before_any_spend(tmp_path, monkeypatch):
    from evals import score_benchmark as score, run_detector_outcomes as panel

    simulate, dispatch, keep, other, repairs, calls, adapter, files = (
        _synthetic_qualification(tmp_path, monkeypatch)
    )
    for hits, flags, guided in [
        (keep[1:] + other[:10], 0, False),
        (keep + other[:4], 0, False),
        (keep + other[:5], 2, False),
        (keep + other[:5], 1, True),
    ]:
        reason = "unguided" if guided else "Blind qualification failed"
        with pytest.raises(ValueError, match=reason):
            simulate(hits, flags, guided)
        assert not calls.exists()
    for unclear in (other[8:14], repairs[2:4]):
        with pytest.raises(ValueError, match="Blind qualification failed"):
            simulate(keep + other[:7], 1, unclear=unclear)
        assert not calls.exists()
    with pytest.raises(ValueError, match="Copied"):
        simulate(keep + other[:7], 1, copy=True)
    with pytest.raises(ValueError, match="qualification failed"):
        simulate(keep + other[:7], 0, split=True)
    assert not calls.exists()
    result = simulate(keep + other[:5], 1)
    assert result["comparison"]["candidate"] == 88
    assert calls.read_bytes() == b"x" and result["comparison"]["retained"] == 83
    assert result["launch"]["status"] == "ACCEPTED"
    with pytest.raises(ValueError, match="already consumed"):
        dispatch()
    with pytest.raises(ValueError, match="adapter"):
        dispatch("0" * 64)
    raw = tmp_path / "raw-B.jsonl"
    data = raw.read_bytes()
    raw.write_bytes(data[:-1])
    with pytest.raises(ValueError, match="capture"):
        dispatch()
    raw.write_bytes(data)
    for path in files:
        votes, _ = score.read_rows(path)
        votes[-1]["reviewer"] = "switched" + path.name
        path.write_bytes(
            b"".join(panel.lab.canonical_bytes(row) + b"\n" for row in votes)
        )
    with pytest.raises(ValueError, match="reviewer"):
        dispatch()
    adapter.write_bytes(b"changed")
    with pytest.raises(ValueError, match="qualification"):
        dispatch()
    assert calls.read_bytes() == b"x"


def test_reviewer_prompt_must_state_the_witness_format(tmp_path, monkeypatch):
    from evals import run_detector_outcomes as panel

    simulate, _, keep, other, _, calls, *_ = _synthetic_qualification(
        tmp_path, monkeypatch
    )
    prompt = tmp_path / "prompt.txt"
    for text in ("Review the issue.", panel.WITNESS_FORMAT[:-40]):
        prompt.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError, match="witness format"):
            simulate(keep + other[:7], 1)
    assert not calls.exists()
    # Wrapping the lines does not change the instructions.
    panel._check_prompt(("Task\n" + panel.WITNESS_FORMAT.replace(" ", "\r\n")).encode())


def test_documented_witness_format_matches_the_gate_and_its_examples():
    from evals import run_detector_outcomes as panel

    guide = Path(panel.__file__).parents[1] / "docs" / "RECALL_PRECISION.md"
    documented = " ".join(guide.read_text(encoding="utf-8").split())
    assert " ".join(panel.WITNESS_FORMAT.split()) in documented
    result = dict(actual="returns 1", expected="returns 2")
    accepted = ("fn(x=0)", "args={'limit': 0}", "a=1; run(a)", "fn()")
    for example in accepted:
        assert example in panel.WITNESS_FORMAT
        panel._check_qualification_witness(dict(result, input=example))
    panel._check_qualification_witness(dict(result, input="c=Cache(0); get(c, 'a')"))
    fixtures = (
        "import os; os.f(1)",
        "a=Foo(); run(a)",
        "a=1; a=2; run(a)",
        "c=Cache(0); c.get('a')",
        "a=1; run(a) == 2",
        "a=1; r=run(a)",
        "a=1; print(run(a))",
    )
    for example in ("fn([])", "./tool --all", "todo.add(1)", *fixtures):
        with pytest.raises(ValueError, match="concrete functional witness"):
            panel._check_qualification_witness(dict(result, input=example))
    for example in ("fn([])", "todo", "c.get('a')"):
        assert example in panel.WITNESS_FORMAT


# Every sentence of the prompt, with inputs that follow it and inputs that break it.
_WITNESS_RULES = (
    (
        "Prefer one call or plain assignment with literal values as the input, such as fn(x=0) or args={'limit': 0}.",
        ["fn(x=0)", "args={'limit': 0}"],
        ["x: int = 1", "x += 1"],
    ),
    (
        "A call to a name or attribute without arguments, such as fn(), is accepted.",
        ["fn()", "a.run()"],
        ["make(1)()"],
    ),
    (
        "Any other single statement needs at least one literal number, string, True, False or None.",
        ["fn(1)", "fn('x')", "fn(True)", "fn(False)", "fn(None)"],
        ["fn(Size)"],
    ),
    (
        "Write Field(size=1), not Field(size=Size).",
        ["Field(size=1)"],
        ["Field(size=Size)"],
    ),
    (
        "Empty containers do not count, as in fn([]).",
        ["fn([0])"],
        ["fn([])", "args={}"],
    ),
    ("Never use ... as a value.", [], ["fn(...)", "fn(1, ...)"]),
    (
        "Write a command as quoted arguments, such as main(['--all']), not tool all.",
        [
            "main(['--all'])",
            "main(['cut', '-d', '|', '-f', '1'])",
            "main(['log', '-1', '$5'])",
        ],
        ["tool all"],
    ),
    (
        "Write a path as a whole string, such as load('C:/a/b.py'), not /a/b.py.",
        ["load('C:/a/b.py')", "p='C:/a/b.py'; load(p)", "load('/a/b.py')"],
        ["/a/b.py"],
    ),
    (
        "Never put a space before a drive letter, as in run('cd C:/a; ls').",
        ["run('C:/a')", "run(['cd', 'C:/a'])"],
        ["run('cd C:/a; ls')", "p=' C:/a'; run(p)"],
    ),
    (
        "Only when one statement is not enough, use a fixture such as a=1; run(a).",
        ["a=1; run(a)"],
        [],
    ),
    (
        "A fixture has two to six statements, separated by semicolons or new lines, without imports.",
        ["a=1\nrun(a)", "a=1; b=a; c=b; d=c; e=d; run(e)"],
        ["a=1; b=a; c=b; d=c; e=d; f=e; run(f)", "import os; run(1)"],
    ),
    (
        "It has at most 20 values, counting every literal, container and variable use.",
        [
            "a=Make(k=-1); b=Make(k=a); c=Make(k=b); d=Make(k=c); e=Make(k=d); run(e, "
            + ", ".join(f"v{i}=-{i}" for i in range(14))
            + ")",
            "a=[" + ", ".join(["[-1]"] * 9) + "]; run(a)",
            "a={" + ", ".join(f"-{i}: -1" for i in range(9)) + "}; run(a)",
        ],
        ["a=[" + "1, " * 130 + "]; run(a)"],
    ),
    (
        "Every step before the last assigns one new plain name, without annotations.",
        ["a=1; b=2; run(a, b)"],
        [
            "a: int = 1; run(a)",
            "a, b = 1, 2; run(a, b)",
            "a=1; a=2; run(a)",
            "a=b=1; run(a, b)",
        ],
    ),
    (
        "Write b=put(a, 'k'), not put(a, 'k') on its own.",
        ["a=Make(1); b=put(a, 'k'); run(b)"],
        ["a=Make(1); put(a, 'k'); run(a)"],
    ),
    (
        "Use every variable.",
        ["a=1; b=2; run(a, b)"],
        ["a=1; b=2; run(a)", "a=1; run(b)"],
    ),
    ("Give each setup call an argument.", ["a=Make(1); run(a)"], ["a=Make(); run(a)"]),
    (
        "End with one plain call on its own, without a comparison, assignment or wrapping call.",
        ["a=1; run(a)"],
        ["a=1; run(a) == 2", "a=1; r=run(a)", "a=1; print(run(a))"],
    ),
    (
        "Fixture calls use plain names without dots.",
        ["a=1; run(a)"],
        ["a=1; mod.sub.run(a)"],
    ),
    (
        "Write norm(q), not Quat.norm(q).",
        ["q=Quat(1); norm(q)"],
        ["q=Quat(1); Quat.norm(q)"],
    ),
    (
        "Write array([1]), not np.array([1]).",
        ["x=array([1]); run(x)"],
        ["x=np.array([1]); run(x)"],
    ),
    (
        "Write get(c, 'a') instead of c.get('a').",
        ["c=Cache(1); get(c, 'a')"],
        ["c=Cache(1); c.get('a')"],
    ),
    ("Do not call a variable.", ["f=Make(1); call(f)"], ["f=Make(1); f(f)"]),
    ("Write call(f, 2), not f(2).", ["f=Make(1); call(f, 2)"], ["f=Make(1); f(2)"]),
    (
        "Do not call eval, exec, open, compile, input, system or __import__ in a fixture.",
        [],
        [
            f"a=1; {name}(a)"
            for name in "eval exec open compile input system __import__".split()
        ],
    ),
    (
        "Fixture arguments and assigned values are numbers, plain strings, True, False, None, "
        "your variables, or lists, tuples and dicts of these.",
        ["a=[1, ('x', None)]; run(a, {'k': a}, True, False)"],
        ["a=f'x'; run(a)"],
    ),
    (
        "An assigned value may also be one call.",
        ["a=Make(1); run(a)"],
        ["a=Make(1) + 1; run(a)"],
    ),
    (
        "Nested calls, sets, operators, indexing, attributes, class names and * or ** unpacking are rejected.",
        [],
        [
            "a=1; run(Make(a))",
            "a={1}; run(a)",
            "a=1; b=a+1; run(b)",
            "a=[1]; run(a[0])",
            "a=Make(1); run(a.x)",
            "a=1; run(a, int)",
            "a=[1]; run(*a)",
            "a={'x': 1}; run(**a)",
        ],
    ),
    (
        "Give a nested value its own step.",
        ["h=Half(2); run(h)"],
        ["a=1; run(a, Half(2))"],
    ),
    (
        "Write h=Half(2); e=Eq(1, h); run(e), not e=Eq(1, Half(2)); run(e).",
        ["h=Half(2); e=Eq(1, h); run(e)"],
        ["e=Eq(1, Half(2)); run(e)"],
    ),
    (
        "A single statement has none of these fixture limits, so np.sum(np.array([1])) is accepted on its own.",
        ["np.sum(np.array([1]))"],
        [],
    ),
    (
        "Keep the input within 2,048 characters and put explanations in the reason.",
        ["fn('" + "x" * 2042 + "')"],
        ["fn('" + "x" * 2043 + "')", "it fails when the list is empty"],
    ),
    (
        "Use only printable characters and new lines between steps.",
        ["a=1\nrun(a)"],
        ["a=1;\trun(a)", "a=1\r\nrun(a)"],
    ),
    (
        r"Inside strings, write escapes such as \t, \n or \xa0, never the character itself.",
        [r"fn('a\tb\n\xa0')"],
        ["fn('a\tb')", "fn('a\xa0b')", "fn('a\nb')"],
    ),
    (
        "Outside quotes, never use the words todo, tbd, placeholder, hypothetical or assuming, even as real names.",
        ["fn('todo')", "fn(todo_list=1)"],
        [
            "Todo.create(title='a')",
            "fn(tbd=1)",
            "placeholder(1)",
            "hypothetical(1)",
            "assuming(1)",
        ],
    ),
    (
        "Never use a string that is only 'placeholder' or a stand-in such as '<value>', '<name>' or '<string>', "
        "even as real data.",
        ["escape('<b>')", "fn('a placeholder here')"],
        [
            "Input({'placeholder': 'x'})",
            "fn('<value>')",
            "fn('<name>')",
            "fn('<string>')",
        ],
    ),
)
# These sentences cover other fields, and their own tests exercise them.
_OTHER_RULES = (
    "For every PRESENT verdict, give input, actual and expected.",
    "Leave all three fields out of ABSENT and UNCLEAR verdicts.",
    "The actual and expected results must differ.",
    "Quote both results when they differ only in case or whitespace.",
    """Use a quote mark that the result does not contain, such as "Symbol('X')".""",
    "Each location contains only file and line.",
)


def test_every_sentence_of_the_witness_format_has_checked_examples():
    """Adding, changing or removing a sentence must come with matching examples."""
    from evals import run_detector_outcomes as panel

    stated = re.split(r"(?<=\.)\s+(?=[A-Z])", " ".join(panel.WITNESS_FORMAT.split()))
    rules = [rule for rule, *_ in _WITNESS_RULES] + list(_OTHER_RULES)
    assert sorted(stated) == sorted(rules)


@pytest.mark.parametrize(
    "rule, accepted, rejected", _WITNESS_RULES, ids=range(len(_WITNESS_RULES))
)
def test_gate_follows_each_stated_witness_rule(rule, accepted, rejected):
    for example in accepted:
        assert _accepts(example), (rule, example)
    for example in rejected:
        assert not _accepts(example), (rule, example)


def test_stated_result_rules_match_the_gate():
    from evals import run_detector_outcomes as panel

    def check(actual, expected):
        panel._check_qualification_witness(
            dict(input="fn(1)", actual=actual, expected=expected)
        )

    check("'Foo'", "'foo'")
    check("'a  b'", "'a b'")
    check("\"Symbol('X')\"", "\"Symbol('x')\"")
    check("returns 1", "returns 2")
    for same in (("Foo", "foo"), ("returns a  b", "returns a b"), ("1", "1")):
        with pytest.raises(ValueError, match="Identical"):
            check(*same)


_LITERALS = "1 -1 1.5 2j 'x' '' b'x' True False None [1] (1,2) {'k':1} {'k':[(1,None)]}"
_EMPTY = "[] () {}"
_NOT_VALUES = (
    *"{1} f'x' ~1 1+1 1<2 [1][0] 'x'.upper() Size m.Size Make(1) Make()".split(),
    *"m.make(1) [*[1]] {**{'k':1}} ...".split(),
    "lambda: 1",
    "not True",
    "1 if True else 2",
    "[i for i in [1]]",
)


def _accepts(example):
    from evals import run_detector_outcomes as panel

    try:
        panel._check_qualification_witness(
            dict(input=example, actual="1", expected="2")
        )
    except ValueError:
        return False
    return True


def test_gate_agrees_with_the_stated_values_in_every_fixture_position():
    """The prompt lists every permitted value, so the gate must allow only those."""
    places = ("a=1; run(a, {})", "a=1; run(a, x={})", "a=Make({}); run(a)")
    setup = "a={}; run(a)"
    allowed = f"{_LITERALS} {_EMPTY}".split()
    for value in allowed:
        for place in (*places, setup):
            assert _accepts(place.replace("{}", value)), (place, value)
    for value in _NOT_VALUES:
        for place in places:
            assert not _accepts(place.replace("{}", value)), (place, value)
        # "An assigned value may also be one call", with a plain name and argument.
        assert _accepts(setup.replace("{}", value)) == (value == "Make(1)"), value


def test_gate_agrees_with_the_stated_rule_for_a_single_statement():
    places = ("args={}", "fn({})", "fn(x={})", "mod.fn({})")
    for place in places:
        for value in _LITERALS.split():
            assert _accepts(place.replace("{}", value)), (place, value)
        for value in f"{_EMPTY} Size m.Size Make(Size) ...".split():
            assert not _accepts(place.replace("{}", value)), (place, value)
    assert _accepts("fn()") and _accepts("mod.fn()")


def test_blind_packet_rejects_hints_and_requires_concrete_witness(tmp_path):
    from evals import run_detector_outcomes as r

    token = "1" * 24
    base = tmp_path / token
    base.mkdir()
    (base / "issue.txt").write_bytes(b"issue")
    (base / "a.py.txt").write_bytes(b"y = 1")
    key = dict(
        packet=token,
        lines={"a.py": 1},
        issue_sha256=r.sha(b"issue"),
        source_sha256=r.sha(r.lab.canonical_bytes({"a.py": r.sha(b"y = 1")})),
    )
    assert len(r._source_inventory(tmp_path, {token: key})) == 64
    (base / "map.txt").write_bytes(b"answer coordinates")
    with pytest.raises(ValueError, match="packet"):
        r._source_inventory(tmp_path, {token: key})
    with pytest.raises(ValueError, match="witness"):
        r._check_qualification_vote(dict(verdict="PRESENT", guided=False))
    a, b = tmp_path / "a.py", tmp_path / "b.py"
    a.write_bytes(b"print(1)\r\n")
    b.write_bytes(b"print(1)\n")
    assert r.qualification_profile(a) == r.qualification_profile(b)


def test_dispatch_checks_output_and_alignment_before_consuming_panel(
    tmp_path, monkeypatch
):
    simulate, dispatch, keep, other, _, calls, *_ = _synthetic_qualification(
        tmp_path, monkeypatch
    )
    with pytest.raises(OSError):
        simulate(keep + other[:7], 1, out=tmp_path / "absent" / "receipt.json")
    with pytest.raises(ValueError):
        dispatch(alignment="0" * 64)
    assert not calls.exists()
    out = tmp_path / "receipt.json"
    result = dispatch(out=out)
    assert json.loads(out.read_bytes()) == result and calls.read_bytes() == b"x"


def test_busy_cleanup_keeps_timeout_and_blocks_rewrapped_panel(tmp_path, monkeypatch):
    from evals import run_detector_outcomes as runner
    from factoryline import assembly_process
    from contextlib import contextmanager

    monkeypatch.setattr(runner, "LAUNCHES", tmp_path)
    report = dict(capture_sha256="e" * 64, panel_sha256="c" * 64)

    @contextmanager
    def busy(**kwargs):
        yield str(tmp_path)
        raise PermissionError("file still in use")

    monkeypatch.setattr(runner.tempfile, "TemporaryDirectory", busy)
    monkeypatch.setattr(
        assembly_process,
        "run_cli_detailed",
        lambda *a, **kw: dict(
            reason="stage timed out", cleanup_confirmed=False, ok=False
        ),
    )
    result = runner._launch_once(report, b"fixture", "a" * 64, 1, {"1" * 64})
    assert result["status"] == "TIMEOUT" and result["cleanup_confirmed"] is False
    assert json.loads((tmp_path / ("e" * 64) / "result.json").read_bytes()) == result
    with pytest.raises(ValueError, match="already consumed"):
        runner._launch_once(
            dict(report, capture_sha256="f" * 64),
            b"fixture",
            "b" * 64,
            1,
            {"1" * 64},
        )


@pytest.mark.parametrize(
    "error", [OSError, ValueError, RuntimeError, KeyboardInterrupt]
)
def test_interrupted_handoff_records_an_unknown_outcome(tmp_path, monkeypatch, error):
    from evals import run_detector_outcomes as runner
    from factoryline import assembly_process

    monkeypatch.setattr(runner, "LAUNCHES", tmp_path)

    def interrupt(*args, **kwargs):
        raise error("stopped")

    monkeypatch.setattr(assembly_process, "run_cli_detailed", interrupt)
    report = dict(capture_sha256="e" * 64, panel_sha256="c" * 64)
    if error is OSError:
        runner._launch_once(report, b"fixture", "a" * 64, 1, {"1" * 64})
    else:
        with pytest.raises(error, match="stopped"):
            runner._launch_once(report, b"fixture", "a" * 64, 1, {"1" * 64})
    attempt = tmp_path / ("e" * 64)
    assert json.loads((attempt / "result.json").read_bytes()) == dict(
        request_sha256=runner.sha((attempt / "request.json").read_bytes()),
        status="INTERRUPTED",
        cleanup_confirmed=False,
    )
    with pytest.raises(ValueError, match="already consumed"):
        runner._launch_once(report, b"fixture", "a" * 64, 1, {"1" * 64})


@pytest.mark.parametrize("busy", [False, True])
def test_unconfirmed_cleanup_keeps_a_valid_acknowledgement(tmp_path, monkeypatch, busy):
    from evals import run_detector_outcomes as runner
    from factoryline import assembly_process
    from contextlib import contextmanager

    monkeypatch.setattr(runner, "LAUNCHES", tmp_path / "ledger")

    @contextmanager
    def workspace(**kwargs):
        yield str(tmp_path)
        if busy:
            raise PermissionError("file still in use")

    def accept(executable, args, **kwargs):
        ack = dict(status="ACCEPTED", request_sha256=args[-1])
        return dict(
            reason="",
            exit_code=0,
            ok=busy,
            cleanup_confirmed=busy,
            stdout=json.dumps(ack).encode(),
        )

    monkeypatch.setattr(runner.tempfile, "TemporaryDirectory", workspace)
    monkeypatch.setattr(assembly_process, "run_cli_detailed", accept)
    report = dict(capture_sha256="e" * 64, panel_sha256="c" * 64)
    result = runner._launch_once(report, b"fixture", "a" * 64, 1, {"1" * 64})
    assert result["status"] == "ACCEPTED" and result["cleanup_confirmed"] is False
    saved = tmp_path / "ledger" / ("e" * 64) / "result.json"
    assert json.loads(saved.read_bytes()) == result


@pytest.mark.parametrize(
    "change,status",
    [
        ({}, "ACCEPTED"),
        (dict(cleanup_confirmed=False, ok=False), "ACCEPTED"),
        (dict(exit_code=3, ok=False), "FAILED"),
        (dict(exit_code=None, ok=False), "FAILED"),
        (dict(reason="output limit exceeded", ok=False), "FAILED"),
        (dict(reason="stage timed out", ok=False), "TIMEOUT"),
    ],
)
def test_acknowledgement_counts_only_after_a_clean_exit(change, status):
    from evals.run_detector_outcomes import _adapter_status

    ack = json.dumps(dict(status="ACCEPTED", request_sha256="a" * 64)).encode()
    child = dict(ok=True, reason=None, exit_code=0, cleanup_confirmed=True, stdout=ack)
    assert _adapter_status(child | change, "a" * 64) == status


def test_overlapping_panels_cannot_launch_and_release_unused_claims(
    tmp_path, monkeypatch
):
    from evals import run_detector_outcomes as runner

    monkeypatch.setattr(runner, "LAUNCHES", tmp_path)
    sent = []

    def handoff(code, request, digest, budget):
        sent.append(json.loads(request))
        return dict(request_sha256=digest, status="ACCEPTED", cleanup_confirmed=True)

    monkeypatch.setattr(runner, "_run_handoff", handoff)

    def launch(capture, claims):
        report = dict(capture_sha256=capture * 64, panel_sha256=capture * 64)
        return runner._launch_once(report, b"x", "a" * 64, 1, claims)

    one, two, three = ("1" * 64, "2" * 64, "3" * 64)
    launch("a", {two, three})
    for capture, claims in (("b", {one, two}), ("c", {two}), ("a", {one})):
        with pytest.raises(ValueError, match="already consumed"):
            launch(capture, claims)
    with pytest.raises(ValueError):
        launch("d", set())
    assert len(sent) == 1 and two not in json.dumps(sent)
    launch("b", {one})
    assert len(sent) == 2

    write = Path.write_bytes

    def full(path, data):
        if path.name == "request.json":
            raise OSError("disk full")
        return write(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", full)
        with pytest.raises(OSError, match="disk full"):
            launch("e", {"5" * 64})
    assert len(sent) == 2
    launch("e", {"5" * 64})
    assert len(sent) == 3


def test_adapter_timeout_consumes_the_attempt_without_claiming_success(
    tmp_path, monkeypatch
):
    from evals import run_detector_outcomes as runner
    from factoryline import assembly_process

    monkeypatch.setattr(runner, "LAUNCHES", tmp_path)

    def interrupt(executable, args, *, cwd, timeout, **kwargs):
        assert timeout <= 60 and args[:3] == ["-I", "-B", "-"]
        assert kwargs["stdin_bytes"] == b"pinned"
        assert [path.name for path in cwd.iterdir()] == ["request.json"]
        return dict(reason="stage timed out", cleanup_confirmed=False, ok=False)

    monkeypatch.setattr(assembly_process, "run_cli_detailed", interrupt)
    report = dict(
        capture_sha256="e" * 64,
        profile_sha256="d" * 64,
        adapter_sha256=runner.sha(b"pinned"),
        panel_sha256="c" * 64,
    )
    status = runner._launch_once(report, b"pinned", "a" * 64, 30, {"1" * 64})
    assert status["status"] == "TIMEOUT" and status["cleanup_confirmed"] is False
    with pytest.raises(ValueError, match="already consumed"):
        runner._launch_once(report, b"pinned", "a" * 64, 30, {"1" * 64})


def test_handoff_streams_the_reviewed_snapshot_without_a_source_file():
    from evals import run_detector_outcomes as runner

    request = b"{}"
    source = (
        b"import json, pathlib, sys\n"
        b"assert sys.argv[0] == '-' and sys.flags.isolated\n"
        b"assert list(pathlib.Path.cwd().iterdir()) == [pathlib.Path.cwd()/'request.json']\n"
        b"print(json.dumps(dict(status='ACCEPTED', request_sha256=sys.argv[-1])))\n"
    )
    # Use more than a pipe buffer to exercise concurrent writing and draining.
    result = runner._run_handoff(
        b"# padding\n" * 16000 + source, request, runner.sha(request), 5
    )
    assert result["status"] == "ACCEPTED" and result["cleanup_confirmed"]


def test_functional_comparison_stays_bound_to_prior_public_receipt(tmp_path):
    from evals import run_detector_outcomes as v4
    from evals import score_benchmark as score

    root = v4.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    cases = v4.manifest(v4.lab.SWE_PATH)
    keys = {k["packet"]: k for k in score.read_rows(root / "witness-join.jsonl")[0]}
    frozen = v4._functional_baseline(cases, keys, root)
    assert len(frozen) == 140
    hits = {i for i, item in frozen.items() if item["hit"]}
    assert len(hits) == 83
    assert sum(item["flag"] for item in frozen.values() if item["control"]) == 2
    assert sum(item["expanded"] for item in frozen.values()) == 14
    panel = {c["case_id"] for c in cases if c["kind"] == "original"}
    extra = sorted(panel - hits)
    keep = sorted(hits)[1:]
    row = v4._compare_hits(frozen, set(keep + extra[:8]), 0)
    assert row["candidate"] == 90 and row["lost"] == 1 and row["added"] == 8
    assert row["decision"] == "REGRESSION"
    # At 87 the original set is intact but the additional hits are insufficient.
    below = v4._compare_hits(frozen, hits | set(extra[:4]), 0)
    assert below["decision"] == "BELOW_TARGET"
    assert below["required_hits"] == 88 and below["hits_short"] == 1
    threshold = hits | set(extra[:5])
    qualified = v4._compare_hits(frozen, threshold, 1)
    assert qualified["decision"] == "LOCAL_TARGET_MET" and qualified["hits_short"] == 0
    assert v4._compare_hits(frozen, threshold, 2)["decision"] == "BELOW_TARGET"
    assert (
        v4._compare_hits(frozen, hits | set(extra[:7]), 2)["decision"] == "BELOW_TARGET"
    )
    assert (
        v4._compare_hits(frozen, hits | set(extra[:7]), 1)["decision"]
        == "LOCAL_TARGET_MET"
    )
    assert v4._compare_hits(frozen, hits, 0)["decision"] == "BELOW_TARGET"
    (tmp_path / "functional_receipt.json").write_bytes(b"{}")
    with pytest.raises(ValueError):
        v4._functional_baseline(cases, keys, tmp_path)
    next(iter(keys.values()))["issue_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        v4._functional_baseline(cases, keys, root)


def test_localization_keeps_pairs_separate_and_caps_agreed_sites():
    from evals.run_detector_outcomes import _refine_sites

    def vote(*lines):
        return ("PRESENT", [("code.py", i) for i in lines])

    absent, unknown = ("ABSENT", []), ("UNCLEAR", [])
    first = vote(1, 2, 3), vote(1, 4, 2)
    second = vote(5, 3, 6), vote(6, 5, 4)
    assert _refine_sites(first, second) == (
        "PRESENT",
        {("code.py", n) for n in (1, 2, 5)},
    )
    assert _refine_sites(first, (absent, absent)) == ("UNCLEAR", set())
    assert _refine_sites((absent, absent), second) == ("UNCLEAR", set())
    assert _refine_sites((unknown, unknown), second) == (
        "PRESENT",
        {("code.py", n) for n in (5, 6)},
    )
    assert _refine_sites((vote(3), absent), (unknown, vote(3))) == ("UNCLEAR", set())
    assert _refine_sites(first, (unknown, absent)) == (
        "PRESENT",
        {("code.py", 1), ("code.py", 2)},
    )


def test_localization_refinement_refuses_stale_or_duplicated_votes(tmp_path):
    from evals import run_detector_outcomes as v4

    key = dict(lines={"p.py": 2}, source_sha256="1" * 64, issue_sha256="2" * 64)
    row = dict(
        packet="t",
        **{k: key[k] for k in ("issue_sha256", "source_sha256")},
        reviewer="a",
        rubric_sha256=v4.REFINEMENT_RUBRIC,
        verdict="ABSENT",
        locations=[],
        reason="Argument already checked.",
    )
    first, second = tmp_path / "one", tmp_path / "two"
    first.write_text(json.dumps(row))
    for invalid in (
        {"reviewer": "A"},
        {"issue_sha256": "0" * 64},
        {"source_sha256": "0" * 64},
        {"rubric_sha256": None},
        {"verdict": "PRESENT"},
    ):
        second.write_text(json.dumps({**row, "reviewer": "b", **invalid}))
        with pytest.raises(ValueError):
            v4._refinement_votes([first, second], {"t": key})
    second.write_text(json.dumps(dict(row, reviewer="b", verdict="UNCLEAR")))
    votes, pins, tables = v4._refinement_votes([first, second], {"t": key})
    assert tables[0] == [row]
    assert len(pins) == 2 and votes[1]["t"] == ("UNCLEAR", [])


@pytest.mark.parametrize("decision", ["REGRESSION", "BELOW_TARGET", "LOCAL_TARGET_MET"])
def test_localization_exit_preserves_failed_comparison_receipt(tmp_path, decision):
    from evals.run_detector_outcomes import _save_replay

    target = tmp_path / "local.json"
    data = dict(decision="LOCAL_ONLY", metrics={"comparison": {"decision": decision}})
    assert _save_replay(target, data) == int(decision != "LOCAL_TARGET_MET")
    assert (
        json.loads(target.read_bytes())["metrics"]["comparison"]["decision"] == decision
    )


def _v4_finding(line=1):
    return {
        "file": "price.py",
        "line": line,
        "summary": "The inclusive limit is incorrectly rejected",
        "severity": "HIGH",
        "counterexample": {
            "input": "Call full(n=5) at the limit",
            "trace": f"price.py:{line} compares 5 > 5 and returns False",
            "actual_vs_expected": "actual: False; expected: True",
        },
    }


@pytest.mark.parametrize(
    "value,valid",
    [
        ("pylint mytest.py -v", True),
        ("git status --short --branch", True),
        ("tool --format json --verbose", True),
        ('python -c "count = 1; print(count)"', True),
        ("tool --select 'one; two'", True),
        ('tool --select="one;two"', True),
        ("tool --select 'one;two';echo test", False),
        ('python -c "print(1); print(2)" | more', False),
        ("tool --select x;next", False),
        ("tool --select 'unterminated", False),
        ('tool "text --flag inside a string"', False),
        ('tool --select "a;b" > out', False),
        ('tool --select "$(other);two"', False),
        ('tool --select "${UNKNOWN};two"', False),
        (r"tool --select $(other) C:\pkg\file.py", False),
        ("tool --select a && other", False),
        ("tool --verbose report.txt", True),
        ("Windows package C:/Azure/Python/PIsys/conftest.py", True),
        (r"C:\pkg\My Project\test_file.py", True),
        ("fn(x=0, flag=True)", True),
        ("value = 42", True),
        ('value = "text --flag inside a string"', True),
        ("value = -int(42)", True),
        ("with a path", False),
        ("placeholder =", False),
        ("unfinished(", False),
        ("x: missing file", False),
        ("command -", False),
        ("a > b --flag", False),
        ("   ", False),
        ("fn(placeholder)", False),
        ("fn(...)", False),
        ("if a caller runs tool --foo", False),
        ("C:/", False),
        ("C:/tmp/file && echo fail", False),
        ("run --help && restart", False),
        ("if a symlink exists", False),
        ("report\napp.py --flag", False),
    ],
)
def test_single_witness_inputs_are_data(value, valid):
    from factoryline.counterexample import _single_witness

    ce = {"input": value, "actual_vs_expected": "actual: False; expected: True"}
    assert _single_witness(ce) is valid
    assert not _single_witness(
        dict(ce, actual_vs_expected="actual: same; expected: same")
    )


@pytest.mark.parametrize(
    "example",
    [
        "left = [1]; right = [2]; combine(left, right)",
        "value = -5; compute(n=value)",
        "left = {'n': 1}; right = {'n': 2}; out = merge([left, right]); out['n'] = 3",
        "a = lib.Box(data=[1]); b = lib.Box(data=[2]); c = lib.merge([a, b]); c.data[0] = 9",
        "config = {'retry': False}\nconfigure(config)",
        "items = [2, 3]; items[1] = -4",
        "a=1; b=2; c=3; d=4; e=5; collect(a,b,c,d,e)",
    ],
)
def test_paired_fixture_binds_local_inputs_in_order(example):
    from factoryline.counterexample import _single_witness, confirm_paired_verdict

    finding = _v4_finding(1)
    ce = finding["counterexample"]
    ce.update(
        input=example,
        actual_vs_expected="actual: data changed; expected: data is unchanged",
        trace=[
            dict(
                file="price.py",
                line=1,
                source_line="return output",
                reason="The function returned the original object.",
            )
        ],
    )
    assert _single_witness({k: ce[k] for k in ("input", "actual_vs_expected")})
    vote = dict(verdict="BLOCK", findings=[finding])
    assert (
        confirm_paired_verdict(vote, vote, {"price.py": ["return output"]})["verdict"]
        == "BLOCK"
    )
    assert (
        confirm_paired_verdict(vote, vote, {"price.py": ["return other"]})["verdict"]
        == "UNCLEAR"
    )


@pytest.mark.parametrize(
    "example",
    [
        "a = 1; combine([a, missing])",
        "a = [later]; later = 2; combine(a, later)",
        "a = 1; b = 2; combine(a)",
        "a = 1; a = 2; combine(a)",
        "a = 1; combine(a, ...)",
        "a = [1, ...]; combine(a)",
        "a = 1; combine(a, **unknown)",
        "a = 1; combine(x=a, x=2)",
        "callback = 1; callback(callback)",
        "a = 1; a['field'] = 0",
        "a = 1; b = a; b.attrs['field'] = 0",
        "a = (1,); a[0] = 2",
        "a = {}; a.attrs['name'] = 2",
        "a = []; a['val'] = 1",
        "a = []; a[0] = 1",
        "a = [1]; alias = a; alias[1] = 3",
        "a = -[1]; compute(a)",
        "a = [1]; b = -a; compute(b)",
        "a = 1; b = lib.Box(a); lib.open(b)",
        "a = 1; b = os.System(a); os.system(b)",
        "a = 1; b = lib.Box(a); lib = 3; merge(b,lib)",
        "a = 1; exec(a)",
        "a = 'bar'; open(a)",
        "a = 'input'; os.system(a)",
        "a = 1; x = unknown.method(a); call(x)",
        "a = 1; print(a); call(a)",
        "a = 1; b = call(a); alien['k'] = b",
        "a = {}; a['x'] = unknown",
        "a = 1; external.key = a",
        "a = [1]; a.__dict__['key'] = 0",
        "a = 1; b = lambda: a; call(b)",
        "a = 1; b = call(a); b.update({'x': 2})",
        "x = 1; import sys; fn(x)",
        "a=1; b=2; c=3; d=4; e=5; f=6; collect(a,b,c,d,e,f)",
        "a = [" + "1," * 160 + "]; call(a)",
        "a = 1; b = 2",
        "fn(1, ...)",
    ],
)
def test_paired_fixture_rejects_unbound_or_non_data_statements(example):
    from factoryline.counterexample import _concrete_input

    assert not _concrete_input(example)


def test_single_witness_cli_and_path_contrasts_are_preserved():
    from factoryline.counterexample import _single_witness

    for invalid in ("actual: same vs same", "same vs same", "same vs expected: same"):
        assert not _single_witness(
            {"input": "tool --flag", "actual_vs_expected": invalid}
        )
    assert _single_witness(
        {
            "input": r"C:\pkg\Python\PIsys\conftest.py",
            "actual_vs_expected": "actual: python.pisys; expected: Python.PIsys",
        }
    )
    assert _single_witness(
        {
            "input": "pylint mytest.py -v",
            "actual_vs_expected": "Expects an argument instead of enabling verbose mode",
        }
    )
    assert _single_witness(
        {
            "input": "Windows package C:/Azure/Python/PIsys/conftest.py",
            "actual_vs_expected": "Imports via python.pisys vs original Python.PIsys",
        }
    )


def test_single_witness_matches_stay_with_their_own_location():
    from factoryline.counterexample import _single_matches

    def loc(n):
        return "price.py", n

    left = {loc(1): {}, loc(20): _v4_finding(20), loc(21): _v4_finding(21)}
    right = {loc(1): {}, loc(21): {}, ("other.py", 20): _v4_finding(20)}
    assert list(_single_matches(left, right)) == [
        dict(file="price.py", line=21, peer_line=21)
    ]
    assert list(_single_matches(right, left)) == [
        dict(file="price.py", line=21, peer_line=21)
    ]


def test_single_witness_preserves_exact_then_maximizes_distinct_pairs():
    from factoryline.counterexample import _single_matches

    def pairs(left, right):
        def table(numbers):
            return {("price.py", n): _v4_finding(n) for n in numbers}

        matches = list(_single_matches(table(left), table(right)))
        return {(m["line"], m["peer_line"]) for m in matches}

    assert pairs([1, 9], [8, 17]) == {(1, 8), (9, 17)}
    assert pairs([8, 17], [1, 9]) == {(8, 1), (17, 9)}
    assert pairs([1, 9], [9, 17]) == {(9, 9)}


def test_single_witness_review_is_explicit_and_bound_to_current_source(
    tmp_path, capsys
):
    from factoryline.cli_review_surfaces import add_parser, run

    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers(dest="cmd"))
    (tmp_path / "issue.txt").write_text("The short flag should take no value.")
    (tmp_path / "price.py").write_text("x = 1\n" * 11 + "\n")

    def review(*options):
        args = parser.parse_args(
            [
                "counterexample",
                "review",
                "issue.txt",
                "price.py",
                "--root",
                str(tmp_path),
                "--json",
                *options,
            ]
        )
        code = run(args)
        output = capsys.readouterr()
        assert "mytest.py" not in output.out + output.err
        return code, json.loads(output.out or output.err)

    packet = review("--single-witness")[1]
    assert packet["packet_sha256"] != review()[1]["packet_sha256"]
    assert "actual_vs_expected" in packet["rubric"]
    pair = ("--single-witness", "--reviews", "first", "peer")

    def submit(who, line, witness=None):
        finding = dict(_v4_finding(line), counterexample=witness)
        row = dict(
            reviewer=who,
            packet_sha256=packet["packet_sha256"],
            judgment=dict(verdict="BLOCK", findings=[finding]),
        )
        (tmp_path / who).write_text(json.dumps(row))

    submit("peer", 9)
    submit("first", 1)
    assert review(*pair)[1]["verdict"] == "WARN"
    submit(
        "first",
        1,
        dict(
            input="pylint mytest.py -v",
            actual_vs_expected="actual: fails; expected: succeeds",
        ),
    )
    assert review(*pair[1:])[0] == 2
    code, result = review(*pair)
    assert (
        code == 1 and result["verdict"] == "BLOCK" and not result["blocking_authority"]
    )
    assert result["exact_matches"] == 0
    submit("peer", 10)
    assert review(*pair)[1]["verdict"] == "WARN"
    submit("peer", 1)
    assert review(*pair)[1]["exact_matches"] == 1
    submit("peer", 12)
    assert review(*pair)[0] == 2
    submit("peer", True)
    assert review(*pair)[0] == 2


def test_paired_probe_requires_execution_at_an_agreed_site(tmp_path):
    from factoryline import counterexample

    path, pin, _ = _probe_plan(tmp_path)
    _, parts = counterexample._probe_inputs(path, pin)
    assert parts["sites"] == [(1, 1)]


def test_single_witness_repair_requires_fresh_exact_pair_and_preserves_score(tmp_path):
    from factoryline.counterexample import CounterexampleError, review_counterexample

    args = argparse.Namespace(
        issue="issue.txt",
        files=["price.py"],
        reviews=[],
        second_look=[],
        anchor=[],
        single_witness=True,
    )
    (tmp_path / "issue.txt").write_text("Unexpected total for a zero quantity.")
    (tmp_path / "price.py").write_text("def total(n):\n    return n + 1\n")
    packet = review_counterexample(tmp_path, args)["packet_sha256"]

    def submit(name, line, example, pin=packet):
        witness = dict(input=example, actual_vs_expected="actual: 1; expected: 0")
        finding = dict(_v4_finding(line), counterexample=witness)
        row = dict(
            reviewer=name,
            packet_sha256=pin,
            judgment=dict(verdict="BLOCK", findings=[finding]),
        )
        (tmp_path / name).write_text(json.dumps(row))

    args.reviews = ["left", "right"]
    submit("left", 1, "a description only")
    submit("right", 1, "total(0)")
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)
    args.second_look = ["new1", "new2"]
    submit("new1", 1, "total(0)")
    submit("new2", 2, "total(0)")
    rejected = review_counterexample(tmp_path, args)
    assert rejected["verdict"] != "BLOCK" and rejected["confirmed_spans"] == []
    submit("new2", 1, "total(0)")
    recovered = review_counterexample(tmp_path, args)
    assert recovered["evidence_pair"] == 2 and recovered["exact_matches"] == 1
    assert recovered["matches"] == [dict(file="price.py", line=1, peer_line=1)]
    (span,) = recovered["confirmed_spans"]
    assert (span["original_line"], span["start_line"], span["end_line"]) == (1, 2, 2)
    assert not recovered["execution_verified"] and not recovered["blocking_authority"]
    for line, bad, pin in [
        (1, "description only", packet),
        (3, "total(0)", packet),
        (1, "total(0)", "0" * 64),
    ]:
        submit("new2", line, bad, pin)
        with pytest.raises(CounterexampleError):
            review_counterexample(tmp_path, args)
    submit("left", 3, "description only")
    submit("new2", 1, "total(0)")
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)
    submit("left", 2, "total(0)")
    submit("new2", 2, "total(0)")
    for retry in (["new1", "new2"], []):
        args.second_look = retry
        nearby = review_counterexample(tmp_path, args)
        assert nearby["matches"] and nearby["exact_matches"] == 0
        assert nearby["confirmed_spans"] == []


def test_paired_probe_cli_refuses_unbound_and_overwrite(tmp_path, monkeypatch, capsys):
    from factoryline import repair_sandbox as pair
    from factoryline.cli import main

    path, pin, _ = _probe_plan(tmp_path)
    args = [
        "counterexample",
        "reproduce",
        path.name,
        "--root",
        str(tmp_path),
        "--json",
        "--plan-sha256",
        pin,
        "--out",
    ]
    calls = []

    def unavailable(*_):
        calls.append(1)
        raise ValueError("private failure")

    monkeypatch.setattr(pair, "_probe_engine", unavailable)
    assert main([*args, "../outside.json"]) == 2
    assert main([*args, path.name]) == 2
    assert not calls
    capsys.readouterr()
    assert main([*args, "receipt.json"]) == 2
    receipt = json.loads((tmp_path / "receipt.json").read_bytes())
    assert json.loads(capsys.readouterr().out) == receipt
    assert receipt["reviewed_claim"] == "UNVERIFIED"
    assert receipt["decision"] == "INCOMPLETE" and "private" not in str(receipt)
    assert main([*args, "receipt.json"]) == 2
    assert calls == [1]


def test_paired_probe_repaired_source_inverts_claim_interpretation():
    from factoryline.repair_sandbox import _witness_result

    assert _witness_result("REPRODUCED", "original") == "OBSERVED_FAILURE"
    assert _witness_result("REPRODUCED", "repair") == "EXPECTED_OUTPUT"
    assert _witness_result("PERSISTS", "repair") == "OBSERVED_FAILURE"
    assert _witness_result("UNSTABLE", "original") == "UNVERIFIED"


def _probe_plan(tmp_path):
    parts = {
        "original": b"def ok(n): return n > 5\n",
        "repair": b"def ok(n): return n >= 5\n",
        "probe": b"from subject import ok\nprint(ok(5))\n",
    }
    plan = {
        "case_id": "bound-1",
        "image": "sha256:" + "d" * 64,
        "scope": "non-security-functional",
        "reviewed_arm": "original",
        "failure_sha256": hashlib.sha256(b"False\n").hexdigest(),
        "expected_sha256": hashlib.sha256(b"True\n").hexdigest(),
    }
    packet = "c" * 24
    sources = {"api.py": hashlib.sha256(parts["original"]).hexdigest()}
    vote = dict(
        case_id="bound-1",
        status="BLOCK",
        packet=packet,
        votes=["BLOCK", "BLOCK"],
        witnesses=1,
        locations=[[["api.py", 1]], [["api.py", 1]]],
    )
    binding = dict(
        packet=packet,
        base_sources=sources,
        source_sha256=hashlib.sha256(
            json.dumps(sources, separators=(",", ":")).encode()
        ).hexdigest(),
    )
    for name, obj in (("outcome", vote), ("binding", binding)):
        data = json.dumps(obj).encode()
        (tmp_path / (name + ".json")).write_bytes(data)
        plan[name + "_sha256"] = hashlib.sha256(data).hexdigest()
    for key, data in parts.items():
        (tmp_path / (key + ".py")).write_bytes(data)
        plan[key + "_sha256"] = hashlib.sha256(data).hexdigest()
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf8")
    return path, hashlib.sha256(path.read_bytes()).hexdigest(), plan


@pytest.mark.parametrize(
    ("file", "key", "value"),
    [
        ("outcome", "status", "PASS"),
        ("outcome", "case_id", "other"),
        ("outcome", "witnesses", False),
        ("outcome", "locations", [[["api.py", 1]], [["api.py", 90]]]),
        ("binding", "packet", "e" * 24),
        ("binding", "source_sha256", "0" * 64),
        ("plan", "scope", "unknown"),
        ("plan", "reviewed_arm", "repair"),
        ("plan", "image", "python:latest"),
    ],
)
def test_paired_probe_rejects_unbound_vote(tmp_path, monkeypatch, file, key, value):
    from factoryline import repair_sandbox as pair

    path, _, plan = _probe_plan(tmp_path)
    target = tmp_path / (file + ".json")
    rec = json.loads(target.read_bytes())
    rec[key] = value
    target.write_text(json.dumps(rec))
    if file != "plan":
        plan[file + "_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
        path.write_text(json.dumps(plan))
    monkeypatch.setattr(pair, "_probe_engine", lambda *_: pytest.fail("started Docker"))
    with pytest.raises(ValueError):
        pair.reproduce_counterexample(
            path, hashlib.sha256(path.read_bytes()).hexdigest()
        )


@pytest.mark.parametrize("changed", ["original", "repair", "probe", "plan"])
def test_paired_probe_rejects_stale_inputs_before_dispatch(
    tmp_path, monkeypatch, changed
):
    from factoryline import repair_sandbox as pair

    path, pin, _ = _probe_plan(tmp_path)
    monkeypatch.setattr(pair, "_probe_engine", lambda *_: pytest.fail("started Docker"))
    (path if changed == "plan" else tmp_path / (changed + ".py")).write_bytes(
        b"replaced"
    )
    with pytest.raises(ValueError, match="digest"):
        pair.reproduce_counterexample(path, pin)


@pytest.mark.parametrize(
    ("outputs", "status"),
    [
        ([b"False\n", b"True\n"], "REPRODUCED"),
        ([b"False\n", b"False\n"], "PERSISTS"),
        ([b"True\n", b"True\n"], "NOT_REPRODUCED"),
        ([b"False\n", b"exception"], "INCONCLUSIVE"),
        ([b"True\n", b"False\n"], "INCONCLUSIVE"),
        ([b"False\n", b"True\n", b"False\n", b"False\n"], "UNSTABLE"),
    ],
)
def test_paired_probe_requires_expected_direction(
    tmp_path, monkeypatch, outputs, status
):
    from factoryline import repair_sandbox as pair

    path, pin, plan = _probe_plan(tmp_path)
    calls = []

    def run(base, args, timeout):
        assert base == ["docker", "--host", "unix:///local"]
        assert {
            "--network=none",
            "--pull=never",
            "--user=1000:1000",
            "--cap-drop=ALL",
            "--read-only",
            plan["image"],
        } <= set(args)
        mount = args[args.index("--mount") + 1].split("source=")[1].split(",")[0]
        assert set(p.name for p in Path(mount).iterdir()) == {"probe.py", "subject.py"}
        calls.append((Path(mount) / "subject.py").read_bytes())
        seq = outputs + outputs[::-1]
        return {"exit_code": 0}, seq[len(calls) - 1] + b"\nCF_PROBE_COMPLETE\n"

    monkeypatch.setattr(
        pair, "_probe_engine", lambda *_: ["docker", "--host", "unix:///local"]
    )
    monkeypatch.setattr(pair, "run_docker_control", run)
    monkeypatch.setattr(pair, "confirm_worker_removal", lambda *_: True)
    result = pair.reproduce_counterexample(path, pin)
    assert result["decision"] == status
    assert result["execution_verified"] is (status == "REPRODUCED")
    assert not result["independent"] and not result["blocking_authority"]
    assert result["plan_sha256"] == pin and "False\\n" not in json.dumps(result)
    assert calls == [
        (tmp_path / (key + ".py")).read_bytes()
        for key in ("original", "repair", "repair", "original")
    ]


@pytest.mark.parametrize(
    "fault", ["exit", "cleanup", "timeout", "early_exit", "off_target"]
)
def test_paired_probe_fails_closed_on_worker_errors(tmp_path, monkeypatch, fault):
    from factoryline import repair_sandbox as pair

    path, pin, _ = _probe_plan(tmp_path)
    removals = []

    def run(*_):
        if fault == "off_target":
            return {"exit_code": 0}, b"False\n\nCF_PROBE_OFF_TARGET\n"
        if fault == "timeout":
            raise pair.RuntimeAuditError("timeout", "private text")
        return {
            "exit_code": int(fault == "exit")
        }, b"False\n" if fault == "early_exit" else b"False\n\nCF_PROBE_COMPLETE\n"

    monkeypatch.setattr(pair, "_probe_engine", lambda *_: ["docker"])
    monkeypatch.setattr(pair, "run_docker_control", run)
    monkeypatch.setattr(
        pair,
        "confirm_worker_removal",
        lambda *a: removals.append(a[-1]) or fault != "cleanup",
    )
    result = pair.reproduce_counterexample(path, pin)
    assert len(removals) == 1
    expected = "OFF_TARGET" if fault == "off_target" else "INCOMPLETE"
    assert result["decision"] == expected and not result["execution_verified"]
    assert result["reviewed_claim"] == "UNVERIFIED"
    assert "private text" not in json.dumps(result)


def _reported_probe_plan(tmp_path, fixture):
    path, _, plan = _probe_plan(tmp_path)
    if fixture == "sibling":
        original = "def discover(paths):\n    return paths\n"
        repair = "def discover(paths):\n    return [p for p in paths if not p.startswith('ignored')]\n"
        trigger = "discover(['ignored/item', 'bar'])"
        probe = (
            "from subject import discover\nimport json\nprint(json.dumps('ignored/item' in "
            + trigger
            + "))\n"
        )
        failure = "An ignored item is still discovered."
    else:
        original = "def root(n):\n    return []\n"
        repair = f"def root(n):\n    return [{0 if fixture == 'shape' else 1}]\n"
        trigger = "root(n=5)"
        probe = (
            "from subject import root\nimport json\nprint(json.dumps(0 not in "
            + trigger
            + "))\n"
        )
        failure = "The result does not contain the zero root."
    issue = f"When calling {trigger}, {failure}"
    (tmp_path / "issue.txt").write_text(issue, encoding="utf-8")
    for key, text in (("original", original), ("repair", repair), ("probe", probe)):
        data = text.encode()
        (tmp_path / (key + ".py")).write_bytes(data)
        plan[key + "_sha256"] = hashlib.sha256(data).hexdigest()
    plan.update(
        reviewed_arm="repair",
        failure_sha256=hashlib.sha256(b"true\n").hexdigest(),
        expected_sha256=hashlib.sha256(b"false\n").hexdigest(),
    )
    vote_path = tmp_path / "outcome.json"
    vote = json.loads(vote_path.read_text())
    vote["locations"] = [[["api.py", 2]], [["api.py", 2]]]
    vote_path.write_text(json.dumps(vote))
    plan["outcome_sha256"] = hashlib.sha256(vote_path.read_bytes()).hexdigest()
    binding_path = tmp_path / "binding.json"
    binding = json.loads(binding_path.read_text())
    binding["base_sources"] = {"api.py": plan["original_sha256"]}
    binding["source_sha256"] = hashlib.sha256(
        json.dumps({"api.py": plan["repair_sha256"]}, separators=(",", ":")).encode()
    ).hexdigest()
    binding_path.write_text(json.dumps(binding))
    plan["binding_sha256"] = hashlib.sha256(binding_path.read_bytes()).hexdigest()
    path.write_text(json.dumps(plan))
    contract = dict(
        schema="factory.reported-failure-contract.v1",
        issue_sha256=hashlib.sha256((tmp_path / "issue.txt").read_bytes()).hexdigest(),
        trigger_excerpt=trigger,
        failure_excerpt=failure,
        predicate=failure,
        probe_sha256=plan["probe_sha256"],
        expected=False,
        failure=True,
    )
    contract_path = tmp_path / "reported-contract.json"
    contract_path.write_text(json.dumps(contract))
    contract_pin = hashlib.sha256(contract_path.read_bytes()).hexdigest()
    if fixture == "unresolved":
        vote["reported_failure_witnesses"] = [
            dict(
                contract_sha256=contract_pin, site=["api.py", 2], reported_failure=True
            )
            for _ in range(2)
        ]
        vote_path.write_text(json.dumps(vote))
        plan["outcome_sha256"] = hashlib.sha256(vote_path.read_bytes()).hexdigest()
        path.write_text(json.dumps(plan))
    return (
        path,
        hashlib.sha256(path.read_bytes()).hexdigest(),
        contract_pin,
    )


@pytest.mark.parametrize(
    ("fixture", "admission", "lead"),
    [
        ("sibling", "REPORTED_BEHAVIOR_SATISFIED", "RESIDUAL_LEAD"),
        ("shape", "REPORTED_BEHAVIOR_SATISFIED", "RESIDUAL_LEAD"),
        ("unresolved", "REPORTED_FAILURE_OBSERVED", "REPORTED_FINDING"),
        ("unbound", "UNCLEAR", "UNVERIFIED_LEAD"),
    ],
)
def test_reported_failure_contract_admits_only_original_failure(
    tmp_path, monkeypatch, fixture, admission, lead
):
    from factoryline import repair_sandbox as pair

    path, pin, contract_pin = _reported_probe_plan(tmp_path, fixture)

    def run(base, args, timeout):
        mount = args[args.index("--mount") + 1].split("source=")[1].split(",")[0]
        result = subprocess.run(
            [sys.executable, "-B", str(Path(mount) / "probe.py")],
            cwd=mount,
            capture_output=True,
            check=True,
            timeout=5,
        )
        return {"exit_code": 0}, result.stdout.replace(
            b"\r\n", b"\n"
        ) + b"\nCF_PROBE_COMPLETE\n"

    monkeypatch.setattr(pair, "_probe_engine", lambda *_: ["docker"])
    monkeypatch.setattr(pair, "run_docker_control", run)
    monkeypatch.setattr(pair, "confirm_worker_removal", lambda *_: True)
    result = pair.reproduce_counterexample(
        path, pin, reported_contract_sha256=contract_pin
    )
    assert result["reported_issue"]["admission"] == admission
    assert result["reported_issue"]["retained_review"] == lead
    assert result["reported_issue"]["contract_sha256"] == contract_pin
    assert result["blocking_authority"] is False
    # Independently exercise the repaired candidate's residual defect.
    if fixture in ("sibling", "shape"):
        target = (
            "discover(['ignored_extra/item']) == []"
            if fixture == "sibling"
            else "isinstance(root(5), list)"
        )
        program = (tmp_path / "repair.py").read_text() + "\nassert " + target
        subprocess.run([sys.executable, "-B", "-c", program], check=True, timeout=5)


@pytest.mark.parametrize(
    "fault",
    ["pin", "issue", "excerpt", "predicate", "nearby", "witness-pin", "witness-type"],
)
def test_reported_failure_contract_refuses_unbound_evidence(
    tmp_path, monkeypatch, fault
):
    from factoryline import repair_sandbox as pair

    path, pin, contract_pin = _reported_probe_plan(
        tmp_path, "unresolved" if fault.startswith("witness-") else "shape"
    )
    contract_path = tmp_path / "reported-contract.json"
    contract = json.loads(contract_path.read_text())
    if fault == "pin":
        contract_pin = "0" * 64
    elif fault == "issue":
        (tmp_path / "issue.txt").write_text("Changed reported failure.")
    elif fault in ("excerpt", "predicate"):
        key = "failure_excerpt" if fault == "excerpt" else "expected"
        contract[key] = "unrelated failure" if fault == "excerpt" else 0
        contract_path.write_text(json.dumps(contract))
        contract_pin = hashlib.sha256(contract_path.read_bytes()).hexdigest()
    else:
        vote_path = tmp_path / "outcome.json"
        vote = json.loads(vote_path.read_text())
        if fault == "nearby":
            vote["locations"][1] = [["api.py", 1]]
        elif fault == "witness-pin":
            vote["reported_failure_witnesses"][1]["contract_sha256"] = "0" * 64
        else:
            vote["reported_failure_witnesses"][1]["reported_failure"] = 1
        vote_path.write_text(json.dumps(vote))
        plan = json.loads(path.read_text())
        plan["outcome_sha256"] = hashlib.sha256(vote_path.read_bytes()).hexdigest()
        path.write_text(json.dumps(plan))
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(pair, "_probe_engine", lambda *_: pytest.fail("started Docker"))
    with pytest.raises(ValueError):
        pair.reproduce_counterexample(path, pin, reported_contract_sha256=contract_pin)


def test_reported_failure_contract_keeps_unverified_lead():
    from factoryline.repair_sandbox import _reported_issue_admission

    for decision in (
        "NOT_REPRODUCED",
        "OFF_TARGET",
        "INCOMPLETE",
        "UNSTABLE",
        "INCONCLUSIVE",
    ):
        assert _reported_issue_admission(decision, "repair", {}) == {
            "admission": "UNCLEAR",
            "retained_review": "UNVERIFIED_LEAD",
        }
    assert (
        _reported_issue_admission(
            "PERSISTS", "repair", {"paired_predicate_bound": False}
        )["admission"]
        == "UNCLEAR"
    )


def test_counterexample_distinguishes_quoted_case_sensitive_results():
    from factoryline.counterexample import has_concrete_counterexample

    finding = _v4_finding()
    for result, accepted in (
        ("actual: 'ab'; expected: 'AB'", True),
        ("actual: 'ab'; expected: 'ab'", False),
        ("actual: 'a  b'; expected: 'a b'", True),
        ("actual: 'ab'; expected: \"ab\"", False),
        ("actual: True; expected: TRUE", False),
    ):
        finding["counterexample"]["actual_vs_expected"] = result
        assert has_concrete_counterexample(finding) is accepted


def test_functional_v4_requires_two_concrete_source_bound_witnesses():
    from evals.run_detector_outcomes import (
        confirm_paired_verdict,
        has_concrete_counterexample,
    )

    src = {"price.py": ["return n > 5"]}
    finding = _v4_finding()
    vote = dict(verdict="BLOCK", findings=[finding])
    assert confirm_paired_verdict(vote, vote, src)["verdict"] == "BLOCK"
    for change in (
        {"input": "some invalid path"},
        {"input": "hypothetical call to full()"},
        {"trace": ["price.py:1 compares 5 > 5"]},
        {"trace": "price.py:1 x=5"},
        {"actual_vs_expected": "actual: True; expected: TRUE"},
        {"extra": "not in schema"},
    ):
        bad = dict(finding, counterexample=finding["counterexample"] | change)
        assert not has_concrete_counterexample(bad)
        assert (
            confirm_paired_verdict(vote, dict(vote, findings=[bad]), src)["verdict"]
            == "UNCLEAR"
        )
    for bad in (
        {**finding, "line": True},
        _v4_finding(2),
        dict(finding, file="other.py"),
        dict(finding, counterexample=None),
        dict(
            finding,
            counterexample=finding["counterexample"]
            | {"trace": "price.py:1 calls other.py:12 with n=5"},
        ),
    ):
        assert (
            confirm_paired_verdict(vote, dict(vote, findings=[bad]), src)["verdict"]
            == "UNCLEAR"
        )


def test_paired_structured_trace_requires_exact_bound_source_and_primary():
    from factoryline.counterexample import confirm_paired_verdict

    src = {
        "pkg/price.py": ["def full(n):", "    return n > 5", ""],
        "cart.py": ["from pkg.price import full", "result = full(5)"],
    }
    primary = dict(
        file="pkg/price.py",
        line=2,
        source_line="    return n > 5",
        reason="Equality comparison rejects the limit.",
    )
    caller = dict(
        file="cart.py",
        line=2,
        source_line="result = full(5)",
        reason="The caller supplies the inclusive limit.",
    )

    def vote(trace, example="full(n=int(5))", line=2):
        finding = dict(_v4_finding(line), file="pkg/price.py")
        finding["counterexample"].update(trace=trace, input=example)
        return dict(verdict="BLOCK", findings=[finding])

    good = vote([caller, primary])
    result = confirm_paired_verdict(good, good, src)
    assert result["verdict"] == "BLOCK"
    assert result["confirmed_findings"][0]["line"] == 2
    assert result["confirmed_findings"][0]["peer_line"] == 2
    assert (
        confirm_paired_verdict(
            good,
            good,
            {path: [line.encode() for line in lines] for path, lines in src.items()},
        )["verdict"]
        == "BLOCK"
    )
    assert confirm_paired_verdict(good, good)["verdict"] == "UNCLEAR"

    for bad in (
        vote([caller]),
        vote([primary, primary]),
        vote([primary | {"file": "price.py"}]),
        vote([primary | {"file": "other/price.py"}]),
        vote([primary | {"source_line": "return n > 5"}]),
        vote([primary | {"source_line": "    return n >= 5"}]),
        vote([primary | {"line": True}]),
        vote([primary | {"line": 4}]),
        vote([primary, primary | {"line": 3, "source_line": ""}]),
        vote([primary | {"reason": "unknown caller rejects equality"}]),
        vote([primary], "The user calls full at the limit"),
        vote([primary], line=1),
    ):
        assert confirm_paired_verdict(good, bad, src)["verdict"] == "UNCLEAR"


def test_paired_structured_trace_rubric_requests_bound_sites():
    from factoryline.counterexample import LOCAL_RUBRIC, V4_RUBRIC

    assert "file, line, source_line and reason" in LOCAL_RUBRIC
    assert "complete exact source line including indentation" in LOCAL_RUBRIC
    assert "three strings" in V4_RUBRIC


def test_paired_structured_trace_packet_binds_source_before_review(tmp_path):
    from factoryline.counterexample import CounterexampleError, review_counterexample

    (tmp_path / "issue.txt").write_text("Calling full(5) should succeed.")
    source = tmp_path / "price.py"
    source.write_text("def full(n):\n    return n > 5\n")
    args = argparse.Namespace(
        issue="issue.txt",
        files=["price.py"],
        anchor=[],
        reviews=None,
        second_look=None,
        single_witness=False,
    )
    packet = review_counterexample(tmp_path, args)
    assert "source_line and reason" in packet["rubric"]
    finding = _v4_finding(2)
    finding["counterexample"].update(
        input="full(n=int(5))",
        trace=[
            dict(
                file="price.py",
                line=2,
                source_line="    return n > 5",
                reason="Comparison rejects the inclusive limit.",
            )
        ],
    )
    for who in ("first", "peer"):
        (tmp_path / (who + ".json")).write_text(
            json.dumps(
                dict(
                    reviewer=who,
                    packet_sha256=packet["packet_sha256"],
                    judgment=dict(verdict="BLOCK", findings=[finding]),
                )
            )
        )
    args.reviews = ["first.json", "peer.json"]
    assert review_counterexample(tmp_path, args)["exact_matches"] == 1
    source.write_text("def full(n):\n    return n >= 5\n")
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)


def test_review_import_context_binds_auxiliary_proof_without_location_credit(tmp_path):
    from factoryline.cli_review_surfaces import add_parser
    from factoryline.counterexample import CounterexampleError, review_counterexample

    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers(dest="cmd"))
    pkg = tmp_path / "shop"
    pkg.mkdir()
    (tmp_path / "issue.txt").write_text("full(5) must be inclusive.")
    (pkg / "price.py").write_text(
        "from .limits import limit\ndef full(n):\n    return n > limit()\n"
    )
    helper = pkg / "limits.py"
    helper.write_text("def limit(): return 5\nraise RuntimeError('no imports')\n")
    args = parser.parse_args(["counterexample", "review", "issue.txt", "shop/price.py"])
    ordinary = review_counterexample(tmp_path, args)
    assert "context_sha256" not in ordinary
    args = parser.parse_args(
        ["counterexample", "review", "issue.txt", "shop/price.py", "--import-context"]
    )
    packet = review_counterexample(tmp_path, args)
    assert packet["context_sha256"] == {
        "shop/limits.py": hashlib.sha256(helper.read_bytes()).hexdigest()
    }
    assert "no imports" not in json.dumps(packet)
    assert ordinary["packet_sha256"] != packet["packet_sha256"]
    assert (
        ordinary["sites"] == packet["sites"]
        and ordinary["causal_sites"] == packet["causal_sites"]
    )
    finding = dict(_v4_finding(3), file="shop/price.py")
    finding["counterexample"].update(
        input="full(n=int(5))",
        trace=[
            dict(
                file="shop/limits.py",
                line=1,
                source_line="def limit(): return 5",
                reason="The helper fixes the inclusive limit at five.",
            ),
            dict(
                file="shop/price.py",
                line=3,
                source_line="    return n > limit()",
                reason="At equality the strict comparison returns false.",
            ),
        ],
    )
    args.reviews = ["left", "right"]

    def bind():
        for name in args.reviews:
            (tmp_path / name).write_text(
                json.dumps(
                    dict(
                        reviewer=name,
                        packet_sha256=packet["packet_sha256"],
                        judgment=dict(verdict="BLOCK", findings=[finding]),
                    )
                )
            )

    bind()
    result = review_counterexample(tmp_path, args)
    assert result["exact_matches"] == 1 and result["candidate_locations"] == []
    assert not result["execution_verified"] and not result["blocking_authority"]
    finding.update(file="shop/limits.py", line=1)
    bind()
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)
    finding.update(file="shop/price.py", line=3)
    bind()
    helper.write_text("def limit(): return 4\n")
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)


def test_review_import_context_has_strict_scope_size_and_parse_bounds(
    tmp_path, monkeypatch
):
    from factoryline.counterexample import review_counterexample

    pkg = tmp_path / "src" / "shop"
    pkg.mkdir(parents=True)
    (tmp_path / "issue.txt").write_text("Does price include tax?")
    source = pkg / "price.py"
    source.write_text(
        "from .core import Policy\nfrom .unused import ignored\nfrom foreign.core import external\n"
        "from .test_prices import test_rule\nfrom .oversize import extra\n"
        + "".join(f"from .fee{i} import charge{i}\n" for i in range(8))
        + "class Price(Policy): pass\nexternal(test_rule(extra()))\n"
        + "".join(f"charge{i}()\n" for i in range(8))
    )
    for name in ["core", "unused", "test_prices", *(f"fee{i}" for i in range(8))]:
        (pkg / (name + ".py")).write_text("from .second import hidden\nhidden()\n")
    (pkg / "second.py").write_text("raise AssertionError\n")
    (pkg / "oversize.py").write_bytes(b"x" * 160001)
    args = argparse.Namespace(
        issue="issue.txt",
        files=["src/shop/price.py"],
        import_context=True,
        anchor=[],
        reviews=None,
        second_look=None,
    )
    original, calls = ast.parse, []

    def observe(text, *a, **kw):
        calls.append(text)
        return original(text, *a, **kw)

    monkeypatch.setattr(ast, "parse", observe)
    packet = review_counterexample(tmp_path, args)
    assert len(calls) == 1
    assert list(packet["context_sha256"]) == [
        "src/shop/core.py",
        *(f"src/shop/fee{i}.py" for i in range(4)),
    ]
    (pkg / "core.py").write_bytes(b"x" * 160000)
    assert list(review_counterexample(tmp_path, args)["context_sha256"]) == [
        "src/shop/core.py"
    ]
    source.write_text("from .core import invalid syntax!!")
    assert not review_counterexample(tmp_path, args)["context_sha256"]


def test_review_import_context_rejects_external_symlink(tmp_path):
    from factoryline.counterexample import CounterexampleError, review_counterexample

    pkg = tmp_path / "shop"
    pkg.mkdir()
    (tmp_path / "issue.txt").write_text("Verify price.")
    (pkg / "price.py").write_text("from .limits import limit\nlimit()")
    (tmp_path / "other.py").write_text("raise AssertionError")
    try:
        (pkg / "limits.py").symlink_to(tmp_path / "other.py")
    except OSError:
        pytest.skip("File symlinks unavailable")
    args = argparse.Namespace(
        issue="issue.txt",
        files=["shop/price.py"],
        import_context=True,
        anchor=[],
        reviews=None,
        second_look=None,
    )
    with pytest.raises(CounterexampleError):
        review_counterexample(tmp_path, args)


def test_review_routes_trace_sites_only_as_fresh_candidates(tmp_path):
    from factoryline.counterexample import review_counterexample

    lines = ["x = n + 1", "y = x * 2", "return y"]
    (tmp_path / "price.py").write_text("\n".join(lines))
    (tmp_path / "issue.txt").write_text("Expected a total of 10 for n=5.")
    args = argparse.Namespace(
        issue="issue.txt",
        files=["price.py"],
        anchor=[],
        reviews=None,
        second_look=None,
        single_witness=False,
    )
    packet = review_counterexample(tmp_path, args)

    def write(name, steps, *, stale=False):
        finding = _v4_finding(3)
        trace = [
            dict(
                file="price.py",
                line=n,
                source_line=lines[n - 1],
                reason="The extra unit propagates into the total.",
            )
            for n in steps
        ]
        if stale:
            trace[0]["source_line"] = "stale source"
        finding["counterexample"].update(input="total(n=int(5))", trace=trace)
        (tmp_path / name).write_text(
            json.dumps(
                dict(
                    reviewer=name,
                    packet_sha256=packet["packet_sha256"],
                    judgment=dict(verdict="BLOCK", findings=[finding]),
                )
            )
        )

    write("left", [1, 2, 3])
    write("right", [2, 3])
    args.reviews = ["left", "right"]
    reviewed = review_counterexample(tmp_path, args)
    assert reviewed["matches"] == [dict(file="price.py", line=3, peer_line=3)]
    assert reviewed["fresh_review_recommended"]
    assert not reviewed["second_look_recommended"]
    assert reviewed["candidate_locations"] == [
        dict(file="price.py", line=2),
        dict(file="price.py", line=1),
    ]
    assert "propagates" not in json.dumps(reviewed)
    assert not reviewed["execution_verified"]
    args.reviews = None
    args.anchor = ["price.py:2"]
    anchored = review_counterexample(tmp_path, args)
    assert anchored["packet_sha256"] != packet["packet_sha256"]
    assert anchored["sites"][0] == dict(file="price.py", line=2)
    args.reviews = ["left", "right"]
    args.anchor = []
    write("left", [1, 2, 3], stale=True)
    retry = review_counterexample(tmp_path, args)
    assert retry["exact_matches"] == 0
    assert retry["candidate_locations"] == [
        dict(file="price.py", line=3),
        dict(file="price.py", line=2),
    ]


def test_review_route_reserves_space_for_shared_traces_and_keeps_legacy_ranges():
    from factoryline.counterexample import _trace_steps
    from factoryline.evidence_frontier import candidate_review_routes

    source = "price.py"
    assert _trace_steps("price.py:5\u20136", None) == {(source, 5), (source, 6)}
    primary = [{(source, n) for n in lines} for lines in ((1, 2, 3), (4, 5, 6))]
    finding = dict(counterexample=dict(trace=[dict(file=source, line=9)]))
    valid = [{(source, 1): finding}, {(source, 4): finding}]
    routes, _ = candidate_review_routes("packet", ["a", "b"], primary, set(), valid)
    assert len(routes) == 6
    assert {row["line"] for row in routes} == {1, 2, 3, 4, 5, 9}


def test_review_route_keeps_corroborated_primary_when_trace_slots_are_full():
    from factoryline.evidence_frontier import candidate_review_routes

    path = "billing.py"
    primary = [{(path, n) for n in lines} for lines in ((1, 2, 3), (4, 5, 6))]
    trace = [dict(file=path, line=n) for n in (6, 9, 10)]
    valid = [{(path, n): dict(counterexample=dict(trace=trace))} for n in (1, 4)]
    routes, _ = candidate_review_routes("packet", ["a", "b"], primary, set(), valid)
    assert [row["line"] for row in routes] == [6, 1, 2, 3, 9, 10]
    routes, _ = candidate_review_routes(
        "packet", ["a", "b"], primary, {(path, 6)}, valid
    )
    assert [row["line"] for row in routes] == [1, 2, 3, 4, 9, 10]


def test_functional_v4_never_promotes_a_split_or_legacy_pair():
    from evals.run_detector_outcomes import confirm_paired_verdict

    def vote(*lines):
        return dict(verdict="BLOCK", findings=[_v4_finding(i) for i in lines])

    for verdict in ("WARN", "UNCLEAR", "PASS"):
        other = dict(verdict=verdict, findings=[])
        assert confirm_paired_verdict(vote(1), other)["verdict"] in ("UNCLEAR", "WARN")
        assert confirm_paired_verdict(other, other)["verdict"] == verdict
    assert confirm_paired_verdict(vote(1), vote(5))["verdict"] == "UNCLEAR"
    assert confirm_paired_verdict(vote(1), vote(4))["verdict"] == "BLOCK"
    matched = confirm_paired_verdict(vote(1, 2), vote(2))["confirmed_findings"]
    assert len(matched) == 1 and matched[0]["line"] == matched[0]["peer_line"] == 2
    assert (
        confirm_paired_verdict(vote(1), dict(verdict="PRESENT", locations=[]))[
            "verdict"
        ]
        == "UNCLEAR"
    )


def test_functional_v4_scorer_rejects_changed_source_and_reused_reviews(tmp_path):
    from evals import run_detector_outcomes as v4

    token = "a" * 24
    directory = tmp_path / token
    directory.mkdir()
    (directory / "issue.txt").write_bytes(b"wrong limit")
    (directory / "price.py.txt").write_bytes(b"return n > 5\n")
    key = dict(
        packet=token,
        lines={"price.py": 1},
        issue_sha256=v4.sha(b"wrong limit"),
        source_sha256=v4.sha(
            v4.lab.canonical_bytes({"price.py": v4.sha(b"return n > 5\n")})
        ),
    )
    with pytest.raises(ValueError, match="rubric"):
        v4._verified_sources(tmp_path, key)
    (directory / "rubric.txt").write_bytes(b"edited")
    with pytest.raises(ValueError, match="rubric"):
        v4._verified_sources(tmp_path, key)
    (directory / "rubric.txt").write_bytes(v4.V4_RUBRIC.encode())
    src = v4._verified_sources(tmp_path, key)
    vote = dict(
        packet=token,
        source_sha256=key["source_sha256"],
        reviewer="one",
        rubric_sha256=v4.sha(v4.V4_RUBRIC.encode()),
        judgment=dict(verdict="BLOCK", findings=[_v4_finding()]),
    )
    assert v4._v4_result(vote, dict(vote, reviewer="two"), src) == (
        "BLOCK",
        {("price.py", 1)},
        False,
    )
    assert v4._v4_result(vote, None, src)[0] == "MISSING"
    for findings in (
        [],
        [dict(_v4_finding(), counterexample=None)],
        [_v4_finding(), dict(_v4_finding(2), counterexample={"input": "x"})],
    ):
        bad = dict(
            vote, reviewer="two", judgment=dict(verdict="BLOCK", findings=findings)
        )
        assert v4._v4_result(vote, bad, src)[0] == "ERROR"
    unsupported = _v4_finding()
    unsupported["counterexample"]["input"] = "some invalid path"
    other = dict(
        vote, reviewer="two", judgment=dict(verdict="BLOCK", findings=[unsupported])
    )
    assert v4._v4_result(vote, other, src)[0] == "UNCLEAR"
    assert (
        v4._v4_result(vote, dict(vote, reviewer="two", judgment={}), src)[0] == "ERROR"
    )
    with pytest.raises(ValueError, match="Repeated reviewer"):
        v4._v4_result(vote, dict(vote, reviewer=" ONE "), src)
    path = tmp_path / "reviews.jsonl"
    path.write_text(json.dumps(vote))
    with pytest.raises(ValueError, match="Unbound context"):
        v4._v4_reviews(path, {token: key}, {token: "a" * 64})
    path.write_text(json.dumps(dict(vote, map_sha256="a" * 64)))
    with pytest.raises(ValueError, match="Unbound context"):
        v4._v4_reviews(path, {token: key})
    for rows, message in (
        ([vote, vote], "Duplicate"),
        ([dict(vote, rubric_sha256="0" * 64)], "Unbound"),
        ([dict(vote, source_sha256="0" * 64)], "Unbound"),
        ([dict(vote, packet="b" * 24)], "Unknown"),
    ):
        path.write_text("".join(json.dumps(v) + "\n" for v in rows))
        with pytest.raises(ValueError, match=message):
            v4._v4_reviews(path, {token: key})
    (directory / "price.py.txt").write_bytes(b"return n >= 5\n")
    with pytest.raises(ValueError, match="Changed source"):
        v4._verified_sources(tmp_path, key)
    with pytest.raises(ValueError, match="Invalid packet"):
        v4._verified_sources(tmp_path, dict(key, packet="../other"))


def test_functional_v4_full_panel_keeps_unclear_and_withholds_incomplete_rates():
    from evals.run_detector_outcomes import _aggregate_v4

    rows = [
        dict(
            kind="original" if i < 100 else "gold_repair",
            verdict="BLOCK" if i < 83 or i == 100 else "UNCLEAR",
            exact_hit=i < 80,
            disagreement=False,
        )
        for i in range(140)
    ]
    metrics = _aggregate_v4(rows)
    assert metrics["control_positive_rate"] == 0.025
    assert metrics["exact_line_rate"] == 0.8
    assert metrics["unclear"] == {"original": 17, "gold_repair": 39}
    assert metrics["confirmed_recall"] is metrics["false_positive_rate"] is None
    rows[-1]["verdict"] = "MISSING"
    rows[-2]["verdict"] = "ERROR"
    partial = _aggregate_v4(rows)
    assert partial["missing"] == partial["errors"] == 1
    assert partial["control_positive_rate"] is partial["exact_line_rate"] is None
    with pytest.raises(ValueError, match="Full SWE panel"):
        _aggregate_v4(rows[:-1])


def test_replay_v4_refuses_legacy_and_duplicate_reviews_and_keeps_missing(
    tmp_path, monkeypatch
):
    from evals import run_detector_outcomes as v4

    frozen = v4.lab.SWE_PATH.parents[1] / "results/v1.0.0"
    key = frozen / "witness-join.jsonl"
    cases = v4.manifest(v4.lab.SWE_PATH)
    args = argparse.Namespace(
        key=key,
        key_sha256=v4.sha(key.read_bytes()),
        packets=tmp_path,
        reviews=[frozen / "witness-A.jsonl", frozen / "witness-B.jsonl"],
        out=tmp_path / "receipt.json",
    )
    with pytest.raises(ValueError, match="Unbound"):
        v4.replay_v4(args, cases)
    item = json.loads(key.read_bytes().splitlines()[0])
    row = dict(
        packet=item["packet"],
        source_sha256=item["source_sha256"],
        reviewer="a",
        rubric_sha256=v4.sha(v4.V4_RUBRIC.encode()),
        judgment=dict(verdict="PASS", findings=[]),
    )
    args.reviews = [tmp_path / "A", tmp_path / "B"]
    for reviewer, path in zip(("a", "b"), args.reviews, strict=True):
        path.write_text(json.dumps(dict(row, reviewer=reviewer)))
    with pytest.raises(ValueError, match="Duplicate review"):
        v4.replay_v4(args, cases)
    args.reviews[1].write_bytes(b"")
    monkeypatch.setattr(v4, "_verified_sources", lambda *a: {})
    assert v4.replay_v4(args, cases) == 1
    receipt = json.loads(args.out.read_bytes())
    assert receipt["decision"] == "NOT_SCORED" and receipt["metrics"]["missing"] == 140
    assert receipt["metrics"]["control_positive_rate"] is None
    assert receipt.pop("receipt_sha256") == v4.sha(v4.lab.canonical_bytes(receipt))
    with pytest.raises(FileExistsError):
        v4.replay_v4(args, cases)


def test_functional_v4_citation_shorthand_stays_in_one_file():
    from evals.run_detector_outcomes import confirm_paired_verdict

    src = {
        "a/price.py": ["value = 5", "return n > value", "default = False"],
        "cart.py": ["return full(n)"],
    }

    def check(trace, files=src):
        f = _v4_finding(2)
        f["file"] = "a/price.py"
        f["counterexample"]["trace"] = trace
        vote = dict(verdict="BLOCK", findings=[f])
        return confirm_paired_verdict(vote, vote, files)["verdict"]

    assert check("a/price.py:1 sets 5, line 2 returns False") == "BLOCK"
    assert check("a/price.py:1 sets 5, :2 returns False") == "BLOCK"
    assert check("a/price.py:1 sets 5, lines 2-3 omit equality") == "BLOCK"
    assert check("a/price.py:1 sets 5, price.py:2 returns False") == "BLOCK"
    assert (
        check(
            "a/price.py:1 sets 5, price.py:2 returns False",
            {**src, "b/price.py": src["a/price.py"]},
        )
        == "UNCLEAR"
    )
    assert check("a/price.py:1 calls cart.py:1, line 2 returns False") == "UNCLEAR"
    assert check("a/price.py:1 sets 5, lines 2-9999 return False") == "UNCLEAR"
    assert check("a/price.py:1 sets 5, line 2 returns False, line 4 used") == "UNCLEAR"
    assert check("The comparison at line 2 returns False") == "UNCLEAR"


@pytest.mark.parametrize("index", range(4))
def test_functional_v4_keeps_keys_and_evidence_outside_packets(tmp_path, index, capsys):
    from evals.run_detector_outcomes import _run_v4

    paths = [tmp_path / name for name in ("join", "review-A", "review-B", "out")]
    packets = tmp_path / "packets"
    paths[index] = packets / "private"
    args = argparse.Namespace(
        limit=140,
        packets=packets,
        key=paths[0],
        reviews=paths[1:3],
        out=paths[3],
        key_sha256="0" * 64,
        dataset=None,
    )
    with pytest.raises(SystemExit):
        _run_v4(argparse.ArgumentParser(), args, [])
    assert "separate" in capsys.readouterr().err


def test_context_map_limits_hints_to_source_lines_and_does_not_include_review_text():
    from evals.run_detector_outcomes import context_map

    files = {"pkg/store.py": ["keep"] * 200, "misc.py": ["other = 4"]}
    files["pkg/store.py"][33] = "def new_value(x):"
    files["pkg/store.py"][180] = "    return 2"
    issue = "Calling new_value(0) fails"
    unsigned = context_map(files, issue, [])
    assert "34 def new_value" in unsigned
    assert "181     return" not in unsigned
    focused = context_map(
        files, issue, [("pkg/store.py", 181), ("not-here", 1), ("misc.py", 2000)]
    )
    assert "181     return 2" in focused and "not-here" not in focused
    assert len(focused.splitlines()) < 60
    assert "other = 4" not in focused
    assert context_map({}, issue, []).endswith("files)\n\n")


def test_context_map_uses_only_pinned_matching_panel(tmp_path):
    from evals import run_detector_outcomes as runner
    import shutil

    base = runner.lab.SWE_PATH.parents[1] / "results" / "v1.0.0"
    for name in ("witness-A.jsonl", "witness-B.jsonl", "witness-join.jsonl"):
        shutil.copyfile(base / name, tmp_path / name)
    hints = runner._context_anchors(tmp_path)
    assert len(hints) == 140
    assert all(isinstance(pair, tuple) and len(pair) == 2 for pair in hints)
    for name in ("witness-A.jsonl", "witness-join.jsonl"):
        path = tmp_path / name
        path.write_bytes(b"{}\n")
        with pytest.raises(ValueError, match="unrecognized|Unrecognized"):
            runner._context_anchors(tmp_path)
        shutil.copyfile(base / name, path)


def test_second_look_preserves_settled_pairs_and_requires_fresh_exact_agreement():
    from evals import run_detector_outcomes as v4

    def row(name, line):
        items = [_v4_finding(line)] if line else []
        return dict(
            reviewer=name,
            judgment=dict(verdict="BLOCK" if line else "UNCLEAR", findings=items),
        )

    def decide(a, b, c, d):
        return v4._cascade(
            (a, b), ({"t": c}, {"t": d}), "t", {"price.py": ["a", "b", "c"]}
        )

    a, b = row("a", 1), row("b", 1)
    c, d = row("c", 2), row("d", 2)
    assert decide(a, b, None, None) == (("BLOCK", {("price.py", 1)}, False), False)
    assert decide(None, b, c, d)[0][0] == "MISSING"
    split = row("b", None)
    assert decide(a, split, c, d) == (("BLOCK", {("price.py", 2)}, True), True)
    assert decide(a, split, c, row("d", 1))[0][0] == "UNCLEAR"
    assert decide(a, split, c, None)[0][0] == "MISSING"
    assert decide(a, split, c, dict(d, judgment={}))[0][0] == "ERROR"
    assert decide(a, row("b", 3), c, row("d", None))[0][0] == "BLOCK"
    with pytest.raises(ValueError, match="Repeated reviewer"):
        decide(a, split, c, row("A", 2))


def test_concrete_fixture_accepts_six_steps_and_rejects_unused_or_extra_bindings():
    import ast

    from factoryline.evidence_frontier import concrete_fixture

    setup = "a=1; b=2; c=3; d=4; e=5; "
    assert concrete_fixture(ast.parse(setup + "collect(a,b,c,d,e)").body)
    assert not concrete_fixture(ast.parse(setup + "collect(a,b,c,d)").body)
    assert not concrete_fixture(ast.parse(setup + "f=6; collect(a,b,c,d,e,f)").body)


def test_read_review_file_enforces_exact_byte_limit(tmp_path):
    from factoryline.evidence_frontier import read_review_file

    raw = "π=1".encode()
    (tmp_path / "formula.py").write_bytes(raw)
    assert read_review_file(tmp_path, "formula.py", len(raw)) == raw
    with pytest.raises(ValueError, match="oversized"):
        read_review_file(tmp_path, "formula.py", len(raw) - 1)


def test_load_review_sources_rejects_normalized_duplicate_names(tmp_path):
    from factoryline.evidence_frontier import load_review_sources

    (tmp_path / "rule.py").write_bytes(b"rule = 1\r\n")
    files, pins = load_review_sources(tmp_path, ["./rule.py"])
    assert files == {"rule.py": ["rule = 1"]}
    assert pins == {"rule.py": hashlib.sha256(b"rule = 1\r\n").hexdigest()}
    with pytest.raises(ValueError, match="Duplicate"):
        load_review_sources(tmp_path, ["rule.py", "./rule.py"])


def test_load_review_context_prioritizes_base_and_keeps_five_files(tmp_path):
    from factoryline.evidence_frontier import load_review_context

    imports = {f"dep{i}": (i == 0, i) for i in range(7)}
    for name in imports:
        (tmp_path / f"{name}.py").write_text(f"value = {name[-1]}", encoding="utf-8")
    files, pins = load_review_context(tmp_path, {}, imports)
    assert list(files) == [f"dep{i}.py" for i in (0, 6, 5, 4, 3)]
    assert set(pins) == set(files)


def test_rank_source_spans_keeps_equal_evidence_across_files_at_capacity():
    files = {
        "a.py": ["find_status()"] * 48,
        "b.py": ["find_status()"],
        "c.py": ["pass"],
    }
    spans = rank_source_spans(files, "find_status", [])
    assert spans == [("a.py", n) for n in (1, 9, 17, 25, 33)] + [("b.py", 1)]
    anchors = [("a.py", n) for n in range(1, 7)]
    assert rank_source_spans(files, "find_status", anchors) == anchors


def test_rank_source_spans_finds_short_async_callable_named_in_issue():
    files = {
        "other.py": ["def get():", "    return 1"],
        "queue.py": ["async def pop():", "    return None"],
    }
    assert rank_source_spans(files, "pop() returns None", []) == [("queue.py", 1)]
    assert rank_source_spans(files, "pop the last item", []) == []


def test_rank_source_spans_preserves_adjacent_anchors_and_eight_line_boundary():
    files = {"a.py": ["find_status()"] * 12, "b.py": ["find_status()"]}
    anchors = [("a.py", n) for n in (0, 1, 2, 13)]
    assert rank_source_spans(files, "find_status", anchors) == [
        ("a.py", 1),
        ("a.py", 2),
        ("a.py", 10),
        ("b.py", 1),
    ]


def test_advisory_source_locations_ignores_non_block_and_blank_source():
    from factoryline.evidence_frontier import advisory_source_locations

    files = {"a.py": ["pass", " "]}
    vote = {
        "verdict": "WARN",
        "findings": [{"file": "a.py", "line": n} for n in range(4)],
    }
    assert advisory_source_locations(vote, files) == set()
    vote["verdict"] = "BLOCK"
    assert advisory_source_locations(vote, files) == {("a.py", 1)}


def test_add_probe_parser_and_record_probe_retain_independent_pin(
    tmp_path, monkeypatch
):
    import argparse
    from factoryline import cli_coordination, counterexample, repair_sandbox

    parser = argparse.ArgumentParser()
    counterexample.add_probe_parser(parser.add_subparsers())
    args = parser.parse_args(
        [
            "reproduce",
            "plan.json",
            "--plan-sha256",
            "a" * 64,
            "--reported-contract-sha256",
            "b" * 64,
            "--out",
            "probe.json",
        ]
    )
    calls = []

    def reproduce(plan, pin, *, reported_contract_sha256):
        calls.append((plan, pin, reported_contract_sha256))
        return {"decision": "INCOMPLETE"}

    monkeypatch.setattr(repair_sandbox, "reproduce_counterexample", reproduce)
    result = cli_coordination.record_probe(tmp_path, args)
    assert calls == [(tmp_path / "plan.json", "a" * 64, "b" * 64)]
    assert json.loads((tmp_path / "probe.json").read_bytes()) == result
    with pytest.raises(counterexample.CounterexampleError):
        cli_coordination.record_probe(tmp_path, args)
    assert len(calls) == 1


def test_rank_causal_source_sites_inside_named_scope():
    from factoryline.evidence_frontier import rank_causal_source_sites as _causal_sites

    files = {
        "billing.py": [
            "def find_status(count):",
            "    if count >= 0:",
            "        return 'active'",
            "    return 'inactive'",
            "",
            "def unrelated(status):",
            "    return status",
        ],
        "broken.py": ["def find_status(", "return 'active'"],
    }
    issue = "find_status(0) incorrectly returns active instead of inactive."
    sites = _causal_sites(files, issue)
    assert ("billing.py", 2) in sites
    assert ("billing.py", 3) in sites or ("billing.py", 4) in sites
    assert len(sites) <= 6
    assert sites == _causal_sites(dict(reversed(list(files.items()))), issue)
    assert all(name != "broken.py" for name, _ in sites)
    assert ("billing.py", 5) not in sites


def test_reported_traceback_must_resolve_to_one_executable_source():
    from factoryline.counterexample import _causal_sites

    files = {
        "pkg/a/status.py": ["def run():", "    return 1", "    # return 2"],
        "pkg/b/status.py": ["def run():", "    return 1", "    # return 2"],
    }
    assert _causal_sites(files, 'File "/old/pkg/a/status.py", line 2')[0] == (
        "pkg/a/status.py",
        2,
    )
    assert not _causal_sites(files, "status.py:2")
    assert not _causal_sites(files, 'File "/old/pkg/a/status.py", line 3')
    assert not _causal_sites(files, "pkg/a/status.py:" + "9" * 5000)


def test_reported_traceback_exact_relative_path_beats_shorter_suffix():
    from factoryline.counterexample import _causal_sites

    files = {p: ["def run():", "    return 1"] for p in ("status.py", "pkg/status.py")}
    assert _causal_sites(files, "pkg/status.py:2") == [("pkg/status.py", 2)]
    assert not _causal_sites(files, 'File "/old/pkg/status.py", line 2')


def test_counterexample_review_uses_exact_current_source_without_disclosing_code(
    tmp_path, capsys
):
    from factoryline.cli_review_surfaces import add_parser, run

    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers(dest="cmd"))
    (tmp_path / "issue.txt").write_text(
        "full_limit(5) should return True", encoding="utf-8"
    )
    source = tmp_path / "price.py"
    source.write_text(
        "def full_limit(n):\n    return n > 5  # private detail\n", encoding="utf-8"
    )
    command = [
        "counterexample",
        "review",
        "issue.txt",
        "price.py",
        "--root",
        str(tmp_path),
        "--json",
    ]

    def invoke(*extra):
        args = parser.parse_args(command + list(extra))
        code = run(args)
        raw = capsys.readouterr()
        assert "private detail" not in raw.out + raw.err
        return code, json.loads(raw.out or raw.err)

    code, packet = invoke()
    assert (
        code == 0
        and packet["state"] == "AWAITING_REVIEWS"
        and not packet["execution_verified"]
    )
    assert packet["sites"] == [dict(file="price.py", line=1)]
    assert {"file": "price.py", "line": 2} in packet["causal_sites"]
    assert "*.py.txt" not in packet["rubric"] and "packet_sha256" in packet["rubric"]
    assert len(packet["review_engine_sha256"]) == 64
    command[2] = str(tmp_path / "issue.txt")
    assert invoke()[0] == 2
    command[2] = "issue.txt"

    def write(user, verdict):
        obj = dict(
            reviewer=user,
            packet_sha256=packet["packet_sha256"],
            judgment=dict(
                verdict=verdict, findings=[_v4_finding(2)] if verdict == "BLOCK" else []
            ),
        )
        (tmp_path / user).write_text(json.dumps(obj))

    write("first", "BLOCK")
    write("second", "BLOCK")
    unexpected = json.loads((tmp_path / "second").read_text())
    unexpected["approved"] = True
    (tmp_path / "unexpected").write_text(json.dumps(unexpected))
    assert invoke("--reviews", "first", "unexpected")[0] == 2
    assert invoke("--reviews", "first", "first")[0] != 0
    code, pair = invoke("--reviews", "first", "second")
    assert pair["review_status"] == ["BLOCK", "BLOCK"]
    assert code == 1 and pair["verdict"] == "BLOCK" and not pair["blocking_authority"]
    assert (
        pair["exact_matches"] == 1
        and "counterexample" not in pair.get("matches", [{}])[0]
    )
    assert pair["candidate_locations"] == []
    write("second", "UNCLEAR")
    _, unconfirmed = invoke("--reviews", "first", "second")
    assert unconfirmed["verdict"] == "UNCLEAR"
    assert unconfirmed["candidate_locations"] == [dict(file="price.py", line=2)]
    from factoryline import canonical_json_compat_bytes

    assert (
        unconfirmed["candidate_locations_sha256"]
        == hashlib.sha256(
            canonical_json_compat_bytes(
                [
                    packet["packet_sha256"],
                    unconfirmed["review_sha256"],
                    unconfirmed["candidate_locations"],
                ]
            )
        ).hexdigest()
    )
    assert unconfirmed["packet_sha256"] == packet["packet_sha256"]
    assert unconfirmed["review_sha256"] == [
        hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        for name in ("first", "second")
    ]
    _, fresh = invoke("--anchor", "price.py:2")
    assert fresh["packet_sha256"] != packet["packet_sha256"]
    assert invoke("--anchor", "price.py:2", "--reviews", "first", "second")[0] == 2
    unsupported = json.loads((tmp_path / "first").read_text())
    unsupported["judgment"]["findings"][0]["counterexample"]["trace"] = (
        "other.py:1 compares and returns False"
    )
    (tmp_path / "first").write_text(json.dumps(unsupported))
    assert (
        invoke("--reviews", "first", "second")[1]["candidate_locations"]
        == unconfirmed["candidate_locations"]
    )
    unsupported["judgment"]["findings"][0]["line"] = 999
    (tmp_path / "first").write_text(json.dumps(unsupported))
    assert invoke("--reviews", "first", "second")[1]["candidate_locations"] == []
    write("first", "BLOCK")
    opts = ("--reviews", "first", "second", "--second-look", "third", "fourth")
    write("third", "BLOCK")
    write("fourth", "UNCLEAR")
    assert invoke(*opts)[1]["verdict"] == "UNCLEAR"
    write("fourth", "BLOCK")
    code, extra = invoke(*opts)
    assert code == 1 and extra["verdict"] == "BLOCK"
    assert len(extra["review_sha256"]) == 4 and extra["evidence_pair"] == 2
    assert extra["candidate_locations"] == []
    assert invoke(*opts[:-1], "first")[0] == 2
    assert invoke("--second-look", "third", "fourth")[0] == 2
    write("second", "PASS")
    assert invoke("--reviews", "first", "second")[1]["verdict"] == "WARN"
    write("first", "PASS")
    write("second", "PASS")
    assert invoke("--reviews", "first", "second")[1]["verdict"] == "PASS"
    assert invoke(*opts)[0] == 2
    source.write_text("def full_limit(n):\n    return n >= 5\n")
    assert invoke("--reviews", "first", "second")[0] != 0
    assert invoke("--anchor", "price.py:999")[0] != 0
    assert invoke("--anchor", "other.py:1")[0] != 0
    command[3] = "../outside.py"
    assert invoke()[0] == 2
    command[3] = "price.py"
    assert invoke("--anchor", "price.py:2")[1]["sites"][0]["line"] == 2


def test_swe_frozen(tmp_path):
    from evals.build_dataset import SWE_PATH, swe_receipt

    path = tmp_path / "results.jsonl"
    rows = [json.loads(line) for line in SWE_PATH.read_text().splitlines()]
    pending = swe_receipt(None)
    assert pending["decision"] == "NOT_SCORED" and pending["missing"] == 140
    assert len({r["base_commit"] for r in rows[:100]}) == 100
    assert all(r["repair_of"] == p["case_id"] for p, r in zip(rows, rows[100:]))
    outcomes = [
        dict(
            case_id=r["case_id"],
            manifest_sha256=pending["manifest_sha256"],
            detector_sha256="a" * 64,
            independent=True,
            confirmed=i < 81 or i == 100,
            evidence_sha256=hashlib.sha256(str(i).encode()).hexdigest(),
        )
        for i, r in enumerate(rows)
    ]

    def score(items):
        path.write_text("".join(json.dumps(item) + "\n" for item in items))
        return swe_receipt(path, hashlib.sha256(path.read_bytes()).hexdigest())[
            "decision"
        ]

    assert score(outcomes) == "UNVERIFIED"
    with pytest.raises(ValueError, match="pin"):
        swe_receipt(path)
    assert (
        score([*outcomes[:80], dict(outcomes[80], confirmed=False), *outcomes[81:]])
        == "FAIL"
    )
    for bad in (outcomes[:-1], outcomes + outcomes[:1]):
        with pytest.raises(ValueError):
            score(bad)
    for field, value in dict(
        confirmed=1,
        independent=False,
        patch="leak",
        manifest_sha256="b" * 64,
        evidence_sha256=outcomes[1]["evidence_sha256"],
    ).items():
        with pytest.raises(ValueError):
            score([dict(outcomes[0], **{field: value}), *outcomes[1:]])
    outcomes[101]["confirmed"] = True
    assert score(outcomes) == "FAIL"


def test_review_counterexample_rejects_duplicate_source_and_recovers(tmp_path):
    from factoryline.counterexample import CounterexampleError, review_counterexample

    (tmp_path / "issue.txt").write_text(
        "Return true at the threshold", encoding="utf-8"
    )
    source = tmp_path / "price.py"
    source.write_text("def threshold(n):\n    return n > 5\n", encoding="utf-8")
    args = argparse.Namespace(
        issue="issue.txt",
        files=["price.py", "price.py"],
        anchor=["price.py:2"],
        reviews=[],
        second_look=[],
    )
    with pytest.raises(CounterexampleError) as caught:
        review_counterexample(tmp_path, args)
    assert caught.value.code == "REVIEW_INPUT_INVALID"

    args.files.pop()
    packet = review_counterexample(tmp_path, args)
    assert packet["state"] == "AWAITING_REVIEWS"
    assert packet["sites"][0] == {"file": "price.py", "line": 2}
    assert packet["execution_verified"] is False
    assert packet["blocking_authority"] is False
    assert (
        review_counterexample(tmp_path, args)["receipt_sha256"]
        == packet["receipt_sha256"]
    )

    source.write_text("def threshold(n):\n    return n >= 5\n", encoding="utf-8")
    assert (
        review_counterexample(tmp_path, args)["packet_sha256"]
        != packet["packet_sha256"]
    )


def test_blind_alignment_recomputes_private_receipt_and_stable_panel(tmp_path):
    from evals.build_dataset import (
        canonical_bytes,
        preflight_coordinates,
        verify_blind_alignment,
    )

    source = b"before\n"
    digest = hashlib.sha256(source).hexdigest()
    blob = tmp_path / digest
    blob.write_bytes(source)
    manifest = tmp_path / "inputs.jsonl"
    receipt = tmp_path / "targets.json"
    task = dict(
        case_id="opaque-1",
        patch="--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-before\n+after\n",
        sources={"a.py": digest},
    )

    def prepare(raw):
        manifest.write_bytes(raw)
        report = preflight_coordinates(manifest, hashlib.sha256(raw).hexdigest())
        receipt.write_bytes(canonical_bytes(report) + b"\n")
        return hashlib.sha256(receipt.read_bytes()).hexdigest()

    pin = prepare(json.dumps(task).encode() + b"\n")
    panel = verify_blind_alignment(receipt, pin)
    assert panel[1] == {digest}
    unused = hashlib.sha256(b"unused\n").hexdigest()
    (tmp_path / unused).write_bytes(b"unused\n")
    for change in (
        dict(patch="index 1234\n" + task["patch"]),
        dict(patch=task["patch"].replace("+1 @@", "+1 @@ def f")),
        dict(patch=task["patch"].replace("+after", "+other")),
        dict(sources=task["sources"] | {"unused.py": unused}),
    ):
        edited = prepare(json.dumps(task | change).encode() + b"\n")
        assert edited != pin and verify_blind_alignment(receipt, edited) == panel
        both = [task, task | change | dict(case_id="again")]
        repeated = prepare(b"".join(json.dumps(t).encode() + b"\n" for t in both))
        with pytest.raises(ValueError, match="Duplicate"):
            verify_blind_alignment(receipt, repeated)
    task["case_id"] = "fresh-opaque-id"
    new_pin = prepare(json.dumps(task, separators=(",", ":")).encode() + b"\n")
    assert pin != new_pin
    assert verify_blind_alignment(receipt, new_pin) == panel
    with pytest.raises(ValueError):
        verify_blind_alignment(receipt, pin)

    report = json.loads(receipt.read_bytes())
    report["targets"] = {}
    receipt.write_bytes(canonical_bytes(report) + b"\n")
    with pytest.raises(ValueError):
        verify_blind_alignment(
            receipt, hashlib.sha256(receipt.read_bytes()).hexdigest()
        )

    new_pin = prepare(json.dumps(task).encode() + b"\n")
    blob.write_bytes(b"altered\n")
    with pytest.raises(ValueError):
        verify_blind_alignment(receipt, new_pin)


def _conditional_fixture(tmp_path, monkeypatch, *, lost=False, split=False):
    from evals import run_detector_outcomes as gate, score_benchmark as score

    simulate, _, keep, other, *_ = _synthetic_qualification(tmp_path, monkeypatch)
    monkeypatch.setattr(gate, "run_qualified_blind", lambda *a, **k: None)
    simulate(keep[int(lost) :] + other[:5], 0, split=split)
    rows = {
        arm: {r["packet"]: r for r in score.read_rows(tmp_path / arm)[0]}
        for arm in "AB"
    }
    calls = []
    journal = tmp_path / "events.jsonl"
    join = tmp_path / "join.jsonl"
    args = (join, gate.sha(join.read_bytes()), tmp_path / "local_fixture.py", journal)

    def reviewer(phase, arm, token, prompt):
        calls.append((phase, arm, token))
        ident = str(len(calls))
        response = gate._response(rows[arm][token])
        if phase == "witness":
            response["reason"] = (
                "Independent behavioral analysis "
                if arm == "A"
                else "Contract evidence "
            ) + token
        if phase == "followup":
            response["reason"] = (
                "Input inspection " if arm == "A" else "Branch traced "
            ) + token
        return dict(
            packet=token,
            request_id=ident,
            session_id="s" + ident,
            model="fixture-" + arm,
            prompt_sha256=gate.sha(prompt),
            response=response,
        )

    return gate, args, calls, reviewer


def test_conditional_collection_and_scoring_share_fresh_route(tmp_path, monkeypatch):
    gate, args, calls, reviewer = _conditional_fixture(tmp_path, monkeypatch)
    digest = gate.collect_conditional(*args, reviewer, cap=840)
    assert len(calls) == len(set(calls)) == 562
    assert calls[-1][0] == calls[-2][0] == "followup"
    assert calls[-1][2] == calls[-2][2]
    report = gate.conditional_qualification(*args, digest)
    assert report["recorded_reviews"] == len(calls)
    assert report["comparison"]["retained"] == 83
    assert report["metrics"]["exact_line_hits"] == 88
    assert report["metrics"]["unclear"] == {"original": 1, "gold_repair": 0}
    assert report["eligible_for_registration"] and not report["eligible_for_dispatch"]
    assert not report["independent"] and report["provider_calls"] == 0
    assert report["metrics"]["confirmed_recall"] is None
    with pytest.raises(ValueError, match="commitment"):
        gate.conditional_qualification(*args, "0" * 64)
    journal = args[-1]
    original = journal.read_bytes()
    for corrupt in (
        original + original.splitlines(keepends=True)[-1],
        b"".join(original.splitlines(keepends=True)[:-2]),
    ):
        journal.write_bytes(corrupt)
        with pytest.raises(ValueError):
            gate.conditional_qualification(*args, gate.sha(corrupt))


@pytest.mark.parametrize("lost,split", [(True, False), (False, True)])
def test_conditional_does_not_borrow_old_hits_or_hide_flags(
    tmp_path, monkeypatch, lost, split
):
    gate, args, _, reviewer = _conditional_fixture(
        tmp_path, monkeypatch, lost=lost, split=split
    )
    digest = gate.collect_conditional(*args, reviewer, cap=840)
    report = gate.conditional_qualification(*args, digest)
    assert report["comparison"]["lost"] == int(lost)
    assert report["any_control_flags"] == (40 if split else 0)
    assert not report["eligible_for_registration"]


def test_conditional_refuses_short_budget_and_preserves_interrupted_attempt(
    tmp_path, monkeypatch
):
    gate, args, calls, reviewer = _conditional_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="840"):
        gate.collect_conditional(*args, reviewer, cap=839)
    assert not calls and not args[-1].exists()

    def reused_session(*params):
        return reviewer(*params) | {"session_id": "reused"}

    with pytest.raises(ValueError, match="session"):
        gate.collect_conditional(*args, reused_session, cap=840)
    assert len(calls) == 2
    before = args[-1].read_bytes()
    with pytest.raises(FileExistsError):
        gate.collect_conditional(*args, reviewer, cap=840)
    assert args[-1].read_bytes() == before and len(calls) == 2
    with pytest.raises(ValueError):
        gate.conditional_qualification(*args, gate.sha(before))


def test_conditional_retains_corroborated_followup_and_pins_profile(
    tmp_path, monkeypatch
):
    gate, args, calls, reviewer = _conditional_fixture(tmp_path, monkeypatch)
    shared = {}

    def captured(phase, arm, token, prompt):
        record = reviewer(phase, arm, token, prompt)
        if arm == "B" and record["response"]["verdict"] == "PRESENT":
            shared[token] = record["response"]
        if phase == "followup":
            record["response"] = dict(
                shared[token], reason=record["response"]["reason"]
            )
        return record

    receipt = tmp_path / "score.json"
    digest = gate.collect_conditional(*args, captured, cap=840)
    command = [
        "score",
        "--lane",
        "qualify-conditional",
        "--key",
        str(args[0]),
        "--key-sha256",
        args[1],
        "--adapter",
        str(args[2]),
        "--journal",
        str(args[3]),
        "--capture-sha256",
        digest,
        "--out",
        str(receipt),
    ]
    monkeypatch.setattr(sys, "argv", command)
    assert gate.main() == 0
    result = json.loads(receipt.read_bytes())
    assert result["metrics"]["exact_line_hits"] == 89
    assert result["routed_packets"] == 1 and len(calls) == 562
    monkeypatch.setattr(sys, "argv", command + ["--launch-sha256", "0" * 64])
    with pytest.raises(SystemExit):
        gate.main()
    args[2].write_text("changed operator")
    with pytest.raises(ValueError, match="Changed conditional inputs"):
        gate.conditional_qualification(*args, digest)


@pytest.mark.parametrize("field", ["request_id", "model", "prompt_sha256", "packet"])
def test_conditional_stops_on_unbound_response(tmp_path, monkeypatch, field):
    gate, args, calls, reviewer = _conditional_fixture(tmp_path, monkeypatch)

    def changed(*params):
        record = reviewer(*params)
        if len(calls) == 3:
            record[field] = "1 " if field == "request_id" else "wrong"
        return record

    with pytest.raises(ValueError):
        gate.collect_conditional(*args, changed, cap=840)
    assert len(calls) == 3


def test_first_proof_loaded_module_fast_path_still_checks_realpath(tmp_path):
    from types import SimpleNamespace
    from factoryline.adoption import FIRST_PROOF_RUNNER

    runner = ast.parse(FIRST_PROOF_RUNNER)
    scan = next(
        n for n in runner.body if isinstance(n, ast.FunctionDef) and n.name == "_scan"
    )
    target = str(tmp_path / "app.py")
    alias = str(tmp_path / "alias.py")
    paths = []

    def resolve(path):
        paths.append(path)
        return target if path == alias else path

    modules = {
        i: SimpleNamespace(__file__=str(tmp_path / f"dep{i}.py")) for i in range(100)
    }
    modules["app"] = SimpleNamespace(__file__=target)
    loaded = dict(loaded=False)
    env = dict(
        target=target,
        sys=SimpleNamespace(modules=modules),
        seen=loaded,
        os=SimpleNamespace(path=SimpleNamespace(realpath=resolve)),
    )
    helper = tmp_path / "first_proof_scan.py"
    helper.write_text(
        ast.get_source_segment(FIRST_PROOF_RUNNER, scan), encoding="utf-8"
    )
    env = runpy.run_path(str(helper), init_globals=env)
    env["_scan"]()
    env["_scan"]()
    assert loaded["loaded"] and paths == [target]
    loaded["loaded"] = False
    modules["app"].__file__ = alias
    env["_scan"]()
    assert loaded["loaded"] and alias in paths
    loaded["loaded"] = False
    modules["app"].__file__ = str(tmp_path / "other" / "app.py")
    env["_scan"]()
    assert not loaded["loaded"]
