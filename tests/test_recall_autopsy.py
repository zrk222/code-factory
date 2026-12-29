"""Regression checks on synthetic, previously exposed diagnostics only."""

from __future__ import annotations

import csv
import hashlib
import json
import pytest

from scripts import recall_autopsy as run


def _case(**updates):
    defaults = dict(
        case_id="a",
        deleted_lines={"one/base.py": [4], "two/base.py": [22]},
        scanned_files=["one/base.py", "two/base.py"],
        confirmed_findings=[],
        leads=[],
    )
    return {**defaults, **updates}


def _location(line=4, file="one/base.py"):
    return dict(line=line, file=file)


@pytest.mark.parametrize(
    "updates,expected",
    [
        (dict(confirmed_findings=[_location()], timed_out=True), "hit"),
        (dict(timed_out=True, confirmed_findings=[_location(5)]), "file_skipped"),
        (dict(file_status={"two/base.py": "unsupported_language"}), "file_skipped"),
        (dict(scanned_files=["one/base.py"], leads=[_location()]), "file_skipped"),
        (dict(confirmed_findings=[_location(5)], leads=[_location()]), "line_offset"),
        (dict(dropped_leads=[_location()]), "verifier_killed"),
        (dict(leads=[dict(_location(22), status="rejected")]), "verifier_killed"),
        (dict(leads=[dict(_location(), verdict="abstained")]), "verifier_killed"),
        (dict(leads=[_location()], dropped_leads=[_location()]), "verifier_killed"),
        (dict(confirmed_findings=[_location(4, "base.py")]), "no_lead"),
        (dict(status="no_errors"), "no_lead"),
        ({}, "no_lead"),
    ],
)
def test_miss_precedence(updates, expected):
    outcome = run.classify_case("demo", _case(**updates), 0)
    assert outcome.bucket == expected
    assert outcome.hit == (expected == "hit")


def test_line_distances_are_paired_by_file():
    row = _case(confirmed_findings=[_location(22), _location(20, "two/base.py")])
    result = run.classify_case("demo", row, 0)
    assert (result.bucket, result.nearest_delta) == ("line_offset", -2)
    assert run.classify_case("demo", row, 0, line_tolerance=2).hit
    killed = run.classify_case("demo", _case(dropped_leads=[_location(22)]), 0)
    assert (killed.sub_reason, killed.nearest_delta) == ("same_file", 18)


@pytest.mark.parametrize(
    "missing", ["case_id", "deleted_lines", "scanned_files", "leads"]
)
def test_no_invented_clean_miss(missing):
    row = _case()
    del row[missing]
    with pytest.raises(ValueError):
        run.classify_case("demo", row, 0)


@pytest.mark.parametrize("status", ["", "pending", "accepted", "unknown"])
def test_unadjudicated_lead_needs_verifier_evidence(status):
    row = _case(leads=[dict(_location(), status=status)], dropped_leads=[_location(5)])
    with pytest.raises(ValueError, match="Insufficient evidence"):
        run.classify_case("demo", row, 0)


def test_null_leads_are_not_an_empty_inventory():
    with pytest.raises(ValueError, match="explicit lead list"):
        run.classify_case("demo", _case(leads=None), 0)


@pytest.mark.parametrize(
    "start", ["start_line", "line_start", "start", "line", "lineno", "line_number"]
)
@pytest.mark.parametrize("end", ["end_line", "line_end", "end"])
def test_range_aliases_preserve_both_endpoints(start, end):
    span = {"file": "one/base.py", start: 2, end: 4}
    result = run.classify_case("demo", _case(confirmed_findings=[span]), 0)
    assert result.hit and result.confirmed_lines_in_file == (2, 3, 4)
    target = _case(
        deleted_lines=None, ground_truth=[span], confirmed_findings=[_location()]
    )
    assert run.classify_case("demo", target, 0).hit


def test_ground_truth_requires_one_cohort(tmp_path, capsys):
    src = tmp_path / "cases.json"
    src.write_text(json.dumps([_case()]))
    with pytest.raises(SystemExit):
        run.main(
            ["--cohort", f"a={src}", "--cohort", f"b={src}", "--ground-truth", str(src)]
        )
    assert "requires exactly one cohort" in capsys.readouterr().err


@pytest.mark.parametrize("bad", [{"line": 22}, {"file": 7, "line": 22}, "bad"])
def test_no_partial_ground_truth(bad):
    case = _case(deleted_lines=None, ground_truth=[_location(), bad])
    with pytest.raises(ValueError, match="target"):
        run.classify_case("demo", case, 0)


@pytest.mark.parametrize("alias", [True, False])
def test_output_cannot_overwrite_ground_truth_child(tmp_path, alias):
    src, truth = tmp_path / "cases.json", tmp_path / "truth"
    truth.mkdir()
    child = truth / "targets.json"
    original = json.dumps([_case()])
    src.write_text(original)
    child.write_text(original)
    out = child
    if alias:
        out = tmp_path / "alias.json"
        out.hardlink_to(child)
    with pytest.raises(SystemExit):
        run.main(
            ["--cohort", str(src), "--ground-truth", str(truth), "--json-out", str(out)]
        )
    assert child.read_text() == original


def test_hashes_bind_parsed_bytes_and_every_directory_member(tmp_path, monkeypatch):
    src, truth, out = tmp_path / "cases.json", tmp_path / "truth", tmp_path / "out.json"
    truth.mkdir()
    rows = [_case(case_id=key) for key in ("a", "b")]
    original = json.dumps(rows).encode()
    src.write_bytes(original)
    hashes = {}
    for key, row in zip(("a.json", "b.json"), rows, strict=True):
        data = json.dumps(row).encode()
        (truth / key).write_bytes(data)
        hashes[key] = hashlib.sha256(data).hexdigest()
    analyse = run._analyse

    def replace_after_read(*args):
        src.write_bytes(b"[]")
        return analyse(*args)

    monkeypatch.setattr(run, "_analyse", replace_after_read)
    run.main(
        ["--cohort", f"a={src}", "--ground-truth", str(truth), "--json-out", str(out)]
    )
    report = json.loads(out.read_text())
    assert report["input_sha256"]["a"] == hashlib.sha256(original).hexdigest()
    assert report["ground_truth_sha256"] == hashes


@pytest.mark.parametrize("wrapper", [True, False])
def test_mixed_aggregate_and_cases_rejected(tmp_path, capsys, wrapper):
    src = tmp_path / "mixed.json"
    aggregate = dict(_case(case_id="b"), primary={"M1_v4": {}})
    rows = dict(aggregate, cases=[_case()]) if wrapper else [aggregate, _case()]
    src.write_text(json.dumps(rows))
    with pytest.raises(SystemExit):
        run.main(["--cohort", str(src)])
    assert "Cannot mix aggregate" in capsys.readouterr().err


def test_samples_are_limited_per_cohort_and_keep_file_coordinates():
    cases = [
        run.classify_case(
            name, _case(case_id=key, dropped_leads=[_location(23, "two/base.py")]), 0
        )
        for name in ("first", "second")
        for key in ("a", "b")
    ]
    summaries = [
        run.summarize_cohort(name, [case for case in cases if case.cohort == name], 0.8)
        for name in ("first", "second")
    ]
    report = run.render_report(summaries, cases, 1)
    assert report.count("[verifier_killed] (2 total)") == 2
    for name in ("first", "second"):
        assert f"{name}:a" in report and f"{name}:b" not in report
    assert "one/base.py:4" in report and "two/base.py:22" in report
    assert "two/base.py:23" in report and "one/base.py:23" not in report


def test_controls_and_aggregate_are_never_pooled(tmp_path):
    rows = [_case(case_id=str(i), confirmed_findings=[_location()]) for i in range(4)]
    rows.extend([_case(repo="=expr"), dict(case_id="negative", kind="gold_repair")])
    q = dict(
        primary=dict(M1_v4=dict(hits=1, of=3)),
        funnel=dict(v4=dict(lead_cases=2, confirmed_cases=1, lost=dict(rejected=1))),
        cases_without_evaluation_row=0,
        M1_del=dict(v4=dict(hits=0)),
        artifacts_sha256={},
    )
    one, two = tmp_path / "a.jsonl", tmp_path / "q.json"
    one.write_text("".join(json.dumps(r) + "\n" for r in rows))
    two.write_text(json.dumps(q))
    out, sheet = tmp_path / "out.json", tmp_path / "triage.csv"
    assert (
        run.main(
            [
                "--cohort",
                f"a={one}",
                "--cohort",
                f"q={two}",
                "--json-out",
                str(out),
                "--csv-out",
                str(sheet),
            ]
        )
        == 0
    )
    data = json.loads(out.read_text())
    (summary,) = data["summaries"]
    assert (summary["hits"], summary["total"], summary["cases_needed_for_target"]) == (
        4,
        5,
        1,
    )
    assert data["aggregates"][0]["case_buckets"] is None
    with sheet.open(newline="", encoding="utf-8") as fh:
        items = list(csv.DictReader(fh))
    assert len(items) == 5 and items[-1]["repo"] == "'=expr"


def test_reject_duplicate_ids_and_unmatched_truth(tmp_path):
    src = tmp_path / "cases.json"
    src.write_text(json.dumps([_case(), _case()]))
    with pytest.raises(SystemExit):
        run.main(["--cohort", str(src)])
    with pytest.raises(ValueError):
        run._analyse("example", [_case()], {"unknown": _case()}, 0)
    with pytest.raises(SystemExit):
        run.main(["--cohort", str(src), "--json-out", str(src)])
    assert len(json.loads(src.read_text())) == 2


@pytest.mark.parametrize(
    "reason",
    [
        "missing_witness",
        "no_witness",
        "no_paired_block",
        "neither_localized",
        "one_side_localized_only",
        "verify_fp",
        "verify_unclear",
        "falsifier_fp",
    ],
)
def test_funnel_export_roundtrip(tmp_path, reason):
    source = tmp_path / "cases.json"
    truth = tmp_path / "truth.json"
    output = tmp_path / "funnel.jsonl"
    dropped = dict(_location(), reason=reason, private="omit")
    source.write_text(
        json.dumps(
            [
                _case(leads=None, dropped_leads=[dropped], private="omit"),
                _case(
                    case_id="b",
                    scanned_files=None,
                    confirmed_findings=None,
                    timed_out=True,
                    leads=[dict(_location(), reason="omit secret", rule="omit secret")],
                ),
                _case(case_id="control", is_control=True),
            ]
        )
    )
    truth.write_text(
        json.dumps(
            [
                dict(
                    case_id="a", deleted_lines={"one/base.py": [4], "two/base.py": [22]}
                ),
                dict(case_id="b", deleted_lines={"two/base.py": [9]}),
            ]
        )
    )
    args = [
        "--cohort",
        f"demo={source}",
        "--ground-truth",
        str(truth),
        "--funnel-jsonl",
        str(output),
    ]
    assert run.main(args) == 0
    original = output.read_bytes()
    first, second = map(json.loads, original.splitlines())
    assert first["ground_truth"] == [
        {"file": "one/base.py", "lines": [4]},
        {"file": "two/base.py", "lines": [22]},
    ]
    assert first["leads"] is None
    assert first["dropped_leads"][0]["reason"] == reason
    assert second["ground_truth"] == [{"file": "two/base.py", "lines": [9]}]
    assert second["leads"][0]["reason"] is None
    assert second["skip_reason"] == "timed_out"
    assert run.classify_case("demo", second, 1).sub_reason == "timed_out"
    assert run.classify_case("demo", first, 0).bucket == "verifier_killed"
    assert second["scanned_files"] is None
    assert second["confirmed_findings"] is None
    assert b"omit" not in original
    assert run.main(["--cohort", f"demo={output}"]) == 0
    with pytest.raises(SystemExit):
        run.main(args)
    assert output.read_bytes() == original


def test_funnel_export_rejects_aggregate_and_aliases(tmp_path):
    source = tmp_path / "cases.json"
    output = tmp_path / "funnel.jsonl"
    source.write_text(json.dumps({"primary": {"M1_v4": {}}}))
    args = ["--cohort", f"demo={source}", "--funnel-jsonl", str(output)]
    with pytest.raises(SystemExit):
        run.main(args)
    assert not output.exists()
    source.write_text(json.dumps([_case(), {"primary": {"M1_v4": {}}}]))
    with pytest.raises(SystemExit):
        run.main(args)
    assert not output.exists()
    source.write_text(json.dumps([_case()]))
    with pytest.raises(SystemExit):
        run.main([*args, "--json-out", str(output)])
    assert not output.exists()


@pytest.mark.parametrize("metadata", [{"timed_out": True}, {"file_status": None}])
def test_funnel_hit_ignores_skip_metadata(tmp_path, metadata):
    source = tmp_path / "cases.json"
    output = tmp_path / "funnel.jsonl"
    source.write_text(json.dumps([_case(confirmed_findings=[_location()], **metadata)]))
    assert run.main(["--cohort", str(source), "--funnel-jsonl", str(output)]) == 0
    record = json.loads(output.read_text())
    assert record["skip_reason"] is None
    assert "timed_out" not in record
    assert run.classify_case("demo", record, 0).bucket == "hit"


@pytest.mark.parametrize(
    "key,status,expected",
    [
        ("abstains", None, "abstained"),
        ("dropped_leads", "abstain", "abstain"),
        ("dropped_leads", "abstained", "abstained"),
        ("rejected_leads", None, "rejected"),
    ],
)
def test_funnel_preserves_verifier_decision(tmp_path, key, status, expected):
    source = tmp_path / "cases.json"
    output = tmp_path / "funnel.jsonl"
    replay = tmp_path / "replay.jsonl"
    row = _case(**{key: [dict(_location(), status=status, reason="verify_unclear")]})
    source.write_text(json.dumps([row]))
    assert run.main(["--cohort", str(source), "--funnel-jsonl", str(output)]) == 0
    record = json.loads(output.read_text())
    assert record["dropped_leads"][0]["status"] == expected
    assert run.classify_case("demo", record, 0).bucket == "verifier_killed"
    assert run.main(["--cohort", str(output), "--funnel-jsonl", str(replay)]) == 0
    assert replay.read_bytes() == output.read_bytes()
