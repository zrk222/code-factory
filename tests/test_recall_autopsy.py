"""Regression checks on synthetic, previously exposed diagnostics only."""

from __future__ import annotations

import csv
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
        (dict(leads=[_location(22)]), "verifier_killed"),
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
    killed = run.classify_case("demo", _case(leads=[_location(22)]), 0)
    assert (killed.sub_reason, killed.nearest_delta) == ("same_file", 18)


@pytest.mark.parametrize(
    "missing", ["case_id", "deleted_lines", "scanned_files", "leads"]
)
def test_no_invented_clean_miss(missing):
    row = _case()
    del row[missing]
    with pytest.raises(ValueError):
        run.classify_case("demo", row, 0)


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
