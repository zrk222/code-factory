from pathlib import Path
import json
import os

import pytest

from factoryline.appforge_design import (
    appforge_design_projection,
    compile_appforge_design,
)
from factoryline.revenueforge import RevenueForgeError
import factoryline.revenue_evidence as revenue_evidence


def test_mobile_brief_keeps_design_review_renderer_neutral(tmp_path):
    brief = {
        "app_name": "Wallet",
        "audience": "Commuters",
        "primary_job": "Show ticket",
        "desired_emotion": "confidence",
        "screens": [{"id": "pass", "user_goal": "Open ticket offline"}],
        "mobile_workflow": {"platform": "android", "framework": "kmp"},
    }
    path = tmp_path / "brief.json"
    path.write_text(json.dumps(brief))
    receipt = compile_appforge_design(tmp_path, path, Path("design"))
    contract = json.loads((tmp_path / receipt["artifacts"]["contract"]).read_text())
    assert contract["mobile_workflow"] == brief["mobile_workflow"]
    assert "platform_design" in contract["disciplines"]
    assert receipt["artifacts"]["storyboard"].endswith("mobile-storyboard.json")
    assert "offline" in contract["storyboard"][0]["required_states"]
    assert (
        "accessibility tree" in (tmp_path / receipt["artifacts"]["skill"]).read_text()
    )


def test_compiles_story_led_seven_discipline_workspace(tmp_path: Path) -> None:
    brief = {
        "app_name": "Calm Ledger",
        "audience": "independent professionals",
        "primary_job": "understand recurring income",
        "desired_emotion": "calm control",
        "screens": [
            {
                "id": "home",
                "user_goal": "see current position",
                "primary_action": "review forecast",
            },
            {
                "id": "detail",
                "user_goal": "understand one change",
                "primary_action": "accept plan",
            },
        ],
    }
    source = tmp_path / "brief.json"
    source.write_text(json.dumps(brief), encoding="utf-8")
    result = compile_appforge_design(tmp_path, source, Path(".factory/appforge/design"))
    assert result["marker"] == "APPFORGE_DESIGN_WORKSPACE_WRITTEN"
    contract = json.loads(
        (tmp_path / result["artifacts"]["contract"]).read_text(encoding="utf-8")
    )
    assert len(contract["disciplines"]) == 7
    assert contract["storyboard"][0]["narrative_beat"] == "mission"
    assert contract["palette"]["constraints"]["normal_text_contrast"] == "4.5:1"
    assert all(contract["gates"].values())
    assert contract["authority"]["design_intent_override"] is False
    assert contract["action_summary"].startswith("Turn confirmed user intent")
    skill = (tmp_path / result["artifacts"]["skill"]).read_text(encoding="utf-8")
    assert "## Ten-second value" in skill
    assert "## Recognizable actions" in skill
    assert "## Stop and recovery" in skill
    assert "unknown never becomes pass" in skill
    assert "Before executing any action" in skill
    projection = appforge_design_projection(tmp_path)
    assert projection["marker"] == "APPFORGE_DESIGN_READ_ONLY"
    assert projection["current_count"] == 1
    assert projection["invalid_count"] == 0
    assert projection["latest"]["receipt_sha256"] == result["receipt_sha256"]
    assert projection["init"]["marker"] == "APPFORGE_INIT_READ_ONLY"
    assert all(value is False for value in projection["authority"].values())


def test_design_brief_rejects_unknown_prohibited_pattern(tmp_path: Path) -> None:
    source = tmp_path / "brief.json"
    source.write_text(
        json.dumps(
            {
                "app_name": "A",
                "audience": "B",
                "primary_job": "C",
                "desired_emotion": "D",
                "screens": [{"id": "home", "user_goal": "act"}],
                "prohibited_patterns": ["invented"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RevenueForgeError) as error:
        compile_appforge_design(tmp_path, source, Path("out"))
    assert error.value.code == "APPFORGE_DESIGN_BRIEF_INVALID"


def test_appforge_projection_rejects_a_tampered_receipt(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "appforge" / "design"
    directory.mkdir(parents=True)
    (directory / "appforge-design-receipt.json").write_text(
        json.dumps(
            {"schema": "factory.appforge.design-receipt.v1", "receipt_sha256": "0" * 64}
        ),
        encoding="utf-8",
    )
    projection = appforge_design_projection(tmp_path)
    assert projection["current_count"] == 0
    assert projection["invalid_count"] == 1
    assert projection["latest"] is None


def test_design_status_preserves_depth_limit_and_isolates_bad_receipts(
    tmp_path: Path,
) -> None:
    from factoryline import canonical_sha

    base = tmp_path / ".factory/appforge"
    for number in range(105):
        path = base / f"design-{number:03}" / "appforge-design-receipt.json"
        path.parent.mkdir(parents=True)
        core = {"schema": "factory.appforge.design-receipt.v1", "number": number}
        path.write_text(
            json.dumps({**core, "receipt_sha256": canonical_sha(core)}),
            encoding="utf-8",
        )
        os.utime(
            path,
            ns=(1_700_000_000_000_000_000 + number, 1_700_000_000_000_000_000 + number),
        )
    malformed = base / "design-000" / "appforge-design-receipt.json"
    malformed.write_bytes(
        b"\xff"
    )  # rewritten last, so it is the newest file in the window
    nested = base / "archive" / "nested" / malformed.name
    nested.parent.mkdir(parents=True)
    nested.write_text("null", encoding="utf-8")

    full = appforge_design_projection(tmp_path)
    focus = appforge_design_projection(tmp_path, stage="design")["status"]
    assert full["current_count"] == focus["current_count"] == 99
    assert full["invalid_count"] == focus["invalid_count"] == 1
    assert full["latest"] == focus["latest"]
    assert (
        full["latest"]["number"] == 104
    )  # newest by modification time, not the lexically last name


def test_repeated_compile_skips_replacing_identical_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    brief = {
        "app_name": "Calm Ledger",
        "audience": "independent professionals",
        "primary_job": "understand recurring income",
        "desired_emotion": "calm control",
        "screens": [{"id": "home", "user_goal": "see current position"}],
    }
    source = tmp_path / "brief.json"
    source.write_text(json.dumps(brief), encoding="utf-8")
    result = compile_appforge_design(tmp_path, source, Path(".factory/appforge/design"))
    paths = [tmp_path / relative for relative in result["artifacts"].values()]
    original = {path: path.read_bytes() for path in paths}
    skill_path = tmp_path / result["artifacts"]["skill"]
    original_write_text = Path.write_text

    def reject_replace(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an unchanged AppForge artifact was replaced")

    def reject_skill_rewrite(path: Path, *args: object, **kwargs: object) -> int:
        if path == skill_path:
            pytest.fail("an unchanged AppForge skill was rewritten")
        return original_write_text(path, *args, **kwargs)

    monkeypatch.setattr(revenue_evidence.os, "replace", reject_replace)
    monkeypatch.setattr(Path, "write_text", reject_skill_rewrite)
    repeated = compile_appforge_design(
        tmp_path, source, Path(".factory/appforge/design")
    )

    assert repeated["receipt_sha256"] == result["receipt_sha256"]
    assert {path: path.read_bytes() for path in paths} == original


def _cli(*argv):
    from factoryline.cli import main

    return main(list(argv))


def _af_workspace(
    tmp_path: Path, monkeypatch, *, kit: bool = True, build: str = "42"
) -> Path:
    monkeypatch.chdir(tmp_path)
    out = f".factory/appforge/init-{build}"
    assert (
        _cli(
            "revenue",
            "appforge-init",
            "--root",
            ".",
            "--out-dir",
            out,
            "--app-name",
            "A",
            "--bundle-identifier",
            "com.e.a",
            "--version",
            "1.0",
            "--build-number",
            build,
            "--source-commit",
            "a" * 40,
            "--audience",
            "x",
            "--primary-job",
            "y",
            "--desired-emotion",
            "z",
            "--json",
        )
        == 0
    )
    assert (
        _cli(
            "revenue",
            "appforge-design",
            "--root",
            ".",
            "--brief",
            f"{out}/appforge-design-brief.json",
            "--out-dir",
            ".factory/appforge/design",
            "--json",
        )
        == 0
    )
    if kit:
        assert (
            _cli(
                "revenue",
                "evidence-kit",
                "--root",
                ".",
                "--candidate",
                f"{out}/release-candidate.json",
                "--design-input",
                f"{out}/user-design-input.md",
                "--out-dir",
                f".factory/appforge/evidence-{build}",
                "--json",
            )
            == 0
        )
    return tmp_path


def test_appforge_next_walks_the_chain(tmp_path: Path, monkeypatch, capsys) -> None:
    from factoryline.appforge_design import appforge_next

    assert appforge_next(tmp_path)["stage"] == "init"
    assert appforge_next(tmp_path)["human_required"] is True
    _af_workspace(tmp_path, monkeypatch, kit=False)
    capsys.readouterr()
    step = appforge_next(tmp_path)
    assert step["stage"] == "evidence-kit"
    assert (
        "--candidate" in step["argv"]
        and ".factory/appforge/init-42/release-candidate.json" in step["argv"]
    )
    assert _cli(*step["argv"][1:]) == 0  # the printed command runs as-is
    capsys.readouterr()
    step = appforge_next(tmp_path)
    assert step["stage"] == "native-surface" and step["inputs_missing"] == [
        "--contract",
        "--evidence",
    ]


def test_appforge_next_reports_a_blocked_stage_and_all_done(
    tmp_path: Path, monkeypatch
) -> None:
    import factoryline.appforge_design as design

    statuses = {
        name: {"current_count": 1, "latest": {"ok": True, "marker": "OK"}}
        for name, *_ in design._NEXT_CHAIN
    }
    statuses["quality_audit"] = {
        "current_count": 1,
        "latest": {
            "ok": False,
            "marker": "QUALITY_BLOCKED",
            "findings": [{"detail": "contrast below 4.5"}],
        },
    }
    monkeypatch.setattr(
        design,
        "appforge_design_projection",
        lambda _root, **_k: {**statuses["design"], **statuses},
    )
    monkeypatch.setattr(
        design, "_receipt_only_status", lambda _w, _p, _i=None: statuses["store_media"]
    )
    step = design.appforge_next(tmp_path)
    assert (
        step["stage"] == "quality-audit"
        and step["state"] == "blocked"
        and "contrast below 4.5" in step["why"]
    )
    statuses["quality_audit"] = {"current_count": 1, "latest": None}
    step = design.appforge_next(tmp_path)
    assert step["stage"] == "quality-audit" and step["state"] == "missing"

    statuses["quality_audit"] = {
        "current_count": 1,
        "latest": {"ok": True, "marker": "OK"},
    }
    assert design.appforge_next(tmp_path)["stage"] == "complete"


def test_new_build_number_marks_downstream_receipts_stale(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_design import appforge_next

    _af_workspace(tmp_path, monkeypatch)
    assert appforge_next(tmp_path)["stale_for_candidate"] == []
    _cli(
        "revenue",
        "appforge-init",
        "--root",
        ".",
        "--out-dir",
        ".factory/appforge/init-43",
        "--app-name",
        "A",
        "--bundle-identifier",
        "com.e.a",
        "--version",
        "1.0",
        "--build-number",
        "43",
        "--source-commit",
        "a" * 40,
        "--audience",
        "x",
        "--primary-job",
        "y",
        "--desired-emotion",
        "z",
        "--json",
    )
    capsys.readouterr()
    occupied = tmp_path / ".factory/appforge/evidence"
    occupied.mkdir()
    step = appforge_next(tmp_path)
    assert "evidence-kit" in step["stale_for_candidate"]
    assert step["stage"] == "evidence-kit" and step["state"] == "missing"
    assert ".factory/appforge/init-43/release-candidate.json" in step["argv"]
    assert ".factory/appforge/evidence_001" in step["argv"]
    assert _cli(*step["argv"][1:]) == 0
    capsys.readouterr()
    step = appforge_next(tmp_path)
    assert step["stage"] == "native-surface"
    assert "evidence-kit" not in step["stale_for_candidate"]
    assert ".factory/appforge/evidence_001/release-candidate.json" in step["argv"]


@pytest.mark.parametrize(
    ("stage", "inputs"),
    [
        ("surface_matrix", {"--native-surface": "native_surface"}),
        ("storefront_story", {"--store-media": "store_media"}),
        (
            "fastlane_capture",
            {
                "--surface-matrix": "surface_matrix",
                "--storefront-story": "storefront_story",
            },
        ),
        (
            "submission_assurance",
            {
                "--app-review": "app_review",
                "--store-media": "store_media",
                "--quality-audit": "quality_audit",
            },
        ),
        ("release_rehearsal", {"--submission-assurance": "submission_assurance"}),
    ],
)
def test_appforge_next_uses_selected_receipt_paths(
    tmp_path: Path, monkeypatch, stage, inputs
) -> None:
    import factoryline.appforge_design as design

    statuses = {
        name: {
            "current_count": 1,
            "latest": {
                "ok": True,
                "path": f".factory/appforge/{name.replace('_', '-')}-build-42.json",
            },
        }
        for name, *_ in design._NEXT_CHAIN
    }
    statuses[stage] = {"current_count": 0}
    monkeypatch.setattr(
        design,
        "_receipt_only_status",
        lambda _root, pattern, _inventory: statuses[
            "store_media" if pattern.startswith("store-media") else "evidence_kit"
        ],
    )
    step = design.appforge_next(tmp_path, projection={**statuses["design"], **statuses})
    assert step["stage"] == stage.replace("_", "-")
    for flag, producer in inputs.items():
        assert (
            step["argv"][step["argv"].index(flag) + 1]
            == statuses[producer]["latest"]["path"]
        )


@pytest.mark.parametrize(
    ("stage", "filename"),
    [
        ("oracle_authority", "oracle-authority"),
        ("eas_preflight", "eas-preflight"),
    ],
)
def test_appforge_next_uses_fresh_discoverable_output(
    tmp_path: Path, monkeypatch, stage, filename
) -> None:
    import factoryline.appforge_design as design

    statuses = {
        name: {"current_count": 1, "latest": {"ok": True}}
        for name, *_ in design._NEXT_CHAIN
    }
    statuses[stage] = {"current_count": 0}
    monkeypatch.setattr(
        design, "_receipt_only_status", lambda *_: statuses["evidence_kit"]
    )
    destination = tmp_path / ".factory/appforge" / f"{filename}.json"
    destination.parent.mkdir(parents=True)
    projection = {**statuses["design"], **statuses}
    step = design.appforge_next(tmp_path, projection=projection)
    assert step["stage"] == stage.replace("_", "-")
    assert (
        step["argv"][step["argv"].index("--out") + 1]
        == destination.relative_to(tmp_path).as_posix()
    )
    destination.write_text("previous receipt", encoding="utf-8")
    retry = design.appforge_next(tmp_path, projection=projection)
    assert retry["argv"][retry["argv"].index("--out") + 1] == (
        f".factory/appforge/{filename}_001.json"
    )
    assert destination.read_text(encoding="utf-8") == "previous receipt"


def test_status_after_kit_has_no_stale_lines_and_a_next_line(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _af_workspace(tmp_path, monkeypatch)
    capsys.readouterr()
    assert _cli("revenue", "appforge-status", "--root", ".") == 0
    text = capsys.readouterr().out
    assert "Stale or invalid" not in text and "needs evidence review" not in text
    assert sum(line.startswith("next: ") for line in text.splitlines()) == 1
    assert _cli("revenue", "appforge-status", "--root", ".", "--brief", "--json") == 0
    assert len(capsys.readouterr().out.splitlines()) < 40


def test_appforge_group_matches_revenue_spelling_and_status_writes_nothing(
    tmp_path: Path, monkeypatch, capsys
):
    _af_workspace(tmp_path, monkeypatch)
    capsys.readouterr()
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert _cli("appforge", "status", "--root", ".", "--json") == 0
    short = capsys.readouterr().out
    assert _cli("revenue", "appforge-status", "--root", ".", "--json") == 0
    assert capsys.readouterr().out == short
    assert _cli("appforge", "next", "--root", ".", "--json") == 0
    assert json.loads(capsys.readouterr().out)["marker"] == "APPFORGE_NEXT_READ_ONLY"
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_stage_inputs_default_to_the_producers_outputs() -> None:
    import argparse

    from factoryline.cli_revenue import (
        APPFORGE_SHORT_NAMES,
        _STAGE_INPUT_DEFAULTS,
        add_parser,
    )

    parser = argparse.ArgumentParser(prog="factory")
    add_parser(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(
        [
            "revenue",
            "submission-assurance",
            "--contract",
            "c.json",
            "--saas-proof",
            "s.json",
        ]
    )
    assert (
        args.app_review == ".factory/appforge/app-review.json"
        and args.quality_audit.endswith("quality-audit.json")
    )
    explicit = parser.parse_args(
        [
            "revenue",
            "submission-assurance",
            "--contract",
            "c",
            "--saas-proof",
            "s",
            "--app-review",
            "mine.json",
        ]
    )
    assert explicit.app_review == "mine.json"
    assert (
        parser.parse_args(
            [
                "appforge",
                "kit",
                "--candidate",
                "c",
                "--design-input",
                "d",
                "--out-dir",
                "o",
            ]
        ).revenue_cmd
        == "evidence-kit"
    )
    assert set(APPFORGE_SHORT_NAMES.values()) >= {
        command for command, _ in _STAGE_INPUT_DEFAULTS
    }


def test_status_brief_lines_and_receipt_candidate_filter(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_design import (
        appforge_design_projection,
        appforge_status_brief,
        appforge_status_lines,
    )
    from factoryline.revenue_evidence import is_receipt_candidate

    assert not is_receipt_candidate(Path("x/oracle-authority-template.json"))
    assert not is_receipt_candidate(Path("x/submission-assurance-contract.json"))
    assert not is_receipt_candidate(Path("x/app-review-evidence.json"))
    assert is_receipt_candidate(
        Path("x/mobile-evidence.json")
    ) and is_receipt_candidate(Path("x/app-review.json"))
    _af_workspace(tmp_path, monkeypatch)
    capsys.readouterr()
    brief = appforge_status_brief(tmp_path, appforge_design_projection(tmp_path))
    assert (
        set(brief["stages"]) >= {"init", "design"}
        and brief["next"]["stage"] == "native-surface"
    )
    lines = list(appforge_status_lines(brief))
    assert lines[-1].startswith("next: factory appforge native-surface")


def _sealed_quality_audit(path: Path, *, ok: bool) -> None:
    from factoryline import canonical_sha
    from factoryline.appforge_quality_audit import RECEIPT_SCHEMA

    core = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_QUALITY_AUDIT_READY"
        if ok
        else "APPFORGE_QUALITY_AUDIT_BLOCKED",
        "ok": ok,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({**core, "receipt_sha256": canonical_sha(core)}), encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("first", "second", "newest_ok"),
    [
        ("quality-audit.json", "quality-audit-fixed.json", True),
        ("quality-audit.json", "quality-audit-2.json", False),
    ],
)
def test_latest_quality_audit_is_the_newest_receipt_not_the_last_name(
    tmp_path: Path, first: str, second: str, newest_ok: bool
) -> None:
    """receipts_by_age orders by modification time: a fixed rerun is seen, a newer block masks an older ready."""
    from factoryline.appforge_quality_audit import quality_audit_projection
    from factoryline.revenue_evidence import receipts_by_age

    base = tmp_path / ".factory/appforge"
    _sealed_quality_audit(base / first, ok=not newest_ok)
    _sealed_quality_audit(base / second, ok=newest_ok)
    os.utime(base / first, ns=(1_000_000_000, 1_000_000_000))
    os.utime(base / second, ns=(2_000_000_000, 2_000_000_000))
    assert receipts_by_age([base / second, base / first])[-1] == base / second
    latest = quality_audit_projection(tmp_path)["latest"]
    assert latest["path"].endswith(second) and latest["ok"] is newest_ok


def test_next_names_the_dossier_stage_behind_a_supporting_lane(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_design import _DOSSIER_STAGES, appforge_next

    _af_workspace(tmp_path, monkeypatch)
    step = appforge_next(tmp_path)
    assert step["stage"] == "native-surface" and "native_surface" not in _DOSSIER_STAGES
    assert step["dossier_next"]["stage"] == "app-review"
    capsys.readouterr()
    assert _cli("appforge", "next", "--root", ".") == 0
    out = capsys.readouterr().out
    assert "next for the dossier (the supporting lane above stays open)" in out


def test_producers_print_the_next_step_and_blocked_gates_say_why(capsys) -> None:
    from factoryline.cli_revenue import _print_blocked_reasons, _render_text_command

    _print_blocked_reasons(
        {
            "findings": [
                {"detail": "Bind all evidence to the exact signed candidate."}
            ],
            "path": "r.json",
        }
    )
    shown = capsys.readouterr().out
    assert (
        "Bind all evidence to the exact signed candidate." in shown
        and "r.json" in shown
    )
    _render_text_command(
        "app-review-gate",
        {"marker": "APP_REVIEW_BLOCKED", "ok": False, "findings": [{"message": "m1"}]},
    )
    assert "  - m1" in capsys.readouterr().out


def test_print_appforge_next_follows_an_appforge_producer(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.cli_revenue import _print_appforge_next

    _af_workspace(tmp_path, monkeypatch)
    capsys.readouterr()
    _print_appforge_next("appforge-design", tmp_path)
    assert capsys.readouterr().out.startswith("next: factory appforge ")
    _print_appforge_next("validate", tmp_path)
    assert capsys.readouterr().out == ""


def test_advance_runs_only_what_next_names_and_stops_at_a_persons_step(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.cli_revenue import _advance_stop

    _af_workspace(tmp_path, monkeypatch, kit=False)
    capsys.readouterr()
    assert _cli("appforge", "advance", "--root", ".", "--json") == 0
    result = json.loads(capsys.readouterr().out)
    assert [row["stage"] for row in result["steps"]] == ["evidence-kit"]
    assert result["stopped"].startswith("native-surface needs ")
    assert _advance_stop({"stage": "complete", "argv": None}, False) == "complete"
    assert "--through-evidence-gates" in _advance_stop(
        {
            "stage": "app-review",
            "argv": ["factory"],
            "inputs_missing": [],
            "human_required": True,
        },
        False,
    )
    assert (
        _advance_stop({"stage": "x", "argv": ["factory"], "human_required": True}, True)
        is None
    )
    assert _cli("appforge", "advance", "--root", ".") == 0
    assert (
        "stopped     : native-surface needs" in capsys.readouterr().out
    )  # _print_advance


def test_command_appforge_advance_reports_a_blocked_stage(
    tmp_path: Path, monkeypatch
) -> None:
    import factoryline.cli_revenue as cli_revenue
    from factoryline.appforge_design import appforge_next as real_next

    _af_workspace(tmp_path, monkeypatch, kit=False)
    monkeypatch.setitem(
        cli_revenue._COMMANDS,
        "evidence-kit",
        lambda args, root: {"marker": "X_BLOCKED", "ok": False},
    )
    import argparse

    result = cli_revenue._command_appforge_advance(
        argparse.Namespace(through_evidence_gates=False), tmp_path
    )
    assert result["marker"] == "APPFORGE_ADVANCE_BLOCKED" and result["ok"] is False
    assert real_next(tmp_path)["stage"] == "evidence-kit"


def test_advance_targets_overlap_in_time_and_keep_receipts_separate(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from threading import Barrier

    from factoryline.cli_revenue import _COMMANDS

    first, second = tmp_path / "first", tmp_path / "second"
    for workspace, build in ((first, "42"), (second, "43")):
        workspace.mkdir()
        _af_workspace(workspace, monkeypatch, kit=False, build=build)
    capsys.readouterr()
    barrier = Barrier(2, timeout=10)
    evidence_kit = _COMMANDS["evidence-kit"]

    def synchronized_kit(args, root):
        barrier.wait()
        return evidence_kit(args, root)

    monkeypatch.setitem(_COMMANDS, "evidence-kit", synchronized_kit)
    assert (
        _cli(
            "appforge",
            "advance",
            "--root",
            str(tmp_path),
            "--target",
            "second",
            "--target",
            str(first),
            "--json",
        )
        == 0
    )
    batch = json.loads(capsys.readouterr().out)
    assert batch["schema"] == "factory.appforge.advance-batch.v1"
    assert [row["target"] for row in batch["targets"]] == [str(second), str(first)]
    for row, build in zip(batch["targets"], ("43", "42"), strict=True):
        assert [step["stage"] for step in row["steps"]] == ["evidence-kit"]
        receipt = Path(row["target"]) / row["steps"][0]["path"]
        assert (
            json.loads(receipt.read_text(encoding="utf-8"))["candidate"]["build_number"]
            == build
        )
        assert row["stopped"].startswith("native-surface needs ")


def test_advance_rejects_overlapping_targets_before_writing(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    workspace = tmp_path / "target"
    workspace.mkdir()
    (workspace / "nested").mkdir()
    _af_workspace(workspace, monkeypatch, kit=False)
    capsys.readouterr()
    for target, message in (
        ("target/.", "overlaps another target"),
        ("target/nested", "overlaps another target"),
        ("missing", "is not a directory"),
    ):
        assert (
            _cli(
                "appforge",
                "advance",
                "--root",
                str(tmp_path),
                "--target",
                "target",
                "--target",
                target,
                "--json",
            )
            == 2
        )
        error = json.loads(capsys.readouterr().err)
        assert message in error["message"]
    assert not (workspace / ".factory/appforge/evidence").exists()


def test_advance_reports_target_failure_and_finishes_its_sibling(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.cli_revenue import _COMMANDS

    first, second = tmp_path / "first", tmp_path / "second"
    for workspace in (first, second):
        workspace.mkdir()
        _af_workspace(workspace, monkeypatch, kit=False)
    capsys.readouterr()
    evidence_kit = _COMMANDS["evidence-kit"]

    def failed_kit(args, root):
        if root == first:
            raise OSError("cannot write target receipt")
        return evidence_kit(args, root)

    monkeypatch.setitem(_COMMANDS, "evidence-kit", failed_kit)
    assert (
        _cli(
            "revenue",
            "appforge-advance",
            "--root",
            str(tmp_path),
            "--target",
            "first",
            "--target",
            "second",
            "--json",
        )
        == 1
    )
    batch = json.loads(capsys.readouterr().out)
    assert batch["marker"] == "APPFORGE_ADVANCE_BLOCKED"
    blocked, completed = batch["targets"]
    assert (
        blocked["ok"] is False and blocked["stopped"] == "cannot write target receipt"
    )
    assert completed["ok"] is True and completed["steps"][0]["stage"] == "evidence-kit"


def test_status_accepts_short_names_and_receipt_only_stages(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_design import (
        _STAGE_ALIASES,
        _command_argv,
        _receipt_only_stage,
    )
    from factoryline.cli_revenue import _typed_command

    _af_workspace(tmp_path, monkeypatch)
    for stage in ("rehearse", "store-media", "evidence-kit", "kit"):
        capsys.readouterr()
        assert (
            _cli("appforge", "status", "--root", ".", "--stage", stage, "--json") == 0
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["help_command"][:2] == ["factory", "appforge"]
    assert _STAGE_ALIASES["rehearse"] == "release-rehearsal"
    assert _command_argv("appforge-rehearse") == ["factory", "appforge", "rehearse"]
    assert _command_argv("validate") == ["factory", "revenue", "validate"]
    assert _receipt_only_stage(tmp_path, "evidence-kit")["status"]["current_count"] >= 1
    import argparse

    assert (
        _typed_command(
            argparse.Namespace(appforge_cmd="eas", revenue_cmd="appforge-eas")
        )
        == "appforge eas"
    )
    assert (
        _typed_command(argparse.Namespace(revenue_cmd="validate")) == "revenue validate"
    )


def test_appforge_readiness_summary_and_progress_bar_ux(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from factoryline.appforge_design import (
        appforge_design_projection,
        appforge_readiness_summary,
        appforge_status_brief,
        appforge_status_lines,
    )

    _af_workspace(tmp_path, monkeypatch)
    summary = appforge_readiness_summary(tmp_path)
    assert summary["schema"] == "factory.appforge.readiness-summary.v1"
    assert summary["dossier"]["done"] >= 2
    assert summary["dossier"]["total"] >= 8
    brief = appforge_status_brief(tmp_path, appforge_design_projection(tmp_path))
    assert brief["next"]
    assert len(json.dumps(brief, indent=2, sort_keys=True).splitlines()) < 40
    lines = list(appforge_status_lines(brief))
    assert any("readiness   : [" in line for line in lines)
    assert lines[-1].startswith("next: ")


def test_readiness_stages_presents_bounded_blockers_in_stage_order():
    from factoryline.appforge_design import _NEXT_CHAIN, _readiness_stages

    first = _NEXT_CHAIN[0][0]
    label = first.replace("_", "-")
    findings = [{"detail": f"Repair {n}"} for n in range(9)]
    statuses = {name: {} for name, *_ in _NEXT_CHAIN}
    statuses[first] = {
        "current_count": 1,
        "latest": {"findings": [findings[0], *findings]},
    }
    stages, blockers = _readiness_stages(statuses, {label})
    assert stages[0]["state"] == "stale"
    assert stages[0]["blockers"] == [f"Repair {n}" for n in range(4)]
    assert blockers == [{"stage": label, "detail": f"Repair {n}"} for n in range(8)]
    assert all(stage["state"] == "missing" for stage in stages[1:])


def test_appforge_gallery_snapshot_includes_readiness_state_matrix_and_wcag_audit(
    tmp_path: Path,
):
    from factoryline.appforge_design import (
        _state_completeness_matrix,
        _wcag_palette_audit,
        appforge_gallery_snapshot,
    )

    light = dict(theme="light", foreground="#000", background="#fff", token="body")
    dark = dict(light, theme="dark", background="#111")
    for palette in (None, {}, {"tokens": {"ink": "#000"}}, {"contrast_pairs": [light]}):
        assert _wcag_palette_audit(palette)["status"] == "INCOMPLETE"
    audit = _wcag_palette_audit({"contrast_pairs": [light, dark]})
    assert (
        audit["checked"] == 2 and audit["passing_aa"] == 1 and audit["status"] == "FAIL"
    )
    assert audit["tokens"][0]["ratio"] == 21
    assert (
        _wcag_palette_audit({"contrast_pairs": [light, dict(dark, foreground="#fff")]})[
            "status"
        ]
        == "PASS"
    )
    near = _wcag_palette_audit(
        {"contrast_pairs": [dict(light, foreground="#76767f"), {}]}
    )
    assert near["tokens"][0]["grade"] == "AA-Large" and near["skipped"] == 1
    assert near["passing_aa"] == 0
    states = ["ready", "loading", "empty", "error", "success", "offline"]
    matrix = _state_completeness_matrix(
        [
            {"screen_id": "start", "required_states": states},
            {"screen_id": "end", "captured_states": states},
        ]
    )
    assert matrix["coverage_pct"] == 50 and matrix["complete_screens"] == 1
    assert matrix["screens"][0]["missing"] == states
    assert matrix["screens"][1]["present"] == states

    empty = appforge_gallery_snapshot(tmp_path)
    assert empty["available"] is False
    assert "state_matrix" in empty
    assert "wcag_audit" in empty
    assert "readiness" in empty

    html = (
        Path(__file__).parents[1] / "factoryline" / "appforge_gallery.html"
    ).read_text(encoding="utf-8")
    for marker in (
        "af-readiness-bar",
        "af-journey-map",
        "af-inspector-modal",
        "af-brief-studio",
        "Safe Areas",
        "44pt Grid",
        "Thumb Zone",
        "RTL Mirror",
    ):
        assert marker in html


def test_gallery_inventory_cache_and_visible_error(tmp_path, monkeypatch):
    import factoryline.appforge_design as af

    calls = []
    receipt = tmp_path / ".factory/appforge/a.json"
    receipt.parent.mkdir(parents=True)
    receipt.write_text("{}")

    def summarize(root, inventory):
        calls.append(inventory)
        if len(calls) > 1:
            raise ValueError("private-location")
        return {"next": {}, "dossier": {"done": 0}}

    monkeypatch.setattr(af, "appforge_readiness_summary", summarize)
    first = af._safe_gallery_readiness(tmp_path)
    assert af._safe_gallery_readiness(tmp_path) == first and len(calls) == 1
    stat = receipt.stat()
    receipt.write_text("[]")
    os.utime(receipt, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    error = af._safe_gallery_readiness(tmp_path)
    assert error["error"] and "private-location" not in str(error)
    assert error["next"]["argv"][:3] == ["factory", "appforge", "next"]


def test_gallery_counts_only_pinned_capture_bytes(tmp_path, monkeypatch):
    import hashlib
    import factoryline.appforge_design as af

    path = tmp_path / "image.png"
    path.write_bytes(bytes.fromhex("89504e470d0a1a0a") + b"image")
    cap = dict(
        id="a",
        path=path.name,
        state="ready",
        journey="overview",
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
    )
    receipt = dict(
        ok=True,
        candidate={"build": "1"},
        intent_sha256="a" * 64,
        media_sets={"phone": {"captures": [cap]}},
    )
    monkeypatch.setattr(af, "_store_media_receipt", lambda *_: receipt)

    def state(pin="a"):
        return af._gallery_captures(tmp_path, pin * 64, {"build": "1"})[0]["state"]

    assert state() == "ready" and not state("b")
    path.write_bytes(b"drift")
    assert not state()


def test_appforge_prove_refuses_unknown_evidence_and_never_writes_on_replay(
    tmp_path, capsys
):
    brief = tmp_path / "brief.json"
    brief.write_text(
        json.dumps(
            dict(
                app_name="Book",
                audience="Readers",
                primary_job="Read",
                desired_emotion="Joy",
                screens=[dict(id="read", user_goal="Open book")],
            )
        )
    )
    assert (
        _cli(
            "appforge",
            "prove",
            "--root",
            str(tmp_path),
            "--brief",
            brief.name,
            "--json",
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["marker"] == "REVENUEFORGE_REFUSED"
    contract = json.loads(
        (
            tmp_path / ".factory/appforge/design/appforge-design-contract.json"
        ).read_text()
    )
    assert "real-states" in contract["prestige_selected_rules"]
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert (
        _cli(
            "appforge",
            "prove",
            "--root",
            str(tmp_path),
            "--verify",
            "nothing.json",
            "--json",
        )
        == 2
    )
    assert "--expected-root" in json.loads(capsys.readouterr().err)["message"]
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_appforge_matrix_blocks_stale_mobile_advance(tmp_path, monkeypatch):
    from factoryline import (
        cli_revenue as cli,
        appforge_device_reality as device,
        appforge_evidence_kit as kit,
    )

    candidate = {"build": "42"}
    monkeypatch.setattr(
        kit, "appforge_init_projection", lambda *_: {"latest": {"candidate": candidate}}
    )
    assert "physical-release-matrix" in cli._mobile_matrix_blocker(tmp_path)
    replay = dict(ok=True, candidate={"build": "41"})
    monkeypatch.setattr(device, "verify_physical_release_matrix", lambda *_: replay)
    assert cli._mobile_matrix_blocker(tmp_path)
    replay["candidate"] = candidate
    assert cli._mobile_matrix_blocker(tmp_path) is None


def test_org_proof_requires_pinned_app_roots_and_explicit_mutation_policy(tmp_path):
    from factoryline import cli_revenue as cli, file_sha256
    from types import SimpleNamespace

    path = tmp_path / "org.json"
    policy = dict(schema="factory.appforge.org.v1", apps=[])
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "sealed.json").write_text("{}")
        policy["apps"].append(
            dict(
                app=name,
                seat="reviewer",
                workspace=name,
                packet="sealed.json",
                expected_root="a" * 64,
            )
        )
    path.write_text(json.dumps(policy))
    args = SimpleNamespace(org=path.name, expected_root=file_sha256(path))

    def replay(*a, **kw):
        return {"input": {}, "candidate": {}, "root_sha256": kw["expected_root"]}

    with pytest.raises(ValueError, match="mutation"):
        cli._org_proof(tmp_path, args, replay)
    policy["require_mutation"] = False
    path.write_text(json.dumps(policy))
    with pytest.raises(ValueError, match="digest"):
        cli._org_proof(tmp_path, args, replay)
    args.expected_root = file_sha256(path)
    result = cli._org_proof(tmp_path, args, replay)
    assert len(result["apps"]) == 2 and result["authority"] == "read_only"


def test_generation_readiness_bundle_combines_bricks_design_and_verified_fixes(
    tmp_path,
):
    from factoryline.app_builder import (
        GENERATION_READINESS_SCHEMA,
        build_generation_readiness_bundle,
    )

    empty = build_generation_readiness_bundle(tmp_path, changed_paths=[])
    assert empty["schema"] == GENERATION_READINESS_SCHEMA
    assert empty["diff_scope"] == "clean"
    assert empty["appforge_design"]["configured"] is False
    assert empty["authority"]["auto_apply"] is False
    assert empty["authority"]["workspace_modified"] is False
    assert len(empty["bundle_sha256"]) == 64

    # Write a real AppForge design input + a vulnerable Python file, verify read-only bundle.
    app_py = tmp_path / "service.py"
    original = "import yaml\ndef load_cfg(raw: str):\n    return yaml.load(raw)\n"
    app_py.write_text(original, encoding="utf-8")
    bundle = build_generation_readiness_bundle(
        tmp_path,
        changed_paths=[
            "service.py",
            "factoryline/appforge_gallery.html",
            "docs/spec.md",
        ],
        include_fixes=True,
    )
    assert bundle["diff_scope"] == "explicit"
    assert {"factory", "specline", "forge", "prestige", "appforge"} <= set(
        bundle["brick_routing"]["required_bricks"]
    )
    assert bundle["verified_fixes"]["evaluated"] is True
    assert bundle["verified_fixes"]["verified_count"] >= 1
    assert any(a["category"] == "verified_fix" for a in bundle["next_actions"])
    # Read-only guarantee: workspace file untouched!
    assert app_py.read_text(encoding="utf-8") == original


def test_generation_readiness_distinguishes_skipped_and_incomplete_fixes(tmp_path):
    from factoryline.app_builder import build_generation_readiness_bundle

    paths = [f"module{i}.py" for i in range(65)]
    skipped = build_generation_readiness_bundle(tmp_path, changed_paths=paths)
    incomplete = build_generation_readiness_bundle(
        tmp_path, changed_paths=paths, include_fixes=True
    )
    for bundle in (skipped, incomplete):
        assert not bundle["verified_fixes"]["evaluated"]
        assert not bundle["verified_fixes"]["proposals"]
        assert not any(a["category"] == "verified_fix" for a in bundle["next_actions"])
    assert skipped["verified_fixes"]["incomplete"] is False
    assert incomplete["verified_fixes"]["incomplete"] is True
    assert skipped["bundle_sha256"] != incomplete["bundle_sha256"]


def test_no_test_launch_check_catches_jsts_secrets_supabase_firebase_and_links(
    tmp_path: Path,
) -> None:
    import base64
    from factoryline.app_builder import (
        detect_vibe_app_stack,
        generate_starter_smoke_tests,
        run_no_test_launch_check,
    )
    from factoryline.appforge_quality_audit import (
        LAUNCH_CHECK_SCHEMA,
        is_launch_client_path,
        launch_finding,
        scan_launch_file_security,
        translate_launch_report,
    )

    assert is_launch_client_path("src/App.tsx") is True
    assert is_launch_client_path("app/api/orders/route.ts") is False

    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = (
        base64.urlsafe_b64encode(b'{"role":"service_role","iss":"supabase"}')
        .decode()
        .rstrip("=")
    )
    fake_jwt = f"{hdr}.{pld}.sig1234567890"
    fake_stripe = "sk_" + "live_" + "AbCdEfGhIjKlMnOpQrStUvWx"

    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "vibe-shop",
                "dependencies": {
                    "next": "15.0.0",
                    "react": "19.0.0",
                    "@supabase/supabase-js": "2.0.0",
                    "lovable-tagger": "1.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("NEXT_PUBLIC_APP_NAME=Shop\n", encoding="utf-8")
    (tmp_path / "src/app").mkdir(parents=True)
    (tmp_path / "src/app/page.tsx").write_text(
        f'const k = "{fake_stripe}";\n'
        f'const sr = "{fake_jwt}";\n'
        "const bad = import.meta.env.VITE_STRIPE_SECRET;\n"
        "const miss = process.env.NEXT_PUBLIC_CHECKOUT_URL;\n"
        "export default function Home() {\n"
        "  supabase.auth.admin.listUsers();\n"
        '  return <main><a href="/missing-checkout">Buy</a>'
        "<div dangerouslySetInnerHTML={{ __html: userBio }} /></main>;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src/app/api/orders").mkdir(parents=True)
    (tmp_path / "src/app/api/orders/route.ts").write_text(
        "export async function POST(req) { return Response.json({ ok: true }); }\n",
        encoding="utf-8",
    )
    (tmp_path / "supabase/migrations").mkdir(parents=True)
    (tmp_path / "supabase/migrations/001.sql").write_text(
        "CREATE TABLE public.orders (id uuid primary key);\n"
        "CREATE TABLE public.profiles (id uuid primary key);\n"
        "ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY open_write ON public.profiles FOR UPDATE USING (true);\n",
        encoding="utf-8",
    )
    (tmp_path / "firestore.rules").write_text(
        "rules_version = '2'; service cloud.firestore { match /{doc=**} { allow read, write: if true; } }\n",
        encoding="utf-8",
    )
    (tmp_path / "database.rules.json").write_text(
        '{ "rules": { ".read": true, ".write": true } }\n', encoding="utf-8"
    )

    stack = detect_vibe_app_stack(tmp_path)
    assert stack["has_tests"] is False
    assert {"lovable", "nextjs", "react", "supabase", "firebase"}.issubset(
        set(stack["stacks"])
    )
    assert "/" in stack["routes"]

    report = run_no_test_launch_check(tmp_path)
    assert report["schema"] == LAUNCH_CHECK_SCHEMA
    assert report["verdict"] == "not_ready"
    assert report["no_tests_detected"] is True
    assert report["authority"]["workspace_modified"] is False
    blocker_ids = {f["id"] for f in report["blockers"]}
    warning_ids = {f["id"] for f in report["warnings"]}
    assert {
        "client_secret_stripe_secret_key",
        "client_supabase_service_role",
        "public_secret_env_prefix",
        "client_supabase_auth_admin",
        "supabase_rls_missing_orders",
        "supabase_permissive_policy_profiles",
        "firebase_rules_open_firestore_rules",
        "firebase_rtdb_public",
        "unignored_env__env",
    }.issubset(blocker_ids)
    assert {
        "react_dangerous_html",
        "next_api_unauth_post",
        "missing_env_vars",
        "broken_link_missing-checkout",
    }.issubset(warning_ids)
    assert report["what_we_checked"]
    assert any(
        "no automated tests" in line.lower()
        for line in report["what_we_could_not_check"]
    )

    direct = scan_launch_file_security(
        "supabase/init.sql", "CREATE TABLE items (id int);", is_supabase=True
    )
    assert direct and direct[0]["id"] == "supabase_rls_missing_items"
    custom = translate_launch_report(
        {"source_file_count": 1, "routes": ["/"], "has_tests": True},
        [
            launch_finding(
                "w1",
                category="config",
                blocker=False,
                title="Review setting",
                consequence="Minor",
                where="app.ts:1",
                fix_label="Fix",
                fix_preview="x=1",
                undoable=True,
            )
        ],
        skipped_files=1,
        live_url="https://example.test",
    )
    assert custom["verdict"] == "review"

    smoke = generate_starter_smoke_tests(tmp_path, launch_report=report)
    assert smoke["framework"] == "playwright"
    assert smoke["target_path"] == "tests/launch-smoke.spec.mjs"
    assert "390" in smoke["content"] and "844" in smoke["content"]
    assert smoke["authority"]["workspace_modified"] is False
    assert not (tmp_path / smoke["target_path"]).exists()


def test_turbo_batch_launch_check_and_dual_mode_settings(tmp_path: Path) -> None:
    from factoryline.app_builder import (
        FACTORY_SETTINGS_SCHEMA,
        TURBO_BATCH_SCHEMA,
        generate_starter_smoke_tests,
        resolve_factory_settings,
        run_turbo_batch_launch_check,
    )

    clean_app = tmp_path / "clean_py_app"
    clean_app.mkdir()
    (clean_app / "app.py").write_text(
        "def greet():\n    return 'ok'\n", encoding="utf-8"
    )

    risky_app = tmp_path / "risky_fb_app"
    risky_app.mkdir()
    (risky_app / "firestore.rules").write_text(
        "allow read, write: if request.time < timestamp.date(2027, 1, 1);\n",
        encoding="utf-8",
    )

    launch_cfg = resolve_factory_settings(mode="launch", pace="calm", comfort="focus")
    assert launch_cfg["schema"] == FACTORY_SETTINGS_SCHEMA
    assert launch_cfg["plain_english_primary"] is True
    assert launch_cfg["show_crypto_proofs"] is False
    assert launch_cfg["max_workers"] == 1
    assert launch_cfg["comfort"] == "focus"

    eng_cfg = resolve_factory_settings(mode="engineer", pace="turbo", max_workers=99)
    assert eng_cfg["show_crypto_proofs"] is True
    assert eng_cfg["show_brick_controls"] is True
    assert eng_cfg["max_workers"] == 8

    py_smoke = generate_starter_smoke_tests(clean_app)
    assert py_smoke["framework"] == "pytest"
    assert py_smoke["target_path"] == "tests/test_launch_smoke.py"

    batch_a = run_turbo_batch_launch_check(
        [clean_app, risky_app], mode="engineer", pace="turbo"
    )
    batch_b = run_turbo_batch_launch_check(
        [clean_app, risky_app], mode="engineer", pace="calm"
    )
    assert batch_a["schema"] == TURBO_BATCH_SCHEMA
    assert batch_a["target_count"] == 2
    assert batch_a["ready_count"] == 1
    assert batch_a["blocked_target_count"] == 1
    assert batch_a["total_blockers"] == 1
    assert batch_a["targets"][0]["starter_smoke_preview"]["framework"] == "pytest"
    assert batch_a["batch_sha256"] != batch_b["batch_sha256"]
    assert batch_a["authority"]["workspace_modified"] is False
