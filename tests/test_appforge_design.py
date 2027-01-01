from __future__ import annotations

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
from hashlib import sha256
from factoryline.appforge_eas import (
    PROVIDER_RETURN_SCHEMA,
    appforge_eas_projection,
    verify_eas_preflight,
    verify_provider_return,
)
from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA
from factoryline.cli import main
import hashlib
from factoryline.appforge_evidence_kit import (
    appforge_init_projection,
    create_evidence_kit,
    initialize_appforge,
)
from factoryline.appforge_fastlane_capture import (
    CONTRACT_SCHEMA,
    create_fastlane_capture_contract,
    fastlane_capture_projection,
)
from factoryline.appforge_storefront_story import RECEIPT_SCHEMA as STORY_SCHEMA
from factoryline.appforge_native_surface import MATRIX_RECEIPT_SCHEMA as MATRIX_SCHEMA
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.appforge_storefront_story import (
    CONTRACT_SCHEMA as CONTRACT_SCHEMA_appforge_storefront_story,
)
from factoryline.appforge_storefront_story import (
    EVIDENCE_SCHEMA,
    RECEIPT_SCHEMA,
    storefront_story_projection,
    verify_storefront_story,
)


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


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _candidate(root: Path) -> Path:
    return _write(
        root / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": {
                "bundle_identifier": "com.example.calm",
                "version": "1.0",
                "build_number": "42",
                "source_commit": "a" * 40,
            },
        },
    )


def _eas(root: Path, value: object | None = None) -> Path:
    return _write(
        root / "eas.json",
        value
        or {
            "build": {"production": {"distribution": "store"}},
            "submit": {"production": {"ios": {"ascAppId": "1234567890"}}},
        },
    )


def test_eas_preflight_is_candidate_bound_and_never_an_execution(
    tmp_path: Path,
) -> None:
    receipt = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(tmp_path),
        "production",
        "production",
        out=Path(".factory/appforge/eas-preflight.json"),
    )

    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_EAS_PREFLIGHT_READY"
    assert receipt["profiles"]["asc_app_id"] == "1234567890"
    assert receipt["authority"]["credential_access"] is False
    assert receipt["authority"]["eas_build_execute"] is False
    assert appforge_eas_projection(tmp_path)["current_count"] == 1


def test_eas_preflight_fails_closed_for_missing_app_id_or_secret(
    tmp_path: Path,
) -> None:
    missing = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(
            tmp_path,
            {"build": {"production": {}}, "submit": {"production": {"ios": {}}}},
        ),
        "production",
        "production",
    )
    assert missing["ok"] is False
    assert any(
        item["code"] == "APPFORGE_EAS_ASC_APP_ID_MISSING"
        for item in missing["findings"]
    )

    with_secret = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(
            tmp_path,
            {
                "token": "do-not-store",
                "build": {"production": {}},
                "submit": {"production": {"ios": {"ascAppId": "123"}}},
            },
        ),
        "production",
        "production",
    )
    assert with_secret["ok"] is False
    assert any(
        item["code"] == "APPFORGE_EAS_SECRET_IN_CONFIG"
        for item in with_secret["findings"]
    )


@pytest.mark.parametrize("force_claim", [False, True])
def test_publish_file_exclusive_keeps_the_existing_output(
    tmp_path, monkeypatch, force_claim
):
    import errno

    from factoryline import contract
    from factoryline.contract import AtomicOutputExistsError, publish_file_exclusive

    if force_claim:

        def unavailable(_source, _destination):
            raise OSError(errno.ENOTSUP, "test volume does not support hard links")

        monkeypatch.setattr(contract.os, "link", unavailable)
    source, destination = tmp_path / "first", tmp_path / "output.json"
    source.write_bytes(b'{"first": true}\n')
    publish_file_exclusive(source, destination)
    original = destination.read_bytes()
    replacement = tmp_path / "retry"
    replacement.write_bytes(b'{"retry": true}\n')

    with pytest.raises(AtomicOutputExistsError):
        publish_file_exclusive(replacement, destination)
    assert destination.read_bytes() == original == b'{"first": true}\n'
    assert not (tmp_path / ".output.json.publishing").exists()


def test_completed_eas_export_uses_reviewed_candidate_profile_and_app_id(
    tmp_path, capsys
):
    from factoryline.appforge_eas import pack_provider_return

    candidate, eas = _candidate(tmp_path), _eas(tmp_path)
    out = tmp_path / "preflight.json"
    preflight = verify_eas_preflight(
        tmp_path, candidate, eas, "production", "production", out=out
    )
    binary = tmp_path / "app.ipa"
    binary.write_bytes(b"fixture build")
    report = _write(tmp_path / "eas-build.json", {"fixture": "complete"})

    def ref(path):
        return {"path": path.name, "sha256": sha256(path.read_bytes()).hexdigest()}

    result = {
        "schema": PROVIDER_RETURN_SCHEMA,
        "candidate": preflight["candidate"],
        "provider": "eas",
        "platform": "ios",
        "status": "completed",
        "run_id": "fixture-eas-run",
        "preflight_sha256": ref(out)["sha256"],
        "identity": preflight["profiles"],
        "binary": ref(binary),
        "artifacts": {"build_report": ref(report)},
    }
    plan = _write(
        tmp_path / "export-plan.json",
        {
            **result,
            "schema": "factory.appforge.provider-export-plan.v1",
            "binary": binary.name,
            "artifacts": {"build_report": report.name},
        },
    )
    argv = [
        "appforge",
        "ci-export",
        "--root",
        str(tmp_path),
        "--candidate",
        candidate.name,
        "--plan",
        plan.name,
        "--out",
        "return.json",
        "--json",
    ]
    assert main(argv) == 0
    packed = json.loads(capsys.readouterr().out)
    returned = tmp_path / "return.json"
    assert packed["reference"] == ref(returned)
    assert json.loads(returned.read_bytes()) == result
    other = _write(
        tmp_path / "other-candidate.json",
        {
            **json.loads(candidate.read_bytes()),
            "candidate": {**preflight["candidate"], "build_number": "99"},
        },
    )
    with pytest.raises(RevenueForgeError, match="exact preflight and candidate"):
        pack_provider_return(tmp_path, plan, other, Path("wrong-build.json"))
    assert not (tmp_path / "wrong-build.json").exists()
    assert main(argv) == 2
    assert (
        json.loads(capsys.readouterr().err)["code"]
        == "APPFORGE_ASSURANCE_OUTPUT_EXISTS"
    )

    def check():
        return verify_provider_return(
            tmp_path,
            preflight["candidate"],
            "eas:ios",
            ref(out),
            ref(returned),
            verified={},
            binaries={"ios": ref(binary)["sha256"]},
        )

    assert check()["state"] == "BOUND"
    _write(
        returned, {**result, "identity": {**result["identity"], "asc_app_id": "6789"}}
    )
    with pytest.raises(RevenueForgeError, match="different reviewed"):
        check()
    _write(returned, result)
    _eas(
        tmp_path,
        {
            "build": {"production": {}},
            "submit": {"production": {"ios": {"ascAppId": "123"}}},
        },
    )
    with pytest.raises(RevenueForgeError, match="changed"):
        check()


def test_eas_preflight_cli_writes_an_explicit_local_handoff(
    tmp_path: Path, capsys
) -> None:
    _candidate(tmp_path)
    _eas(tmp_path)
    assert (
        main(
            [
                "revenue",
                "appforge-eas",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--eas-json",
                "eas.json",
                "--build-profile",
                "production",
                "--submit-profile",
                "production",
                "--out",
                ".factory/appforge/eas-preflight.json",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["marker"] == "APPFORGE_EAS_PREFLIGHT_READY"
    assert result["path"] == ".factory/appforge/eas-preflight.json"


def _write_appforge_evidence_kit(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate_appforge_evidence_kit(tmp_path: Path) -> Path:
    return _write_appforge_evidence_kit(
        tmp_path / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": {
                "bundle_identifier": "com.example.app",
                "version": "1.2.3",
                "build_number": "123",
                "source_commit": "a" * 40,
            },
        },
    )


@pytest.mark.parametrize(
    ("platform", "framework", "targets"),
    [
        ("ios", "native", ["ios"]),
        ("android", "kmp", ["android"]),
        ("both", "flutter", ["android", "ios"]),
        ("both", "expo", ["android", "ios"]),
    ],
)
def test_portable_kit_cli_generates_real_inputs_and_stops_at_missing_exports(
    tmp_path, capsys, platform, framework, targets
):
    from factoryline.appforge_mobile_evidence import _verify_mobile_spec
    from factoryline.appforge_submission_assurance import DOSSIER_INPUT_SCHEMA

    def run(*args, success=True):
        code = main(["appforge", *args, "--root", str(tmp_path), "--json"])
        result = json.loads(capsys.readouterr().out)
        assert (code == 0) == success, result
        return result

    init = run(
        "init",
        "--out-dir",
        ".factory/appforge/start",
        "--app-name",
        "Planner",
        "--bundle-identifier",
        "app.planner",
        "--version",
        "1",
        "--build-number",
        "1",
        "--source-commit",
        "a" * 40,
        "--audience",
        "Parents",
        "--primary-job",
        "Plan a day",
        "--desired-emotion",
        "Calm",
        "--platform",
        platform,
        "--framework",
        framework,
    )
    kit = run(
        "kit",
        "--candidate",
        init["artifacts"]["candidate"],
        "--design-input",
        init["artifacts"]["user_design_input"],
        "--out-dir",
        ".factory/appforge/build 1",
    )
    files = {key: tmp_path / path for key, path in kit["artifacts"].items()}

    def read(key):
        return json.loads(files[key].read_text(encoding="utf-8"))

    assert kit["mobile_workflow"] == {"platform": platform, "framework": framework}
    assert read("mobile_contract")["platforms"] == targets
    assert read("dossier_input")["schema"] == DOSSIER_INPUT_SCHEMA
    assert all(
        row["state"] == "missing" for row in read("dossier_input")["lanes"].values()
    )
    assert "eas_profile_template" not in files
    source = read("mobile_input")
    assert set(source["device_proofs"]) == set(targets)
    for target in targets:
        claims = read(f"{target}_tool_report")["claims"]
        assert claims["checks"] == {"build": "not_observed"}
        assert any(
            row["tool"] == claims["tool"] and row["platforms"] == [target]
            for row in source["reports"]
        )
        for role in ("declared", "observed"):
            inventory = read(f"{target}_privacy_{role}")
            assert inventory["role"] == role and inventory["binary_sha256"] is None
            assert all(value is None for value in inventory["inventory"].values())

    step = run("next")
    assert (
        step["stage"] == "mobile-evidence"
        and step["human_required"]
        and step["runs_nothing"]
    )
    old_out = step["argv"][step["argv"].index("--out") + 1]
    assert not (tmp_path / old_out).exists()
    argv = step["argv"][2:-1]
    blocked = run(*argv, success=False)
    assert blocked["marker"] == "APPFORGE_MOBILE_EVIDENCE_BLOCKED"
    assert any(
        row["code"] == "APPFORGE_MOBILE_SPEC_UNAPPROVED" for row in blocked["findings"]
    )
    retry = run("next")
    assert retry["state"] == "blocked" and old_out not in retry["argv"]
    spec = read("mobile_spec")
    spec["approval"] = {"origin": "human_confirmed", "approved_by": "Test reviewer"}
    _write_appforge_evidence_kit(files["mobile_spec"], spec)
    source["mobile_spec"]["sha256"] = hashlib.sha256(
        files["mobile_spec"].read_bytes()
    ).hexdigest()
    _verify_mobile_spec(tmp_path, source["mobile_spec"], read("mobile_contract"), {})


def test_invalid_saved_mobile_settings_leave_no_kit(tmp_path):
    candidate = _candidate_appforge_evidence_kit(tmp_path)
    document = json.loads(candidate.read_text())
    document["mobile_workflow"] = {"platform": "windows", "framework": "native"}
    _write_appforge_evidence_kit(candidate, document)
    with pytest.raises(RevenueForgeError, match="supported mobile platform"):
        create_evidence_kit(tmp_path, candidate, candidate, Path("out"))
    assert not (tmp_path / "out").exists()


def test_completed_portable_kit_hands_off_to_dossier_and_detects_stale_capture(
    tmp_path,
    monkeypatch,
):
    """Run _write_mobile_kit and _seal_kit through the public kit path, then replay real verifier decisions."""
    from factoryline import appforge_design, appforge_mobile_evidence
    from factoryline.adoption import _t3_mission_delivery
    from factoryline.appforge_design import appforge_checkpoint_delivery, appforge_next
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence
    from factoryline.cli_revenue import _command_appforge_status
    from factoryline.studio import studio_delivery_evidence
    from types import SimpleNamespace
    from test_appforge_mobile_evidence import _mobile_release_workflow_fixture

    candidate, _, observed, screenshot = _mobile_release_workflow_fixture(tmp_path)
    design = tmp_path / "design.md"
    design.write_bytes(b"approved-design")
    kit = create_evidence_kit(
        tmp_path,
        candidate,
        design,
        Path(".factory/appforge/android"),
        platform="android",
    )
    files = {key: tmp_path / path for key, path in kit["artifacts"].items()}
    spec = json.loads(files["mobile_spec"].read_bytes())
    spec["approval"] = {"origin": "human_confirmed", "approved_by": "Fixture reviewer"}
    _write_appforge_evidence_kit(files["mobile_spec"], spec)
    evidence = json.loads(observed.read_bytes())
    evidence["contract_sha256"] = hashlib.sha256(
        files["mobile_contract"].read_bytes()
    ).hexdigest()
    evidence["mobile_spec"] = {
        "path": kit["artifacts"]["mobile_spec"],
        "sha256": hashlib.sha256(files["mobile_spec"].read_bytes()).hexdigest(),
    }
    _write_appforge_evidence_kit(files["mobile_input"], evidence)
    step = appforge_next(tmp_path)
    args = dict(zip(step["argv"][3:-1:2], step["argv"][4:-1:2], strict=True))
    receipt = verify_mobile_evidence(
        tmp_path,
        *(
            Path(args[key])
            for key in ("--candidate", "--contract", "--evidence", "--out")
        ),
    )
    assert receipt["ok"], receipt["findings"]
    sibling = files["candidate"].parent.parent / "old-release"
    sibling.mkdir()
    _write_appforge_evidence_kit(
        sibling / "mobile-evidence-receipt.json", {"fixture": "unrelated receipt"}
    )
    checked = []

    def verify_one(root, path):
        checked.append(path.relative_to(tmp_path).as_posix())
        return verify_mobile_evidence_receipt(root, path)

    def unexpected_full_projection(*args, **kwargs):
        pytest.fail("The selected mobile kit does not need the legacy stage inventory")

    verify_mobile_evidence_receipt = (
        appforge_mobile_evidence.verify_mobile_evidence_receipt
    )
    monkeypatch.setattr(
        appforge_mobile_evidence, "verify_mobile_evidence_receipt", verify_one
    )
    status = _command_appforge_status(SimpleNamespace(stage=None, brief=True), tmp_path)
    assert status["stages"]["mobile-evidence"]["path"] == receipt["path"]
    assert status["next"]["stage"] == "dossier"
    assert checked == [receipt["path"]]
    checked.clear()
    monkeypatch.setattr(
        appforge_design, "appforge_design_projection", unexpected_full_projection
    )
    ready = appforge_next(tmp_path)
    assert ready["stage"] == "dossier" and ready["human_required"]
    assert ready["argv"][3] == kit["artifacts"]["dossier_input"]
    assert not (tmp_path / ready["argv"][5]).exists()
    assert checked == [receipt["path"]]
    studio = studio_delivery_evidence(tmp_path)
    assert studio["state"] == "verified"
    assert studio["delivery_evidence"]["path"] == receipt["path"]
    fallback = tmp_path / ".factory/appforge/release-candidate.json"
    fallback.write_bytes(files["candidate"].read_bytes())
    head = kit["candidate"]["source_commit"]
    mission = _t3_mission_delivery(tmp_path, head, head)
    assert mission["state"] == "verified" and mission["receipt_path"] == receipt["path"]
    assert checked == [receipt["path"]] * 3
    duplicated = files["candidate"].with_name("copied-candidate.json")
    duplicated.write_bytes(files["candidate"].read_bytes())
    wrong_candidate_receipt = files["candidate"].with_name(
        "mobile-evidence-receipt_999.json"
    )
    wrong = verify_mobile_evidence(
        tmp_path,
        duplicated,
        files["mobile_contract"],
        files["mobile_input"],
        wrong_candidate_receipt,
    )
    assert wrong["ok"], wrong["findings"]
    assert studio_delivery_evidence(tmp_path)["state"] == "blocked"
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "blocked"
    wrong_candidate_receipt.unlink()
    (tmp_path / ready["argv"][5]).write_bytes(b"existing dossier")
    verify = appforge_next(tmp_path)
    assert verify["inputs_missing"] == ["--expected-root"]
    assert "--out" not in verify["argv"]
    screenshot.write_bytes(b"changed capture")
    stale = appforge_next(tmp_path)
    assert stale["stage"] == "mobile-evidence" and stale["state"] == "blocked"
    assert "selected_delivery_evidence" not in stale
    assert studio_delivery_evidence(tmp_path)["delivery_evidence"] is None
    mission = _t3_mission_delivery(tmp_path, head, head)
    assert mission["state"] == "blocked" and "receipt_path" not in mission
    fallback_input = json.loads(fallback.read_bytes())
    fallback_input["mobile_workflow"]["framework"] = "flutter"
    _write_appforge_evidence_kit(fallback, fallback_input)
    assert appforge_checkpoint_delivery(tmp_path, fallback_input) == {
        "delivery_state": "awaiting_evidence"
    }
    assert _t3_mission_delivery(tmp_path, head, head)["state"] == "awaiting_evidence"


def test_evidence_kit_binds_templates_to_one_candidate_and_user_design_input(
    tmp_path: Path,
) -> None:
    design = tmp_path / "design-intent.md"
    design.write_text(
        "The user wants a calm, accessible daily planning experience.", encoding="utf-8"
    )
    receipt = create_evidence_kit(
        tmp_path,
        _candidate_appforge_evidence_kit(tmp_path),
        design,
        Path(".factory/appforge/kit-123"),
    )
    kit = tmp_path / ".factory/appforge/kit-123"
    assert receipt["marker"] == "APPFORGE_EVIDENCE_KIT_WRITTEN"
    assert (
        receipt["user_design_input"]["sha256"]
        == hashlib.sha256(design.read_bytes()).hexdigest()
    )
    media = json.loads((kit / "store-media-contract.json").read_text(encoding="utf-8"))
    quality = json.loads((kit / "quality-contract.json").read_text(encoding="utf-8"))
    evidence = json.loads((kit / "quality-evidence.json").read_text(encoding="utf-8"))
    device_journeys = json.loads(
        (kit / "device-reality-journeys.json").read_text(encoding="utf-8")
    )
    device_evidence = json.loads(
        (kit / "device-reality-evidence.json").read_text(encoding="utf-8")
    )
    assert media["candidate"] == quality["candidate"] == receipt["candidate"]
    assert (
        media["intent_sha256"]
        == quality["user_design_input_sha256"]
        == receipt["user_design_input"]["sha256"]
    )
    assert [item["min_count"] for item in media["media_sets"]] == [10, 3]
    assert evidence["design_review"]["user_design_input_considered"] is False
    assert len(device_journeys["required_journeys"]) == 13
    assert (
        device_evidence["user_design_input_sha256"]
        == receipt["user_design_input"]["sha256"]
    )
    assert "credentials" in (kit / "README.md").read_text(encoding="utf-8").lower()


def test_evidence_kit_refuses_overwrite_and_invalid_candidate_schema(
    tmp_path: Path,
) -> None:
    design = tmp_path / "design.json"
    design.write_text("{}", encoding="utf-8")
    candidate = _candidate_appforge_evidence_kit(tmp_path)
    create_evidence_kit(tmp_path, candidate, design, Path("kit"))
    with pytest.raises(RevenueForgeError, match="destination already exists"):
        create_evidence_kit(tmp_path, candidate, design, Path("kit"))
    invalid = _write_appforge_evidence_kit(tmp_path / "invalid.json", {"candidate": {}})
    with pytest.raises(
        RevenueForgeError, match="factory.appforge.release-candidate.v1"
    ):
        create_evidence_kit(tmp_path, invalid, design, Path("other-kit"))


@pytest.mark.parametrize("framework", ["expo", "native"])
def test_expo_starter_respects_single_platform_and_framework(tmp_path, framework):
    from factoryline.appforge_evidence_kit import create_expo_starter

    initialize_appforge(
        tmp_path,
        Path("start"),
        app_name="Daily Focus",
        bundle_identifier="app.demo.focus",
        version="1",
        build_number="1",
        source_commit="a" * 40,
        audience="Students",
        primary_job="Complete a task",
        desired_emotion="Focus",
        platform="ios",
        framework=framework,
    )
    source = tmp_path / "start/release-candidate.json"
    output = tmp_path / "output"
    if framework == "native":
        with pytest.raises(ValueError, match="framework expo"):
            create_expo_starter(tmp_path, source, output)
        assert not output.exists()
    else:
        create_expo_starter(tmp_path, source, output)
        assert json.loads((output / "app.json").read_bytes())["expo"]["platforms"] == [
            "ios"
        ]


def test_expo_cli_binds_starter_and_rejects_drift(tmp_path, capsys):
    initialize_appforge(
        tmp_path,
        Path("init"),
        app_name="Mira's focus",
        bundle_identifier="app.example.focus",
        version="1.0.1",
        build_number="23",
        source_commit="c" * 40,
        audience="Writers",
        primary_job="Finish one task",
        desired_emotion="Calm",
        platform="both",
        framework="expo",
    )
    candidate = tmp_path / "init/release-candidate.json"
    args = [
        "appforge",
        "build",
        "--target",
        "expo",
        "--root",
        str(tmp_path),
        "--candidate",
        str(candidate),
        "--json",
        "--out-dir",
    ]
    assert main([*args, "mobile"]) == 0
    output = json.loads(capsys.readouterr().out)
    project = tmp_path / output["project_path"]
    assert json.loads((tmp_path / output["receipt_path"]).read_bytes()) == output
    assert (
        output["candidate_sha256"] == hashlib.sha256(candidate.read_bytes()).hexdigest()
    )
    assert output["authority"]["native_build"] is False
    assert set(output["files"]) == {"app.json", "index.js", "package.json"}
    for path, digest in output["files"].items():
        assert hashlib.sha256((project / path).read_bytes()).hexdigest() == digest
    app = json.loads((project / "app.json").read_bytes())["expo"]
    assert app["platforms"] == ["ios", "android"]
    assert app["name"] == "Mira's focus"
    assert (
        app["ios"]["bundleIdentifier"]
        == app["android"]["package"]
        == "app.example.focus"
    )
    assert app["ios"]["buildNumber"] == "23" and app["android"]["versionCode"] == 23
    assert "Mira's" not in (project / "index.js").read_text(encoding="utf8")
    assert main([*args, "mobile"]) == 2
    assert main([*args, "../outside"]) == 2
    stale = json.loads(candidate.read_bytes())
    stale["candidate"]["version"] = "2.0.0"
    _write_appforge_evidence_kit(candidate, stale)
    assert main([*args, "stale"]) == 2
    assert not (tmp_path / "stale").exists()


def test_appforge_init_captures_user_mission_without_claiming_evidence(
    tmp_path: Path,
) -> None:
    receipt = initialize_appforge(
        tmp_path,
        Path(".factory/appforge/init-123"),
        app_name="Calm Plan",
        bundle_identifier="com.example.calm",
        version="1.0.0",
        build_number="100",
        source_commit="c" * 40,
        audience="Busy parents",
        primary_job="Plan a calmer day",
        desired_emotion="calm confidence",
    )
    initial = tmp_path / ".factory/appforge/init-123"
    assert receipt["marker"] == "APPFORGE_INIT_WRITTEN"
    assert receipt["candidate"]["build_number"] == "100"
    assert "not a design approval" in receipt["claim_boundary"]
    candidate = json.loads(
        (initial / "release-candidate.json").read_text(encoding="utf-8")
    )
    assert candidate["schema"] == CANDIDATE_SCHEMA
    assert "user's actual constraints" in (initial / "NEXT.md").read_text(
        encoding="utf-8"
    )
    projection = appforge_init_projection(tmp_path)
    assert projection["current_count"] == 1
    assert projection["latest"]["candidate"]["build_number"] == "100"


def test_appforge_status_is_a_read_only_projection_for_ide_adapters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["revenue", "appforge-status", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.appforge.design-projection.v1"
    assert result["marker"] == "APPFORGE_DESIGN_READ_ONLY"
    assert result["current_count"] == 0
    assert all(value is False for value in result["authority"].values())


def test_appforge_stage_status_is_actionable_and_does_not_scan_other_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from factoryline import canonical_sha
    from factoryline.appforge_design import appforge_status_lines

    root = tmp_path / ".factory" / "appforge"
    path = root / "submission-assurance.json"
    core = {
        "schema": "factory.appforge.submission-assurance-receipt.v1",
        "marker": "APPFORGE_SUBMISSION_DOSSIER_BLOCKED",
        "ok": False,
        "findings": [
            {"gate": "Store media truth", "detail": "Capture evidence is missing"}
        ],
    }
    _write_appforge_evidence_kit(path, {**core, "receipt_sha256": canonical_sha(core)})
    _write_appforge_evidence_kit(root / "quality-audit-corrupt.json", 42)
    calls = []
    rglob = Path.rglob

    def recording_glob(directory, pattern):
        calls.append(pattern)
        return rglob(directory, pattern)

    monkeypatch.setattr(Path, "rglob", recording_glob)
    invocation = ["revenue", "appforge-status", "--root", str(tmp_path)]
    focus = [*invocation, "--stage", "submission-assurance"]
    original = path.read_bytes()
    assert main([*focus, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["schema"] == "factory.appforge.stage-projection.v1"
    assert summary["status"]["latest"]["ok"] is False
    assert summary["help_command"] == [
        "factory",
        "appforge",
        "submission-assurance",
        "--help",
    ]
    assert "Capture evidence is missing" in list(appforge_status_lines(summary))
    assert calls == ["submission-assurance*.json"]

    assert main(focus) == 0
    output = capsys.readouterr().out
    assert "Capture evidence is missing" in output
    assert "factory appforge submission-assurance --help" in output
    assert "quality-audit" not in output
    assert path.read_bytes() == original

    calls.clear()
    assert main([*invocation, "--stage", "unknown", "--json"]) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "APPFORGE_STATUS_STAGE_UNKNOWN"
    assert "submission-assurance" in error["message"]
    assert calls == []

    assert main([*invocation, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert calls == ["*.json"]
    assert summary["quality_audit"]["invalid_count"] == 1
    assert summary["submission_assurance"]["latest"]["ok"] is False


def test_shared_receipt_discovery_and_reader_preserve_workspace_scope(
    tmp_path: Path,
) -> None:
    from factoryline.revenue_evidence import read_receipt, receipt_paths

    root = tmp_path / "workspace"
    evidence = root / ".factory/appforge/reports"
    target = _write_appforge_evidence_kit(evidence / "receipt.json", {"current": True})
    malformed = _write_appforge_evidence_kit(evidence / "invalid.json", [])
    _write_appforge_evidence_kit(evidence / "receipt.log", {"irrelevant": True})
    outside = _write_appforge_evidence_kit(tmp_path / "outside.json", {"outside": True})
    inventory = tuple(receipt_paths(root, "*.json"))
    assert list(receipt_paths(root, "receipt*.json", inventory)) == [target]
    assert read_receipt(root, target) == {"current": True}
    with pytest.raises(ValueError, match="JSON object"):
        read_receipt(root, malformed)
    with pytest.raises(ValueError):
        read_receipt(root, outside)


@pytest.mark.parametrize("stage", ["app-review", "quality-audit"])
def test_focused_status_shows_recorded_repair_guidance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    stage: str,
) -> None:
    from factoryline import canonical_sha, compat_sha
    from factoryline.app_review_gate import SCHEMA as REVIEW_SCHEMA
    from factoryline.appforge_quality_audit import RECEIPT_SCHEMA as QUALITY_SCHEMA

    current = {
        "schema": REVIEW_SCHEMA if stage == "app-review" else QUALITY_SCHEMA,
        "marker": "APP_REVIEW_BLOCKED"
        if stage == "app-review"
        else "APPFORGE_QUALITY_AUDIT_BLOCKED",
        "ok": False,
        "findings": [{"remediation": "Publish a reachable privacy policy."}],
    }
    digest = canonical_sha if stage == "app-review" else compat_sha
    _write_appforge_evidence_kit(
        tmp_path / ".factory/appforge" / f"{stage}.json",
        {**current, "receipt_sha256": digest(current)},
    )
    args = ["revenue", "appforge-status", "--root", str(tmp_path), "--stage", stage]
    assert main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["repair_messages"] == ["Publish a reachable privacy policy."]
    assert main(args) == 0
    assert "Publish a reachable privacy policy." in capsys.readouterr().out

    if stage == "quality-audit":
        assert (
            main(["revenue", "appforge-status", "--root", str(tmp_path), "--json"]) == 0
        )
        full = json.loads(capsys.readouterr().out)
        assert "findings" not in full["quality_audit"]["latest"]


def _init_args(out_dir: str, *, commit: str | None = "c" * 40) -> list[str]:
    args = [
        "revenue",
        "appforge-init",
        "--root",
        ".",
        "--out-dir",
        out_dir,
        "--app-name",
        "Calm Plan",
        "--bundle-identifier",
        "com.example.calm",
        "--version",
        "2.4.0",
        "--build-number",
        "42",
        "--audience",
        "Busy parents",
        "--primary-job",
        "Plan a calmer day",
        "--desired-emotion",
        "calm",
        "--json",
    ]
    return args + (["--source-commit", commit] if commit else [])


def test_every_command_in_next_md_runs_as_printed(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    import re
    import shlex

    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-42")) == 0
    capsys.readouterr()
    text = (tmp_path / ".factory/appforge/init-42/NEXT.md").read_text(encoding="utf-8")
    commands = re.findall(r"`factory (appforge [^`]+ --json)`", text)
    assert len(commands) == 2
    for command in commands:
        assert main(shlex.split(command)) == 0, (command, capsys.readouterr())


def test_doc_example_blocks_run_in_order(tmp_path: Path, monkeypatch, capsys) -> None:
    import re
    import shlex

    doc = (
        Path(__file__).resolve().parents[1] / "docs" / "APPFORGE_EVIDENCE_KIT.md"
    ).read_text(encoding="utf-8")
    blocks = re.findall(
        r"```powershell\n(factory appforge (?:init|kit|next) .*?)```",
        doc,
        flags=re.S,
    )
    assert len(blocks) >= 2
    monkeypatch.chdir(tmp_path)
    for block in blocks:
        argv = shlex.split(
            block.replace("`\n", " ").replace("<40-character-commit-sha>", "d" * 40)
        )
        assert main(argv[1:]) == 0, (block, capsys.readouterr())


def test_bad_source_commit_is_rejected_before_anything_is_written(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-1", commit="abc")) != 0
    assert "APPFORGE_INIT_COMMIT_INVALID" in capsys.readouterr().err
    assert not (tmp_path / ".factory/appforge/init-1").exists()
    assert main(_init_args(".factory/appforge/init-1")) == 0


def test_source_commit_defaults_to_head_of_a_clean_checkout(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    import subprocess

    from factoryline.appforge_evidence_kit import resolve_source_commit

    with pytest.raises(RevenueForgeError) as missing:
        resolve_source_commit(tmp_path, None)
    assert missing.value.code == "APPFORGE_INIT_COMMIT_REQUIRED"
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@e",
    }
    for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
        subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            check=True,
            env={**__import__("os").environ, **env},
        )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True
    ).stdout.strip()
    assert resolve_source_commit(tmp_path, None) == (head, True)
    assert resolve_source_commit(tmp_path, head.upper()) == (head, False)
    monkeypatch.chdir(tmp_path)
    assert main(_init_args(".factory/appforge/init-7", commit=None)) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert (
        receipt["candidate"]["source_commit"] == head
        and receipt["source_commit_derived"] is True
    )
    (tmp_path / "dirty.txt").write_text("x", encoding="utf-8")
    with pytest.raises(RevenueForgeError) as dirty:
        resolve_source_commit(tmp_path, None)
    assert dirty.value.code == "APPFORGE_INIT_COMMIT_REQUIRED"


def test_kit_pre_shapes_every_quality_check_and_store_capture(tmp_path: Path) -> None:
    from factoryline.appforge_evidence_kit import (
        IPAD_JOURNEYS,
        IPHONE_JOURNEYS,
        _capture_placeholders,
        _check_placeholders,
    )
    from factoryline.appforge_quality_audit import (
        CONDITIONAL_CHECKS,
        DESIGN_CHECKS,
        STACK_CHECKS,
    )

    checks = _check_placeholders()
    assert [row["id"] for row in checks] == [
        *DESIGN_CHECKS,
        *STACK_CHECKS,
        *CONDITIONAL_CHECKS,
    ]
    assert all(
        row["status"] != "passed" and "REPLACE_WITH" in row["artifact_sha256"]
        for row in checks
    )
    captures = _capture_placeholders()
    assert len(captures) == len(IPHONE_JOURNEYS) + len(IPAD_JOURNEYS)
    assert all(row["sha256"].startswith("REPLACE_WITH") for row in captures)


def test_dirty_checkout_refusal_names_the_paths_and_the_factory_output_cause() -> None:
    from factoryline.appforge_evidence_kit import _dirty_hint

    from types import SimpleNamespace

    def porcelain(text: str) -> SimpleNamespace:
        return SimpleNamespace(stdout=text, returncode=0)

    hint = _dirty_hint(porcelain("?? .factory/ops/\n"))
    assert (
        ".factory/ops/" in hint and "--source-commit" in hint and ".gitignore" in hint
    )
    other = _dirty_hint(porcelain(" M app.py\n?? a\n?? b\n?? c\n"))
    assert "app.py" in other and "..." in other and ".gitignore" not in other
    assert (
        _dirty_hint(None) == ""
        and _dirty_hint(SimpleNamespace(stdout="?? x", returncode=1)) == ""
    )


def test_refusals_name_the_offending_path(tmp_path: Path) -> None:
    from factoryline.revenueforge import _artifact_local, _local, _with_path

    with pytest.raises(RevenueForgeError) as missing:
        _artifact_local(tmp_path, Path("eas.json"), "APPFORGE_EAS")
    assert (
        missing.value.path == "eas.json"
        and str(missing.value) == "input must be a regular workspace file"
    )
    with pytest.raises(RevenueForgeError) as outside:
        _local(tmp_path, Path("../x.json"))
    assert outside.value.path == "../x.json"
    assert _with_path(RevenueForgeError("C", "m"), "p").path == "p"


def _sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def _write_appforge_fastlane_capture(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate_appforge_fastlane_capture(root: Path) -> tuple[dict[str, str], Path]:
    candidate = {
        "bundle_identifier": "com.example.app",
        "version": "1.2.3",
        "build_number": "42",
        "source_commit": "a" * 40,
    }
    return candidate, _write_appforge_fastlane_capture(
        root / "candidate.json", {"schema": CANDIDATE_SCHEMA, "candidate": candidate}
    )


def _sealed(root: Path, name: str, core: dict[str, object]) -> Path:
    return _write_appforge_fastlane_capture(
        root / name, {**core, "receipt_sha256": _sha(core)}
    )


def _receipts(
    root: Path, candidate: dict[str, str]
) -> tuple[Path, Path, list[dict[str, str]]]:
    matrix_core: dict[str, object] = {
        "schema": MATRIX_SCHEMA,
        "marker": "APPFORGE_SURFACE_MATRIX_WRITTEN",
        "candidate": candidate,
        "scenarios": [
            {"platform": "iphone", "configuration": "default appearance"},
            {"platform": "ipad", "configuration": "Split View / compact width"},
        ],
    }
    matrix = _sealed(root, "surface-matrix.json", matrix_core)
    scenes = [
        {"set_id": "iphone", "capture_id": "home", "journey": "Home"},
        {"set_id": "ipad_13", "capture_id": "workspace", "journey": "Workspace"},
    ]
    story_core: dict[str, object] = {
        "schema": STORY_SCHEMA,
        "marker": "APPFORGE_STOREFRONT_STORY_READY",
        "ok": True,
        "candidate": candidate,
        "scenes": scenes,
    }
    return matrix, _sealed(root, "storefront-story.json", story_core), scenes


def _fastlane_sources(
    root: Path, names: list[str], *, framing: str = "raw_only"
) -> None:
    (root / "fastlane").mkdir(exist_ok=True)
    (root / "fastlane" / "Snapfile").write_text(
        'devices(["iPhone 17 Pro Max", "iPad Pro 13-inch (M4)"])\n'
        'languages(["en-US"])\n'
        'scheme("ExampleUITests")\n'
        'output_directory("./fastlane/screenshots")\n'
        "clear_previous_screenshots(true)\n"
        "override_status_bar(true)\n"
        "stop_after_first_error(true)\n",
        encoding="utf-8",
    )
    action = (
        "capture_screenshots"
        if framing == "raw_only"
        else "capture_screenshots\n  frame_screenshots"
    )
    (root / "fastlane" / "Fastfile").write_text(
        f"lane :appforge_capture do\n  {action}\nend\n", encoding="utf-8"
    )
    (root / "AppForgeScreenshots.swift").write_text(
        "import XCTest\nfinal class Screenshots: XCTestCase {\n"
        "let app = XCUIApplication()\noverride func setUp() { continueAfterFailure = false; setupSnapshot(app); app.launch() }\n"
        + "\n".join(
            f'func test{index}() {{ snapshot("{name}") }}'
            for index, name in enumerate(names)
        )
        + "\n}\n",
        encoding="utf-8",
    )


def _contract(
    root: Path,
    candidate: dict[str, str],
    matrix: Path,
    story: Path,
    scenes: list[dict[str, str]],
    *,
    framing: str = "raw_only",
) -> Path:
    captures = [
        {
            "set_id": scene["set_id"],
            "capture_id": scene["capture_id"],
            "snapshot_name": f"{index + 1:02d}-{scene['capture_id'].title()}",
        }
        for index, scene in enumerate(scenes)
    ]
    value = {
        "schema": CONTRACT_SCHEMA,
        "candidate": candidate,
        "surface_matrix_receipt_sha256": json.loads(matrix.read_text(encoding="utf-8"))[
            "receipt_sha256"
        ],
        "storefront_story_receipt_sha256": json.loads(
            story.read_text(encoding="utf-8")
        )["receipt_sha256"],
        "fastlane": {
            "snapfile_path": "fastlane/Snapfile",
            "fastfile_path": "fastlane/Fastfile",
            "ui_test_path": "AppForgeScreenshots.swift",
            "capture_lane": "appforge_capture",
            "framing": framing,
        },
        "captures": captures,
    }
    return _write_appforge_fastlane_capture(root / "capture-contract.json", value)


def test_fastlane_capture_contract_seals_sources_and_exact_story_coverage(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    names = ["01-Home", "02-Workspace"]
    _fastlane_sources(tmp_path, names)
    receipt = create_fastlane_capture_contract(
        tmp_path,
        candidate_path,
        matrix,
        story,
        _contract(tmp_path, candidate, matrix, story, scenes),
        Path(".factory/appforge/fastlane-capture.json"),
    )
    assert receipt["marker"] == "APPFORGE_FASTLANE_CAPTURE_READY"
    assert receipt["capture_mode"] == "fastlane_snapshot_capture_only"
    assert receipt["sources"]["snapfile"]["settings"]["override_status_bar"] is True
    assert receipt["sources"]["fastfile"]["capture_only"] is True
    assert receipt["authority"]["fastlane_execution"] is False
    assert receipt["windows_operation"]["local_preflight_supported"] is True
    assert (
        receipt["windows_operation"]["external_execution_requires_macos_xcode"] is True
    )
    assert fastlane_capture_projection(tmp_path)["latest"]["capture_count"] == 2
    graph = graph_ops_snapshot(tmp_path)
    assert graph["facts"]["appforge_fastlane_capture_current_count"] == 1
    assert graph["facts"]["appforge_fastlane_capture_invalid_count"] == 0


def test_fastlane_capture_contract_never_overwrites_sealed_receipt(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home", "02-Workspace"])
    out = Path(".factory/appforge/fastlane-capture.json")
    create_fastlane_capture_contract(
        tmp_path,
        candidate_path,
        matrix,
        story,
        _contract(tmp_path, candidate, matrix, story, scenes),
        out,
    )

    with pytest.raises(RevenueForgeError, match="destination already exists"):
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            _contract(tmp_path, candidate, matrix, story, scenes),
            out,
        )


def test_fastlane_capture_contract_cli_writes_only_local_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home", "02-Workspace"])
    contract = _contract(tmp_path, candidate, matrix, story, scenes)
    assert (
        main(
            [
                "revenue",
                "appforge-fastlane-capture",
                "--root",
                str(tmp_path),
                "--candidate",
                str(candidate_path),
                "--surface-matrix",
                str(matrix),
                "--storefront-story",
                str(story),
                "--contract",
                str(contract),
                "--out",
                ".factory/appforge/cli-fastlane-capture.json",
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"]
        == "APPFORGE_FASTLANE_CAPTURE_READY"
    )


def test_fastlane_capture_contract_rejects_missing_snapshot_and_coverage_drift(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home"])
    contract = _contract(tmp_path, candidate, matrix, story, scenes)
    with pytest.raises(RevenueForgeError) as raised:
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            contract,
            Path(".factory/appforge/rejected.json"),
        )
    assert raised.value.code == "APPFORGE_FASTLANE_CAPTURE_UI_TEST_COVERAGE_MISSING"
    value = json.loads(contract.read_text(encoding="utf-8"))
    value["captures"] = value["captures"][:1]
    _write_appforge_fastlane_capture(contract, value)
    with pytest.raises(RevenueForgeError) as coverage:
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            contract,
            Path(".factory/appforge/coverage.json"),
        )
    assert coverage.value.code == "APPFORGE_FASTLANE_CAPTURE_COVERAGE_MISSING"


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (
            lambda root: (root / "fastlane" / "Fastfile").write_text(
                "lane :appforge_capture do\n  capture_screenshots\n  upload_to_app_store\nend\n",
                encoding="utf-8",
            ),
            "APPFORGE_FASTLANE_CAPTURE_LANE_INVALID",
        ),
        (
            lambda root: (root / "fastlane" / "Snapfile").write_text(
                'devices(["iPhone 17 Pro Max", "iPad Pro 13-inch (M4)"])\n',
                encoding="utf-8",
            ),
            "APPFORGE_FASTLANE_CAPTURE_SNAPFILE_INVALID",
        ),
        (
            lambda root: (root / "AppForgeScreenshots.swift").write_text(
                'setupSnapshot(app)\napp.launch()\ncontinueAfterFailure = true\nsnapshot("01-Home")\nsnapshot("02-Workspace")',
                encoding="utf-8",
            ),
            "APPFORGE_FASTLANE_CAPTURE_UI_TEST_INVALID",
        ),
    ],
)
def test_fastlane_capture_contract_fails_closed_on_unsafe_lane_or_weak_config(
    tmp_path: Path, mutate: object, code: str
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home", "02-Workspace"])
    mutate(tmp_path)  # type: ignore[operator]
    with pytest.raises(RevenueForgeError) as raised:
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            _contract(tmp_path, candidate, matrix, story, scenes),
            Path(".factory/appforge/unsafe.json"),
        )
    assert raised.value.code == code


@pytest.mark.parametrize(
    "source",
    [
        'password = "value"',
        'api_key("value")',
        'ENV["MATCH_PASSWORD"]',
    ],
)
def test_fastlane_capture_contract_rejects_credential_like_ruby_forms(
    tmp_path: Path, source: str
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home", "02-Workspace"])
    fastfile = tmp_path / "fastlane" / "Fastfile"
    fastfile.write_text(
        fastfile.read_text(encoding="utf-8").replace(
            "capture_screenshots", f"capture_screenshots\n  {source}"
        ),
        encoding="utf-8",
    )
    with pytest.raises(RevenueForgeError) as raised:
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            _contract(tmp_path, candidate, matrix, story, scenes),
            Path(".factory/appforge/secret.json"),
        )
    assert raised.value.code == "APPFORGE_FASTLANE_CAPTURE_SECRET_IN_SOURCE"


def test_fastlane_capture_contract_detects_unsafe_action_after_nested_block(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(
        tmp_path,
    )
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(tmp_path, ["01-Home", "02-Workspace"])
    (tmp_path / "fastlane" / "Fastfile").write_text(
        "lane :appforge_capture do\n  if true\n    capture_screenshots\n  end\n  upload_to_app_store\nend\n",
        encoding="utf-8",
    )
    with pytest.raises(RevenueForgeError) as raised:
        create_fastlane_capture_contract(
            tmp_path,
            candidate_path,
            matrix,
            story,
            _contract(tmp_path, candidate, matrix, story, scenes),
            Path(".factory/appforge/nested-unsafe.json"),
        )
    assert raised.value.code == "APPFORGE_FASTLANE_CAPTURE_LANE_INVALID"


def test_fastlane_capture_contract_allows_only_reviewed_framefile_lane(
    tmp_path: Path,
) -> None:
    candidate, candidate_path = _candidate_appforge_fastlane_capture(tmp_path)
    matrix, story, scenes = _receipts(tmp_path, candidate)
    _fastlane_sources(
        tmp_path, ["01-Home", "02-Workspace"], framing="reviewed_framefile"
    )
    receipt = create_fastlane_capture_contract(
        tmp_path,
        candidate_path,
        matrix,
        story,
        _contract(
            tmp_path, candidate, matrix, story, scenes, framing="reviewed_framefile"
        ),
        Path(".factory/appforge/framed-fastlane-capture.json"),
    )
    assert receipt["framing"] == "reviewed_framefile"


CANDIDATE = {
    "bundle_identifier": "app.example.calm",
    "version": "1.0",
    "build_number": "42",
    "source_commit": "abc123",
}


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _sha_appforge_storefront_story(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _write_appforge_storefront_story(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate_appforge_storefront_story(root: Path) -> Path:
    return _write_appforge_storefront_story(
        root / "candidate.json",
        {"schema": "factory.appforge.release-candidate.v1", "candidate": CANDIDATE},
    )


def _media(root: Path) -> Path:
    core = {
        "schema": "factory.appforge.store-media-receipt.v1",
        "marker": "APPFORGE_STORE_MEDIA_READY",
        "candidate": CANDIDATE,
        "media_sets": {
            "iphone": {"captures": [{"id": "phone-first", "journey": "first value"}]},
            "ipad": {
                "captures": [{"id": "ipad-workspace", "journey": "core workspace"}]
            },
        },
    }
    core["receipt_sha256"] = _sha_appforge_storefront_story(core)
    return _write_appforge_storefront_story(root / "store-media.json", core)


def _contract_appforge_storefront_story(
    root: Path, media: Path, *, headline: str = "Your calm workspace"
) -> Path:
    media_value = json.loads(media.read_text(encoding="utf-8"))
    return _write_appforge_storefront_story(
        root / "story.json",
        {
            "schema": CONTRACT_SCHEMA_appforge_storefront_story,
            "candidate": CANDIDATE,
            "store_media_receipt_sha256": media_value["receipt_sha256"],
            "scenes": [
                {
                    "set_id": "iphone",
                    "capture_id": "phone-first",
                    "story_beat": "mission",
                    "headline": headline,
                    "supporting_copy": "See the first useful next step.",
                    "claim_kind": "experience",
                    "evidence_refs": [],
                },
                {
                    "set_id": "ipad",
                    "capture_id": "ipad-workspace",
                    "story_beat": "agency",
                    "headline": "Work with context",
                    "supporting_copy": "Open the work that matters without losing your place.",
                    "claim_kind": "feature",
                    "evidence_refs": ["evidence-reference.md"],
                },
            ],
        },
    )


def _evidence(root: Path, contract: Path) -> Path:
    (root / "evidence-reference.md").write_text(
        "Local feature walkthrough reference.", encoding="utf-8"
    )
    return _write_appforge_storefront_story(
        root / "evidence.json",
        {
            "schema": EVIDENCE_SCHEMA,
            "candidate": CANDIDATE,
            "contract_sha256": hashlib.sha256(contract.read_bytes()).hexdigest(),
            "review": {
                "reviewed_by": "Product Owner",
                "confirmed_at": "2026-09-02T12:00:00Z",
                "storyboard_truth": True,
                "claims_checked": True,
            },
        },
    )


def test_storefront_story_binds_every_capture_to_one_reviewed_scene(
    tmp_path: Path, capsys
) -> None:
    candidate = _candidate_appforge_storefront_story(tmp_path)
    media = _media(tmp_path)
    contract = _contract_appforge_storefront_story(tmp_path, media)
    evidence = _evidence(tmp_path, contract)

    receipt = verify_storefront_story(
        tmp_path,
        candidate,
        media,
        contract,
        evidence,
        Path(".factory/appforge/storefront-story.json"),
    )

    assert receipt["schema"] == RECEIPT_SCHEMA
    assert receipt["marker"] == "APPFORGE_STOREFRONT_STORY_READY"
    assert len(receipt["scenes"]) == 2
    assert receipt["authority"]["app_store_connect_write"] is False
    assert storefront_story_projection(tmp_path)["current_count"] == 1
    assert (
        main(
            [
                "revenue",
                "appforge-storefront-story",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--store-media",
                "store-media.json",
                "--contract",
                "story.json",
                "--evidence",
                "evidence.json",
                "--out",
                ".factory/appforge/cli-storefront-story.json",
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"]
        == "APPFORGE_STOREFRONT_STORY_READY"
    )


def test_storefront_story_blocks_unsourced_marketing_claim(tmp_path: Path) -> None:
    candidate = _candidate_appforge_storefront_story(tmp_path)
    media = _media(tmp_path)
    contract = _contract_appforge_storefront_story(
        tmp_path, media, headline="Guaranteed to save 3 days"
    )
    evidence = _evidence(tmp_path, contract)

    receipt = verify_storefront_story(
        tmp_path,
        candidate,
        media,
        contract,
        evidence,
        Path(".factory/appforge/storefront-story.json"),
    )

    assert receipt["marker"] == "APPFORGE_STOREFRONT_STORY_BLOCKED"
    assert receipt["findings"][0]["code"] == "APPFORGE_STOREFRONT_STORY_UNSOURCED_CLAIM"
