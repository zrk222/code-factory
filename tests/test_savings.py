"""Regression coverage for savings, savings decimal exactness."""

from __future__ import annotations

import json
import pathlib
import tempfile

import pytest

from factoryline.cli import main
from factoryline.savings import (
    PROVIDER_USAGE_SCHEMA,
    SavingsError,
    export_public_savings_report,
    public_savings_report,
    record_savings_pair,
)


def test_equivalent_token_delta_keeps_unknown_zero_and_negative_distinct():
    from factoryline.savings import equivalent_token_counts, equivalent_token_delta

    row = {
        "equivalence": {"asserted": True, "evidence_sha256": "a" * 64},
        "baseline": {"tokens": 10},
        "factory": {"tokens": 11},
    }
    assert equivalent_token_counts(row) == (10, 11)
    assert equivalent_token_delta(row) == -1
    row["factory"]["tokens"] = 10
    assert equivalent_token_delta(row) == 0
    for unusable in (None, True, -1, "10"):
        row["factory"]["tokens"] = unusable
        assert equivalent_token_counts(row) is None
        assert equivalent_token_delta(row) is None
    row["factory"]["tokens"] = 0
    row["equivalence"]["asserted"] = False
    assert equivalent_token_delta(row) is None


def test_register_savings_cli_rejects_two_sources_for_the_same_arm():
    from argparse import ArgumentParser

    from factoryline.savings import register_savings_cli

    parser = ArgumentParser()
    register_savings_cli(parser.add_subparsers(dest="cmd"))
    command = [
        "savings",
        "record",
        "run",
        "--baseline-elapsed-ms",
        "100",
        "--factory-elapsed-ms",
        "95",
        "--baseline-usage-json",
        "baseline.json",
    ]
    assert parser.parse_args([*command, "--factory-tokens", "5"]).factory_tokens == 5
    with pytest.raises(SystemExit, match="2"):
        parser.parse_args([*command, "--baseline-tokens", "10"])


def test_exact_pair_computes_signed_time_token_and_cost_savings(tmp_path):
    evidence = tmp_path / "validation.json"
    evidence.write_text('{"equivalent": true}', encoding="utf-8")
    result = record_savings_pair(
        tmp_path,
        "checkout-2026-07-25",
        {"elapsed_ms": 600_000, "tokens": 12_000, "cost_usd": 6.0},
        {"elapsed_ms": 300_000, "tokens": 8_000, "cost_usd": 4.0},
        equivalent_outcome=True,
        evidence=evidence,
    )
    assert result["savings"]["time_saved_ms"] == 300_000
    assert result["savings"]["time_savings_rate"] == 0.5
    assert result["savings"]["tokens_saved"] == 4_000
    assert result["savings"]["cost_saved_usd"] == 2.0
    assert result["savings"]["productivity_gain_rate"] == 1.0
    assert result["equivalence"]["evidence_sha256"]
    assert "PRODUCTIVITY_GAIN_EXACT" in result["markers"]


def test_productivity_is_withheld_without_equivalence_and_unknowns_remain_null(
    tmp_path,
):
    result = record_savings_pair(
        tmp_path,
        "unknown-fields",
        {"elapsed_ms": 2000},
        {"elapsed_ms": 1000},
    )
    assert result["savings"]["tokens_saved"] is None
    assert result["savings"]["cost_saved_usd"] is None
    assert result["savings"]["productivity_gain_rate"] is None
    assert "UNKNOWN_PAIR_FIELD_PRESERVED" in result["markers"]
    assert "PRODUCTIVITY_GAIN_WITHHELD" in result["markers"]


def test_negative_savings_are_visible_and_never_clamped(tmp_path):
    evidence = tmp_path / "same.txt"
    evidence.write_text("same accepted output", encoding="utf-8")
    result = record_savings_pair(
        tmp_path,
        "regression",
        {"elapsed_ms": 100, "tokens": 10, "cost_usd": 1},
        {"elapsed_ms": 200, "tokens": 20, "cost_usd": 2},
        equivalent_outcome=True,
        evidence=evidence,
    )
    assert result["savings"]["time_saved_ms"] == -100
    assert result["savings"]["tokens_saved"] == -10
    assert result["savings"]["productivity_gain_rate"] == -0.5
    report = public_savings_report(tmp_path)
    assert report["time"]["saved_total"] == -100
    assert report["tokens"]["saved_total"] == -10
    assert "SAVINGS_NEGATIVE_VISIBLE" in report["markers"]


def test_pair_validation_overwrite_and_evidence_fail_closed(tmp_path):
    with pytest.raises(SavingsError, match="pair id"):
        record_savings_pair(tmp_path, "../bad", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    record_savings_pair(tmp_path, "one", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    with pytest.raises(SavingsError) as error:
        record_savings_pair(tmp_path, "one", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    assert error.value.code == "PAIR_OVERWRITE_REFUSED"
    with pytest.raises(SavingsError) as error:
        record_savings_pair(
            tmp_path,
            "two",
            {"elapsed_ms": 1},
            {"elapsed_ms": 1},
            equivalent_outcome=True,
            evidence=tmp_path / "missing",
        )
    assert error.value.code == "EQUIVALENCE_EVIDENCE_REQUIRED"


def test_public_report_is_aggregate_safe_and_exported_atomically(tmp_path):
    evidence = tmp_path / "private-evidence.json"
    evidence.write_text("same", encoding="utf-8")
    record_savings_pair(
        tmp_path,
        "private-feature-name",
        {"elapsed_ms": 100, "tokens": 50},
        {"elapsed_ms": 80, "tokens": 40},
        equivalent_outcome=True,
        evidence=evidence,
    )
    report = public_savings_report(tmp_path)
    assert report["pairs"] == 1
    assert report["time"]["saved_total"] == 20
    assert report["tokens"]["weighted_savings_rate"] is None
    encoded = json.dumps(report)
    for private in (
        "private-feature-name",
        str(tmp_path),
        "private-evidence",
        "evidence_sha256",
        "pair_id",
    ):
        assert private not in encoded
    output = tmp_path / "public.json"
    assert export_public_savings_report(tmp_path, output) == output.resolve()
    assert (
        json.loads(output.read_text(encoding="utf-8"))["schema"]
        == "factory.savings-report.public.v1"
    )


def _equivalent_pairs(root, count):
    evidence = root / "evidence.json"
    evidence.write_text("same", encoding="utf-8")
    for index in range(count):
        record_savings_pair(
            root,
            f"pair-{index}",
            {"elapsed_ms": 100, "tokens": 50},
            {"elapsed_ms": 80, "tokens": 40},
            equivalent_outcome=True,
            evidence=evidence,
        )
    return public_savings_report(root)


def test_public_rates_are_withheld_below_twenty_pairs(tmp_path):
    report = _equivalent_pairs(tmp_path, 19)
    rates = (
        report["tokens"]["weighted_savings_rate"],
        report["productivity"]["gain_rate"],
    )
    assert rates == (None, None)
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" in report["markers"]


def test_public_rates_publish_at_twenty_pairs(tmp_path):
    report = _equivalent_pairs(tmp_path, 20)
    rates = (
        report["tokens"]["weighted_savings_rate"],
        report["productivity"]["gain_rate"],
    )
    assert rates == (0.2, 0.25)
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" not in report["markers"]


def test_withheld_marker_follows_each_metric_not_the_row_count(tmp_path):
    for index in range(20):
        record_savings_pair(
            tmp_path,
            f"pair-{index}",
            {"elapsed_ms": 100, "cost_usd": 1.0 if index < 5 else None},
            {"elapsed_ms": 80, "cost_usd": 0.5 if index < 5 else None},
        )
    report = public_savings_report(tmp_path)
    assert (report["pairs"], report["cost_usd"]["exact_pairs"]) == (20, 5)
    assert report["cost_usd"]["weighted_savings_rate"] is None
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" in report["markers"]


def test_public_productivity_needs_equivalence_and_the_pair_floor():
    from factoryline.savings import _public_productivity

    assert _public_productivity([]) == {
        "exact_pairs": 0,
        "coverage_rate": None,
        "gain_rate": None,
        "reason": "At least 20 equivalent-outcome pairs are required.",
    }


def test_savings_cli_records_and_exports_exact_pair(tmp_path, capsys):
    assert (
        main(
            [
                "savings",
                "record",
                "cli-pair",
                "--root",
                str(tmp_path),
                "--baseline-elapsed-ms",
                "1000",
                "--factory-elapsed-ms",
                "750",
                "--baseline-tokens",
                "100",
                "--factory-tokens",
                "80",
                "--json",
            ]
        )
        == 0
    )
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["marker"] == "SAVINGS_PAIR_RECEIPTED"
    assert recorded["savings"]["time_saved_ms"] == 250
    output = tmp_path / "sample.json"
    assert (
        main(["savings", "report", "--root", str(tmp_path), "--out", str(output)]) == 0
    )
    assert json.loads(output.read_text(encoding="utf-8"))["tokens"]["saved_total"] == 20


def test_savings_cli_refuses_unproven_equivalence(tmp_path, capsys):
    assert (
        main(
            [
                "savings",
                "record",
                "invalid",
                "--root",
                str(tmp_path),
                "--baseline-elapsed-ms",
                "100",
                "--factory-elapsed-ms",
                "50",
                "--equivalent-outcome",
                "--json",
            ]
        )
        == 2
    )
    failure = json.loads(capsys.readouterr().err)
    assert failure["code"] == "EQUIVALENCE_EVIDENCE_REQUIRED"


def test_savings_cli_compares_exact_usage_files_and_keeps_their_digests(
    tmp_path, capsys
):
    from hashlib import sha256

    from factoryline.run_metrics import RUN_SCHEMA

    baseline = tmp_path / "baseline.json"
    factory = tmp_path / "factory.json"
    usage = {"quality": "exact", "model_calls": 4, "tokens_in": 350, "tokens_out": 150}
    baseline.write_text(
        json.dumps({**usage, "private": "private baseline prompt"}), encoding="utf-8"
    )
    factory.write_text(
        json.dumps({"schema": RUN_SCHEMA, "usage": {**usage, "tokens_in": 90}}),
        encoding="utf-8",
    )
    proof = tmp_path / "comparison.txt"
    proof.write_text("Same assertions passed in both runs.", encoding="utf-8")
    args = [
        "savings",
        "record",
        "usage-compare",
        "--root",
        str(tmp_path),
        "--baseline-elapsed-ms",
        "100",
        "--factory-elapsed-ms",
        "100",
        "--baseline-usage-json",
        str(baseline),
        "--factory-usage-json",
        str(factory),
        "--equivalent-outcome",
        "--evidence",
        str(proof),
        "--json",
    ]
    assert main(args) == 0
    output = capsys.readouterr().out
    receipt = json.loads(output)
    assert receipt["savings"]["tokens_saved"] == 260
    assert (
        receipt["baseline"]["usage"]["source_sha256"]
        == sha256(baseline.read_bytes()).hexdigest()
    )
    assert receipt["factory"]["usage"]["tokens_in"] == 90
    assert "private baseline prompt" not in output
    baseline.write_text(json.dumps({**usage, "quality": "estimated"}), encoding="utf-8")
    assert main([*args, "--replace"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "USAGE_INVALID"

    baseline.write_text(json.dumps({**usage, "total_tokens": 499}), encoding="utf-8")
    assert main([*args, "--replace"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "USAGE_INVALID"
    assert main(["savings", "report", "--root", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tokens"]["saved_total"] == 260


@pytest.mark.parametrize(
    ("provider", "usage"),
    [
        (
            "openai",
            {
                "input_tokens": 350,
                "output_tokens": 150,
                "total_tokens": 500,
                "input_tokens_details": {"cached_tokens": 200},
                "output_tokens_details": {"reasoning_tokens": 50},
            },
        ),
        (
            "openai",
            {
                "prompt_tokens": 350,
                "completion_tokens": 150,
                "total_tokens": 500,
                "prompt_tokens_details": {"cached_tokens": 200},
            },
        ),
        (
            "anthropic",
            {
                "input_tokens": 100,
                "output_tokens": 150,
                "cache_read_input_tokens": 200,
                "cache_creation_input_tokens": 50,
            },
        ),
    ],
)
def test_savings_counts_provider_usage_once(tmp_path, provider, usage):
    source = tmp_path / "usage.json"
    source.write_text(
        json.dumps(
            {
                "schema": PROVIDER_USAGE_SCHEMA,
                "quality": "exact",
                "provider": provider,
                "model_calls": 2,
                "usage": {**usage, "prompt": "private prompt"},
                "api_key": "private credential",
                "cost_usd": 0.24,
            }
        ),
        encoding="utf-8",
    )
    evidence = tmp_path / "compare.txt"
    evidence.write_text("Equivalent fixture output", encoding="utf-8")
    pair = record_savings_pair(
        tmp_path,
        "provider",
        {"elapsed_ms": 100, "tokens": 500},
        {"elapsed_ms": 80},
        equivalent_outcome=True,
        evidence=evidence,
        factory_usage=source,
    )
    assert pair["factory"]["tokens"] == 500
    assert pair["factory"]["usage"]["tokens_in"] == 350
    assert pair["factory"]["usage"]["tokens_out"] == 150
    assert pair["factory"]["usage"]["model_calls"] == 2
    assert pair["factory"]["cost_usd"] == 0.24
    assert pair["savings"]["tokens_saved"] == 0
    encoded = json.dumps(pair)
    assert "private prompt" not in encoded and "private credential" not in encoded
    assert '"api_key"' not in encoded and '"prompt"' not in encoded


@pytest.mark.parametrize("hits,misses", [(0, 350), (200, 150), (350, 0), (None, None)])
def test_deepseek_cache_is_a_partition_not_a_discount(tmp_path, hits, misses):
    data = {
        "prompt_tokens": 350,
        "completion_tokens": 150,
        "total_tokens": 500,
        "completion_tokens_details": {"reasoning_tokens": 100},
    }
    if hits is not None:
        data.update(prompt_cache_hit_tokens=hits, prompt_cache_miss_tokens=misses)
    source = tmp_path / "usage.json"

    def compare():
        source.write_text(
            json.dumps(
                {
                    "schema": PROVIDER_USAGE_SCHEMA,
                    "quality": "exact",
                    "provider": "deepseek",
                    "model_calls": 1,
                    "usage": data,
                    "messages": ["never print"],
                }
            )
        )
        return record_savings_pair(
            tmp_path,
            "deepseek",
            {"elapsed_ms": 100, "tokens": 500},
            {"elapsed_ms": 80},
            factory_usage=source,
            replace=True,
        )

    pair = compare()
    usage = pair["factory"]["usage"]
    assert usage.get("prompt_cache_hit_tokens") == hits
    assert usage.get("prompt_cache_miss_tokens") == misses
    assert pair["factory"]["tokens"] == 500 and pair["savings"]["tokens_saved"] == 0
    assert pair["factory"]["cost_usd"] is None and "never print" not in json.dumps(pair)
    if hits is None:
        data["prompt_cache_hit_tokens"] = 1
    else:
        data["prompt_cache_hit_tokens"] = hits + 1
    with pytest.raises(SavingsError, match="must equal|must be"):
        compare()
    data.update(
        prompt_cache_hit_tokens=350,
        prompt_cache_miss_tokens=0,
        prompt_tokens_details={"cached_tokens": 349},
    )
    with pytest.raises(SavingsError, match="conflicts"):
        compare()
    data.update(prompt_cache_miss_tokens=False)
    with pytest.raises(SavingsError, match="must be"):
        compare()


@pytest.mark.parametrize(
    ("provider", "changes", "message"),
    [
        ("openai", {"total_tokens": 499}, "must equal"),
        ("openai", {"total_tokens": None}, "total_tokens must be"),
        ("openai", {"output_tokens": True}, "output_tokens must be"),
        ("openai", {"prompt_tokens": 350}, "mixes OpenAI"),
        ("openai", {"input_tokens_details": {"cached_tokens": 351}}, "exceeds"),
        ("openai", {"output_tokens_details": []}, "must be an object"),
        (
            "anthropic",
            {"cache_read_input_tokens": -1},
            "cache_read_input_tokens must be",
        ),
        ("anthropic", {"cache_read_input_tokens": 20}, "must equal"),
        ("unknown", {}, "must identify"),
    ],
)
def test_savings_rejects_invalid_provider_usage(tmp_path, provider, changes, message):
    source = tmp_path / "usage.json"
    source.write_text(
        json.dumps(
            {
                "schema": PROVIDER_USAGE_SCHEMA,
                "quality": "exact",
                "provider": provider,
                "model_calls": 1,
                "usage": {
                    "input_tokens": 350,
                    "output_tokens": 150,
                    "total_tokens": 500,
                    **changes,
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SavingsError, match=message) as problem:
        record_savings_pair(
            tmp_path,
            "provider",
            {"elapsed_ms": 100},
            {"elapsed_ms": 80},
            factory_usage=source,
        )
    assert problem.value.code == "USAGE_INVALID"
    assert not (tmp_path / ".factory" / "savings" / "provider.json").exists()


def _rec(baseline_cost, factory_cost, **kw):
    root = pathlib.Path(tempfile.mkdtemp())
    ev = root / "e.txt"
    ev.write_text("identical outcome")
    return record_savings_pair(
        root,
        "pair-x",
        {"elapsed_ms": 1000, "tokens": 500, "cost_usd": baseline_cost},
        {"elapsed_ms": 400, "tokens": 200, "cost_usd": factory_cost},
        equivalent_outcome=True,
        evidence=ev,
        **kw,
    )["savings"]


def test_cost_saved_has_no_float_artifact():
    assert _rec(0.10, 0.04)["cost_saved_usd"] == 0.06


def test_cost_saved_repr_is_clean():
    # The receipt is serialized and read by humans; repr must not leak binary noise.
    assert repr(_rec(0.10, 0.04)["cost_saved_usd"]) == "0.06"


def test_micro_costs_survive():
    # LLM costs are frequently sub-cent. Fixing floats must not round them away.
    assert _rec(0.000015, 0.000009)["cost_saved_usd"] == 0.000006


def test_rate_has_no_float_artifact():
    assert _rec(0.30, 0.10)["cost_savings_rate"] == pytest.approx(2 / 3)
    assert repr(_rec(0.10, 0.04)["cost_savings_rate"]) == "0.6"


def test_negative_savings_preserved_exactly():
    s = _rec(0.04, 0.10)
    assert s["cost_saved_usd"] == -0.06
    assert repr(s["cost_saved_usd"]) == "-0.06"


@pytest.mark.parametrize("cost", [float("nan"), float("inf"), 10**400])
def test_cost_must_be_finite(cost):
    with pytest.raises(SavingsError, match="cost_usd must be finite") as problem:
        _rec(0.10, cost)
    assert problem.value.code == "COST_INVALID"
