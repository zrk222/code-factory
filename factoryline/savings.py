"""Exact paired savings receipts and publication-safe aggregates."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import hashlib
from functools import lru_cache
import json
from math import isfinite
import os
from pathlib import Path
import re
from threading import Lock
import time
from typing import Any

from .meter import (
    _counter_path,
    _usage_time,
    newest_local_brief,
    codex_output_rate,
    observe_output_rate,
)
from .run_metrics import RUN_SCHEMA, _atomic_json, _normalize_usage
from . import CodedError
from itertools import islice
import sqlite3


PAIR_SCHEMA = "factory.savings-pair.v1"
PROVIDER_USAGE_SCHEMA = "factory.provider-usage.v1"
PUBLIC_SCHEMA = "factory.savings-report.public.v1"
# No public percentage rests on fewer exact pairs than this. Totals stay visible:
# they are receipted sums, while a rate over a handful of pairs is not evidence.
PUBLIC_RATE_MIN_PAIRS = 20
PAIR_ID = re.compile(r"^[a-z\d][a-z\d._-]*$")
MAX_PAIR_ID_LENGTH = 80
MAX_PAIRS = 10_000
MAX_USAGE_BYTES = 1_048_576


class SavingsError(CodedError):
    """A typed invalid or conflicting savings observation."""


def register_savings_cli(commands) -> None:
    """Register the receipt and reporting commands from their owning module."""
    parser = commands.add_parser(
        "savings", help="record and report exact paired savings"
    )
    actions = parser.add_subparsers(dest="savings_cmd")
    record = actions.add_parser(
        "record", help="record one baseline-versus-Factory pair"
    )
    record.add_argument("pair_id")
    record.add_argument("--root", default=".")
    for side in ("baseline", "factory"):
        record.add_argument(f"--{side}-elapsed-ms", type=int, required=True)
        usage = record.add_mutually_exclusive_group()
        usage.add_argument(f"--{side}-tokens", type=int)
        usage.add_argument(
            f"--{side}-usage-json",
            type=Path,
            help="exact run usage, Assembly receipt, or provider usage export",
        )
        record.add_argument(f"--{side}-cost-usd", type=float)
    record.add_argument("--equivalent-outcome", action="store_true")
    record.add_argument("--evidence")
    record.add_argument("--replace", action="store_true")
    record.add_argument("--json", action="store_true")
    report = actions.add_parser("report", help="show or export aggregate-safe savings")
    report.add_argument("--root", default=".")
    report.add_argument("--out")
    report.add_argument("--json", action="store_true")


def _print_savings_record(a, payload: dict) -> None:
    if a.json:
        print(json.dumps(payload, indent=2))
        return
    values = payload["savings"]
    print("factory paired savings")
    print(f"pair          : {payload['pair_id']}")
    print(f"time saved    : {values['time_saved_ms']} ms")
    print(
        f"tokens saved  : {values['tokens_saved'] if values['tokens_saved'] is not None else 'unknown'}"
    )
    print(
        f"cost saved    : {values['cost_saved_usd'] if values['cost_saved_usd'] is not None else 'unknown'}"
    )
    print(
        f"productivity  : {values['productivity_gain_rate'] if values['productivity_gain_rate'] is not None else 'unknown'}"
    )
    print(f"receipt       : {payload['receipt']}")


def _positive_elapsed(value: dict[str, Any], label: str) -> int:
    elapsed = value.get("elapsed_ms")
    if not isinstance(elapsed, int) or isinstance(elapsed, bool) or elapsed <= 0:
        raise SavingsError(
            "ELAPSED_INVALID", f"{label}.elapsed_ms must be a positive integer"
        )

    return elapsed


def _optional_tokens(value: Any, label: str) -> int | None:
    if value is not None and (
        not isinstance(value, int) or isinstance(value, bool) or value < 0
    ):
        raise SavingsError(
            "TOKENS_INVALID", f"{label}.tokens must be a non-negative integer or null"
        )
    return value


def _optional_cost(value: Any, label: str) -> float | None:
    if value is not None and (
        not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0
    ):
        raise SavingsError(
            "COST_INVALID", f"{label}.cost_usd must be non-negative or null"
        )
    if value is None:
        return None
    try:
        cost = float(value)
    except OverflowError:
        cost = float("inf")
    if not isfinite(cost):
        raise SavingsError("COST_INVALID", f"{label}.cost_usd must be finite")
    return cost


def _usage_count(usage: dict, key: str, *, optional: bool = False) -> int:
    count = usage.get(key)
    if count is None and optional:
        return 0
    if type(count) is not int or count < 0:
        raise ValueError(f"usage.{key} must be a non-negative integer")
    return count


def _check_total(usage: dict, expected: int, *, required: bool = False) -> None:
    if (required or "total_tokens" in usage) and _usage_count(
        usage, "total_tokens"
    ) != expected:
        raise ValueError("usage.total_tokens must equal the input and output token sum")


def _check_subset(usage: dict, details_key: str, count_key: str, limit: int) -> None:
    details = usage.get(details_key)
    if details is None:
        return
    if not isinstance(details, dict):
        raise ValueError(f"usage.{details_key} must be an object")
    if _usage_count(details, count_key, optional=True) > limit:
        raise ValueError(f"usage.{details_key}.{count_key} exceeds its token total")


def _openai_usage_counts(usage: dict) -> tuple[int, int]:
    chat = "prompt_tokens" in usage or "completion_tokens" in usage
    if chat and ("input_tokens" in usage or "output_tokens" in usage):
        raise ValueError("usage mixes OpenAI Responses and Chat Completions counts")
    input_key, output_key = ("prompt", "completion") if chat else ("input", "output")
    tokens_in = _usage_count(usage, f"{input_key}_tokens")
    tokens_out = _usage_count(usage, f"{output_key}_tokens")
    _check_subset(usage, f"{input_key}_tokens_details", "cached_tokens", tokens_in)
    _check_subset(usage, f"{output_key}_tokens_details", "reasoning_tokens", tokens_out)
    return tokens_in, tokens_out


def _deepseek_cache(usage: dict) -> dict[str, int]:
    """Cache counts partition the prompt. They never add tokens or prove savings."""
    prompt = _usage_count(usage, "prompt_tokens")
    if not {"prompt_cache_hit_tokens", "prompt_cache_miss_tokens"}.intersection(usage):
        return {}
    hit = _usage_count(usage, "prompt_cache_hit_tokens")
    miss = _usage_count(usage, "prompt_cache_miss_tokens")
    if hit + miss != prompt:
        raise ValueError("DeepSeek cache hits plus misses must equal prompt_tokens")
    details = usage.get("prompt_tokens_details")
    if (
        isinstance(details, dict)
        and "cached_tokens" in details
        and _usage_count(details, "cached_tokens") != hit
    ):
        raise ValueError("cached_tokens conflicts with prompt_cache_hit_tokens")
    return {"prompt_cache_hit_tokens": hit, "prompt_cache_miss_tokens": miss}


def _provider_usage(value: dict) -> dict:
    usage = value.get("usage")
    if not isinstance(usage, dict):
        raise ValueError("provider usage must be an object")
    provider = value.get("provider")
    if provider in ("openai", "deepseek"):
        tokens_in, tokens_out = _openai_usage_counts(usage)
    elif provider == "anthropic":
        tokens_in = _usage_count(usage, "input_tokens") + sum(
            _usage_count(usage, key, optional=True)
            for key in ("cache_creation_input_tokens", "cache_read_input_tokens")
        )
        tokens_out = _usage_count(usage, "output_tokens")
    else:
        raise ValueError("provider usage must identify OpenAI, DeepSeek or Anthropic")
    _check_total(usage, tokens_in + tokens_out, required=provider != "anthropic")
    return {
        "quality": value.get("quality"),
        "model_calls": value.get("model_calls"),
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cost_usd": value.get("cost_usd"),
    }


def _read_usage(source: Path) -> dict[str, Any]:
    """Read an exact usage export or Assembly receipt without retaining its content."""
    try:
        with source.open("rb") as stream:
            raw = stream.read(MAX_USAGE_BYTES + 1)
        if len(raw) > MAX_USAGE_BYTES:
            raise ValueError("usage file exceeds 1 MiB")
        value = json.loads(raw.decode("utf-8-sig"))
        cache = {}
        if isinstance(value, dict):
            if value.get("schema") == RUN_SCHEMA:
                value = value.get("usage")
            elif value.get("schema") == PROVIDER_USAGE_SCHEMA:
                export, value = value, _provider_usage(value)
                if export["provider"] == "deepseek":
                    cache = _deepseek_cache(export["usage"])
        if value is None:
            raise ValueError("exact usage is missing")
        usage = _normalize_usage(value)
        _check_total(usage, usage["tokens_in"] + usage["tokens_out"])
    except (OSError, ValueError) as exc:
        raise SavingsError("USAGE_INVALID", str(exc)) from exc
    return {key: usage[key] for key in ("model_calls", "tokens_in", "tokens_out")} | {
        **cache,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "cost_usd": usage.get("cost_usd"),
    }


def _observation(
    value: dict[str, Any], label: str, usage_path: Path | None = None
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SavingsError("OBSERVATION_INVALID", f"{label} must be an object")
    tokens = value.get("tokens")
    cost = value.get("cost_usd")
    observed = {
        "elapsed_ms": _positive_elapsed(value, label),
        "tokens": _optional_tokens(tokens, label),
        "cost_usd": _optional_cost(cost, label),
    }
    if usage_path is None:
        return observed
    if tokens is not None:
        raise SavingsError("USAGE_CONFLICT", f"{label} accepts one token source")
    usage = _read_usage(usage_path)
    observed["tokens"] = usage["tokens_in"] + usage["tokens_out"]
    usage_cost = usage.pop("cost_usd")
    if observed["cost_usd"] is None:
        observed["cost_usd"] = _optional_cost(usage_cost, label)
    observed["usage"] = usage
    return observed


def _exact(value: Any) -> Any:
    """Lift a float to Decimal through str so 0.1 is exactly 0.1.

    Binary floats cannot represent most decimal cash amounts, so 0.10 - 0.04
    yields 0.060000000000000005. A savings receipt is a public auditable
    artifact; that artifact must not contain arithmetic noise it cannot defend.
    Ints are already exact and pass through untouched.
    """
    return Decimal(str(value)) if isinstance(value, float) else value


def _plain(value: Any) -> Any:
    """Return a JSON-native number. Decimals become floats, preserving type."""
    return float(value) if isinstance(value, Decimal) else value


def _ratio(numerator: Any, denominator: Any) -> float | None:
    """Divide exactly when possible. Returns None on a non-positive divisor."""
    if denominator is None or denominator <= 0:
        return None
    return float(_exact(numerator) / _exact(denominator))


def _delta(
    baseline: dict[str, Any], factory: dict[str, Any], key: str
) -> tuple[Any, Any]:
    before, after = baseline.get(key), factory.get(key)
    if before is None or after is None:
        return None, None
    saved = _exact(before) - _exact(after)
    return _plain(saved), _ratio(saved, before)


def _savings_dir(root: Path, *, create: bool = True) -> Path:
    directory = Path(root).resolve() / ".factory" / "savings"
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    return directory


def _evidence_digest(equivalent_outcome: bool, evidence: Path | None) -> str | None:
    if not equivalent_outcome:
        return None
    if evidence is None or not Path(evidence).is_file():
        raise SavingsError(
            "EQUIVALENCE_EVIDENCE_REQUIRED", "an existing evidence file is required"
        )
    return hashlib.sha256(Path(evidence).read_bytes()).hexdigest()


def _pair_markers(
    evidence_digest: str | None,
    values: tuple[Any, ...],
    has_unknown: bool,
) -> list[str]:
    markers = [
        "SAVINGS_RECORD_COMMAND",
        "PAIR_ID_VALIDATED",
        "SIGNED_DELTA_COMPUTED",
        "TIME_SAVINGS_RATE_EXACT",
        "SAVINGS_PAIR_RECEIPTED",
    ]
    markers.append(
        "EQUIVALENCE_EVIDENCE_HASHED"
        if evidence_digest
        else "PRODUCTIVITY_GAIN_WITHHELD"
    )
    if evidence_digest:
        markers.append("PRODUCTIVITY_GAIN_EXACT")
    if has_unknown:
        markers.append("UNKNOWN_PAIR_FIELD_PRESERVED")
    if any(value is not None and value < 0 for value in values):
        markers.append("SAVINGS_NEGATIVE_VISIBLE")
    return markers


def record_savings_pair(
    root: Path,
    pair_id: str,
    baseline: dict[str, Any],
    factory: dict[str, Any],
    *,
    equivalent_outcome: bool = False,
    evidence: Path | None = None,
    replace: bool = False,
    baseline_usage: Path | None = None,
    factory_usage: Path | None = None,
) -> dict[str, Any]:
    """Atomically record one exact baseline-versus-Factory observation."""
    if (
        not isinstance(pair_id, str)
        or len(pair_id) > MAX_PAIR_ID_LENGTH
        or not PAIR_ID.fullmatch(pair_id)
    ):
        raise SavingsError(
            "PAIR_ID_INVALID", "pair id must match [a-z0-9][a-z0-9._-]{0,79}"
        )
    before = _observation(baseline, "baseline", baseline_usage)
    after = _observation(factory, "factory", factory_usage)
    destination = _savings_dir(root) / f"{pair_id}.json"
    if destination.exists() and not replace:
        raise SavingsError(
            "PAIR_OVERWRITE_REFUSED", "pair already exists; pass --replace explicitly"
        )
    evidence_digest = _evidence_digest(equivalent_outcome, evidence)
    time_saved, time_rate = _delta(before, after, "elapsed_ms")
    tokens_saved, token_rate = _delta(before, after, "tokens")
    cost_saved, cost_rate = _delta(before, after, "cost_usd")
    productivity = (
        float(_exact(before["elapsed_ms"]) / _exact(after["elapsed_ms"]) - 1)
        if evidence_digest
        else None
    )
    markers = _pair_markers(
        evidence_digest,
        (time_saved, tokens_saved, cost_saved, productivity),
        tokens_saved is None or cost_saved is None,
    )
    receipt = {
        "schema": PAIR_SCHEMA,
        "marker": "SAVINGS_PAIR_RECEIPTED",
        "markers": markers,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "pair_id": pair_id,
        "baseline": before,
        "factory": after,
        "equivalence": {
            "asserted": bool(evidence_digest),
            "evidence_sha256": evidence_digest,
        },
        "savings": {
            "time_saved_ms": time_saved,
            "time_savings_rate": time_rate,
            "tokens_saved": tokens_saved,
            "token_savings_rate": token_rate,
            "cost_saved_usd": cost_saved,
            "cost_savings_rate": cost_rate,
            "productivity_gain_rate": productivity,
            "productivity_reason": None
            if productivity is not None
            else "Equivalent-outcome evidence is required.",
        },
    }
    _atomic_json(destination, receipt)
    receipt["receipt"] = str(destination)
    return receipt


def load_savings_pairs(root: Path) -> list[dict[str, Any]]:
    """Load at most 10000 valid pair receipts."""
    rows: list[dict[str, Any]] = []
    for path in sorted(_savings_dir(root, create=False).glob("*.json"))[:MAX_PAIRS]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and value.get("schema") == PAIR_SCHEMA:
            rows.append(value)
    return rows


def weekly_delta(row, age_days):
    """Count positive timings only for matched pairs from the last seven days."""
    counts = _equivalent_counts(row, "elapsed_ms") if 0 <= age_days <= 6 else None
    return counts[0] - counts[1] if counts and min(counts) > 0 else None


def _equivalent_counts(row, key):
    """Read a matched metric only for two runs backed by an equivalence digest."""
    equivalence = row.get("equivalence")
    if not isinstance(equivalence, dict) or equivalence.get("asserted") is not True:
        return None
    evidence = equivalence.get("evidence_sha256")
    if not isinstance(evidence, str) or not re.fullmatch(r"[a-f0-9]{64}", evidence):
        return None
    try:
        before = _optional_tokens(row["baseline"][key], "baseline")
        after = _optional_tokens(row["factory"][key], "factory")
    except (KeyError, TypeError, SavingsError):
        return None
    return (before, after) if before is not None and after is not None else None


def equivalent_token_counts(row: dict[str, Any]) -> tuple[int, int] | None:
    """Read observed token counts only when the ledger records equivalence."""
    return _equivalent_counts(row, "tokens")


def equivalent_token_delta(row: dict[str, Any]) -> int | None:
    """Return the signed difference for a measured equivalent-outcome pair."""
    counts = equivalent_token_counts(row)
    return counts[0] - counts[1] if counts is not None else None


def _metric(rows: list[dict[str, Any]], key: str, saved_key: str) -> dict[str, Any]:
    exact = [
        row
        for row in rows
        if row["baseline"].get(key) is not None and row["factory"].get(key) is not None
    ]
    before = _plain(
        sum((_exact(row["baseline"][key]) for row in exact), start=_exact(0))
    )
    after = _plain(sum((_exact(row["factory"][key]) for row in exact), start=_exact(0)))
    saved = _plain(
        sum((_exact(row["savings"][saved_key]) for row in exact), start=_exact(0))
    )
    return {
        "exact_pairs": len(exact),
        "coverage_rate": len(exact) / len(rows) if rows else None,
        "baseline_total": before if exact else None,
        "factory_total": after if exact else None,
        "saved_total": saved if exact else None,
        "weighted_savings_rate": _ratio(saved, before)
        if len(exact) >= PUBLIC_RATE_MIN_PAIRS
        else None,
        "rate_min_pairs": PUBLIC_RATE_MIN_PAIRS,
    }


def _public_productivity(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Productivity gain over equivalent-outcome pairs, withheld below the pair floor."""
    equivalent = [row for row in rows if row["equivalence"]["asserted"]]
    before = sum(row["baseline"]["elapsed_ms"] for row in equivalent)
    after = sum(row["factory"]["elapsed_ms"] for row in equivalent)
    enough = len(equivalent) >= PUBLIC_RATE_MIN_PAIRS and after > 0
    gain = float(_exact(before) / _exact(after) - 1) if enough else None
    return {
        "exact_pairs": len(equivalent),
        "coverage_rate": len(equivalent) / len(rows) if rows else None,
        "gain_rate": gain,
        "reason": None
        if gain is not None
        else f"At least {PUBLIC_RATE_MIN_PAIRS} equivalent-outcome pairs are required.",
    }


def public_savings_report(root: Path) -> dict[str, Any]:
    """Aggregate exact pairs without private identifiers, paths, or evidence digests."""
    rows = load_savings_pairs(root)
    productivity = _public_productivity(rows)
    report = {
        "schema": PUBLIC_SCHEMA,
        "marker": "SAVINGS_REPORT_AGGREGATE_SAFE",
        "markers": ["SAVINGS_REPORT_AGGREGATE_SAFE", "SAVINGS_BACKWARD_COMPATIBLE"],
        "pairs": len(rows),
        "time": _metric(rows, "elapsed_ms", "time_saved_ms"),
        "tokens": _metric(rows, "tokens", "tokens_saved"),
        "cost_usd": _metric(rows, "cost_usd", "cost_saved_usd"),
        "productivity": productivity,
    }
    gain = productivity["gain_rate"]
    if any(
        metric.get("saved_total") is not None and metric["saved_total"] < 0
        for metric in (report["time"], report["tokens"], report["cost_usd"])
    ) or (gain is not None and gain < 0):
        report["markers"].append("SAVINGS_NEGATIVE_VISIBLE")
    counts = [report[key]["exact_pairs"] for key in ("time", "tokens", "cost_usd")]
    if any(
        0 < count < PUBLIC_RATE_MIN_PAIRS
        for count in counts + [productivity["exact_pairs"]]
    ):
        report["markers"].append("SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS")
    return report


def export_public_savings_report(root: Path, output: Path) -> Path:
    """Atomically write a publication-safe paired savings report."""
    destination = Path(output).resolve()
    _atomic_json(destination, public_savings_report(root))
    return destination


class _LiveMeter:
    """A viewer's baseline survives reconnects without writing usage to the repo."""

    def __init__(self):
        self.started = datetime.now(timezone.utc).timestamp()
        self._lock = Lock()
        self._samples = {}

    def observe(self, source, amount):
        with self._lock:
            start, last = self._samples.get(source, (amount, amount))
            if amount < last:
                start = None  # A reset or lost receipt breaks session continuity.
            self._samples[source] = (start, amount)
            return str(amount - start) if start is not None else None

    def usage(self, views):
        host = views["host_usage"]
        native = views.get("native_usage")
        if host["action"] == "reported":
            return self.observe(
                "host", int(host["tokens_in"]) + int(host["tokens_out"])
            )
        if native and native["source"] != "claude":
            return self.observe(native["source"], int(native["tokens"]))
        return None


@lru_cache(maxsize=32)
def live_meter(root, app):
    """Keep concurrent worktrees and host scopes separate, including on reload."""
    return _LiveMeter()


class LivePairs:
    """Count actual paired receipts in one pass. Never subtract two ledger snapshots."""

    def __init__(self, started):
        # Read the clock as _LiveMeter does; time.time() can round to before started.
        self.started, self.now = started, datetime.now(timezone.utc).timestamp()
        self._all = [0, 0, 0]
        self._session = [0, 0, 0]

    def add(self, counts, created):
        """Accumulate each pair once and attribute dated observations to this viewer."""
        self._add(self._all, counts)
        try:
            if self.started <= _usage_time(created) <= self.now:
                self._add(self._session, counts)
        except (ValueError, TypeError, OverflowError, OSError):
            pass  # Undated historical pairs cannot be assigned to this session.

    @staticmethod
    def _add(totals, counts):
        totals[0] += 1
        totals[1] += counts[0]
        totals[2] += counts[1]

    @staticmethod
    def _summary(count, baseline, factory):
        return dict(
            pairs=count,
            without_factory_tokens=str(baseline) if count else None,
            with_factory_tokens=str(factory) if count else None,
            saved_tokens=str(baseline - factory) if count else None,
        )

    def all_pairs(self):
        """Return exact totals for all matched pairs recorded in this workspace."""
        return self._summary(*self._all)

    def session_pairs(self):
        """Return totals restricted to pairs measured since the viewer started."""
        return self._summary(*self._session)


def _context_directory(directory):
    folder = directory / "context"
    if (
        folder.resolve() != folder
        or getattr(folder.lstat(), "st_file_attributes", 0) & 0x400
    ):
        raise ValueError("Refusing linked context history")
    return folder


def _compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _context_digest(value):
    return hashlib.sha256(_compact(value).encode()).hexdigest()


def _context_created(path, count):
    if not path.exists():
        return datetime.now(timezone.utc).isoformat()
    if path.is_symlink() or path.stat().st_size > 1024:
        return None
    existing = json.loads(path.read_bytes())
    if not isinstance(existing, dict) or not _context_values(existing, path.stem):
        return None
    # A repeat refreshes Live without rewriting history. Only upgrade bytes to tokens.
    return existing["created_at"] if count and existing["unit"] == "bytes" else False


def _context_host(directory):
    from .factory_core.contracts import audit_scope

    app = os.getenv("FACTORY_LIVE_APP", "")
    for host, variable in (
        ("codex", "CODEX_THREAD_ID"),
        ("claude", "CLAUDE_CODE_SESSION_ID"),
    ):
        session = os.getenv(variable)
        if (
            session
            and app == host + "-" + hashlib.sha256(session.encode()).hexdigest()[:12]
        ):
            return app if directory.name == "live" + audit_scope(app)[0] else None
    return None


def record_context(directory, report, brief, *, count=None):
    """Measure a report projection locally. Persist only lengths and content hashes."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return
    try:
        full = _compact(report)
        short = brief if isinstance(brief, str) else _compact(brief)
        key = _context_digest(
            [hashlib.sha256(s.encode()).hexdigest() for s in (full, short)]
        )
        if directory.resolve() != directory:
            return
        (directory / "context").mkdir(exist_ok=True)
        path = _context_directory(directory) / (key + ".json")
        _write_context(path, full, short, count, _context_host(directory))
    except (OSError, TypeError, ValueError, KeyError, RecursionError, RuntimeError):
        return  # Optional measurements must never change the underlying check.


def _write_context(path, full, short, count, app):
    from .telemetry import _cached_tokenizer, install_totals

    count = count or (app and _cached_tokenizer())
    created = _context_created(path, count)
    if created or (created is False and app):
        size = count or (lambda text: len(text.encode()))
        row = dict(
            schema="factory.context-size.v1",
            key=path.stem,
            created_at=created,
            unit="tokens" if count else "bytes",
            full=size(full),
            brief=size(short),
        )
        if created:
            _atomic_json(path, dict(row, sha256=_context_digest(row)))
        if app and count:
            pair = path.stem, row["full"], row["brief"]
            install_totals(
                Path.home() / ".factoryline", app, None, [pair], live_event=True
            )
        elif app:
            install_totals(
                Path.home() / ".factoryline",
                app,
                None,
                byte_sizes=(row["full"], row["brief"]),
            )


def _context_values(row, stem):
    digest = row.pop("sha256", None)
    if row.get("schema") != "factory.context-size.v1" or row.get("key") != stem:
        return False
    return (
        row.get("unit") in ("tokens", "bytes")
        and all(
            type(row.get(k)) is int and 0 < row[k] <= 2**40 for k in ("brief", "full")
        )
        and digest == _context_digest(row)
    )


def context_comparison(directory, started, read, window=None):
    """Compare unique compact reports against their own full JSON, never host usage."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return None
    if window is None:
        return _context_totals(directory, started, read)
    return _cached_context(directory, started, read, window)


@lru_cache(maxsize=16)
def _cached_context(directory, started, read, window):
    return _context_totals(directory, started, read)


def _context_totals(directory, started, read):
    groups = {unit: LivePairs(started) for unit in ("tokens", "bytes")}
    latest = None
    try:
        paths = _context_directory(directory).glob("*.json")
        for path in islice(paths, MAX_PAIRS):
            row = read(path)
            if not re.fullmatch("[0-9a-f]{64}", path.stem) or not isinstance(row, dict):
                continue
            if _context_values(row, path.stem):
                latest = newest_local_brief(latest, row, groups["tokens"].now)
                groups[row["unit"]].add(
                    (row["full"], row["brief"]), row.get("created_at")
                )
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        return None
    if not groups["tokens"]._session[0] and groups["bytes"]._session[0]:
        groups.pop("tokens")
    for unit, group in groups.items():
        if group._all[0]:
            return dict(
                unit=unit,
                workspace_latest=latest,
                lifetime=_context_period(group._all),
                session=_context_period(group._session),
            )
    return None


def _context_period(totals):
    pairs, full, brief = totals
    return dict(pairs=pairs, full=str(full), brief=str(brief))


def native_usage(root: Path, app: str) -> dict | None:
    """Project only counters for the active host. Never search other sessions."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return None
    if app == "opencode":
        return _native_snapshot(root, app, "", root, int(time.monotonic()))
    for host, key, folder in (
        ("codex", "CODEX_THREAD_ID", "CODEX_HOME"),
        ("claude", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CONFIG_DIR"),
    ):
        session = os.getenv(key, "")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", session):
            continue
        if app == host + "-" + hashlib.sha256(session.encode()).hexdigest()[:12]:
            home = Path(os.getenv(folder) or Path.home() / ("." + host))
            return _native_snapshot(root, host, session, home, int(time.monotonic()))
    return None


@lru_cache(maxsize=16)
def _native_snapshot(root, host, session, home, window):
    try:
        identity = {}
        if not home.is_absolute():
            return None
        if host == "codex":
            total, stamp = _codex_total(root, home, session, identity)
        elif host == "claude":
            total, stamp, reply = _claude_latest(root, home, session, identity)
            if reply:
                identity["reply"] = reply
        else:
            total, stamp = _opencode_latest(root)
        # Match the UTC clock used to stamp replies even on coarse Windows clocks.
        elapsed = datetime.now(timezone.utc).timestamp() - stamp
        if type(total) is int and total >= 0 and elapsed >= 0:
            return dict(
                source=host,
                tokens=str(total),
                age="current" if elapsed <= 300 else "history",
                reported_at=int(stamp),
                **identity,
            )
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RuntimeError):
        pass
    return None


def _meter_file(home, path):
    if not path.is_file() or path.resolve() != home.resolve() / path.relative_to(home):
        raise ValueError("Unavailable local meter")
    return path


def _codex_total(root, home, session, identity):
    path = _meter_file(home, home / "state_5.sqlite")
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.02)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            total, stamp, cwd = db.execute(
                "SELECT tokens_used, updated_at, cwd FROM threads WHERE id=? LIMIT 1",
                (session,),
            ).fetchone()
            if _counter_path(cwd) not in (root, root.parent):
                raise ValueError("Different workspace")
            try:
                row = db.execute(
                    "SELECT rollout_path FROM threads WHERE id=? LIMIT 1", (session,)
                ).fetchone()
            except sqlite3.Error:
                row = None  # Older hosts expose totals without the rollout column.
            if row:
                identity.update(codex_output_rate(row[0], home, session, time.time()))
        finally:
            db.close()
    except sqlite3.Error as exc:
        raise ValueError("Host counter unavailable") from exc
    return total, stamp


def _claude_latest(root, home, session, identity):
    from .telemetry import _linked_session_root, read_reply_window

    project = re.sub(r"[^a-zA-Z0-9]", "-", str(root))
    path = home / "projects" / project / (session + ".jsonl")
    if not path.exists():
        root = _linked_session_root(root, home, session)
        project = re.sub(r"[^a-zA-Z0-9]", "-", str(root))
        path = home / "projects" / project / (session + ".jsonl")

    def decode(line):
        row = json.loads(line)
        if (
            not isinstance(row, dict)
            or row.get("type") != "assistant"
            or row.get("isSidechain")
            or row.get("sessionId") != session
            or _counter_path(row["cwd"]) != root
        ):
            return None
        message = row["message"]
        if not isinstance(message, dict) or message.get("role") != "assistant":
            return None
        usage = _provider_usage({"provider": "anthropic", "usage": message["usage"]})
        identifier = message.get("id")
        if not isinstance(identifier, str) or not 0 < len(identifier) <= 512:
            identifier = None
        return (
            usage["tokens_in"] + usage["tokens_out"],
            _usage_time(row["timestamp"]),
            hashlib.sha256(identifier.encode()).hexdigest() if identifier else None,
        )

    path = _meter_file(home, path)
    identity.update(observe_output_rate(path, session, time.time(), root))
    return read_reply_window(path, session, decode)


def _opencode_latest(root):
    path = _meter_file(root, root / ".factory" / "opencode-usage.json")
    with path.open("rb") as stream:
        raw = stream.read(4097)
    row = json.loads(raw) if len(raw) <= 4096 else None
    if (
        not isinstance(row, dict)
        or row.get("schema") != "factory.live.opencode-usage.v1"
    ):
        raise ValueError("Invalid OpenCode snapshot")
    if _usage_count(row, "messages") < 1:
        raise ValueError("No observed messages")
    return _usage_count(row, "input_tokens") + _usage_count(
        row, "output_tokens"
    ), _usage_time(row["updated_at"])


def _host_counts(host, event):
    """Accept cumulative counters, never message text or per-turn deltas."""

    if host == "codex" and event["method"] == "thread/tokenUsage/updated":
        params = event["params"]
        total = params["tokenUsage"]["total"]
        incoming = _usage_count(total, "inputTokens")
        outgoing = _usage_count(total, "outputTokens")
        _check_total({"total_tokens": total["totalTokens"]}, incoming + outgoing)
        return params["threadId"], incoming, outgoing
    if host == "claude" and event["type"] == "result":
        models = event["modelUsage"]
        if not isinstance(models, dict) or not models:
            raise ValueError("Missing cumulative Claude counters")
        inputs = ("inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens")
        return (
            event["session_id"],
            sum(_usage_count(row, key) for row in models.values() for key in inputs),
            sum(_usage_count(row, "outputTokens") for row in models.values()),
        )
    raise ValueError("Expected a cumulative host usage event")


_MODEL_COUNTERS = ("model_sonnet", "model_opus", "model_haiku")


def _model_counts(models):
    """Project validated cumulative usage onto fixed buckets. Drop all host keys."""
    fields = (
        "inputTokens",
        "cacheReadInputTokens",
        "cacheCreationInputTokens",
        "outputTokens",
    )
    totals = {}
    for name, row in models.items():
        match = re.fullmatch(
            r"claude-(opus|sonnet|haiku)-[0-9](?:-[0-9]{1,2})?(?:-[0-9]{8})?", name
        )
        if match:
            key = "model_" + match[1]
            totals[key] = totals.get(key, 0) + sum(row[k] for k in fields)
    return totals


def _host_detail(host, event):
    """Only cumulative subsets and reported USD. Never infer charges from token counts."""
    if host == "codex":
        total = event["params"]["tokenUsage"]["total"]
        return dict(
            cached=total.get("cachedInputTokens"),
            reasoning=total.get("reasoningOutputTokens"),
        )
    return dict(
        cached=sum(row["cacheReadInputTokens"] for row in event["modelUsage"].values()),
        written=sum(
            row["cacheCreationInputTokens"] for row in event["modelUsage"].values()
        ),
        usd=event.get("total_cost_usd"),
        **_model_counts(event["modelUsage"]),
    )


def _counter_detail(row, incoming, outgoing):
    detail = {}
    for key, bound in (
        ("cached", incoming),
        ("written", incoming),
        ("reasoning", outgoing),
    ):
        count = row.get(key)
        if type(count) is int and 0 <= count <= bound:
            detail[key] = count
    if detail.get("cached", 0) + detail.get("written", 0) > incoming:
        raise ValueError("Invalid input subtotals")
    cost = row.get("usd")
    if type(cost) in (int, float) and 0 <= cost <= 10**9:
        detail["usd"] = cost
    return detail | _validated_models(row, incoming + outgoing)


def _validated_models(row, total):
    models = {key: row[key] for key in _MODEL_COUNTERS if key in row}
    if (
        any(type(n) is not int or n < 0 for n in models.values())
        or sum(models.values()) > total
    ):
        raise ValueError("Invalid model subtotals")
    return models
