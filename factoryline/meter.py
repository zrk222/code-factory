"""factoryline.meter - real, receipted cost measurement. No invented numbers.

The factory's value claim is "saves time and tokens." That claim is only credible
if the numbers are *measured on your own runs*, not marketed. This module records
what actually happened and computes the savings against an explicit, stated
baseline - so every figure in the summary table traces to a receipt.

Two things are measured per stage:
  - wall_ms      : real elapsed time (measured here, always honest)
  - model_calls / tokens : reported BY each module in its receipt's `meter` block
                   (0 if the module made no model call - which is the whole point:
                    HSF compiles once and runs at zero token cost thereafter)

The savings model is explicit and conservative:
  baseline = "an agent re-derives context and re-generates every run"
  factory  = "compile/verify once, then run deterministically at zero token cost"
Savings are reported per the baseline you declare, and the baseline is printed in
the summary so no one can accuse the number of hiding its assumptions.
"""

from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any
import ctypes
import os
import datetime as _dt
import json
import re
import subprocess
import sys
import time

from .contract import LAYOUT, Meter


def record_antigravity_brief(conversation, findings, sent):
    """Compare the delivered system text with its findings, without retaining either."""
    if (
        os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}
        or not isinstance(conversation, str)
        or not conversation.strip()
        or len(conversation) > 80
        or not findings
        or not sent
    ):
        return
    from .telemetry import _cached_tokenizer, install_totals

    count = _cached_tokenizer()
    if count is None:
        return
    full = json.dumps(findings, sort_keys=True, separators=(",", ":"), allow_nan=False)
    digest = sha256(b"agy-v1\0" + full.encode() + b"\0" + sent.encode()).hexdigest()
    app = "antigravity-" + sha256(conversation.encode()).hexdigest()[:12]
    install_totals(
        Path.home() / ".factoryline",
        app,
        None,
        [(digest, count(full), count(sent))],
        live_event=True,
    )


@dataclass
class StageTiming:
    module: str
    stage: str
    wall_ms: int
    model_calls: int
    tokens_in: int
    tokens_out: int
    ok: bool
    usage_reported: bool = False
    recorded_at: str = ""
    feature: str = ""
    run_id: str = ""
    mission_id: str = ""
    queue_ms: int | None = None
    human_review_ms: int | None = None
    rework_lines: int | None = None
    cache_hits: int | None = None
    invalidated_stages: int | None = None
    outcome_status: str | None = None
    usage_quality: str = "unknown"
    agent_ms: int | None = None
    deterministic_tool_ms: int | None = None
    changed_lines: int | None = None
    replay_hits: int | None = None
    model_calls_avoided: int | None = None
    first_pass: bool | None = None
    retry_count: int | None = None
    requirements_accepted: int | None = None
    cost_usd: float | None = None
    token_quality: str | None = None
    cost_quality: str = "unknown"
    escaped_defects: int | None = None
    releases: int | None = None
    rollbacks: int | None = None


class MeterLog:
    """Append-only meter log at <root>/.factory/meter.jsonl."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.path = self.root / LAYOUT["state"] / "meter.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, t: StageTiming) -> None:
        """Append one measured stage timing to the newline-delimited meter ledger."""
        qualities = {"exact", "estimated", "unknown"}
        if t.usage_quality not in qualities or t.cost_quality not in qualities:
            raise ValueError("meter quality must be exact, estimated, or unknown")
        if t.token_quality is None:
            t.token_quality = t.usage_quality
        if t.token_quality not in qualities:
            raise ValueError("token quality must be exact, estimated, or unknown")
        numeric_fields = (
            "wall_ms",
            "model_calls",
            "tokens_in",
            "tokens_out",
            "queue_ms",
            "human_review_ms",
            "rework_lines",
            "cache_hits",
            "invalidated_stages",
            "agent_ms",
            "deterministic_tool_ms",
            "changed_lines",
            "replay_hits",
            "model_calls_avoided",
            "retry_count",
            "requirements_accepted",
            "cost_usd",
            "escaped_defects",
            "releases",
            "rollbacks",
        )
        if any(
            (value := getattr(t, field)) is not None and value < 0
            for field in numeric_fields
        ):
            raise ValueError("meter values must be non-negative")
        if not t.recorded_at:
            t.recorded_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(t.__dict__) + "\n")

    def stages(self) -> list[StageTiming]:
        """Load all valid recorded stages while ignoring blank ledger lines."""
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                payload = json.loads(line)
                out.append(StageTiming(**payload))
        return out


class stopwatch:
    """Context manager: measures real wall time in ms. Always honest."""

    def __enter__(self):
        self._t0 = time.monotonic()
        return self

    def __exit__(self, *a):
        self.wall_ms = int((time.monotonic() - self._t0) * 1000)


def summarize(
    root: Path,
    *,
    baseline_tokens_per_run: int = 4000,
    runs_projected: int = 1000,
    stages=None,
) -> dict:
    """Aggregate recorded stages using declared savings assumptions."""
    stages = MeterLog(root).stages() if stages is None else stages
    total = Meter()
    for s in stages:
        total = total.merge(Meter(s.wall_ms, s.model_calls, s.tokens_in, s.tokens_out))

    # No measured stages means no honest savings percentage.
    if not stages:
        return {
            "schema": "factory.meter.summary.v2",
            "markers": [
                "METER_V2_BACKWARD_COMPATIBLE",
                "FLOW_EFFICIENCY_MEASURED",
                "METER_UNKNOWN_VALUES_PRESERVED",
            ],
            "stages_measured": 0,
            "token_reporting": {
                "status": "unknown",
                "reported_stages": 0,
                "unreported_stages": 0,
            },
            "status": "no measured runs yet",
            "note": "Run `factory assemble <feature>` first. Savings are computed only "
            "from real measured runs - factoryline never reports a percentage "
            "against zero data.",
        }

    # Factory cost is paid ONCE (compile + verify). Production runs cost 0 tokens
    # for the compiled decision path (HSF's H=0 guarantee).
    factory_one_time_tokens = total.tokens_in + total.tokens_out
    baseline_total_tokens = baseline_tokens_per_run * runs_projected
    factory_total_tokens = factory_one_time_tokens  # + 0 per run for compiled path
    tokens_saved = max(baseline_total_tokens - factory_total_tokens, 0)
    pct_saved = (
        (tokens_saved / baseline_total_tokens * 100) if baseline_total_tokens else 0.0
    )

    # Missing token usage is unknown; measured wall time remains real.
    reported_stages = sum(stage.usage_reported for stage in stages)
    unreported_stages = len(stages) - reported_stages
    reporting_status = "unknown"
    if reported_stages:
        reporting_status = "partial" if unreported_stages else "complete"
    reporting_notes = {
        "unknown": "No module reported token usage. Token savings are a model projection.",
        "partial": f"Token usage was reported by {reported_stages} of {len(stages)} stages.",
        "complete": "Every stage reported token usage.",
    }
    flow = _flow_metrics(stages)
    return {
        "schema": "factory.meter.summary.v2",
        "markers": [
            "METER_V2_BACKWARD_COMPATIBLE",
            "FLOW_EFFICIENCY_MEASURED",
            "METER_TIME_CLASSES_SEPARATE",
            "METER_TOKEN_COST_QUALITY_SEPARATE",
            "METER_PRODUCTIVITY_GUARDED",
            "METER_QUALITY_OUTCOMES_GUARDED",
        ],
        "stages_measured": len(stages),
        "build_wall_ms": total.wall_ms,
        "build_model_calls": total.model_calls,
        "build_tokens": factory_one_time_tokens,
        "tokens_reported_by_modules": bool(reported_stages),
        "token_reporting": {
            "status": reporting_status,
            "reported_stages": reported_stages,
            "unreported_stages": unreported_stages,
        },
        "assumptions": {
            "baseline_tokens_per_run": baseline_tokens_per_run,
            "runs_projected": runs_projected,
            "baseline_model": "stateless agent re-derives+regenerates every run",
            "factory_model": "compile/verify once, then 0 tokens per compiled run (HSF H=0)",
        },
        "baseline_total_tokens": baseline_total_tokens,
        "factory_total_tokens": factory_total_tokens,
        "tokens_saved": tokens_saved,
        "pct_tokens_saved": round(pct_saved, 1),
        "flow": flow,
        "note": f"All wall_ms are measured. {reporting_notes[reporting_status]} "
        "Savings depend on the declared baseline above. Nothing here is fabricated.",
    }


def _known_sum(stages: list[StageTiming], field: str) -> dict:
    values = [getattr(stage, field) for stage in stages]
    known = [value for value in values if value is not None]
    return {
        "value": sum(known) if known else None,
        "known": len(known),
        "unknown": len(values) - len(known),
    }


def _known_rate(stages: list[StageTiming], field: str) -> dict:
    values = [getattr(stage, field) for stage in stages]
    known = [value for value in values if value is not None]
    return {
        "value": round(sum(bool(value) for value in known) / len(known), 4)
        if known
        else None,
        "known": len(known),
        "unknown": len(values) - len(known),
    }


def _guarded_ratio(
    numerator: dict, denominator: dict, *, scale: float = 1.0
) -> float | None:
    if numerator["unknown"] or denominator["unknown"] or numerator["value"] is None:
        return None
    if denominator["value"] in (None, 0):
        return None
    return round(numerator["value"] / denominator["value"] * scale, 4)


_FLOW_SUM_FIELDS = {
    "queue": "queue_ms",
    "review": "human_review_ms",
    "rework": "rework_lines",
    "cache": "cache_hits",
    "invalidated": "invalidated_stages",
    "agent": "agent_ms",
    "tools": "deterministic_tool_ms",
    "changed": "changed_lines",
    "replay": "replay_hits",
    "avoided": "model_calls_avoided",
    "retries": "retry_count",
    "requirements": "requirements_accepted",
    "costs": "cost_usd",
    "escaped": "escaped_defects",
    "releases": "releases",
    "rollbacks": "rollbacks",
}


def _flow_summaries(stages: list[StageTiming]) -> dict[str, dict]:
    return {name: _known_sum(stages, field) for name, field in _FLOW_SUM_FIELDS.items()}


def _flow_quality(stages: list[StageTiming]) -> tuple[dict[str, int], dict[str, int]]:
    token_quality = {
        quality: sum(
            (stage.token_quality or stage.usage_quality) == quality for stage in stages
        )
        for quality in ("exact", "estimated", "unknown")
    }
    cost_quality = {
        quality: sum(stage.cost_quality == quality for stage in stages)
        for quality in ("exact", "estimated", "unknown")
    }
    return token_quality, cost_quality


def _execution_classification(summaries: dict[str, dict]) -> tuple[bool, bool]:
    agent = summaries["agent"]
    tools = summaries["tools"]
    classified_execution = agent["unknown"] == 0 and tools["unknown"] == 0
    legacy_execution = agent["known"] == 0 and tools["known"] == 0
    return classified_execution, legacy_execution


def _complete_flow(
    stages: list[StageTiming],
    summaries: dict[str, dict],
    classified_execution: bool,
    legacy_execution: bool,
) -> bool:
    complete_flow = (
        bool(stages)
        and summaries["queue"]["unknown"] == 0
        and summaries["review"]["unknown"] == 0
        and (classified_execution or legacy_execution)
    )
    return complete_flow


def _execution_total(
    stages: list[StageTiming], summaries: dict[str, dict], classified: bool
) -> tuple[int, int]:
    agent = summaries["agent"]
    tools = summaries["tools"]
    queue = summaries["queue"]
    review = summaries["review"]
    execution = (
        (agent["value"] or 0) + (tools["value"] or 0)
        if classified
        else sum(stage.wall_ms for stage in stages)
    )
    total = execution + (queue["value"] or 0) + (review["value"] or 0)
    return execution, total


def _flow_execution_metrics(
    stages: list[StageTiming], summaries: dict[str, dict]
) -> dict[str, int | bool]:
    classified_execution, legacy_execution = _execution_classification(summaries)
    complete_flow = _complete_flow(
        stages, summaries, classified_execution, legacy_execution
    )
    execution, total = _execution_total(stages, summaries, classified_execution)
    return {
        "classified_execution": classified_execution,
        "legacy_execution": legacy_execution,
        "complete_flow": complete_flow,
        "execution": execution,
        "total": total,
    }


def _flow_productivity(
    stages: list[StageTiming],
    summaries: dict[str, dict],
    token_quality: dict[str, int],
) -> dict[str, float | None]:
    requirements = summaries["requirements"]
    token_total = sum(stage.tokens_in + stage.tokens_out for stage in stages)
    requirements_per_token = None
    if (
        requirements["unknown"] == 0
        and requirements["value"] is not None
        and token_quality["unknown"] == 0
        and token_total
    ):
        requirements_per_token = round(requirements["value"] / token_total, 8)
    requirements_per_engineering_hour = None
    engineering_summaries = [summaries[name] for name in ("agent", "tools", "review")]
    if (
        requirements["unknown"] == 0
        and requirements["value"] is not None
        and all(item["unknown"] == 0 for item in engineering_summaries)
    ):
        engineering_ms = sum(item["value"] or 0 for item in engineering_summaries)
        if engineering_ms:
            requirements_per_engineering_hour = round(
                requirements["value"] / (engineering_ms / 3_600_000), 4
            )
    return {
        "requirements_per_token": requirements_per_token,
        "requirements_per_engineering_hour": requirements_per_engineering_hour,
    }


def _flow_review_minutes(review: dict) -> float | None:
    if review["unknown"] == 0 and review["value"] is not None:
        return round(review["value"] / 60000, 4)
    return None


def _flow_outcomes(stages: list[StageTiming]) -> dict[str, int]:
    return {
        name: sum(stage.outcome_status == name for stage in stages)
        for name in ("achieved", "not_achieved", "inconclusive")
    }


def _flow_metrics(stages: list[StageTiming]) -> dict:
    """Expose flow observations without silently treating missing telemetry as zero."""
    summaries = _flow_summaries(stages)
    first_pass = _known_rate(stages, "first_pass")
    token_quality, cost_quality = _flow_quality(stages)
    execution = _flow_execution_metrics(stages, summaries)
    productivity = _flow_productivity(stages, summaries, token_quality)
    queue = summaries["queue"]
    review = summaries["review"]
    rework = summaries["rework"]
    changed = summaries["changed"]
    requirements = summaries["requirements"]
    escaped = summaries["escaped"]
    releases = summaries["releases"]
    rollbacks = summaries["rollbacks"]
    return {
        "execution_ms": sum(stage.wall_ms for stage in stages),
        "queue_ms": queue,
        "agent_ms": summaries["agent"],
        "deterministic_tool_ms": summaries["tools"],
        "human_review_ms": review,
        "review_minutes": _flow_review_minutes(review),
        "rework_lines": rework,
        "changed_lines": changed,
        "rework_ratio": _guarded_ratio(rework, changed),
        "cache_hits": summaries["cache"],
        "replay_hits": summaries["replay"],
        "model_calls_avoided": summaries["avoided"],
        "first_pass_gate_rate": first_pass,
        "retry_count": summaries["retries"],
        "invalidated_stages": summaries["invalidated"],
        "flow_efficiency": round(execution["execution"] / execution["total"], 4)
        if execution["complete_flow"] and execution["total"]
        else None,
        "requirements_accepted": requirements,
        "requirements_per_token": productivity["requirements_per_token"],
        "requirements_per_engineering_hour": productivity[
            "requirements_per_engineering_hour"
        ],
        "cost_usd": summaries["costs"],
        "token_quality": token_quality,
        "cost_quality": cost_quality,
        "escaped_defects": escaped,
        "releases": releases,
        "rollbacks": rollbacks,
        "escaped_defects_per_release": _guarded_ratio(escaped, releases),
        "rollback_rate": _guarded_ratio(rollbacks, releases),
        "outcomes": _flow_outcomes(stages),
        "usage_quality": token_quality,
        "scope": "local observed workflow telemetry; unknown fields remain null",
    }


def overhead(root: Path, *, stages=None) -> dict:
    """Measured per-gate wall-clock overhead; no benchmark baseline is invented."""
    groups: dict[tuple[str, str], list[StageTiming]] = {}
    for timing in stages if stages is not None else MeterLog(root).stages():
        groups.setdefault((timing.module, timing.stage), []).append(timing)
    gates = []
    for (module, stage), rows in sorted(groups.items()):
        values = [row.wall_ms for row in rows]
        gates.append(
            {
                "module": module,
                "stage": stage,
                "runs": len(rows),
                "total_wall_ms": sum(values),
                "avg_wall_ms": round(sum(values) / len(values), 1),
                "max_wall_ms": max(values),
                "failed_runs": sum(not row.ok for row in rows),
            }
        )
    return {
        "schema": "factory.overhead.v1",
        "gates": gates,
        "total_wall_ms": sum(item["total_wall_ms"] for item in gates),
        "scope_limits": [
            "Wall-clock measurements are local run observations, not a machine-independent performance claim.",
            "No gate is skipped by this report; use project policy to decide which gates are required.",
        ],
    }


def _live_activity(stages: list[StageTiming]) -> dict:
    successful = sum(stage.ok for stage in stages)
    failed = len(stages) - successful
    run_ids = {stage.run_id for stage in stages if stage.run_id}
    known_features = sorted({stage.feature for stage in stages if stage.feature})
    latest = stages[-1] if stages else None
    keys = "module stage feature run_id ok wall_ms usage_reported usage_quality mission_id recorded_at".split()
    optional = {"feature", "run_id", "mission_id", "recorded_at"}
    latest_data = (
        {
            key: (value or None) if key in optional else value
            for key, value in vars(latest).items()
            if key in keys
        }
        if latest
        else None
    )
    return {
        "runs_observed": len(run_ids) if run_ids else None,
        "features_observed": known_features,
        "stages_successful": successful,
        "stages_failed": failed,
        "stage_success_rate": round(successful / len(stages), 4) if stages else None,
        "latest_stage": latest_data,
    }


def live_snapshot(
    root: Path,
    *,
    baseline_tokens_per_run: int = 4000,
    runs_projected: int = 1000,
    stages=None,
) -> dict:
    """Return one current, local-only meter observation for dashboards or watches."""
    log = MeterLog(root)
    stages = log.stages() if stages is None else stages
    activity = _live_activity(stages)
    return {
        "schema": "factory.meter.live.v2",
        "markers": [
            "METER_V2_BACKWARD_COMPATIBLE",
            "FLOW_EFFICIENCY_MEASURED",
            "METER_TIME_CLASSES_SEPARATE",
            "METER_TOKEN_COST_QUALITY_SEPARATE",
        ],
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "meter_log": str(log.path),
        "last_measurement_at": stages[-1].recorded_at if stages else None,
        "summary": summarize(
            root,
            baseline_tokens_per_run=baseline_tokens_per_run,
            runs_projected=runs_projected,
            stages=stages,
        ),
        "overhead": overhead(root, stages=stages),
        "activity": activity,
        "scope_limits": [
            "This is a local append-only log snapshot, not a machine-independent benchmark.",
            "Token totals are measured only when a module reports its standard meter block.",
            "Queue, agent, deterministic-tool, review, cost, replay, rework, quality, and outcome values remain null when not reported.",
        ],
    }


def summary_table(summary: dict) -> str:
    """Render the summary as a plain-text table (portable, paste-anywhere)."""
    if summary.get("stages_measured", 0) == 0:
        return (
            "FACTORY COST & SAVINGS\n"
            + "-" * 52
            + "\n"
            + summary.get("status", "no data")
            + "\n"
            + summary.get("note", "")
        )
    a = summary["assumptions"]
    factory_model = a["factory_model"]
    note = summary["note"]
    tok_line = (
        f"one-time build tokens  : {summary['build_tokens']:,}"
        if summary.get("tokens_reported_by_modules")
        else "one-time build tokens  : (not reported by modules on these runs)"
    )
    if summary.get("token_reporting", {}).get("status") == "partial":
        tok_line += " (partial reporting)"
    lines = [
        "FACTORY COST & SAVINGS (measured on your runs)",
        "-" * 52,
        f"stages measured        : {summary['stages_measured']}",
        f"one-time build time    : {summary['build_wall_ms']} ms",
        f"one-time model calls   : {summary['build_model_calls']}",
        tok_line,
        "",
        "SAVINGS MODEL (assumptions stated)",
        "-" * 52,
        f"baseline / run         : {a['baseline_tokens_per_run']:,} tokens  ({a['baseline_model']})",
        f"runs projected         : {a['runs_projected']:,}",
        f"baseline total         : {summary['baseline_total_tokens']:,} tokens",
        f"factory total          : {summary['factory_total_tokens']:,} tokens  ({factory_model})",
        f"tokens saved (model)   : {summary['tokens_saved']:,}",
        f"percent saved (model)  : {summary['pct_tokens_saved']}%",
        "",
        note,
    ]
    return "\n".join(lines)


def live_summary_table(snapshot: dict) -> str:
    """Human-readable companion to the JSON snapshot for terminal users."""
    activity = snapshot["activity"]
    latest = activity["latest_stage"]
    lines = [
        summary_table(snapshot["summary"]),
        "",
        "LIVE ACTIVITY (local meter log)",
        "-" * 52,
    ]
    if activity["runs_observed"] is None:
        lines.append("runs observed          : unavailable for legacy entries")
    else:
        lines.append(f"runs observed          : {activity['runs_observed']}")
    lines.extend(
        [
            f"stages successful       : {activity['stages_successful']}",
            f"stages failed           : {activity['stages_failed']}",
            "stage success rate      : "
            + (
                f"{activity['stage_success_rate'] * 100:.1f}%"
                if activity["stage_success_rate"] is not None
                else "no stages yet"
            ),
            "features observed       : "
            + (", ".join(activity["features_observed"]) or "none yet"),
            "latest stage            : "
            + (
                f"{latest['module']}:{latest['stage']} ({'ok' if latest['ok'] else 'failed'})"
                if latest
                else "none yet"
            ),
            f"last measurement        : {snapshot['last_measurement_at'] or 'none yet'}",
        ]
    )
    return "\n".join(lines)


# Windows power plans and processes, read or changed without admin rights.
_POWERCFG_GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\(([^)]+)\)"
)
WIN_BELOW_NORMAL, WIN_IDLE = 0x00004000, 0x00000040
_WIN_QUERY_LIMITED, _WIN_SET_INFO, _WIN_TERMINATE = 0x1000, 0x0200, 0x0001
_WIN_PROC_LIST_PS = (
    "Get-CimInstance Win32_Process | "
    "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"
)


def run_local_command(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    """Run one local command and return its exit code, stdout and stderr."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _win32_handle_call(pid: int, access: int, fn) -> Any:
    if sys.platform != "win32":
        return None
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(access, False, int(pid))
    if not handle:
        return None
    try:
        return fn(k32, handle)
    finally:
        k32.CloseHandle(handle)


def win32_priority_class(pid: int) -> int | None:
    """Read the Windows priority class of a process, or None when unavailable."""
    return _win32_handle_call(
        pid, _WIN_QUERY_LIMITED, lambda k, h: int(k.GetPriorityClass(h)) or None
    )


def win32_set_below_normal(pid: int) -> bool:
    """Lower one Windows process to below-normal priority."""
    return bool(
        _win32_handle_call(
            pid, _WIN_SET_INFO, lambda k, h: k.SetPriorityClass(h, WIN_BELOW_NORMAL)
        )
    )


def win32_terminate_pid(pid: int) -> bool:
    """Stop one Windows process and report whether the call succeeded."""
    return bool(
        _win32_handle_call(pid, _WIN_TERMINATE, lambda k, h: k.TerminateProcess(h, 1))
    )


def parse_power_schemes(text: str) -> list[tuple[str, str]]:
    """Extract each power scheme GUID and name from powercfg output."""
    return [
        (m.group(1).lower(), m.group(2).strip())
        for m in _POWERCFG_GUID_RE.finditer(text)
    ]


def faster_power_scheme(
    schemes: list[tuple[str, str]], active_guid: str | None
) -> tuple[str, str] | None:
    """Pick the fastest installed power scheme that is not already active."""
    for want in ("ultimate performance", "high performance"):
        for guid, name in schemes:
            if name.lower() == want:
                return None if guid == active_guid else (guid, name)
    return None


def run_powercfg(runner, warnings: list[str], *args: str) -> str | None:
    """Run powercfg and record a warning instead of raising on failure."""
    code, out, err = runner(["powercfg", *args], 10.0)
    if code == 0:
        return out
    warnings.append(f"powercfg {args[0]} failed: {err.strip()}")
    return None


def windows_processes(runner, warnings: list[str]) -> list[dict[str, Any]]:
    """List Windows processes with their parent and command line."""
    code, out, err = runner(
        ["powershell", "-NoProfile", "-Command", _WIN_PROC_LIST_PS], 20.0
    )
    if code != 0:
        warnings.append(f"worker inspection failed: {err.strip()}")
        return []
    try:
        rows = json.loads(out.strip() or "[]")
        rows = [rows] if isinstance(rows, dict) else rows or []
        return [
            {
                "pid": int(row.get("ProcessId") or 0),
                "parent": int(row.get("ParentProcessId") or 0),
                "name": str(row.get("Name") or "").lower(),
                "command": str(row.get("CommandLine") or ""),
            }
            for row in rows
        ]
    except (AttributeError, ValueError, TypeError) as exc:
        warnings.append(f"worker inspection parse error: {exc}")
        return []


def _counter_path(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Missing workspace")
    return Path(value.removeprefix("\\\\?\\") if os.name == "nt" else value)


def _usage_time(value):
    if not isinstance(value, str):
        raise ValueError("Missing counter time")
    stamp = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    return stamp.timestamp()


def newest_local_brief(previous, row, now):
    """Expose sizes only. Local observations never feed the shared editor ledger."""
    try:
        at = _usage_time(row["created_at"])
        if not 0 < at <= now or int(at * 1000) <= (previous or {}).get("at_ms", 0):
            return previous
    except (KeyError, ValueError, TypeError, OverflowError, OSError):
        return previous
    stamp = int(at * 1000)
    return dict(
        sequence=stamp,
        at_ms=stamp,
        unit=row["unit"],
        workspace_only=True,
        full=str(row["full"]),
        brief=str(row["brief"]),
    )


def _codex_output(row):
    event = row["payload"]
    if row.get("type") != "event_msg" or event.get("type") != "token_count":
        return None
    usage = event["info"]["total_token_usage"]
    return usage["output_tokens"], None


def _claude_output(row, session, root):
    if (
        row.get("type") != "assistant"
        or row.get("isSidechain")
        or row.get("sessionId") != session
        or _counter_path(row.get("cwd")) != root
    ):
        return None
    message = row["message"]
    identifier = message["id"]
    if message["role"] == "assistant" and isinstance(identifier, str) and identifier:
        return message["usage"]["output_tokens"], identifier
    return None


def _output_samples(lines, session, root):
    for raw in reversed(lines):
        if b'"output_tokens"' not in raw:
            continue
        row = json.loads(raw)
        sample = (
            _codex_output(row) if root is None else _claude_output(row, session, root)
        )
        if sample:
            count, reply = sample
            if type(count) is not int or not 0 <= count < 2**63:
                return
            yield _usage_time(row["timestamp"]), count, reply


def observe_output_rate(path, session, now, root=None):
    """Wall-clock output between two host updates, including pauses and tool time."""
    try:
        with path.open("rb") as stream:
            start = max(0, stream.seek(0, 2) - 524288)
            stream.seek(start)
            lines = stream.read(524288).split(b"\n")[:-1]
        samples = _output_samples(lines[bool(start) :], session, root)
        stamp, total, reply = next(samples)
        if not 0 <= now - stamp <= 30:
            return {}
        for prev, count, prior in samples:
            if reply is not None and prior == reply:
                continue
            seconds = stamp - prev
            delta = total - count if reply is None else total
            if 0.25 <= seconds <= 60 and delta > 0:
                return {"output_rate": round(delta / seconds, 1), "rate_at": int(stamp)}
            break
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        StopIteration,
        OverflowError,
        RecursionError,
    ):
        pass
    return {}


def codex_output_rate(rollout_path, home, session, now):
    """Use only the active session's own regular rollout file under CODEX_HOME."""

    try:
        path = _counter_path(rollout_path)
        if (
            path.is_relative_to(home / "sessions")
            and path.name.endswith("-" + session + ".jsonl")
            and path.is_file()
            and path.resolve() == home.resolve() / path.relative_to(home)
        ):
            return observe_output_rate(path, session, now)
    except (OSError, RuntimeError, ValueError, TypeError):
        pass
    return {}


def _completed_scan_counts(row, coverage):
    count = row.get("completed_files")
    if coverage is not None:
        counts = _deadline_counts({}, coverage)
        if not counts or coverage.get("complete") is not True:
            return {}
        count = counts["audited"] if counts["audited"] == counts["total"] else None
    if type(count) is int and 0 < count < 2**31:
        return {"completed_files": count}
    return {}


_DISPATCH_PHASE = re.compile(
    r"(?:Python parent analysis \((?:no spawn|slots|decoded|wire limit), "
    r"prefetch: (?:absent|pending|ready|miss|failed|pool or source changed)\)"
    r"|Python low-memory analysis)(?: \([0-9]{1,10}/[0-9]{1,10} files\))?"
    r"|Python local sensors \([1-9][0-9]? processes\)"
)


def live_deadline(row, coverage=None):
    """Only expose bounded progress fields, never worker output or paths."""
    if row.get("verdict") == "PASS":
        return _completed_scan_counts(row, coverage)
    data = row.get("deadline")
    if not isinstance(data, dict) or row.get("verdict") != "INCOMPLETE":
        return {}
    phase, seconds = data.get("phase"), data.get("seconds")
    # Chunk labels can lag the measured coverage. Never display raw worker details.
    if isinstance(phase, str) and _DISPATCH_PHASE.fullmatch(phase):
        phase = phase.partition(" (")[0]
    phases = (
        "reading files",
        "Python context",
        "checking coverage",
        "Python analysis",
        "Python syntax and fingerprints",
        "database context",
        "Python import context",
        "Python fixture context",
        "Python project contracts",
        "Python file analysis",
        "Python spawn analysis",
        "Python fork analysis",
        "Python serial analysis",
        "Python parent analysis",
        "Python low-memory analysis",
        "Python local sensors",
        "Polyglot local policy",
        "Polyglot local policy complete",
        "Native worker verification",
        "Native worker execution",
        "fast checks",
    )
    if (
        phase not in phases
        or type(seconds) not in (int, float)
        or not 0 < seconds <= 86400
    ):
        return {}
    progress = dict(phase=phase, seconds=seconds, **_deadline_counts(data, coverage))
    if data.get("cleanup_confirmed") is False:
        progress["cleanup_confirmed"] = False
    return {"deadline": progress}


def _deadline_counts(data, coverage):
    if coverage is None:
        done, total = data.get("audited"), data.get("total")
    elif isinstance(coverage, dict):
        done, total = coverage.get("files_audited"), coverage.get("files_discovered")
    else:
        return {}
    if type(done) is type(total) is int and 0 <= done <= total < 2**31:
        return {"audited": done, "total": total}
    return {}


def _daily_policy_counts(lanes):
    return Counter(
        r.get("reason_code")
        for lane in lanes
        if isinstance(lane, dict)
        for r in (lane.get("file_policy") or {}).get("files", [])
        if isinstance(r, dict) and isinstance(r.get("reason_code"), str)
    )


def _audit_history(lane):
    """Expose only the observation recorded at check time, never the report body."""
    if not isinstance(lane, dict):
        return None
    pin = lane.get("receipt_sha256")
    if not isinstance(pin, str) or not re.fullmatch("[a-f0-9]{64}", pin):
        return None
    if (lane.get("state"), lane.get("verdict")) not in (
        ("PASS", "passed"),
        ("BLOCK", "failed"),
    ):
        return None
    return {key: lane[key] for key in ("state", "verdict", "receipt_sha256")}
