"""Canonical read-only WebMCP contract for the local Graph Ops page."""

from __future__ import annotations

import re
from typing import Any

from . import __version__
from .protocol import _RULE_FIXES, _scan_findings


WEBMCP_SPEC_STATUS = "draft-community-group-report"
WEBMCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "factory.first_lap_status",
        "title": "Read First Lap readiness",
        "description": "Read the initialized mission, journey, holdout, and integrity status already visible on this page. No journey or holdout is executed.",
    },
    {
        "name": "factory.agui_review_events",
        "title": "Render controlled review events",
        "description": "Read a bounded AGUI-style event stream for Mission Control cards and human interrupts derived from the local First Lap status. It never executes work or grants authority.",
    },
    {
        "name": "factory.graph_summary",
        "title": "Read proof graph summary",
        "description": "Read a bounded summary of the Graph Ops snapshot already visible on this page. No work is executed.",
    },
    {
        "name": "factory.next_action",
        "title": "Read next proof action",
        "description": "Read the current fact-derived recommendation already visible on this page. It is not authorization to execute it.",
    },
    {
        "name": "factory.revenue_status",
        "title": "Read purchase evidence status",
        "description": "Read bounded RevenueForge status already visible on this page. It never contacts Apple or changes provider state.",
    },
    {
        "name": "factory.appforge_status",
        "title": "Read design evidence status",
        "description": "Read bounded AppForge design-receipt status already visible on this page. It never creates, approves, renders, or releases a design.",
    },
    {
        "name": "factory.oracle_firewall_status",
        "title": "Read sealed intent and gate authority",
        "description": "Read bounded Oracle Firewall facts already visible on this page. It never changes a contract, candidate, agent, or release.",
    },
    {
        "name": "factory.atomic_status",
        "title": "Read imported Atomic mechanics",
        "description": "Read bounded Atomic DAG, scoped handoff, checkpoint, and source-precondition facts already visible on this page. It never runs Atomic, resumes a checkpoint, or approves work.",
    },
    {
        "name": "factory.operations_control_status",
        "title": "Read operating envelope",
        "description": "Read bounded local isolation, reproduction, change-envelope, proof-tier, architecture-zone, and coordination facts. It never starts work.",
    },
    {
        "name": "factory.lifecycle_status",
        "title": "Read session trace",
        "description": "Read hash-linked local harness session traces already visible on this page. It never resumes a session or grants authority.",
    },
    {
        "name": "factory.repair_loop_status",
        "title": "Read proof-gated repair loop",
        "description": "Read exact failure, consequence, candidate, and independent re-check packet facts. It never attempts a repair.",
    },
    {
        "name": "factory.mission_control_status",
        "title": "Read human and agent mission control",
        "description": "Read one bounded, hash-linked supervision view. It never grants approval, execution, repair, merge, publication, deployment, or credential access.",
    },
    {
        "name": "factory.context_efficiency_status",
        "title": "Read context packet efficiency",
        "description": "Read bounded packet/cache metadata and estimated token budgets already visible on this page. It never executes sources or grants authority.",
    },
    {
        "name": "factory.intake_parameters_status",
        "title": "Read intake parameter envelope",
        "description": "Read bounded intake parameters, provenance, expiry, and canonical six-lane coverage already visible on this page. It never changes intent or grants authority.",
    },
    {
        "name": "factory.appforge_oracle_status",
        "title": "Read AppForge policy authority",
        "description": "Read candidate-bound AppForge authority state already visible on this page. It never contacts Apple or changes a submission.",
    },
    {
        "name": "factory.appforge_device_reality_status",
        "title": "Read supervised device evidence",
        "description": "Read sealed AppForge Device Reality intent and supervised-capture state already visible on this page. It never starts Phone Harness, controls a device, accesses credentials, or contacts Apple.",
    },
    {
        "name": "factory.appforge_release_rehearsal_status",
        "title": "Read release rehearsal",
        "description": "Read candidate-bound Fastlane, App Store Connect CLI, Cider, Swiftlane, or Zealot rehearsal state already visible on this page. It never invokes a provider, accesses credentials, uploads a build, contacts Apple, or submits a release.",
    },
    {
        "name": "factory.appforge_native_surface_status",
        "title": "Read adaptive native-surface proof",
        "description": "Read candidate-bound AppForge adaptive native-surface state already visible on this page. It never builds, runs, renders, downloads Apple assets, contacts Apple, uploads media, or submits a release.",
    },
    {
        "name": "factory.appforge_surface_matrix_status",
        "title": "Read iPhone and iPad proof plan",
        "description": "Read candidate-bound AppForge iPhone/iPad accessibility configuration plans already visible on this page. It never starts a simulator, controls hardware, accesses credentials, contacts Apple, uploads media, or submits a release.",
    },
    {
        "name": "factory.appforge_mobile_evidence_status",
        "title": "Read mobile evidence readiness",
        "description": "Read candidate-bound iOS and Android tool-evidence state already visible on this page. It never runs Xcode, XCTest, Gradle, ADB, Fastlane, a device cloud, telemetry vendor, or store console.",
    },
    {
        "name": "factory.appforge_storefront_story_status",
        "title": "Read storefront story proof",
        "description": "Read candidate-bound AppForge screenshot story and local claim-reference state already visible on this page. It never generates images, downloads Apple assets, uploads Store media, contacts Apple, or submits a release.",
    },
    {
        "name": "factory.saas_status",
        "title": "Read SaaS promise-to-permission status",
        "description": "Read bounded provider-neutral OAuth/OIDC-to-entitlement status already visible on this page. It never contacts or mutates a provider.",
    },
    {
        "name": "factory.jetbrains_handshake_status",
        "title": "Read agent and analyzer proof handshake",
        "description": "Read the latest bounded coding-agent and Qodana-or-SonarQube handshake already visible on this page. It never runs or approves an agent, analyzer, or test.",
    },
    {
        "name": "factory.audit_convergence_status",
        "title": "Read review convergence",
        "description": "Read verified local review and A2A correlation facts. No message is sent.",
    },
    {
        "name": "factory.deep_audit_status",
        "title": "Read native audit evidence",
        "description": "Read bounded deep-audit state, finding counts and receipt identity from the loaded page. Missing execution stays unavailable; no scanner or repair runs.",
    },
    {
        "name": "factory.runtime_audit_status",
        "title": "Read runtime audit evidence",
        "description": "Read bounded runtime assurance state and counts from the loaded page. This is local receipt evidence, not accuracy, freshness, certification or release authority.",
    },
)


def webmcp_manifest() -> dict[str, Any]:
    """Return the deterministic progressive-enhancement contract."""
    return {
        "schema": "factory.webmcp.manifest.v1",
        "core_version": __version__,
        "marker": "FACTORY_WEBMCP_PROGRESSIVE_READ_ONLY",
        "spec_status": WEBMCP_SPEC_STATUS,
        "transport": "window.toolManager",
        "standard_transport": "navigator.modelContext",
        "fallback_transport": "document.modelContext",
        "live_tools": [_live_contract(name, desc) for name, desc in LIVE_READS.items()],
        "tools": [
            {
                **tool,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "untrustedContentHint": True},
            }
            for tool in WEBMCP_TOOLS
        ],
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "claim_boundary": "Read-only page snapshots. Live shows the last workspace Jev trial separately from current checks. Unsupported browsers retain the normal UI.",
    }


LIVE_READS = {
    "factory.live_status": "Read the current seven bricks and advisory Jev state.",
    "factory.capabilities": "Read available tools and issue one single-use detail ticket.",
    "factory.findings": "Filter stable observations and reviewable proposals.",
    "factory.coverage": "Read numbered coverage gaps and reasons.",
    "factory.timeline": "Read recorded repair pairs from local history.",
    "factory.scan.delta": "Compare current evidence with the last observed pass.",
    "factory.proof.verify": "Verify the integrity of a pasted local proof card.",
    "factory.prepare": "Prepare a review draft without submitting it.",
}
_FILTERS = {
    "severity": ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"),
    "lane": ("static", "text", "native", "pattern"),
    "baseline": ("new", "accepted", "unknown"),
}
_LIMIT = 96


def _live_contract(name, description):
    props = {}
    required = []
    if name == "factory.live_status":
        props["since"] = {"type": "string", "maxLength": 64}
    elif name != "factory.capabilities":
        props["ticket"] = {"type": "string", "maxLength": 64}
        required.append("ticket")
    if name == "factory.findings":
        props.update(
            {k: {"type": "string", "enum": list(v)} for k, v in _FILTERS.items()}
        )
    if name in ("factory.findings", "factory.coverage"):
        props["offset"] = {"type": "integer", "minimum": 0, "maximum": 100000}
    if name == "factory.proof.verify":
        props["card"] = {"type": "object"}
        required.append("card")
    if name == "factory.prepare":
        props["kind"] = {"type": "string", "enum": ["recheck", "baseline", "waiver"]}
        required.append("kind")
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object"},
        "annotations": {"readOnlyHint": True, "untrustedContentHint": True},
    }


def _available_fixes(root, scan, proposals):
    # Never re-scan or walk the repo. Check at most eight already hashed sources.
    static = scan.get("static_security") or {}
    targets = {
        r.get("path")
        for r in static.get("findings", [])[:_LIMIT]
        if r.get("finding_id")
    }
    if not targets:
        return set()
    sources = [s for s in static.get("sources", []) if s.get("path") in targets]
    if len(sources) > 8 or sum(s.get("bytes", 0) for s in sources) > 262144:
        return None

    try:
        return {
            e["fid"]
            for e in proposals(
                root, {"static_security": {**static, "sources": sources}}
            )
        }
    except (OSError, TypeError, KeyError, ValueError):
        return None


def _lane_ids(scan):
    return {
        id(row): lane
        for key, lane in (
            ("static_security", "static"),
            ("text_integrity", "text"),
            ("fast_checks", "pattern"),
        )
        for row in (scan.get(key) or {}).get("findings", [])
    }


def _index_item(row, lane, accepted, fixes):
    fid = row.get("finding_id")
    known = isinstance(fid, str) and re.fullmatch("[a-f0-9]{64}", fid)
    compared = known and accepted is not None and lane != "pattern"
    return [
        fid if known else None,
        row.get("severity"),
        lane,
        ("accepted" if fid in accepted else "new") if compared else "unknown",
        row.get("code") if row.get("code") in _RULE_FIXES else None,
        fid in fixes if known and fixes is not None and lane == "static" else None,
    ]


def scan_index(scan, root, proposals):
    """Read existing evidence once, never copy excerpts or acceptance rationales."""
    gate = scan.get("gate") or {}
    accepted = (
        {r.get("finding_id") for r in gate.get("accepted_findings", [])}
        if gate.get("baseline")
        else None
    )
    rows = _scan_findings(scan) + list(
        (scan.get("fast_checks") or {}).get("findings", [])
    )
    lanes = _lane_ids(scan)
    fixes = _available_fixes(root, scan, proposals)
    items = [
        _index_item(row, lanes.get(id(row), "native"), accepted, fixes)
        for row in rows[:_LIMIT]
    ]
    return {"total": len(rows), "items": items}


def compact_review(lane):
    """Group file ordinals by reason to fit the bounded local telemetry record."""
    index = lane.get("review_index")
    if not isinstance(index, dict):
        return None
    groups = {}
    files = (lane.get("file_policy") or {}).get("files", [])
    for i, row in enumerate(files, 1):
        code = row.get("reason_code")
        if code and code != "python_lane":
            groups.setdefault(code, []).append(i)
    return {
        **index,
        "gaps": groups,
        "files": len(files),
        "omitted": lane.get("omitted", 0),
    }


def _safe_observation(item):
    fid, level, lane, status, code, fix = item
    if fid is not None and not re.fullmatch("[a-f0-9]{64}", fid):
        raise ValueError
    if lane not in _FILTERS["lane"] or status not in _FILTERS["baseline"]:
        raise ValueError
    return dict(
        finding_id=fid,
        severity=level if level in _FILTERS["severity"] else "UNKNOWN",
        lane=lane,
        baseline=status,
        fix_hint=_RULE_FIXES.get(code),
        reviewable_fix=fix if type(fix) is bool else None,
        evidence_class="heuristic" if lane == "pattern" else "deterministic",
    )


def _review_gaps(index, reasons, count):
    raw_gaps = index["gaps"]
    if not isinstance(raw_gaps, dict):
        return None
    gaps = []
    for code, ids in raw_gaps.items():
        if (
            not isinstance(ids, list)
            or len(ids) > count
            or len(gaps) + len(ids) > count
        ):
            return None
        reason = reasons[code]
        gaps.extend({"file": i, "reason": reason} for i in ids)
    if not all(type(g["file"]) is int and 1 <= g["file"] <= count for g in gaps):
        return None
    return gaps


def read_review(index, reasons):
    """Revalidate the allowlist even for a locally rehashed summary."""

    try:
        if not isinstance(index, dict):
            return None
        total, count, omitted = index["total"], index["files"], index["omitted"]
        if not all(
            type(n) is int and 0 <= n <= 100000 for n in (total, count, omitted)
        ):
            return None
        if len(index["items"]) != min(total, _LIMIT):
            return None
        gaps = _review_gaps(index, reasons, count)
        if gaps is None:
            return None
        return {
            "total": total,
            "items": [_safe_observation(r) for r in index["items"]],
            "files": count,
            "gaps": gaps,
            "omitted": omitted,
        }
    except (TypeError, KeyError, ValueError, AttributeError):
        return None


def verified_bricks(lanes, digest, audit):
    """Project only unanimous, digest-bearing module results. No feature names."""
    modules = {"specline", "forgeline", "hsf", "prestige"}
    rows = [row for row in lanes if row.get("lane") == "assembly"]
    passed = modules.copy() if rows else set()
    for row in rows:
        stages = row.get("stages")
        if (
            row.get("state") != "PASS"
            or not digest(row.get("verification_sha256"))
            or not isinstance(stages, dict)
        ):
            return []
        passed.intersection_update(k for k in modules if stages.get(k) == "passed")
    passed.update(_standalone_bricks(lanes, digest, audit))
    return sorted("forge" if k == "forgeline" else k for k in passed)


def _standalone_bricks(lanes, digest, audit):
    for lane, brick in (("appforge", "appforge"), ("red_team", "redteam")):
        records = [r for r in lanes if r.get("lane") == lane]
        if (
            len(records) != 1
            or records[0].get("state") != "PASS"
            or not digest(records[0].get("receipt_sha256"))
        ):
            continue
        if lane == "appforge" or (
            records[0].get("authority") == "observed_external" and audit(records[0])
        ):
            yield brick
