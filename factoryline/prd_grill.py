"""Bounded, local PRD clarification artifacts before product compilation."""

from __future__ import annotations

from . import canonical_json_compat_bytes as _canonical

from dataclasses import dataclass
from importlib.resources import files
import json
import math
import re
import os
from pathlib import Path
import tempfile
from typing import Any, Iterable

from .failure_guidance import explain_failure
from . import utc_iso as _now
from . import file_sha256, sha256_hex as _sha


PRODUCT_GRAPH_SCHEMA = "factory.product_graph.v1"
MISSION_MAXIMA = {
    "max_iterations": 5,
    "max_wall_seconds": 3600,
    "max_tokens": 100000,
    "max_cost_usd": 25.0,
}


MAX_PRD_BYTES = 65536
MAX_REQUIREMENTS = 500
UX_STATES = (
    "loading",
    "empty",
    "error",
    "success",
    "recovery",
    "permission",
    "offline",
    "accessibility",
)


_PLACEHOLDER_RE = re.compile(
    r"\b(?:todo|tbd|n/?a|unknown|unspecified|fill\s+in|your\s+choice)\b|\?{2,}", re.I
)
_VAGUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("make_it_better", re.compile(r"\bmake\s+(?:it|this)\s+better\b", re.I)),
    ("do_something", re.compile(r"\bdo\s+something\b", re.I)),
    (
        "as_needed",
        re.compile(r"\bas\s+needed\b|\bas\s+appropriate\b|\bas\s+necessary\b", re.I),
    ),
    ("works", re.compile(r"\b(?:it|this|that)\s+works\b|\bshould\s+work\b", re.I)),
    ("fix_it", re.compile(r"\bfix\s+(?:it|this|that)\b", re.I)),
    ("etcetera", re.compile(r"\betc\.?\b|\band\s+so\s+on\b", re.I)),
    ("whatever", re.compile(r"\bwhatever\b|\banyhow\b", re.I)),
    ("stuff", re.compile(r"\bstuff\b|\bsomething\s+like\s+that\b", re.I)),
)

# These are deliberately words, not a parser.  They identify an action or a
# state transition without claiming that the sentence is semantically true.
_ACTION_RE = re.compile(
    r"\b(?:allow|approve|assert|block|build|call|capture|change|check|consume|"
    r"contain|create|delete|deny|detect|disable|display|emit|enable|equal|"
    r"fail|fetch|finish|generate|has|have|is|are|keep|list|measure|migrate|"
    r"must|never|notify|open|pass|prevent|produce|publish|record|reject|"
    r"release|remove|report|respond|return|run|save|show|start|stop|store|"
    r"succeed|succeeds|test|tests|update|updates|use|uses|validate|validates|"
    r"verify|verifies|visible|write|writes|work|works|fail|fails|reject|rejects|"
    r"record|records|recorded|produce|produces|receive|receives|receiving|"
    r"duplicate|release|releases|approve|approves|approval|run|runs|can|cannot|shall|will)\b",
    re.I,
)
_OBSERVABLE_RE = re.compile(
    r"\b(?:accept(?:ed|ance)?|actual|artifact|assert(?:ion)?|bound|check|"
    r"code|count|digest|error|event|exit|fail(?:ed|ure)?|file|hash|latency|"
    r"metric|output|pass(?:ed)?|proof|receipt|record(?:ed|ing|s)?|response|result|status|"
    r"timestamp|url|visible|within|under|over|equals?|contains?|rejected|"
    r"denied|created|updated|deleted|approved|approve|approval|rejected|visible)\b|sha-?256|given/when/then|\b\d+\b",
    re.I,
)


@dataclass(frozen=True)
class IntentFinding:
    """One deterministic reason a statement should not cross a gate."""

    code: str
    message: str

    def as_dict(self) -> dict[str, str]:
        """Return the stable code and human-readable explanation for a receipt."""
        return {"code": self.code, "message": self.message}


class IntentQualityError(ValueError):
    """Raised when a statement is too vague to bind to a proof gate."""

    def __init__(self, finding: IntentFinding):
        super().__init__(f"{finding.code}: {finding.message}")
        self.code = finding.code
        self.message = finding.message


def normalize(value: Any) -> str:
    """Normalize whitespace without changing the author's words."""
    return " ".join(value.split()) if isinstance(value, str) else ""


def assess(
    value: Any,
    *,
    field: str,
    require_action: bool = True,
    require_observable: bool = False,
) -> tuple[str, list[IntentFinding]]:
    """Return normalized text and deterministic clarity findings.

    This function intentionally returns findings instead of deciding whether a
    mission is safe.  Callers map the findings to their own stable error type
    and retain their existing human/authority boundaries.
    """
    text = normalize(value)
    findings: list[IntentFinding] = []
    if _PLACEHOLDER_RE.search(text):
        findings.append(
            IntentFinding(
                "INTENT_PLACEHOLDER",
                f"{field} contains a placeholder or unresolved value",
            )
        )
    for name, pattern in _VAGUE_PATTERNS:
        if pattern.search(text):
            findings.append(
                IntentFinding(
                    "INTENT_VAGUE_LANGUAGE", f"{field} contains vague phrase: {name}"
                )
            )
            break
    if require_action and not _ACTION_RE.search(text):
        findings.append(
            IntentFinding(
                "INTENT_NO_ACTION",
                f"{field} does not state an observable action or state transition",
            )
        )
    if require_observable and not _OBSERVABLE_RE.search(text):
        findings.append(
            IntentFinding(
                "INTENT_NOT_OBSERVABLE",
                f"{field} does not name observable evidence or an outcome boundary",
            )
        )
    return text, findings


def require_clear(
    value: Any,
    *,
    field: str,
    require_action: bool = True,
    require_observable: bool = False,
) -> str:
    """Normalize and fail closed on the first clarity finding."""
    text, findings = assess(
        value,
        field=field,
        require_action=require_action,
        require_observable=require_observable,
    )
    if findings:
        raise IntentQualityError(findings[0])
    return text


def findings_as_dict(
    value: Any,
    *,
    field: str,
    require_action: bool = True,
    require_observable: bool = False,
) -> list[dict[str, str]]:
    """Expose stable findings for receipts and diagnostics without raising."""
    _text, findings = assess(
        value,
        field=field,
        require_action=require_action,
        require_observable=require_observable,
    )
    return [finding.as_dict() for finding in findings]


class ProductMissionError(ValueError):
    """Closed, machine-readable failure from Product Missions."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.guidance = explain_failure(code, message)


def _slug(value: str, fallback: str = "product") -> str:
    result = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (result or fallback)[:48]


_FENCE = re.compile(r"^(`{3,}|~{3,})(.*)$")
_Sections = list[tuple[str, list[tuple[int, str]]]]


def _closes_fence(text: str, fence: str, language: str) -> bool:
    match = _FENCE.match(text.strip())
    if not match or not match[1].startswith(fence):
        return False
    suffix = match[2].strip().lower()
    return not suffix or suffix == language and language in {"gherkin", "feature"}


def _prd_lines(
    text: str, diagnostics: dict[str, int]
) -> Iterable[tuple[str, str | None]]:
    """Keep original offsets. Only closed, explicitly marked scenarios count."""
    lines = enumerate(text.splitlines(), 1)
    for number, line in lines:
        marker = _FENCE.match(line.strip())
        if not marker:
            yield line, line
            continue
        fence, info = marker.groups()
        language = info.strip().lower()
        scenario = language in {"gherkin", "feature"}
        yield "", None
        block = []
        for _, body in lines:
            if _closes_fence(body, fence, language):
                break
            block.append(body)
        else:
            diagnostics["unclosed"] = number
            return
        if not scenario and any(
            re.match(r"^\s*(?:Scenario(?: Outline)?:|Given\s+)", row, re.I)
            for row in block
        ):
            diagnostics.setdefault("skipped", number)
        for body in block:
            yield "", body if scenario else None
        yield "", None


_EXCLUDED = re.compile(r"^(?:non[ -]?goals?|out[ -]of[ -]scope|excluded)\b", re.I)


@dataclass(frozen=True)
class _ParsedPrd:
    prose: str
    scenarios: list[str | None]
    sections: _Sections
    non_goals: list[str]
    fences: dict[str, int]


def _parse_prd(text: str) -> _ParsedPrd:
    sections: _Sections = [("document", [])]
    excluded: dict[str, None] = {}
    excluded_depth = 0
    prose, scenarios = [], []
    fences: dict[str, int] = {}
    for number, (line, scenario) in enumerate(_prd_lines(text, fences), 1):
        heading = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading and (not excluded_depth or len(heading[1]) <= excluded_depth):
            title = heading[2].strip()
            excluded_depth = len(heading[1]) if _EXCLUDED.match(title) else 0
            if not excluded_depth:
                sections.append((title, []))
        prose.append("" if excluded_depth else line)
        scenarios.append(None if heading or excluded_depth else scenario)
        if line and (bullet := _clean_bullet(line)):
            if excluded_depth:
                excluded[bullet] = None
            else:
                sections[-1][1].append((number, bullet))
    return _ParsedPrd("\n".join(prose), scenarios, sections, list(excluded), fences)


def _clean_bullet(line: str) -> str | None:
    match = re.match(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)(.+?)\s*$", line)
    if not match:
        return None
    value = re.sub(r"^\[[ xX]\]\s*", "", match.group(1)).strip()
    return value or None


def _stable_requirement_id(statement: str) -> str:
    explicit = re.match(
        r"^((?:REQ|FR|NFR)-[A-Za-z0-9_.-]+)\s*[:.-]?\s+", statement, re.I
    )
    if explicit:
        return explicit.group(1).upper()
    normalized = " ".join(statement.lower().split())
    return f"REQ-{_sha(normalized.encode('utf-8'))[:10].upper()}"


def _is_requirement(statement: str, section: str) -> bool:
    section_words = section.lower()
    if any(
        word in section_words
        for word in ("requirement", "feature", "user stor", "must")
    ):
        return True
    return bool(
        re.search(
            r"\b(?:shall|must|as an?\s+.+?\s+i want|when\s+.+?\s+then)\b",
            statement,
            re.I,
        )
    )


def _requirement_kind(statement: str, section: str) -> str:
    value = f"{section} {statement}".lower()
    if any(
        word in value
        for word in ("security", "privacy", "permission", "encrypt", "auth")
    ):
        return "trust"
    if any(
        word in value
        for word in ("latency", "performance", "availability", "reliability")
    ):
        return "nonfunctional"
    if any(
        word in value
        for word in (
            "screen",
            "page",
            "button",
            "form",
            "user",
            "operator",
            "customer",
            "dashboard",
            "login",
            "mobile",
            "web",
        )
    ):
        return "experience"
    return "functional"


def _reject_duplicate_requirement(identifier: str, strict: bool) -> None:
    if strict:
        raise ProductMissionError(
            "INTENT_REQUIREMENT_DUPLICATE", f"duplicate requirement: {identifier}"
        )


def _extract_requirements(
    text: str, *, reject_duplicate_ids: bool = False
) -> list[dict[str, Any]]:
    return _requirements_from_sections(_parse_prd(text).sections, reject_duplicate_ids)


def _requirements_from_sections(
    sections: _Sections, reject_duplicate_ids: bool = False
) -> list[dict[str, Any]]:
    requirements: list[dict[str, Any]] = []
    seen: set[str] = set()
    bullets = ((heading, n, s) for heading, items in sections for n, s in items)
    for section, number, statement in bullets:
        if not _is_requirement(statement, section):
            continue
        normalized = " ".join(statement.split())
        requirement_id = _stable_requirement_id(normalized)
        if requirement_id in seen:
            _reject_duplicate_requirement(requirement_id, reject_duplicate_ids)
            continue
        seen.add(requirement_id)
        dependencies = {
            item.upper()
            for item in re.findall(
                r"\b(?:REQ|FR|NFR)-[A-Za-z0-9_.-]+\b", normalized, re.I
            )
        }
        dependencies.discard(requirement_id)
        kind = _requirement_kind(normalized, section)
        requirements.append(
            {
                "id": requirement_id,
                "statement": normalized,
                "section": section,
                "source_line": number,
                "kind": kind,
                "user_facing": kind == "experience",
                "depends_on_requirements": sorted(dependencies),
            }
        )
    if len(requirements) > MAX_REQUIREMENTS:
        raise ProductMissionError(
            "REQUIREMENT_LIMIT",
            f"PRD contains more than {MAX_REQUIREMENTS} requirement atoms",
        )
    return requirements


def _bullets_in_sections(sections: _Sections, names: Iterable[str]) -> list[str]:
    values: dict[str, None] = {}
    for heading, items in sections:
        section = heading.lower()
        if any(name in section for name in names):
            for _, bullet in items:
                values[bullet] = None
    return list(values)


def _extract_actors(text: str, sections: _Sections) -> list[str]:
    actors: dict[str, None] = {}
    for item in _bullets_in_sections(sections, ("role", "actor", "persona", "user")):
        actor = item.split(":", 1)[0].strip()
        if 1 <= len(actor) <= 80:
            actors[actor] = None
    for match in re.finditer(r"\bAs an?\s+([^,\n]+)", text, re.I):
        actor = match.group(1).strip()
        if actor:
            actors[actor] = None
    return list(actors)


def _extract_product_facts(sections: _Sections) -> dict[str, list[str]]:
    """Extract only explicitly declared product facts from named PRD sections."""
    return {
        "jobs": _bullets_in_sections(sections, ("job", "task", "responsibilit")),
        "pains": _bullets_in_sections(sections, ("pain", "problem", "friction")),
        "desired_outcomes": _bullets_in_sections(
            sections, ("desired outcome", "outcome", "goal")
        ),
        "journeys": _bullets_in_sections(
            sections, ("journey", "workflow", "user flow")
        ),
        "business_rules": _bullets_in_sections(
            sections, ("business rule", "policy", "decision rule")
        ),
        "data_ownership": _bullets_in_sections(
            sections,
            ("data ownership", "data owner", "retention", "export", "deletion"),
        ),
        "trust_boundaries": _bullets_in_sections(
            sections,
            ("trust boundary", "trust", "security boundary", "privacy boundary"),
        ),
        "external_effects": _bullets_in_sections(
            sections,
            (
                "external effect",
                "side effect",
                "message",
                "deploy",
                "publish",
                "payment",
            ),
        ),
        "approval_requirements": _bullets_in_sections(
            sections, ("approval", "human review", "authorization")
        ),
        "success_events": _bullets_in_sections(
            sections, ("success event", "outcome event", "metric event", "telemetry")
        ),
    }


def _extract_acceptance(lines: Iterable[str | None]) -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for number, line in enumerate(lines, 1):
        if line is None:
            current = None
            continue
        match = re.match(r"^\s*Scenario(?: Outline)?:\s*(.+?)\s*$", line, re.I)
        if match:
            current = {
                "id": f"AC-{len(scenarios) + 1:03d}",
                "title": match.group(1),
                "source_line": number,
                "steps": [],
            }
            scenarios.append(current)
            continue
        if current and re.match(r"^\s*(?:Given|When|Then|And|But)\s+\S", line, re.I):
            current["steps"].append(line.strip())
    return [item for item in scenarios if _has_acceptance_steps(item["steps"])]


def spec_requirement(item):
    """Project a requirement identically for draft review and Studio handoff."""
    identifier = item["id"]
    body = re.sub(
        rf"^{re.escape(identifier)}\s*[:.-]?\s+", "", item["statement"], flags=re.I
    )
    if re.match(r"(The system shall|When|While|If|Where)\b", body, re.I):
        return f"- {body} (`{identifier}`)"
    return f"- When `{identifier}` applies, the system shall return the declared outcome: {item['statement']}"


def _strict_reasons(requirements, examples):
    # A base install can still bind examples and use the local clarity checks.
    try:
        from specline.strict_lint import strict_validate_text
    except ImportError:
        return {}
    lines = ["## MUST — Product intent", "### Requirements (EARS)"]
    lines.extend(map(spec_requirement, requirements))
    targets = {i: item["id"] for i, item in enumerate(requirements, 3)}
    lines.extend(["### Acceptance criteria (Gherkin)", "```gherkin"])
    for case in examples:
        lines.append(f"Scenario: {case['title']}")
        targets[len(lines)] = case["id"]
        for step in case["steps"]:
            lines.append(f"  {step}")
            targets[len(lines)] = case["id"]
    lines.append("```")
    result = {}
    for block in strict_validate_text("\n".join(lines)).blocks:
        if target := targets.get(block.line):
            result.setdefault(
                target, f"{block.code} · {block.message.split(': ')[0][:112]}"
            )
    return result


def _return_gap(code, item, message):
    return {
        "code": code,
        "severity": "blocking",
        "message": message,
        "target": item["id"],
        "source_line": item["source_line"],
        "return_to": "intake_grill",
    }


def _acceptance_links(examples, ids):
    """A sole requirement is unambiguous. Shared tests require explicit owners."""
    missing = set(ids)
    gaps = []
    for item in examples:
        marker = re.match(r"^\[([^\]]*)\]\s*(.*)$", item["title"])
        owners = [s.strip().upper() for s in marker[1].split(",")] if marker else []
        if not marker and len(ids) == 1:
            owners = list(ids)
        if not owners or not set(owners) <= ids or len(set(owners)) != len(owners):
            gaps.append(_return_gap("SPEC_LINK", item, item["title"][:200]))
            owners = []
        item["requirement_ids"] = owners
        missing.difference_update(owners)
    return missing, gaps


def _intent_returns(requirements, examples):
    if not requirements:
        return []
    missing, gaps = _acceptance_links(examples, {item["id"] for item in requirements})
    link_pending = bool(gaps)
    strict = _strict_reasons(requirements, examples)
    for case in examples:
        if case["requirement_ids"] and case["id"] in strict:
            gaps.append(
                _return_gap(
                    "SPEC_SCENARIO",
                    case,
                    f"{strict[case['id']]} · {case['title'][:150]}",
                )
            )
    for item in requirements:
        key, statement = item["id"], item["statement"]
        _, local = assess(statement, field=key, require_action=False)
        reason = strict.get(key) or (local[0].code if local else "")
        if reason:
            gaps.append(
                _return_gap("SPEC_INTENT", item, f"{reason} · {statement[:240]}")
            )
        elif examples and key in missing and not link_pending:
            gaps.append(_return_gap("SPEC_EXAMPLE", item, statement[:240]))
    return gaps


def _intent_question(gap):
    key, code = gap["target"], gap["code"]
    section, title, hint = {
        "SPEC_LINK": (
            "Acceptance",
            f"Which requirements does {key} verify?",
            "Enter requirement IDs from your PRD. Separate shared IDs with commas.",
        ),
        "SPEC_INTENT": (
            "Requirements",
            f"What exact result should {key} produce?",
            "Rewrite this requirement in one sentence with an observable result and any necessary threshold.",
        ),
        "SPEC_SCENARIO": (
            "Acceptance",
            f"What observable steps should replace {key}?",
            "Rewrite the Given, When and Then steps using only values declared in your requirements.",
        ),
        "SPEC_EXAMPLE": (
            "Acceptance",
            f"How will you verify {key}?",
            "Write Given, When and Then on separate lines. State an observable result.",
        ),
    }[code]
    return {
        **gap,
        "id": f"Q-{code}-{key}",
        "gap_code": code,
        "order": 40,
        "depends_on": ["Q-REQUIREMENTS", "Q-ACCEPTANCE"],
        "section": section,
        "title": title,
        "recommendation": hint,
        "prompt": gap["message"],
        "evidence": f"PRD line {gap['source_line']}",
    }


def _has_acceptance_steps(steps: list[str]) -> bool:
    remaining = iter(step.split(None, 1)[0].lower() for step in steps)
    return all(keyword in remaining for keyword in ("given", "when", "then"))


def _ux_audit(text: str, requirements: list[dict[str, Any]]) -> dict[str, str]:
    user_facing = any(item["user_facing"] for item in requirements)
    lowered = text.lower()
    result = {}
    for state in UX_STATES:
        if not user_facing:
            result[state] = "not_applicable"
        else:
            result[state] = (
                "declared"
                if re.search(rf"\b{re.escape(state)}\b", lowered)
                else "missing"
            )
    return result


def _project_name(text: str, fallback: str) -> str:
    title = re.search(r"^#\s+(.+?)\s*$", text, re.M)
    return _slug(title.group(1) if title else fallback)


def _product_gaps(
    requirements: list[dict[str, Any]],
    acceptance: list[dict[str, Any]],
    actors: list[str],
    outcomes: list[str],
    ux_states: dict[str, str],
    facts: dict[str, list[str]],
) -> list[dict[str, str]]:
    gaps: list[dict[str, str]] = []
    checks = (
        (
            not requirements,
            "REQUIREMENTS_MISSING",
            "blocking",
            "Add at least one testable requirement.",
        ),
        (
            not acceptance,
            "ACCEPTANCE_MISSING",
            "blocking",
            "Add a scenario with Given, When and Then steps in order.",
        ),
        (not actors, "ACTORS_MISSING", "advisory", "Name the user or operator roles."),
        (
            not outcomes,
            "OUTCOMES_MISSING",
            "advisory",
            "Declare a measurable product outcome.",
        ),
        (
            not facts["journeys"],
            "JOURNEYS_MISSING",
            "advisory",
            "Declare at least one end-to-end user journey.",
        ),
        (
            not facts["data_ownership"],
            "DATA_OWNERSHIP_MISSING",
            "advisory",
            "Declare who owns, exports, retains, and deletes product data.",
        ),
        (
            not facts["trust_boundaries"],
            "TRUST_BOUNDARIES_MISSING",
            "advisory",
            "Declare the product trust boundaries.",
        ),
        (
            not facts["approval_requirements"],
            "APPROVAL_REQUIREMENTS_MISSING",
            "advisory",
            "Declare which external or irreversible effects require approval.",
        ),
        (
            not facts["success_events"],
            "SUCCESS_EVENTS_MISSING",
            "advisory",
            "Declare measurable events that prove the product outcome.",
        ),
    )
    gaps.extend(
        {"code": code, "severity": severity, "message": message}
        for missing, code, severity, message in checks
        if missing
    )
    gaps.extend(
        {
            "code": f"UX_{state.upper()}_MISSING",
            "severity": "advisory",
            "message": f"Declare the {state} experience state.",
        }
        for state, status in ux_states.items()
        if status == "missing"
    )
    return gaps


def analyze_product_text(
    text: str,
    source_name: str,
    project: str | None = None,
    bindings: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return deterministic Product Graph facts without writing product artifacts."""
    return analyze_product_source(text, source_name, project, bindings)[0]


def analyze_product_source(
    text: str,
    source_name: str,
    project: str | None = None,
    bindings: dict[str, str] | None = None,
    *,
    reject_duplicate_ids: bool = False,
) -> tuple[dict[str, Any], str]:
    """Return the graph and the same prose used to select intake frameworks."""
    source_bytes = text.encode("utf-8")
    if not source_bytes or len(source_bytes) > MAX_PRD_BYTES:
        raise ProductMissionError(
            "PRD_SIZE_INVALID", f"PRD must be 1-{MAX_PRD_BYTES} UTF-8 bytes"
        )
    parsed = _parse_prd(text)
    text, sections = parsed.prose, parsed.sections
    project_id = (
        _slug(project) if project else _project_name(text, Path(source_name).stem)
    )
    requirements = _requirements_from_sections(sections, reject_duplicate_ids)
    acceptance = _extract_acceptance(parsed.scenarios)
    actors = _extract_actors(text, sections)
    facts = _extract_product_facts(sections)
    outcomes = _bullets_in_sections(sections, ("outcome", "success", "goal", "metric"))
    constraints = _bullets_in_sections(
        sections, ("constraint", "non-functional", "guardrail", "security", "privacy")
    )
    assumptions = _bullets_in_sections(sections, ("assumption",))
    unknowns = _bullets_in_sections(sections, ("unknown", "question", "open issue"))
    ux_states = _ux_audit(text, requirements)
    gaps = _product_gaps(requirements, acceptance, actors, outcomes, ux_states, facts)
    if not acceptance and (skipped := parsed.fences.get("skipped")):
        gap = next(item for item in gaps if item["code"] == "ACCEPTANCE_MISSING")
        gap["message"] += (
            f" Skipped fence at line {skipped}. Mark the opening fence `gherkin` or `feature`."
        )
    if unclosed := parsed.fences.get("unclosed"):
        gaps.insert(
            0,
            {
                "code": "PRD_FENCE_UNCLOSED",
                "severity": "blocking",
                "message": f"Close the fence opened at line {unclosed} before continuing.",
            },
        )
    gaps.extend(_intent_returns(requirements, acceptance))
    source_sha = _sha(source_bytes)
    core = {
        "schema": PRODUCT_GRAPH_SCHEMA,
        "project": project_id,
        "source": {
            "name": Path(source_name).name,
            "sha256": source_sha,
            "bytes": len(source_bytes),
        },
        "actors": actors,
        **facts,
        "requirements": requirements,
        "acceptance": acceptance,
        "outcomes": outcomes,
        "constraints": constraints,
        **({"non_goals": parsed.non_goals} if parsed.non_goals else {}),
        "assumptions": assumptions,
        "unknowns": unknowns,
        "bindings": dict(sorted((bindings or {}).items())),
        "ux_states": ux_states,
        "gaps": gaps,
        "status": "needs_input"
        if any(item["severity"] == "blocking" for item in gaps)
        else "ready",
        "markers": [
            "PRODUCT_GRAPH_BOUND",
            "REQUIREMENT_ATOMS_STABLE",
            "PRODUCT_GAPS_EXPOSED",
            "UX_STATES_AUDITED",
            "PRODUCT_TRUST_MODEL_BOUND",
            "PRODUCT_OUTCOME_EVENTS_BOUND",
        ],
    }
    return core, text


PRD_GRILL_SCHEMA = "factory.prd_grill.v1"
MAX_QUESTIONS = {"quick": 3, "deep": 5}
_QUICK_CODES = {
    "PRD_FENCE_UNCLOSED",
    "REQUIREMENTS_MISSING",
    "ACCEPTANCE_MISSING",
    "ACTORS_MISSING",
    "OUTCOMES_MISSING",
    "JOURNEYS_MISSING",
    "TRUST_BOUNDARIES_MISSING",
    "APPROVAL_REQUIREMENTS_MISSING",
    "SUCCESS_EVENTS_MISSING",
}
_QUESTION_SPECS = {
    "PRD_FENCE_UNCLOSED": {
        "id": "Q-FENCE",
        "order": 1,
        "section": "Source",
        "title": "Where does this block end?",
        "prompt": "Close the block.",
        "recommendation": "Use the same fence character and at least the opening length.",
        "depends_on": [],
    },
    "REQUIREMENTS_MISSING": {
        "id": "Q-REQUIREMENTS",
        "order": 10,
        "section": "Requirements",
        "title": "What must the first release demonstrably do?",
        "prompt": "List the smallest set of observable system or user behaviours needed for the first release.",
        "recommendation": "Start with one to three things the app must do. For each, say who acts, what happens, and what they can see afterward.",
        "depends_on": [],
    },
    "ACTORS_MISSING": {
        "id": "Q-ACTORS",
        "order": 20,
        "section": "Actors",
        "title": "Who owns each important action?",
        "prompt": "Name the user, operator, reviewer, or system role that starts, approves, and consumes the workflow.",
        "recommendation": "Start with the primary user and the human owner for irreversible actions.",
        "depends_on": [],
    },
    "OUTCOMES_MISSING": {
        "id": "Q-OUTCOMES",
        "order": 30,
        "section": "Outcomes",
        "title": "What measurable change makes this worth shipping?",
        "prompt": "State one outcome, its unit, and the threshold or event that would show progress.",
        "recommendation": "Choose one observable event or bounded time, quality, or completion measure; keep unavailable baselines explicit.",
        "depends_on": [],
    },
    "JOURNEYS_MISSING": {
        "id": "Q-JOURNEY",
        "order": 40,
        "section": "Journeys and business rules",
        "title": "What is the first end-to-end journey?",
        "prompt": "Describe the smallest user journey from trigger to visible success, including the decision point that matters.",
        "recommendation": "Use one primary actor and one success state before adding alternative flows.",
        "depends_on": ["Q-ACTORS"],
    },
    "ACCEPTANCE_MISSING": {
        "id": "Q-ACCEPTANCE",
        "order": 50,
        "section": "Acceptance",
        "title": "How will the team know the requirement works?",
        "prompt": "Provide a Given/When/Then scenario for the most important requirement.",
        "recommendation": "Describe the starting situation, the user's action, and the visible result. Include what the app should do when the action fails.",
        "depends_on": ["Q-REQUIREMENTS"],
    },
    "DATA_OWNERSHIP_MISSING": {
        "id": "Q-DATA-OWNERSHIP",
        "order": 60,
        "section": "Data ownership and trust boundaries",
        "title": "Who controls the product data?",
        "prompt": "State who owns data and how retention, export, and deletion are controlled.",
        "recommendation": "Name the accountable owner and the user-controlled export or deletion boundary.",
        "depends_on": [],
    },
    "TRUST_BOUNDARIES_MISSING": {
        "id": "Q-TRUST",
        "order": 70,
        "section": "Data ownership and trust boundaries",
        "title": "What data or authority boundary must stay intact?",
        "prompt": "Name the boundary that prevents unsafe disclosure, authority escalation, or cross-tenant access.",
        "recommendation": "Prefer an explicit workspace, tenant, credential, or approval boundary over a generic security claim.",
        "depends_on": [],
    },
    "APPROVAL_REQUIREMENTS_MISSING": {
        "id": "Q-APPROVAL",
        "order": 80,
        "section": "External effects and approvals",
        "title": "Which effects require a human decision?",
        "prompt": "List any publish, deploy, delete, payment, credential, connector, or external-message action that needs approval.",
        "recommendation": "Keep irreversible or externally visible effects human-controlled by default.",
        "depends_on": [],
    },
    "SUCCESS_EVENTS_MISSING": {
        "id": "Q-SUCCESS-EVENT",
        "order": 90,
        "section": "Success events",
        "title": "Which event proves the intended outcome?",
        "prompt": "Name the event and measurement boundary that will show the product outcome happened.",
        "recommendation": "Record an observed or measured event; do not infer causal improvement without a baseline.",
        "depends_on": ["Q-OUTCOMES"],
    },
}


_THEMES = (
    ("access", ("auth", "login", "permission", "role", "account")),
    ("onboarding", ("onboard", "signup", "setup", "first run")),
    ("trust", ("security", "privacy", "consent", "encrypt", "audit")),
    ("integration", ("webhook", "api", "connector", "import", "export", "sync")),
    ("insight", ("analytics", "report", "dashboard", "metric", "insight")),
    ("workflow", ("create", "update", "approve", "review", "schedule", "notify")),
)


def _theme(requirement: dict[str, Any]) -> str:
    text = requirement["statement"].lower()
    for name, words in _THEMES:
        if any(word in text for word in words):
            return name
    return "core"


def _slice_gates(requirements: list[dict[str, Any]]) -> list[str]:
    text = " ".join(item["statement"] for item in requirements).lower()
    gates = ["unit", "requirement-mutation", "receipt-trace"]
    if any(item["user_facing"] for item in requirements):
        gates.extend(["accessibility", "responsive-visual"])
    if any(
        word in text for word in ("auth", "permission", "security", "privacy", "secret")
    ):
        gates.append("security")
    if any(
        word in text for word in ("api", "webhook", "connector", "external", "sync")
    ):
        gates.append("integration")
    return gates


def _slice_risk(requirements: list[dict[str, Any]]) -> str:
    gates = _slice_gates(requirements)
    if "security" in gates or "integration" in gates:
        return "high"
    if "accessibility" in gates or len(requirements) > 3:
        return "medium"
    return "low"


def _slice_score(
    requirements: list[dict[str, Any]], graph: dict[str, Any]
) -> dict[str, int]:
    """Score a slice with fixed, inspectable factors; higher priority ships first."""
    owned_ids = {item["id"] for item in requirements}
    dependent_count = sum(
        bool(owned_ids.intersection(item["depends_on_requirements"]))
        for item in graph["requirements"]
        if item["id"] not in owned_ids
    )
    risk = {"low": 1, "medium": 3, "high": 5}[_slice_risk(requirements)]
    gates = _slice_gates(requirements)
    factors = {
        "user_value": min(
            5,
            1
            + sum(item["user_facing"] for item in requirements)
            + bool(graph.get("outcomes")),
        ),
        "uncertainty_retired": min(
            5, 1 + len(graph.get("unknowns", [])) + len(graph.get("assumptions", []))
        ),
        "dependency_unlock": min(5, dependent_count),
        "security_change_risk": risk,
        "implementation_review_cost": min(
            5, len(requirements) + max(0, len(gates) - 3) // 2
        ),
    }
    priority = (
        50
        + 8 * factors["user_value"]
        + 5 * factors["uncertainty_retired"]
        + 4 * factors["dependency_unlock"]
        - 6 * factors["security_change_risk"]
        - 5 * factors["implementation_review_cost"]
    )
    return {**factors, "priority": max(0, min(100, priority))}


def _requirement_groups(
    requirements: list[dict[str, Any]], maximum: int
) -> list[tuple[str, list[dict[str, Any]]]]:
    groups: list[tuple[str, list[dict[str, Any]]]] = []
    for requirement in requirements:
        name = _theme(requirement)
        if not groups or groups[-1][0] != name or len(groups[-1][1]) >= maximum:
            groups.append((name, []))
        groups[-1][1].append(requirement)
    return groups


def _value_slice(
    name: str, requirements: list[dict[str, Any]], graph: dict[str, Any]
) -> dict[str, Any]:
    digest = _sha(_canonical([item["id"] for item in requirements]))[:8]
    return {
        "id": f"slice-{name}-{digest}",
        "theme": name,
        "requirement_ids": [item["id"] for item in requirements],
        "user_outcome": f"Deliver verified behavior for {requirements[0]['id']}: {requirements[0]['statement']}",
        "risk": _slice_risk(requirements),
        "score": _slice_score(requirements, graph),
        "gates": _slice_gates(requirements),
        "vertical_contract": {
            "ui": "implement declared UX states"
            if any(item["user_facing"] for item in requirements)
            else "not_applicable",
            "behavior": "implement every bound requirement",
            "api_data": "preserve declared data ownership and trust boundaries",
            "tests": ["unit", "acceptance", "requirement-mutation"],
            "observability": ["slice_started", "slice_completed", "slice_failed"],
            "rollback": "revert the slice commit and invalidate receipts derived from it",
        },
        "experience_contract": {
            "required_states": [
                state
                for state, status in graph["ux_states"].items()
                if status != "not_applicable"
            ],
            "missing_states": [
                state
                for state, status in graph["ux_states"].items()
                if status == "missing"
            ],
        },
        "acceptance_refs": [
            item["id"]
            for item in graph["acceptance"]
            if set(item.get("requirement_ids", ())).intersection(
                r["id"] for r in requirements
            )
        ],
        "depends_on": [],
    }


def _bind_slice_dependencies(
    slices: list[dict[str, Any]], requirements: list[dict[str, Any]]
) -> None:
    owners = {
        requirement_id: item["id"]
        for item in slices
        for requirement_id in item["requirement_ids"]
    }
    requirements_by_id = {item["id"]: item for item in requirements}
    for item in slices:
        dependencies = {
            owners[dependency]
            for requirement_id in item["requirement_ids"]
            for dependency in requirements_by_id[requirement_id][
                "depends_on_requirements"
            ]
            if dependency in owners and owners[dependency] != item["id"]
        }
        item["depends_on"] = sorted(dependencies)


def _validate_slice_coverage(
    slices: list[dict[str, Any]], requirements: list[dict[str, Any]]
) -> tuple[list[str], list[str]]:
    assigned = [
        requirement for item in slices for requirement in item["requirement_ids"]
    ]
    expected = [item["id"] for item in requirements]
    if len(assigned) != len(set(assigned)) or sorted(assigned) != sorted(expected):
        raise ProductMissionError(
            "SLICE_COVERAGE_INVALID", "every requirement must be assigned exactly once"
        )
    return assigned, expected


def _atomic_write(path: Path, data: bytes, *, force: bool) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() == data:
            return path
        if not force:
            raise ProductMissionError(
                "ARTIFACT_EXISTS", f"refusing to replace {path}; use --force"
            )
    handle, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path


def _read_prd(path: Path) -> bytes:
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(65537)
    except OSError as exc:
        raise ProductMissionError("PRD_NOT_FOUND", f"cannot read PRD: {path}") from exc
    if not data or len(data) > 65536:
        raise ProductMissionError("PRD_SIZE_INVALID", "PRD must be 1-65536 UTF-8 bytes")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProductMissionError(
            "PRD_ENCODING_INVALID", "PRD must be valid UTF-8"
        ) from exc
    return data


def _repository_facts(root: Path) -> list[dict[str, str]]:
    workspace = Path(root).resolve()
    facts: list[dict[str, str]] = []
    for name in ("pyproject.toml", "package.json", "README.md", "Cargo.toml", "go.mod"):
        candidate = workspace / name
        if candidate.is_file():
            facts.append(
                {
                    "kind": "allowlisted_workspace_file",
                    "path": name,
                    "sha256": _sha(candidate.read_bytes()),
                }
            )
    return facts


def _question(code: str, gap: dict[str, str]) -> dict[str, Any]:
    if gap.get("return_to") == "intake_grill":
        return _intent_question(gap)
    if code.startswith("UX_") and code.endswith("_MISSING"):
        state = code.removeprefix("UX_").removesuffix("_MISSING").lower()
        return {
            "id": f"Q-UX-{state.upper()}",
            "order": 100,
            "section": "Experience states",
            "title": f"What should the {state} state communicate?",
            "prompt": f"Describe the user-safe {state} state for the primary journey.",
            "recommendation": "State what remains visible, the next safe action, and any permission or recovery boundary.",
            "depends_on": ["Q-REQUIREMENTS"],
            "gap_code": code,
            "severity": gap["severity"],
            "evidence": gap["message"],
        }
    spec = _QUESTION_SPECS.get(code)
    if not spec:
        raise ProductMissionError(
            "PRD_GRILL_GAP_UNSUPPORTED",
            f"no deterministic question for observed gap {code}",
        )
    return {
        **spec,
        "prompt": gap["message"]
        if code == "PRD_FENCE_UNCLOSED"
        or (code == "ACCEPTANCE_MISSING" and "Skipped fence" in gap["message"])
        else spec["prompt"],
        "gap_code": code,
        "severity": gap["severity"],
        "evidence": gap["message"],
    }


def _frontier(
    gaps: list[dict[str, str]], mode: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    candidates = [
        _question(item["code"], item)
        for item in gaps
        if mode == "deep" or item["code"] in _QUICK_CODES or item.get("return_to")
    ]
    missing_ids = {item["id"] for item in candidates}
    ready = [item for item in candidates if not (set(item["depends_on"]) & missing_ids)]
    deferred = [
        {
            **item,
            "status": "deferred",
            "deferred_by": sorted(set(item["depends_on"]) & missing_ids),
        }
        for item in candidates
        if set(item["depends_on"]) & missing_ids
    ]
    ready.sort(key=lambda item: (item["order"], item["id"]))
    selected, overflow = ready[: MAX_QUESTIONS[mode]], ready[MAX_QUESTIONS[mode] :]
    deferred.extend(
        {**item, "status": "deferred", "deferred_by": ["round_limit"]}
        for item in overflow
    )
    selected = [{**item, "status": "question"} for item in selected]
    deferred.sort(key=lambda item: (item["order"], item["id"]))
    return selected, deferred


def _markdown(receipt: dict[str, Any]) -> str:
    lines = [
        f"# PRD Grill: {receipt['project']}",
        "",
        f"Source SHA-256: `{receipt['source']['sha256']}`",
        "",
        "This is a clarification sheet. It does not modify the source PRD, approve implementation, or authorize external effects.",
        "",
        "Work with your agent one question at a time. Its recommendation is a starting point; you decide. Update the PRD with your answer before moving to dependent questions.",
        "",
    ]
    if receipt["questions"]:
        lines.extend(["## Current question frontier", ""])
        for item in receipt["questions"]:
            lines.extend(
                [
                    f"### {item['id']} — {item['title']}",
                    "",
                    item["prompt"],
                    "",
                    f"**Recommended starting point:** {item['recommendation']}",
                    "",
                    f"**Target PRD section:** {item['section']}",
                    "",
                    f"**Observed evidence:** {item['evidence']}",
                    "",
                    "**Answer:**",
                    ">",
                    "",
                ]
            )
    if receipt["deferred_questions"]:
        lines.extend(["## Deferred decisions", ""])
        for item in receipt["deferred_questions"]:
            lines.append(
                f"- `{item['id']}` waits for: {', '.join(item['deferred_by'])}."
            )
        lines.append("")
    if not receipt["questions"] and not receipt["deferred_questions"]:
        lines.extend(
            [
                "## Shared-understanding check",
                "",
                "No observed PRD gaps require a clarification question. A human still confirms the product contract before implementation.",
                "",
            ]
        )
    lines.extend(
        [
            "## Next step",
            "",
            "Update the PRD deliberately, then rerun PRD Grill and `specline optimize-prd`. Do not treat this sheet or its recommendations as implementation approval.",
            "",
        ]
    )
    return "\n".join(lines)


def _receipt_for_core(
    receipt_path: Path, core: dict[str, Any], *, force: bool
) -> tuple[dict[str, Any], bool]:
    core_sha = _sha(_canonical(core))
    if not receipt_path.is_file() or force:
        return {**core, "grill_sha256": core_sha, "generated_at": _now()}, False
    try:
        existing = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductMissionError(
            "ARTIFACT_INVALID", f"cannot read PRD Grill receipt: {receipt_path}"
        ) from exc
    if existing.get("grill_sha256") == core_sha:
        return existing, True
    raise ProductMissionError(
        "ARTIFACT_EXISTS", f"refusing to replace {receipt_path}; use --force"
    )


def _write_grill_artifacts(
    source_path: Path,
    receipt_path: Path,
    markdown_path: Path,
    source: bytes,
    receipt: dict[str, Any],
    *,
    force: bool,
) -> None:
    encoded = json.dumps(receipt, sort_keys=True).encode("utf-8") + b"\n"
    _atomic_write(source_path, source, force=force)
    _atomic_write(receipt_path, encoded, force=force)
    _atomic_write(markdown_path, _markdown(receipt).encode("utf-8"), force=force)


def _grill_questions(analysis, mode):
    questions, deferred = _frontier(analysis["gaps"], mode)
    for question in questions:
        if question["gap_code"] == "SPEC_LINK":
            question["options"] = [
                r["id"] for r in analysis["requirements"][:32] if len(r["id"]) <= 80
            ]
    return questions, deferred


def grill_prd(
    prd_path: Path,
    root: Path,
    mode: str = "quick",
    project: str | None = None,
    out_path: Path | None = None,
    confirm: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Write a bounded, source-bound PRD clarification receipt and question sheet."""
    if mode not in MAX_QUESTIONS:
        raise ProductMissionError(
            "PRD_GRILL_MODE_INVALID", "mode must be quick or deep"
        )
    source = _read_prd(Path(prd_path))
    analysis = analyze_product_text(
        source.decode("utf-8"), source_name=Path(prd_path).name, project=project
    )
    questions, deferred = _grill_questions(analysis, mode)
    if confirm and analysis["gaps"]:
        raise ProductMissionError(
            "PRD_GRILL_UNRESOLVED",
            "cannot confirm shared understanding while clarification questions remain",
        )
    project_id, source_sha = analysis["project"], _sha(source)
    status = (
        "confirmed"
        if confirm
        else ("needs_input" if analysis["gaps"] else "ready_for_confirmation")
    )
    core = {
        "schema": PRD_GRILL_SCHEMA,
        "project": project_id,
        "mode": mode,
        "status": status,
        "source": {
            "name": Path(prd_path).name,
            "sha256": source_sha,
            "bytes": len(source),
        },
        "repository_facts": _repository_facts(Path(root)),
        "observed_gaps": analysis["gaps"],
        "questions": questions,
        "deferred_questions": deferred,
        "interview": {
            **json.loads(
                files("factoryline")
                .joinpath("data", "junie_pack.json")
                .read_text(encoding="utf-8")
            )["prd_interview"],
            "next_question_id": questions[0]["id"] if questions else None,
            "unresolved_gap_codes": [item["code"] for item in analysis["gaps"]],
        },
        "markers": [
            "PRD_GRILL_SOURCE_BOUND",
            "PRD_GRILL_FACTS_LOCAL",
            "PRD_GRILL_QUESTIONS_BOUND",
            "PRD_GRILL_DRAFT_REVIEW_REQUIRED",
            *(["PRD_GRILL_SHARED_UNDERSTANDING_CONFIRMED"] if confirm else []),
        ],
        "authority": {
            "implementation": "not_authorized",
            "external_effects": "not_authorized",
        },
    }
    directory = Path(root).resolve() / ".factory" / "prd-grills" / project_id
    receipt_path = directory / f"{source_sha}.json"
    source_path = directory / f"{source_sha}.source.md"
    markdown_path = Path(out_path) if out_path else directory / f"{source_sha}.md"
    receipt, reused = _receipt_for_core(receipt_path, core, force=force)
    _write_grill_artifacts(
        source_path, receipt_path, markdown_path, source, receipt, force=force
    )
    return {
        **receipt,
        "path": str(receipt_path),
        "markdown": str(markdown_path),
        "source_copy": str(source_path),
        "idempotent": reused,
    }


def verify_prd_grill(receipt_path: Path) -> dict[str, Any]:
    """Verify a PRD Grill receipt and its captured source binding."""
    try:
        receipt = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductMissionError(
            "ARTIFACT_INVALID", f"cannot read PRD Grill receipt: {receipt_path}"
        ) from exc
    if not isinstance(receipt, dict) or receipt.get("schema") != PRD_GRILL_SCHEMA:
        raise ProductMissionError(
            "SCHEMA_UNSUPPORTED", f"expected {PRD_GRILL_SCHEMA}: {receipt_path}"
        )
    core = {
        key: value
        for key, value in receipt.items()
        if key not in {"grill_sha256", "generated_at"}
    }
    errors: list[str] = []
    if receipt.get("grill_sha256") != _sha(_canonical(core)):
        errors.append("receipt hash mismatch")
    source_path = Path(receipt_path).with_name(
        f"{receipt['source']['sha256']}.source.md"
    )
    if not source_path.is_file():
        errors.append("captured source is missing")
    elif _sha(source_path.read_bytes()) != receipt["source"]["sha256"]:
        errors.append("captured source hash mismatch")
    return {
        "valid": not errors,
        "marker": "PRD_GRILL_VERIFIED" if not errors else "PRD_GRILL_DRIFT",
        "errors": errors,
        "receipt": str(receipt_path),
    }


INTENT_DRAFT_SCHEMA = "factory.prd-intent-draft.v1"
INTENT_FINDING_SCHEMA = "factoryIntentFinding/v1"
_DOMAIN_EVIDENCE = {
    "fintech": {"eligibility": "hsf", "audit": "factoryline"},
    "healthtech": {"privacy": "factoryline", "consent": "factoryline"},
    "mobile": {"privacy-manifest": "appforge", "store-readiness": "appforge"},
    "saas": {"billing": "hsf", "entitlement": "commercial", "revocation": "commercial"},
}
_INTENT_ID = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,95}\Z")
_TEST_SELECTOR = re.compile(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+::[A-Za-z_]\w*\Z")


def _intent_path(root: Path, value: Path) -> Path:
    candidate = (root / value).resolve()
    if not candidate.is_relative_to(root):
        raise ProductMissionError(
            "INTENT_PATH_OUTSIDE_WORKSPACE", "use a workspace path"
        )
    return candidate


def _intent_digest(value: Any) -> str:
    return _sha(_canonical(value))


def _intent_finding(
    code: str, subject: str, message: str, *, severity="blocking"
) -> dict:
    return {
        "schema": INTENT_FINDING_SCHEMA,
        "id": "intent-" + _intent_digest([code, subject])[:20],
        "code": code,
        "subject": subject,
        "severity": severity,
        "resolution_required": message,
    }


def _intent_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value.strip()) <= 300
        and "\n" not in value
        and "\r" not in value
        and "\x00" not in value
        and "\x60\x60\x60" not in value
    )


def _intent_observation(value: object) -> bool:
    if type(value) is float:
        return math.isfinite(value)
    return type(value) in (bool, int) or _intent_text(value)


def _assertion_error(row: dict) -> str | None:
    for field in ("id", "requirement_id", "metric"):
        if not _INTENT_ID.fullmatch(str(row.get(field, ""))):
            return f"Give the assertion a valid {field}."
    for field in ("given", "when", "counterexample_reason"):
        if not _intent_text(row.get(field)):
            return f"Provide concrete one-line {field} evidence."
    if not _TEST_SELECTOR.fullmatch(str(row.get("test", ""))):
        return "Name a workspace-relative test file and test symbol."
    if not _falsifiable_expected(row.get("expected"), row.get("counterexample")):
        return (
            "Provide an expected scalar and a same-type counterexample that fails it."
        )
    tag = row.get("domain_evidence")
    if tag is not None and (not isinstance(tag, str) or not _INTENT_ID.fullmatch(tag)):
        return "Use a named domain evidence obligation."
    return None


def _falsifiable_expected(expected: object, negative: object) -> bool:
    return (
        _intent_observation(expected)
        and _intent_observation(negative)
        and type(expected) is type(negative)
        and expected != negative
    )


def _checked_assertions(requirements: dict, rows: list) -> tuple[list, list]:
    accepted, findings = [], []
    names: set[str] = set()
    expectations: dict[tuple[str, ...], tuple[type, object]] = {}
    for index, row in enumerate(rows, 1):
        assertion, finding = _check_assertion(
            requirements, row, index, names, expectations
        )
        if finding:
            findings.append(finding)
        else:
            accepted.append(assertion)
    return accepted, findings


def _check_assertion(requirements, row, index, names, expectations):
    if not isinstance(row, dict):
        return None, _intent_finding(
            "UNTESTABLE", str(index), "Provide an assertion object."
        )
    name = str(row.get("id") or index)
    error = _assertion_error(row)
    if error:
        return None, _intent_finding("UNTESTABLE", name, error)
    if name in names:
        return None, _intent_finding(
            "DUPLICATE_ASSERTION", name, "Give each assertion a unique name."
        )
    names.add(name)
    if row["requirement_id"] not in requirements:
        return None, _intent_finding(
            "ORPHAN_ASSERTION", name, "Link the assertion to a current PRD requirement."
        )
    key = tuple(
        " ".join(row[field].casefold().split()) for field in ("given", "when", "metric")
    )
    expected = type(row["expected"]), row["expected"]
    if expectations.setdefault(key, expected) != expected:
        return None, _intent_finding(
            "CONTRADICTORY_EXPECTATIONS",
            name,
            "Resolve conflicting outcomes for the same observation.",
        )
    assertion = {
        field: row[field]
        for field in (
            "id",
            "requirement_id",
            "metric",
            "given",
            "when",
            "test",
            "expected",
            "counterexample",
            "counterexample_reason",
        )
    }
    assertion["domain_evidence"] = row.get("domain_evidence")
    assertion["sha256"] = _intent_digest(assertion)
    return assertion, None


def _intent_coverage(requirements: dict, assertions: list, domain: str | None) -> list:
    covered = {item["requirement_id"] for item in assertions}
    evidence = {item["domain_evidence"] for item in assertions}
    return [
        *(
            _intent_finding(
                "REQUIREMENT_WITHOUT_ASSERTION",
                name,
                "Add a named assertion with a failing counterexample.",
            )
            for name in sorted(requirements.keys() - covered)
        ),
        *(
            _intent_finding(
                "DOMAIN_EVIDENCE_MISSING",
                name,
                "Bind this domain obligation to a testable assertion.",
            )
            for name in sorted(_DOMAIN_EVIDENCE.get(domain, {}).keys() - evidence)
        ),
    ]


def _intent_spec(requirements: dict, assertions: list) -> str:
    lines = [
        "# Spec: compiled PRD intent",
        "Status: draft",
        "",
        "## MUST — Functional core",
        "### Requirements (EARS)",
    ]
    for key, item in requirements.items():
        statement = re.sub(
            rf"^{re.escape(key)}\s*[:.-]?\s+", "", item["statement"], flags=re.I
        )
        lines.append(f"- {statement}")
    lines.extend(
        f"- When {item['when']}, the system shall emit {item['metric']} as {json.dumps(item['expected'], ensure_ascii=False)}."
        for item in assertions
    )
    lines.extend(["", "### Acceptance criteria (Gherkin)", "\x60\x60\x60gherkin"])
    for item in assertions:
        value = json.dumps(item["expected"], ensure_ascii=False)
        lines.extend(
            [
                f"Scenario: {item['id']} ({item['requirement_id']})",
                f"  Given {item['given']}",
                f"  When {item['when']}",
                f"  Then {item['metric']} equals {value}",
                "",
            ]
        )
    return "\n".join([*lines, "\x60\x60\x60", ""])


def _intent_spec_findings(text: str) -> list:
    try:
        from specline.strict_lint import strict_validate_text
    except ImportError as exc:
        raise ProductMissionError(
            "INTENT_SPECLINE_REQUIRED", "install Code Factory with the factory extra"
        ) from exc

    checks = strict_validate_text(text)
    return [
        _intent_finding("SPECLINE_STRICT", f"{item.code}:{index}", str(item))
        for index, item in enumerate(checks.blocks, 1)
    ]


def _intent_manifest(raw: bytes) -> dict:
    value = json.loads(raw.decode("utf-8"))
    if (
        not isinstance(value, dict)
        or value.get("schema") != "factory.prd-assertions.v1"
    ):
        raise ProductMissionError(
            "INTENT_ASSERTION_SCHEMA_INVALID", "expected factory.prd-assertions.v1"
        )
    rows = value.get("assertions")
    if not isinstance(rows, list) or len(rows) > 120:
        raise ProductMissionError(
            "INTENT_ASSERTION_LIST_INVALID", "provide at most 120 assertion rows"
        )
    domain = value.get("domain")
    if domain is not None and (
        not isinstance(domain, str) or domain not in _DOMAIN_EVIDENCE
    ):
        raise ProductMissionError(
            "INTENT_DOMAIN_INVALID", "choose fintech, healthtech, mobile, or saas"
        )
    return value


def _intent_source(root: Path, path: Path, raw: bytes) -> dict:
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": _sha(raw),
    }


def _intent_trace(requirements: dict, assertions: list) -> dict:
    by_requirement = {name: [] for name in requirements}
    by_assertion = {}
    for item in assertions:
        by_requirement[item["requirement_id"]].append(item["id"])
        by_assertion[item["id"]] = {
            "requirement_id": item["requirement_id"],
            "assertion_sha256": item["sha256"],
            "test": item["test"],
            "forge_evidence": None,
            "first_proof_evidence": None,
        }
    return {"by_requirement": by_requirement, "by_assertion": by_assertion}


def _intent_advisory(manifest: dict) -> list:
    raw = manifest.get("model_leads", [])
    if not isinstance(raw, list) or len(raw) > 120:
        raise ProductMissionError(
            "INTENT_LEADS_INVALID", "provide at most 120 advisory leads"
        )
    for lead in raw:
        if not isinstance(lead, dict) or any(
            not _intent_text(lead.get(key)) for key in ("model", "dimension", "reason")
        ):
            raise ProductMissionError(
                "INTENT_LEADS_INVALID", "each lead needs a model, dimension, and reason"
            )
    return [
        {
            "schema": "factory.intent-lead.v1",
            "status": "lead",
            "id": _intent_digest([lead["model"], lead["dimension"], lead["reason"]])[
                :20
            ],
            **{key: lead[key] for key in ("model", "dimension", "reason")},
        }
        for lead in raw
    ]


def _intent_revision(
    root: Path, previous: Path | None, requirements: dict, assertions: list
) -> dict | None:
    if previous is None:
        return None
    prior, predecessor = _prior_intent(root, _intent_path(root, previous))
    current = _intent_requirement_hashes(requirements, assertions)
    before = prior["requirement_hashes"]
    return {
        "previous_draft_sha256": prior["draft_sha256"],
        "previous_contract_sha256": predecessor,
        "added": sorted(current.keys() - before.keys()),
        "removed": sorted(before.keys() - current.keys()),
        "changed": sorted(
            key for key in current.keys() & before.keys() if current[key] != before[key]
        ),
        "evidence_requires_reverification": True,
    }


def _intent_requirement_hashes(requirements: dict, assertions: list) -> dict:
    rows = {name: [] for name in requirements}
    for item in assertions:
        rows[item["requirement_id"]].append(item["sha256"])
    return {
        name: _intent_digest([item["statement"], sorted(rows[name])])
        for name, item in requirements.items()
    }


def _read_intent_artifact(path: Path) -> Any:
    with path.open("rb") as stream:
        raw = stream.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ProductMissionError("INTENT_DRAFT_INVALID", "intent draft exceeds 1 MiB")
    return json.loads(raw.decode("utf-8"))


def _read_intent_draft(path: Path) -> dict:
    draft = _read_intent_artifact(path)
    if not isinstance(draft, dict) or draft.get("schema") != INTENT_DRAFT_SCHEMA:
        raise ProductMissionError(
            "INTENT_DRAFT_INVALID", "expected a compiled PRD intent draft"
        )
    claimed = draft.get("draft_sha256")
    if claimed != _intent_digest(
        {k: v for k, v in draft.items() if k != "draft_sha256"}
    ):
        raise ProductMissionError(
            "INTENT_DRAFT_CHANGED", "the draft digest does not match"
        )
    return draft


def _prior_intent(root: Path, path: Path) -> tuple[dict, str | None]:
    artifact = _read_intent_artifact(path)
    if (
        not isinstance(artifact, dict)
        or artifact.get("schema") != "factory.oracle-contract.v1"
    ):
        return _read_intent_draft(path), None
    digest = artifact.get("contract_sha256")
    if digest != _intent_digest(
        {k: v for k, v in artifact.items() if k != "contract_sha256"}
    ):
        raise ProductMissionError(
            "INTENT_PREDECESSOR_INVALID", "the predecessor contract digest has changed"
        )
    sources = artifact.get("sources")
    if not isinstance(sources, list) or any(
        not isinstance(item, dict) for item in sources
    ):
        raise ProductMissionError(
            "INTENT_PREDECESSOR_INVALID", "predecessor source bindings are malformed"
        )
    source = next(
        (item for item in sources if item.get("id") == "prd-intent-draft"), None
    )
    if not source:
        raise ProductMissionError(
            "INTENT_PREDECESSOR_INVALID",
            "the predecessor does not bind a PRD intent draft",
        )
    draft_path = _intent_path(root, Path(source["path"]))
    draft = _read_intent_draft(draft_path)
    if source.get("sha256") != file_sha256(draft_path):
        raise ProductMissionError(
            "INTENT_PREDECESSOR_INVALID", "the predecessor draft binding does not match"
        )
    return draft, digest


def compile_prd_intent(
    root: Path, prd: Path, assertions_path: Path, *, previous: Path | None = None
) -> dict:
    """Compile a bounded PRD assertion matrix without granting approval."""
    root = root.resolve()
    prd, assertions_path = (_intent_path(root, path) for path in (prd, assertions_path))
    prd_raw, assertions_raw = (_read_prd(path) for path in (prd, assertions_path))
    text = prd_raw.decode("utf-8")
    analysis, _ = analyze_product_source(text, prd.name, reject_duplicate_ids=True)
    requirements = {row["id"]: row for row in analysis["requirements"]}
    if not requirements:
        raise ProductMissionError(
            "INTENT_REQUIREMENTS_MISSING", "declare at least one requirement in the PRD"
        )
    manifest = _intent_manifest(assertions_raw)
    domain = manifest.get("domain")
    assertions, findings = _checked_assertions(requirements, manifest["assertions"])
    assertions.sort(key=lambda item: item["id"])
    findings.extend(_intent_coverage(requirements, assertions, domain))
    spec = _intent_spec(requirements, assertions)
    if not findings:
        findings.extend(_intent_spec_findings(spec))
    gaps = analysis["gaps"]
    review = [
        _intent_finding(
            gap["code"],
            prd.name,
            _question(gap["code"], gap)["prompt"],
            severity="review_required",
        )
        for gap in gaps
    ]
    review.extend(
        _intent_finding(code, prd.name, message, severity="review_required")
        for field, code, message in (
            ("non_goals", "NON_GOALS_MISSING", "Declare what this proposal excludes."),
            (
                "constraints",
                "NONFUNCTIONAL_REVIEW",
                "Record applicable performance, security, privacy, and accessibility constraints.",
            ),
        )
        if not analysis.get(field)
    )
    sources = [
        _intent_source(root, prd, prd_raw),
        _intent_source(root, assertions_path, assertions_raw),
    ]
    draft = {
        "schema": INTENT_DRAFT_SCHEMA,
        "valid": not findings,
        "state": "BLOCKED" if findings else "AWAITING_HUMAN_APPROVAL",
        "sources": sources,
        "spec": spec,
        "spec_sha256": _sha(spec.encode("utf-8")),
        "requirements": requirements,
        "constraints": analysis["constraints"],
        "non_goals": analysis.get("non_goals", []),
        "assumptions": analysis["assumptions"],
        "unresolved_dependencies": analysis["unknowns"],
        "assertions": assertions,
        "traceability": _intent_trace(requirements, assertions),
        "requirement_hashes": _intent_requirement_hashes(requirements, assertions),
        "findings": findings + review,
        "model_leads": _intent_advisory(manifest),
        "domain": domain,
        "domain_evidence": _DOMAIN_EVIDENCE.get(domain, {}),
        "revision": _intent_revision(root, previous, requirements, assertions),
    }
    draft["draft_sha256"] = _intent_digest(draft)
    return draft


def write_prd_intent(
    root: Path, prd: Path, assertions: Path, previous: Path | None
) -> dict:
    """Persist the exact unsigned draft and its generated SpecLine document."""
    root = root.resolve()
    draft = compile_prd_intent(root, prd, assertions, previous=previous)
    digest = draft["draft_sha256"]
    directory = _intent_path(root, Path(".factory/prd-intents") / digest)
    draft_path = _intent_path(root, directory / "draft.json")
    spec_path = _intent_path(root, directory / "spec.md")
    _atomic_write(draft_path, _canonical(draft) + b"\n", force=False)
    _atomic_write(spec_path, draft["spec"].encode("utf-8"), force=False)
    return {
        **draft,
        "path": draft_path.relative_to(root).as_posix(),
        "spec_path": spec_path.relative_to(root).as_posix(),
    }


def verified_prd_intent(root: Path, path: Path) -> dict:
    """Reject altered, incomplete, or drifted drafts at the approval boundary."""
    draft = _read_intent_draft(_intent_path(root, path))
    if not draft.get("valid"):
        raise ProductMissionError(
            "INTENT_BLOCKED", "fix every structural assertion finding before sealing"
        )
    paths = [_intent_path(root, Path(source["path"])) for source in draft["sources"]]
    current = compile_prd_intent(root, *paths)
    excluded = {"revision", "draft_sha256"}
    if _intent_digest(
        {k: v for k, v in draft.items() if k not in excluded}
    ) != _intent_digest({k: v for k, v in current.items() if k not in excluded}):
        raise ProductMissionError(
            "INTENT_SOURCE_STALE", "recompile and reapprove intent after a change"
        )
    return draft


def prd_oracle_rules(draft: dict) -> dict:
    """Project the reviewed assertions into contract rules without signing or sealing."""

    def rule(identifier, statement):
        return {
            "id": identifier,
            "statement": statement,
            "origin": "human_confirmed",
            "effect": "blocking",
            "source_id": "prd-intent-draft",
            "critical": True,
        }

    rows = draft["assertions"]
    return {
        "requirements": [
            rule(name, item["statement"])
            for name, item in draft["requirements"].items()
        ],
        "forbidden_behaviors": [
            rule(item["id"], item["counterexample_reason"]) for item in rows
        ],
        "gates": [
            {
                **rule(item["id"], item["metric"]),
                "comparison": "equals",
                "value": json.dumps(item["expected"]),
            }
            for item in rows
        ],
        "negative_cases": [
            rule(
                item["id"],
                f"{item['metric']} = {json.dumps(item['counterexample'], ensure_ascii=False)}",
            )
            for item in rows
        ],
        "invariants": [
            rule(item["id"], f"Preserve the sealed assertion digest {item['sha256']}.")
            for item in rows
        ],
        "tests": [
            {**rule(item["id"], item["test"]), "path": item["test"].split("::", 1)[0]}
            for item in rows
        ],
        "exceptions": [
            {
                **rule("waiver-boundary", "Signed waivers resolve intent review only."),
                "source_id": "human-intent-approval",
                "effect": "advisory",
                "critical": False,
            }
        ],
    }
