"""Build-bound AppForge submission assurance and human-readable dossier.

The gate joins local App Review, Store media, and SaaS lifecycle receipts for
one iOS candidate.  It does not communicate with Apple, create a TestFlight
build, submit an app, or certify that Apple will approve it.
"""

from __future__ import annotations

from .contract import bounded_text, require_candidate_identity
from .revenue_evidence import read_receipt, receipt_paths


from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import hashlib
import json
import tempfile

from .app_review_gate import SCHEMA as APP_REVIEW_SCHEMA
from .appforge_evidence_kit import DOSSIER_INPUT_SCHEMA, DOSSIER_LANES as _DOSSIER_LANES
from .appforge_quality_audit import RECEIPT_SCHEMA as QUALITY_AUDIT_SCHEMA
from .appforge_store_media import RECEIPT_SCHEMA as STORE_MEDIA_SCHEMA
from .contract import AtomicOutputExistsError, publish_file_exclusive, write_atomic_json
from .revenueforge import AUTHORITY, RevenueForgeError
from .saas_proof import RECEIPT_SCHEMA as SAAS_PROOF_SCHEMA
from .appforge_oracle import (
    RECEIPT_SCHEMA as ORACLE_AUTHORITY_RECEIPT_SCHEMA,
    verify_appforge_oracle_authority,
)
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha
from . import file_sha256


CONTRACT_SCHEMA = "factory.appforge.submission-assurance-contract.v1"
RECEIPT_SCHEMA = "factory.appforge.submission-assurance-receipt.v1"
MAX_BYTES = 1_048_576
CANDIDATE_KEYS = ("bundle_identifier", "version", "build_number", "source_commit")
SUBMISSION_GATES = (
    (
        "App Review readiness",
        APP_REVIEW_SCHEMA,
        "candidate",
        ("marker", "APP_REVIEW_READY"),
    ),
    (
        "Store media truth",
        STORE_MEDIA_SCHEMA,
        "candidate",
        ("marker", "APPFORGE_STORE_MEDIA_READY"),
    ),
    (
        "SaaS identity to entitlement",
        SAAS_PROOF_SCHEMA,
        "release_candidate",
        ("verdict", "verified"),
    ),
    (
        "UX, accessibility, and full-stack audit",
        QUALITY_AUDIT_SCHEMA,
        "candidate",
        ("marker", "APPFORGE_QUALITY_AUDIT_READY"),
    ),
)


def _text(value: object, field: str, *, limit: int = 500) -> str:
    return bounded_text(
        value,
        field,
        limit=limit,
        error_type=RevenueForgeError,
        code="APPFORGE_ASSURANCE_CONTRACT_INVALID",
    )


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if len(result) != 64 or any(
        character not in "0123456789abcdef" for character in result
    ):
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_CONTRACT_INVALID",
            f"{field} must be a SHA-256 hex digest",
        )
    return result


def _candidate(value: object, field: str) -> dict[str, str]:
    return require_candidate_identity(
        value,
        field,
        CANDIDATE_KEYS,
        text_fn=_text,
        error_type=RevenueForgeError,
        code="APPFORGE_ASSURANCE_CANDIDATE_INVALID",
        limit=200,
    )


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    workspace = root.resolve()
    resolved = path.resolve() if path.is_absolute() else (workspace / path).resolve()
    try:
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_PATH_REJECTED", "paths must remain inside the workspace"
        ) from exc
    if exists and not resolved.is_file():
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_INPUT_UNAVAILABLE",
            "input must be a regular workspace file",
        )
    return resolved


def _read_json(
    root: Path, path: Path, *, schema: str | None = None
) -> tuple[dict[str, Any], Path]:
    source = _local(root, path)
    if source.stat().st_size > MAX_BYTES:
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_INPUT_TOO_LARGE", "JSON input exceeds 1 MiB"
        )
    try:
        value = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_INPUT_INVALID", "input must be valid JSON"
        ) from exc
    if not isinstance(value, dict) or (schema and value.get("schema") != schema):
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_SCHEMA_REJECTED",
            f"expected {schema}" if schema else "input must be an object",
        )
    return value, source


def _valid_receipt(value: dict[str, Any], schema: str) -> bool:
    supplied = value.get("receipt_sha256")
    if not isinstance(supplied, str) or len(supplied) != 64:
        return False
    core = {key: item for key, item in value.items() if key != "receipt_sha256"}
    return value.get("schema") == schema and _sha(core) == supplied


def _publish_exclusive(source: Path, destination: Path) -> None:
    try:
        publish_file_exclusive(source, destination)
    except AtomicOutputExistsError as exc:
        raise _output_exists(destination) from exc


def _output_exists(destination: Path) -> RevenueForgeError:
    return RevenueForgeError(
        "APPFORGE_ASSURANCE_OUTPUT_EXISTS",
        f"{destination.name} is immutable or is being published; choose a new path",
    )


def _atomic_json(
    path: Path, payload: dict[str, Any], *, exclusive: bool = False
) -> None:
    try:
        write_atomic_json(
            path, payload, ensure_ascii=True, durable=True, exclusive=exclusive
        )
    except AtomicOutputExistsError as exc:
        raise _output_exists(path) from exc


def _persist_oracle_authority_receipt(root: Path, receipt: dict[str, Any]) -> Path:
    """Persist a hash-valid derived authority receipt at a content-addressed path.

    The authority input is not the same object as the verified authority
    receipt.  The dossier therefore references this immutable, derived receipt
    rather than attaching its digest to the mutable input file.
    """
    supplied = receipt.get("receipt_sha256")
    if not isinstance(supplied, str) or not _valid_receipt(
        receipt, ORACLE_AUTHORITY_RECEIPT_SCHEMA
    ):
        raise RevenueForgeError(
            "APPFORGE_ORACLE_RECEIPT_INVALID",
            "derived Oracle authority receipt is not hash-valid",
        )
    target = _local(
        root,
        Path(".factory/appforge/oracle-authority")
        / f"oracle-authority-{supplied}.json",
        exists=False,
    )
    if target.exists():
        existing, _ = _read_json(root, target, schema=ORACLE_AUTHORITY_RECEIPT_SCHEMA)
        if (
            not _valid_receipt(existing, ORACLE_AUTHORITY_RECEIPT_SCHEMA)
            or existing != receipt
        ):
            raise RevenueForgeError(
                "APPFORGE_ORACLE_RECEIPT_CONFLICT",
                "content-addressed Oracle authority receipt path contains different bytes",
            )
        return target
    _atomic_json(target, receipt)
    return target


def _recipient(contract: dict[str, Any]) -> dict[str, str]:
    packet = contract.get("reviewer_packet")
    if not isinstance(packet, dict):
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_CONTRACT_INVALID", "reviewer_packet must be an object"
        )
    return {
        "support_url": _text(packet.get("support_url"), "reviewer_packet.support_url"),
        "privacy_url": _text(packet.get("privacy_url"), "reviewer_packet.privacy_url"),
        "review_notes_sha256": _digest(
            packet.get("review_notes_sha256"), "reviewer_packet.review_notes_sha256"
        ),
        "reviewer_access_instructions_sha256": _digest(
            packet.get("reviewer_access_instructions_sha256"),
            "reviewer_packet.reviewer_access_instructions_sha256",
        ),
        "approved_by": _text(packet.get("approved_by"), "reviewer_packet.approved_by"),
        "approved_at": _text(
            packet.get("approved_at"), "reviewer_packet.approved_at", limit=60
        ),
    }


def _require_receipt(
    root: Path,
    path: Path,
    schema: str,
    candidate: dict[str, str],
    candidate_field: str,
    ready: tuple[str, str],
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    try:
        value, source = _read_json(root, path, schema=schema)
    except RevenueForgeError as error:
        return None, {"code": error.code, "detail": str(error)}
    if not _valid_receipt(value, schema):
        return None, {
            "code": "APPFORGE_ASSURANCE_RECEIPT_TAMPERED",
            "detail": f"{source.name} is not hash-valid",
        }
    if value.get(candidate_field) != candidate:
        return None, {
            "code": "APPFORGE_ASSURANCE_CANDIDATE_MISMATCH",
            "detail": f"{source.name} is not bound to the reviewed candidate",
        }
    if value.get(ready[0]) != ready[1] or (
        ready[0] == "marker" and value.get("ok") is not True
    ):
        return None, {
            "code": "APPFORGE_ASSURANCE_GATE_NOT_READY",
            "detail": f"{source.name} did not pass its local gate",
        }
    return value, None


def _markdown(receipt: dict[str, Any]) -> str:
    candidate = receipt["candidate"]
    lines = [
        "# AppForge iOS Submission Assurance Checklist",
        "",
        "## Candidate",
        "",
        f"- Bundle identifier: `{candidate['bundle_identifier']}`",
        f"- Version/build: `{candidate['version']} ({candidate['build_number']})`",
        f"- Source commit: `{candidate['source_commit']}`",
        f"- Generated: `{receipt['generated_at']}`",
        "",
        "## Audited and passed",
        "",
    ]
    for item in receipt["audit"]:
        lines.append(f"- [x] **{item['name']}** - {item['detail']}  ")
        lines.append(
            f"  Evidence: `{item['receipt_path']}` (`{item['receipt_sha256']}`)"
        )
    packet = receipt["reviewer_packet"]
    lines.extend(
        [
            "",
            "## Reviewer packet checked",
            "",
            f"- [x] Support URL recorded: {packet['support_url']}",
            f"- [x] Privacy URL recorded: {packet['privacy_url']}",
            f"- [x] Review notes digest: `{packet['review_notes_sha256']}`",
            f"- [x] Reviewer-access instructions digest: `{packet['reviewer_access_instructions_sha256']}`",
            f"- [x] Packet approved by: {packet['approved_by']} at {packet['approved_at']}",
            "",
            "## Integrity",
            "",
            f"- [x] Dossier content SHA-256: `{receipt['content_sha256']}`",
            "",
            "## Claim boundary",
            "",
            "This is a hash-bound local readiness dossier. It does not prove App Store Connect upload state, TestFlight completion, App Review submission, Apple policy certification, or Apple approval.",
            "",
        ]
    )
    return "\n".join(lines)


def _pdf(path: Path, receipt: dict[str, Any]) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_PDF_DEPENDENCY_MISSING",
            "PDF dossier generation requires the optional 'pdf' extra; install with "
            "`python -m pip install 'factoryline-code-factory[pdf]'`.",
        ) from exc

    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(
        str(path),
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )
    story: list[Any] = [
        Paragraph("AppForge iOS Submission Assurance Checklist", styles["Title"]),
        Spacer(1, 0.12 * inch),
    ]
    candidate = receipt["candidate"]
    story.append(
        Paragraph(
            f"<b>Candidate:</b> {candidate['bundle_identifier']} - {candidate['version']} ({candidate['build_number']})",
            styles["BodyText"],
        )
    )
    story.append(
        Paragraph(
            f"<b>Source commit:</b> {candidate['source_commit']}", styles["BodyText"]
        )
    )
    story.append(Spacer(1, 0.15 * inch))
    rows = [["Audit", "Status", "Evidence"]]
    for item in receipt["audit"]:
        rows.append([item["name"], "Passed", item["receipt_sha256"][:16] + "..."])
    table = Table(rows, colWidths=[2.55 * inch, 0.75 * inch, 3.0 * inch], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B7C5D3")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F8FB")),
                ("TEXTCOLOR", (1, 1), (1, -1), colors.HexColor("#137333")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend(
        [
            table,
            Spacer(1, 0.18 * inch),
            Paragraph("Reviewer packet checked", styles["Heading2"]),
        ]
    )
    packet = receipt["reviewer_packet"]
    for label in (
        "support_url",
        "privacy_url",
        "review_notes_sha256",
        "reviewer_access_instructions_sha256",
        "approved_by",
        "approved_at",
    ):
        story.append(
            Paragraph(
                f"<b>{label.replace('_', ' ').title()}:</b> {packet[label]}",
                styles["BodyText"],
            )
        )
    story.extend(
        [
            Spacer(1, 0.12 * inch),
            Paragraph("Claim boundary", styles["Heading2"]),
            Paragraph(receipt["claim_boundary"], styles["BodyText"]),
            Spacer(1, 0.08 * inch),
            Paragraph(
                f"Dossier content SHA-256: {receipt['content_sha256']}",
                styles["BodyText"],
            ),
        ]
    )
    document.build(story)


def _submission_gate_inputs(
    workspace: Path,
    candidate: dict[str, str],
    receipt_paths: tuple[Path, Path, Path, Path],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    audit: list[dict[str, str]] = []
    findings: list[dict[str, str]] = []
    for path, (name, schema, candidate_field, ready) in zip(
        receipt_paths, SUBMISSION_GATES, strict=True
    ):
        value, issue = _require_receipt(
            workspace, path, schema, candidate, candidate_field, ready
        )
        if issue:
            findings.append({"gate": name, **issue})
            continue
        assert value is not None
        source = _local(workspace, path)
        audit.append(
            {
                "name": name,
                "detail": str(
                    value.get("action_summary") or "Hash-valid local evidence passed."
                ),
                "receipt_path": source.relative_to(workspace).as_posix(),
                "receipt_sha256": str(value["receipt_sha256"]),
            }
        )
    return audit, findings


def _configured_oracle_path(
    contract: dict[str, Any],
    oracle_authority_path: Path | None,
    findings: list[dict[str, str]],
) -> Path | None:
    configured = oracle_authority_path
    if configured is None:
        oracle_config = contract.get("oracle_authority")
        if isinstance(oracle_config, dict) and oracle_config.get("required") is True:
            path_value = oracle_config.get("path")
            if not isinstance(path_value, str) or not path_value.strip():
                findings.append(
                    {
                        "gate": "Oracle authority",
                        "code": "APPFORGE_ORACLE_AUTHORITY_REQUIRED",
                        "detail": "submission contract requires a workspace-contained Oracle authority receipt",
                    }
                )
            else:
                configured = Path(path_value)
    if configured is None:
        findings.append(
            {
                "gate": "Oracle authority",
                "code": "APPFORGE_ORACLE_AUTHORITY_REQUIRED",
                "detail": "submission assurance requires a candidate-bound Oracle authority receipt",
            }
        )
    return configured


def _review_oracle_authority(
    workspace: Path,
    configured: Path | None,
    candidate: dict[str, str],
    audit: list[dict[str, str]],
    findings: list[dict[str, str]],
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    authority: dict[str, Any] | None = None
    authority_path: str | None = None
    source_path: str | None = None
    if configured is None:
        return authority, authority_path, source_path
    try:
        authority = verify_appforge_oracle_authority(
            workspace, configured, candidate=candidate
        )
        if not authority.get("ok"):
            _append_oracle_findings(findings, authority)
        else:
            authority_path, source_path = _record_oracle_authority(
                workspace, configured, authority, audit
            )
    except (
        RevenueForgeError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as error:
        findings.append(
            {
                "gate": "Oracle authority",
                "code": getattr(error, "code", "APPFORGE_ORACLE_AUTHORITY_BLOCKED"),
                "detail": str(error),
            }
        )
    return authority, authority_path, source_path


def _append_oracle_findings(
    findings: list[dict[str, str]], authority: dict[str, Any]
) -> None:
    findings.extend(
        {
            "gate": "Oracle authority",
            "code": item.get("code", "APPFORGE_ORACLE_AUTHORITY_BLOCKED"),
            "detail": item.get("detail", "Oracle authority is not current"),
        }
        for item in authority.get("findings", [])
    )


def _record_oracle_authority(
    workspace: Path,
    configured: Path,
    authority: dict[str, Any],
    audit: list[dict[str, str]],
) -> tuple[str, str]:
    source = _local(workspace, configured)
    persisted = _persist_oracle_authority_receipt(workspace, authority)
    authority_path = persisted.relative_to(workspace).as_posix()
    source_path = source.relative_to(workspace).as_posix()
    audit.append(
        {
            "name": "Oracle authority",
            "detail": str(authority.get("action_summary")),
            "receipt_path": authority_path,
            "receipt_sha256": str(authority.get("receipt_sha256")),
        }
    )
    return authority_path, source_path


def _submission_core(
    contract_source: Path,
    candidate: dict[str, str],
    packet: dict[str, str],
    configured_oracle: Path | None,
    oracle_authority: dict[str, Any] | None,
    oracle_authority_path: str | None,
    oracle_authority_source_path: str | None,
    audit: list[dict[str, str]],
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    ready = not findings
    core: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_SUBMISSION_DOSSIER_READY"
        if ready
        else "APPFORGE_SUBMISSION_DOSSIER_BLOCKED",
        "ok": ready,
        "action_summary": "Join exact-candidate App Review, Store media, and SaaS lifecycle receipts, then produce a human-readable local submission checklist only when every required gate passes.",
        "candidate": candidate,
        "contract_sha256": hashlib.sha256(contract_source.read_bytes()).hexdigest(),
        "reviewer_packet": packet,
        "oracle_authority": {
            "required": configured_oracle is not None,
            "path": oracle_authority_path,
            "source_path": oracle_authority_source_path,
            "source_sha256": oracle_authority.get("authority_source_sha256")
            if oracle_authority
            else None,
            "marker": oracle_authority.get("marker") if oracle_authority else None,
            "receipt_sha256": oracle_authority.get("receipt_sha256")
            if oracle_authority
            else None,
        },
        "audit": audit,
        "findings": findings,
        "generated_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "authority": {
            **AUTHORITY,
            "app_store_connect_write": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "hash-bound local readiness dossier only; not App Store Connect upload state, TestFlight completion, App Review submission, Apple policy certification, or Apple approval.",
    }
    return core


def _write_submission_reports(
    workspace: Path,
    report_dir: Path,
    destination: Path,
    core: dict[str, Any],
) -> None:
    reports = _local(workspace, report_dir, exists=False)
    reports.mkdir(parents=True, exist_ok=True)
    candidate = core["candidate"]
    stem = f"{candidate['bundle_identifier'].replace('.', '-')}-{candidate['version']}-{candidate['build_number']}-submission-assurance"
    if Path(stem).name != stem or any(char in stem for char in "/\\:"):
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_CANDIDATE_INVALID",
            "candidate cannot form a report filename",
        )
    paths = {
        kind: reports / f"{stem}.{suffix}"
        for kind, suffix in (("markdown", "md"), ("pdf", "pdf"))
    }
    if any(path.exists() for path in paths.values()):
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_OUTPUT_EXISTS",
            "report outputs are immutable; choose a new report directory or candidate build",
        )
    core["reports"] = {
        kind: path.relative_to(workspace).as_posix() for kind, path in paths.items()
    }
    # Render against the dossier content, then seal the rendered bytes into the receipt.
    core["content_sha256"] = _sha(core)
    with tempfile.TemporaryDirectory(
        prefix=".submission-assurance-", dir=reports
    ) as stage:
        staged = {kind: Path(stage) / path.name for kind, path in paths.items()}
        staged["markdown"].write_text(_markdown(core), encoding="utf-8", newline="\n")
        _pdf(staged["pdf"], core)
        core["report_sha256"] = {
            kind: file_sha256(path) for kind, path in staged.items()
        }
        core["receipt_sha256"] = _sha(core)
        published = []
        try:
            for kind, path in paths.items():
                _publish_exclusive(staged[kind], path)
                published.append(path)
            verify_current_submission_assurance(workspace, core, candidate)
            _atomic_json(destination, core, exclusive=True)
        except BaseException:
            for path in published:
                path.unlink(missing_ok=True)
            raise


def verify_submission_assurance(
    root: Path,
    contract_path: Path,
    app_review_path: Path,
    store_media_path: Path,
    saas_proof_path: Path,
    quality_audit_path: Path,
    out_path: Path,
    report_dir: Path,
    oracle_authority_path: Path | None = None,
) -> dict[str, Any]:
    """Join three hash-valid, exact-candidate gates and emit final reports only when ready."""
    workspace = Path(root).resolve()
    contract, contract_source = _read_json(
        workspace, contract_path, schema=CONTRACT_SCHEMA
    )
    candidate = _candidate(contract.get("candidate"), "contract.candidate")
    packet = _recipient(contract)
    audit, findings = _submission_gate_inputs(
        workspace,
        candidate,
        (app_review_path, store_media_path, saas_proof_path, quality_audit_path),
    )
    configured_oracle = _configured_oracle_path(
        contract, oracle_authority_path, findings
    )
    oracle_authority, oracle_authority_relative, oracle_authority_source_relative = (
        _review_oracle_authority(
            workspace, configured_oracle, candidate, audit, findings
        )
    )
    destination = _local(workspace, out_path, exists=False)
    if destination.exists():
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_OUTPUT_EXISTS",
            "output dossier is immutable; choose a new path",
        )
    core = _submission_core(
        contract_source,
        candidate,
        packet,
        configured_oracle,
        oracle_authority,
        oracle_authority_relative,
        oracle_authority_source_relative,
        audit,
        findings,
    )
    core["contract_path"] = contract_source.relative_to(workspace).as_posix()
    if core["ok"]:
        _write_submission_reports(workspace, report_dir, destination, core)
    else:
        core["receipt_sha256"] = _sha(core)
        _atomic_json(destination, core, exclusive=True)
    return {**core, "path": destination.relative_to(workspace).as_posix()}


def _assurance_blocked(detail: str) -> RevenueForgeError:
    return RevenueForgeError(
        "APPFORGE_ASSURANCE_PREREQUISITE_CHANGED",
        f"{detail}. Restore the original evidence or rerun `factory appforge submission-assurance` with current evidence and fresh output paths.",
    )


def _verify_file(root: Path, path: object, expected: object, label: str) -> None:
    if not isinstance(path, str) or not isinstance(expected, str):
        raise _assurance_blocked(f"{label} is missing from the dossier")
    try:
        actual = file_sha256(_local(root, Path(path)))
    except (RevenueForgeError, OSError) as exc:
        raise _assurance_blocked(f"{label} is unavailable") from exc
    if actual != expected:
        raise _assurance_blocked(f"{label} has changed")


def verify_current_submission_assurance(
    root: Path, receipt: dict[str, Any], candidate: dict[str, str]
) -> None:
    """Recheck the prerequisites of a sealed ready dossier without writing files."""
    _verify_file(
        root,
        receipt.get("contract_path"),
        receipt.get("contract_sha256"),
        "Submission contract",
    )
    audit = receipt.get("audit")
    if not isinstance(audit, list) or len(audit) != len(SUBMISSION_GATES) + 1:
        raise _assurance_blocked("Required gate receipts are missing from the dossier")
    _verify_gate_receipts(root, candidate, audit[:-1])
    _verify_oracle_receipt(root, candidate, receipt.get("oracle_authority"), audit[-1])
    _verify_reports(root, receipt)


def _verify_gate_receipts(
    root: Path, candidate: dict[str, str], rows: list[Any]
) -> None:
    for row, (name, schema, field, ready) in zip(rows, SUBMISSION_GATES, strict=True):
        if (
            not isinstance(row, dict)
            or row.get("name") != name
            or not isinstance(row.get("receipt_path"), str)
        ):
            raise _assurance_blocked(f"{name} is missing from the dossier")
        current, _ = _require_receipt(
            root, Path(row["receipt_path"]), schema, candidate, field, ready
        )
        if current is None or current["receipt_sha256"] != row.get("receipt_sha256"):
            raise _assurance_blocked(f"{name} no longer matches its passing receipt")


def _oracle_receipt_path(oracle: dict[str, Any], row: object) -> Path:
    if (
        not isinstance(row, dict)
        or row.get("name") != "Oracle authority"
        or not isinstance(row.get("receipt_path"), str)
        or row["receipt_path"] != oracle.get("path")
        or row.get("receipt_sha256") != oracle.get("receipt_sha256")
    ):
        raise _assurance_blocked("Oracle authority is missing from the audit")
    return Path(row["receipt_path"])


def _verify_oracle_receipt(
    root: Path, candidate: dict[str, str], oracle: object, row: object
) -> None:
    if not isinstance(oracle, dict) or not isinstance(oracle.get("source_path"), str):
        raise _assurance_blocked("Oracle authority is missing from the dossier")
    receipt_path = _oracle_receipt_path(oracle, row)
    try:
        _verify_file(
            root,
            oracle["source_path"],
            oracle.get("source_sha256"),
            "Oracle authority source",
        )
        current = verify_appforge_oracle_authority(
            root, Path(oracle["source_path"]), candidate=candidate
        )
        sealed, _ = _read_json(
            root,
            receipt_path,
            schema=ORACLE_AUTHORITY_RECEIPT_SCHEMA,
        )
    except (RevenueForgeError, OSError, ValueError) as exc:
        raise _assurance_blocked("Oracle authority is unavailable or invalid") from exc
    if (
        current != sealed
        or current.get("ok") is not True
        or current["receipt_sha256"] != oracle["receipt_sha256"]
    ):
        raise _assurance_blocked(
            "Oracle authority no longer matches its passing receipt"
        )


def _verify_reports(root: Path, receipt: dict[str, Any]) -> None:
    reports = receipt.get("reports")
    digests = receipt.get("report_sha256")
    if not isinstance(reports, dict) or not isinstance(digests, dict):
        raise _assurance_blocked(
            "Completed Markdown and PDF reports are missing from the dossier"
        )
    for kind in ("markdown", "pdf"):
        _verify_file(
            root, reports.get(kind), digests.get(kind), f"{kind.upper()} report"
        )


def _projection_ranked(
    workspace: Path, candidates: list[Path], invalid: list[str]
) -> list[tuple[int, Path]]:
    ranked: list[tuple[int, Path]] = []
    for path in candidates[:1_000]:
        try:
            ranked.append((path.stat().st_mtime_ns, path))
        except OSError:
            invalid.append(path.relative_to(workspace).as_posix())
    return ranked


def _project_receipt(workspace: Path, path: Path) -> dict[str, Any] | None:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("submission assurance receipt exceeds 1 MiB")
    value = read_receipt(workspace, path)
    if not _valid_receipt(value, RECEIPT_SCHEMA):
        return None
    if (
        value.get("ok") is True
        or value.get("marker") == "APPFORGE_SUBMISSION_DOSSIER_READY"
    ):
        if (
            value.get("ok") is not True
            or value.get("marker") != "APPFORGE_SUBMISSION_DOSSIER_READY"
        ):
            raise _assurance_blocked("Dossier readiness fields disagree")
        verify_current_submission_assurance(
            workspace, value, _candidate(value.get("candidate"), "dossier.candidate")
        )
    return {
        "path": path.relative_to(workspace).as_posix(),
        "marker": value.get("marker"),
        "ok": value.get("ok"),
        "candidate": value.get("candidate"),
        "findings": value.get("findings", []),
        "receipt_sha256": value["receipt_sha256"],
    }


def _project_receipts(
    workspace: Path,
    ranked: list[tuple[int, Path]],
    invalid: list[str],
    blockers: dict[str, str],
) -> list[dict[str, Any]]:
    current: list[dict[str, Any]] = []
    for _mtime, path in sorted(ranked, key=lambda item: (item[0], item[1].as_posix()))[
        -100:
    ]:
        try:
            projected = _project_receipt(workspace, path)
            if projected is None:
                invalid.append(path.relative_to(workspace).as_posix())
            else:
                current.append(projected)
        except RevenueForgeError as error:
            relative = path.relative_to(workspace).as_posix()
            invalid.append(relative)
            blockers[relative] = str(error)
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):
            invalid.append(path.relative_to(workspace).as_posix())
    return current


DOSSIER_SCHEMA = "factory.receipt.appforge-dossier.v1"
SUBMISSION_PACKET_INPUT_SCHEMA = "factory.appforge.submission-packet-input.v1"
SUBMISSION_PACKET_SCHEMA = "factory.appforge.submission-packet.v1"
MOBILE_PRESTIGE_SCHEMA = "factory.appforge.mobile-prestige-evidence.v1"
MOBILE_PRESTIGE_OBSERVATION_SCHEMA = "factory.appforge.mobile-prestige-observation.v1"
PRESTIGE_WAIVER_SCHEMA = "factory.appforge.prestige-waiver.v1"
PRESTIGE_WAIVER_TYPE = "application/vnd.factory.appforge.prestige-waiver+json"
OUTCOME_PLAN_SCHEMA = "factory.appforge.outcome-plan.v1"
OUTCOME_LABELS_SCHEMA = "factory.appforge.outcome-labels.v1"
_DOSSIER_STATES = {"ready", "blocked", "missing", "stale"}


def _dossier_error(message: str) -> RevenueForgeError:
    return RevenueForgeError("APPFORGE_DOSSIER_INVALID", message)


def _bound_dossier_object(root: Path, reference: object) -> tuple[dict, str]:
    from .runtime_audit_process import bounded_file_sha256

    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise _dossier_error("every dossier object needs a path and SHA-256")
    relative = Path(_text(reference["path"], "dossier object path", limit=600))
    if relative.is_absolute():
        raise _dossier_error(
            "dossier object paths must be portable and workspace-relative"
        )
    source = _local(root, relative)
    try:
        actual, raw = bounded_file_sha256(source, MAX_BYTES, include_bytes=True)
        value = json.loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise _dossier_error("dossier object is not bounded JSON") from exc
    if actual != _digest(reference["sha256"], "dossier object hash") or not isinstance(
        value, dict
    ):
        raise _dossier_error("dossier object does not match its committed bytes")
    return value, actual


def _packet_ref(root: Path, ref: object) -> tuple[dict, Path, str]:
    value, digest = _bound_dossier_object(root, ref)
    return value, Path(ref["path"]), digest


def _mobile_prestige_waiver(root, row, report, rule, trusted_root):
    from .enterprise_receipts import (
        EnterpriseReceiptError,
        verify_signed_document_value,
    )

    trust, _, digest = _packet_ref(root, report.get("waiver_trust_root"))
    if digest != trusted_root:
        raise _dossier_error("Prestige waiver needs an independently pinned trust root")
    envelope, _, _ = _packet_ref(root, row.get("waiver"))
    try:
        result = verify_signed_document_value(
            envelope,
            payload_type=PRESTIGE_WAIVER_TYPE,
            schema=PRESTIGE_WAIVER_SCHEMA,
            trust_root=trust,
            required_key_role="prestige_waiver_approver",
        )
        signed = result["payload"]
        expires = datetime.fromisoformat(signed["expires_at"].replace("Z", "+00:00"))
        issued = datetime.fromisoformat(signed["issued_at"].replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        bound = all(
            signed.get(key) == report[key]
            for key in ("candidate", "binaries", "design_contract_sha256")
        )
        if not (
            bound
            and signed.get("rule") == rule
            and signed.get("evidence") == row["evidence"]
            and issued <= now < expires
            and isinstance(signed.get("reason"), str)
            and _text(signed.get("reason"), "waiver reason")
        ):
            raise ValueError("waiver must be current, scoped and explicit")
    except (
        EnterpriseReceiptError,
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        raise _dossier_error(f"Prestige waiver rejected for {rule}: {exc}") from exc
    return {
        "signer": result["signature"]["identity"],
        "issuer": result["signature"]["issuer"],
        "issued_at": signed["issued_at"],
        "expires_at": signed["expires_at"],
        "reason": signed["reason"],
        "payload_sha256": result["payload_sha256"],
    }


def _verify_mobile_prestige(
    root, report, contract, design_sha, candidate, binaries, trusted_root
) -> dict:
    selected = contract.get("prestige_selected_rules")
    rules = report.get("rules")
    if not (
        report.get("schema") == MOBILE_PRESTIGE_SCHEMA
        and report.get("candidate") == candidate
        and report.get("binaries") == binaries
        and report.get("design_contract_sha256") == design_sha
        and report.get("user_design_input_sha256") == contract.get("brief_sha256")
        and isinstance(selected, list)
        and 0 < len(selected) <= 200
        and all(isinstance(rule, str) and rule.strip() for rule in selected)
        and len(set(selected)) == len(selected)
        and report.get("selected_rules") == selected
        and isinstance(rules, dict)
        and set(rules) == set(selected)
    ):
        raise _dossier_error(
            "Prestige report does not bind the compiled selected rules and candidate"
        )
    waivers = {}
    for rule in selected:
        row = rules[rule]
        if not isinstance(row, dict) or row.get("status") not in ("Pass", "Waived"):
            raise _dossier_error(
                f"Prestige rule {rule} has no passing observation or signed waiver"
            )
        ref = row.get("evidence")
        if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
            raise _dossier_error(f"Prestige rule {rule} lacks bound evidence")
        observed, _, _ = _packet_ref(root, ref)
        if not (
            observed.get("schema") == MOBILE_PRESTIGE_OBSERVATION_SCHEMA
            and observed.get("candidate") == candidate
            and observed.get("binaries") == binaries
            and observed.get("design_contract_sha256") == design_sha
            and observed.get("rule") == rule
        ):
            raise _dossier_error(
                f"Prestige observation for {rule} does not match the build"
            )
        _verify_prestige_artifact(root, observed.get("artifact"), rule)
        if row["status"] == "Pass" and observed.get("status") != "Pass":
            raise _dossier_error(f"Prestige rule {rule} observation does not pass")
        if row["status"] == "Waived":
            waivers[rule] = _mobile_prestige_waiver(
                root, row, report, rule, trusted_root
            )
    return waivers


def _verify_prestige_artifact(root: Path, artifact: object, rule: str) -> None:
    from .runtime_audit_process import bounded_file_sha256

    if not isinstance(artifact, dict) or set(artifact) != {"path", "sha256"}:
        raise _dossier_error(f"Prestige rule {rule} needs an observation artifact")
    relative = Path(_text(artifact["path"], "observation artifact path", limit=600))
    if relative.is_absolute():
        raise _dossier_error(
            "Prestige observation artifact path must be workspace-relative"
        )
    source = _local(root, relative)
    try:
        digest = bounded_file_sha256(source, 32 * MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise _dossier_error(
            f"Prestige observation artifact unavailable for {rule}"
        ) from exc
    if digest == hashlib.sha256(b"").hexdigest():
        raise _dossier_error(f"Prestige observation artifact is empty for {rule}")
    if digest != _digest(artifact["sha256"], "observation artifact hash"):
        raise _dossier_error(f"Prestige observation artifact changed for {rule}")


def _packet_privacy(root, privacy, path, candidate, binaries) -> tuple[dict, str]:
    from .appforge_mobile_evidence import (
        _bound_contract,
        verify_mobile_evidence_receipt,
    )

    result = verify_mobile_evidence_receipt(root, path)
    if result.get("ok") is not True or result.get("candidate") != candidate:
        raise _dossier_error("submission privacy gate did not pass for the candidate")
    if result["receipt_sha256"] != privacy.get("receipt_sha256"):
        raise _dossier_error("privacy receipt changed during verification")
    contract = _bound_contract(root, privacy.get("contract"), candidate)
    observed = {
        item["platforms"][0]: item.get("binary_sha256")
        for item in privacy["reports"]
        if item.get("artifact_binding") == "VERIFIED_ARTIFACT_BINDING"
    }
    if not contract["candidate_reports_required"] or observed != binaries:
        raise _dossier_error(
            "submission requires both platforms' binary-bound privacy inventory"
        )
    return result, contract["user_design_input_sha256"]


def _packet_gate_results(root, blobs, candidate, binaries, intent, billing):
    from .appforge_quality_audit import verify_quality_audit
    from .appforge_store_media import verify_store_media
    from .appforge_device_reality import verify_physical_release_matrix

    for name in ("store_evidence", "quality_evidence"):
        if blobs[name][0].get("binaries") != binaries:
            raise _dossier_error(
                f"submission {name} must name the exact platform binaries"
            )
    media = verify_store_media(
        root, blobs["store_contract"][1], blobs["store_evidence"][1], None
    )
    quality = verify_quality_audit(
        root, blobs["quality_contract"][1], blobs["quality_evidence"][1], None
    )
    privacy, privacy_path, _ = blobs["privacy"]
    matrix = verify_physical_release_matrix(
        root, blobs["matrix"][1], billing_policy_sha256=billing
    )
    privacy_result, privacy_intent = _packet_privacy(
        root, privacy, privacy_path, candidate, binaries
    )
    results = {
        "store": media,
        "quality": quality,
        "matrix": matrix,
    }
    for name, result in results.items():
        if result.get("ok") is not True:
            raise _dossier_error(f"submission {name} gate did not pass")
        if result.get("candidate") != candidate:
            raise _dossier_error(f"submission {name} gate candidate mismatch")
    if not (
        media.get("intent_sha256")
        == quality.get("user_design_input_sha256")
        == privacy_intent
        == intent
    ):
        raise _dossier_error("submission evidence refers to different design intent")
    device_binaries = {
        platform: row["artifact_sha256"]
        for platform, row in matrix["platforms"].items()
    }
    if device_binaries != binaries or matrix.get("matrix_sha256") != blobs["matrix"][2]:
        raise _dossier_error(
            "privacy and physical matrix must bind the exact platform binaries"
        )
    _packet_receipt_inputs(blobs, media, quality)
    return {
        "store": media["receipt_sha256"],
        "quality": quality["receipt_sha256"],
        "privacy": privacy_result["receipt_sha256"],
        "matrix": matrix["receipt_sha256"],
    }


def _packet_receipt_inputs(blobs, media, quality) -> None:
    for name, proof in (("store", media), ("quality", quality)):
        for kind in ("contract", "evidence"):
            if proof[f"{kind}_sha256"] != blobs[f"{name}_{kind}"][2]:
                raise _dossier_error(
                    f"submission {name} {kind} changed during verification"
                )


def _submission_packet_payload(
    root: Path, manifest: dict, trusted_waiver_root: str | None
) -> dict:
    fields = {"schema", "candidate", "binaries", "billing_policy_sha256", "evidence"}
    extra = set(manifest) - fields
    if (
        manifest.get("schema") != SUBMISSION_PACKET_INPUT_SCHEMA
        or not fields <= set(manifest)
        or extra not in (set(), {"mutation", "proofs"})
    ):
        raise _dossier_error("submission packet fields are incomplete or unsupported")
    candidate = _candidate(manifest["candidate"], "candidate")
    raw = manifest["binaries"]
    if not isinstance(raw, dict) or set(raw) != {"ios", "android"}:
        raise _dossier_error("submission packet requires both platform binaries")
    binaries = {name: _digest(value, "binary hash") for name, value in raw.items()}
    required = {
        "design",
        "prestige",
        "store_contract",
        "store_evidence",
        "quality_contract",
        "quality_evidence",
        "privacy",
        "matrix",
    }
    refs = manifest["evidence"]
    if not isinstance(refs, dict) or set(refs) != required:
        raise _dossier_error("submission packet must reference every evidence input")
    blobs = {name: _packet_ref(root, ref) for name, ref in refs.items()}
    design, _, design_sha = blobs["design"]
    if (
        design.get("schema") != "factory.appforge.design-director.v1"
        or design.get("marker") != "APPFORGE_DESIGN_CONTRACT_COMPILED"
    ):
        raise _dossier_error("submission packet requires the compiled design contract")
    intent = _digest(design.get("brief_sha256"), "compiled design intent")
    waivers = _verify_mobile_prestige(
        root,
        blobs["prestige"][0],
        design,
        design_sha,
        candidate,
        binaries,
        trusted_waiver_root,
    )
    billing = manifest["billing_policy_sha256"]
    if billing is not None:
        billing = _digest(billing, "billing policy")
    verified = _packet_gate_results(root, blobs, candidate, binaries, intent, billing)
    verified["prestige_waivers"] = waivers
    if extra:
        from .appforge_device_reality import verify_physical_mutation_proofs

        result = verify_physical_mutation_proofs(
            root,
            blobs["matrix"][1],
            matrix_sha256=blobs["matrix"][2],
            billing_policy_sha256=billing,
            candidate=candidate,
            mutation=manifest["mutation"],
            proofs=manifest["proofs"],
        )
        if result.get("ok") is not True:
            raise _dossier_error("physical mutation proofs did not pass")
        verified["mutation"] = result["receipt_sha256"]
    for name, ref in refs.items():
        if _packet_ref(root, ref)[2] != blobs[name][2]:
            raise _dossier_error("submission input changed during verification")
    core = {
        "schema": SUBMISSION_PACKET_SCHEMA,
        "input": manifest,
        "candidate": candidate,
        "binaries": binaries,
        "design_sha256": design_sha,
        "verified": verified,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "store_write": False,
            "submission": False,
        },
    }
    return {**core, "root_sha256": _sha(core)}


def appforge_submission_packet(
    root: Path,
    path: Path,
    *,
    out: Path | None = None,
    expected_root: str | None = None,
    trusted_waiver_root_sha256: str | None = None,
) -> dict:
    """Seal current local mobile submission evidence or replay it without a write."""
    workspace = root.resolve()
    if out is not None:
        manifest, _ = _read_json(workspace, path, schema=SUBMISSION_PACKET_INPUT_SCHEMA)
        sealed = _submission_packet_payload(
            workspace, manifest, trusted_waiver_root_sha256
        )
        _atomic_json(_local(workspace, out, exists=False), sealed, exclusive=True)
        marker = "APPFORGE_SUBMISSION_PACKET_SEALED"
    else:
        sealed, source = _read_json(workspace, path, schema=SUBMISSION_PACKET_SCHEMA)
        _verify_dossier_anchor(source, sealed, expected_root, None, None)
        manifest = sealed.get("input")
        if (
            not isinstance(manifest, dict)
            or _submission_packet_payload(
                workspace, manifest, trusted_waiver_root_sha256
            )
            != sealed
        ):
            raise _dossier_error(
                "submission packet evidence differs from the sealed record"
            )
        marker = "APPFORGE_SUBMISSION_PACKET_VERIFIED"
    return {**sealed, "ok": True, "marker": marker}


def _sarif_ready(value: dict) -> bool:
    runs = value.get("runs")
    if not isinstance(runs, list) or not runs:
        return False
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            return False
        if not _sarif_scan_complete(run):
            return False
        for result in run["results"]:
            fingerprints = (
                result.get("partialFingerprints", {})
                if isinstance(result, dict)
                else {}
            )
            if not isinstance(fingerprints, dict) or not (
                fingerprints.get("factoryFinding/v1")
                or fingerprints.get("factoryNativeIdentity/v1")
            ):
                return False
    return True


def _sarif_scan_complete(run: dict) -> bool:
    tool, props, invocations = (
        run.get("tool"),
        run.get("properties"),
        run.get("invocations"),
    )
    driver = tool.get("driver") if isinstance(tool, dict) else None
    return (
        isinstance(driver, dict)
        and driver.get("name") == "Code Factory"
        and isinstance(props, dict)
        and props.get("state") == props.get("verdict") == "PASS"
        and isinstance(invocations, list)
        and bool(invocations)
        and all(
            isinstance(item, dict) and item.get("executionSuccessful") is True
            for item in invocations
        )
    )


def _dossier_artifact_state(
    root: Path, lane: str, artifact: dict, path: Path, binaries: dict
) -> str:
    if lane == "mobile":
        from .appforge_mobile_evidence import verify_mobile_evidence_receipt

        receipt = verify_mobile_evidence_receipt(root, path)
        observed = (
            {
                item["platforms"][0]: item.get("binary_sha256")
                for item in artifact["reports"]
                if item.get("artifact_binding") == "VERIFIED_ARTIFACT_BINDING"
            }
            if receipt["ok"]
            else {}
        )
        return "ready" if observed == binaries else "stale"
    if lane == "release_contract":
        from .release_contract import verify_release_contract

        result = verify_release_contract(
            root, artifact.get("feature", ""), path, {"appforge:mobile-evidence"}
        )
        return "ready" if result["ok"] else "blocked"
    if lane == "hsf":
        from .studio_evidence import verify_hsf_decision

        try:
            decision = verify_hsf_decision(root, _local(root, path))
        except (OSError, ValueError, KeyError, TypeError):
            return "stale"
        return "ready" if decision.get("state") == "active" else "blocked"
    ready_tests = {
        "first_proof": _first_proof_ready,
        "factoryline_sarif": _sarif_ready,
        "prestige": _prestige_dossier_ready,
        "saas": lambda value: value.get("verdict") == "verified"
        and _valid_receipt(value, SAAS_PROOF_SCHEMA),
    }
    check = ready_tests.get(lane)
    return "blocked" if check and not check(artifact) else "ready"


def _prestige_dossier_ready(value: dict) -> bool:
    if value.get("schema") == QUALITY_AUDIT_SCHEMA:
        return (
            _valid_receipt(value, QUALITY_AUDIT_SCHEMA)
            and value.get("marker") == "APPFORGE_QUALITY_AUDIT_READY"
            and value.get("ok") is True
        )
    challenge = value.get("source_challenge")
    return (
        value.get("passed") is True
        and value.get("findings") == []
        and isinstance(challenge, dict)
        and challenge.get("passed") is True
    )


def _first_proof_ready(value: dict) -> bool:
    from . import compat_sha

    return value.get("status") == "CAUGHT" and value.get(
        "receipt_sha256"
    ) == compat_sha(
        {key: item for key, item in value.items() if key != "receipt_sha256"}
    )


def _dossier_identity_matches(name: str, artifact: dict, candidate: dict) -> bool:
    claimed = artifact.get("candidate", artifact.get("release_candidate"))
    if claimed is None:
        return name not in {"mobile", "saas", "release_contract"}
    if name == "release_contract":
        return isinstance(claimed, dict) and (
            claimed.get("source_commit"),
            claimed.get("source_version"),
        ) == (candidate["source_commit"], candidate["version"])
    return claimed == candidate


def _dossier_lane(
    root: Path, name: str, row: object, candidate: dict, binaries: dict
) -> dict:
    if not isinstance(row, dict) or set(row) != {
        "state",
        "candidate",
        "binaries",
        "artifact",
    }:
        raise _dossier_error(
            f"{name}: evidence needs state, candidate, binaries and artifact"
        )
    state = row["state"]
    if not isinstance(state, str) or state not in _DOSSIER_STATES:
        raise _dossier_error(f"{name}: unsupported evidence state")
    if row["candidate"] != candidate or row["binaries"] != binaries:
        raise _dossier_error(f"{name}: candidate or binary mismatch")
    if state == "missing" and row["artifact"] is None:
        return row
    artifact, _ = _bound_dossier_object(root, row["artifact"])
    schema = (
        artifact.get("version")
        if name == "factoryline_sarif"
        else artifact.get("schema")
    )
    mobile_prestige = name == "prestige" and schema == MOBILE_PRESTIGE_SCHEMA
    if not isinstance(schema, str) or (
        schema not in _DOSSIER_LANES[name] and not mobile_prestige
    ):
        raise _dossier_error(f"{name}: wrong proof schema")
    if not _dossier_identity_matches(name, artifact, candidate):
        raise _dossier_error(f"{name}: the attached proof names another candidate")
    if (
        "source_commit" in artifact
        and artifact["source_commit"] != candidate["source_commit"]
    ):
        raise _dossier_error(f"{name}: the attached proof names another source commit")
    # The packet replay below is the authority for the new mobile report.
    derived = (
        "ready"
        if mobile_prestige
        else _dossier_artifact_state(
            root, name, artifact, Path(row["artifact"]["path"]), binaries
        )
    )
    return {**row, "state": derived if state == "ready" else state}


def _dossier_intent_binding(root: Path, lanes: dict) -> None:
    from .specforge_packet import (
        delivery_state_findings,
        specforge_digest as spec_sha,
        delivery_packet_findings,
        validate_delivery_packet,
    )

    spec_row, forge_row = lanes["specline"], lanes["forgeline"]
    if spec_row["state"] != "ready":
        if forge_row["state"] == "ready":
            forge_row["state"] = "stale"
        return
    spec, _ = _bound_dossier_object(root, spec_row["artifact"])
    validate_delivery_packet(spec)
    if delivery_packet_findings(spec):
        spec_row["state"] = "blocked"
    if forge_row["state"] == "ready":
        forge, _ = _bound_dossier_object(root, forge_row["artifact"])
        if spec_row["state"] != "ready" or delivery_state_findings(
            spec, forge, spec_sha(spec["intent"])
        ):
            forge_row["state"] = "stale"


def _dossier_root(value: dict) -> str:
    from .privacy import merkle_root

    header = {
        key: row for key, row in value.items() if key not in {"lanes", "root_sha256"}
    }
    leaves = [_sha({"header": header})]
    leaves.extend(
        _sha({"lane": name, "evidence": row}) for name, row in value["lanes"].items()
    )
    return merkle_root(leaves)


def _previous_dossier(
    root: Path, ref: object, candidate: dict
) -> tuple[str | None, dict]:
    if ref is None:
        return None, {}
    prior, _ = _bound_dossier_object(root, ref)
    if prior.get("schema") != DOSSIER_SCHEMA or not isinstance(
        prior.get("lanes"), dict
    ):
        raise _dossier_error("predecessor must be a sealed AppForge dossier")
    before = _candidate(prior.get("candidate"), "predecessor")
    if before["bundle_identifier"] != candidate["bundle_identifier"] or (
        before["version"],
        before["build_number"],
    ) == (candidate["version"], candidate["build_number"]):
        raise _dossier_error("predecessor must be a different build of this product")
    previous_root = _dossier_root(prior)
    if previous_root != prior.get("root_sha256") or set(prior["lanes"]) != set(
        _DOSSIER_LANES
    ):
        raise _dossier_error("predecessor commitment is invalid")
    return previous_root, {
        name: row.get("state")
        for name, row in prior["lanes"].items()
        if isinstance(row, dict)
    }


def _dossier_submission_packet(root, ref, candidate, binaries, trusted_waiver_root):
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256", "expected_root"}:
        raise _dossier_error(
            "submission packet reference needs a path, SHA-256 and expected root"
        )
    packet, path, _ = _packet_ref(root, {key: ref[key] for key in ("path", "sha256")})
    verified = appforge_submission_packet(
        root,
        path,
        expected_root=ref["expected_root"],
        trusted_waiver_root_sha256=trusted_waiver_root,
    )
    if (
        packet.get("root_sha256") != verified["root_sha256"]
        or verified["candidate"] != candidate
        or verified["binaries"] != binaries
    ):
        raise _dossier_error("dossier and submission packet do not bind the same build")
    return verified["input"]["evidence"]["prestige"]


def _dossier_payload(
    root: Path, manifest: dict, trusted_waiver_root: str | None = None
) -> dict:
    fields = {"schema", "candidate", "binaries", "lanes", "previous"}
    if set(manifest) - {"submission_packet"} != fields or not isinstance(
        manifest["binaries"], dict
    ):
        raise _dossier_error(
            "dossier input needs candidate, binaries, lanes and explicit predecessor"
        )
    candidate = _candidate(manifest["candidate"], "candidate")
    binaries = {
        platform: _digest(digest, "binary SHA-256")
        for platform, digest in manifest["binaries"].items()
    }
    if not binaries or set(binaries) - {"ios", "android"}:
        raise _dossier_error("dossier binaries must identify iOS and/or Android")
    declared = manifest["lanes"]
    if not isinstance(declared, dict) or set(declared) != set(_DOSSIER_LANES):
        raise _dossier_error(
            "every dossier lane must be present, including missing lanes"
        )
    previous_root, previous_states = _previous_dossier(
        root, manifest["previous"], candidate
    )
    lanes = {
        name: _dossier_lane(root, name, row, candidate, binaries)
        for name, row in declared.items()
    }
    _dossier_intent_binding(root, lanes)
    submission_packet = manifest.get("submission_packet")
    prestige_ref = (
        _dossier_submission_packet(
            root, submission_packet, candidate, binaries, trusted_waiver_root
        )
        if submission_packet is not None
        else None
    )
    prestige_lane = lanes["prestige"]
    if prestige_lane["state"] == "ready" and prestige_lane["artifact"] != prestige_ref:
        prestige_lane["state"] = "blocked"
    regressions = sorted(
        name
        for name, row in lanes.items()
        if row["state"] != "ready" and previous_states.get(name) == "ready"
    )
    core = {
        "schema": DOSSIER_SCHEMA,
        "candidate": candidate,
        "binaries": binaries,
        "lanes": lanes,
        "previous": manifest["previous"],
        "previous_root_sha256": previous_root,
        "regressions": regressions,
        **(
            {"submission_packet": submission_packet}
            if submission_packet is not None
            else {}
        ),
    }
    return {**core, "root_sha256": _dossier_root(core)}


def appforge_dossier(
    root: Path,
    path: Path,
    *,
    out: Path | None = None,
    expected_root: str | None = None,
    cert_identity: str | None = None,
    cert_oidc_issuer: str | None = None,
    trusted_waiver_root_sha256: str | None = None,
) -> dict:
    """Seal an evidence graph or verify it against an independently supplied anchor."""
    workspace = root.resolve()
    if out is not None:
        manifest, _ = _read_json(workspace, path, schema=DOSSIER_INPUT_SCHEMA)
        sealed = _dossier_payload(workspace, manifest, trusted_waiver_root_sha256)
        _atomic_json(_local(workspace, out, exists=False), sealed, exclusive=True)
        checked = "sealed_local"
    else:
        sealed, source = _read_json(workspace, path, schema=DOSSIER_SCHEMA)
        checked = _verify_dossier_anchor(
            source, sealed, expected_root, cert_identity, cert_oidc_issuer
        )
        manifest = {
            key: sealed.get(key)
            for key in ("candidate", "binaries", "lanes", "previous")
        }
        manifest["schema"] = DOSSIER_INPUT_SCHEMA
        if "submission_packet" in sealed:
            manifest["submission_packet"] = sealed["submission_packet"]
        if _dossier_payload(workspace, manifest, trusted_waiver_root_sha256) != sealed:
            raise _dossier_error(
                "dossier evidence or continuity differs from the sealed record"
            )
    ready = "submission_packet" in sealed and all(
        row["state"] == "ready" for row in sealed["lanes"].values()
    )
    marker = {
        "sealed_local": "APPFORGE_DOSSIER_SEALED",
        "trusted_merkle_root": "APPFORGE_DOSSIER_VERIFIED",
        "sigstore_identity": "APPFORGE_DOSSIER_VERIFIED",
    }[checked]
    return {
        **sealed,
        "ok": ready,
        "marker": marker if ready else "APPFORGE_DOSSIER_REVIEW_REQUIRED",
        "verification": checked,
    }


def _verify_dossier_anchor(
    source: Path,
    sealed: dict,
    expected_root: str | None,
    identity: str | None,
    issuer: str | None,
) -> str:
    from .signed_receipts import SignedReceiptError, verify_receipt

    if identity or issuer:
        if not identity or not issuer:
            raise _dossier_error("Sigstore verification needs both identity and issuer")
        try:
            result = verify_receipt(
                source, cert_identity=identity, cert_oidc_issuer=issuer
            )
        except SignedReceiptError as exc:
            raise _dossier_error(str(exc)) from exc
        if result.verdict != "SIGSTORE_IDENTITY_VERIFIED":
            raise _dossier_error(
                "the dossier does not have a verified Sigstore signature"
            )
        return "sigstore_identity"
    if not expected_root or _digest(expected_root, "trusted root") != sealed.get(
        "root_sha256"
    ):
        raise _dossier_error(
            "provide a matching independently trusted Merkle root or Sigstore identity"
        )
    return "trusted_merkle_root"


def _outcome_predictions(plan: dict) -> dict[str, bool]:
    expectation = plan.get("predictions")
    if (
        set(plan) != {"schema", "predictions"}
        or not isinstance(expectation, dict)
        or not 1 <= len(expectation) <= 2000
    ):
        raise _dossier_error("freeze 1-2000 dossier-root predictions")
    if any(
        not isinstance(flag, bool) or _digest(root, "predicted dossier root") != root
        for root, flag in expectation.items()
    ):
        raise _dossier_error(
            "each frozen prediction needs a lowercase dossier root and boolean"
        )
    return expectation


def evaluate_appforge_outcomes(
    root: Path, plan_path: Path, labels_path: Path, plan_sha256: str
) -> dict:
    """Reconcile opt-in release outcomes against predictions frozen before labels."""
    plan, path = _read_json(root, plan_path, schema=OUTCOME_PLAN_SCHEMA)
    if file_sha256(path) != _digest(plan_sha256, "preregistered outcome plan digest"):
        raise _dossier_error("outcome plan differs from the preregistered bytes")
    predictions = _outcome_predictions(plan)
    labels, _ = _read_json(root, labels_path, schema=OUTCOME_LABELS_SCHEMA)
    rows = labels.get("outcomes")
    if (
        set(labels) != {"schema", "plan_sha256", "outcomes"}
        or labels["plan_sha256"] != plan_sha256
        or not isinstance(rows, dict)
        or set(rows) - set(predictions)
    ):
        raise _dossier_error("outcomes must match the registered cohort")
    decided = {key: _consented_outcome(value) for key, value in rows.items()}
    tp = sum(predictions[key] and value for key, value in decided.items())
    fp = sum(predictions[key] and not value for key, value in decided.items())
    misses = sorted(
        key for key, value in decided.items() if value and not predictions[key]
    )
    return {
        "schema": "factory.appforge.outcome-evaluation.v1",
        "marker": "APPFORGE_OUTCOMES_MEASURED",
        "ok": len(rows) == len(predictions),
        "plan_sha256": plan_sha256,
        "registered": len(predictions),
        "decided": len(rows),
        "unobserved": len(predictions) - len(rows),
        "precision": {"numerator": tp, "denominator": tp + fp},
        "recall": {"numerator": tp, "denominator": tp + len(misses)},
        "missed_dossier_roots": misses,
        "claim_boundary": "Precision and recall use consented observed labels. Unobserved releases remain in the frozen denominator.",
    }


def _consented_outcome(value: object) -> bool:
    if (
        not isinstance(value, dict)
        or set(value) != {"consent", "outcome", "guidelines"}
        or value.get("consent") is not True
    ):
        raise _dossier_error(
            "each outcome must be opt-in and contain only the store result and guideline identifiers"
        )
    outcome, guidelines = value["outcome"], value["guidelines"]
    if (
        outcome not in ("approved", "rejected")
        or not isinstance(guidelines, list)
        or len(guidelines) > 12
    ):
        raise _dossier_error("unsupported store outcome")
    if any(
        not isinstance(item, str)
        or not item
        or len(item) > 18
        or not all(char.isdigit() or char in ".()-" for char in item)
        for item in guidelines
    ):
        raise _dossier_error("retain only short structured guideline identifiers")
    if (outcome == "rejected") != bool(guidelines):
        raise _dossier_error("rejections require guideline identifiers")
    return outcome == "rejected"


def submission_assurance_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read only hash-valid dossier state; reports remain evidence, not authorization."""
    workspace = Path(root).resolve()
    invalid: list[str] = []
    blockers: dict[str, str] = {}
    candidates = list(receipt_paths(workspace, "submission-assurance*.json", inventory))
    truncated = len(candidates) > 1_000
    ranked = _projection_ranked(workspace, candidates, invalid)
    current = _project_receipts(workspace, ranked, invalid, blockers)
    newest = max(ranked, key=lambda item: (item[0], item[1].as_posix()), default=None)
    latest = current[-1] if current else None
    if (
        truncated
        or newest is None
        or (latest and latest["path"] != newest[1].relative_to(workspace).as_posix())
    ):
        latest = None
    if truncated:
        invalid.append(".factory/appforge/<scan-truncated>")
    return {
        "schema": "factory.appforge.submission-assurance-projection.v1",
        "marker": "APPFORGE_SUBMISSION_ASSURANCE_REVIEW_REQUIRED"
        if invalid
        else "APPFORGE_SUBMISSION_ASSURANCE_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "truncated": truncated,
        "latest": latest,
        "invalid": invalid,
        "blockers": blockers,
        "authority": AUTHORITY,
        "claim_boundary": "hash-verified local dossier status only; not TestFlight, App Review, or Apple approval state.",
    }
