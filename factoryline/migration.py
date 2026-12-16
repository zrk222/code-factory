"""Deterministic migration readiness and repository context receipts."""

from __future__ import annotations

from . import canonical_ascii_json_compat_bytes as _canonical

from collections import Counter
from pathlib import Path
from typing import Any
import json
import tempfile
import subprocess

from .failure_guidance import explain_failure
from . import utc_iso as _now
from . import sha256_hex as _sha_bytes


READ_ONLY_GIT_COMMANDS = frozenset({"ls-files", "log", "shortlog", "rev-parse"})


class RepositoryHistoryError(RuntimeError):
    pass


def git_lines(root: Path, *args: str) -> list[str]:
    """Run one allowlisted read-only Git query without shell evaluation."""
    if not args or args[0] not in READ_ONLY_GIT_COMMANDS:
        raise RepositoryHistoryError("Git query is not in the read-only allowlist")
    resolved = Path(root).resolve()
    result = subprocess.run(
        ["git", "-C", str(resolved), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
        shell=False,
    )
    if result.returncode:
        raise RepositoryHistoryError(result.stderr.strip() or "Git query failed")
    return [line for line in result.stdout.splitlines() if line.strip()]


READINESS_INPUT_SCHEMA = "factory.migration.readiness-input.v1"
READINESS_SCHEMA = "factory.migration.readiness.v1"
CONTEXT_SCHEMA = "factory.repository-context.v1"
READINESS_CATEGORIES = (
    "unit",
    "integration",
    "e2e",
    "lint_type",
    "architecture",
    "coverage_fuzz",
    "environment",
    "telemetry_security",
)


class MigrationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.guidance = explain_failure(code, message)


def _sha_path(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _load(path: Path, schema: str) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MigrationError(
            "MIGRATION_ARTIFACT_INVALID", f"cannot read {path}: {exc}"
        ) from exc
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise MigrationError(
            "MIGRATION_SCHEMA_INVALID", f"expected schema {schema}: {path}"
        )
    return value


def _contained(root: Path, value: str) -> Path:
    path = Path(value)
    resolved = (root / path).resolve() if not path.is_absolute() else path.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise MigrationError(
            "MIGRATION_EVIDENCE_OUTSIDE_ROOT",
            f"evidence must be beneath {root.resolve()}: {resolved}",
        ) from exc
    return resolved


def _atomic_json(path: Path, value: dict[str, Any], *, force: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if path.exists() and path.read_text(encoding="utf-8") == payload:
        return path
    if path.exists() and not force:
        raise MigrationError(
            "MIGRATION_ARTIFACT_EXISTS",
            f"refusing to replace {path}; pass --force after review",
        )
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with open(fd, "w", encoding="utf-8", closefd=True) as stream:
            stream.write(payload)
        Path(temporary).replace(path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return path


def _argv_valid(command: object) -> bool:
    return (
        isinstance(command, list)
        and bool(command)
        and all(isinstance(item, str) and item.strip() for item in command)
    )


def _bound_check_evidence(
    root: Path, category: str, values: object
) -> tuple[bool, list[dict[str, Any]]]:
    if not isinstance(values, list) or not values:
        return False, []
    bound = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            return False, []
        path = _contained(root, value)
        if not path.is_file():
            return False, []
        bound.append(
            {
                "path": str(path),
                "sha256": _sha_path(path),
                "bytes": path.stat().st_size,
                "category": category,
            }
        )
    return True, bound


def _assess_check(root: Path, check: object) -> tuple[str, bool, list[dict[str, Any]]]:
    if not isinstance(check, dict) or check.get("category") not in READINESS_CATEGORIES:
        raise MigrationError(
            "MIGRATION_READINESS_INPUT",
            f"every check category must be one of {', '.join(READINESS_CATEGORIES)}",
        )
    category = check["category"]
    if not _argv_valid(check.get("command")):
        raise MigrationError(
            "MIGRATION_READINESS_INPUT", f"{category} must declare an argv command"
        )
    proof_ok, evidence = _bound_check_evidence(root, category, check.get("evidence"))
    proof_ok = proof_ok and check.get("passed") is True
    if category == "environment":
        runs = check.get("reproducibility_runs")
        proof_ok = (
            proof_ok
            and isinstance(runs, dict)
            and runs.get("total", 0) >= 2
            and runs.get("passed") == runs.get("total")
        )
    return category, proof_ok, evidence if proof_ok else []


def assess_migration_readiness(
    manifest_path: Path, root: Path, *, force: bool = False
) -> dict[str, Any]:
    """Separate registration from proof or raise MigrationError for unsafe inputs."""
    root = Path(root).resolve()
    manifest = _load(manifest_path, READINESS_INPUT_SCHEMA)
    checks = manifest.get("checks")
    if not isinstance(checks, list) or not checks:
        raise MigrationError(
            "MIGRATION_READINESS_INPUT", "checks must be a non-empty list"
        )
    registered: set[str] = set()
    verified: set[str] = set()
    evidence: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    for check in checks:
        category, proof_ok, bound = _assess_check(root, check)
        registered.add(category)
        if proof_ok:
            verified.add(category)
            evidence.extend(bound)
        else:
            findings.append(
                {
                    "category": category,
                    "status": "unverified",
                    "next_action": "Run the declared command and attach its local receipt; environment proof requires at least two clean runs.",
                }
            )
    missing = [item for item in READINESS_CATEGORIES if item not in registered]
    unverified = [item for item in READINESS_CATEGORIES if item not in verified]
    core = {
        "schema": READINESS_SCHEMA,
        "project": str(manifest.get("project") or root.name),
        "source": {
            "path": str(Path(manifest_path).resolve()),
            "sha256": _sha_path(Path(manifest_path)),
        },
        "categories": list(READINESS_CATEGORIES),
        "registered_categories": sorted(registered),
        "verified_categories": sorted(verified),
        "missing_categories": missing,
        "unverified_categories": unverified,
        "lane_registration_pct": round(
            len(registered) / len(READINESS_CATEGORIES) * 100, 2
        ),
        "executable_proof_pct": round(
            len(verified) / len(READINESS_CATEGORIES) * 100, 2
        ),
        "ready": not unverified,
        "evidence": evidence,
        "findings": findings,
        "markers": [
            "MIGRATION_REGISTRATION_SEPARATE",
            "MIGRATION_EXECUTABLE_PROOF_SEPARATE",
        ]
        + (
            ["MIGRATION_AGENT_READY"]
            if not unverified
            else ["MIGRATION_AGENT_NOT_READY"]
        ),
        "authority": "readiness evidence only; no migration execution or promotion authority",
    }
    receipt = {
        **core,
        "receipt_sha256": _sha_bytes(_canonical(core)),
        "generated_at": _now(),
    }
    out = root / ".factory" / "migration" / "readiness.json"
    _atomic_json(out, receipt, force=force)
    return {**receipt, "path": str(out)}


def _verify_bound_records(values: object, label: str) -> list[str]:
    """Return structured validation errors for hash-bound receipt file records."""
    if not isinstance(values, list):
        return [f"{label} records must be a list"]
    errors: list[str] = []
    for index, item in enumerate(values):
        shape_error = _bound_record_shape_error(item, label, index)
        if shape_error is not None:
            errors.append(shape_error)
            continue
        drift_error = _bound_record_drift_error(item, label, index)
        if drift_error is not None:
            errors.append(drift_error)
    return errors


def _bound_record_shape_error(item: object, label: str, index: int) -> str | None:
    if not isinstance(item, dict):
        return f"{label} record {index} must be an object"
    raw_path = item.get("path")
    digest = item.get("sha256")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return f"{label} record {index} path is invalid"
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        return f"{label} record {index} sha256 is invalid"
    return None


def _bound_record_drift_error(
    item: dict[str, Any], label: str, index: int
) -> str | None:
    raw_path = item["path"]
    digest = item["sha256"]
    try:
        path = Path(raw_path).resolve()
        if not path.is_file() or _sha_path(path) != digest:
            return f"{label} drift: {path}"
    except (OSError, ValueError) as exc:
        return f"{label} record {index} is invalid: {exc}"
    return None


def verify_migration_readiness(receipt_path: Path) -> dict[str, Any]:
    """Return structured invalid results for drift or malformed readiness evidence."""
    receipt = _load(receipt_path, READINESS_SCHEMA)
    core = {
        key: value
        for key, value in receipt.items()
        if key not in {"receipt_sha256", "generated_at", "path"}
    }
    errors: list[str] = []
    if _sha_bytes(_canonical(core)) != receipt.get("receipt_sha256"):
        errors.append("readiness receipt hash mismatch")
    errors.extend(_verify_bound_records(receipt.get("evidence"), "readiness evidence"))
    valid = not errors
    return {
        "schema": "factory.migration.readiness-verification.v1",
        "valid": valid,
        "ready": valid and receipt.get("ready") is True,
        "marker": "MIGRATION_READINESS_VERIFIED"
        if valid
        else "MIGRATION_READINESS_DRIFT",
        "errors": errors,
    }


def _git(root: Path, *args: str) -> list[str]:
    try:
        return git_lines(root, *args)
    except RepositoryHistoryError as exc:
        raise MigrationError("REPOSITORY_CONTEXT_GIT_REQUIRED", str(exc)) from exc


def _adr_rows(root: Path, tracked: list[str]) -> list[tuple[str, str]]:
    rows = []
    for name in tracked:
        if name.lower().startswith("adr/") and name.lower().endswith(".md"):
            path = root / name
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            title = next(
                (line.lstrip("# ").strip() for line in lines if line.startswith("#")),
                path.stem,
            )
            rows.append((name, title))
    return rows


def _component_origins(root: Path, top: Counter) -> list[dict[str, str]]:
    origins = []
    for component, _count in top.most_common(12):
        rows = _git(
            root,
            "log",
            "--reverse",
            "--date=short",
            "--pretty=format:%h|%ad|%an|%s",
            "--",
            component,
        )
        if rows:
            commit, date, author, subject = rows[0].split("|", 3)
            origins.append(
                {
                    "component": component,
                    "commit": commit,
                    "date": date,
                    "author": author,
                    "subject": subject,
                }
            )
    return origins


def _repository_facts(root: Path) -> dict[str, Any]:
    tracked = _git(root, "ls-files")
    manifests = [
        item
        for item in tracked
        if Path(item).name
        in {
            "pyproject.toml",
            "package.json",
            "Cargo.toml",
            "go.mod",
            "build.gradle.kts",
            "pom.xml",
        }
        or Path(item).suffix.lower() == ".sln"
    ]
    top = Counter(Path(item).parts[0] for item in tracked if Path(item).parts)
    return {
        "tracked": tracked,
        "extensions": Counter(
            (Path(item).suffix.lower() or "[none]") for item in tracked
        ),
        "top": top,
        "adrs": _adr_rows(root, tracked),
        "history": _git(
            root, "log", "-n", "25", "--date=short", "--pretty=format:%h|%ad|%s"
        ),
        "contributors": _git(root, "shortlog", "-sne", "HEAD"),
        "manifests": manifests,
        "architecture_shape": "monorepo"
        if len({Path(item).parent.as_posix() for item in manifests}) > 1
        else "single-package repository",
        "origins": _component_origins(root, top),
    }


def _autowiki_text(facts: dict[str, Any]) -> str:
    return (
        "# AutoWiki\n\nGenerated from Git-tracked files only. It is a human onboarding map, not behavioral proof.\n\n"
        f"## Canonical architecture\n\n- Shape: **{facts['architecture_shape']}**\n- Tracked files: **{len(facts['tracked'])}**\n- Package manifests: **{len(facts['manifests'])}**\n\n"
        "## Start here\n\n1. Read the root README and contributor instructions.\n2. Review the architecture decisions below.\n3. Enter the component that owns your change.\n4. Run its declared tests before editing.\n5. Read Lore for the human history behind the current structure.\n\n"
        "## Components\n\n"
        + "\n".join(
            f"- `{name}`: {count} tracked files"
            for name, count in facts["top"].most_common(20)
        )
        + "\n\n## File types\n\n"
        + "\n".join(
            f"- `{name}`: {count}"
            for name, count in facts["extensions"].most_common(30)
        )
        + "\n\n## Architecture decisions\n\n"
        + (
            "\n".join(f"- [{title}](../../{path})" for path, title in facts["adrs"])
            or "- None tracked"
        )
        + "\n"
    )


def _lore_text(facts: dict[str, Any]) -> str:
    return (
        "# Repository Lore\n\nA factual celebration of the people and decisions in Git history. It does not infer private reasoning.\n\n"
        "## People\n\n"
        + (
            "\n".join(f"- {row.strip()}" for row in facts["contributors"])
            or "- No contributor records"
        )
        + "\n\n## Component origins\n\n"
        + (
            "\n".join(
                f"- `{item['component']}` began at `{item['commit']}` on {item['date']} with {item['author']}: {item['subject']}"
                for item in facts["origins"]
            )
            or "- No component origin records"
        )
        + "\n\n## Decisions\n\n"
        + (
            "\n".join(f"- `{path}`: {title}" for path, title in facts["adrs"])
            or "- None tracked"
        )
        + "\n\n## Recent history\n\n"
        + (
            "\n".join(
                f"- `{row.split('|', 2)[0]}` {row.split('|', 2)[1]}: {row.split('|', 2)[2]}"
                for row in facts["history"]
            )
            or "- No commits"
        )
        + "\n"
    )


def _video_payload() -> dict[str, Any]:
    return {
        "schema": "factory.repository-video-plan.v1",
        "status": "planned",
        "duration_seconds": 300,
        "allowed_duration_seconds": {"minimum": 240, "maximum": 360},
        "renderer": "remotion",
        "narration": {
            "provider": "external_authorized_tts",
            "synchronized": True,
            "generated": False,
        },
        "scenes": [
            {
                "id": "shape",
                "seconds": 45,
                "source": "AUTOWIKI.md#canonical-architecture",
            },
            {"id": "components", "seconds": 60, "source": "AUTOWIKI.md#components"},
            {
                "id": "decisions",
                "seconds": 55,
                "source": "AUTOWIKI.md#architecture-decisions",
            },
            {"id": "people", "seconds": 50, "source": "LORE.md#people"},
            {"id": "history", "seconds": 55, "source": "LORE.md#recent-history"},
            {"id": "first-change", "seconds": 35, "source": "AUTOWIKI.md#start-here"},
        ],
        "claim_boundary": "A plan is not rendered video; media remains ungenerated until an authorized renderer and TTS provider succeed.",
    }


def _write_context_text(
    autowiki: Path, lore: Path, facts: dict[str, Any], force: bool
) -> None:
    autowiki.parent.mkdir(parents=True, exist_ok=True)
    values = ((autowiki, _autowiki_text(facts)), (lore, _lore_text(facts)))
    for path, payload in values:
        if path.exists() and not force and path.read_text(encoding="utf-8") != payload:
            raise MigrationError(
                "MIGRATION_ARTIFACT_EXISTS",
                f"refusing to replace {path}; pass --force after review",
            )
        path.write_text(payload, encoding="utf-8")


def build_repository_context(root: Path, *, force: bool = False) -> dict[str, Any]:
    """Build tracked-fact context or raise MigrationError before unsafe replacement."""
    root = Path(root).resolve()
    facts = _repository_facts(root)
    context_dir = root / ".factory" / "context"
    autowiki = context_dir / "AUTOWIKI.md"
    lore = context_dir / "LORE.md"
    video_plan = context_dir / "video-overview.json"
    _write_context_text(autowiki, lore, facts, force)
    _atomic_json(video_plan, _video_payload(), force=force)
    core = {
        "schema": CONTEXT_SCHEMA,
        "tracked_files": len(facts["tracked"]),
        "artifacts": [
            {"path": str(autowiki), "sha256": _sha_path(autowiki)},
            {"path": str(lore), "sha256": _sha_path(lore)},
            {"path": str(video_plan), "sha256": _sha_path(video_plan)},
        ],
        "architecture_shape": facts["architecture_shape"],
        "contributors": len(facts["contributors"]),
        "component_origins": len(facts["origins"]),
        "video_overview": {
            "status": "planned",
            "duration_seconds": 300,
            "path": str(video_plan),
        },
        "source": {"git_head": _git(root, "rev-parse", "HEAD")[0]},
        "markers": [
            "AUTOWIKI_TRACKED_FACTS_ONLY",
            "LORE_ADR_GIT_BOUND",
            "REPOSITORY_CONTEXT_NO_HIDDEN_REASONING",
        ],
        "authority": "context generation only; no source modification or promotion authority",
    }
    receipt = {
        **core,
        "receipt_sha256": _sha_bytes(_canonical(core)),
        "generated_at": _now(),
    }
    path = context_dir / "context-receipt.json"
    _atomic_json(path, receipt, force=force)
    return {**receipt, "path": str(path)}


def verify_repository_context(receipt_path: Path) -> dict[str, Any]:
    """Return structured invalid results for drift or malformed context artifacts."""
    receipt = _load(receipt_path, CONTEXT_SCHEMA)
    core = {
        key: value
        for key, value in receipt.items()
        if key not in {"receipt_sha256", "generated_at", "path"}
    }
    errors = []
    if _sha_bytes(_canonical(core)) != receipt.get("receipt_sha256"):
        errors.append("context receipt hash mismatch")
    errors.extend(_verify_bound_records(receipt.get("artifacts"), "context artifact"))
    return {
        "schema": "factory.repository-context.verification.v1",
        "valid": not errors,
        "marker": "REPOSITORY_CONTEXT_VERIFIED"
        if not errors
        else "REPOSITORY_CONTEXT_DRIFT",
        "errors": errors,
    }


# Static SQL facts are separate from signed runtime rehearsal results.
def _db_table_name(table, dialect):
    if table is None:
        return None
    unaliased = table.copy()
    unaliased.set("alias", None)
    return unaliased.sql(dialect=dialect, normalize=False, pretty=False)


def _db_ident(identifier, dialect):
    return identifier.sql(dialect=dialect, normalize=False, pretty=False)


def _db_index_name(index, exp, path, dialect, gaps):
    """Retain absent index identity as a gap while preserving other schema facts."""
    name = index.this
    if isinstance(name, exp.Identifier) and name.name:
        return _db_ident(name, dialect)
    reason = "index_name_omitted" if name is None else "malformed_index_name"
    gaps.append(reason + ":" + path)
    return None


def _db_read_statement(
    statement,
    exp,
    path,
    digest,
    index,
    dialect,
    tables,
    operations,
    queries,
    gaps,
    *,
    line=None,
):
    loc = {"path": path, "sha256": digest, "statement": index}
    if line is not None:
        loc["line"] = line
    if isinstance(statement, exp.Command):
        gaps.append("sql_command_fallback:" + path)
    elif isinstance(statement, exp.Create):
        if statement.kind == "INDEX" and isinstance(statement.this, exp.Index):
            index = statement.this
            index_name = _db_index_name(index, exp, path, dialect, gaps)

            table_name = _db_table_name(index.args.get("table"), dialect)
            if table_name not in tables:
                gaps.append("index_table_unresolved:" + str(table_name))
            else:
                tables[table_name]["indexes"].append(
                    _db_index_fact(
                        index,
                        index_name,
                        statement,
                        exp,
                        dialect,
                        tables[table_name],
                        loc,
                        gaps,
                    )
                )
            operations.append(
                {"op": "create_index", "table": table_name, "source": loc}
            )
        elif statement.kind == "TABLE" and isinstance(statement.this, exp.Schema):
            _db_create_table(statement, exp, dialect, loc, tables, operations, gaps)
        else:
            gaps.append("unsupported_create:" + path)
    elif isinstance(statement, exp.Alter):
        _db_alter(statement, exp, dialect, loc, tables, operations, gaps)
    elif isinstance(statement, exp.Drop):
        _db_drop_statement(statement, exp, dialect, loc, tables, operations, gaps)
    elif isinstance(statement, (exp.Select, exp.Insert, exp.Update, exp.Delete)):
        _db_query(statement, exp, dialect, loc, queries, gaps)
    else:
        gaps.append("unsupported_statement:" + path)


def _db_validate_index_columns(index, exp, table, path, gaps):
    params = index.args.get("params")
    columns = (
        params.args.get("columns") if isinstance(params, exp.IndexParameters) else None
    )
    if not columns or any(
        not isinstance(item, exp.Ordered)
        or not isinstance(item.this, exp.Column)
        or item.this.table
        or item.this.db
        or item.this.catalog
        or not isinstance(item.this.this, exp.Identifier)
        for item in columns
    ):
        gaps.append("unsupported_index_expression:" + path)
        return
    names = {str(c["name"]).strip('"`[]').lower() for c in table["columns"]}
    if any(item.this.name.lower() not in names for item in columns):
        gaps.append("index_column_unresolved:" + path)
    return columns


def _db_index_fact(index, name, statement, exp, dialect, table, loc, gaps):
    columns = _db_validate_index_columns(index, exp, table, loc["path"], gaps) or []
    fact = {
        "name": name,
        "unique": bool(statement.args.get("unique") or index.args.get("unique")),
        "columns": sorted(_db_ident(item.this.this, dialect) for item in columns),
    }
    params = index.args.get("params")
    where = (
        params.args.get("where") if isinstance(params, exp.IndexParameters) else None
    )
    if where is not None:
        fact["partial"] = True
        if not isinstance(where, exp.Where):
            gaps.append("unsupported_index_predicate:" + loc["path"])
            return fact
        known = {
            "_declared_columns": {
                str(c["name"]).strip('"`[]').lower() for c in table["columns"]
            }
        }
        check = _db_column_check_fact(
            exp.CheckColumnConstraint(this=where.this), exp, dialect, known, loc, gaps
        )
        if check is not None:
            fact["predicate_sha256"] = check["expression_sha256"]
    return fact


def _db_empty_table(name):
    return {
        "name": name,
        "columns": [],
        "primary_key": [],
        "foreign_keys": [],
        "unique": [],
        "indexes": [],
    }


def _db_sqlite_type_tokens(statements, sqlglot, text):
    """Preserve original SQLite type tokens before SQLGlot normalizes them."""
    from bisect import bisect_right

    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    starts = [token.start for token in tokens]
    for statement in statements:
        if statement is None:
            continue
        for column in statement.find_all(sqlglot.exp.ColumnDef):
            end = column.this.meta.get("end")
            if not isinstance(end, int):
                continue
            index = bisect_right(starts, end)
            if index + 1 < len(tokens):
                column.meta["sqlite_exact_integer_type"] = tokens[
                    index
                ].text.upper() == "INTEGER" and tokens[index + 1].token_type.name in {
                    "PRIMARY_KEY",
                    "NOT",
                    "NULL",
                    "UNIQUE",
                    "CHECK",
                    "REFERENCES",
                    "CONSTRAINT",
                    "COLLATE",
                    "DEFAULT",
                }


def _db_valid_create_items(table_node, items, exp, path, gaps):
    if (
        not isinstance(table_node, exp.Table)
        or not isinstance(table_node.this, exp.Identifier)
        or not table_node.this.name.strip()
    ):
        gaps.append("malformed_create_table:" + path)
        return False
    for item in items:
        if isinstance(item, exp.ColumnDef) and (
            not isinstance(item.this, exp.Identifier) or not item.this.name.strip()
        ):
            gaps.append("malformed_column_name:" + path)
            return False
        if isinstance(item, exp.Constraint) and not item.expressions:
            gaps.append("malformed_table_constraint:" + path)
            return False
        if not isinstance(
            item,
            (
                exp.ColumnDef,
                exp.Constraint,
                exp.PrimaryKey,
                exp.ForeignKey,
                exp.UniqueColumnConstraint,
            ),
        ):
            gaps.append("unsupported_table_element:" + path)
            return False
    return True


def _db_create_table(statement, exp, dialect, loc, tables, operations, gaps):
    table_node = statement.this.this
    items = statement.this.expressions
    if not _db_valid_create_items(table_node, items, exp, loc["path"], gaps):
        return
    table_name = _db_table_name(table_node, dialect)
    if table_name in tables:
        if statement.args.get("exists"):
            operations.append(
                {"op": "create_table_if_not_exists", "table": table_name, "source": loc}
            )
            return
        gaps.append("duplicate_create_table:" + loc["path"])
        return
    table = tables.setdefault(table_name, _db_empty_table(table_name))
    primary_count = sum(
        isinstance(kind, (exp.PrimaryKey, exp.PrimaryKeyColumnConstraint))
        for item in items
        for kind in (
            [part.args.get("kind") for part in item.constraints]
            if isinstance(item, exp.ColumnDef)
            else item.expressions
            if isinstance(item, exp.Constraint)
            else [item]
        )
    )
    if primary_count > 1:
        gaps.append("duplicate_primary_key:" + loc["path"])
    table["_declared_columns"] = {
        item.this.name.lower() for item in items if isinstance(item, exp.ColumnDef)
    }
    for item in items:
        if isinstance(item, exp.ColumnDef):
            _db_column_fact(item, exp, dialect, table, loc, gaps)
        elif isinstance(item, exp.Constraint):
            for constraint in item.expressions:
                _db_constraint_fact(constraint, exp, dialect, table, loc, gaps)
        else:
            _db_constraint_fact(item, exp, dialect, table, loc, gaps)
    _db_table_constraint_references(table, loc, gaps)
    table.pop("_declared_columns")
    table["primary_key"] = sorted(set(table["primary_key"]))
    table["unique"] = sorted(
        {json.dumps(x, separators=(",", ":")): x for x in table["unique"]}.values(),
        key=lambda x: json.dumps(x),
    )
    table["foreign_keys"].sort(key=lambda x: json.dumps(x, sort_keys=True))
    table["columns"].sort(key=lambda x: x["name"])
    operations.append({"op": "create_table", "table": table_name, "source": loc})


def _db_column_fact(column, exp, dialect, table, loc, gaps):
    if not isinstance(column.this, exp.Identifier) or not column.this.name.strip():
        gaps.append("malformed_column_name:" + loc["path"])
        return
    name = _db_ident(column.this, dialect)
    constraints = [c.args.get("kind") for c in column.constraints]
    checks = []
    for constraint in constraints:
        _db_apply_column_constraint(
            constraint,
            column,
            constraints,
            name,
            checks,
            exp,
            dialect,
            table,
            loc,
            gaps,
        )
    table["columns"].append(
        {
            "name": name,
            "type": column.args["kind"].sql(dialect=dialect)
            if column.args.get("kind")
            else None,
            "nullable": not any(
                isinstance(
                    c, (exp.NotNullColumnConstraint, exp.PrimaryKeyColumnConstraint)
                )
                for c in constraints
            ),
            "source": loc,
        }
    )
    if checks:
        table["columns"][-1]["checks"] = checks
    if any(isinstance(c, exp.AutoIncrementColumnConstraint) for c in constraints):
        table["columns"][-1]["autoincrement"] = True


def _db_apply_column_constraint(
    constraint, column, constraints, name, checks, exp, dialect, table, loc, gaps
):
    if isinstance(constraint, exp.PrimaryKeyColumnConstraint):
        table["primary_key"].append(name)
    elif isinstance(constraint, exp.UniqueColumnConstraint):
        table["unique"].append([name])
    elif isinstance(constraint, exp.Reference):
        ref = _db_reference_fact(constraint, [name], exp, dialect, loc, gaps)
        if ref is not None:
            table["foreign_keys"].append(ref)
    elif isinstance(constraint, exp.CheckColumnConstraint):
        check = _db_column_check_fact(constraint, exp, dialect, table, loc, gaps)
        if check is not None:
            checks.append(check)
    elif isinstance(constraint, exp.AutoIncrementColumnConstraint):
        _db_validate_autoincrement(column, constraints, exp, dialect, loc, gaps)
    elif not isinstance(
        constraint, (exp.NotNullColumnConstraint, exp.DefaultColumnConstraint)
    ):
        gaps.append("unsupported_column_constraint:" + loc["path"])


def _db_validate_autoincrement(column, constraints, exp, dialect, loc, gaps):
    primary = [c for c in constraints if isinstance(c, exp.PrimaryKeyColumnConstraint)]
    if (
        dialect != "sqlite"
        or column.meta.get("sqlite_exact_integer_type") is not True
        or len(primary) != 1
        or primary[0].args.get("desc") is True
    ):
        gaps.append("invalid_autoincrement:" + loc["path"])


def _db_column_check_fact(constraint, exp, dialect, table, loc, gaps):
    from hashlib import sha256

    expression = constraint.this
    allowed = (
        exp.Column,
        exp.Identifier,
        exp.Literal,
        exp.In,
        exp.GT,
        exp.GTE,
        exp.LT,
        exp.LTE,
        exp.Between,
        exp.And,
        exp.Or,
        exp.Paren,
        exp.EQ,
        exp.NEQ,
        exp.Is,
        exp.Null,
        exp.Boolean,
        exp.Not,
        exp.Neg,
    )
    if expression is None or any(
        not isinstance(node, allowed) for node in expression.walk()
    ):
        gaps.append("unsupported_check_expression:" + loc["path"])
        return None
    columns = list(expression.find_all(exp.Column))
    if any(
        c.table or c.name.lower() not in table.get("_declared_columns", set())
        for c in columns
    ):
        gaps.append("check_column_unresolved:" + loc["path"])
        return None
    canonical = expression.sql(dialect=dialect, pretty=False)
    return {
        "expression_sha256": sha256(canonical.encode()).hexdigest(),
        "columns": sorted({_db_ident(c.this, dialect) for c in columns}),
        "operators": sorted(
            {
                type(node).__name__
                for node in expression.walk()
                if not isinstance(node, (exp.Column, exp.Identifier, exp.Literal))
            }
        ),
    }


def _db_table_constraint_references(table, loc, gaps):
    names = table["_declared_columns"]
    values = list(table["primary_key"])
    values.extend(name for group in table["unique"] for name in group)
    values.extend(name for item in table["foreign_keys"] for name in item["columns"])
    if any(name.strip('"`[]').lower() not in names for name in values):
        gaps.append("table_constraint_column_unresolved:" + loc["path"])


def _db_constraint_fact(constraint, exp, dialect, table, loc, gaps):
    if isinstance(constraint, exp.PrimaryKey):
        table["primary_key"].extend(
            _db_ident(x, dialect) for x in constraint.expressions
        )
    elif isinstance(constraint, exp.UniqueColumnConstraint):
        schema = constraint.this
        table["unique"].append(
            [_db_ident(x, dialect) for x in schema.expressions]
            if isinstance(schema, exp.Schema)
            else []
        )
    elif isinstance(constraint, exp.ForeignKey):
        columns = constraint.expressions
        if (
            not columns
            or constraint.args.get("options")
            or any(not isinstance(x, exp.Identifier) for x in columns)
        ):
            gaps.append("unsupported_foreign_key:" + loc["path"])
            return
        ref = _db_reference_fact(
            constraint.args.get("reference"),
            [_db_ident(x, dialect) for x in columns],
            exp,
            dialect,
            loc,
            gaps,
        )
        if ref is not None:
            table["foreign_keys"].append(ref)
    else:
        gaps.append("unsupported_table_constraint:" + loc["path"])


def _db_reference_fact(reference, columns, exp, dialect, loc, gaps):
    schema = reference.this if isinstance(reference, exp.Reference) else None
    if (
        not isinstance(schema, exp.Schema)
        or reference.args.get("options")
        or not isinstance(schema.this, exp.Table)
        or not schema.expressions
        or len(schema.expressions) != len(columns)
        or any(not isinstance(x, exp.Identifier) for x in schema.expressions)
    ):
        gaps.append("unsupported_foreign_key:" + loc["path"])
        return None
    return {
        "columns": columns,
        "target_table": _db_table_name(schema.this, dialect),
        "target_columns": [_db_ident(x, dialect) for x in schema.expressions],
    }


def _db_alter(statement, exp, dialect, loc, tables, operations, gaps):
    name = _db_table_name(statement.this, dialect)
    table = tables.get(name)
    actions = statement.args.get("actions") or []
    if table is None or not actions:
        gaps.append("alter_target_unresolved:" + loc["path"])
        return
    for action in actions:
        _db_alter_action(
            action, exp, dialect, loc, name, table, tables, operations, gaps
        )


def _db_alter_action(action, exp, dialect, loc, name, table, tables, operations, gaps):
    if isinstance(action, exp.ColumnDef):
        if not isinstance(action.this, exp.Identifier) or not action.this.name.strip():
            gaps.append("malformed_alter_column:" + loc["path"])
            return
        column_name = _db_ident(action.this, dialect)
        if any(column["name"] == column_name for column in table["columns"]):
            gaps.append("alter_add_column_duplicate:" + loc["path"])
            return
        _db_column_fact(action, exp, dialect, table, loc, gaps)
        operations.append(
            {"op": "add_column", "table": name, "column": column_name, "source": loc}
        )
    elif isinstance(action, exp.Drop) and action.args.get("kind") == "COLUMN":
        for column in action.args.get("tables") or []:
            column_name = _db_ident(column.this, dialect)
            if not any(item["name"] == column_name for item in table["columns"]):
                gaps.append("alter_drop_column_unresolved:" + loc["path"])
                continue
            _db_remove_column(table, column_name, tables)
            operations.append(
                {
                    "op": "drop_column",
                    "table": name,
                    "column": column_name,
                    "source": loc,
                }
            )
    elif isinstance(action, exp.RenameColumn):
        old = _db_ident(action.this.this, dialect)
        new = _db_ident(action.args["to"].this, dialect)
        names = {column["name"] for column in table["columns"]}
        if old not in names or new in names:
            gaps.append("rename_column_target_invalid:" + loc["path"])
            return
        _db_rename_column(table, old, new, name, tables)
        operations.append(
            {
                "op": "rename_column",
                "table": name,
                "from": old,
                "to": new,
                "source": loc,
            }
        )
    elif isinstance(action, exp.AlterRename) and isinstance(action.this, exp.Table):
        _db_rename_table(
            name, _db_table_name(action.this, dialect), tables, operations, loc, gaps
        )
    else:
        gaps.append("alter_semantics_incomplete:" + loc["path"])


def _db_remove_column(table, name, tables):
    table["columns"] = [column for column in table["columns"] if column["name"] != name]
    table["primary_key"] = [column for column in table["primary_key"] if column != name]
    table["unique"] = [columns for columns in table["unique"] if name not in columns]
    table["foreign_keys"] = [
        fk for fk in table["foreign_keys"] if name not in fk["columns"]
    ]
    table["indexes"] = [
        index for index in table["indexes"] if name not in index["columns"]
    ]


def _db_rename_column(table, old, new, name, tables):
    for column in table["columns"]:
        if column["name"] == old:
            column["name"] = new
    table["primary_key"] = [
        new if column == old else column for column in table["primary_key"]
    ]
    table["unique"] = [
        [new if column == old else column for column in cols]
        for cols in table["unique"]
    ]
    for fk in table["foreign_keys"]:
        fk["columns"] = [new if column == old else column for column in fk["columns"]]
    for index in table["indexes"]:
        index["columns"] = [
            new if column == old else column for column in index["columns"]
        ]
    for owner in tables.values():
        for fk in owner["foreign_keys"]:
            if fk["target_table"] == name:
                fk["target_columns"] = [
                    new if column == old else column for column in fk["target_columns"]
                ]


def _db_rename_table(old, new, tables, operations, loc, gaps):
    if old not in tables or new in tables:
        gaps.append("rename_table_target_invalid:" + loc["path"])
        return
    table = tables.pop(old)
    table["name"] = new
    tables[new] = table
    for owner in tables.values():
        for fk in owner["foreign_keys"]:
            if fk["target_table"] == old:
                fk["target_table"] = new
    operations.append({"op": "rename_table", "from": old, "to": new, "source": loc})


def _db_drop_statement(statement, exp, dialect, loc, tables, operations, gaps):
    kind = statement.args.get("kind")
    targets = statement.args.get("tables") or []
    if kind == "TABLE":
        for target in targets:
            name = _db_table_name(target, dialect)
            if name not in tables:
                if not statement.args.get("exists"):
                    gaps.append("drop_table_target_unresolved:" + loc["path"])
            else:
                del tables[name]
            operations.append({"op": "drop_table", "table": name, "source": loc})
    elif kind == "INDEX":
        target = _db_ident(targets[0], dialect) if targets else None
        found = False
        for table in tables.values():
            before = len(table["indexes"])
            table["indexes"] = [
                index for index in table["indexes"] if index["name"] != target
            ]
            found = found or len(table["indexes"]) != before
        if not found:
            gaps.append("drop_index_target_unresolved:" + loc["path"])
        operations.append({"op": "drop_index", "index": target, "source": loc})
    else:
        gaps.append("unsupported_drop:" + loc["path"])


def _db_query_wildcards(statement, exp, dialect, alias_map, path, gaps):
    columns = []
    for projection in statement.args.get("expressions") or []:
        target = None
        if isinstance(projection, exp.Star):
            columns.extend(
                {"table": table, "name": "*", "wildcard": True}
                for table in sorted(set(alias_map.values()))
            )
        elif isinstance(projection, exp.Column) and isinstance(
            projection.this, exp.Star
        ):
            target = alias_map.get(projection.table)
            if target is None:
                gaps.append("unresolved_query_qualifier:" + path)
            else:
                columns.append({"table": target, "name": "*", "wildcard": True})
    return columns


def _db_query(statement, exp, dialect, loc, queries, gaps):
    ctes = {cte.alias_or_name for cte in statement.find_all(exp.CTE)}
    nested = any(select is not statement for select in statement.find_all(exp.Select))
    if ctes or nested:
        gaps.append(
            ("unsupported_cte_scope:" if ctes else "unsupported_nested_query_scope:")
            + loc["path"]
        )
        queries.append(
            {
                "operation": type(statement).__name__.lower(),
                "tables": [],
                "columns": [],
                "source": loc,
            }
        )
        return
    alias_map = {}
    for table in statement.find_all(exp.Table):
        if table.name and table.alias_or_name not in ctes:
            relation = _db_table_name(table, dialect)
            if (
                table.alias_or_name in alias_map
                and alias_map[table.alias_or_name] != relation
            ):
                gaps.append("ambiguous_query_alias:" + loc["path"])
                queries.append(
                    {
                        "operation": type(statement).__name__.lower(),
                        "tables": [],
                        "columns": [],
                        "source": loc,
                    }
                )
                return
            alias_map[table.alias_or_name] = relation
    tables = sorted(set(alias_map.values()))
    columns = _db_query_wildcards(statement, exp, dialect, alias_map, loc["path"], gaps)
    for column in statement.find_all(exp.Column):
        if not column.name or isinstance(column.this, exp.Star):
            continue
        if column.table:
            target = alias_map.get(column.table)
            if target is None:
                gaps.append("unresolved_query_qualifier:" + loc["path"])
                continue
        elif len(tables) == 1:
            target = tables[0]
        else:
            gaps.append("unresolved_query_column_scope:" + loc["path"])
            continue
        columns.append({"table": target, "name": _db_ident(column.this, dialect)})
    queries.append(
        {
            "operation": type(statement).__name__.lower(),
            "tables": tables,
            "columns": sorted(columns, key=lambda x: (x["table"], x["name"])),
            "source": loc,
        }
    )
