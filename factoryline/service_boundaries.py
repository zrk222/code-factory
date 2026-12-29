"""Language-neutral service-layer boundary checks for reviewable agent changes."""

from __future__ import annotations


import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from typing import Any
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha
from . import CodedError


MANIFEST_SCHEMA = "factory.service-boundary-manifest.v1"
REPORT_SCHEMA = "factory.service-boundary-report.v1"
MAX_BYTES = 512_000
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class ServiceBoundaryError(CodedError):
    pass


def _path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must be a workspace-relative path"
        )
    path = Path(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", f"{label} escapes the workspace"
        )
    return path.as_posix().rstrip("/") or "."


def _paths(value: object, label: str, *, minimum: int = 0) -> list[str]:
    if not isinstance(value, list) or not minimum <= len(value) <= 128:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must contain {minimum}-128 paths"
        )
    result = sorted({_path(item, label) for item in value})
    if len(result) != len(value):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", f"{label} must be unique"
        )
    return result


def _under(prefixes: list[str], path: str) -> bool:
    return any(
        prefix == "." or path == prefix or path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )


def _inside(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", "path escapes the workspace"
        ) from exc
    if not target.is_file():
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", f"changed file is unavailable: {relative}"
        )
    return target


def _manifest_relative_path(root: Path, source: Path) -> str:
    try:
        return (
            source.resolve().relative_to(root).as_posix()
            if source.is_absolute()
            else _path(str(source), "manifest")
        )
    except ValueError as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_PATH", "manifest escapes the workspace"
        ) from exc


def _load_manifest_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "manifest must be UTF-8 JSON"
        ) from exc


def _manifest_object(value: object) -> dict[str, Any]:
    fields = {
        "schema",
        "id",
        "actions_paths",
        "services_paths",
        "adapters_paths",
        "core_paths",
        "forbidden_literals",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value.get("schema") != MANIFEST_SCHEMA
    ):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA",
            f"manifest must use exact {MANIFEST_SCHEMA} fields",
        )
    return value


def _manifest_id(value: dict[str, Any]) -> str:
    identifier = value["id"]
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "id must be a safe identifier"
        )
    return identifier


def _manifest_zones(value: dict[str, Any]) -> dict[str, list[str]]:
    return {
        "actions": _paths(value["actions_paths"], "actions_paths"),
        "services": _paths(value["services_paths"], "services_paths"),
        "adapters": _paths(value["adapters_paths"], "adapters_paths"),
        "core": _paths(value["core_paths"], "core_paths"),
    }


def _zone_pair_overlaps(first: list[str], second: list[str]) -> bool:
    return any(_under(second, path) for path in first) or any(
        _under(first, path) for path in second
    )


def _validate_zone_overlaps(zones: dict[str, list[str]]) -> None:
    names = list(zones)
    for index, name in enumerate(names):
        for other in names[index + 1 :]:
            if _zone_pair_overlaps(zones[name], zones[other]):
                raise ServiceBoundaryError(
                    "E_SERVICE_BOUNDARY_SCHEMA",
                    f"{name} and {other} path zones must not overlap",
                )


def _manifest_literal_valid(item: object) -> bool:
    return (
        isinstance(item, dict)
        and set(item) == {"zone", "literal"}
        and item["zone"] in {"actions", "services", "adapters", "core"}
        and isinstance(item["literal"], str)
        and bool(item["literal"].strip())
        and len(item["literal"]) <= 128
    )


def _manifest_forbidden_literals(value: dict[str, Any]) -> list[dict[str, str]]:
    literals = value["forbidden_literals"]
    if not isinstance(literals, list) or len(literals) > 64:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA",
            "forbidden_literals must contain at most 64 entries",
        )
    normalized = []
    for index, item in enumerate(literals):
        if not _manifest_literal_valid(item):
            raise ServiceBoundaryError(
                "E_SERVICE_BOUNDARY_SCHEMA", f"forbidden_literals[{index}] is invalid"
            )
        normalized.append({"zone": item["zone"], "literal": item["literal"]})
    return sorted(normalized, key=lambda item: (item["zone"], item["literal"]))


def _manifest(root: Path, source: Path) -> tuple[dict[str, Any], str]:
    relative = _manifest_relative_path(root, source)
    path = _inside(root, relative)
    value = _manifest_object(_load_manifest_json(path))
    identifier = _manifest_id(value)
    zones = _manifest_zones(value)
    _validate_zone_overlaps(zones)
    literals = _manifest_forbidden_literals(value)
    return {
        "id": identifier,
        "zones": zones,
        "forbidden_literals": literals,
        "path": relative,
    }, hashlib.sha256(path.read_bytes()).hexdigest()


def _changed_paths(changed: list[str]) -> list[str]:
    normalized = sorted({_path(item, "changed path") for item in changed})
    if not normalized or len(normalized) > 256:
        raise ServiceBoundaryError(
            "E_SERVICE_BOUNDARY_SCHEMA", "changed must contain 1-256 unique paths"
        )
    return normalized


def _classify_zone(manifest: dict[str, Any], relative: str) -> str | None:
    matches = [
        name
        for name, prefixes in manifest["zones"].items()
        if _under(prefixes, relative)
    ]
    return matches[0] if len(matches) == 1 else None


def _unclassified_finding(relative: str) -> dict[str, str]:
    return {
        "code": "SERVICE_BOUNDARY_UNCLASSIFIED",
        "path": relative,
        "severity": "blocking",
        "message": "Changed source is not assigned to actions, services, adapters, or core.",
    }


def _source_text(path: Path) -> tuple[str, bool]:
    text = (
        path.read_text(encoding="utf-8", errors="replace")
        if path.stat().st_size <= MAX_BYTES
        else ""
    )
    return text, not text and path.stat().st_size > MAX_BYTES


def _oversized_finding(relative: str) -> dict[str, str]:
    return {
        "code": "SERVICE_BOUNDARY_SOURCE_TOO_LARGE",
        "path": relative,
        "severity": "blocking",
        "message": "Changed source exceeds the scan limit.",
    }


def _literal_findings(
    rules: list[dict[str, str]], zone: str, text: str, relative: str
) -> list[dict[str, str]]:
    findings = []
    for rule in rules:
        if rule["zone"] == zone and rule["literal"] in text:
            findings.append(
                {
                    "code": "SERVICE_BOUNDARY_LITERAL",
                    "path": relative,
                    "severity": "blocking",
                    "literal": rule["literal"],
                    "message": "A declared prohibited direct dependency is present in this architecture zone.",
                }
            )
    return findings


def _inspect_changed_path(
    workspace: Path, manifest: dict[str, Any], relative: str
) -> tuple[dict[str, str | None], list[dict[str, str]]]:
    path = _inside(workspace, relative)
    zone = _classify_zone(manifest, relative)
    if zone is None:
        return {"path": relative, "zone": None}, [_unclassified_finding(relative)]
    text, oversized = _source_text(path)
    findings = [_oversized_finding(relative)] if oversized else []
    findings.extend(
        _literal_findings(manifest["forbidden_literals"], zone, text, relative)
    )
    return {"path": relative, "zone": zone}, findings


def _service_boundary_report(
    manifest: dict[str, Any],
    manifest_sha: str,
    classifications: list[dict[str, str | None]],
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    blockers = [item for item in findings if item["severity"] == "blocking"]
    core_changed = [item["path"] for item in classifications if item["zone"] == "core"]
    core = {
        "schema": REPORT_SCHEMA,
        "marker": "SERVICE_BOUNDARY_READY"
        if not blockers
        else "SERVICE_BOUNDARY_BLOCKED",
        "manifest": {
            "id": manifest["id"],
            "path": manifest["path"],
            "sha256": manifest_sha,
        },
        "classifications": classifications,
        "findings": findings,
        "core_changed": core_changed,
        "next_action": {
            "action": "classify_or_move_change"
            if blockers
            else "review_service_boundary_packet",
            "reason": "Every changed file has a declared layer and no declared prohibited direct dependency was found."
            if not blockers
            else "Resolve unclassified paths, oversized scans, or declared prohibited dependencies before treating the change as reviewable.",
        },
        "authority": dict(AUTHORITY),
        "scope_limits": [
            "This is deterministic text and path analysis, not a semantic type checker or proof that a service is behaviorally correct.",
            "It does not execute code, move files, create a worktree, invoke an agent, or merge a change.",
        ],
    }
    return {**core, "report_sha256": _sha(core)}


def check_service_boundaries(
    root: Path, manifest_path: Path, changed: list[str]
) -> dict[str, Any]:
    """Classify changed files and report declared architecture boundary violations."""
    workspace = Path(root).resolve()
    manifest, manifest_sha = _manifest(workspace, manifest_path)
    normalized = _changed_paths(changed)
    findings = []
    classifications = []
    for relative in normalized:
        classification, path_findings = _inspect_changed_path(
            workspace, manifest, relative
        )
        findings.extend(path_findings)
        classifications.append(classification)
    return _service_boundary_report(manifest, manifest_sha, classifications, findings)


def service_boundary_template() -> dict[str, Any]:
    """Return a secret-free actions, services, adapters, and core boundary template."""
    return {
        "schema": "factory.service-boundary-template.v1",
        "manifest_schema": MANIFEST_SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. It does not rewrite architecture, install a linter, or infer domain boundaries.",
        "manifest": {
            "schema": MANIFEST_SCHEMA,
            "id": "replace-with-boundary-id",
            "actions_paths": ["src/actions"],
            "services_paths": ["src/services"],
            "adapters_paths": ["src/adapters"],
            "core_paths": ["src/core"],
            "forbidden_literals": [{"zone": "actions", "literal": "direct-db-client"}],
        },
    }


# Reviewed boundary implementations are bound to their LF-normalized source.
def _db_adapter_sources():
    return {
        "tests.test_commercial_packaging": "ee42469b8a5daa8a74d322f9a8a1030b403b375e153b591aaed930398c34c80e",
        "tests.test_hosted_postgres": "acdf9cbb63589e2002f46f5ef6210ef56f10ed5109431260eacd33e6f5c32e07",
        "factoryline.hosted_storage": "cf832cf4951926eefd76224ae983c3d363396bdcaf87729f0b2eebfe7b7f636a",
        "factoryline.hosted_control": "dd7366c66761f0bd8835a440fbb5d22bd77d275a44db970a6a4a38d1e1b7be23",
        "factoryline.entitlement_http_server": "1aab23bbe664ccd2728e9f2597a45484590d468f98695f0912242bb0e0186de1",
        "factoryline.meta_connector_api": "aeb5c53fdc18c741d3dc3f488cfc331ef388186c52432331d7f8efd1d8380145",
        "api.index": "36f4c4ac5a4bd339c17a334811e1c0d6bf3c200791ef7a86d1e9e211f00bc864",
    }


def _db_adapter_path(path):
    return path.removesuffix(".py").replace("/", ".") in _db_adapter_sources()


def _db_adapter_owners():
    return {
        "hosted": ("factoryline.hosted_storage", "factoryline.hosted_control"),
        "billing": ("factoryline.entitlement_http_server",),
        "connector": ("factoryline.meta_connector_api",),
        "orders": ("factoryline.meta_connector_api", "api.index"),
    }


def _db_adapter_support(paths):
    """Return only reviewed provider paths required by these exact consumers."""
    groups = _db_adapter_owners()
    owners = {module: name for name, modules in groups.items() for module in modules}
    owners.update(
        {
            "factoryline.meta_connector_api": "connector",
            "tests.test_hosted_postgres": "hosted",
            "tests.test_commercial_packaging": "billing",
        }
    )
    consumers = {
        module.replace(".", "/") + ".py": key for module, key in owners.items()
    }
    required = {
        provider.replace(".", "/") + ".py"
        for path in paths
        if path in consumers
        for provider in groups[consumers[path]]
    }
    return sorted(required.difference(paths))


def _db_adapter_constants(tree):
    return {
        n.targets[0].id: (n.value.value, n.lineno)
        for n in tree.body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id in {"SCHEMA_SQL", "CONTROL_SCHEMA_SQL", "BILLING_TABLE"}
        and isinstance(n.value, ast.Constant)
        and isinstance(n.value.value, str)
    }


def _db_adapter_trusted(modules, inputs):
    raw = {path: data for path, data, _, _ in inputs if data}
    trusted = {}
    for module, expected in _db_adapter_sources().items():
        candidates = modules.get(module, ())
        if len(candidates) != 1:
            continue
        path, tree, _, _ = candidates[0]
        if path in raw:
            content = raw[path].replace(b"\r\n", b"\n")
            valid = hashlib.sha256(content).hexdigest() == expected
        else:
            binding = tree._db_source_sha256, expected
            valid = getattr(tree, "_db_adapter_source", None) == binding
        if valid and path == module.replace(".", "/") + ".py":
            trusted[module] = (path, tree)
    return trusted


def _db_adapter_binding(module, tree, guard, provider, api):
    if module == provider:
        return any(
            isinstance(n, ast.FunctionDef) and n.name == guard for n in tree.body
        )
    matches = [
        n
        for n in tree.body
        if isinstance(n, ast.ImportFrom)
        and api._db_python_import_module(module, n) == provider
        and any(a.name == guard and not a.asname for a in n.names)
    ]
    if len(matches) != 1:
        return False
    nodes = api._db_module_nodes(tree)
    bound, changed = api._db_python_collect_bounds(nodes, {guard: provider})
    return (
        not changed
        and guard not in bound
        and guard not in api._db_tree_meta(tree)[5]
        and not any(
            isinstance(n, ast.Name)
            and n.id == guard
            and (n.lineno, n.col_offset) < (matches[0].lineno, matches[0].col_offset)
            for n in nodes
        )
        and sum(guard in api._db_python_import_names(n) for n in nodes) == 1
    )


def _db_adapter_candidates(module, tree, trusted, api):
    guards = {
        "factoryline.hosted_storage": ("checked_cursor", "hosted"),
        "factoryline.entitlement_http_server": ("checked_connection", "billing"),
        "factoryline.meta_connector_api": ("checked_connection", "connector"),
    }
    bindings = {}
    for provider, (name, owner) in guards.items():
        if provider in trusted and _db_adapter_binding(
            module, tree, name, provider, api
        ):
            bindings[name] = (
                "orders" if owner == "connector" and module == "api.index" else owner
            )
    return bindings


def _db_adapter_site(call, bindings, module, parents, trusted):
    match call.func:
        case ast.Attribute(ast.Call(ast.Name(guard), [ast.Name()], []), "execute"):
            return bindings.get(guard), False
        case ast.Attribute(_, "execute") if module in trusted:
            node = call
            while node in parents and not isinstance(node, ast.FunctionDef):
                node = parents[node]
            owner = getattr(parents.get(node), "name", None)
            if getattr(node, "name", None) == "execute":
                forwarding = {
                    ("_HostedCursor", "Cursor"): "hosted",
                    ("_BillingConnection", "Connection"): "billing",
                    ("_ConnectorSession", "self.connection"): "connector",
                    ("PostgresConnection", "self._connection"): "connector",
                }
                group = forwarding.get((owner, ast.unparse(call.func.value)))
                if group and module == _db_adapter_owners()[group][0]:
                    return group, True
    return None, False


def _db_adapter_index(modules, inputs, api, sql):
    """Bind specific AST calls only for the lifetime of this projection."""
    trusted = _db_adapter_trusted(modules, inputs)
    if not trusted or {"psycopg", "sqlite3"} & modules.keys():
        return {}
    writes = set().union(
        *(api._db_tree_meta(t)[5] for rows in modules.values() for _, t, *_ in rows)
    )
    if writes & {
        "checked_cursor",
        "SCHEMA_SQL",
        "CONTROL_SCHEMA_SQL",
        "_native_driver",
    }:
        trusted.pop("factoryline.hosted_storage", None)
    if writes & {"checked_connection", "BILLING_TABLE", "_verify_billing_driver"}:
        trusted.pop("factoryline.entitlement_http_server", None)
    if "checked_connection" in writes:
        trusted.pop("factoryline.meta_connector_api", None)
    claims, models = {}, {}
    for module, (_, tree) in trusted.items():
        bindings = _db_adapter_candidates(module, tree, trusted, api)
        billing = "factoryline.entitlement_http_server"
        if "billing" in bindings.values() and module != billing:
            if not _db_adapter_binding(module, tree, "BILLING_TABLE", billing, api):
                continue
        if bindings:
            parents = api._ast_parent_map(api._db_module_nodes(tree), by_id=False)
            _db_adapter_bind_calls(
                claims, parents, module, bindings, trusted, models, sql
            )
    return claims


def _db_adapter_bind_calls(claims, parents, module, bindings, trusted, models, sql):
    for call in parents:
        if not isinstance(call, ast.Call):
            continue
        owner, forward = _db_adapter_site(call, bindings, module, parents, trusted)
        if not owner or not all(m in trusted for m in _db_adapter_owners()[owner]):
            continue
        if owner not in models:
            models[owner] = _db_adapter_models(owner, trusted, sql)
        claims[call] = (models[owner], parents, forward)


def _db_adapter_schema(tree):
    constants = _db_adapter_constants(tree)
    if constants:
        return list(constants.values())
    return sorted(
        [
            (n.args[0].value, n.lineno)
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and getattr(n.func, "attr", None) == "execute"
            and n.args
            and isinstance(n.args[0], ast.Constant)
            and isinstance(n.args[0].value, str)
            and n.args[0]
            .value.strip()
            .upper()
            .startswith(("CREATE TABLE ", "CREATE INDEX "))
        ],
        key=lambda pair: pair[1],
    )


def _db_adapter_models(owner, trusted, sql):
    groups = _db_adapter_owners()[owner]
    # The control migration extends the assurance store. Orders and connector
    # metadata have separate schemas even when they share a driver.
    providers = groups[-1:] if owner == "orders" else groups
    dialects = (
        ("sqlite", "postgres") if owner in {"connector", "orders"} else ("postgres",)
    )
    sources = [(trusted[m][0], trusted[m][1]._db_source_sha256) for m in groups]
    result = dict(owner=owner, sources=sources, schemas={}, constants={}, errors=[])
    for dialect in dialects:
        tables = result["schemas"][dialect] = {}
        for module in providers:
            path, tree = trusted[module]
            result["constants"].update(_db_adapter_constants(tree))
            for text, line in _db_adapter_schema(tree):
                location = path, tree._db_source_sha256, line
                _db_adapter_ddl(text, location, tables, dialect, result["errors"], sql)
        sql[0]._db_validate_references(tables, [], result["errors"])
        if not tables:
            result["errors"].append("adapter_schema_unbound:" + owner)
    return result


def _db_adapter_policy(stmt, tables):
    """Recognize only table RLS and tenant-key equality policies."""
    text = " ".join(stmt.sql(dialect="postgres").split())
    match = re.fullmatch(r"ALTER TABLE (\w+) (?:ENABLE|FORCE) ROW LEVEL SECURITY", text)
    if not match:
        match = re.fullmatch(r"DROP POLICY IF EXISTS \w+ ON (\w+)", text)
    if match:
        return match[1] in tables
    match = re.fullmatch(
        r"CREATE POLICY \w+ ON (\w+) USING (\((\w+) = current_setting\('factory\.tenant_id', true\)\)) WITH CHECK \2",
        text,
    )
    return bool(
        match
        and any(
            c["name"] == match[3] for c in tables.get(match[1], {}).get("columns", ())
        )
    )


def _db_adapter_alter(statement, tables, exp):
    actions = statement.args.get("actions") or ()
    table = tables.get(statement.this.name)
    if not table or len(actions) != 1 or not actions[0].args.get("exists"):
        return False
    action = actions[0]
    if isinstance(action, exp.ColumnDef) and not action.constraints:
        return any(
            c["name"] == action.name
            and c["type"] == action.args["kind"].sql(dialect="postgres")
            for c in table["columns"]
        )
    if isinstance(action, exp.Drop) and action.args.get("kind") == "CONSTRAINT":
        names = [n.name for n in action.args["tables"]]
        if (
            names == [statement.this.name + "_tenant_id_key"]
            and ["tenant_id"] in table["unique"]
        ):
            table["unique"].remove(["tenant_id"])
            return True
    return False


def _db_adapter_ddl(text, location, tables, dialect, gaps, sql):
    engine, glot, exp = sql
    path, digest, line = location
    try:
        statements = engine._db_parse_sql(glot, text, dialect)
    except (glot.errors.ParseError, glot.errors.TokenError):
        gaps.append("python_sql_parse_error:" + path)
        return
    for index, stmt in enumerate(statements, 1):
        if dialect == "postgres":
            if isinstance(stmt, exp.Command) and _db_adapter_policy(stmt, tables):
                continue
            if isinstance(stmt, exp.Alter) and _db_adapter_alter(stmt, tables, exp):
                continue
        engine._db_read_statement(
            stmt, exp, path, digest, index, dialect, tables, [], [], gaps, line=line
        )


def _db_adapter_fstring(expr, parents):
    node = expr
    while node in parents and not isinstance(node, (ast.For, ast.FunctionDef)):
        node = parents[node]
    match node, expr.values:
        case ast.For(ast.Name(name), ast.Tuple(items), [_, *_], []), [
            ast.Constant(str() as before),
            ast.FormattedValue(ast.Name(key), -1, None),
            ast.Constant(str() as after),
        ] if name == key and 1 <= len(items) <= 128:
            if any(
                isinstance(n, ast.Name)
                and n.id == name
                and not isinstance(n.ctx, ast.Load)
                for n in ast.walk(node)
                if n is not node.target
            ):
                return ()
            if all(
                isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and n.value.isidentifier()
                for n in items
            ):
                return tuple(before + n.value + after for n in items)
    return ()


def _db_adapter_texts(expr, model, parents):
    match expr:
        case ast.Constant(str() as text):
            return (text,)
        case ast.Name(name) if name in model["constants"]:
            return (model["constants"][name][0],)
        case ast.IfExp(_, ast.Constant(str() as yes), ast.Constant(str() as no)):
            return yes, no
        case ast.Subscript(ast.Dict(keys, values), ast.Name()) if (
            1 <= len(values) <= 128
        ):
            if all(
                isinstance(v, ast.Constant) and isinstance(v.value, str)
                for v in keys + values
            ):
                return tuple(v.value for v in values)
        case ast.JoinedStr():
            return _db_adapter_fstring(expr, parents)
    return ()


def _db_adapter_cte(stmt, exp):
    """A scalar CTE feeds lateral aggregate projections."""
    ctes = list(stmt.find_all(exp.CTE))
    joins = stmt.args.get("joins", ())
    if len(ctes) != 1 or not joins or not isinstance(stmt, exp.Select):
        return None
    seed = ctes[0].this
    if len(seed.expressions) != 1 or seed.find(exp.Table) or seed.find(exp.Column):
        return None
    exported = {seed.expressions[0].alias}
    if not stmt.args.get("from_") or stmt.args["from_"].this.name != ctes[0].alias:
        return None
    columns, tables = [], set()
    for join in joins:
        if not isinstance(join.this, exp.Lateral) or join.kind != "CROSS":
            return None
        if not isinstance(join.this.this, exp.Subquery):
            return None
        inner = join.this.this.this
        sources = list(inner.find_all(exp.Table))
        if (
            len(sources) != 1
            or not isinstance(inner, exp.Select)
            or inner.find(exp.Subquery)
        ):
            return None
        if any(c.table for c in inner.find_all(exp.Column)):
            return None
        tables.add(sources[0].sql(dialect="postgres"))
        columns.extend(
            dict(table=sources[0].name, name=c.name)
            for c in inner.find_all(exp.Column)
            if c.name not in exported
        )
        exported.update(c.alias for c in inner.expressions)
    if "" in exported or any(
        not isinstance(c, exp.Column) or c.name not in exported
        for c in stmt.expressions
    ):
        return None
    return dict(
        operation="select",
        columns=columns,
        tables=sorted(tables),
    )


def _db_adapter_series(stmt, exp, engine, path, gaps):
    select = stmt.expression
    if not isinstance(select, exp.Select) or not isinstance(stmt.this, exp.Schema):
        return None
    sources = list(select.find_all(exp.Table))
    if len(sources) != 1 or not isinstance(
        sources[0].this, exp.ExplodingGenerateSeries
    ):
        return None
    if any(c.table or c.name != sources[0].alias for c in select.find_all(exp.Column)):
        return None
    columns = engine._db_insert_targets(stmt.this, exp, "postgres", path, gaps)
    if not columns or len(columns) != len(select.expressions):
        return None
    return dict(operation="insert", tables=[columns[0]["table"]], columns=columns)


def _db_adapter_control(text, owner, tables):
    text = " ".join(text.split())
    if owner in {"connector", "orders"} and text == "BEGIN IMMEDIATE":
        return "transaction", []
    if owner == "billing" and text == "SET search_path TO pg_temp":
        return "search_path", []
    if owner == "billing" and text == "TRUNCATE pg_temp.cf_billing_v1":
        return "truncate", ["pg_temp.cf_billing_v1"]
    if owner != "hosted":
        return None
    if text == "SET TRANSACTION ISOLATION LEVEL READ COMMITTED":
        return "transaction", []
    if text == "SET LOCAL ROLE factory_rls_test":
        return "role", []
    if text == (
        "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='factory_rls_test') "
        "THEN CREATE ROLE factory_rls_test NOLOGIN; END IF; END $$"
    ):
        return "create_role", []
    grant = re.fullmatch(r"GRANT SELECT ON (\w+) TO factory_rls_test", text)
    if grant and grant[1] in tables:
        return "grant", [grant[1]]
    return None


def _db_adapter_query(stmt, source, sql, tables, gaps):
    engine, _, exp = sql
    path, dialect = source["path"], source["dialect"]
    row = None
    if isinstance(stmt, exp.Insert):
        row = _db_adapter_series(stmt, exp, engine.database_context_audit, path, gaps)
    if isinstance(stmt, exp.Select) and stmt.find(exp.CTE):
        row = _db_adapter_cte(stmt, exp)
    if row:
        return row
    if isinstance(stmt, (exp.Select, exp.Insert, exp.Delete, exp.Update)):
        rows = []
        engine._db_query(stmt, exp, dialect, source, rows, gaps)
        return rows[0]
    if isinstance(stmt, exp.Create):
        return _db_adapter_create(stmt, source, sql, tables, gaps)
    gaps.append("python_executed_non_query_unsupported:" + path)
    return None


def _db_adapter_json_index(stmt, exp, tables):
    """A JSON path index reads a known JSONB column through literal keys."""
    index = stmt.this
    target = index.args["table"].sql(dialect="postgres")
    params = index.args["params"]
    match params.args.get("columns"):
        case [
            exp.Ordered(
                this=exp.Paren(
                    this=exp.JSONExtractScalar(
                        this=exp.JSONExtract(this=exp.Column() as col)
                    )
                )
            )
        ]:
            if params.args.get("where") or col.table or not index.name:
                return None
            if any(
                not isinstance(n, (exp.JSONPathRoot, exp.JSONPathKey))
                for p in index.find_all(exp.JSONPath)
                for n in p.expressions
            ):
                return None
            if any(
                c["name"] == col.sql() and c["type"] == "JSONB"
                for c in tables.get(target, {}).get("columns", [])
            ):
                return dict(
                    operation="create_index",
                    tables=[target],
                    columns=[dict(table=target, name=col.name)],
                )


def _db_adapter_create(stmt, source, sql, tables, gaps):
    engine, _, exp = sql
    path = source["path"]
    if source["dialect"] == "postgres" and isinstance(stmt.this, exp.Index):
        if row := _db_adapter_json_index(stmt, exp, tables):
            return row
    declared = {} if stmt.kind == "TABLE" else deepcopy(tables)
    ops = []
    engine._db_read_statement(
        stmt,
        exp,
        path,
        source["sha256"],
        1,
        source["dialect"],
        declared,
        ops,
        [],
        gaps,
        line=source["line"],
    )
    if len(ops) != 1 or ops[0].get("table") not in tables:
        gaps.append("adapter_ddl_unbound:" + path)
        return None
    name = ops[0]["table"]

    def signature(table):
        fields = [(c["name"], c["type"], c["nullable"]) for c in table["columns"]]
        return (
            fields,
            table["unique"],
            table.get("primary_key"),
            table.get("foreign_keys"),
        )

    if signature(declared[name]) != signature(tables[name]):
        gaps.append("adapter_ddl_conflict:" + path)
    return dict(operation=ops[0]["op"], tables=[name], columns=[])


def _db_adapter_row(text, source, sql, model, gaps, params):
    engine, glot, exp = sql
    dialect, path = source["dialect"], source["path"]
    tables = model["schemas"][dialect]
    marker = "?" if model["owner"] in {"connector", "orders"} else "%s"
    residual = text.replace(marker, "")
    if (
        "%" in residual
        or "?" in residual
        or (params is not None and text.count(marker) != params)
    ):
        gaps.append("adapter_parameters_unbound:" + path)
        return None
    if text in {item[0] for item in model["constants"].values()}:
        return dict(operation="declare_schema", tables=sorted(tables), columns=[])
    if control := _db_adapter_control(text, model["owner"], tables):
        return dict(operation=control[0], tables=control[1], columns=[])
    if dialect == "postgres" and model["owner"] in {"connector", "orders"}:
        text = text.replace("?", "%s")
    if dialect == "postgres" and text.startswith("CREATE TEMP TABLE "):
        text = text.removesuffix(" ON COMMIT DROP")
    try:
        batch = engine._db_parse_sql(glot, text, dialect)
    except (glot.errors.ParseError, glot.errors.TokenError):
        gaps.append("python_sql_parse_error:" + path)
        return None
    if len(batch) != 1 or batch[0] is None:
        gaps.append("adapter_statement_count_invalid:" + path)
        return None
    if len(list(batch[0].find_all(exp.Placeholder))) != text.count(
        "%s" if dialect == "postgres" else "?"
    ):
        gaps.append("adapter_parameters_unbound:" + path)
    return _db_adapter_query(batch[0], source, sql, tables, gaps)


def _db_adapter_record(row, model, source, queries):
    tables = model["schemas"][source["dialect"]]
    scoped = {}
    for name in row["tables"]:
        target = name
        if model["owner"] == "billing" and name.startswith("pg_temp."):
            target = name.removeprefix("pg_temp.")
        if target in tables:
            scoped[name] = {
                "columns": [{"name": c["name"]} for c in tables[target]["columns"]]
            }
    row.update(source=source, scoped_tables=scoped, private_schema_only=True)
    queries.append(row)


def _db_adapter_dialects(model, call, parents):
    if len(model["schemas"]) == 1:
        return tuple(model["schemas"])
    node = call
    while node in parents:
        parent = parents[node]
        match parent:
            case ast.If(ast.Attribute(ast.Name(name), "postgres")) if (
                name == call.func.value.args[0].id
            ):
                return ("postgres",) if node in parent.body else ("sqlite",)
            case ast.FunctionDef():
                break
        node = parent
    return tuple(model["schemas"])


def _db_adapter_project(claim, call, sql, location, queries, gaps):
    model, parents, forward = claim
    path, digest = location
    source = dict(
        path=path,
        sha256=digest,
        line=call.lineno,
        statement=1,
        kind="checked_execute",
        owner=model["owner"],
        bindings=model["sources"],
    )
    gaps.extend(model["errors"])
    if forward:
        source["dialects"] = (
            ["postgres"]
            if getattr(call.func.value, "attr", "") == "_connection"
            else sorted(model["schemas"])
        )
        queries.append(
            dict(operation="checked_dispatch", source=source, tables=[], columns=[])
        )
        return
    if not 1 <= len(call.args) <= 2 or call.keywords:
        gaps.append("adapter_parameters_unbound:" + path)
        return
    values = _db_adapter_texts(call.args[0], model, parents)
    if not values:
        gaps.append("python_dynamic_or_unwrapped_sql:" + path)
        return
    params = 0 if len(call.args) == 1 else None
    if len(call.args) == 2:
        match call.args[1]:
            case ast.Tuple(items) if not any(isinstance(n, ast.Starred) for n in items):
                params = len(items)
            case ast.Name() | ast.BinOp(op=ast.Add()) if model[
                "owner"
            ] == "hosted" and path in dict(model["sources"]):
                # Only the reviewed hosted tuple builders can defer arity and
                # value-type checks to _checked_bindings before native dispatch.
                source["parameters"] = "checked_tuple"
            case _:
                gaps.append("adapter_parameters_unbound:" + path)
                return
    for dialect in _db_adapter_dialects(model, call, parents):
        for index, text in enumerate(values, 1):
            loc = dict(
                source,
                dialect=dialect,
                statement=index,
                sql_sha256=hashlib.sha256(text.encode()).hexdigest(),
            )
            if row := _db_adapter_row(text, loc, sql, model, gaps, params):
                _db_adapter_record(row, model, loc, queries)
