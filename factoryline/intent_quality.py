"""Deterministic quality checks for natural-language intent boundaries.

Intent summaries, implementation contracts and SQL provenance are
checked independently of artifact signatures. A human still owns approval.
"""

from __future__ import annotations

import ast
from contextvars import ContextVar
from bisect import bisect_left
import configparser
from collections import Counter
from fnmatch import fnmatchcase
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
from typing import Any, Callable
import hashlib
import re
import json
import logging
import threading
import sys

# Keep the original text-validation API available to existing callers.
from .prd_grill import (
    IntentFinding as IntentFinding,
    IntentQualityError as IntentQualityError,
    assess as assess,
    findings_as_dict as findings_as_dict,
    normalize as normalize,
    require_clear as require_clear,
)
from . import (
    database_context_audit,
    service_boundaries,
    import_context,
    runtime_audit_migration,
    test_callback_closure,
)
from . import fast_ast_nodes, tree_index
from .database_context_audit import (
    migration,
    _DB_PROJECTION,
    _db_register_clean_tree,
    _db_discard_clean_tree,
    _db_tree_meta,
    _db_module_nodes,
    _db_alter,
    _db_alter_action,
    _db_apply_column_constraint,
    _db_check_column_duplicates,
    _db_column_check_fact,
    _db_column_fact,
    _db_constraint_fact,
    _db_create_table,
    _db_declaration_facts,
    _db_drop_statement,
    _db_empty_table,
    _db_ident,
    _db_index_fact,
    _db_index_name,
    _db_merge_declarations,
    _db_merge_python_column,
    _db_python_annotated,
    _db_python_base_names,
    _db_python_column,
    _db_python_core,
    _db_python_duplicate_table,
    _db_python_fk,
    _db_python_is_mapped_annotation,
    _db_python_literal,
    _db_python_metadata_names,
    _db_python_type,
    _db_query,
    _db_query_wildcards,
    _db_read_statement,
    _db_reference_fact,
    _db_remove_column,
    _db_rename_column,
    _db_rename_table,
    _db_sqlite_type_tokens,
    _db_table_constraint_references,
    _db_table_name,
    _db_valid_create_items,
    _db_validate_autoincrement,
    _db_validate_foreign_keys,
    _db_validate_index_columns,
    _db_validate_queries,
    _db_validate_references,
)
from .import_context import (
    _db_context_traversal_refactor_helpers,
    _db_python_export_identity_functions,
    _db_python_http_stdlib_digest,
    _db_python_execute_native,
    _db_python_executed_statement,
    _db_python_scoped_create,
    _db_python_scoped_query,
    _db_python_import_module,
    _db_python_module_name,
    _db_python_isolated_control_flow_calls_native,
    _db_python_query_native,
    _db_python_scope_native,
    _db_python_scope_calls_native,
    _db_python_with_scope_native,
    _db_python_contains_text,
    _db_python_is_text_call,
    _db_python_sql_literal,
    _DBPythonWriteCollector,
    _db_assignment_targets,
    _db_import_bindings,
    _db_python_argument_names,
    _db_python_call,
    _db_python_connection_call,
    _db_python_contextmanagers,
    _db_python_control_flow_branches,
    _db_python_escaped_receivers,
    _db_python_forget_escaped_schema,
    _db_python_guarded_contextmanagers,
    _db_python_context_exports,
    _db_python_witnessed_field_contexts,
    _db_python_plain_path_fields,
    _db_python_self_or_field_mutated,
    _db_python_class_witnesses,
    _db_python_constructor_arg_safe,
    _db_python_argparse_proven,
    _db_python_argparse_option,
    _db_python_argparse_origin_safe,
    _db_python_argparse_locals_safe,
    _db_python_argparse_uses_safe,
    _db_python_safe_path_default,
    _db_python_constructor_called_methods,
    _db_python_call_contexts,
    _db_python_import_before_call,
    _db_python_transfer_call,
    _db_python_closed_select,
    _db_python_context_export_stable,
    _db_python_context_path_kind,
    _db_python_import_names,
    _db_python_invalidate_names,
    _db_python_invalidate_nested_bindings,
    _db_python_private_memory,
    _db_python_register_assignment,
    _db_python_resolve,
    _db_python_sqlite_connect,
    _db_python_sqlite_path_kind,
    _db_python_symbols,
    _db_python_initial_symbols,
    _db_python_direct_module_effect,
    _db_python_reflective_module_effect,
    _db_python_target_names,
    _db_python_with_bindings,
    _db_python_write_names,
    capture_project_imports as _capture_project_imports,
    project_import_views as _project_import_views,
    import_configuration as import_configuration,
    new_import_views as new_import_views,
    import_context_metadata as import_context_metadata,
    native_import_profile as native_import_profile,
)
from .import_context import _db_python_local_refactor_identity_functions
from .security_configuration import _canonical
from .security_configuration import _relative_binding
from .semantic_credential_sensor import PROCESS_RUN_TARGET
from .semantic_credential_sensor import literal_exec_rejected as analyze
from .semantic_credential_sensor import literal_exec_rejected as exec_sensor
from types import SimpleNamespace
import inspect
import sqlite3


try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from .implementation_audit import (  # noqa: F401
    _bind_resolved_contracts,
    _bind_file_contracts,
    _bind_imported_base,
    _borrowed_method,
    _concrete_contract_method,
    _contract_body_nodes,
    _declared_stub_method,
    _function_rebinds_module_getattr,
    _group_decorator,
    _literal_method,
    _local_override,
    _method_contract,
    _null_io_contract,
    _placeholder_statement,
    _recognized_group,
    _scope_binds_name,
    _scope_statement_binds_name,
    _shadowed_error,
    _stable_api_origin,
    _stable_base_contract,
    _stable_import_index,
    _stable_import_contract,
    _track_import_binding,
    _stable_scope,
    _typing_io_base,
    _unsafe_project_bases,
    _walk_scope_nodes,
    click_group_container,
    intentional_implementation_contract,
)

from .semantic_credential_sensor import (
    _credential_get_source_key as _credential_get_source_key,
    _credential_request_collection as _credential_request_collection,
    _new_security_request_alias_memo as _new_security_request_alias_memo,
    _security_request_alias_module_bindings as _security_request_alias_module_bindings,
    _security_scope_request_aliases as _security_scope_request_aliases,
    _security_scope_request_aliases_uncached as _security_scope_request_aliases_uncached,
    _security_store_request_alias_bindings as _security_store_request_alias_bindings,
    _track_credential_request_collection as _track_credential_request_collection,
    credential_password_request_value as credential_password_request_value,
    django_request_parameter as django_request_parameter,
    flask_request_collection as flask_request_collection,
    flask_upload_expression as flask_upload_expression,
    password_comparison_finding as password_comparison_finding,
)


_HTTP_LOG_MIN_POSITIONAL = {"log_message": 2, "log_error": 2, "log_request": 1}


class _BoundSourceBytes:
    def __init__(self, root, data, bindings):
        self.root, self.data = root, data
        self.expected = {row["path"]: row["sha256"] for row in bindings}

    def get(self, path):
        """Read source bytes only when they match the original scan identity."""
        from .review_audits import _security_source_bytes, ReviewAuditError, MAX_BYTES
        from .runtime_audit_common import RuntimeAuditError, local_file

        relative = path.relative_to(self.root).as_posix()
        expected = self.expected.get(relative)
        if expected is None:
            raise RuntimeAuditError(
                "SOURCE_IDENTITY_MISSING", "Snapshot has no original source identity"
            )
        data = self.data.get(path)
        if data is None:
            if (
                path.is_symlink()
                or local_file(self.root, relative).stat().st_size > MAX_BYTES
            ):
                raise RuntimeAuditError(
                    "SOURCE_BOUNDARY_INVALID", "Snapshot exceeds source boundary"
                )
            data = _security_source_bytes(self.root, relative)
        if len(data) > MAX_BYTES or sha256(data).hexdigest() != expected:
            raise ReviewAuditError(
                "Source changed before snapshot parsing: " + relative
            )
        return data


def bound_snapshots(root, files, data, bindings):
    """Parse only byte snapshots bound to the original source manifest."""
    from .review_audits import _oracle_snapshots

    return _oracle_snapshots(root, files, _BoundSourceBytes(root, data, bindings))


def _http_logging_hook(node, parents, module):
    name = node.name
    if name not in _HTTP_LOG_MIN_POSITIONAL or node.decorator_list:
        return False
    owner = parents.get(node)
    if not isinstance(owner, ast.ClassDef) or _borrowed_method(owner, name) is not node:
        return False
    args = node.args
    positional = len(args.posonlyargs) + len(args.args)
    required = positional - len(args.defaults)
    if required > _HTTP_LOG_MIN_POSITIONAL[name] or None in args.kw_defaults:
        return False
    if args.vararg is None and (name != "log_request" or positional < 3):
        return False
    doc = ast.get_docstring(node)
    body = node.body if doc is None else node.body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Pass):
        return False
    if re.search(r"todo|tbd|not\s+(?:yet\s+)?implemented|fixme", doc or "", re.I):
        return False
    return _stdlib_http_base(owner, parents, module)


def _stdlib_http_base(owner, parents, module):
    from .review_integrity import _implementation_imports, _implementation_scope_chain

    if owner.decorator_list or owner.keywords or len(owner.bases) != 1:
        return False
    root, dot, suffix = ast.unparse(owner.bases[0]).partition(".")
    imported = _implementation_imports(module.body).get(root, "")
    if f"{imported}{dot}{suffix}" != "http.server.BaseHTTPRequestHandler":
        return False
    scopes = _implementation_scope_chain(owner, parents)
    bindings = sum(_scope_statement_binds_name(stmt, root) for stmt in module.body)
    imports = (stmt for stmt in ast.walk(module) if isinstance(stmt, ast.ImportFrom))
    return (
        bindings == 1
        and not any(_scope_binds_name(scope, root) for scope in scopes)
        and not any(stmt.names[0].name == "*" for stmt in imports)
        and _stable_import_contract(module, root, owner.lineno)
        and _stable_api_origin(owner, parents, {root: imported}, {imported})
    )


# Static source contracts supplement the natural-language boundary checks.


def implementation_findings(relative, tree, data, context):
    """Apply project contracts only to empty-body findings, never other rules."""
    from .review_integrity import implementation_completeness_findings

    lines = (context or {}).get("implementation_contract_lines", ())
    return [
        f
        for f in implementation_completeness_findings(relative, tree, data)
        if f["code"] != "QUALITY_EMPTY_IMPLEMENTATION" or f["line"] not in lines
    ]


_SECURITY_REQUEST_ALIAS_MEMO = ContextVar("security_request_alias_memo", default=None)
_SECURITY_REQUEST_ALIAS_MAX_ENTRIES = 512
_SECURITY_REQUEST_ALIAS_MAX_PAIRS = 8192
_SECURITY_REQUEST_ALIAS_MAX_BYTES = 524288


_SQL_CONNECTORS = {
    "mysql.connector.connect": "mysql.connector",
    "psycopg.connect": "psycopg",
    "psycopg2.connect": "psycopg2",
    "sqlite3.connect": "sqlite3",
}


def sql_connection_driver(node, aliases, connections, scope_aliases, resolve_call):
    """Return a narrowly proven SQL connection driver for a call or name."""
    if isinstance(node, ast.Call):
        return _SQL_CONNECTORS.get(resolve_call(node, aliases))
    if not isinstance(node, ast.Name):
        return None
    for binding in connections:
        if (
            isinstance(binding, tuple)
            and len(binding) == 3
            and binding[0] == "sql-connection"
            and binding[2] == node.id
        ):
            return binding[1]
    if scope_aliases.get(node.id) == "django.db.connection":
        return "django"
    return None


def scoped_sql_connection_driver(
    node, aliases, connections, scope_aliases_for, resolve_call
):
    """Resolve a SQL connection after applying lexical import aliases."""
    scope = getattr(node, "_security_lexical_scope", None)
    statement = getattr(node, "_security_flow_statement", None)
    if _sqlalchemy_connect(node, scope, statement, aliases, resolve_call):
        return "sqlalchemy"
    return sql_connection_driver(
        node,
        aliases,
        connections,
        scope_aliases_for(scope, aliases, statement)
        if isinstance(node, ast.Name)
        else {},
        resolve_call,
    )


def sql_cursor_driver(node, aliases, connections, scope_aliases, resolve_call):
    """Return the proven driver for a cursor expression or tracked cursor name."""
    if isinstance(node, ast.Name):
        for binding in connections:
            if (
                isinstance(binding, tuple)
                and len(binding) == 3
                and binding[0] == "sql-cursor"
                and binding[2] == node.id
            ):
                return binding[1]
        return None
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr != "cursor":
        return None
    return sql_connection_driver(
        node.func.value, aliases, connections, scope_aliases, resolve_call
    )


def scoped_sql_driver(
    node,
    aliases,
    connections,
    cursors,
    helpers,
    scope_aliases_for,
    resolve_call,
    helper_call,
    call_leaf,
):
    """Resolve driver provenance for a SQL connection or cursor expression."""
    scope = getattr(node, "_security_lexical_scope", None)
    statement = getattr(node, "_security_flow_statement", None)
    scoped_aliases = {}
    match node:
        case ast.Call(func=ast.Attribute(value=ast.Name(), attr="cursor")):
            scoped_aliases = scope_aliases_for(scope, aliases, statement)
    driver = sql_cursor_driver(node, aliases, cursors, scoped_aliases, resolve_call)
    driver = driver or helper_call(node, "cursor", aliases, helpers)
    if (
        not driver
        and isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and call_leaf(node) == "cursor"
    ):
        receiver = node.func.value
        return sql_connection_driver(
            receiver, aliases, connections, scoped_aliases, resolve_call
        ) or helper_call(receiver, "connection", aliases, helpers)
    return driver


def sql_return_kind(
    statement,
    aliases,
    helpers,
    connections,
    cursors,
    connection_driver,
    cursor_driver,
    helper_call,
):
    """Classify returned SQL connections and cursors using proven provenance."""
    if not isinstance(statement, ast.Return):
        return ""
    value = statement.value
    driver = connection_driver(value, aliases, connections) or helper_call(
        value, "connection", aliases, helpers
    )
    if driver:
        return "connection", driver
    driver = cursor_driver(value, aliases, connections, cursors, helpers)
    return ("cursor", driver) if driver else ""


def clear_sql_provenance(connection_names, cursor_names, bound_names):
    """Remove driver tags when ordinary flow rebinds a connection or cursor."""
    for names, tag in (
        (connection_names, "sql-connection"),
        (cursor_names, "sql-cursor"),
    ):
        names.difference_update(bound_names)
        names.difference_update(
            binding
            for binding in tuple(names)
            if isinstance(binding, tuple)
            and len(binding) == 3
            and binding[0] == tag
            and binding[2] in bound_names
        )


def bind_sql_provenance(
    connection_names, cursor_names, name, connection_driver, cursor_driver
):
    """Bind only the SQL object kinds proven by the current assignment."""
    if connection_driver:
        connection_names.update({name, ("sql-connection", connection_driver, name)})
    if cursor_driver:
        cursor_names.update({name, ("sql-cursor", cursor_driver, name)})


def track_sql_assignment(
    statement,
    aliases,
    helpers,
    connections,
    cursors,
    connection_driver,
    cursor_driver,
    helper_call,
):
    """Track a straight-line SQL connection/cursor assignment with rebinds."""
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return
    value = getattr(statement, "value", None)
    driver = connection_driver(value) or helper_call(
        value, "connection", aliases, helpers
    )
    cursor = cursor_driver(value)
    for name in _sql_assignment_names(statement):
        clear_sql_provenance(connections, cursors, {name})
        bind_sql_provenance(connections, cursors, name, driver, cursor)


def _literal_assignment_diagnostics(relative, node, aliases, diagnostics):
    """Keep ordinary literal findings unless a closed test canary is proven."""
    if not any(
        item.get("code") == "SECURITY_HARDCODED_SECRET"
        and item.get("facts", {}).get("name") == "secret"
        for item in diagnostics
    ):
        return diagnostics
    if not _is_closed_command_canary(relative, node, aliases):
        return diagnostics
    return [
        finding
        for finding in diagnostics
        if not (
            finding.get("code") == "SECURITY_HARDCODED_SECRET"
            and finding.get("facts", {}).get("name") == "secret"
        )
    ]


def _is_closed_command_canary(relative, node, aliases):
    """Accept only a source-resolved local consumer with linked output proof."""
    context = _canary_context(relative, node, aliases)
    if context is None:
        return False
    scope, secret_loads = context
    absence = _canary_absence_assertion(scope, secret_loads)
    if absence is None:
        return False
    output_name, assertion_line = absence
    read = _canary_output_read_call(scope, output_name)
    if read is None:
        return False
    run = _canary_single_secret_run(scope, node, secret_loads, aliases)
    if run is None:
        return False
    return _canary_run_output_is_closed(
        relative, scope, run, secret_loads, read, assertion_line, aliases
    )


def _canary_single_secret_run(scope, node, secret_loads, aliases):
    """Find one later JSON writer process carrying the exact marker binding."""
    runs = [
        call
        for call in _canary_nodes(scope, ast.Call)
        if _canary_call_name(call, aliases) == PROCESS_RUN_TARGET
        and _canary_run_payload_contract(call, secret_loads, aliases) is not None
    ]
    return runs[0] if len(runs) == 1 and runs[0].lineno > node.lineno else None


def _canary_run_output_is_closed(
    relative, scope, run, secret_loads, read, assertion_line, aliases
):
    """Prove the child process writer and assertion read share a local root."""
    source_context = _canary_source_context(scope)
    if source_context is None:
        return False
    contract = _canary_run_payload_contract(run, secret_loads, aliases)
    if contract is None:
        return False
    root = _canary_run_project_root(run, scope, aliases)
    if root is None:
        return False
    workspace, sources = source_context
    consumer = _canary_local_python_consumer(
        run, scope, relative, aliases, workspace, sources, root[1], contract
    )
    if consumer is None:
        return False
    tree, consumer_aliases = consumer
    writer = _canary_digest_only_output(tree, consumer_aliases, root[1], contract)
    reader = _canary_readback_prefix(scope, read)
    return _canary_linked_prefixes(
        writer, reader, root, scope, run, read, assertion_line
    )


def _canary_linked_prefixes(writer, reader, root, scope, run, read, assertion_line):
    """Join exact reader/writer roots and preserve execution order."""
    return bool(
        writer is not None
        and reader is not None
        and reader == writer
        and writer[0] == root[0]
        and _canary_tmp_path_is_closed(scope, run, read)
        and read.lineno > run.lineno
        and assertion_line > read.lineno
    )


def _canary_context(relative, node, aliases):
    """Return the test scope and closed literal's two uses, or no context."""
    if not _canary_assignment(relative, node):
        return None
    scope = _canary_test_scope(node, aliases)
    if scope is None:
        return None
    if not _canary_index(scope).get("complete"):
        return None
    names = _canary_nodes(scope, ast.Name)
    secret_names = [item for item in names if item.id == "secret"]
    if (
        len(secret_names) != 3
        or sum(isinstance(item.ctx, ast.Store) for item in secret_names) != 1
    ):
        return None
    secret_loads = [item for item in secret_names if isinstance(item.ctx, ast.Load)]
    if len(secret_loads) != 2:
        return None
    return scope, secret_loads


def _canary_test_scope(node, aliases):
    """Return only a direct test-function scope with no outer secret binding."""
    scope = getattr(node, "_security_lexical_scope", None)
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if not _canary_is_direct_test(scope, node):
        return None
    if not _canary_has_tmp_path_fixture(scope) or not _canary_has_no_secret_parameter(
        scope
    ):
        return None
    if not _canary_scope_has_no_rebindings(scope, aliases):
        return None
    return scope


def _canary_is_direct_test(scope, node):
    """Require the literal assignment directly in one test-function body."""
    return scope.name.startswith("test_") and node in scope.body


def _canary_scope_parameters(scope):
    """Return all positional, keyword-only, and variadic parameters."""
    return (
        *scope.args.posonlyargs,
        *scope.args.args,
        *scope.args.kwonlyargs,
        scope.args.vararg,
        scope.args.kwarg,
    )


def _canary_has_tmp_path_fixture(scope):
    """Require pytest's temporary-directory fixture by parameter name."""
    return any(
        argument is not None and argument.arg == "tmp_path"
        for argument in _canary_scope_parameters(scope)
    )


def _canary_has_no_secret_parameter(scope):
    """Reject parameter shadowing of the generic literal name."""
    return not any(
        argument is not None and argument.arg == "secret"
        for argument in _canary_scope_parameters(scope)
    )


def _canary_scope_has_no_rebindings(scope, aliases):
    """Reject global, nonlocal, or dynamic module mutation in the test source."""
    index = _canary_index(scope)
    if any(
        "secret" in item.names
        for kind in (ast.Global, ast.Nonlocal)
        for item in _canary_nodes(scope, kind)
    ):
        return False
    return (
        index.get("complete", False)
        and not index["attribute_writes"]
        and not index["subscript_writes"]
        and not any(
            isinstance(item.ctx, (ast.Store, ast.Del))
            for item in _canary_nodes(scope, ast.Name)
            if item.id == "tmp_path"
        )
        and not any(
            _canary_call_name(item, aliases).rsplit(".", 1)[-1]
            in {"setattr", "delattr", "__setattr__", "__delattr__"}
            or (
                isinstance(item.func, ast.Attribute)
                and item.func.attr
                in {"setattr", "delattr", "__setattr__", "__delattr__"}
            )
            for item in _canary_nodes(scope, ast.Call)
        )
    )


def _canary_assignment(relative, node):
    """Restrict filtering to generic string literals in test sources."""
    if not isinstance(node, ast.Assign) or len(node.targets) != 1:
        return False
    target, value = node.targets[0], node.value
    if not (
        isinstance(target, ast.Name)
        and target.id == "secret"
        and isinstance(value, ast.Constant)
        and isinstance(value.value, str)
    ):
        return False
    path = Path(relative)
    return (
        "tests" in path.parts or path.name.startswith("test_")
    ) and not _looks_like_known_credential(value.value)


def _canary_output_read_call(scope, output_name):
    """Return the sole direct read whose bound value is asserted."""
    reads = [
        call
        for call in _canary_nodes(scope, ast.Call)
        if isinstance(call.func, ast.Attribute) and call.func.attr == "read_text"
    ]
    if len(reads) != 1:
        return None
    read = reads[0]
    if not _canary_read_assigned_to(scope, read, output_name):
        return None
    if not _canary_output_name_is_closed(scope, output_name):
        return None
    return read


def _canary_read_assigned_to(scope, read, output_name):
    """Require the sole file read to be a direct function-body assignment."""
    parent = _canary_parent(scope, read)
    return (
        isinstance(parent, ast.Assign)
        and parent.value is read
        and len(parent.targets) == 1
        and isinstance(parent.targets[0], ast.Name)
        and parent.targets[0].id == output_name
        and parent in scope.body
    )


def _canary_output_name_is_closed(scope, output_name):
    """Require a single output assignment and reject deletion or rebinding."""
    names = _canary_nodes(scope, ast.Name)
    output_names = [item for item in names if item.id == output_name]
    if (
        sum(isinstance(item.ctx, ast.Store) for item in output_names) != 1
        or any(isinstance(item.ctx, ast.Del) for item in output_names)
        or not any(isinstance(item.ctx, ast.Load) for item in output_names)
    ):
        return False
    return True


def _looks_like_known_credential(value):
    """Keep known token formats and credential-shaped strings reportable."""
    from .context_efficiency import _SECRET_BYTES

    encoded = value.encode("utf-8", "ignore")
    return bool(
        re.search(r"\bsk_(?:live|test|prod)_[A-Za-z0-9]{16,}\b", value)
        or re.search(
            r"(?i)\b(?:api[_ -]?key|access[_ -]?token|bearer|credential|"
            r"password|passwd|private[_ -]?key|secret[_ -]?key)\b",
            value,
        )
        or re.fullmatch(r"(?i)[a-z]{4,16}[0-9]{1,4}", value.strip())
        or any(pattern.search(encoded) for pattern in _SECRET_BYTES)
    )


def _canary_run_payload_contract(run, secret_loads, aliases):
    """Return top-level JSON fields and the field carrying the literal marker."""
    serialized = _canary_json_input(run, aliases)
    if serialized is None or not isinstance(serialized.args[0], ast.Dict):
        return None
    payload = serialized.args[0]
    fields = {}
    for key, value in zip(payload.keys, payload.values):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return None
        if key.value in fields:
            return None
        fields[key.value] = value
    marked = [
        key
        for key, value in fields.items()
        if any(item in secret_loads for item in _canary_nodes(value))
    ]
    if len(marked) != 1:
        return None
    return marked[0], frozenset(fields)


def _canary_json_input(run, aliases):
    """Return a single proven json.dumps input when shell expansion is absent."""
    input_value = _canary_run_input_value(run)
    if input_value is None:
        return None
    serialized = input_value
    if (
        not isinstance(serialized, ast.Call)
        or _canary_call_name(serialized, aliases) != "json.dumps"
    ):
        return None
    if len(serialized.args) != 1 or serialized.keywords:
        return None
    return serialized


def _canary_run_input_value(run):
    """Return a unique input keyword with explicit shell expansion disabled."""
    inputs = [keyword.value for keyword in run.keywords if keyword.arg == "input"]
    shell = [keyword.value for keyword in run.keywords if keyword.arg == "shell"]
    if len(inputs) != 1 or len(shell) > 1:
        return None
    if any(keyword.arg is None for keyword in run.keywords):
        return None
    if shell and not (isinstance(shell[0], ast.Constant) and shell[0].value is False):
        return None
    return inputs[0]


def _canary_absence_assertion(scope, secret_loads):
    """Find a direct assert that the marker is absent from one output name."""
    assertions = []
    for statement in scope.body:
        match = _canary_absence_assertion_line(statement, secret_loads)
        if match is not None:
            assertions.append(match)
    if len(assertions) != 1:
        return None
    return assertions[0][0], assertions[0][1]


def _canary_absence_assertion_line(statement, secret_loads):
    """Recognize one direct secret-not-in-output comparison statement."""
    if not isinstance(statement, ast.Assert) or not isinstance(
        statement.test, ast.Compare
    ):
        return None
    test = statement.test
    if not _canary_secret_not_in_output(test, secret_loads):
        return None
    return test.comparators[0].id, statement.lineno


def _canary_secret_not_in_output(test, secret_loads):
    """Check the exact two-name `secret not in output` predicate shape."""
    return (
        len(test.ops) == 1
        and isinstance(test.ops[0], ast.NotIn)
        and len(test.comparators) == 1
        and isinstance(test.left, ast.Name)
        and isinstance(test.left.ctx, ast.Load)
        and test.left in secret_loads
        and isinstance(test.comparators[0], ast.Name)
        and isinstance(test.comparators[0].ctx, ast.Load)
    )


def _canary_call_name(call, aliases):
    """Resolve imported call aliases through the shared config provenance."""
    index = _canary_index(call)
    if not index.get("complete"):
        return "<incomplete-index>"
    signature = tuple(sorted(aliases.items()))
    if index.get("call_alias_signature") != signature:
        index["call_alias_signature"] = signature
        index["resolved_call_names"] = {}
    resolved = index["resolved_call_names"]
    if id(call) not in resolved:
        resolved[id(call)] = _canary_resolve_call_name(call, aliases)
        index["call_resolution_count"] += 1
    return resolved[id(call)]


def _canary_resolve_call_name(call, aliases):
    """Resolve one uncached call after the source AST has passed its bound."""
    from .review_audits import _name

    resolved = _canonical(call, aliases)
    if resolved:
        return resolved
    raw = _name(call.func)
    head = raw.split(".", 1)[0]
    if head in aliases:
        from .review_integrity import _security_flow_bindings

        flow, _ = _security_flow_bindings(call, aliases)
        if head in getattr(call, "_security_shadowed_names", ()) or head not in flow:
            return "<unresolved-import>"
    if not isinstance(call.func, ast.Name):
        return ""
    if call.func.id in getattr(call, "_security_shadowed_names", ()):
        return "<unresolved-name>"
    return call.func.id


def _canary_source_context(scope):
    """Return the scan root and retained source blobs attached by the scanner."""
    module = getattr(scope, "_oracle_module", None)
    context = getattr(module, "_security_source_context", None)
    if not isinstance(context, tuple) or len(context) != 2:
        return None
    workspace, sources = context
    return (workspace, sources) if isinstance(sources, dict) else None


def _canary_local_python_consumer(
    run, scope, relative, aliases, workspace, sources, env_key, payload_contract
):
    """Parse only a statically located local Python consumer from scan bytes."""
    script_name = _canary_local_argv(run, scope, aliases)
    if script_name is None:
        return None
    candidate = _canary_script_path(scope, relative, aliases, workspace, script_name)
    if candidate is None or candidate not in sources or candidate.is_symlink():
        return None
    data = sources[candidate]
    if not isinstance(data, bytes) or len(data) > 1_000_000:
        return None
    return _canary_parse_consumer(candidate, data)


def _canary_parse_consumer(candidate, data):
    """Parse, bind and index one retained consumer source blob."""
    try:
        tree = ast.parse(data, filename=str(candidate))
    except (RecursionError, SyntaxError, UnicodeError, ValueError):
        return None
    index = _canary_index(tree)
    if not index.get("complete"):
        return None
    from .review_audits import _security_aliases
    from .review_integrity import bind_security_call_scopes

    try:
        bind_security_call_scopes(tree)
    except RecursionError:
        return None
    return tree, _security_aliases(index["nodes"])


def _canary_local_argv(run, scope, aliases):
    """Require one explicit interpreter, assigned script, and fixed event arg."""
    items = _canary_local_argv_items(run, aliases)
    if items is None:
        return None
    script_name = _canary_script_argument(items[1], aliases)
    if script_name is None or not _canary_script_binding(
        scope, script_name, run, items, aliases
    ):
        return None

    return script_name


def _canary_local_argv_items(run, aliases):
    """Accept only interpreter, local script path, and one fixed event arg."""
    if len(run.args) != 1 or not isinstance(run.args[0], ast.List):
        return None
    items = run.args[0].elts
    valid = len(items) == 3 and _canary_reference(items[0], aliases) == "sys.executable"
    return items if valid else None


def _canary_script_argument(script, aliases):
    """Return a named script value passed through ``str``."""
    if not isinstance(script, ast.Call) or _canary_call_name(script, aliases) != "str":
        return None
    if (
        len(script.args) != 1
        or script.keywords
        or not isinstance(script.args[0], ast.Name)
    ):
        return None
    return script.args[0].id


def _canary_script_binding(scope, script_name, run, items, aliases):
    """Require one earlier path assignment and safe run options."""
    assigned = [
        statement
        for statement in scope.body
        if isinstance(statement, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == script_name
            for target in statement.targets
        )
    ]
    env_key = _canary_run_environment(run, aliases, scope)
    return (
        len(assigned) == 1
        and assigned[0].lineno < run.lineno
        and isinstance(items[2], ast.Constant)
        and isinstance(items[2].value, str)
        and env_key is not None
        and _canary_run_options(run)
    )


def _canary_run_environment(run, aliases, scope):
    """Bind the child process project root directly to the fresh fixture path."""
    values = [item.value for item in run.keywords if item.arg == "env"]
    if len(values) != 1:
        return None
    environment = values[0]
    if isinstance(environment, ast.Name):
        environment = _canary_environment_binding(scope, environment.id, run.lineno)
    return _canary_environment_key(environment, aliases)


def _canary_environment_binding(scope, name, run_line):
    """Resolve one earlier environment dictionary assignment."""
    assignment = _canary_name_assignment(scope, name)
    if assignment is None or assignment.lineno >= run_line:
        return None
    return assignment.value


def _canary_environment_key(environment, aliases):
    """Find one project-root key in a copied environment dictionary."""
    if not isinstance(environment, ast.Dict):
        return None
    if not environment.keys or environment.keys[0] is not None:
        return None
    if _canary_reference(environment.values[0], aliases) != "os.environ":
        return None
    matches = [
        key.value
        for key, value in zip(environment.keys[1:], environment.values[1:])
        if isinstance(key, ast.Constant)
        and isinstance(key.value, str)
        and _canary_call_is(value, "str", aliases, "tmp_path")
    ]
    if len(environment.keys) != len(environment.values) or len(matches) != 1:
        return None
    return matches[0]


def _canary_run_options(run):
    """Reject shell expansion and unsupported child process input/output options."""
    values = {item.arg: item.value for item in run.keywords if item.arg is not None}
    if len(values) != len(run.keywords) or set(values) - {
        "input",
        "text",
        "capture_output",
        "env",
        "check",
        "shell",
    }:
        return False
    shell = values.get("shell", ast.Constant(False))
    return isinstance(shell, ast.Constant) and shell.value is False


def _canary_script_path(scope, relative, aliases, workspace, script_name):
    """Resolve a Path(__file__).parents[n] expression without using cwd."""
    statements = [
        statement
        for statement in scope.body
        if isinstance(statement, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == script_name
            for target in statement.targets
        )
    ]
    if len(statements) != 1:
        return None
    expression = _canary_path_expression(statements[0].value, aliases)
    if expression is None:
        return None
    parent_index, suffix = expression
    test_path = workspace / relative
    try:
        base = test_path.parents[parent_index]
        candidate = base.joinpath(*suffix)
        root = workspace.resolve(strict=True)
        resolved = candidate.resolve(strict=True)
    except (OSError, IndexError, RuntimeError):
        return None
    if not resolved.is_relative_to(root) or resolved.suffix != ".py":
        return None
    return resolved


def _canary_path_expression(node, aliases):
    """Return the __file__ parent index and constant path suffix, if exact."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _canary_path_join(node, aliases)
    return _canary_path_parent_index(node, aliases)


def _canary_path_join(node, aliases):
    """Append one safe constant segment to a Path parent expression."""
    left = _canary_path_expression(node.left, aliases)
    right = node.right
    if left is None or not isinstance(right, ast.Constant):
        return None
    if not isinstance(right.value, str) or not right.value:
        return None
    return left[0], (*left[1], right.value)


def _canary_path_parent_index(node, aliases):
    """Recognize Path(__file__).parents[index] as the expression root."""
    if not isinstance(node, ast.Subscript):
        return None
    if not _canary_file_parents(node.value, aliases):
        return None
    index = node.slice.value if isinstance(node.slice, ast.Constant) else None
    return (index, ()) if isinstance(index, int) and index >= 0 else None


def _canary_file_parents(node, aliases):
    """Require the path parent expression to be rooted at __file__."""
    if not isinstance(node, ast.Attribute) or node.attr != "parents":
        return False
    call = node.value
    if (
        not isinstance(call, ast.Call)
        or _canary_call_name(call, aliases) != "pathlib.Path"
    ):
        return False
    return (
        len(call.args) == 1
        and isinstance(call.args[0], ast.Name)
        and call.args[0].id == "__file__"
        and not call.keywords
    )


def _canary_readback_prefix(scope, read):
    """Resolve the unique JSON rglob directory from the test's tmp_path."""
    iterator = _canary_readback_iterator(scope, read)
    if iterator is None:
        return None
    return _canary_tmp_path_parts(iterator.func.value)


def _canary_rglob_directory(iterator):
    """Accept only a single '*.json' rglob below a constant local directory."""
    return (
        isinstance(iterator, ast.Call)
        and isinstance(iterator.func, ast.Attribute)
        and iterator.func.attr == "rglob"
        and len(iterator.args) == 1
        and isinstance(iterator.args[0], ast.Constant)
        and iterator.args[0].value == "*.json"
        and not iterator.keywords
        and _canary_tmp_path_parts(iterator.func.value) is not None
    )


def _canary_tmp_path_is_closed(scope, run, read):
    """Require tmp_path only at the writer root and matching readback prefix."""
    env_names = _canary_environment_tmp_references(scope, run)
    iterator = _canary_readback_iterator(scope, read)
    if len(env_names) != 1 or iterator is None:
        return False
    read_root = _canary_tmp_path_root(iterator.func.value)
    if read_root is None:
        return False
    names = [
        node
        for node in _canary_nodes(scope, ast.Name)
        if node.id == "tmp_path" and isinstance(node.ctx, ast.Load)
    ]
    return len(names) == 2 and set(map(id, names)) == {id(env_names[0]), id(read_root)}


def _canary_environment_tmp_references(scope, run):
    """Return fixture references in the child process environment expression."""
    env = next((item.value for item in run.keywords if item.arg == "env"), None)
    if isinstance(env, ast.Name):
        assignment = _canary_name_assignment(scope, env.id)
        env = assignment.value if assignment is not None else None
    return (
        [
            node
            for node in _canary_nodes(env, ast.Name)
            if node.id == "tmp_path" and isinstance(node.ctx, ast.Load)
        ]
        if env is not None
        else []
    )


def _canary_readback_iterator(scope, read):
    """Return the exact rglob iterator used by the asserted read_text value."""
    if not _canary_read_text_call(read):
        return None
    record = read.func.value
    if not isinstance(record, ast.Name):
        return None
    assignment = _canary_name_assignment(scope, record.id)
    iterator = _canary_next_iterator(assignment)
    return iterator if _canary_rglob_directory(iterator) else None


def _canary_read_text_call(read):
    """Require one UTF-8 text read with no extra arguments."""
    if not isinstance(read.func, ast.Attribute) or read.func.attr != "read_text":
        return False
    if read.args or len(read.keywords) != 1 or read.keywords[0].arg != "encoding":
        return False
    value = read.keywords[0].value
    return isinstance(value, ast.Constant) and value.value == "utf-8"


def _canary_next_iterator(assignment):
    """Resolve one direct or generator-backed next() expression."""
    if assignment is None or not isinstance(assignment.value, ast.Call):
        return None
    parent = assignment.value
    if (
        not isinstance(parent.func, ast.Name)
        or parent.func.id != "next"
        or len(parent.args) != 1
    ):
        return None
    generator = parent.args[0]
    if not isinstance(generator, ast.GeneratorExp):
        return generator
    if len(generator.generators) != 1:
        return None
    return generator.generators[0].iter


def _canary_tmp_path_root(node):
    """Return the root fixture name in a constant-only Path expression."""
    if isinstance(node, ast.Name) and node.id == "tmp_path":
        return node
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _canary_tmp_path_root(node.left)
    return None


def _canary_tmp_path_parts(node):
    """Return a constant suffix rooted directly at the pytest tmp_path fixture."""
    if isinstance(node, ast.Name) and node.id == "tmp_path":
        return "tmp_path", ()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        base = _canary_tmp_path_parts(node.left)
        if base is None or not isinstance(node.right, ast.Constant):
            return None
        if not isinstance(node.right.value, str) or not node.right.value:
            return None
        return base[0], (*base[1], node.right.value)
    return None


def _canary_run_project_root(run, scope, aliases):
    """Return the tmp_path fixture and environment key bound to the consumer."""
    env_key = _canary_run_environment(run, aliases, scope)
    if env_key is None:
        return None
    return "tmp_path", env_key


def _canary_digest_only_output(tree, aliases, env_key, payload_contract):
    """Recognize a narrow local JSON digest recorder with a linked output root."""
    helpers = _canary_digest_helpers(tree, aliases)
    if helpers is None:
        return None
    canonical_name, digest_name = helpers
    entrypoint = _canary_entrypoint(tree, aliases)
    if entrypoint is None or not _canary_consumer_call_inventory(
        tree, aliases, {canonical_name, digest_name, entrypoint}
    ):
        return None
    input_name = _canary_payload_is_digest_only(
        tree, aliases, digest_name, payload_contract
    )
    if input_name is None:
        return None
    prefix = _canary_writer_is_local(
        tree, aliases, canonical_name, digest_name, env_key, input_name
    )
    if prefix is None:
        return None
    return prefix


def _canary_consumer_call_inventory(tree, aliases, local_helpers):
    """Fail closed on extra call families that could export or retain payloads."""
    calls = _canary_nodes(tree, ast.Call)
    counts = Counter(_canary_call_name(node, aliases) for node in calls)
    names = set(counts)
    attributes = {
        node.func.attr for node in calls if isinstance(node.func, ast.Attribute)
    }
    index = _canary_index(tree)
    allowed = (
        names
        <= {
            "datetime.datetime.now",
            "hashlib.sha256",
            "json.dumps",
            "json.load",
            "json.loads",
            "os.environ.get",
            "os.getcwd",
            "pathlib.Path",
            "re.sub",
            "str",
            "isinstance",
            "len",
            "sorted",
            "SystemExit",
            "",
        }
        | local_helpers
        and attributes
        <= {
            "now",
            "sha256",
            "dumps",
            "load",
            "loads",
            "get",
            "getcwd",
            "Path",
            "sub",
            "hexdigest",
            "encode",
            "resolve",
            "mkdir",
            "glob",
            "read_text",
            "lower",
            "write_bytes",
            "isoformat",
            "replace",
        }
        and _canary_import_inventory(tree)
    )
    return (
        allowed
        and all(
            counts.get(name, 0) == count
            for name, count in {
                "json.load": 1,
                "json.loads": 1,
                "os.environ.get": 1,
            }.items()
        )
        and sum(
            isinstance(node.func, ast.Attribute) and node.func.attr == "write_bytes"
            for node in calls
        )
        == 1
        and not index["attribute_writes"]
        and not index["subscript_writes"]
        and _canary_prior_output_read(tree, aliases)
    )


def _canary_import_inventory(tree):
    """Reject relative or nonstandard imports with unreviewed import-time code."""
    allowed = {
        "__future__",
        "hashlib",
        "json",
        "os",
        "pathlib",
        "re",
        "sys",
        "datetime",
    }
    for node in (
        *_canary_nodes(tree, ast.Import),
        *_canary_nodes(tree, ast.ImportFrom),
    ):
        if isinstance(node, ast.Import):
            if any(item.name.split(".", 1)[0] not in allowed for item in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in allowed:
                return False
    return True


def _canary_digest_helpers(tree, aliases):
    """Discover the local canonical JSON and SHA256 helper names structurally."""
    functions = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    canonical = [
        node
        for node in functions
        if len(node.args.args) == 1
        and len(node.body) == 1
        and isinstance(node.body[0], ast.Return)
        and _canary_canonical_return(node.body[0].value, node, aliases)
    ]
    if len(canonical) != 1:
        return None
    digest = [
        node
        for node in functions
        if len(node.args.args) == 1
        and len(node.body) == 1
        and isinstance(node.body[0], ast.Return)
        and _canary_digest_return(node.body[0].value, node, aliases, canonical[0].name)
    ]
    if len(digest) != 1:
        return None
    names = (canonical[0].name, digest[0].name)
    if any(
        not _canary_helper_unrebound(tree, name, function)
        for name, function in zip(names, (canonical[0], digest[0]))
    ):
        return None
    return names


def _canary_entrypoint(tree, aliases):
    """Find the sole main function reached by a guarded SystemExit call."""
    index = _canary_index(tree)
    if not index.get("complete") or any(
        index["writes"].get(name) for name in ("SystemExit", "__name__")
    ):
        return None
    functions = _canary_functions(tree)
    if functions is None:
        return None
    matches = [
        entry
        for guard in tree.body
        if isinstance(guard, ast.If)
        and (entry := _canary_guard_entry(guard, aliases, functions, index))
    ]
    return matches[0] if len(matches) == 1 else None


def _canary_functions(tree):
    """Index unique top-level sync and async function bindings."""
    definitions = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    functions = {node.name: node for node in definitions}
    return functions if len(functions) == len(definitions) else None


def _canary_guard_entry(guard, aliases, functions, index):
    """Resolve one exact guarded call to an unchanged synchronous function."""
    name = _canary_guard_call_name(guard, aliases)
    function = functions.get(name) if name is not None else None
    if not isinstance(function, ast.FunctionDef) or index["writes"].get(name) != [
        function
    ]:
        return None
    return name


def _canary_guard_call_name(guard, aliases):
    """Return the call target only for one exact module entry guard."""
    if not _canary_main_guard_test(guard.test) or len(guard.body) != 1 or guard.orelse:
        return None
    statement = guard.body[0]
    if not isinstance(statement, ast.Raise):
        return None
    return _canary_exit_target(statement.exc, aliases)


def _canary_exit_target(call, aliases):
    """Extract an unshadowed function name from one SystemExit invocation."""
    if (
        not isinstance(call, ast.Call)
        or _canary_call_name(call, aliases) != "SystemExit"
    ):
        return None
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Call):
        return None
    entry = call.args[0]
    if (
        not isinstance(entry.func, ast.Name)
        or entry.args
        or entry.keywords
        or getattr(entry, "_security_shadowed_names", ())
    ):
        return None
    return entry.func.id


def _canary_main_guard_test(test):
    """Require the exact module-name equals-main guard without extra tests."""
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == len(test.comparators) == 1
        and isinstance(test.ops[0], ast.Eq)
        and _canary_main_name_constant(test.left, test.comparators[0])
    )


def _canary_main_name_constant(left, right):
    """Match __name__ and __main__ on either side of one equality."""
    return (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    ) or (
        isinstance(right, ast.Name)
        and right.id == "__name__"
        and isinstance(left, ast.Constant)
        and left.value == "__main__"
    )


def _canary_canonical_return(value, function, aliases):
    """Match canonical JSON serialization with deterministic compact options."""
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
        return False
    if value.func.attr != "encode" or len(value.args) != 1:
        return False
    serialized = value.func.value
    if not _canary_canonical_serialization(serialized, function, aliases):
        return False
    return _canary_canonical_encoding(value, serialized)


def _canary_canonical_serialization(serialized, function, aliases):
    """Require json.dumps of the sole canonicalizer argument."""
    if (
        not isinstance(serialized, ast.Call)
        or _canary_call_name(serialized, aliases) != "json.dumps"
    ):
        return False
    return (
        len(serialized.args) == 1
        and isinstance(serialized.args[0], ast.Name)
        and serialized.args[0].id == function.args.args[0].arg
    )


def _canary_canonical_encoding(value, serialized):
    """Check compact deterministic JSON options and UTF-8 output encoding."""
    options = {item.arg: item.value for item in serialized.keywords}
    return (
        len(options) == len(serialized.keywords)
        and set(options) == {"sort_keys", "separators", "ensure_ascii"}
        and isinstance(options.get("sort_keys"), ast.Constant)
        and options["sort_keys"].value is True
        and isinstance(options.get("separators"), ast.Tuple)
        and [
            item.value
            for item in options["separators"].elts
            if isinstance(item, ast.Constant)
        ]
        == [",", ":"]
        and isinstance(options.get("ensure_ascii"), ast.Constant)
        and options["ensure_ascii"].value is False
        and isinstance(value.args[0], ast.Constant)
        and value.args[0].value == "utf-8"
    )


def _canary_digest_return(value, function, aliases, canonical_name):
    """Match SHA256 over the canonical serialization of one function argument."""
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
        return False
    if value.func.attr != "hexdigest" or value.args or value.keywords:
        return False
    hashed = value.func.value
    return (
        isinstance(hashed, ast.Call)
        and _canary_call_name(hashed, aliases) == "hashlib.sha256"
        and len(hashed.args) == 1
        and not hashed.keywords
        and _canary_call_is(
            hashed.args[0], canonical_name, aliases, function.args.args[0].arg
        )
    )


def _canary_payload_is_digest_only(tree, aliases, digest_name, payload_contract):
    """Ensure the only read of command-bearing JSON is the discovered digest call."""
    payload_name = _canary_stdin_payload_name(tree, aliases)
    if payload_name is None:
        return None
    return _canary_digest_input_name(
        tree, aliases, digest_name, payload_name, payload_contract
    )


def _canary_stdin_payload_name(tree, aliases):
    """Find one direct JSON stdin load assigned to a local name."""
    loads = [
        node
        for node in _canary_nodes(tree, ast.Call)
        if _canary_call_name(node, aliases) == "json.load"
    ]
    if len(loads) != 1 or len(loads[0].args) != 1:
        return None
    if _canary_reference(loads[0].args[0], aliases) != "sys.stdin":
        return None
    assignment = _canary_parent(tree, loads[0])
    if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
        return None
    return (
        assignment.targets[0].id
        if isinstance(assignment.targets[0], ast.Name)
        else None
    )


def _canary_digest_input_name(tree, aliases, digest_name, payload_name, contract):
    """Validate payload field reads and the sole digest call input use."""
    payload_key, allowed_keys = contract
    names = [node for node in _canary_nodes(tree, ast.Name)]
    payload = [node for node in names if node.id == payload_name]
    stores = [node for node in payload if isinstance(node.ctx, ast.Store)]
    if not stores or any(
        not _canary_payload_store(tree, node, aliases) for node in stores
    ):
        return None
    payload_reads = [node for node in payload if isinstance(node.ctx, ast.Load)]
    if not _canary_payload_fields(tree, payload_reads, allowed_keys, payload_key):
        return None
    extracted = _canary_payload_extraction(tree, payload_name, payload_key)
    if extracted is None:
        return None
    input_name, extraction = extracted
    uses = [
        node
        for node in names
        if node.id == input_name and isinstance(node.ctx, ast.Load)
    ]
    if len(uses) != 1:
        return None
    if not _canary_call_is(
        _canary_parent(tree, uses[0]), digest_name, aliases, input_name
    ):
        return None
    if (
        sum(isinstance(node.ctx, ast.Store) for node in names if node.id == input_name)
        != 1
    ):
        return None
    return input_name


def _canary_payload_fields(tree, payload_reads, allowed_keys, payload_key):
    """Reject JSON fields outside the caller's literal input object."""
    accessed = [
        key
        for node in payload_reads
        if (key := _canary_payload_field_key(tree, node)) is not None
    ]
    return _canary_allowed_payload_keys(accessed, allowed_keys, payload_key)


def _canary_payload_field_key(tree, node):
    """Return a literal field key or a sentinel for the dict type check."""
    attribute = _canary_parent(tree, node)
    if _canary_is_dict_check_use(attribute, node):
        return None
    call = _canary_parent(tree, attribute) if attribute is not None else None
    return _canary_payload_get_key(attribute, call, node)


def _canary_payload_get_key(attribute, call, node):
    """Return a literal get() key, rejecting defaults on marked input fields."""
    if not _canary_payload_get_call(attribute, call, node):
        return False
    key = call.args[0]
    return key.value if _canary_payload_key_argument(call, key) else False


def _canary_payload_get_call(attribute, call, node):
    """Check that the payload name is the receiver of a direct get() call."""
    return (
        isinstance(attribute, ast.Attribute)
        and isinstance(call, ast.Call)
        and attribute.attr == "get"
        and attribute.value is node
        and call.func is attribute
        and 1 <= len(call.args) <= 2
        and not call.keywords
    )


def _canary_payload_key_argument(call, key):
    """Validate a literal field key and reject a default for command input."""
    return isinstance(key, ast.Constant) and not (
        len(call.args) == 2 and key.value == "tool_input"
    )


def _canary_is_dict_check_use(attribute, node):
    """Recognize the payload mapping type guard, not an input data read."""
    return (
        isinstance(attribute, ast.Call)
        and isinstance(attribute.func, ast.Name)
        and attribute.func.id == "isinstance"
        and len(attribute.args) == 2
        and attribute.args[0] is node
        and isinstance(attribute.args[1], ast.Name)
        and attribute.args[1].id == "dict"
    )


def _canary_allowed_payload_keys(accessed, allowed_keys, payload_key):
    """Allow only caller-supplied fields and exactly two input-key reads."""
    return (
        set(accessed) <= set(allowed_keys)
        and accessed.count(payload_key) == 2
        and all(isinstance(key, str) for key in accessed)
    )


def _canary_payload_store(tree, node, aliases):
    """Permit JSON input binding and empty-object error fallbacks only."""
    assignment = _canary_parent(tree, node)
    if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
        return False
    value = assignment.value
    if isinstance(value, ast.Dict) and not value.keys:
        return True
    return (
        isinstance(value, ast.Call) and _canary_call_name(value, aliases) == "json.load"
    )


def _canary_payload_extraction(tree, payload_name, payload_key):
    """Find one dict-checked extraction binding for the marker-bearing field."""
    matches = [
        result
        for node in _canary_nodes(tree, ast.Assign)
        if (result := _canary_extraction_assignment(node, payload_name, payload_key))
    ]
    return matches[0] if len(matches) == 1 else None


def _canary_extraction_assignment(node, payload_name, payload_key):
    """Return one assignment guarded by a dict check and empty fallback."""
    if not isinstance(node, ast.Assign) or len(node.targets) != 1:
        return None
    if not isinstance(node.targets[0], ast.Name) or not isinstance(
        node.value, ast.IfExp
    ):
        return None
    if not _canary_dict_guard(node.value.test, payload_name, payload_key):
        return None
    if not _canary_is_payload_get(node.value.body, payload_name, payload_key):
        return None
    fallback = node.value.orelse
    return (
        (node.targets[0].id, node.value)
        if isinstance(fallback, ast.Dict) and not fallback.keys
        else None
    )


def _canary_dict_guard(test, payload_name, payload_key):
    """Require at least one matching isinstance(field, dict) check."""
    return any(
        _canary_is_dict_type_check(item, payload_name, payload_key)
        for item in _canary_nodes(test, ast.Call)
    )


def _canary_is_payload_get(node, payload_name, payload_key):
    """Match one named JSON field access without inspecting its contents."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == payload_name
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == payload_key
    )


def _canary_is_dict_type_check(node, payload_name, payload_key):
    """Require isinstance(field, dict) before hashing the extracted value."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "isinstance"
        and len(node.args) == 2
        and _canary_is_payload_get(node.args[0], payload_name, payload_key)
        and isinstance(node.args[1], ast.Name)
        and node.args[1].id == "dict"
    )


def _canary_writer_is_local(
    tree, aliases, canonical_name, digest_name, env_key, input_name
):
    """Require one local writer to serialize the digest-bearing record."""
    write = _canary_unique_write_call(tree)
    record_name = _canary_write_record_name(write, aliases, canonical_name)
    if write is None or record_name is None:
        return None
    directory = _canary_writer_directory(tree, write)
    if not _canary_prior_output_read(tree, aliases, directory):
        return None
    prefix = _canary_writer_path(tree, write.func.value, aliases, env_key)
    linked = _canary_record_contains_digest(
        tree, aliases, digest_name, input_name, record_name
    )
    return prefix if prefix and linked else None


def _canary_unique_write_call(tree):
    """Find exactly one byte writer among all file-output methods."""
    writes = [
        node
        for node in _canary_nodes(tree, ast.Call)
        if isinstance(node.func, ast.Attribute)
        and node.func.attr in {"write_bytes", "write_text"}
    ]
    return (
        writes[0] if len(writes) == 1 and writes[0].func.attr == "write_bytes" else None
    )


def _canary_write_record_name(write, aliases, canonical_name):
    """Return the record variable passed through canonical serialization."""
    if write is None or len(write.args) != 1 or write.keywords:
        return None
    payload = write.args[0]
    if not isinstance(payload, ast.BinOp) or not isinstance(payload.op, ast.Add):
        return None
    if not isinstance(payload.right, ast.Constant) or payload.right.value != b"\n":
        return None
    return _canary_encoded_record_name(payload.left, aliases, canonical_name)


def _canary_encoded_record_name(encoded, aliases, canonical_name):
    """Return a local record name serialized by the canonical helper."""
    if (
        not isinstance(encoded, ast.Call)
        or _canary_call_name(encoded, aliases) != canonical_name
    ):
        return None
    if (
        len(encoded.args) != 1
        or encoded.keywords
        or not isinstance(encoded.args[0], ast.Name)
    ):
        return None
    return encoded.args[0].id


def _canary_writer_directory(tree, write):
    """Return the parent directory variable for the written path."""
    if write is None or not isinstance(write.func.value, ast.Name):
        return None
    output = _canary_name_assignment(tree, write.func.value.id)
    if output is None or not isinstance(output.value, ast.BinOp):
        return None
    return output.value.left if isinstance(output.value.left, ast.Name) else None


def _canary_prior_output_read(tree, aliases, target=None):
    """Bind prior-record reads to the same writer directory and digest field."""
    prior = _canary_previous_read(tree)
    if prior is None:
        return False
    read, record_name = prior
    directory = _canary_previous_record_directory(tree, record_name)
    if directory is None or not _canary_same_name(directory, target):
        return False
    return _canary_previous_record_digest(tree, read, aliases)


def _canary_previous_read(tree):
    """Find one UTF-8 read of the latest record file in a local list."""
    reads = [
        node
        for node in _canary_nodes(tree, ast.Call)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "read_text"
    ]
    if len(reads) != 1 or not _canary_read_text_call(reads[0]):
        return None
    name = _canary_latest_record_name(reads[0].func.value)
    return (reads[0], name) if name is not None else None


def _canary_latest_record_name(latest):
    """Return the name holding the final sorted record, if exact."""
    if not isinstance(latest, ast.Subscript) or not isinstance(latest.value, ast.Name):
        return None
    if not isinstance(latest.slice, ast.UnaryOp) or not isinstance(
        latest.slice.op, ast.USub
    ):
        return None
    if (
        not isinstance(latest.slice.operand, ast.Constant)
        or latest.slice.operand.value != 1
    ):
        return None
    return latest.value.id


def _canary_previous_record_directory(tree, record_name):
    """Resolve sorted JSON record names to their producing directory."""
    records = _canary_name_assignment(tree, record_name)
    if records is None or not isinstance(records.value, ast.Call):
        return None
    glob = _canary_sorted_json_glob(records.value)
    if glob is None:
        return None
    return glob.func.value


def _canary_sorted_json_glob(ordered):
    """Return a single *.json glob passed directly through sorted()."""
    if not _canary_sorted_one_arg(ordered):
        return None
    glob = ordered.args[0]
    return glob if _canary_json_glob(glob) else None


def _canary_sorted_one_arg(node):
    """Require a direct one-argument call to sorted()."""
    return (
        isinstance(node.func, ast.Name)
        and node.func.id == "sorted"
        and len(node.args) == 1
        and not node.keywords
    )


def _canary_json_glob(glob):
    """Require one literal JSON glob on a directory receiver."""
    if not isinstance(glob, ast.Call) or not isinstance(glob.func, ast.Attribute):
        return False
    if glob.func.attr != "glob" or len(glob.args) != 1 or glob.keywords:
        return False
    return isinstance(glob.args[0], ast.Constant) and glob.args[0].value == "*.json"


def _canary_same_name(first, second):
    """Require equivalent local path variable identities when supplied."""
    return second is None or (
        isinstance(first, ast.Name)
        and isinstance(second, ast.Name)
        and first.id == second.id
    )


def _canary_previous_record_digest(tree, read, aliases):
    """Require the prior JSON file to contribute only its event digest."""
    loaded = _canary_parent(tree, read)
    if (
        not isinstance(loaded, ast.Call)
        or _canary_call_name(loaded, aliases) != "json.loads"
    ):
        return False
    if len(loaded.args) != 1 or loaded.args[0] is not read or loaded.keywords:
        return False
    prior_name = _canary_loaded_record_name(tree, loaded)
    return prior_name is not None and _canary_prior_digest_field(tree, prior_name)


def _canary_loaded_record_name(tree, loaded):
    """Return the sole name bound to the parsed prior event record."""
    assignment = _canary_parent(tree, loaded)
    if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
        return None
    target = assignment.targets[0]
    return target.id if isinstance(target, ast.Name) else None


def _canary_prior_digest_field(tree, prior_name):
    """Require the prior record's sole read to select event_sha256."""
    reads = [
        node
        for node in _canary_nodes(tree, ast.Name)
        if node.id == prior_name and isinstance(node.ctx, ast.Load)
    ]
    if len(reads) != 1:
        return False
    attribute = _canary_parent(tree, reads[0])
    digest_field = _canary_parent(tree, attribute) if attribute is not None else None
    return _canary_event_digest_get(digest_field, reads[0])


def _canary_event_digest_get(call, prior_read):
    """Recognize one literal event_sha256 lookup with no fallback value."""
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "get"
        and call.func.value is prior_read
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and call.args[0].value == "event_sha256"
        and not call.keywords
    )


def _canary_writer_path(tree, receiver, aliases, env_key):
    """Derive the output prefix from an environment-rooted local path."""
    target = _canary_writer_target(tree, receiver, aliases)
    if target is None:
        return None
    rooted = _canary_rooted_path_parts(target.value)
    if rooted is None:
        return None
    root_name, segments = rooted
    prefix = _canary_constant_prefix(segments)
    if not _canary_path_segments_safe(tree, segments, len(prefix), aliases):
        return None
    root = _canary_name_assignment(tree, root_name)
    return (
        ("tmp_path", prefix)
        if root and _canary_root_env_expression(root.value, aliases, env_key)
        else None
    )


def _canary_writer_target(tree, receiver, aliases):
    """Resolve the output file variable to its directory and safe filename."""
    if not isinstance(receiver, ast.Name):
        return None
    assignment = _canary_name_assignment(tree, receiver.id)
    if assignment is None or not isinstance(assignment.value, ast.BinOp):
        return None
    output = assignment.value
    if not isinstance(output.op, ast.Div) or not isinstance(output.left, ast.Name):
        return None
    if not _canary_safe_path_value(tree, output.right, aliases):
        return None
    return _canary_name_assignment(tree, output.left.id)


def _canary_path_segments_safe(tree, segments, prefix_length, aliases):
    """Validate each dynamic component following the constant directory prefix."""
    suffix = segments[prefix_length:]
    return bool(
        prefix_length
        and all(_canary_safe_path_value(tree, item, aliases) for item in suffix)
    )


def _canary_rooted_path_parts(node):
    """Separate the root variable from ordered literal or dynamic components."""
    if isinstance(node, ast.Name):
        return node.id, ()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _canary_rooted_path_parts(node.left)
        return (left[0], (*left[1], node.right)) if left else None
    return None


def _canary_constant_prefix(segments):
    """Return a safe directory prefix before the first dynamic component."""
    result = []
    for node in segments:
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            break
        if node.value in {"", ".", ".."} or "/" in node.value or "\\" in node.value:
            return ()
        result.append(node.value)
    return tuple(result)


def _canary_safe_path_value(tree, node, aliases):
    """Accept hash-derived names and separator-sanitized filename components."""
    if isinstance(node, ast.Name):
        return _canary_safe_path_name(tree, node, aliases)
    if isinstance(node, ast.JoinedStr):
        return _canary_safe_fstring(tree, node, aliases)
    if isinstance(node, ast.Call) and _canary_call_name(node, aliases) == "re.sub":
        return _canary_sanitized_component(node)
    return False


def _canary_safe_path_name(tree, node, aliases):
    """Validate a variable as a digest slice or nonnegative index."""
    binding = _canary_name_assignment(tree, node.id)
    return binding is not None and (
        _canary_hash_path_value(binding.value, aliases)
        or _canary_nonnegative_integer(binding.value)
    )


def _canary_safe_fstring(tree, node, aliases):
    """Reject separators in literals and recursively check formatted parts."""
    return all(_canary_safe_fstring_part(tree, item, aliases) for item in node.values)


def _canary_safe_fstring_part(tree, item, aliases):
    """Check one constant or formatted component of a path filename."""
    if isinstance(item, ast.Constant) and isinstance(item.value, str):
        return "/" not in item.value and "\\" not in item.value
    return isinstance(item, ast.FormattedValue) and _canary_safe_path_value(
        tree, item.value, aliases
    )


def _canary_hash_path_value(value, aliases):
    """Recognize a SHA256 hexadecimal slice as a safe path segment."""
    return (
        isinstance(value, ast.Subscript)
        and isinstance(value.value, ast.Call)
        and isinstance(value.value.func, ast.Attribute)
        and value.value.func.attr == "hexdigest"
        and isinstance(value.value.func.value, ast.Call)
        and _canary_call_name(value.value.func.value, aliases) == "hashlib.sha256"
    )


def _canary_sanitized_component(call):
    """Recognize a slug replacement whose pattern excludes path separators."""
    return (
        len(call.args) == 3
        and _canary_slug_pattern(call.args[0])
        and _canary_slug_replacement(call.args[1])
        and _canary_lowered_slug(call.args[2])
    )


def _canary_slug_pattern(node):
    """Require a character class restricted to letters, digits, and hyphens."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    pattern = node.value
    allowed = (
        pattern[2:-2] if pattern.startswith("[^") and pattern.endswith("]+") else ""
    )
    return (
        bool(allowed)
        and all(char.isalnum() or char == "-" for char in allowed)
        and ("a-z" in allowed and "0-9" in allowed)
    )


def _canary_slug_replacement(node):
    """Require a dotless, separator-free replacement string."""
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "/" not in node.value
        and "\\" not in node.value
        and "." not in node.value
    )


def _canary_lowered_slug(node):
    """Require a lower() source call for the slug input."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "lower"
    )


def _canary_nonnegative_integer(value):
    """Recognize a list length plus a nonnegative integer for filenames."""
    return (
        isinstance(value, ast.BinOp)
        and isinstance(value.op, ast.Add)
        and isinstance(value.left, ast.Call)
        and isinstance(value.left.func, ast.Name)
        and value.left.func.id == "len"
        and len(value.left.args) == 1
        and not value.left.keywords
        and isinstance(value.right, ast.Constant)
        and isinstance(value.right.value, int)
        and value.right.value >= 0
    )


def _canary_helper_unrebound(tree, name, definition):
    """Reject competing bindings and mutations of a discovered module helper."""
    index = _canary_index(tree)
    if not index.get("complete") or index["writes"].get(name) != [definition]:
        return False
    if index["subscript_writes"] or any(
        _canary_attribute_mentions(node, name) for node in index["attribute_writes"]
    ):
        return False
    return all(
        isinstance(parent := _canary_parent(tree, node), ast.Call)
        and parent.func is node
        for node in _canary_nodes(tree, ast.Name)
        if node.id == name and isinstance(node.ctx, ast.Load)
    )


def _canary_attribute_mentions(node, name):
    """Detect writes through a helper name or an attribute named for it."""
    if node.attr == name:
        return True
    receiver = node.value
    while isinstance(receiver, ast.Attribute):
        if receiver.attr == name:
            return True
        receiver = receiver.value
    return isinstance(receiver, ast.Name) and receiver.id == name


def _canary_root_env_expression(value, aliases, env_key):
    """Require Path(env root).resolve() with no fallback to an unrelated root."""
    environment = _canary_resolved_path_input(value, aliases)
    return environment is not None and _canary_environment_root_matches(
        environment, aliases, env_key
    )


def _canary_resolved_path_input(value, aliases):
    """Return the argument to one Path(...).resolve() call."""
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
        return None
    if value.func.attr != "resolve" or value.args or value.keywords:
        return None
    path = value.func.value
    if (
        not isinstance(path, ast.Call)
        or _canary_call_name(path, aliases) != "pathlib.Path"
    ):
        return None
    if len(path.args) != 1 or path.keywords:
        return None
    return path.args[0]


def _canary_environment_root_matches(env, aliases, env_key):
    """Require the discovered environment key and cwd fallback exactly."""
    if (
        not isinstance(env, ast.Call)
        or _canary_call_name(env, aliases) != "os.environ.get"
    ):
        return False
    return (
        len(env.args) == 2
        and isinstance(env.args[0], ast.Constant)
        and env.args[0].value == env_key
        and not env.keywords
        and isinstance(env.args[1], ast.Call)
        and _canary_call_name(env.args[1], aliases) == "os.getcwd"
    )


def _canary_record_contains_digest(tree, aliases, digest_name, input_name, record_name):
    """Link the raw-input digest mapping to the serialized record."""
    mappings = [
        node
        for node in _canary_nodes(tree, ast.Dict)
        if any(
            _canary_call_is(value, digest_name, aliases, input_name)
            for value in node.values
        )
    ]
    if len(mappings) != 1:
        return False
    assignment = _canary_parent(tree, mappings[0])
    if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
        return False
    if not isinstance(assignment.targets[0], ast.Name):
        return False
    record = _canary_name_assignment(tree, record_name)
    core_name = assignment.targets[0].id
    return bool(
        record
        and isinstance(record.value, ast.Dict)
        and any(
            key is None and isinstance(value, ast.Name) and value.id == core_name
            for key, value in zip(record.value.keys, record.value.values)
        )
    )


def _canary_call_is(node, name, aliases, argument):
    """Check a one-argument call by resolved name and exact local variable."""
    return (
        isinstance(node, ast.Call)
        and _canary_call_name(node, aliases) == name
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == argument
    )


def _canary_reference(node, aliases):
    """Resolve only an imported name proven at the enclosing call site."""
    from .review_audits import _name

    raw = _name(node)
    head, _, tail = raw.partition(".")
    context = node
    while not isinstance(context, (ast.Call, ast.Assign, ast.AnnAssign)):
        context = _canary_parent(node, context)
        if context is None:
            return ""
    binding = _canary_reference_binding(context, head, aliases)
    if not binding:
        return ""
    return (
        raw
        if raw == binding or raw.startswith(binding + ".")
        else binding + ("." + tail if tail else "")
    )


def _canary_reference_binding(context, head, aliases):
    """Return a standard import still bound at one call or assignment site."""
    from .review_integrity import (
        _security_scope_request_aliases as resolve_request_aliases,
    )

    scope = getattr(context, "_security_lexical_scope", None)
    if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    flow_statement = (
        getattr(context, "_security_flow_statement", None)
        if isinstance(context, ast.Call)
        else context
    )
    binding = resolve_request_aliases(scope, aliases, flow_statement).get(head)
    if (
        binding is None
        or binding != aliases.get(head)
        or _relative_binding(context, head)
    ):
        return None
    return binding


def _canary_name_assignment(tree, name):
    """Return one simple assignment to a name in a bounded consumer module."""
    assignments = _canary_named_assignments(tree, name)
    if len(assignments) != 1:
        return None
    assignment = assignments[0]
    return (
        assignment
        if not _canary_has_competing_binding(tree, name, assignment.targets[0])
        else None
    )


def _canary_named_assignments(tree, name):
    """Collect direct single-name assignments to one local binding."""
    return [
        node
        for node in _canary_nodes(tree, ast.Assign)
        if len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == name
    ]


def _canary_has_competing_binding(tree, name, assignment_target):
    """Reject writes, definitions, and imports that replace an assigned name."""
    writes = _canary_index(tree).get("writes", {}).get(name, ())
    return len(writes) != 1 or writes[0] is not assignment_target


def _canary_index(root):
    """Build or reuse one capped parent and type index per source AST."""
    module = (
        root if isinstance(root, ast.Module) else getattr(root, "_oracle_module", None)
    )
    if module is None:
        from .review_integrity import _security_module_scope

        module = _security_module_scope(root)
    if not isinstance(module, ast.Module):
        return {"complete": False}
    cached = getattr(module, "_canary_ast_index", None)
    if cached is not None:
        return cached
    index = _canary_build_index(module)
    module._canary_ast_index = index
    return index


def _canary_build_index(module):
    """Index one module in a bounded preorder traversal."""
    nodes, parents, starts, ends = [], {}, {}, {}
    types, positions, writes, attrs, subscripts = {}, {}, {}, [], []
    for node, parent, leaving in _canary_walk_events(module):
        if leaving:
            ends[id(node)] = len(nodes)
            continue
        if len(nodes) >= 100_000:
            return {"complete": False, "node_visits": len(nodes)}
        starts[id(node)] = len(nodes)
        parents[id(node)] = parent
        nodes.append(node)
        if not isinstance(
            node, (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
        ):
            node._oracle_module = module
        types.setdefault(type(node), []).append(node)
        positions.setdefault(type(node), []).append(len(nodes) - 1)
        _canary_index_bindings(node, writes, attrs, subscripts)
    index = {
        "complete": True,
        "nodes": tuple(nodes),
        "parents": parents,
        "starts": starts,
        "ends": ends,
        "types": {kind: tuple(items) for kind, items in types.items()},
        "positions": {kind: tuple(items) for kind, items in positions.items()},
        "writes": writes,
        "attribute_writes": tuple(attrs),
        "subscript_writes": tuple(subscripts),
        "node_visits": len(nodes),
        "parent_lookups": 0,
        "call_alias_signature": None,
        "resolved_call_names": {},
        "call_resolution_count": 0,
    }
    return index


def _canary_walk_events(root):
    """Yield enter/exit events for one iterative preorder walk."""
    stack = [(root, None, False)]
    while stack:
        node, parent, leaving = stack.pop()
        yield node, parent, leaving
        if not leaving:
            stack.append((node, parent, True))
            stack.extend(
                (child, node, False)
                for child in reversed(tuple(ast.iter_child_nodes(node)))
            )


def _canary_index_bindings(node, writes, attrs, subscripts):
    """Index name writes and dynamic helper mutation targets in the same walk."""
    for name in _canary_written_names(node):
        writes.setdefault(name, []).append(node)
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        attrs.append(node)
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        subscripts.append(node)


def _canary_written_names(node):
    """Return lexical names introduced or written by one AST node."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return (node.id,)
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return tuple(
            item.asname or item.name.split(".", 1)[0]
            for item in node.names
            if item.name != "*"
        )
    if isinstance(node, ast.arg):
        return (node.arg,)
    if isinstance(
        node,
        (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.ExceptHandler,
            ast.MatchAs,
            ast.MatchStar,
        ),
    ):
        name = getattr(node, "name", None)
        return (name,) if name else ()
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return tuple(node.names)
    return ()


def _canary_nodes(root, kind=None):
    """Read an indexed subtree or typed view without restarting an AST walk."""
    index = _canary_index(root)
    if not index.get("complete"):
        return ()
    start = index["starts"].get(id(root), 0)
    end = index["ends"].get(id(root), start)
    if kind is None:
        return index["nodes"][start:end]
    positions = index["positions"].get(kind, ())
    first, last = bisect_left(positions, start), bisect_left(positions, end)
    return index["types"].get(kind, ())[first:last]


def _canary_parent(root, child):
    """Return a direct parent from the source tree's bounded index."""
    index = _canary_index(root)
    if not index.get("complete"):
        return None
    index["parent_lookups"] += 1
    return index["parents"].get(id(child))


def _sql_assignment_names(statement):
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return [target.id for target in targets if isinstance(target, ast.Name)]


def sqlalchemy_with_findings(
    statement, aliases, scope, connections, cursors, resolve_call, analyze_body
):
    """Analyze only SQLAlchemy engine contexts proven from create_engine."""
    targets = sqlalchemy_with_connection_targets(
        statement, aliases, scope, resolve_call
    )
    if not targets:
        return None
    old_connections, old_cursors = connections.copy(), cursors.copy()
    try:
        for target in targets:
            bind_sql_provenance(connections, cursors, target, "sqlalchemy", None)
        return analyze_body(statement.body)
    finally:
        connections.clear()
        connections.update(old_connections)
        cursors.clear()
        cursors.update(old_cursors)


def bound_sink_argument(call, position, keywords=()):
    """Select one declared argument slot; reject ambiguous stars or duplicates."""
    selected = [item.value for item in call.keywords if item.arg in keywords]
    if any(isinstance(item, ast.Starred) for item in call.args[: position + 1]):
        return None
    if len(call.args) > position:
        return None if selected else call.args[position]
    return selected[0] if len(selected) == 1 else None


def _parsed_host_parser(call, aliases, call_name, proven_callee):
    guard = getattr(call, "_security_flow_statement", None)
    if not isinstance(guard, ast.If) or not _url_guard_has_direct_sink(guard, call):
        return None
    test = _url_host_allowlist_test(guard.test)
    if test is None:
        return None
    hostname = test.left
    if not isinstance(hostname, ast.Attribute) or hostname.attr != "hostname":
        return None
    parser = hostname.value
    if not isinstance(parser, ast.Call) or not parser.args:
        return None
    parser_name = call_name(parser, aliases)
    if parser_name not in {"urllib.parse.urlparse", "urllib.parse.urlsplit"}:
        return None
    return guard, parser, parser_name


def _url_guard_has_no_intervening_effect(call):
    return not any(
        node is not call
        and isinstance(
            node, (ast.Call, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)
        )
        for node in ast.walk(call)
    )


def parsed_host_allowlist(call, aliases, call_name, proven_callee):
    """Confirm the parsed URL guard matches the sink without intervening effects."""
    parsed = _parsed_host_parser(call, aliases, call_name, proven_callee)
    if parsed is None:
        return False
    _guard, parser, parser_name = parsed
    return (
        _url_guard_has_no_intervening_effect(call)
        and proven_callee(parser, aliases, parser_name)
        and _url_expr_same(parser.args[0], bound_sink_argument(call, 0, ("url",)))
    )


def _url_host_allowlist_test(test):
    return (
        test
        if isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.In)
        and _url_literal_host_allowlist(test.comparators[0])
        else None
    )


def _url_guard_has_direct_sink(guard, call):
    if len(guard.body) != 1:
        return False
    statement = guard.body[0]
    value = getattr(statement, "value", None)
    return (
        isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return))
        and value is call
    )


def _url_literal_host_allowlist(node):
    return (
        isinstance(node, (ast.Set, ast.Tuple, ast.List))
        and bool(node.elts)
        and all(
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and item.value
            for item in node.elts
        )
    )


def _url_expr_same(left, right):
    return ast.dump(left, include_attributes=False) == ast.dump(
        right, include_attributes=False
    )


def unsafe_request_url(call, name, tainted, aliases, is_tainted, allowed):
    """Identify a tainted URL passed to a supported requests verb when no accepted guard proves it safe."""
    if name not in {
        "requests." + verb
        for verb in ("get", "post", "put", "patch", "delete", "head", "options")
    }:
        return False
    argument = bound_sink_argument(call, 0, ("url",))
    return is_tainted(argument, tainted, set(), aliases) and not allowed(call, aliases)


def _fixed_absolute_path_root(root):
    return (
        isinstance(root, ast.Constant)
        and isinstance(root.value, str)
        and re.match(r"^(?:/|[A-Za-z]:[\\/]|\\\\)", root.value) is not None
    )


def _secure_filename_leaf(leaf, requests, aliases, proven):
    if isinstance(leaf, ast.Name):
        return ("secure-upload-leaf", leaf.id) in requests
    return isinstance(leaf, ast.Call) and proven(
        leaf, aliases, "werkzeug.utils.secure_filename"
    )


def fixed_root_filename_path(node, requests, aliases, proven):
    """A basename barrier proves lexical traversal only, not filesystem safety."""
    if not isinstance(node, ast.Call):
        return False
    if (
        len(node.args) < 2
        or node.keywords
        or not _fixed_absolute_path_root(node.args[0])
    ):
        return False
    return proven(node, aliases, "os.path.join") and all(
        _secure_filename_leaf(leaf, requests, aliases, proven) for leaf in node.args[1:]
    )


def _sanitizer_capture_allowed(node, call, head, expected, aliases, audit):
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, ast.AnnAssign):
        targets, value = ([node.target] if node.simple else []), node.value
    else:
        return True
    return not (
        len(targets) == 1
        and isinstance(targets[0], ast.Name)
        and isinstance(call.func, ast.Name)
        and targets[0].id == head
        and isinstance(value, (ast.Name, ast.Attribute))
        and audit._resolved_ast_name(value, aliases) == expected
    )


def _sanitizer_path_overlaps(path, attribute, expected):
    changed = path if attribute == "*" else path + "." + attribute
    return (
        changed == expected
        or expected.startswith(changed + ".")
        or changed.startswith(expected + ".")
    )


def _sanitizer_stock_provider_helpers(finite_capture) -> bool:
    return (
        getattr(finite_capture.finite_provider_mutation_index, "__module__", None)
        == "factoryline.finite_capture"
        and getattr(finite_capture._local_provider_events, "__module__", None)
        == "factoryline.finite_capture"
        and getattr(finite_capture._provider_mutation_facts, "__module__", None)
        == "factoryline.finite_capture"
        and getattr(finite_capture._foreign_provider_mutation_facts, "__module__", None)
        == "factoryline.finite_capture"
        and getattr(
            finite_capture._foreign_provider_batch_aggregate, "__module__", None
        )
        == "factoryline.finite_capture"
    )


def _sanitizer_foreign_mutated(
    finite_capture,
    module,
    nodes,
    aliases,
    audit_ns,
    capture_pred,
    expected,
    alias_reader,
) -> bool:
    context = getattr(module, "_security_source_context", None)
    current_hash = getattr(module, "_oracle_source_sha256", None)
    if (
        isinstance(context, tuple)
        and len(context) == 2
        and current_hash
        and isinstance(context[1], dict)
    ):
        from .review_integrity import foreign_import_absent

        if foreign_import_absent(
            module,
            context[1],
            expected.partition(".")[0],
            alias_reader,
            audit_ns._resolved_ast_name,
        ):
            return False
        # Since F(capture_predicate) is a subset of F(None), a clean unpredicated
        # batch aggregate proves no foreign sibling file can overlap `expected`.
        fast_foreign = finite_capture._foreign_provider_batch_aggregate(
            module,
            context[1],
            current_hash,
            audit_ns,
            aliases,
            alias_reader,
            None,
            None,
            None,
            (),
            expected.partition(".")[0] or None,
        )
        if fast_foreign is not None and not any(
            _sanitizer_path_overlaps(path, attribute, expected)
            for path, attribute in fast_foreign
        ):
            return False
    foreign_facts = finite_capture._foreign_provider_mutation_facts(
        nodes,
        aliases,
        audit_ns,
        capture_pred,
        None,
        None,
        (),
        expected.partition(".")[0],
    )
    return any(
        _sanitizer_path_overlaps(path, attribute, expected)
        for path, attribute in foreign_facts
    )


def _sanitizer_provider_mutated(module, call, aliases, expected, head, audit):
    from . import finite_capture

    nodes, parents = tree_index(module)
    audit_ns = SimpleNamespace(_resolved_ast_name=audit._resolved_ast_name)

    def capture_pred(node):
        return _sanitizer_capture_allowed(node, call, head, expected, aliases, audit)

    if not _sanitizer_stock_provider_helpers(finite_capture):
        mutations = finite_capture.finite_provider_mutation_index(
            nodes,
            aliases,
            audit_ns,
            parents,
            capture_predicate=capture_pred,
            foreign_root=expected.partition(".")[0],
        )
        return any(
            _sanitizer_path_overlaps(path, attribute, expected)
            for path, attribute in mutations
        )
    events, bindings = finite_capture._local_provider_events(
        nodes, parents, aliases, audit_ns, capture_pred, None
    )
    local_facts = set()
    finite_capture._provider_mutation_facts(
        events, aliases, audit_ns, parents, bindings, local_facts, capture_pred, None
    )
    if any(
        _sanitizer_path_overlaps(path, attribute, expected)
        for path, attribute in local_facts
    ):
        return True
    return _sanitizer_foreign_mutated(
        finite_capture,
        module,
        nodes,
        aliases,
        audit_ns,
        capture_pred,
        expected,
        audit._security_aliases,
    )


def sanitizer_provider_unchanged(call, aliases, expected, module_for):
    """Reuse a cached provider mutation index for guards in one captured AST."""
    from . import review_audits as audit
    from .review_integrity import _security_flow_bindings

    module = module_for(getattr(call, "_security_lexical_scope", None))
    if module is None:
        return False
    flow, _ = _security_flow_bindings(call, aliases)
    name = audit._name(call.func)
    head, _, tail = name.partition(".")
    if flow.get(head, "") + ("." + tail if tail else "") != expected:
        return False
    key = (expected, name, tuple(sorted(aliases.items())))
    cache = getattr(module, "_security_sanitizer_provider_cache", {})
    if key not in cache:
        cache[key] = _sanitizer_provider_mutated(
            module, call, aliases, expected, head, audit
        )
        module._security_sanitizer_provider_cache = cache
    return not cache[key]


def _sql_execute_call(call):
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "execute"
    )


def unsafe_sql_driver(
    call,
    requests,
    parameters,
    aliases,
    connection_names,
    cursor_names,
    scoped_aliases,
    resolve_call,
    proven_cursor,
    is_tainted,
):
    """Return the proven driver only when its SQL statement is request-tainted."""
    from .captured_security_audit import captured_sql_statement_text_closed

    driver = sql_sink_driver(
        call,
        aliases,
        connection_names,
        cursor_names,
        scoped_aliases,
        resolve_call,
    )
    if driver is None and _sql_execute_call(call) and call.args:
        driver = proven_cursor(call.func.value)
    if driver is None:
        return None
    query = sql_statement_argument(call, driver, aliases, resolve_call)
    if is_tainted(query, requests, parameters, aliases):
        if not captured_sql_statement_text_closed(call, query, driver):
            return driver
    return None


def scoped_unsafe_sql_driver(
    call,
    requests,
    parameters,
    aliases,
    connection_names,
    cursor_names,
    scope_aliases_for,
    resolve_call,
    helpers,
    cursor_driver,
    helper_call,
    is_tainted,
):
    """Apply scoped aliases before resolving a request-tainted SQL sink."""
    if not _sql_execute_call(call):
        return None
    scope = getattr(call, "_security_lexical_scope", None)
    statement = getattr(call, "_security_flow_statement", None)
    return unsafe_sql_driver(
        call,
        requests,
        parameters,
        aliases,
        connection_names,
        cursor_names,
        scope_aliases_for(scope, aliases, statement),
        resolve_call,
        lambda receiver: _proven_sql_cursor(
            receiver,
            aliases,
            connection_names,
            cursor_names,
            helpers,
            cursor_driver,
            helper_call,
        ),
        is_tainted,
    )


def _proven_sql_cursor(
    receiver,
    aliases,
    connection_names,
    cursor_names,
    helpers,
    cursor_driver,
    helper_call,
):
    return cursor_driver(
        receiver, aliases, connection_names, cursor_names, helpers
    ) or helper_call(receiver, "cursor", aliases, helpers)


def sql_sink_driver(
    call, aliases, connection_names, cursor_names, scope_aliases, resolve_call
):
    """Resolve a supported execute receiver to its proven SQL driver."""
    if not _sql_execute_call(call):
        return None
    receiver = call.func.value
    driver = sql_cursor_driver(
        receiver, aliases, cursor_names, scope_aliases, resolve_call
    )
    if driver:
        return driver
    driver = sql_connection_driver(
        receiver, aliases, connection_names, scope_aliases, resolve_call
    )
    return driver if driver in {"sqlite3", "psycopg", "sqlalchemy"} else None


def sql_statement_argument(call, driver, aliases, resolve_call):
    """Unwrap only SQLAlchemy text() around the SQL statement argument."""
    names = {
        "psycopg": ("query",),
        "psycopg2": ("query",),
        "django": ("sql",),
        "sqlalchemy": ("statement",),
        "mysql.connector": ("operation",),
        "sql": ("operation", "query", "statement", "sql"),
    }
    statement = bound_sink_argument(call, 0, names.get(driver, ()))
    if (
        driver == "sqlalchemy"
        and isinstance(statement, ast.Call)
        and resolve_call(statement, aliases)
        in {"sqlalchemy.text", "sqlalchemy.sql.text"}
        and statement.args
    ):
        return statement.args[0]
    return statement


def _sqlalchemy_connect(node, scope, statement, aliases, resolve_call):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "connect"
        and isinstance(node.func.value, ast.Name)
        and _sqlalchemy_engine_bound(
            node.func.value.id, scope, statement, aliases, resolve_call
        )
    )


def sqlalchemy_with_connection_targets(statement, aliases, scope, resolve_call):
    """Return `with engine.connect() as conn` targets backed by create_engine."""
    if not isinstance(statement, (ast.With, ast.AsyncWith)):
        return ()
    targets = []
    for item in statement.items:
        expression = item.context_expr
        target = item.optional_vars
        if isinstance(target, ast.Name) and _sqlalchemy_connect(
            expression, scope, statement, aliases, resolve_call
        ):
            targets.append(target.id)
    return tuple(targets)


def _sqlalchemy_engine_bound(name, scope, before, aliases, resolve_call):
    """Prove a straight-line create_engine assignment visible at this with."""
    from .review_audits import _bound_names

    current = scope
    anchor = before
    while isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if name in getattr(current, "_security_parameter_names", set()):
                return False
            local = set(getattr(current, "_security_local_names", set()))
            if name in local:
                if anchor not in current.body:
                    return False
                return _sqlalchemy_assignment_before(
                    name, current.body, anchor, aliases, resolve_call
                )
            if anchor not in current.body or any(
                name in _bound_names(statement)
                for statement in current.body[: current.body.index(anchor)]
            ):
                return False
            anchor = current
        else:
            if anchor not in current.body:
                return False
            return _sqlalchemy_assignment_before(
                name, current.body, anchor, aliases, resolve_call
            )
        current = getattr(current, "_security_parent_scope", None)
    return False


def _sqlalchemy_assignment_before(name, body, stop, aliases, resolve_call):
    from .review_audits import _bound_names

    proven = False
    for statement in body:
        if statement is stop:
            break
        value = getattr(statement, "value", None)
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
            if isinstance(statement, ast.AnnAssign)
            else []
        )
        direct_binding = (
            len(targets) == 1
            and isinstance(targets[0], ast.Name)
            and targets[0].id == name
        )
        if direct_binding:
            proven = (
                isinstance(value, ast.Call)
                and resolve_call(value, aliases) == "sqlalchemy.create_engine"
            )
            continue
        if name in _bound_names(statement):
            proven = False
    return proven


def sql_sink_label(call, driver):
    """Return descriptive, driver-specific SQL sink facts."""
    return f"{driver}.execute"


def sql_injection_finding(make_finding, relative, call, driver):
    """Build a driver-specific SQL injection finding."""
    return make_finding(
        "SECURITY_SQL_INJECTION",
        relative,
        call,
        f"Interpolated SQL reaches a proven {driver} sink without parameter binding.",
        "HIGH",
        call=sql_sink_label(call, driver),
    )


def bind_project_contracts(root, snapshots, contexts, edges, resolved_imports=None):
    """Resolve direct local imported bases from the already hash-bound snapshots."""
    validate_paths = None
    if not resolved_imports:
        from .context_efficiency import _capture_import_table
        from .review_audits import _oracle_imports

        eligible = {p.resolve(): p for p in snapshots}
        # The bounded shared view can overflow on large repositories. Keep
        # fallback probes local to this pass and recheck misses as well as hits.
        resolved_imports, validate_paths = _capture_import_table(
            root, snapshots, eligible, _oracle_imports, with_initializers=True
        )
    _bind_resolved_contracts(root, snapshots, contexts, edges, resolved_imports)
    if validate_paths is not None:
        validate_paths()


def project_contract_helpers():
    """Include every contract resolver in process-local cache identity."""
    from .atomic_review_audit import (
        _append_ast_children_fast,
        _file_contract_targets,
        fast_stable_import_index,
        record_prefetched_tree,
        scan_prefetched_trees,
        select_contract_candidates,
        take_prefetched_tree,
    )

    return (
        exec_sensor,
        literal_exec_rejected,
        bind_project_contracts,
        _bind_resolved_contracts,
        select_contract_candidates,
        _file_contract_targets,
        fast_stable_import_index,
        _append_ast_children_fast,
        record_prefetched_tree,
        scan_prefetched_trees,
        take_prefetched_tree,
        _capture_project_imports,
        _project_import_views,
        _bind_file_contracts,
        _bind_imported_base,
        _stable_import_index,
        _stable_import_contract,
        _track_import_binding,
        _declared_stub_method,
        _concrete_contract_method,
        _shadowed_error,
        _stable_base_contract,
        _contract_body_nodes,
        _placeholder_statement,
        _unsafe_project_bases,
        _function_rebinds_module_getattr,
        _scope_binds_name,
        _scope_statement_binds_name,
        _walk_scope_nodes,
        bound_snapshots,
        _BoundSourceBytes.get,
        _BoundSourceBytes.__init__,
    )


def _declared_typecheck_sources(
    root,
    files,
    read_bytes,
    local_file,
    relative_path,
    source_error,
    max_bytes,
    max_paths,
):
    """Bind supported declared type-check scopes; unknown ty inputs earn no credit."""
    identity = {
        "path": "pyproject.toml",
        "state": "missing",
        "ty": {"state": "missing"},
    }
    bindings = []
    try:
        config = local_file(root, "pyproject.toml")
        size = config.stat().st_size
        if size > max_bytes:
            identity["state"] = "oversized"
            identity["bytes"] = size
            return set(), [], identity, False
        data = read_bytes(root, "pyproject.toml")
        digest = sha256(data).hexdigest()
        identity.update(state="read", bytes=len(data), sha256=digest)
        bindings = [{"path": "pyproject.toml", "sha256": digest, "bytes": len(data)}]
        tools = tomllib.loads(data.decode("utf-8")).get("tool", {})
        declared, pyright = (
            tools.get("mypy", {}).get("files", []),
            tools.get("pyright", {}).get("include", []),
        )
        if not isinstance(pyright, list):
            return set(), bindings, identity, True
        declared = declared + pyright if isinstance(declared, list) else declared
        if not isinstance(declared, list) or len(declared) > max_paths:
            return set(), bindings, identity, True
        roots = [root / relative_path(item) for item in declared]
        if any(not target.resolve().is_relative_to(root.resolve()) for target in roots):
            return set(), bindings, identity, False
        ty_sources, ty_identity, cacheable = _ty_sources(
            root,
            files,
            tools.get("ty"),
            read_bytes,
            local_file,
            source_error,
            max_bytes,
            max_paths,
        )
        identity["negative_typecheck_selected"] = _ty_negative_expectation_sources(
            root, files, tools.get("pyright"), local_file, source_error, max_paths
        )
        identity["ty"] = ty_identity
        if ty_identity.get("invocation"):
            bindings.append(ty_identity["invocation"])
        bindings.extend(ty_identity.get("ignore_files", []))
        selected = {
            path
            for path in files
            if (
                path in roots
                or not (path.name.startswith("test_") or path.name.endswith("_test.py"))
            )
            and any(path == target or path.is_relative_to(target) for target in roots)
        }
        return selected, bindings, identity, cacheable
    except source_error as exc:
        if getattr(exc, "code", None) == "E_SOURCE_MISSING":
            identity["ty"] = {"state": "missing"}
            return set(), [], identity, True
        identity.update(state="unreadable", ty={"state": "unknown"})
        return set(), [], identity, False
    except (OSError, ValueError, UnicodeError, AttributeError, TypeError):
        identity.update(state="unreadable", ty={"state": "unknown"})
        return set(), bindings, identity, False


def _ty_negative_expectation_sources(
    root, files, config, local_file, source_error, limit
):
    """Select explicit negative-error checks; alternate checker configs earn no credit."""
    if not isinstance(config, dict) or config.get("extends"):
        return []
    report = config.get("reportUnnecessaryTypeIgnoreComment")
    if report is not True and report != "error":
        return []
    if config.get("enableTypeIgnoreComments", True) is not True:
        return []
    for name in ("pyrightconfig.json", "basedpyrightconfig.json"):
        try:
            local_file(root, name)
        except source_error as exc:
            if getattr(exc, "code", None) != "E_SOURCE_MISSING":
                return []
            continue
        return []
    included = _ty_paths(root, config.get("include"), limit)
    excluded = _ty_paths(root, config.get("exclude", []), limit)
    ignored = _ty_paths(root, config.get("ignore", []), limit)
    if included is None or excluded is None or ignored is None:
        return []
    return sorted(
        path.relative_to(root).as_posix()
        for path in _ty_selected_paths(root, files, included, excluded + ignored, {})
    )


def _ty_sources(
    root, files, config, read_bytes, local_file, source_error, limit, max_paths
):
    if config is None:
        return set(), {"state": "missing"}, True
    state = {"state": "unknown"}
    try:
        override = _ty_external_config_state(root)
        if override:
            return set(), override, False
        invocation = _ty_invocation_profile(
            root, read_bytes, local_file, source_error, limit
        )
        if invocation is None:
            return set(), state, True
        git_identity, global_ignore_safe = _ty_global_git_configuration(limit)
        if not global_ignore_safe:
            return set(), {"state": "unknown", "git_config": git_identity}, False
        scope = _ty_config_scope(root, config, max_paths)
        if scope is None:
            return set(), state, True
        includes, excludes, rules, include_paths, exclude_paths = scope
        rule_state = _ty_assertion_rules(rules)
        if rule_state is None:
            return set(), state, True
        if not rule_state:
            return set(), {"state": "disabled", "rules": rules}, True
        ignore_identity, ignored = _ty_ignored_paths(
            root, files, read_bytes, local_file, source_error, limit
        )
        if ignored is None:
            return set(), {**state, "ignore_files": ignore_identity}, False
        selected = _ty_selected_paths(
            root, files, include_paths, exclude_paths, ignored
        )
        return (
            selected,
            {
                "state": "selected",
                "selected": sorted(
                    path.relative_to(root).as_posix() for path in selected
                ),
                "include": [
                    path.relative_to(root).as_posix() for path in include_paths
                ],
                "exclude": [
                    path.relative_to(root).as_posix() for path in exclude_paths
                ],
                "rules": rules,
                "invocation": invocation,
                "ignore_files": ignore_identity,
                "git_config": git_identity,
            },
            True,
        )
    except (OSError, ValueError, UnicodeError, TypeError, configparser.Error):
        return set(), state, False


def _ty_invocation_profile(root, read_bytes, local_file, source_error, limit):
    try:
        path = local_file(root, "tox.ini")
        if path.stat().st_size > limit:
            return None
        data = read_bytes(root, "tox.ini")
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(data.decode("utf-8"))
        if any(
            parser.has_option(section, option)
            for section in parser.sections()
            for option in (
                "changedir",
                "setenv",
                "commands_pre",
                "commands_post",
            )
        ):
            return None
        if not _ty_safe_passenv(parser):
            return None
        commands = [
            command.strip()
            for section in parser.sections()
            for command in parser.get(section, "commands", fallback="").splitlines()
            if re.search(r"\bty\s+check\b", command)
        ]
        if not commands or any(command != "ty check" for command in commands):
            return None
        return {
            "path": "tox.ini",
            "sha256": sha256(data).hexdigest(),
            "bytes": len(data),
            "command": "ty check",
        }
    except source_error:
        return None
    except (OSError, UnicodeError, configparser.Error):
        return None


def _ty_safe_passenv(parser):
    """Accept only explicitly named non-checker environment passthroughs."""
    return all(
        name in {"PYTEST_ADDOPTS", "FORCE_COLOR", "CI"}
        for section in parser.sections()
        for line in parser.get(section, "passenv", fallback="").splitlines()
        for name in line.split()
        if not line.lstrip().startswith("#")
    )


def _ty_external_config_state(root):
    user = Path(os.environ.get("APPDATA", Path.home() / ".config")) / "ty" / "ty.toml"
    if (
        os.environ.get("TY_CONFIG_FILE")
        or user.is_file()
        or (root / "ty.toml").exists()
    ):
        return {"state": "unknown", "config_override": True}
    return None


def _ty_config_scope(root, config, limit):
    if not isinstance(config, dict) or set(config) - {"src", "rules", "terminal"}:
        return None
    src = config.get("src")
    if not isinstance(src, dict) or set(src) - {
        "include",
        "exclude",
        "respect-ignore-files",
    }:
        return None
    if src.get("respect-ignore-files", True) is not True:
        return None
    includes, excludes = src.get("include"), src.get("exclude", [])
    include_paths, exclude_paths = (
        _ty_paths(root, includes, limit),
        _ty_paths(root, excludes, limit),
    )
    rules = config.get("rules", {})
    if include_paths is None or exclude_paths is None or not include_paths:
        return None
    if not isinstance(rules, dict):
        return None
    return includes, excludes, rules, include_paths, exclude_paths


def _ty_assertion_rules(rules):
    known = {
        "missing-type-argument",
        "missing-override-decorator",
        "type-assertion-failure",
        "assert-type-unspellable-subtype",
    }
    names = ("type-assertion-failure", "assert-type-unspellable-subtype")
    if set(rules) - known:
        return None
    if any(rules.get(name) == "ignore" for name in names):
        return False
    if any(rules.get(name) not in (None, "error", "warn") for name in names):
        return None
    return True


def _ty_selected_paths(root, files, includes, excludes, ignored):
    return {
        path
        for path in files
        if any(path == target or path.is_relative_to(target) for target in includes)
        and not any(
            path == target or path.is_relative_to(target) for target in excludes
        )
        and not _ty_default_excluded(path.relative_to(root))
        and not ignored.get(path, False)
    }


def _static_type_edges(root, sources, config_bindings, ty_sources=None):
    """Describe declared static-type scopes without implying checker execution."""
    ty_sources = ty_sources or set()
    return [
        {
            "caller": path.relative_to(root).as_posix(),
            "target": binding["path"],
            "kind": "static_type_configuration",
            "symbol": "type_checker.sources",
            "strength": "declared",
            "execution_state": "NOT_VERIFIED",
            **({"checker": "ty"} if path in ty_sources else {}),
            "sha256": binding["sha256"],
        }
        for path in sorted(sources)
        for binding in config_bindings
    ]


def _ty_paths(root, values, limit):
    if not isinstance(values, list) or len(values) > limit:
        return None
    result = []
    for value in values:
        if (
            not isinstance(value, str)
            or not value
            or any(char in value for char in "*?[]!")
        ):
            return None
        path = Path(value)
        if path.is_absolute() or ".." in path.parts:
            return None
        target = (root / path).resolve()
        if not target.is_relative_to(root.resolve()):
            return None
        result.append(target)
    return result


def _ty_default_excluded(path):
    return any(
        part
        in {".git", ".venv", "venv", "__pycache__", "site-packages", "dist-packages"}
        for part in path.parts
    )


def _ty_global_git_configuration(limit):
    names = (
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    )
    if any(os.environ.get(name) for name in names):
        return {"state": "environment_override"}, False
    home = Path.home()
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    program_files = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
    paths = (
        home / ".gitconfig",
        xdg / "git" / "config",
        program_files / "Git" / "etc" / "gitconfig",
    )
    rows = []
    for path in dict.fromkeys(paths):
        if not path.is_file():
            continue
        if path.is_symlink() or path.stat().st_size > limit:
            return {"state": "unknown"}, False
        data = path.read_bytes()
        parser = configparser.RawConfigParser(strict=False, interpolation=None)
        parser.read_string(data.decode("utf-8"))
        if any(
            section == "include" or section.startswith("include ")
            for section in parser.sections()
        ):
            return {"state": "include"}, False
        if parser.has_option("core", "excludesfile"):
            return {"state": "global_ignore_configured"}, False
        rows.append({"source": "git_config", "sha256": sha256(data).hexdigest()})
    return {"state": "read", "files": rows}, True


def _ty_ignored_paths(root, files, read_bytes, local_file, source_error, limit):
    parsed, hashes, ignored = {}, {}, {}
    for path in files:
        ignored[path] = _ty_path_is_ignored(
            path, root, parsed, hashes, read_bytes, local_file, source_error, limit
        )
        if ignored[path] is None:
            return [], None
    return [hashes[name] for name in sorted(hashes)], ignored


def _ty_path_is_ignored(
    path, root, parsed, hashes, read_bytes, local_file, source_error, limit
):
    relative = path.relative_to(root)
    directories = [
        Path(*relative.parts[:index]) for index in range(len(relative.parts))
    ]
    directories.append(Path(*relative.parts[:-1]))
    for directory in directories:
        names = [directory / name for name in (".ignore", ".gitignore")]
        if not directory.parts:
            names.append(Path(".git/info/exclude"))
        for candidate in names:
            name = candidate.as_posix()
            if name not in parsed:
                parsed[name] = _ty_ignore_file_patterns(
                    root, name, read_bytes, local_file, source_error, limit, hashes
                )
            patterns = parsed[name]
            if patterns is None:
                return None
            if _ty_matches_ignore(path.relative_to(root / directory), patterns):
                return True
    return False


def _ty_ignore_file_patterns(
    root, name, read_bytes, local_file, source_error, limit, hashes
):
    try:
        path = local_file(root, name)
        if path.stat().st_size > limit:
            return None
        data = read_bytes(root, name)
    except source_error as exc:
        return [] if getattr(exc, "code", None) == "E_SOURCE_MISSING" else None
    except OSError:
        return None
    patterns = _ty_parse_ignore_lines(data)
    if patterns is not None:
        hashes[name] = {
            "path": name,
            "sha256": sha256(data).hexdigest(),
            "bytes": len(data),
        }
    return patterns


def _ty_parse_ignore_lines(data):
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeError:
        return None
    patterns = []
    for line in lines:
        pattern = line.strip()
        if not pattern or pattern.startswith("#"):
            continue
        if (
            pattern.startswith("!")
            or "\\" in pattern
            or any(c in pattern for c in "?[]")
        ):
            return None
        value = pattern.lstrip("/").rstrip("/")
        if not value or (
            "*" in value
            and not (
                value.count("*") == 1
                and "/" not in value
                and (value.startswith("*.") or value.endswith("*"))
            )
        ):
            return None
        patterns.append(pattern)
    return patterns


def _ty_matches_ignore(relative, patterns):
    for pattern in patterns:
        anchored, directory = pattern.startswith("/"), pattern.endswith("/")
        value = pattern.strip("/")
        parts = relative.parts[:-1] if directory else relative.parts
        if not anchored and "/" not in value:
            matched = any(fnmatchcase(part, value) for part in parts)
        else:
            prefix = value.split("/")
            matched = len(parts) >= len(prefix) and all(
                fnmatchcase(part, expected) for part, expected in zip(parts, prefix)
            )
        if matched:
            return True
    return False


def _ty_assertion_provider_mutated(module, aliases):
    """Reject writes to canonical assertion-provider attributes anywhere in scope."""
    return (
        any(
            isinstance(item, ast.Attribute)
            and isinstance(item.ctx, (ast.Store, ast.Del))
            and item.attr == "assert_type"
            and isinstance(item.value, ast.Name)
            and aliases.get(item.value.id) in {"typing", "typing_extensions"}
            for item in ast.walk(module)
        )
        if module is not None
        else True
    )


# Native database context is a static projection only.  Its cache stores canonical
# JSON bytes (never parser objects or source text) so callers cannot mutate entries.
_DB_CACHE: dict[str, bytes] = {}
_DB_CACHE_ORIGINAL = _DB_CACHE


def _database_prefetch_available():
    from . import context_protocol_audit as cache

    return (
        cache.disk_runtime_clean(_DB_CACHE, _DB_CACHE_ORIGINAL)
        and cache._namespace_dir("db", create=True) is not None
    )


_DB_CACHE_BYTES = 0
_DB_CACHE_LOCK = threading.RLock()
_DB_LOG_FILTER_LOCK = threading.RLock()
_DB_EXTRACTOR_ID = "native-db-v1"
_DB_SIGNALS = (b"sqlalchemy", b"sqlite3", b"psycopg", b"alembic")


def _nested_async_runner_invocations(test, definitions, targets, aliases):
    """Delegate async invocation proof to the bounded source-analysis helpers."""
    from .context_efficiency import _nested_async_runner_invocations as prove

    return prove(test, definitions, targets, aliases)


def _mock_scope_binding(nodes, name, endpoint, aliases):
    """Recognize an unchanged local mock-constructor binding."""
    from . import review_audits as audit

    endpoint_line = endpoint.lineno
    return any(
        isinstance(statement, (ast.Assign, ast.AnnAssign))
        and statement.lineno < endpoint_line
        and audit._in_current_test_body(statement)
        and audit._mock_constructor_binding(statement, name, aliases)
        and not audit._name_rebound(nodes, name, 0, statement.lineno)
        and not audit._name_rebound(nodes, name, statement.lineno, endpoint_line)
        for statement in nodes
    )


def _read_oracle_input_row(
    root,
    path,
    source_reader,
    safe_local_file,
    measure_hash,
    hash_bytes,
    runtime_error,
    max_bytes,
):
    relative = path.relative_to(root).as_posix()
    try:
        if path.is_symlink():
            return path, relative, "symlink", None, None, None
        resolved = safe_local_file(root, relative)
        initial = os.lstat(resolved)
        if initial.st_size > max_bytes:
            return (
                path,
                relative,
                "oversized_init",
                int(initial.st_size),
                int(initial.st_mtime_ns),
                None,
            )
        data = source_reader(root, relative)
        if len(data) > max_bytes:
            return path, relative, "oversized_read", len(data), None, None
        digest = measure_hash("source_hash", hash_bytes, data)
        return path, relative, "read", len(data), digest, data
    except (OSError, SyntaxError, UnicodeError, runtime_error):
        return path, relative, "unreadable", None, None, None


def _oracle_source_inputs(
    root,
    files,
    source_reader,
    safe_local_file,
    measure_hash,
    hash_bytes,
    runtime_error,
    max_bytes,
    retention_limit,
):
    """Read and bind a bounded oracle manifest through caller-owned safe I/O."""
    from .worker_budget import optimal_worker_count, ordered_work

    def _read_one(path):
        return _read_oracle_input_row(
            root,
            path,
            source_reader,
            safe_local_file,
            measure_hash,
            hash_bytes,
            runtime_error,
            max_bytes,
        )

    workers = optimal_worker_count(items=len(files), cap=8) if len(files) >= 16 else 1
    rows = ordered_work(_read_one, files, workers, batch_size=4)
    source_bytes, bindings, manifest = {}, [], []
    cacheable, retained_bytes, retain_source_bytes = True, 0, True
    for path, relative, state, size_val, extra, data in rows:
        if state == "symlink":
            manifest.append({"path": relative, "state": "symlink"})
            cacheable = False
        elif state == "oversized_init":
            manifest.append(
                {
                    "path": relative,
                    "state": "oversized",
                    "bytes": size_val,
                    "mtime_ns": extra,
                }
            )
            cacheable = False
        elif state == "oversized_read":
            manifest.append({"path": relative, "state": "oversized", "bytes": size_val})
            cacheable = False
        elif state == "read":
            manifest.append(
                {
                    "path": relative,
                    "state": "read",
                    "bytes": size_val,
                    "sha256": extra,
                }
            )
            bindings.append({"path": relative, "sha256": extra, "bytes": size_val})
            if retain_source_bytes and retained_bytes + size_val <= retention_limit:
                source_bytes[path] = data
                retained_bytes += size_val
            else:
                source_bytes.clear()
                retain_source_bytes = False
        else:
            manifest.append({"path": relative, "state": "unreadable"})
            cacheable = False
    manifest.sort(key=lambda item: item["path"])
    return source_bytes, bindings, manifest, cacheable


def _oracle_source_snapshots(
    root,
    files,
    source_bytes,
    source_reader,
    measure_parse,
    runtime_error,
    max_bytes,
):
    """Parse bounded retained oracle inputs while preserving their exact byte identity."""
    from .atomic_review_audit import take_prefetched_tree
    from .runtime_audit_stateful import remember_import_roots
    from .credential_role_constructor_provider import (
        _STOCK_AST_PARSE,
        _STOCK_MEASURE_PARSE,
    )

    stock_parse_ok = (
        ast.parse is _STOCK_AST_PARSE and measure_parse is _STOCK_MEASURE_PARSE
    )
    snapshots = {}
    for path in files:
        try:
            data = source_bytes.get(path)
            if data is None:
                relative = path.relative_to(root).as_posix()
                data = source_reader(root, relative)
                if len(data) > max_bytes:
                    continue
            digest = sha256(data).hexdigest()
            reused = take_prefetched_tree(path, data, digest, stock_parse_ok)
            if reused is not None:
                _clear_analysis_sidecars(reused, enroll=True)
                tree = measure_parse(lambda *a, **k: reused, data, root, path)
            else:
                tree = measure_parse(ast.parse, data, root, path)
            tree._oracle_source_lines = data.decode("utf-8").splitlines()
            tree._oracle_source_sha256 = digest
            for node in tree.body:
                node._oracle_layout = None
            if reused is None:
                if stock_parse_ok:
                    remember_import_roots(tree, data, digest)
                for node in fast_ast_nodes(tree):
                    node.__dict__["_scan_bound_names"] = None
            _db_register_clean_tree(tree)
            snapshots[path] = tree
        except (OSError, SyntaxError, UnicodeError, runtime_error):
            continue
    return snapshots


def _clear_analysis_sidecars(tree, *, enroll=False):
    """Remove transient oracle and security annotations before tree reuse."""
    preserved = {"_oracle_source_lines", "_oracle_source_sha256"}
    prefixes = ("_oracle_", "_scan_", "_security_", "_implementation_", "_db_")
    ast_cls, list_cls = ast.AST, list
    pending = [tree]
    while pending:
        node = pending.pop()
        ndict = node.__dict__
        for field in node._fields:
            val = ndict.get(field)
            if type(val) is list_cls:
                for item in val:
                    if isinstance(item, ast_cls):
                        pending.append(item)
            elif isinstance(val, ast_cls):
                pending.append(val)
        for name in tuple(ndict):
            if name[:1] == "_" and name.startswith(prefixes) and name not in preserved:
                del ndict[name]
        if enroll:
            ndict["_scan_bound_names"] = None


def database_structure(
    sources: dict[str, bytes],
    dialect: str = "postgres",
    snapshots: dict | None = None,
    migration_order: list[str] | None = None,
) -> dict:
    """Build a bounded projection; caller snapshots are ignored and gaps stay explicit."""
    return _database_structure(sources, dialect, migration_order)


def _database_context_discovery(
    root, paths, gaps, python_gaps, python_inventory, selected, database_signals
):
    return {
        "sql_files": len(paths),
        "paths": paths,
        "configuration_present": (root / "factory.database.json").exists()
        or (root / "factory.database.json").is_symlink(),
        "inventory_complete": not any(
            "discovery" in gap or "limit" in gap for gap in gaps
        )
        and not python_gaps,
        "python_sources_complete": not python_gaps,
        "python_sources_discovered": len(python_inventory or []),
        "python_sources_selected": sum(
            path.lower().endswith(".py") for path in selected
        ),
        "source_selection": "all_retained_python_when_database_signaled"
        if database_signals
        else "not_applicable",
    }


def _database_python_inventory_gaps(python_inventory):
    if python_inventory is None:
        return ["database_python_inventory_unverified"]
    gaps = []
    for item in python_inventory:
        path = item.get("path", "")
        state = item.get("state")
        if state != "read":
            gaps.append(f"database_python_source_{state or 'unverified'}:{path}")
        elif not item.get("retained"):
            gaps.append(f"database_python_source_retention_limit:{path}")
    return gaps


def _empty_database_projection():
    return {
        "status": "NOT_APPLICABLE",
        "gaps": [],
        "tables": [],
        "queries": [],
        "operations": [],
        "source_manifest": [],
    }


def _db_streamed_sources(
    root, inventory, read_source, snapshots, *, defer_parse=False, expected_digests=None
):
    """Examine files whose bytes were not kept, holding one file's bytes at a time.

    The projection needs only a parsed tree, a digest and a size for Python. A
    file that changed or cannot be read, decoded or parsed keeps its row and gap.
    """

    streamed = SimpleNamespace(files={}, trees={}, deferred={}, signaled=False)
    rows = []
    for row in inventory or ():
        path = row.get("path", "")
        if row.get("state") == "read" and not row.get("retained"):
            try:
                raw = read_source(root, path)
                text = raw.decode("utf-8", errors="strict")
                digest = sha256(raw).hexdigest()
                if (
                    expected_digests is not None
                    and expected_digests.get(path) != digest
                ):
                    raise ValueError("source changed during the scan")
                reviewed = service_boundaries._db_adapter_path(path)
                tree = None if reviewed else (snapshots or {}).get(root / path)
                if isinstance(tree, ast.Module):
                    if getattr(tree, "_oracle_source_sha256", None) != digest:
                        raise ValueError("source changed during the scan")
                    streamed.trees[path] = tree
                elif defer_parse and not reviewed:
                    streamed.deferred[path] = digest
                else:
                    tree = ast.parse(text, filename=path)
                    _db_register_clean_tree(tree)
                    streamed.trees[path] = tree
            except (OSError, RuntimeError, SyntaxError, ValueError, MemoryError):
                rows.append(row)
                continue
            if reviewed:
                normalized = sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
                tree._db_adapter_source = digest, normalized
            streamed.files[path] = (digest, len(raw))
            streamed.signaled |= any(signal in raw for signal in _DB_SIGNALS)
            row = {**row, "retained": True}
        rows.append(row)
    return streamed, None if inventory is None else rows


def _sqlite_import_safe(call, imports, drivers):
    name = getattr(call.func, "id", None) or getattr(call.func, "attr", None)
    dynamic = name == "import_module" and "importlib" in imports
    if name != "__import__" and not dynamic:
        return True
    arg = call.args[0] if call.args else None
    if isinstance(arg, ast.JoinedStr) and arg.values:
        prefix = getattr(arg.values[0], "value", "")
        return str(prefix).endswith(".") and not str(prefix).startswith(drivers)
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return getattr(arg.left, "value", None) == "."
    value = getattr(arg, "value", None)
    return isinstance(value, str) and not value.startswith(drivers)


def _sqlite_only_sources(sources):
    files = set()
    drivers = ("sqlalchemy", "psycopg", "alembic")
    for path, raw in sources.items():
        if not any(name in raw for name in _DB_SIGNALS):
            continue
        try:
            tree = ast.parse(raw)
        except (SyntaxError, ValueError, RecursionError):
            return set()
        imports = {n.name for n in ast.walk(tree) if isinstance(n, ast.alias)}
        imports.update(
            n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        )
        if any(name and name.startswith(drivers) for name in imports):
            return set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not _sqlite_import_safe(node, imports, drivers):
                return set()
            if "sqlite3" in imports and getattr(node.func, "attr", "") == "execute":
                files.add(path)
    return files


def _sqlite_projection_confirmed(result, candidates):
    if not candidates or result.get("status") != "COMPLETE" or result["operations"]:
        return False
    queries = [item["source"] for item in result["queries"]]
    return (
        result["dialect"] == "sqlite"
        and all(source["kind"] == "sqlite_execute" for source in queries)
        and {source["path"] for source in queries} == candidates
    )


def _db_miss_or(fallback, cache_only):
    return {"_deferred_cache_miss": True} if cache_only else fallback


def _database_structure(
    sources,
    dialect,
    migration_order,
    python_trees=None,
    streamed=None,
    cache_only=False,
):
    """Project database facts, optionally reusing only invocation-owned trees."""
    from hashlib import sha256 as _sha256

    global _DB_CACHE_BYTES

    dialect_key = {"postgresql": "postgres", "sqlite3": "sqlite"}.get(dialect, dialect)
    if dialect_key not in {"postgres", "sqlite"}:
        return _db_miss_or(
            _db_result(
                "UNSUPPORTED", ["unsupported_dialect"], [], [], [], [], dialect_key
            ),
            cache_only,
        )
    manifest, inputs, gaps, sql_count = _db_inventory(sources, _sha256)
    for path, (digest, size) in (streamed or {}).items():
        manifest.append({"path": path, "sha256": digest, "size": size})
        inputs.append((path, b"", digest, "python"))  # facts come from its tree
    if streamed:
        manifest.sort(key=lambda row: row["path"])
        inputs.sort(key=lambda row: row[0])
    inputs, order_gaps, normalized_order = _db_apply_migration_order(
        inputs, migration_order
    )
    gaps.extend(order_gaps)
    if gaps:
        return _db_miss_or(
            _db_result("INCOMPLETE", gaps, manifest, [], [], [], dialect_key),
            cache_only,
        )
    parser = _db_load_parser()
    if parser is None:
        return _db_miss_or(
            _db_result(
                "UNSUPPORTED", ["parser_unavailable"], manifest, [], [], [], dialect_key
            ),
            cache_only,
        )
    sqlglot, exp, parser_version = parser
    code_identity = _db_code_identity(inspect, _sha256)
    cache_key = _db_cache_key(
        _sha256, dialect_key, manifest, parser_version, code_identity, normalized_order
    )
    cached = _db_cache_read(cache_key)
    if cached is not None:
        return cached
    if cache_only:
        return {"_deferred_cache_miss": True}
    tables, operations, queries = _db_project_sources(
        inputs, sqlglot, exp, dialect_key, python_trees, gaps
    )
    _db_migration_order_gaps(inputs, operations, normalized_order, gaps)
    _db_validate_references(tables, queries, gaps)
    _db_mark_local_schema_misses(inputs, queries, gaps, python_trees=python_trees)
    result = {
        "status": "INCOMPLETE" if gaps else "COMPLETE",
        "schema_evolution": {
            "mode": "declared_migration_order"
            if normalized_order is not None
            else "ordered_within_source_projection",
            "migration_order": normalized_order,
            "final_state": "INCOMPLETE" if gaps else "PROJECTED",
        },
        "coverage": {
            "sql_files": sql_count,
            "python_files": sum(k == "python" for _, _, _, k in inputs),
        },
        "gaps": sorted(set(gaps)),
        "dialect": dialect_key,
        "parser_identity": "sqlglot/" + parser_version,
        "extractor_identity": _DB_EXTRACTOR_ID + "/" + code_identity,
        "source_manifest": manifest,
        "tables": [tables[k] for k in sorted(tables)],
        "operations": operations,
        "queries": queries,
    }
    canonical = json.dumps(
        result, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    result["graph_digest"] = _sha256(canonical).hexdigest()
    serialized = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    _db_cache_write(cache_key, serialized)
    return json.loads(serialized)


_DB_CREATES_TABLE = re.compile(r"\bCREATE\s+(?:\w+\s+){0,4}TABLE\b", re.IGNORECASE)
_DB_SQL_COMMENT = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)


def _db_source_creates_table(raw, tree=None):
    """Check decoded literals. Keep docstrings, which can be read through __doc__."""
    try:
        nodes = fast_ast_nodes(tree if isinstance(tree, ast.Module) else ast.parse(raw))
    except (SyntaxError, ValueError, RecursionError):
        return True
    heads, inert, literals = set(), set(), []
    owners = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for node in nodes:  # Breadth first, so parents precede their expressions.
        if isinstance(node, owners) and node.body:
            heads.add(node.body[0])
        elif isinstance(node, ast.Expr) and node not in heads:
            inert.add(node.value)
        elif isinstance(node, ast.Constant) and node not in inert:
            if isinstance(node.value, str):
                literals.append(node.value)
    plain = [_DB_SQL_COMMENT.sub(" ", literal) for literal in literals]
    return bool(_DB_CREATES_TABLE.search("\n".join([*literals, *plain])))


def _db_mark_local_schema_misses(inputs, queries, gaps, *, python_trees=None):
    """Flag a query that cannot match a schema created by its own Python file."""
    unresolved = {
        gap.partition(":")[2] for gap in gaps if gap.startswith("query_table_")
    }
    if not unresolved:
        return
    pending = {}
    for query in queries:
        missing = unresolved.intersection(query["tables"])
        if missing - set(query.get("scoped_tables", {})):
            pending.setdefault(query.get("source", {}).get("path"), []).append(query)
    if not pending:
        return
    trees = python_trees or {}
    for path, raw, digest, kind in inputs:
        if kind != "python" or path not in pending:
            continue
        tree = trees.get(path)
        if getattr(tree, "_db_source_sha256", None) != digest:
            tree = None
        if _db_source_creates_table(raw, tree):
            for query in pending[path]:
                query["local_schema_miss"] = True


def _db_migration_order_gaps(inputs, operations, normalized_order, gaps):
    sql_paths = {path for path, _, _, kind in inputs if kind == "sql"}
    evolving = {
        "add_column",
        "drop_column",
        "rename_column",
        "rename_table",
        "drop_table",
        "drop_index",
    }
    cross_file_order_unknown = (
        normalized_order is None
        and len(sql_paths) > 1
        and any(item["op"] in evolving for item in operations)
    )
    if cross_file_order_unknown:
        gaps.append("cross_file_migration_order_unknown")


def _db_inventory(sources, digest_fn):
    manifest, inputs, gaps = [], [], []
    sql_count = sql_bytes = 0
    for path, raw in sorted(sources.items()):
        normalized = str(path).replace("\\", "/")
        kind = (
            "sql"
            if normalized.lower().endswith(".sql")
            else "python"
            if normalized.lower().endswith(".py")
            else None
        )
        if kind is None:
            continue
        if not isinstance(raw, bytes):
            gaps.append("invalid_source_bytes")
            continue
        digest = digest_fn(raw).hexdigest()
        manifest.append({"path": normalized, "sha256": digest, "size": len(raw)})
        inputs.append((normalized, raw, digest, kind))
        if kind == "sql":
            sql_count += 1
            sql_bytes += len(raw)
            if len(raw) > 1_000_000:
                gaps.append("source_size_limit")
    if sql_count > 256:
        gaps.append("sql_input_limit")
    if sql_bytes > 16_000_000:
        gaps.append("total_source_limit")
    return manifest, inputs, gaps, sql_count


def _db_apply_migration_order(inputs, migration_order):
    if migration_order is None:
        return sorted(inputs, key=lambda item: item[3] == "python"), [], None
    if not isinstance(migration_order, list) or any(
        not isinstance(path, str) for path in migration_order
    ):
        return inputs, ["invalid_migration_order"], None
    paths = [path.replace("\\", "/") for path in migration_order]
    sql_paths = [path for path, _, _, kind in inputs if kind == "sql"]
    gaps = []
    if len(set(paths)) != len(paths):
        gaps.append("duplicate_migration_order_path")
    if set(paths) - set(sql_paths):
        gaps.append("unknown_migration_order_path")
    if set(sql_paths) - set(paths):
        gaps.append("missing_migration_order_path")
    if gaps:
        return inputs, gaps, paths
    by_path = {path: item for item in inputs if (path := item[0]) in sql_paths}
    ordered_sql = [by_path[path] for path in paths]
    python = sorted(
        (item for item in inputs if item[3] == "python"), key=lambda item: item[0]
    )
    return ordered_sql + python, [], paths


def _db_load_parser():
    try:
        import sqlglot
        from sqlglot import exp
    except ImportError:
        return None
    return sqlglot, exp, sqlglot.__version__


_DB_CODE_IDENTITY_CACHE: dict[tuple, str] = {}
_DB_CODE_IDENTITY_LOCK = threading.Lock()


def _db_code_identity(inspect, digest_fn):
    from . import _bind_source_call, _source_call_signature
    from .credential_role_constructor_provider import _db_python_model

    helpers = (
        *_db_python_local_refactor_identity_functions(),
        *_db_context_traversal_refactor_helpers(),
        *_db_python_export_identity_functions(),
        _bind_source_call,
        _source_call_signature,
        _db_result,
        _db_inventory,
        _db_apply_migration_order,
        _db_load_parser,
        _db_code_identity,
        _db_streamed_sources,
        _db_project_sources,
        _db_module_nodes,
        fast_ast_nodes,
        _db_cache_key,
        _db_cache_read,
        _db_cache_write,
        _db_extract,
        _db_python_module_name,
        _db_python_import_module,
        _db_python_parse_modules,
        _db_python_declarations,
        _db_python_class_declaration,
        _db_python_has_unimplemented_migration,
        _db_python_export_bindings,
        _db_python_local_reexports,
        _db_python_update_module_reexports,
        _db_python_project_exports,
        _db_python_export_result,
        _db_merge_declarations,
        _db_declaration_facts,
        _db_check_column_duplicates,
        _db_validate_references,
        _db_mark_local_schema_misses,
        _db_source_creates_table,
        _db_validate_foreign_keys,
        _db_validate_queries,
        _db_read_sql,
        _db_parse_sql,
        _db_sqlite_type_tokens,
        _db_column_check_fact,
        _db_apply_column_constraint,
        _db_validate_autoincrement,
        _db_table_constraint_references,
        _db_reference_fact,
        _db_parse_sqlite,
        _db_sqlite_parse_segment,
        _db_sqlite_trigger,
        _db_trigger_condition,
        _db_trigger_expression,
        _db_trigger_column,
        _db_validate_index_columns,
        _db_index_fact,
        _DatabaseParserLogFilter,
        _db_read_python,
        _db_query_candidate,
        _db_python_symbols,
        _db_python_initial_symbols,
        _db_python_direct_module_effect,
        _db_python_reflective_module_effect,
        _db_python_contextmanagers,
        _db_python_guarded_contextmanagers,
        _db_python_context_exports,
        _db_python_witnessed_field_contexts,
        _db_python_plain_path_fields,
        _db_python_self_or_field_mutated,
        _db_python_class_witnesses,
        _db_python_constructor_arg_safe,
        _db_python_argparse_proven,
        _db_python_argparse_option,
        _db_python_argparse_origin_safe,
        _db_python_argparse_locals_safe,
        _db_python_argparse_uses_safe,
        _db_python_safe_path_default,
        _db_python_constructor_called_methods,
        _db_python_call_contexts,
        _db_python_import_before_call,
        _db_python_transfer_call,
        _db_python_closed_select,
        _db_python_context_export_stable,
        _db_python_context_path_kind,
        _db_python_sqlite_connect,
        _db_python_sqlite_path_kind,
        _db_python_private_memory,
        _db_python_check_calls,
        _db_import_bindings,
        _db_python_call,
        _db_python_resolve,
        _db_python_base_names,
        _db_python_metadata_names,
        _db_python_model,
        _db_python_duplicate_table,
        _db_python_literal,
        _db_python_column,
        _db_python_type,
        _db_python_fk,
        _db_python_query,
        _db_python_query_native,
        _sqlite_import_safe,
        _sqlite_class_schemas,
        _sqlite_schema_statement,
        _sqlite_super_execute_call,
        _guarded_schema_call,
        _db_python_escaped_receivers,
        _db_python_scope_native,
        _db_python_scope_calls_native,
        _db_python_control_flow_branches,
        _db_python_isolated_control_flow_calls_native,
        _db_python_with_scope_native,
        _db_python_with_bindings,
        _db_python_invalidate_names,
        _db_python_forget_escaped_schema,
        _db_python_invalidate_nested_bindings,
        _db_python_write_names,
        _DBPythonWriteCollector,
        _db_python_argument_names,
        _db_python_import_names,
        _db_python_target_names,
        _db_python_register_assignment,
        _db_python_connection_call,
        _db_assignment_targets,
        _db_python_execute,
        _db_python_execute_native,
        import_context._db_python_checked_call,
        _db_python_executed_statement,
        _db_python_scoped_query,
        _db_python_scoped_create,
        _db_python_sql_literal,
        _db_python_is_text_call,
        _db_python_contains_text,
        _db_python_core,
        _db_python_annotated,
        _db_python_is_mapped_annotation,
        _db_merge_python_column,
        _db_table_name,
        _db_ident,
        _db_index_name,
        _db_read_statement,
        _db_empty_table,
        _db_valid_create_items,
        _db_create_table,
        _db_column_fact,
        _db_constraint_fact,
        _db_alter,
        _db_alter_action,
        _db_rename_table,
        _db_drop_statement,
        _db_remove_column,
        _db_rename_column,
        _db_query_wildcards,
        _db_query,
        _database_structure,
    )
    from .credential_role_constructor_provider import flask_model_identity_functions

    # Bind both the imported aliases and the leaf's actual call targets.
    bound = dict.fromkeys((*helpers, *flask_model_identity_functions()))
    for owner in (
        database_context_audit,
        migration,
        runtime_audit_migration,
        service_boundaries,
        test_callback_closure,
    ):
        for name, fn in vars(owner).items():
            if name.startswith("_db_") or name in {
                "_DBPythonWriteCollector",
                "_bind_source_call",
            }:
                bound[fn] = None
    key = (
        id(inspect),
        id(digest_fn),
        id(database_structure),
        getattr(database_structure, "__code__", None),
        tuple((id(fn), getattr(fn, "__code__", None)) for fn in bound),
    )
    with _DB_CODE_IDENTITY_LOCK:
        cached = _DB_CODE_IDENTITY_CACHE.get(key)
    if cached is not None:
        return cached
    source = "".join(inspect.getsource(fn) for fn in bound)
    source += _db_python_http_stdlib_digest() or "stdlib_handler_unavailable"
    result = digest_fn(
        (inspect.getsource(database_structure) + source).encode()
    ).hexdigest()
    with _DB_CODE_IDENTITY_LOCK:
        if len(_DB_CODE_IDENTITY_CACHE) >= 8:
            _DB_CODE_IDENTITY_CACHE.clear()
        _DB_CODE_IDENTITY_CACHE[key] = result
    return result


def _db_cache_key(
    digest_fn, dialect, manifest, parser_version, code_identity, migration_order
):
    identity = [
        _DB_EXTRACTOR_ID,
        code_identity,
        parser_version,
        dialect,
        manifest,
        migration_order,
    ]
    return digest_fn(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _db_cache_read(key):
    with _DB_CACHE_LOCK:
        cached = _DB_CACHE.get(key)
    if cached is not None:
        return json.loads(cached)
    from .context_protocol_audit import disk_runtime_clean, read_disk_cache

    if not disk_runtime_clean(_DB_CACHE, _DB_CACHE_ORIGINAL):
        return None
    disk = read_disk_cache("db", key)
    if disk is not None:
        _db_cache_store_mem(
            key, json.dumps(disk, sort_keys=True, separators=(",", ":")).encode()
        )
    return disk


def _db_cache_store_mem(key, serialized):
    global _DB_CACHE_BYTES
    if len(serialized) > 4_000_000:
        return
    with _DB_CACHE_LOCK:
        prior = _DB_CACHE.pop(key, None)
        if prior is not None:
            _DB_CACHE_BYTES -= len(prior)
        while _DB_CACHE and (
            _DB_CACHE_BYTES + len(serialized) > 4_000_000 or len(_DB_CACHE) >= 16
        ):
            _, removed = _DB_CACHE.popitem()
            _DB_CACHE_BYTES -= len(removed)
        _DB_CACHE[key] = serialized
        _DB_CACHE_BYTES += len(serialized)


def _db_cache_write(key, serialized):
    _db_cache_store_mem(key, serialized)
    from .context_protocol_audit import write_db_disk_cache_bytes

    write_db_disk_cache_bytes(
        key, serialized, mem_cache=_DB_CACHE, expected_mem_cache=_DB_CACHE_ORIGINAL
    )


def _db_project_sources(inputs, sqlglot, exp, dialect, python_trees, gaps):
    """Keep at most 3M node references (~23 MiB on 64-bit) for this projection."""
    scope = SimpleNamespace(
        nodes={},
        symbols={},
        remaining=3_000_000,
        meta={},
        cm_cache={},
        has_callee_ctx=set(),
        has_field_ctx=set(),
        unique_paths=set(),
        exports_scanned=False,
    )
    token = _DB_PROJECTION.set(scope)
    try:
        return _db_extract(inputs, sqlglot, exp, dialect, python_trees, gaps)
    finally:
        _DB_PROJECTION.reset(token)
        for cache in vars(scope).values():
            if isinstance(cache, (dict, set)):
                cache.clear()
        for tree in (python_trees or {}).values():
            _db_discard_clean_tree(tree)


def _db_extract(inputs, sqlglot, exp, dialect, python_trees, gaps):
    tables, operations, queries = {}, [], []
    modules, _paths, parsed_trees = _db_python_parse_modules(inputs, python_trees)
    project_exports = _db_python_project_exports(inputs, modules=modules, paths=_paths)
    scope = _DB_PROJECTION.get()
    if scope:
        sql = sys.modules[__name__], sqlglot, exp
        scope.checked = service_boundaries._db_adapter_index(
            modules, inputs, import_context, sql
        )
        scope.sql = sql
    for path, raw, digest, kind in inputs:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            gaps.append("invalid_utf8:" + path)
            continue
        if kind == "python":
            declared = {}
            args = path, text, digest, dialect, sqlglot, exp, declared, queries, gaps
            _db_read_python(
                *args, project_exports.get(path), parsed_tree=parsed_trees[path]
            )
            _db_merge_declarations(tables, declared, path, digest, gaps)
        else:
            args = path, text, digest, sqlglot, exp, dialect
            _db_read_sql(*args, tables, operations, queries, gaps)
    return tables, operations, queries


def _db_python_parse_modules(inputs, python_trees=None):
    """Parse retained DB modules, reusing only exact invocation-owned trees."""
    modules, paths, parsed_trees = {}, {}, {}
    for path, raw, digest, kind in inputs:
        if kind != "python":
            continue
        tree = (python_trees or {}).get(path)
        reviewed = raw and service_boundaries._db_adapter_path(path)
        if reviewed or not isinstance(tree, ast.Module):
            try:
                tree = ast.parse(raw.decode("utf-8", errors="strict"), filename=path)
            except (SyntaxError, UnicodeDecodeError):
                parsed_trees[path] = None
                continue
        tree._db_source_sha256 = digest
        parsed_trees[path] = tree
        module = _db_python_module_name(path)
        symbols, shadowed = _db_python_symbols(tree)
        exports = _db_python_export_bindings(tree, symbols, shadowed)
        modules.setdefault(module, []).append((path, tree, shadowed, exports))
        paths[path] = module
    return modules, paths, parsed_trees


def _db_python_export_bindings(tree, symbols, shadowed):
    exports = {
        name: ("symbol", value)
        for name, value in symbols.items()
        if name not in shadowed
    }
    exports.update(
        (name, ("base", None))
        for name in _db_python_base_names(tree, symbols, shadowed)
    )
    exports.update(
        (name, ("metadata", None))
        for name in _db_python_metadata_names(tree, symbols, shadowed)
    )
    return exports


def _db_python_local_reexports(unique):
    for _ in range(min(32, len(unique) + 1)):
        changed = False
        for module, (_, tree, shadowed, exports) in unique.items():
            changed |= _db_python_update_module_reexports(
                module, tree, shadowed, exports, unique
            )
        if not changed:
            break


def _db_python_update_module_reexports(module, tree, shadowed, exports, unique):
    changed = False
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        provider = unique.get(_db_python_import_module(module, node))
        if provider is None:
            continue
        for alias in node.names:
            local = alias.asname or alias.name
            value = provider[3].get(alias.name)
            if (
                value is not None
                and local not in shadowed
                and exports.get(local) != value
            ):
                exports[local] = value
                changed = True
    return changed


def _db_python_export_result(paths, unique):
    from .credential_role_constructor_provider import database_project_exports

    return database_project_exports(paths, unique, _db_python_import_module)


def _db_python_project_exports(inputs, *, modules=None, paths=None):
    if modules is None:
        modules, paths, _ = _db_python_parse_modules(inputs)
    unique = {name: values[0] for name, values in modules.items() if len(values) == 1}
    _db_python_local_reexports(unique)
    _db_python_context_exports(unique, _db_python_import_module)
    from .credential_role_constructor_provider import bind_flask_model_exports

    bind_flask_model_exports(unique)
    return _db_python_export_result(paths, unique)


def _db_read_sql(
    path, text, digest, sqlglot, exp, dialect, tables, operations, queries, gaps
):
    try:
        statements = _db_parse_sql(sqlglot, text, dialect)
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        gaps.append("sql_parse_error:" + path)
        return
    if len(statements) > 2000:
        gaps.append("statement_limit:" + path)
        return
    for index, statement in enumerate(statements, 1):
        if isinstance(statement, dict) and "sqlite_trigger" in statement:
            _db_sqlite_trigger(
                statement["sqlite_trigger"],
                sqlglot,
                exp,
                path,
                digest,
                index,
                tables,
                operations,
                gaps,
            )
        elif statement is not None:
            _db_read_statement(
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
            )


class _DatabaseParserLogFilter(logging.Filter):
    def __init__(self, thread_id):
        super().__init__()
        self.thread_id = thread_id

    def filter(self, record):
        """Suppress parser messages only on the thread extracting private SQL."""
        return not (
            threading.get_ident() == self.thread_id
            and record.name.startswith("sqlglot")
        )


def _db_parse_sql(sqlglot, text, dialect):
    thread_filter = _DatabaseParserLogFilter(threading.get_ident())
    loggers = [logging.getLogger()]
    loggers.extend(
        value
        for value in list(logging.Logger.manager.loggerDict.values())
        if isinstance(value, logging.Logger) and value.name.startswith("sqlglot")
    )
    handlers = {handler for logger in loggers for handler in logger.handlers}
    if logging.lastResort is not None:
        handlers.add(logging.lastResort)
    with _DB_LOG_FILTER_LOCK:
        for handler in handlers:
            handler.addFilter(thread_filter)
        try:
            if dialect == "sqlite":
                return _db_parse_sqlite(sqlglot, text)
            statements = sqlglot.parse(
                text, read=dialect, error_level=sqlglot.ErrorLevel.RAISE
            )
            return statements
        finally:
            for handler in handlers:
                handler.removeFilter(thread_filter)


def _db_parse_sqlite(sqlglot, text):
    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    statements, start, semicolons = [], 0, 0
    for token in tokens:
        if token.token_type.name != "SEMICOLON":
            continue
        semicolons += 1
        part = text[start : token.end + 1]
        if semicolons > 32:
            raise sqlglot.errors.ParseError("SQLite statement boundary limit")
        try:
            complete = sqlite3.complete_statement(part)
        except ValueError as exc:
            raise sqlglot.errors.ParseError("invalid SQLite statement") from exc
        if not complete:
            continue
        _db_sqlite_parse_segment(sqlglot, part, statements)
        if len(statements) > 2000:
            raise sqlglot.errors.ParseError("SQLite statement limit")
        start, semicolons = token.end + 1, 0
    if text[start:].strip():
        _db_sqlite_parse_segment(sqlglot, text[start:], statements)
    return statements


def _db_sqlite_parse_segment(sqlglot, text, statements):
    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    words = [token.text.upper() for token in tokens[:4]]
    if words and words[0] == "CREATE" and "TRIGGER" in words[1:4]:
        statements.append({"sqlite_trigger": text})
        return
    if words[:3] == ["CREATE", "VIRTUAL", "TABLE"]:
        text = database_context_audit._db_sqlite_fts5(text, sqlglot.errors.ParseError)
    parsed = sqlglot.parse(text, read="sqlite", error_level=sqlglot.ErrorLevel.RAISE)
    _db_sqlite_type_tokens(parsed, sqlglot, text)
    statements.extend(row for row in parsed if row is not None)


def _db_read_python(
    path,
    text,
    digest,
    dialect,
    sqlglot,
    exp,
    tables,
    queries,
    gaps,
    project_exports=None,
    parsed_tree=None,
):
    if parsed_tree is None:
        gaps.append("python_parse_error:" + path)
        return
    tree = parsed_tree
    symbols, shadowed = _db_python_symbols(tree)
    from . import import_context as _ic

    scope = _DB_PROJECTION.get()
    stock_cm = (
        _db_python_contextmanagers is _ic._db_python_contextmanagers
        and _db_python_guarded_contextmanagers is _ic._db_python_guarded_contextmanagers
    )
    cm_hit = (
        getattr(scope, "cm_cache", {}).get(tree)
        if (scope is not None and stock_cm)
        else None
    )
    if cm_hit is not None:
        symbols.update(cm_hit[0])
        symbols.update(cm_hit[1])
    else:
        symbols.update(_db_python_contextmanagers(tree, symbols, shadowed))
        symbols.update(_db_python_guarded_contextmanagers(tree, symbols, shadowed))
    project_exports = project_exports or {}
    symbols.update(
        (name, value)
        for name, value in project_exports.get("symbols", {}).items()
        if name not in shadowed
    )
    _db_python_check_calls(tree, path, symbols, shadowed, gaps)
    bases = _db_python_base_names(tree, symbols, shadowed) | {
        name for name in project_exports.get("bases", ()) if name not in shadowed
    }
    from .credential_role_constructor_provider import _db_python_unmutated_model_bases

    model_bases = _db_python_unmutated_model_bases(
        tree, project_exports.get("model_bases", {}), shadowed
    )
    metadatas = _db_python_metadata_names(tree, symbols, shadowed) | {
        name for name in project_exports.get("metadatas", ()) if name not in shadowed
    }
    _db_python_declarations(
        tree,
        path,
        digest,
        dialect,
        exp,
        symbols,
        shadowed,
        bases,
        model_bases,
        metadatas,
        tables,
        gaps,
    )
    _db_python_query(
        tree, path, digest, symbols, shadowed, dialect, sqlglot, exp, queries, gaps
    )
    _sqlite_class_schemas(
        tree,
        queries,
        path,
        digest,
        symbols,
        shadowed,
        (sqlglot, exp),
        _db_read_sql,
        _ic,
    )
    if _db_python_has_unimplemented_migration(tree):
        gaps.append("python_migration_unimplemented:" + path)


def _db_python_has_unimplemented_migration(tree):
    """Detect migration calls that remain outside the supported projection."""
    scope = _DB_PROJECTION.get()
    if scope is not None and isinstance(tree, ast.Module):
        return _db_tree_meta(tree)[3]
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr
        in {"create_table", "add_column", "drop_table", "create_index"}
        for node in _db_module_nodes(tree)
    )


def _db_python_class_declaration(
    node,
    path,
    digest,
    dialect,
    exp,
    symbols,
    shadowed,
    bases,
    model_bases,
    tables,
    gaps,
):
    """Project or mark one SQLAlchemy ORM class declaration."""
    name = _db_python_literal(node, "__tablename__")
    from .credential_role_constructor_provider import (
        _db_python_has_model_base,
        _db_python_model,
    )

    inherited = _db_python_has_model_base(node, bases, model_bases)
    if name is not None and inherited:
        _db_python_model(
            node,
            name,
            path,
            digest,
            symbols,
            shadowed,
            dialect,
            exp,
            tables,
            gaps,
            model_bases=model_bases,
        )
    elif name is not None or inherited:
        gaps.append("unproven_orm_declaration:" + path)


def _db_python_declarations(
    tree,
    path,
    digest,
    dialect,
    exp,
    symbols,
    shadowed,
    bases,
    model_bases,
    metadatas,
    tables,
    gaps,
):
    """Project ORM and Core declarations from one retained Python module."""
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            _db_python_class_declaration(
                node,
                path,
                digest,
                dialect,
                exp,
                symbols,
                shadowed,
                bases,
                model_bases,
                tables,
                gaps,
            )
        elif (
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and isinstance(node.value, ast.Call)
            and _db_python_call(node.value, "sqlalchemy.Table", symbols, shadowed)
        ):
            _db_python_core(
                node.value, path, digest, symbols, shadowed, metadatas, tables, gaps
            )


def _db_python_check_calls(tree, path, symbols, shadowed, gaps):
    # Resolution only appends dotted attributes to a bound root.
    if not any(str(value).startswith("sqlalchemy") for value in symbols.values()):
        return
    supported = {
        "sqlalchemy.Column",
        "sqlalchemy.Table",
        "sqlalchemy.MetaData",
        "sqlalchemy.ForeignKey",
        "sqlalchemy.text",
        "sqlalchemy.create_engine",
        "sqlalchemy.orm.mapped_column",
        "sqlalchemy.orm.declarative_base",
        "sqlalchemy.ext.declarative.declarative_base",
    }
    for node in _db_module_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        resolved = _db_python_resolve(node.func, symbols, shadowed)
        if (
            resolved
            and resolved.startswith("sqlalchemy")
            and resolved not in supported
            and _db_python_type(node.func, symbols, shadowed) is None
        ):
            gaps.append("unsupported_sqlalchemy_call:" + path)


def _db_query_candidate(tree, path=None):
    """With no driver symbols, only an execute site or bound context can contribute."""
    scope = _DB_PROJECTION.get()
    if (
        scope is not None
        and path is not None
        and getattr(scope, "exports_scanned", False)
        and path in scope.unique_paths
        and tree in scope.meta
    ):
        return (
            scope.meta[tree][0]
            or path in scope.has_callee_ctx
            or path in scope.has_field_ctx
        )
    for node in _db_module_nodes(tree):
        if isinstance(node, ast.Attribute) and node.attr == "execute":
            return True
        if isinstance(node, ast.Call) and getattr(node, "_db_callee_context", None):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and getattr(
            node, "_db_field_contexts", None
        ):
            return True
    return False


def _db_python_query(tree, path, digest, symbols, *args, **kwargs):
    if symbols or _db_query_candidate(tree, path):
        kwargs["provider"] = runtime_audit_migration
        args = (tree, path, digest, symbols, *args)
        return _db_python_query_native(*args, execute=_db_python_execute, **kwargs)


def _sqlite_super_execute_call(node):
    match node:
        case ast.Call(
            func=ast.Attribute(
                value=ast.Call(func=ast.Name(id="super"), args=[], keywords=[]),
                attr="execute",
            ),
            args=[_, *_],
            keywords=[],
        ):
            return True
    return False


def _guarded_schema_call(stmt, call, variable):
    """Require a missing-schema branch and a terminating mismatch branch."""
    match stmt:
        case ast.If(
            test=ast.Compare(
                left=ast.Name(id=name),
                ops=[ast.Is()],
                comparators=[ast.Constant(value=None)],
            ),
            body=[branch],
            orelse=[
                ast.If(
                    test=ast.Compare(
                        left=ast.Name(id=other),
                        ops=[ast.NotEq()],
                        comparators=[ast.Tuple(elts=[ast.Name(id=key)])],
                    ),
                    body=[ast.Raise()],
                )
            ],
        ) if name == other and key == variable:
            if isinstance(branch, ast.Try) and len(branch.body) == 1:
                branch = branch.body[0]
            return isinstance(branch, ast.Expr) and branch.value is call
    return False


def _sqlite_schema_statement(method):
    """Recover one literal schema from the initializer, never arbitrary strings."""
    if method.decorator_list or not method.args.args:
        return None
    calls = [node for node in ast.walk(method) if _sqlite_super_execute_call(node)]
    for call in calls:
        if len(call.args) != 1:
            continue
        arg = call.args[0]
        if not any(
            (isinstance(stmt, ast.Expr) and stmt.value is call)
            or (isinstance(arg, ast.Name) and _guarded_schema_call(stmt, call, arg.id))
            for stmt in method.body
        ):
            continue
        if isinstance(arg, ast.Name):
            bindings = [
                node
                for node in ast.walk(method)
                if isinstance(node, ast.Name)
                and isinstance(node.ctx, (ast.Store, ast.Del))
                and node.id == arg.id
            ]
            if len(bindings) != 1:
                continue
            arg = next(
                (
                    stmt.value
                    for stmt in method.body
                    if isinstance(stmt, ast.Assign)
                    and stmt.targets == bindings
                    and stmt.lineno < call.lineno
                ),
                None,
            )
        if (
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, str)
            and re.match(r"(?i)^\s*CREATE\s+TABLE\b", arg.value)
        ):
            return arg.value
    return None


def _sqlite_class_schemas(
    tree, queries, path, digest, symbols, shadowed, engine, parser, native
):
    local = [
        q
        for q in queries
        if q["source"]["path"] == path
        and q["source"]["sha256"] == digest
        and q["source"]["kind"] == "sqlite_execute"
        and not q.get("schema_unknown")
        and not q.get("private_schema_only")
    ]
    if not local or not any(isinstance(n, ast.ClassDef) for n in tree.body):
        return
    safety = native._db_python_sqlite_module_safety(tree)
    bindings = {
        ("sqlite_safety",): safety,
        ("sqlite_conn_modules",): {
            n for n, v in symbols.items() if v == "sqlite3" and n not in shadowed
        },
        ("sqlite_conn_classes",): {
            n
            for n, v in symbols.items()
            if v == "sqlite3.Connection" and n not in shadowed
        },
    }
    for cls in tree.body:
        if not native._db_python_is_sqlite_connection_class(cls, bindings):
            continue
        methods = [m for m in cls.body if isinstance(m, ast.FunctionDef)]
        sources = [m for m in methods if m.name in ("initialize", "__init__")]
        if len(sources) != 1 or not (text := _sqlite_schema_statement(sources[0])):
            continue
        tables, gaps = {}, []
        parser(path, text, digest, *engine, "sqlite", tables, [], [], gaps)
        if gaps or len(tables) != 1:
            continue
        lines = {
            n.lineno
            for method in methods
            if not method.decorator_list
            for n in ast.walk(method)
            if _sqlite_super_execute_call(n)
        }
        for query in local:
            if query["source"]["line"] in lines:
                for name in tables.keys() & set(query["tables"]):
                    query.setdefault("scoped_tables", {}).setdefault(name, tables[name])


def _db_python_execute(call, *args, **kwargs):
    if claim := import_context._db_python_checked_call(call):
        return service_boundaries._db_adapter_project(
            claim, call, _DB_PROJECTION.get().sql, args[:2], *args[-2:]
        )
    return _db_python_execute_native(
        call,
        *args,
        parse_sql=_db_parse_sql,
        query=_db_query,
        read_statement=_db_read_statement,
        **kwargs,
    )


def literal_exec_rejected(node):
    """Preserve the public source-bound syntax sensor entry point."""

    return analyze(node)


def unsafe_open(call, requests, aliases, is_tainted, proven_callee):
    """Identify a tainted path passed to the unshadowed open builtin unless a fixed-root filename proof applies."""
    from .review_audits import _call_name

    path = bound_sink_argument(call, 0, ("file",))
    return (
        _call_name(call) == "open"
        and "open" not in getattr(call, "_security_shadowed_names", set())
        and is_tainted(path, requests, set(), aliases)
        and not fixed_root_filename_path(path, requests, aliases, proven_callee)
    )


# --- Bounded hash-bound cross-module DDL schema index ---

_DDL_IGNORED_PARTS = frozenset(
    {
        ".git",
        ".factory",
        ".venv",
        "venv",
        "build",
        "dist",
        "tmp",
        "vendor",
        "site-packages",
        "__pycache__",
        "node_modules",
    }
)
_DDL_DB_IMPORTS = frozenset(
    {
        "sqlite3",
        "aiosqlite",
        "apsw",
        "sqlalchemy",
        "sqlmodel",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "pymysql",
        "mysql",
        "duckdb",
        "peewee",
        "tortoise",
        "django",
    }
)
_DDL_EXEC_METHODS = frozenset({"execute", "executescript", "executemany"})
_MAX_IMPORT_DEPTH = 2
_MAX_MODULES = 16
_MAX_TOTAL_BYTES = 2 * 1024 * 1024
_MAX_SINGLE_BYTES = 1 * 1024 * 1024
_UNRESOLVED_PREFIX = "query_table_unresolved:"
_CONFLICT_PREFIX = "query_table_schema_conflict:"


def _safe_candidate_file(root: Path, root_resolved: Path, rel: str) -> bool:
    target = root / rel
    try:
        # Reject links and non-regular entries with one no-follow metadata read.
        if not stat.S_ISREG(target.lstat().st_mode):
            return False
        return target.resolve().is_relative_to(root_resolved)
    except OSError:
        return False


def _type_checking_aliases(tree: ast.AST) -> set[str]:
    names = {"TYPE_CHECKING"}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ImportFrom) and node.module in {
            "typing",
            "typing_extensions",
        }:
            for alias in node.names:
                if alias.name == "TYPE_CHECKING":
                    names.add(alias.asname or alias.name)
    return names


def _static_bool_condition(test: ast.AST, tc_names: set[str]) -> bool | None:
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if isinstance(test, ast.Name) and test.id in tc_names:
        return False
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return False
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = _static_bool_condition(test.operand, tc_names)
        return None if inner is None else (not inner)
    if isinstance(test, ast.BoolOp):
        vals = [_static_bool_condition(v, tc_names) for v in test.values]
        if isinstance(test.op, ast.And):
            if any(v is False for v in vals):
                return False
            return True if all(v is True for v in vals) else None
        if isinstance(test.op, ast.Or):
            if any(v is True for v in vals):
                return True
            return False if all(v is False for v in vals) else None
    return None


def _child_statement_lists(stmt: ast.AST, tc_names: set[str]) -> list[list[ast.stmt]]:
    if isinstance(stmt, ast.If):
        cond = _static_bool_condition(stmt.test, tc_names)
        if cond is False:
            return [stmt.orelse]
        return [stmt.body] if cond is True else [stmt.body, stmt.orelse]
    if isinstance(stmt, ast.While):
        cond = _static_bool_condition(stmt.test, tc_names)
        return [stmt.orelse] if cond is False else [stmt.body, stmt.orelse]
    lists = [
        sub
        for attr in ("body", "orelse", "finalbody")
        if isinstance((sub := getattr(stmt, attr, None)), list)
    ]
    for group in ("handlers", "cases"):
        for item in getattr(stmt, group, ()) or ():
            if isinstance(getattr(item, "body", None), list):
                lists.append(item.body)
    return lists


def _iter_live_statements(stmts: list[ast.stmt], tc_names: set[str]) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    stack: list[list[ast.stmt]] = [list(stmts)]
    while stack:
        block = stack.pop()
        for stmt in block:
            out.append(stmt)
            for child in reversed(_child_statement_lists(stmt, tc_names)):
                if child:
                    stack.append(child)
    return out


def _import_stems(
    importer_rel: str, module: str | None, level: int, names: list[str]
) -> list[list[str]]:
    parts = list(PurePosixPath(importer_rel).parts[:-1])
    if level > 0:
        up = level - 1
        if up > len(parts):
            return []
        base_parts = parts[: len(parts) - up] if up else parts
    else:
        base_parts = []
    mod_parts = [p for p in (module or "").split(".") if p]
    stems: list[list[str]] = [base_parts + mod_parts] if mod_parts else []
    for name in names:
        if name and name != "*":
            stems.append(base_parts + mod_parts + [name])
    return stems


def _resolve_import_candidates(
    probe: Callable[[str], bool],
    importer_rel: str,
    module: str | None,
    level: int,
    names: list[str],
) -> list[str]:
    candidates: list[str] = []
    for stem in _import_stems(importer_rel, module, level, names):
        if not stem or any(p in _DDL_IGNORED_PARTS or p in {".", ".."} for p in stem):
            continue
        for suffix in (".py", "/__init__.py"):
            rel = "/".join(stem) + suffix
            if probe(rel):
                candidates.append(rel)
    return candidates


def _node_import_candidates(
    probe: Callable[[str], bool], rel: str, node: ast.AST
) -> list[str]:
    if isinstance(node, ast.Import):
        out: list[str] = []
        for alias in node.names:
            out.extend(_resolve_import_candidates(probe, rel, alias.name, 0, []))
        return out
    if isinstance(node, ast.ImportFrom):
        names = [alias.name for alias in node.names]
        return _resolve_import_candidates(
            probe, rel, node.module, node.level or 0, names
        )
    return []


def _static_imports(
    probe: Callable[[str], bool], rel: str, raw: bytes, tree: ast.AST | None
) -> list[str]:
    parsed = tree
    if parsed is None:
        try:
            parsed = ast.parse(raw.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, SyntaxError):
            return []
    tc_names = _type_checking_aliases(parsed)
    # A single import list may name the same module many times. Never carry
    # filesystem observations over to the next source or scan.
    local_probe = lru_cache(maxsize=512)(probe)
    live = _iter_live_statements(list(getattr(parsed, "body", ())), tc_names)
    paths = (
        p for stmt in live for p in _node_import_candidates(local_probe, rel, stmt)
    )
    return list(dict.fromkeys(paths))


def _collect_imported_ddl_for_file(
    root, seed_rel, selected, trees, read_source, has_ddl, read_cache, probe
):
    visited = {seed_rel}
    queue: list[tuple[str, bytes, ast.AST | None, int]] = [
        (seed_rel, selected[seed_rel], (trees or {}).get(seed_rel), 0)
    ]
    ddl_modules: dict[str, tuple[bytes, str]] = {}
    examined, total_bytes = 0, 0
    while queue and examined < _MAX_MODULES and total_bytes < _MAX_TOTAL_BYTES:
        rel, raw, tree, depth = queue.pop(0)
        if depth >= _MAX_IMPORT_DEPTH:
            continue
        for cand in _static_imports(probe, rel, raw, tree):
            if cand in visited or examined >= _MAX_MODULES:
                continue
            visited.add(cand)
            if cand not in read_cache:
                read_cache[cand] = _read_bounded_candidate(root, cand, read_source)
            entry = read_cache[cand]
            if entry is None:
                continue
            cand_raw, digest = entry
            if total_bytes + len(cand_raw) > _MAX_TOTAL_BYTES:
                continue
            examined += 1
            total_bytes += len(cand_raw)
            if has_ddl(cand_raw):
                ddl_modules[cand] = (cand_raw, digest)
            elif depth + 1 < _MAX_IMPORT_DEPTH:
                queue.append((cand, cand_raw, None, depth + 1))
    return ddl_modules


def _read_bounded_candidate(
    root: Path, cand: str, read_source: Callable[[Path, str], bytes]
) -> tuple[bytes, str] | None:
    try:
        cand_raw = read_source(root, cand)
    except Exception:  # noqa: BLE001 - safe bounded skip of unreadable candidate
        return None
    if not isinstance(cand_raw, bytes) or len(cand_raw) > _MAX_SINGLE_BYTES:
        return None
    return cand_raw, hashlib.sha256(cand_raw).hexdigest()


def _module_imports_db_driver(live_stmts: list[ast.stmt]) -> bool:
    for stmt in live_stmts:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name.split(".", 1)[0] in _DDL_DB_IMPORTS:
                    return True
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            if stmt.module.split(".", 1)[0] in _DDL_DB_IMPORTS:
                return True
    return False


def _static_str_expr(
    expr: ast.AST, str_vars: dict[str, str], depth: int = 0
) -> str | None:
    if depth > 8:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return str_vars.get(expr.id)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _static_str_expr(expr.left, str_vars, depth + 1)
        right = _static_str_expr(expr.right, str_vars, depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def _collect_str_assignments(live_stmts: list[ast.stmt]) -> dict[str, str]:
    bindings: dict[str, str] = {}
    ambiguous: set[str] = set()
    for stmt in live_stmts:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                val = _static_str_expr(stmt.value, bindings)
                if val is not None and target.id not in ambiguous:
                    if target.id in bindings and bindings[target.id] != val:
                        bindings.pop(target.id, None)
                        ambiguous.add(target.id)
                    else:
                        bindings[target.id] = val
    return bindings


def _stmt_direct_expr_roots(stmt: ast.stmt) -> list[ast.AST]:
    """Return expression subtrees directly owned by stmt without child statement bodies."""
    if isinstance(stmt, ast.Expr):
        return [] if isinstance(stmt.value, ast.Constant) else [stmt.value]
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return)):
        return [stmt.value] if stmt.value is not None else []
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [item.context_expr for item in stmt.items]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [stmt.iter]
    if isinstance(stmt, (ast.If, ast.While, ast.Assert)):
        return [stmt.test]
    return []


def _call_ddl_literal(node: ast.AST, str_vars: dict[str, str], iq: Any) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if not (isinstance(func, ast.Attribute) and func.attr in _DDL_EXEC_METHODS):
        return None
    arg = node.args[0] if node.args else _sql_keyword_arg(node)
    if arg is None:
        return None
    text = _static_str_expr(arg, str_vars)
    if text is None or len(text) > 256 * 1024 or not iq._DB_CREATES_TABLE.search(text):
        return None
    return text


def _executed_ddl_literals(live_stmts: list[ast.stmt], iq: Any) -> list[str]:
    str_vars = _collect_str_assignments(live_stmts)
    sqls: list[str] = []
    seen: set[str] = set()
    for stmt in live_stmts:
        for root_expr in _stmt_direct_expr_roots(stmt):
            for node in ast.walk(root_expr):
                text = _call_ddl_literal(node, str_vars, iq)
                if text is not None and text not in seen:
                    seen.add(text)
                    sqls.append(text)
    return sqls


def _sql_keyword_arg(call: ast.Call) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg in {"sql", "statement", "sql_script"}:
            return kw.value
    return None


def _table_signature(table):
    cols = table.get("columns") or []

    def column(c):
        return (
            str(c.get("name") or ""),
            str(c.get("type") or "").upper(),
            bool(c.get("nullable", True)),
        )

    return tuple(sorted(column(c) for c in cols if isinstance(c, dict)))


def _ddl_statements(tree, iq, captured):
    if captured:
        return test_callback_closure._db_selected_ddl(
            tree, iq, import_context, runtime_audit_migration
        )
    live = _iter_live_statements(tree.body, _type_checking_aliases(tree))
    return _executed_ddl_literals(live, iq) if _module_imports_db_driver(live) else []


def _extract_module_ddl_tables(
    rel: str, raw: bytes, digest: str, dialect: str, iq: Any, *, captured=False
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Extract validated CREATE TABLE schemas from proven executed DDL calls only."""
    parser = iq._db_load_parser()
    if parser is None:
        return {}, set()
    sqlglot, exp, _version = parser
    try:
        tree = ast.parse(raw.decode("utf-8", errors="strict"), filename=rel)
    except (UnicodeDecodeError, SyntaxError):
        return {}, set()
    tables: dict[str, dict[str, Any]] = {}
    sigs: dict[str, tuple[tuple[str, str, bool], ...]] = {}
    conflicts: set[str] = set()
    sql = _ddl_statements(tree, iq, captured)
    for text in sql:
        call_tables: dict[str, dict[str, Any]] = {}
        errors = []
        iq._db_read_sql(
            rel, text, digest, sqlglot, exp, dialect, call_tables, [], [], errors
        )
        if errors:
            continue
        for tname, table in call_tables.items():
            sig = _table_signature(table)
            if tname in sigs and sigs[tname] != sig:
                conflicts.add(tname)
                tables.pop(tname, None)
            elif tname not in conflicts:
                sigs[tname] = sig
                tables[tname] = table
    return tables, conflicts


def _resolve_file_tables(
    ddl_modules, unresolved, base_tables, dialect, iq, extract_cache
):
    candidates: dict[str, list[tuple[str, bytes, str, dict[str, Any]]]] = {}
    conflicts: set[str] = set()
    for rel, (raw, digest) in sorted(ddl_modules.items()):
        ckey = (rel, digest)
        if ckey not in extract_cache:
            extract_cache[ckey] = _extract_module_ddl_tables(
                rel, raw, digest, dialect, iq
            )
        mod_tables, mod_conflicts = extract_cache[ckey]
        conflicts.update(mod_conflicts & unresolved)
        for tname, table in mod_tables.items():
            if tname in unresolved:
                candidates.setdefault(tname, []).append((rel, raw, digest, table))
    resolved = dict(base_tables)
    used_modules: dict[str, tuple[bytes, str]] = {}
    for tname, defs in sorted(candidates.items()):
        if tname in conflicts:
            continue
        all_sigs = {_table_signature(tbl) for _, _, _, tbl in defs}
        if tname in base_tables:
            all_sigs.add(_table_signature(base_tables[tname]))
        if len(all_sigs) > 1:
            conflicts.add(tname)
            resolved.pop(tname, None)
            continue
        rel, raw, digest, table = defs[0]
        resolved[tname] = table
        for mrel, mraw, mdig, _ in defs:
            used_modules[mrel] = (mraw, mdig)
    return (
        resolved,
        conflicts,
        [(r, b, d) for r, (b, d) in sorted(used_modules.items())],
    )


def _seed_files_for_unresolved(
    queries: list[Any], selected: dict[str, bytes], unresolved: set[str]
) -> list[str]:
    return sorted(
        {
            q["source"]["path"]
            for q in queries
            if isinstance(q, dict)
            and not q.get("private_schema_only")
            and not q.get("schema_unknown")
            and isinstance(q.get("source"), dict)
            and q["source"].get("path") in selected
            and (set(q.get("tables") or ()) & unresolved)
        }
    )


def _group_queries_by_path(queries: list[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for query in queries:
        src = query.get("source") if isinstance(query, dict) else None
        path = src.get("path", "") if isinstance(src, dict) else ""
        grouped.setdefault(path, []).append(query)
    return grouped


def _merge_captured_ddl(seed, selected, modules, cache, iq):
    bound = test_callback_closure._db_captured_ddl_modules(seed, selected, iq)
    modules.update(bound)
    if len(modules) > _MAX_MODULES:
        return {}
    if sum(len(raw) for raw, _ in modules.values()) > _MAX_TOTAL_BYTES:
        return {}
    for rel, (raw, digest) in bound.items():
        if (rel, digest) not in cache:
            cache[rel, digest] = _extract_module_ddl_tables(
                rel, raw, digest, "sqlite", iq, captured=True
            )
    target = test_callback_closure._db_target
    path = target(selected[seed], iq, cache)
    if path is not None and not path:
        return {}
    return {k: v for k, v in modules.items() if target(v[0], iq, cache) == path}


def _collect_per_file_ddl_resolutions(
    root, seed_files, selected, trees, unresolved, base_tables, dialect, read_source, iq
):
    read_cache, extract_cache = {}, {}
    file_tables: dict[str, dict[str, dict[str, Any]]] = {}
    file_conflicts: dict[str, set[str]] = {}
    consulted_map: dict[str, tuple[bytes, str]] = {}
    all_resolved = dict(base_tables)
    all_conflicts: set[str] = set()
    resolved_root = lru_cache(maxsize=1)(root.resolve)

    def probe(rel):
        return rel not in selected and _safe_candidate_file(root, resolved_root(), rel)

    has_ddl = lru_cache(maxsize=_MAX_MODULES)(iq._db_source_creates_table)
    for seed_rel in seed_files:
        ddl_mods = _collect_imported_ddl_for_file(
            root, seed_rel, selected, trees, read_source, has_ddl, read_cache, probe
        )
        if dialect == "sqlite":
            ddl_mods = _merge_captured_ddl(
                seed_rel, selected, ddl_mods, extract_cache, iq
            )
        if not ddl_mods:
            continue
        ftables, fconflicts, used = _resolve_file_tables(
            ddl_mods, unresolved, base_tables, dialect, iq, extract_cache
        )
        file_tables[seed_rel] = ftables
        file_conflicts[seed_rel] = fconflicts
        all_conflicts.update(fconflicts)
        consulted_map.update({path: (raw, digest) for path, raw, digest in used})
        for tname, tbl in ftables.items():
            if tname not in all_resolved and tname not in all_conflicts:
                all_resolved[tname] = tbl
    return file_tables, file_conflicts, consulted_map, all_resolved, all_conflicts


def _bind_consulted_modules(
    bindings: list[dict[str, Any]], consulted_map: dict[str, tuple[bytes, str]]
) -> None:
    seen_bound = {b["path"] for b in bindings if isinstance(b, dict) and "path" in b}
    for mrel, (mraw, mdig) in sorted(consulted_map.items()):
        if mrel not in seen_bound:
            seen_bound.add(mrel)
            bindings.append({"path": mrel, "sha256": mdig, "bytes": len(mraw)})


def _revalidate_scoped_queries(queries, base_tables, file_tables, file_conflicts, dca):
    revalidated_gaps: list[str] = []
    for fpath, fqueries in _group_queries_by_path(queries).items():
        dca._db_validate_queries(
            file_tables.get(fpath, base_tables), fqueries, revalidated_gaps
        )
        for tname in sorted(file_conflicts.get(fpath, ())):
            revalidated_gaps.append(f"{_CONFLICT_PREFIX}{tname}")
    return revalidated_gaps


def _unresolved_tables(result, gaps):
    if not result or any("limit" in g or "discovery" in g for g in gaps):
        return [], set()
    result_gaps = list(result.get("gaps") or [])
    unresolved = {
        g[len(_UNRESOLVED_PREFIX) :]
        for g in result_gaps
        if isinstance(g, str) and g.startswith(_UNRESOLVED_PREFIX)
    }
    return result_gaps, unresolved


def _merge_query_gaps(previous, current):
    reconsidered = (_UNRESOLVED_PREFIX, "query_column_unresolved:", _CONFLICT_PREFIX)
    retained = {
        g for g in previous if not isinstance(g, str) or not g.startswith(reconsidered)
    }
    return sorted(retained.union(current))


def resolve_imported_ddl_tables(
    root: Path,
    selected: dict[str, bytes],
    trees: dict[str, ast.AST] | None,
    result: dict[str, Any],
    dialect: str,
    read_source: Callable[[Path, str], bytes],
    bindings: list[dict[str, Any]],
    gaps: list[str],
    iq: Any,
    dca: Any,
) -> list[str]:
    """Resolve missing query tables per file via live statically imported DDL modules."""
    result_gaps, unresolved = _unresolved_tables(result, gaps)
    if not unresolved:
        return []
    queries = result.get("queries") or []
    seed_files = _seed_files_for_unresolved(queries, selected, unresolved)
    if not seed_files:
        return []
    base_tables: dict[str, dict[str, Any]] = {
        t["name"]: t
        for t in (result.get("tables") or [])
        if isinstance(t, dict) and "name" in t
    }
    file_tables, file_conflicts, consulted_map, all_resolved, all_conflicts = (
        _collect_per_file_ddl_resolutions(
            root,
            seed_files,
            selected,
            trees,
            unresolved,
            base_tables,
            dialect,
            read_source,
            iq,
        )
    )
    if not consulted_map and not all_conflicts:
        return []
    _bind_consulted_modules(bindings, consulted_map)
    revalidated_gaps = _revalidate_scoped_queries(
        queries, base_tables, file_tables, file_conflicts, dca
    )
    merged_gaps = _merge_query_gaps(result_gaps, revalidated_gaps)
    for tname in all_conflicts:
        all_resolved.pop(tname, None)
    result["gaps"] = merged_gaps
    result["tables"] = [all_resolved[k] for k in sorted(all_resolved)]
    result["status"] = "INCOMPLETE" if merged_gaps else "COMPLETE"
    return sorted(consulted_map)


def _db_sqlite_trigger(
    text, sqlglot, exp, path, digest, index, tables, operations, gaps
):
    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    words = [token.text.upper() for token in tokens]
    loc = {"path": path, "sha256": digest, "statement": index}
    invalid = "unsupported_sqlite_trigger:" + path
    if (
        len(tokens) < 17
        or words[:2] != ["CREATE", "TRIGGER"]
        or words[3] != "BEFORE"
        or words[4] not in {"INSERT", "UPDATE", "DELETE"}
        or words[5] != "ON"
        or tokens[2].token_type.name not in {"VAR", "IDENTIFIER"}
        or tokens[6].token_type.name not in {"VAR", "IDENTIFIER"}
        or any(
            tokens[i].token_type.name in {"STRING", "IDENTIFIER"}
            for i in (0, 1, 3, 4, 5)
        )
    ):
        gaps.append(invalid)
        return
    name, event, target = tokens[2].text, words[4], tokens[6].text
    key = next((k for k in tables if k.strip('"`[]').lower() == target.lower()), None)
    if key is None:
        gaps.append("trigger_target_unresolved:" + path)
        return
    if any(
        op.get("op") == "create_trigger" and op.get("name", "").lower() == name.lower()
        for op in operations
    ):
        gaps.append("duplicate_trigger:" + path)
        return
    begin = next(
        (i for i in range(7, len(tokens)) if tokens[i].token_type.name == "BEGIN"), -1
    )
    body = tokens[begin + 1 :] if begin >= 0 else []
    body_words = [t.text.upper() for t in body]
    if (
        begin < 0
        or len(body) != 10
        or body_words[:4] != ["SELECT", "RAISE", "(", "ABORT"]
        or body_words[4] != ","
        or body[5].token_type.name != "STRING"
        or any(
            body[i].token_type.name in {"STRING", "IDENTIFIER"} for i in (0, 1, 3, 8)
        )
        or body_words[6:] != [")", ";", "END", ";"]
    ):
        gaps.append(invalid)
        return
    predicate = None
    if begin != 7:
        if words[7] != "WHEN" or tokens[7].token_type.name != "WHEN":
            gaps.append(invalid)
            return
        predicate_text = text[tokens[8].start : tokens[begin].start].strip()
        predicate = _db_trigger_condition(
            predicate_text, sqlglot, exp, key, event, tables[key], operations
        )
        if predicate is None:
            gaps.append("trigger_predicate_unresolved:" + path)
            return
    operations.append(
        {
            "op": "create_trigger",
            "name": name,
            "table": key,
            "timing": "BEFORE",
            "event": event,
            "predicate": predicate,
            "body": "SELECT_RAISE_ABORT",
            "statement_sha256": sha256(text.encode()).hexdigest(),
            "source": loc,
        }
    )


def _db_trigger_condition(text, sqlglot, exp, target, event, table, operations):
    try:
        result = sqlglot.parse_one(
            "SELECT " + text, read="sqlite", error_level=sqlglot.ErrorLevel.RAISE
        )
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        return None
    if (
        not isinstance(result, exp.Select)
        or len(result.expressions) != 1
        or any(value for key, value in result.args.items() if key != "expressions")
    ):
        return None
    exists = result.expressions[0]
    if not isinstance(exists, exp.Exists) or not isinstance(exists.this, exp.Select):
        return None
    select = exists.this
    source = select.args.get("from_")
    where = select.args.get("where")
    if (
        not isinstance(source, exp.From)
        or not isinstance(source.this, exp.Table)
        or source.this.args.get("alias")
        or source.this.db
        or source.this.catalog
        or _db_table_name(source.this, "sqlite").strip('"`[]').lower()
        != target.strip('"`[]').lower()
        or not isinstance(where, exp.Where)
        or len(select.expressions) != 1
        or not isinstance(select.expressions[0], exp.Literal)
        or select.expressions[0].this != "1"
        or select.expressions[0].is_string
        or any(
            value
            for key, value in select.args.items()
            if key not in {"expressions", "from_", "where"}
        )
    ):
        return None
    tree = _db_trigger_expression(where.this, exp, event, table, operations, target)
    if tree is None:
        return None
    return {
        "kind": "EXISTS",
        "table": target,
        "expression": tree,
        "sha256": sha256(text.encode()).hexdigest(),
    }


def _db_trigger_expression(node, exp, event, table, operations, target):
    if isinstance(node, exp.Paren):
        return _db_trigger_expression(node.this, exp, event, table, operations, target)
    if isinstance(node, (exp.And, exp.Or, exp.EQ)):
        left = _db_trigger_expression(node.this, exp, event, table, operations, target)
        right = _db_trigger_expression(
            node.expression, exp, event, table, operations, target
        )
        if left is not None and right is not None:
            return {"op": type(node).__name__.upper(), "left": left, "right": right}
        return None
    if isinstance(node, exp.Column):
        return _db_trigger_column(node, event, table, operations, target)
    return None


def _db_trigger_column(column, event, table, operations, target):
    qualifier = column.table.upper()
    if (
        column.db
        or column.catalog
        or qualifier not in {"", "NEW", "OLD"}
        or (qualifier == "NEW" and event == "DELETE")
        or (qualifier == "OLD" and event == "INSERT")
    ):
        return None
    name = column.name.lower()
    declared = {str(c["name"]).strip('"`[]').lower() for c in table["columns"]}
    native_rowid = name == "rowid" and any(
        op.get("op") == "create_table" and op.get("table") == target
        for op in operations
    )
    if name not in declared and not native_rowid:
        return None
    return {"column": name, "scope": qualifier or "TABLE"}


def _db_result(status, gaps, manifest, tables, operations, queries, dialect):
    result = {
        "status": status,
        "coverage": {
            "sql_files": sum(x["path"].lower().endswith(".sql") for x in manifest),
            "python_files": sum(x["path"].lower().endswith(".py") for x in manifest),
        },
        "gaps": sorted(set(gaps)),
        "dialect": dialect,
        "parser_identity": None,
        "source_manifest": manifest,
        "tables": tables,
        "operations": operations,
        "queries": queries,
    }
    result["graph_digest"] = sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return result
