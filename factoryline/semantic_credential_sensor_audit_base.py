"""Lower-layer helpers re-exported by :mod:`factoryline.semantic_credential_sensor`."""

from __future__ import annotations

from .late_binding_audit_base import _late_module
import ast
import hashlib
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from . import (
    _fresh_tree_index,
    review_integrity_audit_base as _configuration,
    security_effect_audit as _effects,
)
from .security_effect_audit import (
    HTTP_CLIENT_METHODS as _HTTP_CALLS,
    SECURITY_EFFECT_CONTRACTS as SECURITY_EFFECT_CONTRACTS,
    SECURITY_EFFECT_WITNESS_SCHEMA as SECURITY_EFFECT_WITNESS_SCHEMA,
)
from . import node_span as _finite_source_span
import base64
import binascii
import inspect
from . import semantic_credential_sensor_audit_base


def _security_source_path(index, module):
    """Resolve an already captured module by identity, caching only its path map."""
    snapshots = getattr(index, "snapshots", None)
    if not isinstance(snapshots, dict) or not isinstance(module, ast.Module):
        return None
    cache = getattr(index, "_finite_capture_module_paths", None)
    if cache is None:
        cache = {id(tree): path for path, tree in snapshots.items()}
        index._finite_capture_module_paths = cache
    path = cache.get(id(module))
    return path if path is not None and snapshots.get(path) is module else None


def _security_helper_source_context(call, function):
    from . import security_effect_audit as flow

    module = flow._security_module_scope(getattr(call, "_security_lexical_scope", None))
    index = getattr(module, "_security_source_model", None)
    return module, index, _security_source_path(index, module)


def _new_security_request_alias_memo(tree):
    """Create bounded, invocation-local request alias caches for one AST."""
    return {"tree": tree, "values": {}, "pairs": 0, "bytes": 0}


def _security_scope_request_aliases(scope, aliases, flow_statement=None):
    """Resolve request aliases, reusing only exact-prefix results in one scan."""
    from . import test_oracle_misuse_audit_base as request_contracts

    from . import security_effect_audit as review_integrity, import_context_audit_base

    audit = _late_module("review_audits")

    memo = request_contracts._SECURITY_REQUEST_ALIAS_MEMO.get()
    module = review_integrity._security_module_scope(scope) if scope else None
    if not memo or module is None or module is not memo["tree"]:
        return _security_scope_request_aliases_uncached(scope, aliases, flow_statement)
    alias_items = tuple(sorted(aliases.items()))
    key = (module, scope, flow_statement, alias_items)
    cached = memo["values"].get(key)
    if cached is not None:
        return dict(cached)
    if isinstance(scope, ast.Module):
        resolved = _security_request_alias_module_bindings(
            module, alias_items, flow_statement
        )
    elif isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        resolved = _security_request_alias_module_bindings(module, alias_items, None)
        local_names = set(getattr(scope, "_security_local_names", set()))
        local_names.update(getattr(scope, "_security_parameter_names", set()))
        for name in local_names:
            resolved.pop(name, None)
        resolved = import_context_audit_base._security_apply_import_bindings(
            scope.body, resolved, flow_statement, audit
        )
    else:
        resolved = _security_request_alias_module_bindings(module, alias_items, None)
    _security_store_request_alias_bindings(memo, key, alias_items, resolved)
    return dict(resolved)


def _security_scope_request_aliases_uncached(scope, aliases, flow_statement):
    """Run the compatibility alias walk without consulting an invocation memo."""
    audit = _late_module("review_audits")
    from .import_context_audit_base import _security_apply_import_bindings
    from .security_effect_audit import _security_module_scope

    module = _security_module_scope(scope) if scope is not None else None
    if module is None:
        resolved = dict(aliases)
    else:
        module_stop = flow_statement if scope is module else None
        resolved = _security_apply_import_bindings(module.body, {}, module_stop, audit)
    if isinstance(scope, ast.Module):
        return resolved
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return resolved
    local_names = set(getattr(scope, "_security_local_names", set()))
    local_names.update(getattr(scope, "_security_parameter_names", set()))
    for name in local_names:
        resolved.pop(name, None)
    return _security_apply_import_bindings(scope.body, resolved, flow_statement, audit)


def _security_request_alias_module_bindings(module, alias_items, stop):
    """Return full or exact-prefix module bindings in the active invocation."""
    from . import test_oracle_misuse_audit_base as request_contracts

    audit = _late_module("review_audits")
    from .import_context_audit_base import _security_apply_import_bindings

    memo = request_contracts._SECURITY_REQUEST_ALIAS_MEMO.get()
    key = (module, module, stop, alias_items)
    cached = memo["values"].get(key)
    if cached is not None:
        return dict(cached)
    resolved = _security_apply_import_bindings(module.body, {}, stop, audit)
    _security_store_request_alias_bindings(memo, key, alias_items, resolved)
    return dict(resolved)


def _security_store_request_alias_bindings(memo, key, alias_items, resolved):
    """Store a defensive alias copy only while all invocation budgets allow it."""
    from . import test_oracle_misuse_audit_base as request_contracts

    if key in memo["values"]:
        return
    if len(memo["values"]) >= request_contracts._SECURITY_REQUEST_ALIAS_MAX_ENTRIES:
        return
    value = dict(resolved)
    pair_count = len(alias_items) + len(value)
    if memo["pairs"] + pair_count > request_contracts._SECURITY_REQUEST_ALIAS_MAX_PAIRS:
        return
    byte_count = sum(
        len(str(k).encode("utf-8")) + len(str(v).encode("utf-8"))
        for k, v in alias_items
    )
    byte_count += sum(
        len(str(k).encode("utf-8")) + len(str(v).encode("utf-8"))
        for k, v in value.items()
    )
    if memo["bytes"] + byte_count > request_contracts._SECURITY_REQUEST_ALIAS_MAX_BYTES:
        return
    memo["values"][key] = value
    memo["pairs"] += pair_count
    memo["bytes"] += byte_count


_security_scope_request_aliases = (
    semantic_credential_sensor_audit_base._security_scope_request_aliases
)


_AUTH_TEMPLATE = re.compile(r"(?:^\$\{[^}]+\}$|^<[^>]+>$|^your[-_]$|\{[^{}]+\})", re.I)


_SECURITY_EFFECT_WITNESS_SCHEMA_BASELINE = SECURITY_EFFECT_WITNESS_SCHEMA


_SECURITY_EFFECT_CONTRACTS_BASELINE = SECURITY_EFFECT_CONTRACTS


_DJANGO_LOADER_ROOTS = tuple(
    "django.core.wsgi.get_wsgi_application django.core.asgi.get_asgi_application django.core.management.execute_from_command_line os.environ".split()
)


def _security_statement_operand_flow(statement, scope, flow):
    if not isinstance(statement, (ast.Expr, ast.Return)) or not isinstance(
        statement.value, ast.Call
    ):
        return flow
    calls = getattr(scope, "_security_calls_by_statement", {}).get(id(statement))
    if calls != [statement.value] or not _security_call_operand_evaluation_inert(
        statement.value
    ):
        return flow
    return (flow[0].copy(), *flow[1:])


def _security_call_operand_evaluation_inert(call):
    if any(keyword.arg is None for keyword in call.keywords):
        return False
    allowed = (ast.Name, ast.Constant, ast.List, ast.Tuple, ast.Load)
    operands = (*call.args, *(keyword.value for keyword in call.keywords))
    return all(
        isinstance(node, allowed) for operand in operands for node in ast.walk(operand)
    )


def _canonical_http_call(node, aliases):
    name = _configuration._canonical(node, aliases)
    if name in _effects._HTTP_PROVIDERS:
        return name
    if (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Call)
        and _configuration._canonical(node.func.value, aliases)
        in {"httpx.Client", "requests.Session"}
        and node.func.attr in _HTTP_CALLS
    ):
        return f"{_configuration._canonical(node.func.value, aliases)}.{node.func.attr}"
    return ""


def validation_modules():
    """Include semantic sensor implementations in native cache identity."""

    return (_late_module("semantic_credential_sensor"),)


def _signing_inventory_input_closed(source_bytes, bindings):
    if not isinstance(source_bytes, dict) or not isinstance(bindings, dict):
        return False
    if any(
        not isinstance(name, str)
        or not isinstance(raw, bytes)
        or Path(name).is_absolute()
        or ".." in Path(name).parts
        or Path(name).as_posix() != name
        or len(raw) > 1_000_000
        for name, raw in source_bytes.items()
    ):
        return False
    return not (
        not set(bindings).issubset(source_bytes)
        or {name for name in source_bytes if Path(name).suffix == ".py"}
        != {name for name in bindings if Path(name).suffix == ".py"}
        or len(source_bytes) > 2000
        or sum(len(raw) for raw in source_bytes.values()) > 32 * 1024 * 1024
    )


def _signing_inventory_snapshots(source_bytes, bindings, bind_security_call_scopes):
    # The sole caller has already validated the complete input shape and bounds.
    snapshots, captured, inventory = {}, {}, {}
    for name, digest in bindings.items():
        raw, path = source_bytes.get(name), Path(name)
        if sha256(raw).hexdigest() != digest:
            return None
        if path.suffix != ".py":
            continue
        try:
            tree = ast.parse(raw)
        except (SyntaxError, ValueError, UnicodeError, RecursionError):
            return None
        tree._oracle_source_sha256 = digest
        bind_security_call_scopes(tree)
        tree._oracle_structure_sha256 = sha256(ast.dump(tree).encode()).hexdigest()
        snapshots[path], captured[path], inventory[path] = tree, raw, digest
    return snapshots, captured, inventory


def _flask_credential_declaration(finding, tree, key):
    declaration = _flask_config_key_declaration_in_tree(
        tree, key, location=(finding.get("line"), finding.get("column", 0))
    )
    if declaration is None or _signing_rejection_or_reflection(tree):
        return None
    return (
        declaration
        if (declaration.lineno, declaration.col_offset)
        == (
            finding.get("line"),
            finding.get("column", 0),
        )
        else None
    )


def _flask_config_key_declaration(index, path, key):
    tree = index.snapshots.get(path)
    if tree is None or not index.validate(path):
        return None
    return _flask_config_key_declaration_in_tree(tree, key)


def _flask_config_key_declaration_in_tree(tree, key, *, location=None):
    scopes = [tree, *(node for node in tree.body if isinstance(node, ast.ClassDef))]
    declarations = [
        declaration
        for scope in scopes
        for declaration in [_flask_scope_key_declaration(scope, key)]
        if declaration is not None
        and (
            location is None or (declaration.lineno, declaration.col_offset) == location
        )
    ]
    return declarations[0] if len(declarations) == 1 else None


def _flask_scope_key_declaration(tree, key):
    declarations = [
        node
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and any(
            isinstance(target, ast.Name) and target.id == key
            for target in (
                node.targets if isinstance(node, ast.Assign) else [node.target]
            )
        )
    ]
    writes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == key
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    return declarations[0] if len(declarations) == len(writes) == 1 else None


def _flask_imported_key_written(target, context, key):
    from .review_audits_base import _resolved_ast_name

    names = {
        name[:-3].replace("/", ".")
        for name, path in context["paths"].items()
        if path == target and name.endswith(".py")
    }
    suffix = target.with_suffix("").as_posix().split("/")
    names.update(".".join(suffix[-length:]) for length in range(1, len(suffix) + 1))
    return any(
        isinstance(node, ast.Attribute)
        and node.attr == key
        and isinstance(node.ctx, (ast.Store, ast.Del))
        and _resolved_ast_name(node.value, context["aliases"][path]) in names
        for path, tree in context["index"].snapshots.items()
        for node in ast.walk(tree)
    )


def _flask_static_module_bindings(tree):
    from .import_context_audit_base import _bound_names

    names, stars, declarations = set(), [], []
    for statement in tree.body:
        names.update(_bound_names(statement))
        if isinstance(statement, ast.ImportFrom) and any(
            item.name == "*" for item in statement.names
        ):
            stars.append(statement)
        if _flask_assigns_module_name(statement, "__all__"):
            declarations.append(statement)
    names.discard("*")
    return names, stars, declarations


def _flask_assigns_module_name(statement, name):
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return False
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return any(isinstance(target, ast.Name) and target.id == name for target in targets)


def _flask_explicit_module_exports(tree, names, declarations):
    from .review_audits_base import _name

    all_writes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == "__all__"
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if declarations:
        if len(declarations) != 1 or len(all_writes) != 1:
            return None
        if any(
            isinstance(node, ast.Call)
            and any(
                isinstance(child, ast.Name) and child.id == "__all__"
                for child in ast.walk(node)
            )
            for node in ast.walk(tree)
        ):
            return None
        if any(
            isinstance(node, (ast.Attribute, ast.Subscript))
            and _name(node).startswith(("__all__.", "__all__["))
            for node in ast.walk(tree)
        ):
            return None
        value = declarations[0].value
        if not isinstance(value, (ast.List, ast.Tuple)) or not all(
            isinstance(item, ast.Constant) and isinstance(item.value, str)
            for item in value.elts
        ):
            return None
        exported = {item.value for item in value.elts}
        if not exported <= names:
            return None
    else:
        exported = {name for name in names if not name.startswith("_")}
    return None if _flask_module_exports_dynamic(tree) else exported


def _flask_module_exports_dynamic(tree):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if any(binding_occurrences(tree.body, name) for name in ("__getattr__", "__dir__")):
        return True
    dynamic = {"eval", "exec", "globals", "locals", "vars", "setattr", "__import__"}
    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nodes = [
                *statement.decorator_list,
                *statement.args.defaults,
                *statement.args.kw_defaults,
            ]
        elif isinstance(statement, ast.ClassDef):
            nodes = [*statement.decorator_list, *statement.bases, *statement.keywords]
        else:
            nodes = [statement]
        if any(
            isinstance(node, ast.Call)
            and (
                isinstance(node.func, ast.Name)
                and node.func.id in dynamic
                or isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
            )
            for root in nodes
            if isinstance(root, ast.AST)
            for node in ast.walk(root)
        ):
            return True
    return False


def _signing_import_generation(context):
    index = context["index"]
    return (
        index.root,
        tuple(
            sorted(
                (
                    str(p),
                    id(t),
                    id(index.source_bytes.get(p)),
                    index.inventory.get(p),
                    getattr(t, "_oracle_source_sha256", None),
                )
                for p, t in index.snapshots.items()
            )
        ),
        tuple(sorted((name, str(path)) for name, path in context["paths"].items())),
        tuple(sorted((str(path), digest) for path, digest in index.inventory.items())),
        tuple(sorted(str(path) for path in index.source_bytes)),
    )


def _flask_config_reader_argument(node, parents, graph, path):
    from .credential_role_identity_effects_audit_base import _enclosing_function

    call = parents.get(id(node))
    if not isinstance(call, ast.Call) or call.args != [node] or call.keywords:
        return False
    match call.func:
        case ast.Attribute(
            attr="from_object",
            value=ast.Attribute(attr="config", value=receiver),
        ):
            selected = graph.binding(path, receiver, _enclosing_function(call, parents))
        case _:
            return False
    return (
        selected is not None
        and selected["framework"] == "flask"
        and selected["kind"] == "application"
    )


def _flask_module_aliases(path, tree, context):
    aliases = dict(context["aliases"].get(path, {}))
    if _signing_framework_external(context, "flask") and any(
        isinstance(node, ast.ImportFrom)
        and node.module == "flask"
        and not node.level
        and any(item.name == "*" for item in node.names)
        for node in tree.body
    ):
        for name in (
            "Flask",
            "request",
            "session",
            "redirect",
            "current_app",
            "current_user",
        ):
            if name not in aliases and not _name_writes(tree, name):
                aliases[name] = "flask." + name
    return aliases


def _name_writes(scope, name):
    return any(
        isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, (ast.Store, ast.Del))
        for node in ast.walk(scope)
    )


def _flask_password_config_comparison(
    test, receiver, aliases, scope, flow_statement, alias_reader
):
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    if not isinstance(test.ops[0], ast.Eq) or len(test.comparators) != 1:
        return None
    left, right = test.left, test.comparators[0]
    for config_side, request_side in ((left, right), (right, left)):
        key = _flask_config_field(config_side, receiver)
        if key is None:
            continue
        if _flask_password_request_value(
            request_side, aliases, scope, flow_statement, alias_reader
        ):
            return key, test
    return None


def _flask_password_request_value(node, aliases, scope, flow_statement, alias_reader):
    if isinstance(node, ast.Name):
        return _flask_password_local_value(
            node, aliases, scope, flow_statement, alias_reader
        )
    if isinstance(node, ast.Subscript):
        return (
            isinstance(node.slice, ast.Constant)
            and node.slice.value == "password"
            and _http_request_mapping(
                node.value, aliases, scope, flow_statement, alias_reader, "password"
            )
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "password"
    ):
        return _http_request_mapping(
            node.func.value, aliases, scope, flow_statement, alias_reader, "password"
        )
    return False


def _flask_password_local_value(node, aliases, scope, flow_statement, alias_reader):
    writes = [
        statement
        for statement in _flask_preceding_statements(scope, flow_statement)
        if any(
            isinstance(target, ast.Name)
            and target.id == node.id
            and isinstance(target.ctx, (ast.Store, ast.Del))
            for target in ast.walk(statement)
        )
    ]
    if not writes:
        return False
    reaching = max(writes, key=lambda statement: statement.lineno)
    return (
        isinstance(reaching, (ast.Assign, ast.AnnAssign))
        and not (isinstance(reaching.value, ast.Name) and reaching.value.id == node.id)
        and _flask_password_request_value(
            reaching.value, aliases, scope, reaching, alias_reader
        )
    )


def _flask_preceding_statements(scope, statement):
    parents = {
        id(child): parent
        for parent in ast.walk(scope)
        for child in ast.iter_child_nodes(parent)
    }
    current = statement
    while current is not scope:
        parent = parents.get(id(current))
        if parent is None:
            return
        for _field, body in ast.iter_fields(parent):
            if isinstance(body, list) and current in body:
                yield from body[: body.index(current)]
        current = parent


def _flask_config_field(node, receiver):
    return (
        node.slice.value
        if isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "config"
        and isinstance(node.value.value, ast.Name)
        and node.value.value.id == receiver
        else None
    )


def _flask_session_grant(statements, aliases, scope, alias_reader):
    for position, node in enumerate(statements):
        if not isinstance(node, ast.Assign) or not (
            isinstance(node.value, ast.Constant) and node.value.value is True
        ):
            continue
        if not any(
            isinstance(target, ast.Subscript)
            and isinstance(target.ctx, ast.Store)
            and isinstance(target.slice, ast.Constant)
            and target.slice.value == "logged_in"
            and _flask_resolves_to(
                target.value, "flask.session", aliases, scope, node, alias_reader
            )
            for target in node.targets
        ):
            continue
        if _flask_path_conditions_clear(scope, node) and _flask_grant_persists(
            statements[position + 1 :], aliases, scope, alias_reader
        ):
            return node
    return None


def _flask_grant_persists(statements, aliases, scope, alias_reader):
    for statement in statements:
        if _flask_session_escapes(statement, aliases, scope, alias_reader):
            return False
        for node in ast.walk(statement):
            if isinstance(node, ast.Subscript) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                if _flask_resolves_to(
                    node.value, "flask.session", aliases, scope, statement, alias_reader
                ) and (
                    not isinstance(node.slice, ast.Constant)
                    or node.slice.value == "logged_in"
                ):
                    return False
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and _flask_resolves_to(
                    node.func.value,
                    "flask.session",
                    aliases,
                    scope,
                    statement,
                    alias_reader,
                )
                and node.func.attr not in {"get", "keys", "values", "items", "copy"}
            ):
                return False
        if isinstance(statement, ast.Return):
            return True
        if isinstance(statement, ast.Raise):
            return False
    return False


def _flask_session_escapes(statement, aliases, scope, alias_reader):
    values = []
    for node in ast.walk(statement):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.Return)):
            values.append(node.value)
        elif isinstance(node, ast.Call):
            values.extend(node.args)
            values.extend(keyword.value for keyword in node.keywords)
    return any(
        isinstance(node, (ast.Name, ast.Attribute))
        and _flask_resolves_to(
            node, "flask.session", aliases, scope, statement, alias_reader
        )
        for value in values
        if value is not None
        for node in ast.walk(value)
    )


def _flask_login_wrapper(tree, aliases):
    wrappers = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "login_required"
    ]
    reassigned = any(
        isinstance(node, ast.Name)
        and node.id == "login_required"
        and isinstance(node.ctx, (ast.Store, ast.Del))
        for node in ast.walk(tree)
    )
    if len(wrappers) != 1 or reassigned:
        return None
    wrapper = wrappers[0]
    if not wrapper.args.args:
        return None
    view_parameter = wrapper.args.args[0].arg
    inner = [node for node in wrapper.body if isinstance(node, ast.FunctionDef)]
    if len(inner) != 1:
        return None
    returned = [
        node
        for node in wrapper.body
        if isinstance(node, ast.Return)
        and isinstance(node.value, ast.Name)
        and node.value.id == inner[0].name
    ]
    if len(returned) != 1 or not _flask_path_conditions_clear(wrapper, returned[0]):
        return None
    if any(
        node is not inner[0]
        and node is not returned[0]
        and not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        for node in wrapper.body
    ):
        return None
    guarded = inner[0]
    for position, statement in enumerate(guarded.body):
        if not isinstance(statement, ast.If) or statement.orelse:
            continue
        if (
            _flask_session_get_key(statement.test, "logged_in", aliases, guarded)
            is False
        ):
            continue
        allowed = [
            node
            for node in ast.walk(statement)
            if isinstance(node, ast.Return)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id == view_parameter
        ]
        denied = guarded.body[position + 1 :]
        if (
            len(allowed) == 1
            and all(
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                for node in guarded.body[:position]
            )
            and any(isinstance(node, ast.Return) for node in denied)
            and not any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == view_parameter
                for sibling in denied
                for node in ast.walk(sibling)
            )
            and _flask_path_conditions_clear(guarded, statement)
        ):
            return {"function": wrapper, "guard": statement}
    return None


def _flask_session_get_key(node, key, aliases, scope):
    from .semantic_credential_sensor_audit_base import _security_scope_request_aliases

    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == key
    ):
        return False
    return _flask_resolves_to(
        node.func.value,
        "flask.session",
        aliases,
        scope,
        node,
        _security_scope_request_aliases,
    )


def _flask_resolves_to(node, expected, aliases, scope, statement, alias_reader):
    from .review_audits_base import _name

    resolved = alias_reader(scope, aliases, statement)
    raw = _name(node)
    head, _, tail = raw.partition(".")
    return resolved.get(head, "") + ("." + tail if tail else "") == expected


def _flask_path_conditions_clear(scope, node):
    parents = {
        id(child): parent
        for parent in ast.walk(scope)
        for child in ast.iter_child_nodes(parent)
    }
    current = node
    while current is not scope:
        parent = parents.get(id(current))
        if parent is None:
            return False
        if not _security_control_branch_possible(parent, current):
            return False
        if not _security_no_prior_terminator(parent, current):
            return False
        current = parent
    return True


def _credential_private_key_declaration(finding, tree):
    facts = finding.get("facts", {})
    name = facts.get("name") if isinstance(facts, dict) else None
    candidates = []
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        if (node.lineno, node.col_offset) != (
            finding.get("line"),
            finding.get("column", 0),
        ):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            continue
        value = node.value
        if not isinstance(value, ast.Constant) or type(value.value) is not str:
            continue
        if not _credential_pem_private_key(value.value):
            continue
        if isinstance(name, str) and name != targets[0].id:
            continue
        if _credential_module_rebound(tree, targets[0].id, node):
            continue
        writes = [
            item
            for item in ast.walk(tree)
            if isinstance(item, ast.Name)
            and item.id == targets[0].id
            and isinstance(item.ctx, (ast.Store, ast.Del))
        ]
        if len(writes) == 1:
            candidates.append((node, targets[0].id))
    return candidates[0] if len(candidates) == 1 else None


def _credential_pem_private_key(value):
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

    match = re.fullmatch(
        r"\s*-----BEGIN (?P<label>(?:RSA )?PRIVATE KEY)-----\s+(?P<body>[A-Za-z0-9+/=\s]+)-----END (?P=label)-----\s*",
        value,
    )
    if match is None or len(value) > 65536:
        return False
    try:
        raw = base64.b64decode("".join(match["body"].split()), validate=True)
        return isinstance(load_der_private_key(raw, password=None), RSAPrivateKey)
    except (ValueError, TypeError, binascii.Error):
        return False


def _credential_function_nodes(function):
    nodes, pending = [], list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        nodes.append(node)
        pending.extend(ast.iter_child_nodes(node))
    return nodes


def _credential_name_writes(scope, name):
    return sum(
        isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, (ast.Store, ast.Del))
        for node in ast.walk(scope)
    )


def _credential_module_rebound(tree, name, declaration):
    from .import_context_audit_base import _bound_names

    return any(
        name in _bound_names(statement)
        for statement in tree.body
        if statement is not declaration
    )


def _credential_transfer_precedes(source, use):
    before, after = (
        _credential_control_context(source),
        _credential_control_context(use),
    )
    try_bodies = set()
    child = use
    while (parent := getattr(child, "_security_parent", None)) is not None:
        if isinstance(parent, ast.Try) and child in parent.body:
            try_bodies.add((id(parent), "body", None))
        child = parent
    return (
        (source.lineno, source.col_offset) < (use.lineno, use.col_offset)
        and after[: len(before)] == before
        and all(context in try_bodies for context in after[len(before) :])
        and security_precondition_path_possible(source)
        and security_precondition_path_possible(use)
    )


def _credential_control_context(node):
    context = []
    child = node
    while (parent := getattr(child, "_security_parent", None)) is not None:
        if isinstance(
            parent,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.Try,
                ast.With,
                ast.AsyncWith,
                ast.Match,
            ),
        ):
            for field, value in ast.iter_fields(parent):
                if field not in {"body", "orelse", "finalbody", "handlers", "cases"}:
                    continue
                if isinstance(value, list) and child in value:
                    index = (
                        value.index(child) if field in {"handlers", "cases"} else None
                    )
                    context.append((id(parent), field, index))
                    break
        elif isinstance(parent, ast.ExceptHandler) and child in parent.body:
            context.append((id(parent), "body", None))
        elif isinstance(parent, ast.match_case) and child in parent.body:
            context.append((id(parent), "body", None))
        child = parent
    return tuple(reversed(context))


def _credential_decoded_return(value, plaintext_name):
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr == "decode"
        and isinstance(value.func.value, ast.Name)
        and value.func.value.id == plaintext_name
        and len(value.args) <= 1
        and not value.keywords
        and all(
            isinstance(arg, ast.Constant) and isinstance(arg.value, str)
            for arg in value.args
        )
    )


def _credential_post_request_name(function, aliases):
    from .review_audits_base import _resolved_ast_name

    parameters = [*function.args.posonlyargs, *function.args.args]
    if not parameters:
        return None
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        canonical = _resolved_ast_name(target, aliases)
        if canonical == "django.views.decorators.http.require_POST":
            if not isinstance(decorator, ast.Call) or (
                not decorator.args and not decorator.keywords
            ):
                return parameters[0].arg
        if (
            canonical == "django.views.decorators.http.require_http_methods"
            and isinstance(decorator, ast.Call)
            and len(decorator.args) == 1
            and not decorator.keywords
            and isinstance(decorator.args[0], (ast.List, ast.Tuple))
            and any(
                isinstance(item, ast.Constant) and item.value == "POST"
                for item in decorator.args[0].elts
            )
        ):
            return parameters[0].arg
    return None


def _credential_json_body_map(node, function, aliases, request_name):
    from .review_audits_base import _resolved_ast_name

    if (
        not isinstance(node, ast.Call)
        or _resolved_ast_name(node.func, aliases) != "json.loads"
        or len(node.args) != 1
        or node.keywords
    ):
        return False
    value = node.args[0]
    if isinstance(value, ast.Name):
        assignments = [
            item
            for item in _credential_function_nodes(function)
            if isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
            and item.targets[0].id == value.id
        ]
        if (
            len(assignments) != 1
            or _credential_name_writes(function, value.id) != 1
            or not _credential_transfer_precedes(assignments[0], node)
        ):
            return False
        value = assignments[0].value
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
        if (
            value.func.attr != "decode"
            or value.args
            and not all(
                isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                for arg in value.args
            )
            or value.keywords
        ):
            return False
        value = value.func.value
    if not isinstance(value, ast.Attribute) or value.attr != "body":
        return False
    return (
        isinstance(value.value, ast.Name)
        and value.value.id == request_name
        and _django_http_body_payload(value, function, aliases)
    )


def _credential_json_mapping_unchanged(function, name):
    parents = {
        id(child): parent
        for parent in ast.walk(function)
        for child in ast.iter_child_nodes(parent)
    }
    if _credential_name_writes(function, name) != 1:
        return False
    for node in _credential_function_nodes(function):
        if (
            not isinstance(node, ast.Name)
            or node.id != name
            or not isinstance(node.ctx, ast.Load)
        ):
            continue
        attribute = parents.get(id(node))
        call = (
            parents.get(id(attribute)) if isinstance(attribute, ast.Attribute) else None
        )
        if (
            not isinstance(attribute, ast.Attribute)
            or attribute.value is not node
            or attribute.attr != "get"
            or not isinstance(call, ast.Call)
            or call.func is not attribute
            or len(call.args) != 1
            or call.keywords
            or not isinstance(call.args[0], ast.Constant)
            or not isinstance(call.args[0].value, str)
        ):
            return False
    return True


def _credential_request_password_value(node, mappings, function, use):
    if isinstance(node, ast.Name):
        assignments = [
            item
            for item in _credential_function_nodes(function)
            if isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
            and item.targets[0].id == node.id
        ]
        return (
            len(assignments) == 1
            and _credential_name_writes(function, node.id) == 1
            and _credential_transfer_precedes(assignments[0], use)
            and _credential_request_password_value(
                assignments[0].value, mappings, function, assignments[0]
            )
        )
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    mapping_assignments = (
        [
            item
            for item in _credential_function_nodes(function)
            if isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
            and item.targets[0].id == node.func.value.id
        ]
        if isinstance(node.func.value, ast.Name)
        else []
    )
    return (
        node.func.attr == "get"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in mappings
        and len(mapping_assignments) == 1
        and _credential_transfer_precedes(mapping_assignments[0], use)
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
        and "password" in node.args[0].value.casefold()
    )


def _credential_password_consumer(call, plaintext_name, aliases):
    from .review_audits_base import _resolved_ast_name

    name = _resolved_ast_name(call.func, aliases)
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        k.arg is None for k in call.keywords
    ):
        return False
    names = [k.arg for k in call.keywords]
    if len(names) != len(set(names)):
        return False
    if name == "django.contrib.auth.hashers.check_password":
        return (
            len(call.args) in {2, 3}
            and not call.keywords
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id == plaintext_name
        )
    if name == "django.contrib.auth.authenticate":
        passwords = [item.value for item in call.keywords if item.arg == "password"]
        return (
            len(call.args) <= 1
            and len(passwords) == 1
            and isinstance(passwords[0], ast.Name)
            and passwords[0].id == plaintext_name
        )
    return False


def _signing_configuration_witness(index, path, declaration, witness):
    return {
        "schema": "factory.security.signing-configuration.v1",
        "source_role": "published_literal_default",
        "consumer_role": witness["framework"] + ".SECRET_KEY",
        "declaration": _signing_source_span(index, path, declaration),
        "transfers": witness["transfers"],
        "supporting_sources": witness["supporting_sources"],
        "supporting_unresolved_imports": witness["unresolved_imports"],
        "supporting_projection_guards": witness["supporting_projection_guards"],
        "proof_scope": "captured_default_configuration_load",
        "deployment": "UNASSESSED",
        "runtime_execution": "not_performed",
        "configuration_overrides": "POSSIBLE; default load is the observed risk",
        "claim": "A published literal is wired as a framework signing-key default in captured application initialization.",
    }


def _signing_source_span(index, path, node):
    return {
        "path": index.relative(path),
        "sha256": index.inventory[path],
        "span": [node.lineno, node.col_offset, node.end_lineno, node.end_col_offset],
    }


def _signing_rejection_or_reflection(tree):
    """Unknown namespace replacement or a captured rejection guard must abstain."""
    nodes = list(ast.walk(tree))
    has_key = any(
        (isinstance(node, ast.Name) and node.id == "SECRET_KEY")
        or (isinstance(node, ast.Constant) and node.value == "SECRET_KEY")
        for node in nodes
    )
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id
        in {"globals", "locals", "vars", "exec", "eval", "setattr", "__import__"}
        or has_key
        and isinstance(node, ast.Raise)
        for node in nodes
    )


def _signing_framework_external(context, framework, execution_root=None):
    root = Path(".") if execution_root is None else Path(execution_root)
    return not any(
        Path(name) == root / (framework + ".py")
        or Path(name).is_relative_to(root / framework)
        for name in context["paths"]
    )


def _flask_config_mutated(scope, receiver, protected_keys=None):
    from .review_audits_base import _name

    protected_keys = {"SECRET_KEY"} if protected_keys is None else protected_keys
    writes = [
        node
        for node in ast.walk(scope)
        if isinstance(node, ast.Name)
        and node.id == receiver
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if len(writes) > 1:
        return True
    for node in ast.walk(scope):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and _name(node.value) in {
            receiver,
            receiver + ".config",
        }:
            return True
        if not isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
            continue
        if _name(node) in {receiver + ".config", receiver + ".secret_key"} or _name(
            node
        ).startswith(receiver + ".config."):
            return True
        if (
            isinstance(node, ast.Subscript)
            and _name(node.value) == receiver + ".config"
        ):
            if (
                not isinstance(node.slice, ast.Constant)
                or node.slice.value in protected_keys
            ):
                return True
    return False


def _signing_helper_receiver(helper, call, receiver):
    if (
        helper is None
        or helper.decorator_list
        or helper.args.vararg
        or helper.args.kwarg
    ):
        return None
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    keywords = {kw.arg: kw.value for kw in call.keywords}
    if None in keywords or len(keywords) != len(call.keywords):
        return None
    args = helper.args
    positional = [*args.posonlyargs, *args.args]
    defaults = (
        dict(zip([arg.arg for arg in positional[-len(args.defaults) :]], args.defaults))
        if args.defaults
        else {}
    )
    defaults.update(
        {
            arg.arg: value
            for arg, value in zip(args.kwonlyargs, args.kw_defaults)
            if value is not None
        }
    )
    parameters = [
        inspect.Parameter(
            arg.arg,
            (
                inspect.Parameter.POSITIONAL_ONLY
                if arg in args.posonlyargs
                else (
                    inspect.Parameter.KEYWORD_ONLY
                    if arg in args.kwonlyargs
                    else inspect.Parameter.POSITIONAL_OR_KEYWORD
                )
            ),
            default=defaults.get(arg.arg, inspect.Parameter.empty),
        )
        for arg in [*positional, *args.kwonlyargs]
    ]
    try:
        bound = inspect.Signature(parameters).bind(*call.args, **keywords)
    except (TypeError, ValueError):
        return None
    if not positional:
        return None
    actual = bound.arguments.get(positional[0].arg)
    if not isinstance(actual, ast.Name) or actual.id != receiver:
        return None
    return positional[0].arg


def _flask_constructor_arguments(call):
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    keywords = {kw.arg: kw.value for kw in call.keywords}
    if None in keywords or len(keywords) != len(call.keywords):
        return False
    names = (
        "import_name",
        "static_url_path",
        "static_folder",
        "static_host",
        "host_matching",
        "subdomain_matching",
        "template_folder",
        "instance_path",
        "instance_relative_config",
        "root_path",
    )
    params = [
        inspect.Parameter(
            name,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            default=inspect.Parameter.empty if position == 0 else None,
        )
        for position, name in enumerate(names)
    ]
    try:
        actual = (
            inspect.Signature(params)
            .bind(*call.args, **keywords)
            .arguments["import_name"]
        )
    except (TypeError, ValueError):
        return False
    return (
        isinstance(actual, ast.Name)
        and actual.id == "__name__"
        or isinstance(actual, ast.Constant)
        and isinstance(actual.value, str)
        and bool(actual.value)
    )


def _native_input_precondition_eligible(call, canonical, primitive, scope, flow):
    supported = {
        "SECURITY_DYNAMIC_EXECUTION",
        "SECURITY_OS_COMMAND",
        "SECURITY_SHELL_COMMAND",
        "SECURITY_UNSAFE_DESERIALIZATION",
        "SECURITY_UNSAFE_YAML",
    }
    module = flow._security_module_scope(scope)
    return (
        primitive is not None
        and primitive["code"] in supported
        and call.args
        and security_precondition_call_shape(call, canonical)
        and security_precondition_path_possible(call)
        and flow.security_precondition_providers_confirmed(module)
    )


def _persisted_base_providers(index, wrapper, owner, path):
    from .pytest_collection_audit_base import _app_source_symbol, _app_expression_name
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .runtime_integrity_audit_base import _conditional_module_name

    additional = []
    for base in owner.bases:
        base_ref = _app_source_symbol(wrapper, path, base)
        if base_ref is None:
            continue  # Constructed default Model member is closed by its provider contract.
        base_path, declaration = base_ref
        if isinstance(declaration, ast.ClassDef) and any(
            binding_occurrences(declaration.body, name)
            for name in {"query", "query_class", "__query_class__"}
        ):
            return None
        base_canonical = _app_expression_name(wrapper, path, base)
        if base_canonical is None and isinstance(base, ast.Name):
            base_canonical = (
                _conditional_module_name(index.relative(base_path)) + "." + base.id
            )
        if base_canonical is not None and isinstance(base, ast.Name):
            additional.append(
                (base_canonical, (base_path, base_canonical.rsplit(".", 1)[1]))
            )
    return tuple(additional)


def supported_security_precondition(
    node, source_role, consumer_role, effect_witness=None
):
    """Describe a native producer's local premise, never runtime exploitability."""
    premise = {
        "schema": "factory.security.precondition.v1",
        "status": "SUPPORTED",
        "source_role": source_role,
        "consumer_role": consumer_role,
        "sink_span": [
            node.lineno,
            node.col_offset,
            node.end_lineno,
            node.end_col_offset,
        ],
        "proof_scope": "local_static_wiring",
        "runtime_execution": "not_performed",
        "deployment": "UNASSESSED",
    }
    if effect_witness is not None:
        premise["effect_witness"] = {
            "schema": _SECURITY_EFFECT_WITNESS_SCHEMA_BASELINE,
            "source_role": source_role,
            "consumer_role": consumer_role,
            "effect_kind": effect_witness["effect_kind"],
            "source_span": effect_witness["source_span"],
            "sink_span": [
                node.lineno,
                node.col_offset,
                node.end_lineno,
                node.end_col_offset,
            ],
            "effect_facts": effect_witness["effect_facts"],
        }
    return premise


def _http_request_mapping(node, aliases, scope, flow_statement, alias_reader, key):
    from .review_audits_base import _name

    if isinstance(node, ast.Call):
        if node.args or node.keywords:
            return False
        raw = _name(node.func)
    elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
        raw = _name(node)
    else:
        return False
    scope = scope or getattr(node, "_security_lexical_scope", None)
    flow_statement = flow_statement or getattr(node, "_security_flow_statement", None)
    resolved = alias_reader(scope, aliases, flow_statement)
    head, _, tail = raw.partition(".")
    canonical = resolved.get(head, "") + ("." + tail if tail else "")
    if isinstance(node, ast.Call):
        return (
            canonical == "flask.request.get_json"
            and _request_mapping_value_unchanged(node, scope, key)
        )
    recognized = canonical in {
        "flask.request.args",
        "flask.request.form",
        "flask.request.json",
    } or _django_http_body_payload(node, scope, resolved, {"GET", "POST"})
    return recognized and _request_mapping_value_unchanged(node, scope, key)


def _request_mapping_aliases(node, nodes):
    origin, aliases = ast.dump(node, include_attributes=False), set()

    def references(value):
        return (
            isinstance(value, (ast.Attribute, ast.Call))
            and ast.dump(value, include_attributes=False) == origin
            or isinstance(value, ast.Name)
            and value.id in aliases
        )

    for _ in range(len(nodes)):
        before = len(aliases)
        for item in nodes:
            if isinstance(item, (ast.Assign, ast.AnnAssign)) and references(item.value):
                targets = (
                    item.targets if isinstance(item, ast.Assign) else [item.target]
                )
                aliases.update(t.id for t in targets if isinstance(t, ast.Name))
        if len(aliases) == before:
            return references
    return references


def _request_mapping_value_unchanged(node, scope, key):
    if scope is None:
        return False
    nodes = list(ast.walk(scope))
    references = _request_mapping_aliases(node, nodes)
    return not any(_request_mapping_mutation(item, references, key) for item in nodes)


def _request_mapping_mutation(item, references, key):
    if (
        isinstance(item, ast.Subscript)
        and isinstance(item.ctx, (ast.Store, ast.Del))
        and references(item.value)
    ):
        return not (
            isinstance(item.slice, ast.Constant)
            and isinstance(item.slice.value, str)
            and item.slice.value != key
        )
    if (
        isinstance(item, ast.Attribute)
        and isinstance(item.ctx, (ast.Store, ast.Del))
        and references(item.value)
    ):
        return True
    if isinstance(item, ast.Call):
        if isinstance(item.func, ast.Attribute) and references(item.func.value):
            return _credential_get_source_key(item) is None
        return any(
            references(value)
            for value in [*item.args, *(kw.value for kw in item.keywords)]
        )
    return isinstance(item, (ast.Return, ast.Yield)) and references(item.value)


def _django_http_body_payload(node, scope, resolved, attributes=frozenset({"body"})):
    from .review_audits_base import _name

    if node.attr not in attributes or not isinstance(node.value, ast.Name):
        return False
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    args = [*scope.args.posonlyargs, *scope.args.args]
    if not args or node.value.id != args[0].arg:
        return False
    if any(
        isinstance(item, ast.Name)
        and item.id == node.value.id
        and isinstance(item.ctx, (ast.Store, ast.Del))
        for item in ast.walk(scope)
    ):
        return False
    inventory = list(ast.walk(scope))
    if any(
        isinstance(item, ast.Attribute)
        and item.attr == node.attr
        and isinstance(item.ctx, (ast.Store, ast.Del))
        for item in inventory
    ):
        return False
    parents = {
        id(child): parent
        for parent in inventory
        for child in ast.iter_child_nodes(parent)
    }
    if any(
        isinstance(item, ast.Name)
        and item.id == node.value.id
        and isinstance(item.ctx, ast.Load)
        and not (
            isinstance(parents.get(id(item)), ast.Attribute)
            and parents[id(item)].value is item
            and isinstance(parents[id(item)].ctx, ast.Load)
            and not parents[id(item)].attr.startswith("__")
        )
        for item in inventory
    ):
        return False
    for decorator in scope.decorator_list:
        expression = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = _name(expression)
        root, _, suffix = name.partition(".")
        bound = resolved.get(root, "") + ("." + suffix if suffix else "")
        if bound in {
            "django.views.decorators.http.require_http_methods",
            "django.views.decorators.http.require_POST",
            "django.views.decorators.http.require_GET",
            "django.views.decorators.http.require_safe",
        }:
            return True
    return False


def log_percent_slots(message):
    """Read actual percent-format conversion slots, excluding escaped percent signs."""
    return [
        code
        for code in re.findall(
            r"%(?:\([^)]*\))?[-+#0 ]*(?:\d+|\*)?(?:\.\d+|\.\*)?([a-zA-Z%])",
            message,
        )
        if code != "%"
    ]


def security_precondition_call_shape(node, canonical):
    """Restrict support to modeled, unambiguous dangerous argument slots."""
    if len(node.args) != 1 or isinstance(node.args[0], ast.Starred):
        return False
    keyword_values = {item.arg: item.value for item in node.keywords}
    if None in keyword_values or len(keyword_values) != len(node.keywords):
        return False
    if canonical in _POSITIONAL_SECURITY_CALLS:
        return not keyword_values
    if canonical in _SHELL_SECURITY_CALLS:
        return _security_shell_call_shape(keyword_values)
    if canonical == "yaml.load" and set(keyword_values) == {"Loader"}:
        return _security_yaml_loader_call_shape(node, keyword_values)
    return False


_POSITIONAL_SECURITY_CALLS = {
    "eval",
    "exec",
    "builtins.eval",
    "builtins.exec",
    "os.system",
    "pickle.loads",
    "_pickle.loads",
    "dill.loads",
    "yaml.unsafe_load",
}


_SHELL_SECURITY_CALLS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
}


def _security_shell_call_shape(keyword_values):
    return (
        set(keyword_values) == {"shell"}
        and isinstance(keyword_values["shell"], ast.Constant)
        and keyword_values["shell"].value is True
    )


def _security_yaml_loader_call_shape(node, keyword_values):
    from .review_audits_base import _name, _security_aliases
    from .review_integrity_audit_base import _security_flow_bindings
    from .security_effect_audit import _security_module_scope

    scope = getattr(node, "_security_lexical_scope", None) or getattr(
        node, "_oracle_scope", None
    )
    module = _security_module_scope(scope)
    aliases = _security_aliases(module.body) if isinstance(module, ast.Module) else {}
    resolved, _constants = _security_flow_bindings(node, aliases)
    raw = _name(keyword_values["Loader"])
    head, _, tail = raw.partition(".")
    return resolved.get(head, "") + ("." + tail if tail else "") in {
        "yaml.Loader",
        "yaml.UnsafeLoader",
        "yaml.CLoader",
        "yaml.CUnsafeLoader",
    }


def security_precondition_path_possible(node):
    """Reject syntactically dead or unmodeled short-circuit sink positions."""
    child = node
    while (parent := getattr(child, "_security_parent", None)) is not None:
        if not _security_control_branch_possible(parent, child):
            return False
        if not _security_no_prior_terminator(parent, child):
            return False
        child = parent
    return True


def _security_control_branch_possible(parent, child):
    if isinstance(parent, (ast.If, ast.While, ast.IfExp)):
        test = parent.test
        if isinstance(test, ast.Constant):
            body = parent.body
            in_body = child in body if isinstance(body, list) else child is body
            other = getattr(parent, "orelse", [])
            in_other = child in other if isinstance(other, list) else child is other
            if (in_body and not bool(test.value)) or (in_other and bool(test.value)):
                return False
    return not (isinstance(parent, ast.BoolOp) and child is not parent.values[0])


def _security_no_prior_terminator(parent, child):
    for _field, value in ast.iter_fields(parent):
        if isinstance(value, list) and child in value:
            previous = value[: value.index(child)]
            if any(
                isinstance(item, (ast.Return, ast.Raise, ast.Break, ast.Continue))
                for item in previous
            ):
                return False
    return True


def credential_password_request_value(
    node,
    password_fields,
    aliases,
    scope,
    flow_statement,
    flask_collection,
    django_request,
):
    """Recognize password fields read from proven Flask or Django request sources."""
    if isinstance(node, ast.Call):
        parts = _credential_get_source_key(node)
    elif isinstance(node, ast.Subscript):
        parts = node.value, node.slice
    else:
        return False
    if parts is None:
        return False
    request_value, key = parts
    if (
        not isinstance(key, ast.Constant)
        or not isinstance(key.value, str)
        or key.value.casefold() != "password"
    ):
        return False
    return _credential_request_collection(
        request_value,
        password_fields,
        flask_collection,
        aliases,
        scope,
        flow_statement,
    ) or django_request(request_value, aliases, scope, flow_statement)


def _credential_get_source_key(call):
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "get":
        return None
    if not 1 <= len(call.args) <= 2 or len(call.keywords) > 1:
        return None
    if any(keyword.arg != "default" for keyword in call.keywords):
        return None
    if len(call.args) == 2 and call.keywords:
        return None
    return call.func.value, call.args[0]


def _credential_request_collection(
    node, password_fields, resolve_flask_collection, aliases, scope, flow_statement
):
    if isinstance(node, ast.Name):
        marker = f"request-collection:{node.id}:"
        return any(
            isinstance(item, str) and item.startswith(marker)
            for item in password_fields
        )
    return resolve_flask_collection(node, aliases, scope, flow_statement)


def _track_credential_request_collection(
    bindings, statement, password_fields, collection
):
    password_fields.difference_update(
        item
        for item in tuple(password_fields)
        if isinstance(item, str)
        and item.startswith("request-collection:")
        and item.split(":", 2)[1] in bindings
    )
    if collection:
        targets = getattr(statement, "targets", None) or [statement.target]
        password_fields.update(
            f"request-collection:{target.id}:source"
            for target in targets
            if isinstance(target, ast.Name)
        )


def flask_upload_expression(node, aliases, scope, flow_statement, collection):
    """Recognize Flask file access through a files collection subscript or get call."""
    if isinstance(node, ast.Subscript):
        return collection(node.value, aliases, scope, flow_statement, "files")
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and collection(node.func.value, aliases, scope, flow_statement, "files")
    )


def flask_request_collection(
    node, aliases, scope, flow_statement, collection, request_aliases
):
    """Recognize an aliased Flask request collection only when it resolves to flask.request and the requested collection."""
    from .review_audits_base import _name

    if not isinstance(node, ast.Attribute) or node.attr != collection:
        return False
    raw = _name(node)
    head, _, tail = raw.partition(".")
    canonical = request_aliases(scope, aliases, flow_statement).get(head, "") + (
        "." + tail if tail else ""
    )
    return canonical == f"flask.request.{collection}"


def _django_request_parameter_name(node, scope, audit):
    if not isinstance(node, ast.Attribute) or node.attr != "GET":
        return None
    request = node.value
    if not isinstance(request, ast.Name):
        return None
    scope = scope or getattr(node, "_security_lexical_scope", None)
    parameters = getattr(scope, "_security_parameter_names", set())
    if request.id not in parameters or not isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return None
    if any(
        isinstance(child, ast.Name)
        and child.id == request.id
        and isinstance(child.ctx, (ast.Store, ast.Del))
        for statement in scope.body
        for child in audit._iter_ast_nodes(statement)
    ):
        return None
    return request


def _exec_literal_namespace_closed(nodes):
    return not any(
        isinstance(node, ast.Attribute)
        and node.attr == "__dict__"
        or isinstance(node, (ast.Import, ast.ImportFrom))
        and any(alias.name in {"builtins", "*"} for alias in node.names)
        or isinstance(node, ast.ImportFrom)
        and node.module == "builtins"
        for node in nodes
    )


def _exec_literal_dynamic_access_closed(nodes, call, capability_reader):
    return not capability_reader([node for node in nodes if node is not call.func])


def _exec_literal_module_is_closed(node, integrity):
    if not hasattr(node, "_security_shadowed_names"):
        return None
    module = integrity._security_module_scope(
        getattr(node, "_security_lexical_scope", None)
    )
    if module is None or integrity._builtin_repr_names_shadowed(node, {"exec"}):
        return None
    from .context_efficiency_audit_base import _bounded_ast_nodes
    from .type_intent_provider_provenance import _module_has_dynamic_capability_access

    nodes = _bounded_ast_nodes(module)
    if nodes is None or not _exec_literal_dynamic_access_closed(
        nodes, node, _module_has_dynamic_capability_access
    ):
        return None
    if not _exec_literal_namespace_closed(nodes):
        return None
    return module


def _path_traversal_sink(call, requests, aliases, bound, builtin_closed, unsafe):
    if call.keywords or not 1 <= len(call.args) <= 2 or not builtin_closed(call):
        return None
    modes = {"r", "rb", "w", "wb", "a", "ab", "r+", "w+", "a+"}
    if len(call.args) == 2 and not (
        isinstance(call.args[1], ast.Constant) and call.args[1].value in modes
    ):
        return None
    value = bound(call, 0, ("file",))
    return (
        (value, ("builtins",))
        if value is not None and unsafe(call, requests, aliases)
        else None
    )


def _sql_sink(
    call,
    aliases,
    requests,
    connections,
    cursors,
    helpers,
    statement_argument,
    call_name,
    unsafe,
):
    if len(call.args) != 1 or call.keywords:
        return None
    driver = unsafe(
        call,
        call_name(call, aliases),
        set(),
        requests,
        aliases,
        connections,
        cursors,
        helpers,
    )
    if not driver:
        return None
    value = statement_argument(call, driver, aliases, call_name)
    return (
        (value, (driver,))
        if value is not None and _security_sql_receiver_closed(call)
        else None
    )


def _security_sql_receiver_closed(call):
    """Decline a receiver whose methods/capability escape in the captured module."""
    from .security_effect_audit import _security_module_scope

    receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
    if not isinstance(receiver, ast.Name):
        return False
    module = _security_module_scope(getattr(call, "_security_lexical_scope", None))
    nodes, parents = _fresh_tree_index(module)
    for node in nodes:
        if (
            not isinstance(node, ast.Name)
            or node.id != receiver.id
            or not isinstance(node.ctx, ast.Load)
        ):
            continue
        parent = parents.get(id(node))
        if not (
            isinstance(parent, ast.Attribute)
            and isinstance(parent.ctx, ast.Load)
            and parent.attr
            in {
                "execute",
                "fetchone",
                "fetchall",
                "fetchmany",
                "commit",
                "rollback",
                "close",
            }
            and isinstance(parents.get(id(parent)), ast.Call)
            and parents[id(parent)].func is parent
        ):
            return False
    return True


@dataclass(frozen=True)
class _SecurityFlowValue:
    """Scanner-owned scalar shape and source trace, never an executed value."""

    tainted: bool
    kind: str
    steps: tuple = ()


def _security_flow_tainted(value):
    return value is True or isinstance(value, _SecurityFlowValue) and value.tainted


def _security_flow_step(expression, operation):
    return (
        operation,
        tuple(_finite_source_span(expression) or ()),
        hashlib.sha256(
            ast.dump(expression, include_attributes=False).encode()
        ).hexdigest(),
    )


def _security_flow_combine(expression, values, kind, operation):
    if not values or any(
        not isinstance(value, _SecurityFlowValue) or value.kind != kind
        for value in values
    ):
        return False, None
    steps = tuple(dict.fromkeys(step for value in values for step in value.steps))
    if len(steps) >= 64:
        return False, None
    return True, _SecurityFlowValue(
        any(value.tainted for value in values),
        kind,
        (*steps, _security_flow_step(expression, operation)),
    )


def _source_built_ast_input(node, call_name, source_bytes, source_path, span_for):
    if (
        call_name != "exec"
        or not isinstance(node, ast.Call)
        or not isinstance(node.func, ast.Name)
        or node.func.id != "exec"
        or len(node.args) != 3
        or node.keywords
        or not isinstance(source_bytes, bytes)
        or len(source_bytes) > 128 * 1024
        or not isinstance(source_path, str)
    ):
        return None
    try:
        tree = ast.parse(source_bytes, filename=source_path)
    except (SyntaxError, ValueError, MemoryError, RecursionError, UnicodeError):
        return None
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    span = span_for(node)
    calls = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and span_for(item) == span
    ]
    if span is None or len(calls) != 1 or ast.unparse(calls[0]) != ast.unparse(node):
        return None
    return tree, parents, calls[0], span


def _source_built_ast_builder_pair(
    source_call, tree, parents, scope_for, sink_is_closed, builder_is_closed
):
    sink = scope_for(source_call, parents)
    if (
        sink is None
        or sink.name != "_get_func_code"
        or not sink_is_closed(sink, source_call)
    ):
        return None
    owner = parents.get(sink)
    if not isinstance(owner, ast.ClassDef):
        return None
    builders = [
        item
        for item in owner.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        and item.name == "_compile_builder"
    ]
    if len(builders) != 1:
        return None
    builder = builders[0]
    if not builder_is_closed(tree, builder, sink, parents):
        return None
    return sink, builder, owner


def _source_built_ast_profile(sink, builder, owner):
    profile_nodes = (
        sink,
        builder,
        *[
            item
            for item in owner.body
            if isinstance(item, ast.FunctionDef) and item.name == "_prefix_names"
        ],
    )
    return hashlib.sha256(
        "\n".join(
            ast.dump(item, include_attributes=False) for item in profile_nodes
        ).encode()
    ).hexdigest()


def _security_input_flow_evidence(value, *, value_type):
    if value_type is _SecurityFlowValue:
        if not isinstance(value, value_type) or not value.tainted:
            return None
        kind, steps = value.kind, value.steps
    else:
        if (
            not isinstance(value, value_type)
            or value.unknown
            or value.content_unknown
            or not value.roots
            or value.scalar_kind not in {"text", "bytes"}
        ):
            return None
        kind, steps = value.scalar_kind, value.trace
    evidence = {
        "schema": "factory.security.scalar-input-flow.v1",
        "value_kind": kind,
        "scope": "dangerous_argument_only",
        "runtime_execution": "not_performed",
        "steps": [
            {"operation": operation, "span": list(span), "ast_sha256": digest}
            for operation, span, digest in steps
            if isinstance(operation, str)
            and isinstance(span, tuple)
            and isinstance(digest, str)
        ],
    }
    evidence["trace_sha256"] = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return evidence


def _literal_keyword_name(key):
    return isinstance(key, ast.Constant) and isinstance(key.value, str)


def definite_compatibility_checksum(node):
    """Credit one literal false flag only when keyword expansion is unambiguous."""
    values = []
    for keyword in node.keywords:
        if keyword.arg == "usedforsecurity":
            values.append(keyword.value)
        elif keyword.arg is None:
            if not isinstance(keyword.value, ast.Dict):
                return False
            for key, value in zip(keyword.value.keys, keyword.value.values):
                if not _literal_keyword_name(key):
                    return False
                if key.value == "usedforsecurity":
                    values.append(value)
    return (
        len(values) == 1
        and isinstance(values[0], ast.Constant)
        and values[0].value is False
    )
