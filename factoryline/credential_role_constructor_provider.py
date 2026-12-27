"""Check captured constructor and selector providers without executing code."""

import ast
from concurrent.futures import as_completed
from .database_context_audit import (
    database_project_exports as database_project_exports,
    _db_python_imported_bindings as _db_python_imported_bindings,
    _db_python_flask_model_bases as _db_python_flask_model_bases,
    _db_python_flask_mutation_closure as _db_python_flask_mutation_closure,
    _db_python_flask_model_class as _db_python_flask_model_class,
    _db_python_flask_mutated as _db_python_flask_mutated,
    _db_python_receiver_escape as _db_python_receiver_escape,
    _db_python_has_model_base as _db_python_has_model_base,
    _db_python_model_assumptions as _db_python_model_assumptions,
)
import hashlib
import zlib
import copy
from dataclasses import dataclass, field as dataclass_field
from pathlib import Path
from types import FunctionType, MethodType, SimpleNamespace
from contextlib import contextmanager
from .finite_capture import finite_provider_mutation_index
from .source_provenance import _ast_matches_source
from .review_audits import _name, _resolved_ast_name
from .review_integrity import bind_source_call
from urllib.parse import urlsplit
from functools import cached_property, partial
from . import (
    finite_capture,
    credential_role_constructor_provider as _constructor_provider,
    finite_capture as _finite_capture,
)
import json
from .finite_capture import _provider_call_argument, _provider_paths
from importlib import import_module
from . import intent_quality as iq
from . import review_audits as audit
from .import_context import binding_walker_epoch
from .import_context import captured_source_ast_fingerprint
from .import_context import epoch_binding_occurrences
from .import_context import flush_captured_ast_fingerprint_cache
from .import_context import provider_walk
from .runtime_audit_integrity import _conditional_module_name
from .security_configuration import _canonical

DYNAMIC_HOOKS = set(
    "__getattr__ __getattribute__ __setattr__ __delattr__ __dict__ __mro__ __bases__".split()
)

_REFLECTION = set(
    "getattr setattr delattr vars builtins.getattr builtins.setattr builtins.delattr "
    "builtins.vars object.__getattribute__ object.__setattr__ object.__delattr__".split()
)


def unresolved(reason):
    """Create an unresolved member-read result with no read records and the supplied explanation."""
    return {"reads": [], "unresolved_reason": reason}


def _receiver(method):
    args = [*method.args.posonlyargs, *method.args.args]
    return args[0].arg if args else None


def _method_mutated(graph, path, method, member):
    receiver = _receiver(method)
    if receiver is None:
        return False
    nodes = list(graph._walk(method))
    if any(
        isinstance(n, ast.Name)
        and n.id == receiver
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.Attribute)
        and n.attr in {member, "__dict__"}
        and isinstance(n.value, ast.Name)
        and n.value.id == receiver
        and (n.attr == "__dict__" or isinstance(n.ctx, (ast.Store, ast.Del)))
        for n in nodes
    ):
        return True
    return any(
        isinstance(n, ast.Call)
        and graph.audit._resolved_ast_name(n.func, graph.aliases[path]) in _REFLECTION
        and n.args
        and isinstance(n.args[0], ast.Name)
        and n.args[0].id == receiver
        for n in nodes
    )


def _class_refs_mutated(graph, chain, member, methods):
    for path, name, _ in chain:
        for ref_path, node, tail in graph.refs.get(("class", path, name), ()):
            if tail and (
                tail[0] in DYNAMIC_HOOKS
                or (tail[-1] == member or tail[0] in methods)
                and isinstance(node, ast.Attribute)
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                return True
            if not tail and isinstance(node, ast.Name):
                parent = graph.parents.get(id(node))
                if (
                    isinstance(parent, ast.Call)
                    and parent.args
                    and parent.args[0] is node
                    and graph.audit._resolved_ast_name(
                        parent.func, graph.aliases[ref_path]
                    )
                    in _REFLECTION
                ):
                    return True
    return False


def mutated(graph, chain, member, methods):
    """Report mutation when the source graph is incomplete or class/member writes and reflective changes are found."""
    return (
        not graph.complete
        or any(
            _method_mutated(graph, path, method, member)
            for path, _, method in methods.values()
        )
        or _class_refs_mutated(graph, chain, member, methods)
    )


def direct_class_reads(graph, chain, member):
    """Collect direct class-member reads across the owner chain; return no reads when writes, transformations, or escapes make access ambiguous."""
    reads, classes = [], [owner for _, _, owner in chain]
    for owner_path, owner_name, _ in chain:
        for use_path, node, tail in graph.refs.get(
            ("class", owner_path, owner_name), ()
        ):
            error = _direct_class_read_error(graph, member, classes, node, tail)
            if error:
                return [], error
            if tail == (member,):
                reads.append((use_path, node, owner_path, owner_name, None))
    return reads, None


def _direct_class_read_error(graph, member, classes, node, tail):
    if tail == (member,):
        if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, ast.Load):
            return "member_write_or_unknown_access"
    elif tail and tail[0] == member:
        return "member_transform_or_unknown_tail"
    elif not tail and isinstance(node, ast.Name):
        parent = graph.parents.get(id(node))
        if not isinstance(parent, ast.ClassDef) or parent not in classes:
            return "class_escape_or_reflection"
    return None


def _one_method_reads(graph, path, name, method, member):
    receiver, reads = _receiver(method), []
    if receiver is None:
        return reads, None
    for node in graph._walk(method):
        if (
            isinstance(node, ast.Name)
            and node.id == receiver
            and isinstance(node.ctx, ast.Load)
        ):
            parent = graph.parents.get(id(node))
            if not isinstance(parent, ast.Attribute) or parent.value is not node:
                return [], "receiver_escape_or_alias"
        if (
            not isinstance(node, ast.Attribute)
            or node.attr != member
            or not isinstance(node.ctx, ast.Load)
        ):
            continue
        if method.decorator_list:
            return [], "decorated_method_access"
        if isinstance(node.value, ast.Name) and node.value.id == receiver:
            reads.append((path, node, path, name, method.name))
    return reads, None


def method_reads(graph, methods, member):
    """Collect reads from validated methods and stop with an unresolved reason when any method's access cannot be closed."""
    reads = []
    for path, name, method in methods.values():
        found, reason = _one_method_reads(graph, path, name, method, member)
        if reason:
            return [], reason
        reads.extend(found)
    return reads, None


def _class_chain(graph, path, name):
    chain, seen = [], set()
    while (path, name) not in seen and graph._tick():
        seen.add((path, name))
        tree = graph.trees.get(path)
        if not isinstance(tree, ast.Module):
            return None
        rows = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name]
        owner = rows[0] if len(rows) == 1 else None
        if owner is None or owner.decorator_list or owner.keywords:
            return None
        if any(_class_bindings(s, graph.audit) & DYNAMIC_HOOKS for s in owner.body):
            return None
        chain.append((path, name, owner))
        if not owner.bases:
            return chain
        if len(owner.bases) != 1 or not isinstance(
            owner.bases[0], (ast.Name, ast.Attribute)
        ):
            return None
        ref = graph.resolve(path, tuple(graph.audit._name(owner.bases[0]).split(".")))
        if not ref or ref[0] != "class" or ref[3]:
            return None
        path, name = ref[1], ref[2]
    return None


def _class_bindings(statement, audit):
    names = audit._bound_names(statement)
    if isinstance(
        statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    ):
        return names
    pending = list(ast.iter_child_nodes(statement))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        else:
            pending.extend(ast.iter_child_nodes(node))
    return names


def _methods(chain, audit):
    effective = {}
    for path, name, owner in reversed(chain):
        if any(
            _class_bindings(s, audit) & (effective.keys() | {"*"})
            for s in owner.body
            if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            return None
        rows = [
            n
            for n in owner.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        if len({n.name for n in rows}) != len(rows):
            return None
        for method in rows:
            if method.decorator_list and method.name in effective:
                return None
            effective[method.name] = (path, name, method)
    return effective


def source_member(graph, path, class_name, member):
    """Locate a literal class-member declaration only when its inheritance chain and methods are unmutated; otherwise return no source fact."""
    if not isinstance(member, str) or not member.isidentifier():
        return None
    try:
        chain = _class_chain(graph, path, class_name)
        methods = _methods(chain, graph.audit) if chain else None
        if methods is None or mutated(graph, chain, member, methods):
            return None
        for owner_path, _, owner in chain:
            binding = _source_member_binding(owner, member, graph.audit)
            if binding is False:
                return None
            if binding is not None:
                return _source_member_fact(graph, owner_path, owner, member, binding)
    except Exception:
        return None


def _source_member_binding(owner, member, audit):
    bindings = [s for s in owner.body if member in _class_bindings(s, audit)]
    if len(bindings) > 1:
        return False
    if not bindings:
        return None
    statement = bindings[0]
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return False
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    target = next(
        (
            target
            for target in targets
            if isinstance(target, ast.Name) and target.id == member
        ),
        None,
    )
    if target is None or not isinstance(
        getattr(statement, "value", None), ast.Constant
    ):
        return False
    return statement


def _source_member_fact(graph, owner_path, owner, member, statement):
    return {
        "node": statement,
        "member": member,
        "owner_path": owner_path,
        "owner_class": owner.name,
        "source_sha256": getattr(
            graph.trees[owner_path], "_oracle_source_sha256", None
        ),
        "line": statement.lineno,
    }


def member_reads(graph, path, class_name, member):
    """Return deduplicated class-member reads only when declaration, mutation analysis, and source graph are complete; otherwise explain the unresolved state."""
    if source_member(graph, path, class_name, member) is None:
        return unresolved("source_member_unresolved")
    chain = _class_chain(graph, path, class_name)
    methods = _methods(chain, graph.audit) if chain else None
    if methods is None or mutated(graph, chain, member, methods):
        return unresolved("member_mutated_or_unknown")
    reads, reason = direct_class_reads(graph, chain, member)
    if reason:
        return unresolved(reason)
    method_rows, reason = method_reads(graph, methods, member)
    if reason:
        return unresolved(reason)
    reads.extend(method_rows)
    if not graph.complete:
        return unresolved("graph_incomplete")
    result = {}
    for use_path, node, owner_path, owner_name, method in reads:
        key = (use_path, node.lineno, node.col_offset, method)
        result[key] = {
            "path": use_path,
            "line": node.lineno,
            "node": node,
            "owner_path": owner_path,
            "owner_class": owner_name,
            "method": method,
        }
    return {"reads": list(result.values()), "unresolved_reason": None}


def _class_binding_statements(owner, name):
    return binding_occurrences(owner.body, name)


def effective_method(chain, name, allowed_decorators=()):
    """Return the first effective inherited method with exactly the permitted decorator set."""
    allowed = set(allowed_decorators)
    for path, _, owner in chain:
        bindings = _class_binding_statements(owner, name)
        if not bindings:
            continue
        rows = [
            node
            for node in owner.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ]
        if len(bindings) != 1 or len(rows) != 1 or bindings[0] is not rows[0]:
            return None
        row = rows[0]
        if not _method_decorators_allowed(row, allowed):
            return None
        return path, row
    return None


def _method_decorators_allowed(row, allowed):
    decorators = {_decorator_name(item) for item in row.decorator_list}
    if row.decorator_list and (
        any(not isinstance(item, ast.Name) for item in row.decorator_list)
        or None in decorators
        or decorators != allowed
    ):
        return False
    return not (decorators - allowed)


def _decorator_name(node):
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def class_attribute(chain, name):
    """Resolve a unique simple class attribute from the first class in the inheritance chain that binds it."""
    for path, _, owner in chain:
        bindings = _class_binding_statements(owner, name)
        if not bindings:
            continue
        rows = _class_attribute_values(owner, name)
        if len(bindings) != 1 or len(rows) != 1 or not isinstance(rows[0], ast.Name):
            return None
        return path, rows[0]
    return None


def _class_attribute_values(owner, name):
    values = []
    for statement in owner.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
        )
        if any(
            isinstance(target, ast.Name) and target.id == name for target in targets
        ):
            values.append(statement.value)
    return values


def resolve_class(path, expression, imports, classes):
    """Resolve a class name or one-level imported class attribute from the current source and import maps."""
    if isinstance(expression, ast.Name):
        imported = imports.get(path, {}).get(expression.id)
        if imported:
            return imported if imported[1] else None
        return (path, expression.id) if (path, expression.id) in classes else None
    if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
        imported = imports.get(path, {}).get(expression.value.id)
        if imported and imported[1] is None:
            return imported[0], expression.attr
    return None


def scope_class(node, index, path):
    """Find the nearest enclosing class node through the validated parent map."""
    current = node
    while current is not None:
        current = index.parents[path].get(id(current))
        if isinstance(current, ast.ClassDef):
            return current
    return None


def instance_receiver(node, function, owner, index, path):
    """Only bind self.FIELD in a direct, unshadowed instance method."""
    if function is None or owner is None:
        return False
    parents = index.parents[path]
    if parents.get(id(function)) is not owner:
        return False
    return _direct_instance_method(node, function, parents)


def _direct_instance_method(node, function, parents):
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    if not positional or positional[0].arg != "self":
        return False
    if function.decorator_list or binding_occurrences(function.body, "self"):
        return False
    return _node_in_instance_body(node, function, parents) and not _self_keyword_bound(
        args
    )


def _node_in_instance_body(node, function, parents):
    current = node
    while current is not function:
        current = parents.get(id(current))
        if current is None or isinstance(current, _COMPREHENSIONS + (ast.Lambda,)):
            return False
    return True


def _self_keyword_bound(args):
    return any(item.arg == "self" for item in args.kwonlyargs) or bool(
        (args.vararg and args.vararg.arg == "self")
        or (args.kwarg and args.kwarg.arg == "self")
    )


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)

_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _binds(node, name):
    nt = type(node)
    if nt is ast.Name:
        return node.id == name and (
            type(node.ctx) in (ast.Store, ast.Del)
            or isinstance(node.ctx, (ast.Store, ast.Del))
        )
    if nt in (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef):
        return node.name == name
    if nt is ast.Import:
        return any((a.asname or a.name.split(".")[0]) == name for a in node.names)
    if nt is ast.ImportFrom:
        return any(a.name == "*" or (a.asname or a.name) == name for a in node.names)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == name
    if isinstance(node, ast.Name):
        return node.id == name and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, ast.Import):
        return any((a.asname or a.name.split(".")[0]) == name for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return any(a.name == "*" or (a.asname or a.name) == name for a in node.names)
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name == name
    return isinstance(node, ast.MatchMapping) and node.rest == name


def binding_occurrences(statements, name, *, per_pass_facts=None):
    """Collect name bindings while respecting nested scopes and named-expression targets in comprehensions."""

    statements, rows = epoch_binding_occurrences(statements, name, per_pass_facts)
    if rows is not None:
        return list(rows)
    return _binding_occurrence_events(statements, name, per_pass_facts=per_pass_facts)


def _binding_occurrence_events(statements, name, *, per_pass_facts=None):
    """Retain raw traversal and the explicit per-pass structural event cache."""

    match per_pass_facts:
        case dict() as cache:
            record_events = True
            statement_nodes = tuple(statements)
            walker_epoch = binding_walker_epoch()
            cache_key = (
                "binding-occurrence-events",
                id(statements),
                statement_nodes,
                walker_epoch,
            )
            if cache_key in cache:
                return [node for node in cache[cache_key] if _binds(node, name)]
        case _:
            record_events = False
            statement_nodes = statements

    events = [] if record_events else None
    found, pending = [], list(statement_nodes)
    while pending:
        node = pending.pop()
        if events is not None:
            events.append(node)
        if _binds(node, name):
            found.append(node)
        match node:
            case ast.AST() if isinstance(node, _SCOPES):
                continue
            case ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp():
                targets = tuple(
                    nested.target
                    for nested in ast.walk(node)
                    if isinstance(nested, ast.NamedExpr)
                )
                if events is not None:
                    events.extend(targets)
                found.extend(target for target in targets if _binds(target, name))
                continue
            case _:
                pending.extend(ast.iter_child_nodes(node))
    if events is not None:
        cache[cache_key] = tuple(events)
    return found


def function_bindings(function, name, audit, *, grouped=True):
    """Return statements or raw occurrences, with None for parameter shadowing."""
    args = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
    args.extend(item for item in (function.args.vararg, function.args.kwarg) if item)
    if any(argument.arg == name for argument in args):
        return None
    query = binding_statements if grouped else binding_occurrences
    return query(function.body, name)


def module_literal_binding(fact, path, index, node, audit):
    """Confirm that a source fact is the unique matching module-level literal declaration and that the name refers to it."""
    if (
        fact.owner != "<module>"
        or fact.source_role != "module_literal"
        or path != index.root / fact.path
    ):
        return False
    tree = index.snapshots[path]
    statements = [item for item in tree.body if fact.member in audit._bound_names(item)]
    if len(statements) != 1 or not isinstance(
        statements[0], (ast.Assign, ast.AnnAssign)
    ):
        return False

    statement = statements[0]
    return bool(
        _literal_target(statement) == fact.member
        and statement.value.value == fact._literal
        and node.id == fact.member
    )


def import_is_stable(path, name, index, audit):
    """Confirm a name has exactly one top-level import binding."""
    tree = index.snapshots.get(path)
    if not isinstance(tree, ast.Module):
        return False
    statements = [item for item in tree.body if name in audit._bound_names(item)]
    return len(statements) == 1 and isinstance(
        statements[0], (ast.Import, ast.ImportFrom)
    )


def match_name(fact, path, node, function, index, imports, classes, audit, seen):
    """Match a source fact through module literals, local aliases, or stable imports, returning false for rebinding or ambiguity."""
    if function is None and module_literal_binding(fact, path, index, node, audit):
        return True
    local = _local_fact_match(
        fact, path, node, function, index, imports, classes, audit, seen
    )
    if local is not None:
        return local
    if function is not None and _scope_assignments_for(function, node.id):
        return False
    return _imported_fact_match(fact, path, node.id, index, imports, audit)


def _scope_assignments_for(function, name):
    return _scope_assignments(function).get(name, ())


def _local_fact_match(fact, path, node, function, index, imports, classes, audit, seen):
    if function is None:
        return None

    values = _scope_assignments_for(function, node.id)
    bindings = function_bindings(function, node.id, audit)
    if bindings is None:
        return False
    if not bindings:
        return None
    return bool(
        len(bindings) == len(values) == 1
        and bindings[0] is values[0][0]
        and values[0][0].lineno < node.lineno
        and matches_fact(
            fact, path, values[0][1], index, imports, classes, audit, (*seen, id(node))
        )
    )


def _imported_fact_match(fact, path, name, index, imports, audit):
    imported = imports.get(path, {}).get(name)
    return bool(
        imported
        and import_is_stable(path, name, index, audit)
        and fact.owner == "<module>"
        and imported == (index.root / fact.path, fact.member)
    )


def binding_statements(statements, name):
    """Return top-level statements that bind the requested name."""
    return [s for s in statements if binding_occurrences([s], name)]


def declared_origins(path, node, index, imports, classes, seen=()):
    """Resolve declared class origins through local and imported bindings."""
    key = (path, id(node))
    if key in seen or len(seen) > 12 or not index.validate(path):
        return set()
    seen = (*seen, key)
    if isinstance(node, ast.Call):
        return declared_origins(path, node.func, index, imports, classes, seen)
    if isinstance(node, ast.Attribute):
        return _imported_attribute(path, node, imports, classes)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Subscript)):
        return _container_origins(path, node, index, imports, classes, seen)
    if not isinstance(node, ast.Name):
        return set()
    return _name_origins(path, node, index, imports, classes, seen)


def _name_origins(path, node, index, imports, classes, seen):
    scope = _scope_scope_bindings(node, index.parents[path], index.snapshots[path])
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        args = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
        args.extend(a for a in (scope.args.vararg, scope.args.kwarg) if a)
        if any(a.arg == node.id for a in args):
            return set()
        statements = _scope_bindings(scope, node.id)
        if statements:
            return _assigned_origins(path, statements, index, imports, classes, seen)
    tree = index.snapshots[path]
    statements = binding_statements(tree.body, node.id)
    origins = _assigned_origins(path, statements, index, imports, classes, seen)
    origins.update(_direct_origins(path, node.id, imports, classes))
    return origins


def _direct_origins(path, name, imports, classes):
    origins = {(path, name)} if (path, name) in classes else set()
    imported = imports.get(path, {}).get(name)
    if imported and imported in classes:
        origins.add(imported)
    return origins


def _imported_attribute(path, node, imports, classes):
    if isinstance(node.value, ast.Name):
        imported = imports.get(path, {}).get(node.value.id)
        if imported and imported[1] is None and (imported[0], node.attr) in classes:
            return {(imported[0], node.attr)}
    return set()


def _assigned_origins(path, statements, index, imports, classes, seen):
    result = set()
    for statement in statements:
        for n in ast.walk(statement):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                result.update(
                    declared_origins(path, n.value, index, imports, classes, seen)
                )
    return result


def _container_origins(path, node, index, imports, classes, seen):
    values = (
        [node.value]
        if isinstance(node, ast.Subscript)
        else (node.values if isinstance(node, ast.Dict) else node.elts)
    )
    result = set()
    for value in values:
        result.update(declared_origins(path, value, index, imports, classes, seen))
    return result


def _scope_bindings(scope, name):
    suite = scope.body if isinstance(scope.body, list) else [scope.body]
    return binding_statements(suite, name)


def _scope_scope_bindings(node, parents, module):
    while node is not None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return node
        node = parents.get(id(node))
    return module


def binding_dominates(binding, use, parents, scope):
    """Prove lexical statement ordering on the same executed branch only."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    current = use
    for _ in range(256):
        owner = parents.get(id(current))
        if owner is None:
            return False
        if (
            isinstance(
                owner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            )
            and owner is not scope
        ):
            return False
        if _binding_precedes_sibling(binding, current, owner):
            return True
        if owner is scope:
            return False
        current = owner
    return False


def _binding_precedes_sibling(binding, use, owner):
    return any(
        isinstance(field, list)
        and binding in field
        and use in field
        and field.index(binding) < field.index(use)
        for _, field in ast.iter_fields(owner)
    )


class _SourceBuiltAstWorkspace:
    def __init__(self, sources, source_path, root):
        self.sources = sources
        self.source_path = source_path
        self.root = root
        from .finite_capture import (
            _source_built_ast_module_alias,
            _source_built_ast_provider_expr,
            _source_built_ast_sensitive_attribute,
        )

        self.module_alias = _source_built_ast_module_alias
        self.provider_expr = _source_built_ast_provider_expr
        self.sensitive_attribute = _source_built_ast_sensitive_attribute
        self.total = 0
        self.ast_imports = []
        self.targets = []
        self.aliases = {"ast", "builtins", "__builtins__"}
        self.trees = []

    def capture_sources(self):
        """Parse all captured source bytes and stop immediately when any source violates the workspace bounds or source rules."""
        return all(self.capture_source(path, raw) for path, raw in self.sources.items())

    def capture_source(self, path, raw):
        """Validate one byte snapshot, account its size, parse it, and inspect every node for provider hazards."""
        if not isinstance(raw, bytes):
            return False
        self.total += len(raw)
        if self.total > 64 * 1024 * 1024:
            return False
        relative = self.relative_path(path)
        self.add_target(relative)
        try:
            tree = ast.parse(raw, filename=relative)
        except (SyntaxError, ValueError, MemoryError, RecursionError, UnicodeError):
            return False
        self.trees.append((tree, relative))
        return all(self.capture_item(item, tree, relative) for item in ast.walk(tree))

    def relative_path(self, path):
        """Return a stable workspace-relative path, falling back to normalized path text when roots do not match."""
        try:
            return (
                path.relative_to(self.root).as_posix()
                if self.root is not None
                else str(path).replace("\\", "/")
            )
        except (AttributeError, ValueError):
            return (
                path.as_posix()
                if hasattr(path, "as_posix")
                else str(path).replace("\\", "/")
            )

    def add_target(self, relative):
        """Record only the selected source module, including an unrooted path with the expected suffix."""
        if (
            relative == self.source_path
            or self.root is None
            and relative.endswith("/" + self.source_path)
        ):
            self.targets.append(relative)

    def capture_item(self, item, tree, relative):
        """Inspect one parsed source node for imports, foreign rule calls, direct writes, and reflective writes."""
        return (
            self._capture_import(item, relative)
            and not self.foreign_rule_call(item, relative)
            and not self.rule_provider_write(item)
            and self.reflective_provider_write(item)
        )

    def _capture_import(self, item, relative):
        if isinstance(item, ast.Import):
            if any(
                alias.name == "ast" and alias.asname is None for alias in item.names
            ):
                self.ast_imports.append((relative, item))
            elif any(alias.name == "ast" for alias in item.names):
                return False
            if any(alias.name == "builtins" for alias in item.names):
                return False
            self.add_rule_aliases(item)
        elif isinstance(item, ast.ImportFrom):
            if item.module == "builtins" or self.rule_exports_imported(item):
                return False
            self.add_rule_from_aliases(item)
        if isinstance(item, ast.Name) and item.id == "__builtins__":
            return False
        return True

    def add_rule_aliases(self, item):
        """Track local aliases imported from the routing rules module for later source-bound provider checks."""
        self.aliases.update(
            alias.asname or alias.name.rsplit(".", 1)[-1]
            for alias in item.names
            if alias.name.replace(".", "/").endswith("werkzeug/routing/rules")
        )

    def rule_exports_imported(self, item):
        """Detect imports of private routing-rule builders whose behavior would bypass the modeled source path."""
        return bool(
            item.module
            and item.module.replace(".", "/").endswith("werkzeug/routing/rules")
            and any(
                alias.name
                in {
                    "_get_func_code",
                    "_prefix_names",
                    "_IF_KWARGS_URL_ENCODE_AST",
                    "_URL_ENCODE_AST_NAMES",
                    "_CALL_CONVERTER_CODE_FMT",
                }
                for alias in item.names
            )
        )

    def add_rule_from_aliases(self, item):
        """Track module and rules aliases imported from Werkzeug routing packages without resolving external code."""
        if item.module and item.module.replace(".", "/").endswith(
            "werkzeug/routing/rules"
        ):
            self.aliases.add(item.module.rsplit(".", 1)[-1])
        if item.module and item.module.replace(".", "/").endswith("werkzeug/routing"):
            self.aliases.update(
                alias.asname or alias.name
                for alias in item.names
                if alias.name == "rules"
            )

    def foreign_rule_call(self, item, relative):
        """Reject private rule-builder calls found outside the selected source module in the captured workspace."""
        return (
            isinstance(item, ast.Call)
            and isinstance(item.func, ast.Attribute)
            and item.func.attr in {"_get_func_code", "_prefix_names"}
            and relative != self.source_path
        )

    def rule_provider_write(self, item):
        """Recognize direct attribute or item writes that can replace the routing-rule provider or modeled builders."""
        if isinstance(item, ast.Attribute) and isinstance(
            item.ctx, (ast.Store, ast.Del)
        ):
            return self.provider_expr(item.value, self.aliases) or item.attr in {
                "_get_func_code",
                "_prefix_names",
            }
        return (
            isinstance(item, ast.Subscript)
            and isinstance(item.ctx, (ast.Store, ast.Del))
            and self.provider_expr(item.value, self.aliases)
        )

    def reflective_provider_write(self, item):
        """Reject reflective provider mutation while allowing unrelated reflection on values outside the provider."""
        if not isinstance(item, ast.Call) or ast.unparse(item.func) not in {
            "setattr",
            "delattr",
        }:
            return True
        if item.args and self.provider_expr(item.args[0], self.aliases):
            return False
        if len(item.args) > 1 and self.sensitive_attribute(item.args[1]):
            return not (item.args and self.provider_expr(item.args[0], self.aliases))
        return True

    def close_aliases(self):
        """Reach a fixed point over stored aliases so later provider-write checks include indirect local references."""
        changed = True
        while changed:
            changed = False
            for tree, _relative in self.trees:
                for item in ast.walk(tree):
                    roots = self.assignment_roots(item)
                    if (
                        roots is None
                        or item.value is None
                        or not self.module_alias(item.value, self.aliases)
                    ):
                        continue
                    changed = self.add_stored_names(roots) or changed
        return True

    def assignment_roots(self, item):
        """Return assignment targets for supported binding statements and no roots for other syntax forms."""
        if isinstance(item, ast.Assign):
            return item.targets
        if isinstance(item, (ast.AnnAssign, ast.NamedExpr)):
            return [item.target]
        return None

    def add_stored_names(self, roots):
        """Add names stored beneath proven provider aliases and report whether the alias set changed."""
        changed = False
        for root_target in roots:
            for target in ast.walk(root_target):
                if (
                    isinstance(target, ast.Name)
                    and isinstance(target.ctx, ast.Store)
                    and target.id not in self.aliases
                ):
                    self.aliases.add(target.id)
                    changed = True
        return changed

    def close_writes(self):
        """Recheck every captured node after alias closure and reject any direct or reflective provider write."""
        return all(
            not self.rule_provider_write(item) and self.reflective_provider_write(item)
            for tree, _relative in self.trees
            for item in ast.walk(tree)
        )

    def unique_target(self):
        """Require one selected source path and exactly one direct AST import belonging to that path."""
        return (
            len(self.targets) == 1
            and len(self.ast_imports) == 1
            and self.ast_imports[0][0] == self.targets[0]
        )


class SourceSnapshotIndex:
    """Lazily bind used ASTs to producer-owned source bytes and inventory hashes."""

    def __init__(self, root, snapshots, source_bytes, inventory):
        self.root = Path(root)
        self.snapshots = snapshots
        self.source_bytes, self.inventory = source_bytes, inventory
        self.validated, self.parents = {}, {}
        self._validation_inputs = {}
        self._relative_root, self._relative_paths = self.root, {}
        self.bounded = (
            isinstance(inventory, dict)
            and set(snapshots) == set(source_bytes) == set(inventory)
            and len(snapshots) <= 2000
            and all(isinstance(raw, bytes) for raw in source_bytes.values())
            and sum(len(raw) for raw in source_bytes.values()) <= 32 * 1024 * 1024
        )

    def __deepcopy__(self, memo):
        """Copy source-owned snapshots while discarding runtime validation state."""
        clone = type(self).__new__(type(self))
        memo[id(self)] = clone
        clone.__init__(
            self.root,
            copy.deepcopy(self.snapshots, memo),
            dict(self.source_bytes),
            dict(self.inventory),
        )
        if hasattr(self, "producer_fingerprints"):
            clone.producer_fingerprints = dict(self.producer_fingerprints)
        return clone

    def validate(self, path):
        """Validate captured source bytes against the snapshot digest and AST, enforcing the one-megabyte source limit."""
        tree, raw = self.snapshots.get(path), self.source_bytes.get(path)
        declared = getattr(tree, "_oracle_source_sha256", None)
        signature = self.inventory.get(path), declared
        cached = self._validation_inputs.get(path)
        if cached and cached[0] is tree and cached[1] is raw and cached[2] == signature:
            return self.validated[path]
        digest = hashlib.sha256(raw).hexdigest() if isinstance(raw, bytes) else None
        valid = self._matches_snapshot(path, tree, raw, digest)
        self.validated[path] = valid
        self._validation_inputs[path] = tree, raw, signature
        self.parents.pop(path, None)
        if valid:
            from . import _fresh_tree_index, _ORIG_AST_WALK
            from .import_context import _FINGERPRINT_EPOCH

            nodes, self.parents[path] = _fresh_tree_index(tree)
            epoch = _FINGERPRINT_EPOCH.get()
            if epoch and epoch.active and epoch.index is self:
                if ast.walk is _ORIG_AST_WALK and tree in epoch.owned:
                    if epoch.provider_walks.setdefault(tree, nodes) is nodes:
                        # Keep an independent copy before exposing mutable parents.
                        epoch.provider_parents[tree] = self.parents[path].copy()
        return valid

    def _matches_snapshot(self, path, tree, raw, digest):
        if not (
            self.bounded
            and isinstance(tree, ast.Module)
            and isinstance(raw, bytes)
            and len(raw) <= 1_000_000
        ):
            return False
        if (
            self.inventory.get(path) != digest
            or getattr(tree, "_oracle_source_sha256", None) != digest
        ):
            return False
        return _ast_matches_source(raw, tree)

    def relative(self, path):
        """Return a source-relative POSIX path only when the path is inside the snapshot root."""
        try:
            candidate = Path(path)
            if self._relative_root != self.root:
                self._relative_root, self._relative_paths = self.root, {}
            if candidate in self._relative_paths:
                return self._relative_paths[candidate]
            relative = candidate.relative_to(self.root).as_posix()
            if candidate in self.snapshots:
                self._relative_paths[candidate] = relative
            return relative
        except (ValueError, TypeError):
            return None

    def module_paths(self):
        """Index regular-package roots; ambiguous aliases stay unresolved locally."""
        paths = {self.relative(path): path for path in self.snapshots}
        if None in paths or not self.bounded:
            return None
        for path in self.snapshots:
            directory = path.parent
            package_root = None
            while (
                directory != self.root and (directory / "__init__.py") in self.snapshots
            ):
                if not self.validate(directory / "__init__.py"):
                    return None
                package_root = directory.parent
                directory = directory.parent
            if package_root is None:
                continue
            alias = path.relative_to(package_root).as_posix()
            if alias in paths and paths[alias] != path:
                paths[alias] = None
            else:
                paths[alias] = path
        return paths


def source_session_factories(tree, aliases):
    """Find top-level functions that create and return the same requests.Session local name."""

    rows = {}
    for function in tree.body:
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _returns_created_session(function, aliases, _canonical):
                rows[function.name] = {"requests.Session"}
    return {name for name, values in rows.items() if values == {"requests.Session"}}


def _returns_created_session(function, aliases, canonical):
    assigned, returned = [], []
    for statement in ast.walk(function):
        _record_session_assignment(statement, aliases, canonical, assigned)
        if isinstance(statement, ast.Return) and isinstance(statement.value, ast.Name):
            returned.append(statement.value.id)
    return len(assigned) == len(returned) == 1 and assigned == returned


def _record_session_assignment(statement, aliases, canonical, assigned):
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    if (
        len(targets) == 1
        and isinstance(targets[0], ast.Name)
        and isinstance(statement.value, ast.Call)
        and canonical(statement.value, aliases) == "requests.Session"
    ):
        assigned.append(targets[0].id)


@dataclass(frozen=True)
class DeclarationFact:
    path: str
    member: str
    owner: str
    source_role: str
    source_sha256: str
    value_sha256: str
    line: int
    column: int
    end_line: int
    end_column: int
    _literal: str = dataclass_field(repr=False)

    def public_facts(self):
        """Expose allowlisted declaration provenance fields while omitting literal values."""
        return {
            key: getattr(self, key)
            for key in (
                "path",
                "member",
                "owner",
                "source_role",
                "source_sha256",
                "value_sha256",
                "line",
                "column",
                "end_line",
                "end_column",
            )
        }


def declaration_fact(index, path, node):
    """Bind one direct string assignment to its exact source span and hash."""
    if not _valid_literal_assignment(index, path, node):
        return None
    target, value = _assignment_target(node), node.value
    member = _target_member(target)
    if member is None:
        return None
    owner, source_role = _declaration_role(index, path, node, target)
    return _fact(index, path, node, member, owner, source_role, value.value)


def _valid_literal_assignment(index, path, node):
    return bool(
        index.validate(path)
        and isinstance(node, (ast.Assign, ast.AnnAssign))
        and len(node.targets if isinstance(node, ast.Assign) else [node.target]) == 1
        and isinstance(getattr(node, "value", None), ast.Constant)
        and isinstance(node.value.value, str)
    )


def _assignment_target(node):
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return targets[0]


def _target_member(target):
    if isinstance(target, ast.Name):
        return target.id
    if (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == "self"
    ):
        return target.attr
    return None


def _declaration_role(index, path, node, target):
    current = index.parents[path].get(id(node))
    function = owner = None
    direct = True
    while current is not None:
        if (
            isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function is None
        ):
            function = current
            direct = index.parents[path].get(id(node)) is current
        if isinstance(current, ast.ClassDef) and owner is None:
            owner = current
        current = index.parents[path].get(id(current))
    if function is not None:
        if isinstance(target, ast.Attribute) and owner is not None:
            role = "instance_literal" if direct else "conditional_instance_literal"
            return owner.name, role
        return f"<local:{function.name}>", "local_literal"
    if owner is not None:
        direct = index.parents[path].get(id(node)) is owner
        role = "class_literal" if direct else "conditional_class_literal"
        return owner.name, role
    direct = index.parents[path].get(id(node)) is index.snapshots[path]
    return "<module>", "module_literal" if direct else "conditional_module_literal"


def _fact(index, path, node, member, owner, source_role, value):
    try:
        value_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return None
    relative = index.relative(path)
    if relative is None:
        return None
    return DeclarationFact(
        relative,
        member,
        owner,
        source_role,
        hashlib.sha256(index.source_bytes[path]).hexdigest(),
        value_hash,
        node.lineno,
        node.col_offset,
        getattr(node, "end_lineno", node.lineno),
        getattr(node, "end_col_offset", node.col_offset),
        value,
    )


def _presentation_provider_facts(tree, nodes, parents, audit):
    """Index canonical provider changes once, including nested import aliases."""
    aliases = audit._module_security_aliases(tree)
    mutation_aliases, mutations = dict(aliases), set()
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)) and node not in tree.body:
            for name, canonical in audit._module_security_aliases(
                ast.Module(body=[node], type_ignores=[])
            ).items():
                prior = mutation_aliases.get(name)
                if prior is not None and prior != canonical:
                    mutations.update(((prior, "*"), (canonical, "*")))
                else:
                    mutation_aliases[name] = canonical
    mutations.update(
        finite_provider_mutation_index(nodes, mutation_aliases, audit, parents)
    )
    if any(
        audit._resolved_ast_name(node, mutation_aliases) == "sys.modules"
        for node in nodes
        if isinstance(node, ast.Attribute)
    ):
        mutations.add(("sys.modules", "*"))
    star_imports = any(
        isinstance(node, ast.ImportFrom)
        and any(alias.name == "*" for alias in node.names)
        for node in nodes
    )
    return aliases, mutations, star_imports


def _presentation_provider_shadow(expression, name, source, path, audit):
    """An enclosing lexical binder prevents credit for a module import."""
    current, parents = expression, source.parents[path]
    while (current := parents.get(id(current))) is not None:
        if (
            isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function_bindings(current, name, audit, grouped=False) != []
        ):
            return True
        if isinstance(current, ast.ClassDef) and binding_occurrences(
            current.body, name
        ):
            return True
        if isinstance(
            current,
            (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        ) and any(
            isinstance(item, ast.arg)
            and item.arg == name
            or isinstance(item, ast.Name)
            and item.id == name
            and isinstance(item.ctx, (ast.Store, ast.Del))
            for item in ast.walk(current)
        ):
            return True
    return False


class PresentationRoleIndex:
    """Bounded captured uses under schema-annotation and masking API profiles."""

    def __init__(self, source, imports, audit):
        self.source, self.imports, self.audit = source, imports, audit
        self.classes = {
            (path, node.name): node
            for path, tree in source.snapshots.items()
            for node in tree.body
            if isinstance(node, ast.ClassDef)
        }
        self._uses_ready = False

    @cached_property
    def complete(self):
        return self.source.bounded and all(
            map(self.source.validate, self.source.snapshots)
        )

    def _index_uses(self):
        """Validation-only consumers need no project-wide reference graph."""
        if self._uses_ready:
            return
        source, audit = self.source, self.audit
        self.references, self.reflected_members = {}, set()
        self.reflective_paths, self.calls = set(), []
        reflection_names = set(
            "globals locals eval exec __dict__ __globals__ __getattribute__ _getframe "
            "currentframe stack walk_stack f_locals f_globals f_builtins f_back "
            "ag_frame gi_frame cr_frame tb_frame __traceback__ __builtins__ compile "
            "__import__ attrgetter methodcaller getattr setattr delattr vars".split()
        )
        self.provider_aliases, self.provider_mutations = {}, set()
        self.star_imports = False
        self._data_paths = source.module_paths() if self.complete else None
        for path, tree in source.snapshots.items() if self.complete else ():
            nodes = list(ast.walk(tree))
            aliases, mutations, star = _presentation_provider_facts(
                tree, nodes, source.parents[path], audit
            )
            self.provider_aliases[path] = aliases
            self.provider_mutations.update(mutations)
            self.star_imports = self.star_imports or star
            for node in nodes:
                if isinstance(node, (ast.Name, ast.Attribute)):
                    name = node.id if isinstance(node, ast.Name) else node.attr
                    self.references.setdefault(name, []).append((path, node))
                    if name == "compile":
                        head = node if isinstance(node, ast.Name) else node.value
                        alias = aliases.get(getattr(head, "id", None))
                        builtin = alias in {None, "builtins", "builtins.compile"}
                        name = name if builtin else ""
                    if name in reflection_names:
                        self.reflective_paths.add(path)
                if isinstance(node, ast.ImportFrom) and any(
                    alias.name in reflection_names
                    and (alias.name != "compile" or node.module == "builtins")
                    for alias in node.names
                ):
                    self.reflective_paths.add(path)
                if isinstance(node, ast.Call):
                    self.calls.append((path, node))
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in {"getattr", "setattr", "delattr"}
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)
                ):
                    self.reflected_members.add(node.args[1].value)
        self._uses_ready = True

    def evidence(self, path, node):
        """Classify a declaration as presentation metadata only when source-linked schema or masking uses are proven; runtime and downstream security remain unassessed."""
        fact = declaration_fact(self.source, path, node)
        if fact and fact.source_role == "local_literal":
            aliases = self.audit._module_security_aliases(self.source.snapshots[path])
            if not {"responses", "responses.add"}.intersection(aliases.values()):
                return {
                    "eligible": False,
                    "reason": "missing or conflicting demanded value uses",
                }
        if fact is None or not self.complete:
            return {"eligible": False, "reason": "unbound or incomplete declaration"}
        if fact.source_role == "class_literal":
            uses = self._schema_uses(fact)
            profile = "JSON_SCHEMA_ANNOTATION"
        elif fact.source_role == "module_literal":
            uses = self._mask_uses(fact)
            profile = "MASKING_SENTINEL"
            if not uses:
                uses = (
                    None
                    if self._data_reflection_conflict(fact)
                    else self._module_uses(fact, self._data_role)
                )
                profile = "STATIC_API_DATA_ROLE"
        elif fact.source_role == "local_literal":
            from .credential_role_paths import _presentation_local_api_url_uses

            uses = _presentation_local_api_url_uses(self, fact, path, node)
            profile = "STATIC_API_DATA_ROLE"
        else:
            uses, profile = None, None
        if not uses:
            reason = "missing or conflicting demanded value uses"
            return {"eligible": False, "reason": reason}
        return {
            "eligible": True,
            "classification": "PRESENTATION_METADATA_ROLE",
            "profile": profile,
            "declaration": fact.public_facts(),
            "uses": uses,
            "runtime_assurance": "INCOMPLETE",
            "transport_role": "UNASSESSED",
            "target_execution": "not_performed",
            "downstream_consumer_security": "UNASSESSED",
        }

    def _chain(self, path, name):
        return resolve_class_chain(
            self.source, path, name, self.imports, self.classes, self.audit
        )

    def _schema_uses(self, fact):
        self._index_uses()
        selected = self._chain(self.source.root / fact.path, fact.owner)
        if not selected or not _presentation_literal_matches(
            selected, fact, self.source.root
        ):
            return None
        keys = {(path, name) for path, name, _ in selected}
        uses = []
        if fact.member in self.reflected_members or self._reflection_conflict(
            fact, keys
        ):
            return None
        for path, node in self.references.get(fact.member, ()):
            if (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and path == self.source.root / fact.path
            ):
                return None
            if not isinstance(node, ast.Attribute) or node.attr != fact.member:
                continue
            function, owner = _scope(node, self.source, path)
            if function is None or owner is None or not isinstance(node.ctx, ast.Load):
                return None
            related = self._schema_receiver(path, owner, keys, fact)
            if related is None:
                return None
            if related is False:
                continue
            if (
                not _presentation_class_receiver(
                    node, function, owner, self.source, path
                )
                or binding_occurrences(self.source.snapshots[path].body, "classmethod")
                or not _presentation_schema_title(
                    node, function, self.source.parents[path]
                )
            ):
                return None
            uses.append(self._witness(path, node, "SCHEMA_TITLE"))
        return uses

    def _schema_receiver(self, path, owner, keys, fact):
        chain = self._chain(path, owner.name)
        if not chain:
            return None
        if (path, owner.name) in keys:
            return True
        if not any((p, name) in keys for p, name, _ in chain):
            return None
        return _presentation_literal_matches(chain, fact, self.source.root)

    def _reflection_conflict(self, fact, keys=()):
        for path, call in self.calls:
            if path not in self.reflective_paths or not call.args:
                continue
            selected = resolve_class(path, call.args[0], self.imports, self.classes)
            if selected in keys:
                return True
            if isinstance(call.args[0], ast.Name) and self._namespace_alias(
                path, call.args[0].id, fact
            ):
                return True
        return False

    def _namespace_alias(self, path, name, fact):
        binding = self.imports.get(path, {}).get(name)
        return (
            binding is not None
            and binding[0] == self.source.root / fact.path
            and _presentation_namespace_binding(self.source, path, name, binding)
        )

    def _mask_uses(self, fact):
        uses = self._module_uses(
            fact,
            lambda path, node: _presentation_mask_output(
                node, self.source.parents[path]
            )
            or _presentation_mask_restore(node, self.source.parents[path]),
        )
        return (
            uses
            if uses
            and {row["role"] for row in uses}
            == {"MASK_OUTPUT", "PRESERVE_PREVIOUS_VALUE"}
            else None
        )

    def _module_uses(self, fact, classify):
        """Share exact import/rebinding closure across modeled scalar roles."""
        self._index_uses()
        uses = []
        if fact.member in self.reflected_members or self._reflection_conflict(fact):
            return None
        names = {fact.member}
        for path, view in self.imports.items():
            names.update(
                name
                for name, binding in view.items()
                if binding == (self.source.root / fact.path, fact.member)
                or self._namespace_alias(path, name, fact)
            )
        for path, node in [
            row for name in names for row in self.references.get(name, ())
        ]:
            status = self._mask_reference(fact, path, node)
            if status == "conflict":
                return None
            if status == "ignore":
                continue
            if not (
                _presentation_global_match(
                    fact, path, node, self.source, self.audit, self.imports
                )
                or matches_fact(
                    fact,
                    path,
                    node,
                    self.source,
                    self.imports,
                    self.classes,
                    self.audit,
                )
            ):
                continue
            role = classify(path, node)
            if role is None:
                return None
            uses.append(self._witness(path, node, role))
        return uses

    def _data_reflection_conflict(self, fact):
        """Dynamic namespace access cannot establish complete scalar-use closure."""
        self._index_uses()
        origin = self.source.root / fact.path
        return (
            self.star_imports
            or (fact.source_role == "local_literal" and bool(self.reflective_paths))
            or any(
                path == origin
                or (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and self._namespace_alias(path, node.value.id, fact)
                )
                for name in "globals locals eval exec __dict__ __globals__ __getattribute__".split()
                for path, node in self.references.get(name, ())
            )
        )

    def _data_role(self, path, node, allow_mock_url=False):
        """Model argument roles, never identifier spelling or test-directory names."""
        parents = self.source.parents[path]
        parent = parents.get(id(node))
        call = parents.get(id(parent)) if isinstance(parent, ast.keyword) else parent
        if (
            not isinstance(call, ast.Call)
            or any(isinstance(arg, ast.Starred) for arg in call.args)
            or any(item.arg is None for item in call.keywords)
        ):
            return None
        aliases = self.provider_aliases[path]
        canonical = self.audit._resolved_ast_name(call.func, aliases)
        # A pattern or cache key can itself confer authentication authority.
        # Those roles require downstream evidence; argument position is insufficient.
        roles = {
            "os.getenv": ("key", "ENVIRONMENT_NAME"),
            "os.environ.get": ("key", "ENVIRONMENT_NAME"),
            "keystoneauth1.loading.get_auth_plugin_conf_options": (
                "plugin",
                "PLUGIN_LOADER_NAME",
            ),
        }
        selected = roles.get(canonical)
        if canonical == "responses.add" and allow_mock_url:
            selected = ("url", "MOCK_RESPONSE_URL")
        if selected is None or not self._data_provider_stable(
            path, call.func, canonical
        ):
            return None
        keyword, role = selected
        position = int(canonical == "responses.add")
        if role == "PLUGIN_LOADER_NAME" and len(call.args) + len(call.keywords) != 1:
            return None
        actuals = list(call.args[position : position + 1])
        actuals.extend(kw.value for kw in call.keywords if kw.arg == keyword)
        return role if len(actuals) == 1 and actuals[0] is node else None

    def _data_provider_stable(self, path, expression, canonical):
        """Reuse provider escape/mutation facts and exact lexical import binding."""
        root = expression
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id not in self.provider_aliases[path]:
            return False
        if _presentation_provider_shadow(
            expression, root.id, self.source, path, self.audit
        ):
            return False
        if not import_is_stable(path, root.id, self.source, self.audit):
            return False
        paths = self._data_paths
        provider = canonical.split(".")[0]
        if paths is None or any(
            name in paths for name in (provider + ".py", provider + "/__init__.py")
        ):
            return False
        for owner, member in self.provider_mutations:
            changed = owner if member == "*" else owner + "." + member
            # getenv delegates through environ; function mutation and module-table
            # indirection can replace the modeled provider too.
            dependencies = {canonical, "os.environ", "sys.modules"}
            if any(
                dependency == changed
                or dependency.startswith(changed + ".")
                or changed.startswith(dependency + ".")
                for dependency in dependencies
            ):
                return False
        return True

    def _mask_reference(self, fact, path, node):
        if not isinstance(node.ctx, ast.Load):
            if (
                path == self.source.root / fact.path
                and isinstance(node, ast.Name)
                and node.id == fact.member
                and node.lineno != fact.line
            ):
                return "conflict"
            return "ignore"
        if isinstance(node, ast.Name) and self._namespace_alias(path, node.id, fact):
            parent = self.source.parents[path].get(id(node))
            return (
                "ignore"
                if isinstance(parent, ast.Attribute) and parent.value is node
                else "conflict"
            )
        return "read"

    def _witness(self, path, node, role):
        return {
            "path": self.source.relative(path),
            "sha256": self.source.inventory[path],
            "span": [
                node.lineno,
                node.col_offset,
                node.end_lineno,
                node.end_col_offset,
            ],
            "role": role,
        }


def _presentation_literal_matches(chain, fact, root):
    for path, _, owner in chain:
        bindings = binding_occurrences(owner.body, fact.member)
        if not bindings:
            continue
        if len(bindings) != 1:
            return False
        rows = [
            row
            for row in owner.body
            if _presentation_assignment_name(row) == fact.member
        ]
        if len(rows) != 1:
            return False
        row = rows[0]
        return (
            isinstance(row, (ast.Assign, ast.AnnAssign))
            and row.lineno == fact.line
            and row.col_offset == fact.column
            and path == root / fact.path
            and isinstance(row.value, ast.Constant)
            and row.value.value == fact._literal
        )
    return False


def _presentation_class_receiver(node, function, owner, source, path):
    args = [*function.args.posonlyargs, *function.args.args]
    return (
        source.parents[path].get(id(function)) is owner
        and len(args) == 1
        and len(function.decorator_list) == 1
        and isinstance(function.decorator_list[0], ast.Name)
        and function.decorator_list[0].id == "classmethod"
        and isinstance(node.value, ast.Name)
        and node.value.id == args[0].arg
        and not binding_occurrences(function.body, args[0].arg)
    )


def _presentation_dict_value(node, key):
    if not isinstance(node, ast.Dict):
        return None
    rows = [
        value
        for name, value in zip(node.keys, node.values)
        if isinstance(name, ast.Constant) and name.value == key
    ]
    return (
        rows[0]
        if len(rows) == 1 and all(name is not None for name in node.keys)
        else None
    )


def _presentation_schema_title(node, function, parents):
    descriptor = parents.get(id(node))
    if (
        _presentation_dict_value(descriptor, "title") is not node
        or not isinstance(
            kind := _presentation_dict_value(descriptor, "type"), ast.Constant
        )
        or kind.value != "string"
    ):
        return False
    properties = parents.get(id(descriptor))
    schema = parents.get(id(properties))
    if (
        _presentation_dict_value(schema, "properties") is not properties
        or not isinstance(
            kind := _presentation_dict_value(schema, "type"), ast.Constant
        )
        or kind.value != "object"
    ):
        return False
    statement = parents.get(id(schema))
    returns = [row for row in ast.walk(function) if isinstance(row, ast.Return)]
    if len(returns) != 1 or returns[0] not in function.body:
        return False
    if isinstance(statement, ast.Return):
        return statement is returns[0] and _presentation_active_statement(
            statement, function
        )
    name = _presentation_assignment_name(statement)
    if (
        name is None
        or statement not in function.body
        or not _presentation_active_statement(statement, function)
    ):
        return False
    return (
        _presentation_unique_binding(function, name, statement)
        and isinstance(returns[0].value, ast.Name)
        and returns[0].value.id == name
        and _presentation_local_uses(function, name, parents, "schema")
    )


def _presentation_active_statement(statement, function):
    if statement not in function.body:
        return False
    return not any(
        isinstance(row, (ast.Return, ast.Raise))
        for row in function.body[: function.body.index(statement)]
    )


def _presentation_unique_binding(function, name, statement):
    bindings = binding_occurrences(function.body, name)
    return len(bindings) == 1 and _presentation_assignment_name(statement) == name


def _presentation_local_uses(function, name, parents, mode):
    return all(
        _presentation_local_use(node, parents, mode)
        for node in ast.walk(function)
        if isinstance(node, ast.Name)
        and node.id == name
        and isinstance(node.ctx, ast.Load)
    )


def _presentation_local_use(node, parents, mode):
    parent = parents.get(id(node))
    if isinstance(parent, ast.Return) and parent.value is node:
        return mode != "restore"
    if isinstance(parent, ast.For) and parent.iter is node:
        return mode == "mask"
    if isinstance(parent, ast.Assign) and parent.value is node:
        return (
            mode == "restore"
            and len(parent.targets) == 1
            and _presentation_member(parent.targets[0]) == ["self", "_config"]
        )
    if not isinstance(parent, ast.Subscript) or parent.value is not node:
        return False
    if mode in {"mask", "restore"}:
        return isinstance(parent.ctx, ast.Store)
    return (
        isinstance(parent.ctx, ast.Store)
        and isinstance(parent.slice, ast.Constant)
        and parent.slice.value == "required"
    )


def _presentation_member(node):
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _presentation_member(node.value)
        return [*base, node.attr] if base else None
    return None


def _presentation_subscript(node):
    return (
        (node.value.id, node.slice.id)
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Name)
            and isinstance(node.slice, ast.Name)
        )
        else None
    )


def _presentation_secret_membership(node, name):
    if (
        not isinstance(node, ast.Compare)
        or len(node.ops) != 1
        or not isinstance(node.ops[0], ast.In)
    ):
        return False
    if not isinstance(node.left, ast.Name) or node.left.id != name:
        return False
    schema = node.comparators[0]
    if isinstance(schema, ast.Subscript) and isinstance(schema.slice, ast.Constant):
        return schema.slice.value == "secret" and _presentation_member(
            schema.value
        ) == ["self", "schema"]
    return (
        isinstance(schema, ast.Call)
        and _presentation_member(schema.func) == ["self", "schema", "get"]
        and len(schema.args) in {1, 2}
        and not schema.keywords
        and isinstance(schema.args[0], ast.Constant)
        and schema.args[0].value == "secret"
    )


def _presentation_mask_output(node, parents):
    statement = parents.get(id(node))
    if (
        not isinstance(statement, ast.Assign)
        or statement.value is not node
        or len(statement.targets) != 1
    ):
        return None
    target = _presentation_subscript(statement.targets[0])
    guard = parents.get(id(statement))
    if target is None or not isinstance(guard, ast.If) or statement not in guard.body:
        return None
    if not _presentation_secret_membership(guard.test, target[1]):
        return None
    loop = parents.get(id(guard))
    function = parents.get(id(loop))
    if not (
        isinstance(loop, ast.For)
        and guard in loop.body
        and isinstance(loop.target, ast.Name)
        and loop.target.id == target[1]
        and isinstance(loop.iter, ast.Name)
        and loop.iter.id == target[0]
        and isinstance(function, ast.FunctionDef)
        and loop in function.body
    ):
        return None
    if not (
        _presentation_active_statement(loop, function)
        and _presentation_output_copy(function, target[0], parents)
    ):
        return None
    return "MASK_OUTPUT"


def _presentation_mask_restore(node, parents):
    compare = parents.get(id(node))
    if not (
        isinstance(compare, ast.Compare)
        and len(compare.ops) == 1
        and isinstance(compare.ops[0], ast.Eq)
        and len(compare.comparators) == 1
    ):
        return None
    value = compare.left if compare.comparators[0] is node else compare.comparators[0]
    if not isinstance(value, ast.Name):
        return None
    condition = parents.get(id(compare))
    guard = parents.get(id(condition))
    if not (
        isinstance(condition, ast.BoolOp)
        and isinstance(condition.op, ast.And)
        and isinstance(guard, ast.If)
        and guard.test is condition
        and len(guard.body) == 1
        and len(condition.values) == 2
    ):
        return None
    assignment = guard.body[0]
    if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
        return None
    target = _presentation_subscript(assignment.targets[0])
    old = _presentation_subscript(assignment.value)
    if target is None or old != ("self", target[1]):
        return None
    if not any(
        _presentation_secret_membership(test, target[1]) for test in condition.values
    ):
        return None
    loop = parents.get(id(guard))
    if (
        not isinstance(loop, ast.For)
        or not isinstance(loop.target, ast.Tuple)
        or len(loop.target.elts) != 2
    ):
        return None
    if not all(isinstance(item, ast.Name) for item in loop.target.elts):
        return None
    if [item.id for item in loop.target.elts] != [target[1], value.id]:
        return None
    return (
        "PRESERVE_PREVIOUS_VALUE"
        if _presentation_restore_flow(loop, target[0], parents)
        else None
    )


def _presentation_output_copy(function, name, parents):
    bindings = binding_occurrences(function.body, name)
    rows = [row for row in function.body if _presentation_assignment_name(row) == name]
    if len(bindings) != 1 or len(rows) != 1:
        return False
    value = rows[0].value
    if not (
        isinstance(value, ast.Call)
        and not value.args
        and not value.keywords
        and _presentation_member(value.func) == ["self", "_config", "copy"]
    ):
        return False
    return (
        _presentation_active_statement(rows[0], function)
        and _presentation_local_uses(function, name, parents, "mask")
        and any(
            isinstance(row, ast.Return)
            and isinstance(row.value, ast.Name)
            and row.value.id == name
            for row in function.body
        )
    )


def _presentation_assignment_name(node):
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
    elif isinstance(node, ast.AnnAssign):
        target = node.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def _presentation_global_match(fact, path, node, source, audit, imports=None):
    if (
        isinstance(node, ast.Attribute)
        and node.attr == fact.member
        and isinstance(node.value, ast.Name)
    ):
        alias = node.value.id
        function, _ = _scope(node, source, path)
        return (
            (binding := (imports or {}).get(path, {}).get(alias)) is not None
            and binding[0] == source.root / fact.path
            and _presentation_namespace_binding(source, path, alias, binding)
            and import_is_stable(path, alias, source, audit)
            and (function is None or function_bindings(function, alias, audit) == [])
        )
    if not isinstance(node, ast.Name):
        return False
    function, _ = _scope(node, source, path)
    if function is not None and function_bindings(function, node.id, audit) != []:
        return False
    return module_literal_binding(fact, path, source, node, audit)


def _presentation_restore_flow(loop, name, parents):
    function = parents.get(id(loop))
    if not isinstance(function, ast.FunctionDef) or not _presentation_active_statement(
        loop, function
    ):
        return False
    iterator = loop.iter
    if not (
        isinstance(iterator, ast.Call)
        and not iterator.args
        and not iterator.keywords
        and isinstance(iterator.func, ast.Attribute)
        and iterator.func.attr == "items"
        and isinstance(iterator.func.value, ast.Name)
    ):
        return False
    incoming = iterator.func.value.id
    args = [*function.args.posonlyargs, *function.args.args]
    if incoming not in {arg.arg for arg in args[1:]} or binding_occurrences(
        function.body, incoming
    ):
        return False
    rows = [row for row in function.body if _presentation_assignment_name(row) == name]
    if len(rows) != 1 or not isinstance(rows[0].value, ast.Dict) or rows[0].value.keys:
        return False
    # The published mapping cannot be read, aliased, mutated or replaced here.
    writes = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Attribute)
        and _presentation_member(node) == ["self", "_config"]
    ]
    if len(writes) != 1:
        return False
    publication = parents.get(id(writes[0]))
    if not (
        isinstance(publication, ast.Assign)
        and publication in function.body
        and len(publication.targets) == 1
        and publication.targets[0] is writes[0]
        and isinstance(publication.value, ast.Name)
        and publication.value.id == name
        and publication.lineno > loop.end_lineno
    ):
        return False
    return (
        _presentation_active_statement(rows[0], function)
        and _presentation_unique_binding(function, name, rows[0])
        and _presentation_local_uses(function, name, parents, "restore")
    )


def _presentation_namespace_binding(source, path, alias, binding):
    if binding[1] is None:
        return True
    rows = binding_occurrences(source.snapshots[path].body, alias)
    if len(rows) != 1 or not isinstance(rows[0], ast.ImportFrom):
        return False
    statement = rows[0]
    selected = [item for item in statement.names if (item.asname or item.name) == alias]
    if len(selected) != 1 or selected[0].name != binding[1]:
        return False
    if statement.level:
        base = path.parent
        for _ in range(statement.level - 1):
            base = base.parent
        roots = [base]
    else:
        roots = [source.root, source.root / "src"]
    parts = (statement.module or "").split(".") if statement.module else []
    return any(
        binding[0]
        in {
            (base.joinpath(*parts) / binding[1]).with_suffix(".py"),
            base.joinpath(*parts) / binding[1] / "__init__.py",
        }
        for base in roots
    )


_FUNCTION = object()
_BOUND_METHOD = object()
_PROVIDER = object()


def source_model(self, key, derive, *, helper_epoch=None):
    """Reuse a model only while its supplied helper identity epoch stays fixed."""
    if not self.defers_validation(self.index, self.imports, self.classes, self.audit):
        return derive()
    return _derive_cached_model(self, key, derive, helper_epoch)


def _derive_cached_model(self, key, derive, helper_epoch):
    state = self._analysis_batch
    before = _helper_snapshot(helper_epoch) if helper_epoch is not None else ()
    epoch = _current_cache_epoch(state, key, helper_epoch, before)
    if epoch is None:
        return derive()
    models = self.source_models.setdefault((key, helper_epoch is not None), [])
    for cached_epoch, model in models:
        if _same_helper_epoch(cached_epoch, epoch):
            return model
    value = derive()
    if helper_epoch is not None and not _same_helper_epoch(
        epoch, _helper_snapshot(helper_epoch)
    ):
        state.helper_epoch[key] = (helper_epoch, None)
    else:
        models.append((epoch, value))
    return value


def _current_cache_epoch(state, key, helper_epoch, before):
    if helper_epoch is None:
        return before
    prior = state.helper_epoch.setdefault(key, (helper_epoch, before))
    if _same_helper_epoch(prior[1], before):
        return prior[1]
    state.helper_epoch[key] = (helper_epoch, None)
    return before


def _helper_snapshot(helper_epoch):
    """Code freshness; mutable defaults, globals and closures need explicit epochs."""
    try:
        provider = _provider_snapshot(helper_epoch)
        values = helper_epoch()
        if not isinstance(values, tuple):
            return None
        return (provider, *(_helper_identity(value) for value in values))
    except Exception:
        return None


def _provider_snapshot(provider):
    if isinstance(provider, MethodType):
        function = provider.__func__
        return (_PROVIDER, provider.__self__, function.__code__, function.__globals__)
    if isinstance(provider, FunctionType):
        return (_PROVIDER, provider.__code__, provider.__globals__)
    return (provider,)


def _helper_identity(value):
    vt = type(value)
    if vt is FunctionType:
        return (_FUNCTION, value, value.__code__)
    if vt is MethodType:
        return (_BOUND_METHOD, value.__self__, value.__func__, value.__func__.__code__)
    if isinstance(value, MethodType):
        return (_BOUND_METHOD, value.__self__, value.__func__, value.__func__.__code__)
    if isinstance(value, FunctionType):
        return (_FUNCTION, value, value.__code__)
    return (value,)


def _same_helper_epoch(left, right):
    # A single object and a (tag, function, code) triple dominate each scan.
    # Compare identities only. Equal-looking replacements must invalidate reuse.
    if left is None or right is None or len(left) != len(right):
        return False
    if left is right:
        return True
    for a, b in zip(left, right):
        if len(a) != len(b):
            return False
        if len(a) == 1:
            same = a[0] is b[0]
        elif len(a) == 3:
            same = a[0] is b[0] and a[1] is b[1] and a[2] is b[2]
        else:
            same = all(x is y for x, y in zip(a, b))
        if not same:
            return False
    return True


_REGISTRY_PATH_HELPERS = (
    *map(_helper_identity, (_name, _resolved_ast_name)),
    _helper_identity(finite_capture._provider_paths),
    _helper_identity(finite_capture._provider_alias_bindings),
)


def helper_epochs_valid(epochs):
    """Check that cached helper epochs still match the current helper snapshots."""
    return all(
        snapshot is not None and _same_helper_epoch(_helper_snapshot(epoch), snapshot)
        for epoch, snapshot in epochs.values()
    )


def _view(imports, classes):
    return (copy.deepcopy(imports), {key: id(value) for key, value in classes.items()})


def _receiver_calls(tree):
    """Index candidates in walk order without binding a receiver or accepting a use."""
    calls = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            calls.setdefault(node.func.attr, []).append(node)
    return calls


class ClassChainMemo:
    source_model = source_model

    def __init__(self, index, imports, classes, audit):
        self.index, self.imports, self.classes, self.audit = (
            index,
            imports,
            classes,
            audit,
        )
        self.view = _view(imports, classes)
        self.inventory = dict(index.inventory)
        self.root = index.root
        self.names = audit._name
        self.entries = {}
        self._analysis_batch = None
        self.getter_role_checks = {}
        self.source_models = {}

    def receiver_calls(self, path, tree, collect, epoch):
        """Share an ordered method-call index only within the verified source model."""
        return self.source_model(
            ("receiver-calls", path, id(tree)),
            lambda: collect(tree),
            helper_epoch=epoch,
        )

    def getter_role(self, node, path, audit, derive):
        """Memoize candidate-independent consumer checks within this derivation."""
        key = (
            path,
            id(node),
            id(self.index.snapshots.get(path)),
            self.index.inventory.get(path),
            derive,
            audit._module_security_aliases,
        )
        if audit is not self.audit:
            return derive(node, self.index, path, audit) is not None
        if key not in self.getter_role_checks:
            self.getter_role_checks[key] = (
                derive(node, self.index, path, audit) is not None
            )
        return self.getter_role_checks[key]

    @contextmanager
    def analysis_batch(self):
        """Defer repeated fresh checks until the producer's all-evidence exit."""
        from .import_context import fingerprint_epoch

        if self._analysis_batch is not None:
            raise ValueError("nested analysis batch")
        state = SimpleNamespace(started=self.valid(), accepted=False, helper_epoch={})
        if not state.started:
            yield state
            return
        self._analysis_batch = state
        completed = False
        try:
            with fingerprint_epoch(self, state):
                yield state
                completed = True
        finally:
            self._analysis_batch = None
            # Revalidation itself traverses the snapshot. Reject stale helpers
            # before calling them and check for changes during validation.
            try:
                state.accepted = (
                    completed
                    and helper_epochs_valid(state.helper_epoch)
                    and self.valid()
                    and helper_epochs_valid(state.helper_epoch)
                )
            finally:
                if not state.accepted:
                    self.source_models.clear()

    def defers_validation(self, index, imports, classes, audit):
        """Allow batched analysis to defer validation only for the memo's matching index and current source views."""
        return bool(
            self._analysis_batch is not None
            and index is self.index
            and self.matches(imports, classes, audit)
        )

    def matches(self, imports, classes, audit):
        """Confirm that the memo still references the same import, class, audit, name-resolution, and root objects."""
        return (
            imports is self.imports
            and classes is self.classes
            and audit is self.audit
            and audit._name is self.names
            and self.index.root == self.root
        )

    def resolve(self, path, name, resolver):
        """Resolve a class chain once per path and name, caching successful tuples and failed lookups."""
        key = path, name
        if key not in self.entries:
            result = resolver()
            self.entries[key] = tuple(result) if result else None
        return self.entries[key]

    def valid(self):
        """Revalidate memo inputs and every previously validated source path against a fresh bounded snapshot index."""
        if (
            not self.matches(self.imports, self.classes, self.audit)
            or _view(self.imports, self.classes) != self.view
            or self.index.inventory != self.inventory
        ):
            return False
        fresh = SourceSnapshotIndex(
            self.root,
            self.index.snapshots,
            self.index.source_bytes,
            self.index.inventory,
        )
        # This index only verifies freshness. No caller consumes its parent maps.
        if not fresh.bounded:
            return False
        for path in self.index.validated:
            raw = fresh.source_bytes.get(path)
            if raw is None or not fresh._matches_snapshot(
                path, fresh.snapshots.get(path), raw, hashlib.sha256(raw).hexdigest()
            ):
                return False
        return True


def resolve_class_chain(index, path, name, imports, classes, audit):
    """Resolve a class MRO to source class nodes, returning None when the inheritance chain is incomplete or ambiguous."""
    keys = _class_mro(index, (path, name), imports, classes, audit, set(), {})
    if keys is None:
        return None
    return [
        (class_path, class_name, classes[(class_path, class_name)])
        for class_path, class_name in keys
    ]


def resolve_class_chain_with_terminals(
    index,
    path,
    name,
    imports,
    classes,
    audit,
    terminal_contracts,
    identity_decorators=None,
):
    """Resolve captured owners and disclose caller-contracted external C3 terminals."""
    contracts = _terminal_contracts(terminal_contracts)
    if contracts is None:
        return None
    memo = {(None, canonical): [(None, canonical)] for canonical in contracts}
    keys = _class_mro(
        index,
        (path, name),
        imports,
        classes,
        audit,
        set(),
        memo,
        contracts,
        identity_decorators,
    )
    if keys is None:
        return None
    return {
        "chain": [
            (class_path, class_name, classes[(class_path, class_name)])
            for class_path, class_name in keys
            if class_path is not None
        ],
        "terminal_assumptions": [
            {"canonical": canonical, "contract": contracts[canonical]}
            for source_path, canonical in keys
            if source_path is None
        ],
    }


def _terminal_contracts(value):
    if not isinstance(value, dict) or not value or len(value) > 16:
        return None
    contracts = {}
    for canonical, contract in value.items():
        if not _valid_terminal_contract(canonical, contract):
            return None
        contracts[canonical] = contract
    return contracts


def _valid_terminal_contract(canonical, contract):
    if not isinstance(canonical, str) or not isinstance(contract, str):
        return False
    if not contract or len(contract) > 200 or not contract.isprintable():
        return False
    parts = canonical.split(".")
    return 2 <= len(parts) <= 16 and all(part.isidentifier() for part in parts)


def _class_mro(
    index,
    key,
    imports,
    classes,
    audit,
    active,
    memo,
    terminal_contracts=None,
    identity_decorators=None,
):
    if key in memo:
        return memo[key]
    if key in active or len(active) >= 16:
        return None
    path, name = key
    owner = classes.get(key)
    if not _class_binding_is_exact(index, path, name, owner, identity_decorators):
        return None
    active.add(key)
    bases = []
    for expression in owner.bases:
        base = _class_base_reference(
            index, path, expression, imports, classes, audit, terminal_contracts
        )
        if base is None or base in bases:
            active.remove(key)
            return None
        bases.append(base)
    if not bases:
        result = [key]
    else:
        base_mros = [
            _class_mro(
                index,
                base,
                imports,
                classes,
                audit,
                active,
                memo,
                terminal_contracts,
                identity_decorators,
            )
            for base in bases
        ]
        if any(mro is None for mro in base_mros):
            active.remove(key)
            return None
        result = _c3_merge([[*mro] for mro in base_mros] + [[*bases]])
        if result is None:
            active.remove(key)
            return None
        result.insert(0, key)
    active.remove(key)
    if len(result) > 16:
        return None
    memo[key] = result
    return result


def _class_base_reference(index, path, expression, imports, classes, audit, contracts):
    base = _class_ref(path, expression, imports, classes, audit, index)
    if base is None and contracts:
        return _external_class_terminal(
            index, path, expression, imports, audit, contracts
        )
    return base


def _external_class_terminal(index, path, expression, imports, audit, contracts):
    if not isinstance(expression, ast.Name) or not index.validate(path):
        return None
    alias = expression.id
    if alias in imports.get(path, {}):
        return None
    imported = _direct_terminal_import(index, path, alias)
    if imported is None:
        return None
    canonical, statement = imported
    if (
        statement.lineno >= expression.lineno
        or canonical not in contracts
        or _captured_module_shadows_terminal(index, path, statement, canonical)
    ):
        return None
    derive = partial(_captured_terminal_provider_mutation, index, audit, canonical)
    memo = getattr(index, "class_chain_memo", None)
    mutation = (
        memo.source_model(
            ("terminal-mutation", canonical),
            derive,
            helper_epoch=_constructor_provider_epoch,
        )
        if type(memo) is ClassChainMemo
        and memo.defers_validation(index, imports, memo.classes, audit)
        else derive()
    )
    if mutation:
        return None
    return None, canonical


def _direct_terminal_import(index, path, alias):
    statement = _direct_terminal_import_statement(index, path, alias)
    if statement is None or not _terminal_alias_unmodified(
        index.snapshots[path], alias
    ):
        return None
    selected = next(
        item for item in statement.names if (item.asname or item.name) == alias
    )
    return f"{statement.module}.{selected.name}", statement


def _direct_terminal_import_statement(index, path, alias):
    rows = binding_occurrences(index.snapshots[path].body, alias)
    if len(rows) != 1 or not isinstance(rows[0], ast.ImportFrom):
        return None
    statement = rows[0]
    if (
        index.parents[path].get(id(statement)) is not index.snapshots[path]
        or statement.level
        or not statement.module
        or any(item.name == "*" for item in statement.names)
    ):
        return None
    selected = [item for item in statement.names if (item.asname or item.name) == alias]
    if len(selected) != 1:
        return None
    return statement


def _terminal_alias_unmodified(tree, alias, *, per_pass_facts=None):
    if isinstance(per_pass_facts, dict):
        walk_epoch = (
            (
                ast.walk,
                getattr(ast.walk, "__code__", None),
                id(getattr(ast.walk, "__defaults__", None)),
            ),
            (
                ast.iter_child_nodes,
                getattr(ast.iter_child_nodes, "__code__", None),
                id(getattr(ast.iter_child_nodes, "__defaults__", None)),
            ),
            (
                ast.iter_fields,
                getattr(ast.iter_fields, "__code__", None),
                id(getattr(ast.iter_fields, "__defaults__", None)),
            ),
            ast.Name,
            ast.Global,
            ast.arg,
            ast.Store,
            ast.Del,
        )
        cache_key = ("terminal-module-name-facts", id(tree), tree)
        cached = per_pass_facts.get(cache_key)
        if cached is None or cached[0] != walk_epoch:
            modified, declared_globals, arguments = set(), set(), set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    modified.add(node.id)
                elif isinstance(node, ast.Global):
                    declared_globals.update(node.names)
                elif isinstance(node, ast.arg):
                    arguments.add(node.arg)
            cached = (
                walk_epoch,
                frozenset(modified),
                frozenset(declared_globals),
                frozenset(arguments),
            )
            per_pass_facts[cache_key] = cached
        _epoch, modified, declared_globals, _arguments = cached
        return alias not in modified and alias not in declared_globals
    nodes = ast.walk(tree)
    if any(
        isinstance(node, ast.Name)
        and node.id == alias
        and isinstance(node.ctx, (ast.Store, ast.Del))
        for node in nodes
    ):
        return False
    return not any(
        isinstance(node, ast.Global) and alias in node.names for node in ast.walk(tree)
    )


def _captured_module_shadows_terminal(index, path, statement, canonical):
    try:
        from .import_context import captured_import_inventory, import_source_bases

        module_parts = canonical.rpartition(".")[0].split(".")
        inventory = captured_import_inventory(index)
        captured = inventory.paths
        for base in import_source_bases(
            index.root, path, statement, captured_inventory=inventory
        ):
            for size in range(1, len(module_parts) + 1):
                target = base.joinpath(*module_parts[:size])
                if target.with_suffix(".py") in captured:
                    return True
                if target.joinpath("__init__.py") in captured:
                    return True
        return False
    except (AttributeError, TypeError, ValueError):
        return True


def _captured_terminal_provider_mutation(
    index,
    audit,
    canonical,
    *,
    readonly_argument=None,
    local_binding=None,
    additional_bindings=(),
    readonly_nodes=(),
):
    providers = ((canonical, local_binding), *additional_bindings)
    covered_contexts = set()
    for path, tree in index.snapshots.items():
        if not index.validate(path):
            return True
        if not _terminal_source_context_valid(index, tree, covered_contexts):
            return True
        nodes = provider_walk(index, tree, readonly_nodes, readonly_argument)
        relative = index.relative(path)
        module = _conditional_module_name(relative)
        package = (
            module if relative.endswith("/__init__.py") else module.rpartition(".")[0]
        )
        for canonical, local_binding in providers:
            if _terminal_provider_mutated(
                nodes,
                audit,
                canonical,
                path,
                local_binding,
                package,
                readonly_argument,
            ):
                return True
    return False


def _terminal_source_context_valid(index, tree, covered):
    context = getattr(tree, "_security_source_context", None)
    if context is None:
        return True
    if (
        not isinstance(context, tuple)
        or len(context) != 2
        or not isinstance(context[1], dict)
    ):
        return False
    sources = context[1]
    if id(sources) in covered:
        return True
    covered.add(id(sources))
    for path, raw in sources.items():
        if str(path).lower().endswith(".py"):
            key = path if type(path) is type(index.root) else Path(path)
            if key not in index.source_bytes or index.source_bytes[key] != raw:
                return False
    return True


def _terminal_provider_mutated(
    nodes, audit, canonical, path, local_binding, package, readonly_argument
):
    aliases = finite_capture._shell_import_aliases(
        nodes, audit, canonical, package=package
    )
    if aliases is None:
        return True
    if local_binding is not None and path == local_binding[0]:
        aliases = {**aliases, local_binding[1]: canonical}
    if _terminal_registry_mutation(nodes, aliases, audit, canonical):
        return True
    if not any(
        isinstance(value, str) and _terminal_provider_related(value, canonical)
        for value in aliases.values()
    ):
        return False
    from .credential_role_paths import terminal_events
    from .import_context import provider_inputs

    parents, bindings = provider_inputs(nodes)
    mutations = set()
    receiver_facts = {} if readonly_argument is None else None
    # The validated outer inventory owns the full closure; avoid rewalking foreign sources.
    finite_capture._provider_mutation_facts(
        terminal_events(nodes, parents),
        aliases,
        audit,
        parents,
        bindings,
        mutations,
        None,
        lambda node, current_aliases, current_parents: not (
            _terminal_imported_module_receiver(
                node,
                current_parents,
                audit,
                canonical,
                facts=receiver_facts,
                share_owned_bindings=type(nodes) is tuple,
            )
            or readonly_argument is not None
            and readonly_argument(node, current_aliases, current_parents)
        ),
    )
    return bool(
        receiver_facts and receiver_facts.get("terminal-shadowed-provider-use")
    ) or any(
        _terminal_mutation_overlaps(provider, attribute, canonical)
        for provider, attribute in mutations
    )


def _terminal_imported_module_receiver(
    node, parents, audit, canonical, *, facts=None, share_owned_bindings=False
):
    """Only explicit, unshadowed import prefixes qualify. Module arguments, object or
    class receivers, reflective accesses, and leaf arguments remain conservative.
    """
    parent = parents.get(id(node))
    namespace_receiver = isinstance(parent, ast.Attribute) and parent.value is node
    if not namespace_receiver and not finite_capture._provider_call_argument(
        node, parents
    ):
        return False
    if namespace_receiver and parent.attr.startswith("__"):
        return False
    parts, root = _terminal_attribute_parts(node)
    if root is None:
        return False
    per_pass_facts = facts if isinstance(facts, dict) else None
    # Exact owned walks can reuse syntax queries. Receiver decisions stay per pass.
    binding_facts = None if share_owned_bindings else per_pass_facts
    facts = {} if facts is None else facts
    module = _terminal_receiver_module_scope(
        node,
        root.id,
        parents,
        audit,
        facts,
        canonical=canonical,
        per_pass_facts=binding_facts,
    )
    if not isinstance(module, ast.Module) or not namespace_receiver:
        return False
    key = (module, root.id)
    if key not in facts:
        unmodified = _terminal_alias_unmodified(
            module,
            root.id,
            per_pass_facts=per_pass_facts,
        )
        module_facts = (
            per_pass_facts.get(("terminal-module-name-facts", id(module), module))
            if isinstance(per_pass_facts, dict)
            else None
        )
        facts[key] = (
            unmodified,
            root.id in module_facts[3]
            if module_facts is not None
            else any(
                isinstance(item, ast.arg) and item.arg == root.id
                for item in ast.walk(module)
            ),
            binding_occurrences(
                module.body,
                root.id,
                per_pass_facts=binding_facts,
            ),
        )
    unmodified, argument_shadow, bindings = facts[key]
    if (
        not unmodified
        or argument_shadow
        or not bindings
        or any(not isinstance(item, (ast.Import, ast.ImportFrom)) for item in bindings)
    ):
        return False
    prefix = _terminal_namespace_import_prefix(bindings, root.id, canonical)
    return bool(prefix and parts == prefix[: len(parts)])


def _terminal_receiver_module_scope(
    node, name, parents, audit, facts, *, canonical, per_pass_facts=None
):
    current = node
    while parents.get(id(current)) is not None:
        current = parents[id(current)]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            key = (current, name)
            if key not in facts:
                facts[key] = (
                    binding_occurrences(
                        current.body, name, per_pass_facts=per_pass_facts
                    )
                    if isinstance(current, ast.ClassDef)
                    else function_bindings(current, name, audit)
                )
            if facts[key] != []:
                local_bindings = facts[key]
                if local_bindings is None or any(
                    not isinstance(item, (ast.Import, ast.ImportFrom))
                    for item in local_bindings
                ):
                    module_scope = current
                    while parents.get(id(module_scope)) is not None:
                        module_scope = parents[id(module_scope)]
                    if isinstance(module_scope, ast.Module):
                        key = ("terminal-top", module_scope, name)
                        if key not in facts:
                            facts[key] = binding_occurrences(
                                module_scope.body, name, per_pass_facts=per_pass_facts
                            )
                        top_bindings = facts[key]
                        if _terminal_namespace_import_prefix(
                            top_bindings, name, canonical
                        ):
                            facts["terminal-shadowed-provider-use"] = True
                return current
    return current if isinstance(current, ast.Module) else None


def _terminal_attribute_parts(node):
    parts, root = [], node
    while isinstance(root, ast.Attribute):
        parts.insert(0, root.attr)
        root = root.value
    if not isinstance(root, ast.Name):
        return parts, None
    return [root.id, *parts], root


def _terminal_namespace_import_prefix(bindings, name, canonical):
    if not bindings or any(
        not isinstance(statement, (ast.Import, ast.ImportFrom))
        for statement in bindings
    ):
        return None
    ordinary = [
        item
        for statement in bindings
        if isinstance(statement, ast.Import)
        for item in statement.names
        if (item.asname or item.name.split(".")[0]) == name
    ]
    if len(bindings) > 1 or len(ordinary) > 1:
        if (
            not all(isinstance(statement, ast.Import) for statement in bindings)
            or not ordinary
            or any(item.asname or item.name.split(".")[0] != name for item in ordinary)
        ):
            return None
        return [name]
    statement = bindings[0]
    imports = [
        item
        for item in statement.names
        if (item.asname or item.name.split(".")[0]) == name
    ]
    if len(imports) != 1:
        return None
    selected = imports[0]
    if isinstance(statement, ast.Import):
        return [selected.asname] if selected.asname else selected.name.split(".")
    # A proper module prefix of the explicitly contracted external class is a
    # namespace. The class itself never receives this exemption.
    module = f"{statement.module}.{selected.name}"
    if (
        statement.level
        or not statement.module
        or not canonical.startswith(module + ".")
    ):
        return None
    return [selected.asname or selected.name]


def _terminal_registry_mutation(nodes, aliases, audit, canonical):
    from .credential_role_paths import registry_query_nodes
    from .import_context import provider_inputs, provider_registry_possible

    if not provider_registry_possible(nodes, aliases, audit, _REGISTRY_PATH_HELPERS):
        return False
    parents, bindings = provider_inputs(nodes)
    for node in registry_query_nodes(nodes, aliases, audit, bindings):
        if isinstance(node, ast.AugAssign) and _terminal_registry_augmented_alias(
            node, aliases, audit, bindings
        ):
            return True
        if ("target" in node._fields or "targets" in node._fields) and (
            _terminal_registry_node_targets(node, aliases, audit, bindings, canonical)
        ):
            return True
        if isinstance(node, ast.Call) and _terminal_registry_call(
            node, aliases, audit, bindings, canonical
        ):
            return True
        if isinstance(node, (ast.Name, ast.Attribute)) and _terminal_registry_escape(
            node, parents, aliases, audit, bindings, canonical, _provider_paths
        ):
            return True
    return False


def django_user_identifier_contract(index):
    """Model default User identifiers independently of its password value.

    The caller must bind the exact fresh built-in User creation and receiver.
    This contract never validates an arbitrary object or downstream consumer.
    Source-visible model hooks or provider changes decline this bounded profile.
    """

    source = index["source"]
    dependencies = (
        "django.contrib.auth",
        "django.db.models.Model",
        "django.db.models.base.Model",
        "django.db.models.AutoField",
        "django.db.models.BigAutoField",
        "builtins.object",
        "builtins.super",
    )
    if not source.bounded or not _django_user_projection_hooks_clear(source, audit):
        return None
    if any(
        _captured_terminal_provider_mutation(source, audit, name)
        for name in dependencies
    ):
        return None
    return {
        "contract": "django.default-user-generated-identifier.v1",
        "provider": "django.contrib.auth.models.User",
        "projections": ("pk", "id"),
        "role": "NON_SECRET_PROJECTION",
        "downstream_authorization": "UNASSESSED",
        "runtime_assurance": "INCOMPLETE",
    }


def _django_user_projection_hooks_clear(source, audit):
    roots = (
        "django.db.models.signals",
        "django.dispatch",
        "django.contrib.auth.signals",
        "django.contrib.auth.get_user_model",
    )
    imports = {
        path: audit._oracle_imports(
            source.root, path, tree, source.snapshots, captured=True
        )
        for path, tree in source.snapshots.items()
    }
    if not _django_unbound_constructors_absent(source, audit):
        return False
    for path, tree in source.snapshots.items():
        if not source.validate(path):
            return False
        aliases = audit._module_security_aliases(tree)
        for node in ast.walk(tree):
            if _django_user_identifier_write(
                node, source, path, imports, audit, aliases
            ):
                return False
            name = (
                audit._resolved_ast_name(node, aliases)
                if isinstance(node, (ast.Name, ast.Attribute))
                else None
            )
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                name = node.value
            if name and any(
                name == root or name.startswith(root + ".") for root in roots
            ):
                return False
        if any(
            name == root or name.startswith(root + ".")
            for name in aliases.values()
            for root in roots
        ):
            return False
    return True


def _django_user_identifier_write(node, source, path, imports, audit, aliases):
    """Unknown class aliases must not overwrite generated identifier semantics."""
    fields = {
        "pk",
        "id",
        "__getattribute__",
        "__getattr__",
        "__class__",
        "__setattr__",
        "__delattr__",
        "__init__",
        "__new__",
        "objects",
        "_default_manager",
        "_base_manager",
        "_meta",
    }
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.attr in fields
    if not isinstance(node, ast.Call):
        return False
    name = audit._resolved_ast_name(node.func, aliases)
    if name not in {
        "setattr",
        "delattr",
        "builtins.setattr",
        "builtins.delattr",
        "type.__setattr__",
        "type.__delattr__",
    }:
        return False
    if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
        return node.args[1].value in fields
    return not _django_ordinary_constructor_write(node, source, path, imports)


def _django_ordinary_constructor_write(node, source, path, imports):
    """Reuse captured receiver and provider closure, never infer from self alone."""
    parents = source.parents[path]
    target = node.args[0] if node.args else None
    current = node
    while current is not None and not isinstance(current, ast.FunctionDef):
        current = parents.get(id(current))
    owner = parents.get(id(current))
    if not (
        isinstance(current, ast.FunctionDef)
        and current.name == "__init__"
        and isinstance(owner, ast.ClassDef)
        and _class_binding_is_exact(source, path, owner.name, owner)
        and instance_receiver(target, current, owner, source, path)
        and not binding_occurrences(owner.body, "__new__")
        and (
            not owner.bases
            or len(owner.bases) == 1
            and isinstance(owner.bases[0], ast.Name)
            and owner.bases[0].id == "object"
            and not binding_occurrences(source.snapshots[path].body, "object")
        )
    ):
        return False
    return constructor_bindings_inert([(path, owner.name, owner)], source, imports)


def _django_unbound_constructors_absent(source, audit):
    """Do not let source borrow an ordinary initializer for a foreign receiver."""
    for path, tree in source.snapshots.items():
        aliases = audit._module_security_aliases(tree)
        parents = {
            id(child): parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute) or node.attr != "__init__":
                continue
            call = parents.get(id(node))
            proxy = node.value
            if not (
                isinstance(call, ast.Call)
                and call.func is node
                and isinstance(proxy, ast.Call)
                and audit._resolved_ast_name(proxy.func, aliases)
                in {"super", "builtins.super"}
                and not binding_occurrences(tree.body, "super")
            ):
                return False
    return True


def _terminal_registry_augmented_alias(node, aliases, audit, bindings):
    if not isinstance(node, ast.AugAssign) or not isinstance(node.target, ast.Name):
        return False
    paths, _ = finite_capture._provider_paths(node.target, aliases, audit, bindings)
    return _terminal_registry_paths(paths)


def _terminal_registry_node_targets(node, aliases, audit, bindings, canonical):
    targets = getattr(node, "targets", None)
    if targets is None:
        target = getattr(node, "target", None)
        targets = (target,) if target is not None else ()
    return any(
        _terminal_registry_target(target, aliases, audit, bindings, canonical)
        or _terminal_registry_store_value_escape(
            node, target, aliases, audit, bindings, canonical
        )
        for target in targets
    )


def _terminal_registry_target(target, aliases, audit, bindings, canonical):
    if not isinstance(target, (ast.Subscript, ast.Attribute)) or not isinstance(
        target.ctx, (ast.Store, ast.Del)
    ):
        return False
    return _terminal_registry_target_paths(target, aliases, audit, bindings, canonical)


def _terminal_registry_target_paths(target, aliases, audit, bindings, canonical):
    target_paths, _ = _provider_paths(target, aliases, audit, bindings)
    if isinstance(target, ast.Attribute) and _terminal_registry_paths(target_paths):
        return True
    receiver = target.value
    while isinstance(receiver, ast.Subscript):
        receiver = receiver.value
    paths, unresolved = _provider_paths(receiver, aliases, audit, bindings)
    if not _terminal_registry_paths(paths):
        return False
    if unresolved or not isinstance(target, ast.Subscript):
        return True
    key = target.slice
    if not isinstance(key, ast.Constant) or type(key.value) is not str:
        return True
    return _terminal_registry_key_related(key.value, canonical)


def _terminal_registry_paths(paths):
    return any(
        path == "sys.modules" or path.startswith("sys.modules.") for path in paths
    )


def _terminal_registry_call(call, aliases, audit, bindings, canonical):
    if not isinstance(call.func, ast.Attribute):
        return False
    paths, unresolved = _provider_paths(call.func.value, aliases, audit, bindings)
    if not _terminal_registry_paths(paths):
        return False
    if unresolved:
        return True
    items = _terminal_registry_call_items(call)
    if items is None:
        return True
    keys, values = items
    if any(_terminal_registry_key_related(key, canonical) for key in keys):
        return True
    return _terminal_registry_values_escape(values, aliases, audit, bindings, canonical)


def _terminal_registry_call_items(call):
    result = _terminal_registry_call_operands(call)
    if result is None:
        return None
    keys, values = result
    if any(
        not isinstance(key, ast.Constant) or type(key.value) is not str for key in keys
    ):
        return None
    return [key.value for key in keys], values


def _terminal_registry_call_operands(call):
    method = call.func.attr
    if method in {"get", "__getitem__"} and len(call.args) == 1 and not call.keywords:
        return [call.args[0]], []
    if (
        method in {"pop", "setdefault"}
        and 1 <= len(call.args) <= 2
        and not call.keywords
    ):
        return call.args[:1], call.args[1:]
    if method != "update":
        return None
    return _terminal_registry_update_items(call)


def _terminal_registry_update_items(call):
    if len(call.args) > 1:
        return None
    keys, values = [], []
    if call.args:
        mapping = call.args[0]
        if not isinstance(mapping, ast.Dict) or any(
            key is None for key in mapping.keys
        ):
            return None
        keys.extend(mapping.keys)
        values.extend(mapping.values)
    for keyword in call.keywords:
        if keyword.arg is None:
            return None
        keys.append(ast.Constant(value=keyword.arg))
        values.append(keyword.value)
    if not keys:
        return None
    return keys, values


def _terminal_registry_values_escape(values, aliases, audit, bindings, canonical):
    for value in values:
        for item in ast.walk(value):
            if not isinstance(item, (ast.Name, ast.Attribute)):
                continue
            paths, unresolved = _provider_paths(item, aliases, audit, bindings)
            if _terminal_registry_paths(paths) or unresolved and paths:
                return True
            if any(_terminal_provider_related(path, canonical) for path in paths):
                return True
    return False


def _terminal_registry_escape(
    node, parents, aliases, audit, bindings, canonical, provider_paths
):
    if not isinstance(node.ctx, ast.Load):
        return False
    parent = parents.get(id(node))
    if isinstance(parent, ast.Attribute) and parent.value is node:
        return False
    paths, unresolved = provider_paths(node, aliases, audit, bindings)
    if not _terminal_registry_paths(paths):
        return False
    if unresolved:
        return True
    return _terminal_registry_escape_use(
        node, parent, paths, aliases, audit, bindings, canonical
    )


def _terminal_registry_escape_use(
    node, parent, paths, aliases, audit, bindings, canonical
):
    if (
        paths == {"sys.modules"}
        and isinstance(parent, ast.Compare)
        and len(parent.ops) == len(parent.comparators) == 1
        and isinstance(parent.ops[0], (ast.In, ast.NotIn))
        and parent.comparators[0] is node
    ):
        # The registry identity is not transferred to the key. This says
        # nothing about unknown key protocol effects in the effect analyzer.
        return False
    if isinstance(parent, ast.Subscript) and parent.value is node:
        return False
    if _terminal_registry_alias_assignment(parent, node, paths):
        return False
    if isinstance(parent, ast.Call) and parent.func is node:
        return _terminal_registry_call(parent, aliases, audit, bindings, canonical)
    return True


def _terminal_registry_alias_assignment(parent, node, paths):
    if paths != {"sys.modules"}:
        return False
    if isinstance(parent, ast.Assign) and parent.value is node:
        return all(isinstance(target, ast.Name) for target in parent.targets)
    if isinstance(parent, ast.AnnAssign) and parent.value is node:
        return isinstance(parent.target, ast.Name)
    return False


def _terminal_registry_store_value_escape(
    node, target, aliases, audit, bindings, canonical
):
    if not isinstance(target, ast.Subscript) or not isinstance(target.ctx, ast.Store):
        return False
    receiver = target.value
    while isinstance(receiver, ast.Subscript):
        receiver = receiver.value
    paths, unresolved = finite_capture._provider_paths(
        receiver, aliases, audit, bindings
    )
    if not _terminal_registry_paths(paths) or unresolved:
        return False
    value = getattr(node, "value", None)
    return value is not None and _terminal_registry_values_escape(
        [value], aliases, audit, bindings, canonical
    )


def _terminal_registry_key_related(key, canonical):
    module = canonical.rpartition(".")[0]
    key_parts, module_parts = key.split("."), module.split(".")
    return bool(
        key_parts
        and len(key_parts) <= len(module_parts)
        and module_parts[: len(key_parts)] == key_parts
    )


def _terminal_provider_related(provider, canonical):
    return _overlaps(provider, canonical) or _overlaps(canonical, provider)


def _terminal_mutation_overlaps(provider, attribute, canonical):
    provider = provider.partition(".__dict__")[0]
    target = provider if attribute == "*" else provider + "." + attribute
    return _terminal_provider_related(target, canonical)


def _class_binding_is_exact(index, path, name, owner, identity_decorators=None):
    if (
        owner is None
        or (
            owner.decorator_list
            and (
                identity_decorators is None
                or not identity_decorators(index, path, owner)
            )
        )
        or owner.keywords
        or not index.validate(path)
    ):
        return False

    definitions = binding_occurrences(index.snapshots[path].body, name)
    return len(definitions) == 1 and definitions[0] is owner


def _c3_merge(sequences):
    result = []
    while any(sequences):
        sequences = [sequence for sequence in sequences if sequence]
        candidate = next(
            (
                sequence[0]
                for sequence in sequences
                if all(sequence[0] not in other[1:] for other in sequences)
            ),
            None,
        )
        if candidate is None:
            return None
        result.append(candidate)
        for sequence in sequences:
            if sequence and sequence[0] == candidate:
                sequence.pop(0)
        if len(result) >= 16 and any(sequences):
            return None
    return result


def _import_binding_is_exact(index, path, name, imported):
    if not index.validate(path):
        return False

    definitions = binding_occurrences(index.snapshots[path].body, name)
    if len(definitions) != 1:
        return False
    binding = definitions[0]
    if isinstance(binding, ast.ImportFrom):
        rows = [
            alias for alias in binding.names if (alias.asname or alias.name) == name
        ]
        return bool(
            len(rows) == 1
            and imported[1] == rows[0].name
            and imported[0] in index.snapshots
        )
    if isinstance(binding, ast.Import):
        rows = [
            alias
            for alias in binding.names
            if (alias.asname or alias.name.split(".")[0]) == name
        ]
        return bool(
            len(rows) == 1
            and imported[1] is None
            and len(imported[0:1]) == 1
            and imported[0] in index.snapshots
        )
    return False


def class_binding(owner, name, parents):
    """Resolve a unique direct class binding to its name or attribute expression; return None when absent and false when ambiguous."""
    bindings = binding_occurrences(owner.body, name)
    if not bindings:
        return None
    if len(bindings) != 1:
        return False
    target = bindings[0]
    statement = parents.get(id(target))
    if parents.get(id(statement)) is not owner:
        return False
    targets = getattr(statement, "targets", [getattr(statement, "target", None)])
    if (
        len(targets) != 1
        or targets[0] is not target
        or not isinstance(getattr(statement, "value", None), (ast.Name, ast.Attribute))
    ):
        return False
    return statement.value


def init_override(owner, parents):
    """Report whether a class defines exactly one direct __init__ method, distinguishing absence from an unsafe override."""
    bindings = binding_occurrences(owner.body, "__init__")
    if not bindings:
        return None
    return (
        len(bindings) == 1
        and isinstance(bindings[0], (ast.FunctionDef, ast.AsyncFunctionDef))
        and parents.get(id(bindings[0])) is owner
    )


def capture_holder_instances(
    tree, parents, aliases, owners, roots, path, filtered, field_aliases, resolve
):
    """Track holder instances and class aliases into provider roots; stop when a holder escapes or its selector use is ambiguous."""
    for node, target in _single_name_assignments(tree):
        if not _capture_holder_assignment(
            node,
            target,
            tree,
            parents,
            aliases,
            owners,
            roots,
            path,
            filtered,
            field_aliases,
            resolve,
        ):
            return False
    return True


def _capture_holder_assignment(
    node,
    target,
    tree,
    parents,
    aliases,
    owners,
    roots,
    path,
    filtered,
    field_aliases,
    resolve,
):
    name, parent, value = target.id, parents.get(id(node)), node.value
    if name != "client_class" and isinstance(value, (ast.Name, ast.Attribute)):
        holder = resolve(value, aliases)
        if holder in owners:
            if not _capture_class_alias(
                tree, parent, name, holder, aliases, field_aliases, resolve
            ):
                return False
            filtered.setdefault(path, set()).add(id(node))
        return True
    if isinstance(value, ast.Call):
        return _capture_holder_call(
            node, name, parent, tree, parents, aliases, owners, roots, resolve
        )
    return True


def _capture_holder_call(
    node, name, parent, tree, parents, aliases, owners, roots, resolve
):
    holder = resolve(node.value.func, aliases)
    if holder not in owners:
        return True
    if not isinstance(parent, ast.Module):
        return _local_holder_unused_selector(parent, parents, name)
    if len(binding_occurrences(tree.body, name)) != 1:
        return False
    aliases[name] = holder
    roots.add(holder + ".client_class")
    return True


def _single_name_assignments(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                yield node, targets[0]


def _local_holder_unused_selector(parent, parents, name):
    scope = parent
    while scope is not None and not isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    ):
        scope = parents.get(id(scope))
    return isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and not any(
        isinstance(item, ast.Attribute)
        and item.attr == "client_class"
        and isinstance(item.value, ast.Name)
        and item.value.id == name
        for item in ast.walk(scope)
    )


def _capture_class_alias(tree, parent, name, holder, aliases, fields, resolve):
    scope = parent if parent is tree or isinstance(parent, ast.ClassDef) else None
    if scope is None or len(binding_occurrences(scope.body, name)) != 1:
        return False
    if scope is tree:
        aliases[name] = holder
    else:
        class_path = resolve(ast.Name(scope.name, ast.Load()), aliases)
        if not class_path.startswith("captured_"):
            return False
        fields[class_path + "." + name] = holder
    return True


def instance_selector_edges(tree, aliases, owners, roots, path, filtered, resolve):
    """Record unique captured client_class assignments and extend the provider roots and owner set."""
    selected = _selected_instance_selector_edges(tree, aliases, roots, resolve)
    for node, owner in selected:
        if not _unique_selected_owner(owner, selected):
            return False
        owners.add(owner)
        roots.add(owner + ".client_class")
        filtered.setdefault(path, set()).add(id(node))
    return True


def _selected_instance_selector_edges(tree, aliases, roots, resolve):
    selected = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Attribute):
            continue
        target = targets[0]
        owner = resolve(target.value, aliases)
        if (
            target.attr == "client_class"
            and owner.startswith("captured_")
            and resolve(node.value, aliases) in roots
        ):
            selected.append((node, owner))
    return selected


def _unique_selected_owner(owner, selected):
    return sum(item == owner for _, item in selected) == 1


def field_alias_path(provider, aliases):
    """Rewrite a provider path through the longest matching captured field alias, preserving unmatched paths."""
    return next(
        (
            owner + provider[len(alias) :]
            for alias, owner in aliases.items()
            if provider == alias or provider.startswith(alias + ".")
        ),
        provider,
    )


def owner_path(node, aliases, fields):
    """Resolve a node's canonical provider name through imports and captured field aliases."""
    return field_alias_path(_resolved_ast_name(node, aliases), fields)


def class_index(index, aliases_by_path):
    """Index top-level classes by resolved name across validated snapshots, omitting names that cannot be resolved."""
    rows = {}
    for path, tree in index.snapshots.items():
        aliases = aliases_by_path[path]
        for owner in tree.body:
            if isinstance(owner, ast.ClassDef):
                rows[aliases.get(owner.name)] = (path, owner, aliases, tree)
    return {name: row for name, row in rows.items() if name}


def constructor_provider_provenance_epoch():
    """Return the functions and binding helpers used to invalidate constructor-provider provenance caches."""
    from .credential_role_identity_effects import summarize_identity_effect

    return (
        class_binding,
        init_override,
        capture_holder_instances,
        _capture_holder_assignment,
        _capture_holder_call,
        _capture_class_alias,
        _local_holder_unused_selector,
        _single_name_assignments,
        instance_selector_edges,
        _selected_instance_selector_edges,
        _unique_selected_owner,
        field_alias_path,
        owner_path,
        class_index,
        source_owner_consumer,
        _consumer_method,
        _safe_consumer_formal,
        _captured_method,
        _classmethod,
        _is_call_argument,
        _consumer_effect_safe,
        _is_safe_isinstance_value,
        binding_occurrences,
        summarize_identity_effect,
        bind_source_call,
        _resolved_ast_name,
    )


def source_owner_consumer(
    node,
    path,
    tree,
    parents,
    index,
    aliases,
    classes,
    owners,
    builtin_stable,
    aliases_by_path=None,
):
    """Return a consumer method name only when the captured owner call maps to a safe class method and ordinary type operand."""
    call = parents.get(id(node))
    if (
        _resolved_ast_name(node, aliases) not in owners
        or not _is_call_argument(node, call)
        or not isinstance(call.func, ast.Attribute)
    ):
        return None
    method_row = _consumer_method(call, aliases, classes, builtin_stable)
    if method_row is None:
        return None
    receiver, method_owner_path, method_path, owner, method = method_row
    try:
        bound = bind_source_call(call, method, receiver=receiver, apply_defaults=False)
    except (TypeError, ValueError):
        return None
    formals = [name for name, value in bound.items() if value is node]
    if len(formals) != 1 or not _safe_consumer_formal(
        formals[0],
        method,
        method_path,
        method_owner_path,
        index,
        classes,
        owners,
        builtin_stable,
        aliases_by_path,
    ):
        return None
    if aliases_by_path is None or not ordinary_type_operand(
        node, tree, parents, index, classes, aliases, owners, aliases_by_path
    ):
        return None
    return method_owner_path + "." + method.name


def _consumer_method(call, aliases, classes, builtin_stable):
    receiver = call.func.value
    row = _captured_method(
        _resolved_ast_name(receiver, aliases), call.func.attr, classes, set()
    )
    if row is None:
        return None
    method_owner_path, method_path, owner, method = row
    if not _classmethod(method, owner, classes, builtin_stable):
        return None
    return receiver, method_owner_path, method_path, owner, method


def _safe_consumer_formal(
    formal,
    method,
    method_path,
    owner_path,
    index,
    classes,
    owners,
    builtin_stable,
    aliases_by_path,
):
    return _consumer_effect_safe(
        method,
        method_path,
        index,
        formal,
        builtin_stable,
        (classes, classes[owner_path][2], owners, aliases_by_path),
    )


def _captured_method(path, name, classes, seen):
    if path in seen:
        return None
    row = classes.get(path)
    if row is None:
        return None
    file_path, owner, aliases, _ = row
    definitions = binding_occurrences(owner.body, name)
    if definitions:
        if (
            len(definitions) == 1
            and isinstance(definitions[0], ast.FunctionDef)
            and definitions[0] in owner.body
        ):
            return path, file_path, owner, definitions[0]
        return None
    if len(owner.bases) == 1:
        return _captured_method(
            _resolved_ast_name(owner.bases[0], aliases), name, classes, seen | {path}
        )
    if owner.bases:
        first_path = _resolved_ast_name(owner.bases[0], aliases)
        first = classes.get(first_path)
        if first is not None:
            base = binding_occurrences(first[1].body, name)
            if (
                len(base) == 1
                and isinstance(base[0], ast.FunctionDef)
                and base[0] in first[1].body
            ):
                return first_path, first[0], first[1], base[0]
    return None


def _classmethod(method, owner, classes, builtin_stable):
    row = next((entry for entry in classes.values() if entry[1] is owner), None)
    return bool(
        row
        and builtin_stable
        and len(method.decorator_list) == 1
        and isinstance(method.decorator_list[0], ast.Name)
        and method.decorator_list[0].id == "classmethod"
        and not binding_occurrences(row[3].body, "classmethod")
        and binding_occurrences(owner.body, method.name) == [method]
    )


def _is_call_argument(node, call):
    return bool(
        isinstance(call, ast.Call)
        and (
            any(value is node for value in call.args)
            or any(k.value is node for k in call.keywords)
        )
    )


def _consumer_effect_safe(method, path, index, parameter, builtin_stable, types=None):
    from .credential_role_identity_effects import summarize_identity_effect

    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
    if any(
        node is not method and isinstance(node, nested) for node in ast.walk(method)
    ):
        return False
    tree, parents = index.snapshots[path], index.parents[path]

    def ordinary_type(operand):
        if types is None:
            return False
        classes, aliases, owners, aliases_by_path = types
        if aliases_by_path is None:
            return False
        return ordinary_type_operand(
            operand, tree, parents, index, classes, aliases, owners, aliases_by_path
        )

    uses = [
        node
        for node in ast.walk(method)
        if isinstance(node, ast.Name)
        and node.id == parameter
        and isinstance(node.ctx, ast.Load)
    ]
    if not all(
        _is_safe_isinstance_value(node, tree, parents, builtin_stable, ordinary_type)
        for node in uses
    ):
        return False
    effects = summarize_identity_effect(method, path, index, {parameter: "owner"})
    allowed_unknowns = {
        "implicit special-method dispatch on tracked root",
        "return/yield contains unresolved tracked value",
    }
    return bool(
        not effects.class_writes
        and set(effects.escapes) <= {"owner"}
        and set(effects.unknowns) <= allowed_unknowns
    )


def _is_safe_isinstance_value(node, tree, parents, builtin_stable, ordinary_type=None):
    call = parents.get(id(node))
    if not (
        builtin_stable
        and isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "isinstance"
        and len(call.args) == 2
        and call.args[0] is node
        and not call.keywords
        and not binding_occurrences(tree.body, "isinstance")
        and ordinary_type is not None
        and ordinary_type(call.args[1])
    ):
        return False
    scope = parents.get(id(call))
    while scope is not None:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
            if any(arg.arg == "isinstance" for arg in params) or binding_occurrences(
                scope.body, "isinstance"
            ):
                return False
        elif isinstance(scope, ast.ClassDef) and binding_occurrences(
            scope.body, "isinstance"
        ):
            return False
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            isinstance(item, (ast.Global, ast.Nonlocal)) and "isinstance" in item.names
            for item in ast.walk(scope)
        ):
            return False
        scope = parents.get(id(scope))
    return True


def ordinary_type_operand(
    node, tree, parents, index, classes, aliases, owners, aliases_by_path
):
    """Confirm that a name or attribute denotes a stable ordinary class whose type metadata is not provider-controlled."""
    if not isinstance(node, (ast.Name, ast.Attribute)):
        return False
    root = node
    while isinstance(root, ast.Attribute):
        root = root.value
    if not isinstance(root, ast.Name) or not _lexical_binding_stable(root, parents):
        return False
    canonical = _resolved_ast_name(node, aliases)
    return _ordinary_class(canonical, classes, set()) and _type_metadata_stable(
        canonical, index, owners, aliases_by_path
    )


def _lexical_binding_stable(node, parents):
    scope = parents.get(id(node))
    while scope is not None:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
            args.extend(arg for arg in (scope.args.vararg, scope.args.kwarg) if arg)
            if any(arg.arg == node.id for arg in args):
                return False
            body = scope.body if isinstance(scope.body, list) else [scope.body]
            if binding_occurrences(body, node.id):
                return False
        scope = parents.get(id(scope))
    return True


def _ordinary_class(canonical, classes, seen):
    row = classes.get(canonical)
    if row is None or canonical in seen:
        return False
    _, owner, aliases, tree = row
    if owner.keywords or owner.decorator_list:
        return False
    for base in owner.bases:
        if isinstance(base, ast.Name) and base.id == "object":
            if binding_occurrences(tree.body, "object"):
                return False
        elif not _ordinary_class(
            _resolved_ast_name(base, aliases), classes, seen | {canonical}
        ):
            return False
    return True


def _type_metadata_stable(canonical, index, owners, aliases_by_path):
    audit = SimpleNamespace(_resolved_ast_name=_resolved_ast_name)
    for path, tree in index.snapshots.items():
        aliases = aliases_by_path.get(path)
        if aliases is None or not index.validate(path):
            return False
        parents = index.parents[path]
        nodes = [
            item
            for item in ast.walk(tree)
            if not _exact_type_argument(item, parents, tree)
        ]
        if canonical not in owners and any(
            isinstance(item, (ast.Name, ast.Attribute))
            and _resolved_ast_name(item, aliases) == canonical
            for item in nodes
        ):
            return False
        facts = finite_provider_mutation_index(nodes, aliases, audit, parents)
        if any(
            _metadata_overlap(provider, attr, canonical, owners)
            for provider, attr in facts
        ):
            return False
    return True


def _exact_type_argument(node, parents, tree):
    call = parents.get(id(node))
    return bool(
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "isinstance"
        and len(call.args) == 2
        and call.args[1] is node
        and not call.keywords
        and not binding_occurrences(tree.body, "isinstance")
        and _lexical_binding_stable(call.func, parents)
    )


def _metadata_overlap(provider, attribute, canonical, owners):
    if attribute == "*":
        return provider == canonical and canonical not in owners
    path = provider + "." + attribute
    return any(
        path == canonical + "." + name or path.startswith(canonical + "." + name + ".")
        for name in ("__bases__", "__class__", "__instancecheck__")
    )


def _class_ref(path, node, imports, classes, audit, index=None):
    name = audit._name(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
    if not name:
        return None
    parts = name.split(".")
    imported = imports.get(path, {}).get(parts[0])
    if imported:
        if index is not None and not _import_binding_is_exact(
            index, path, parts[0], imported
        ):
            return None
        target, symbol = imported
        if symbol:
            return (target, symbol) if len(parts) == 1 else None
        return (target, parts[1]) if len(parts) == 2 else None
    if len(parts) == 1 and (path, parts[0]) in classes:
        if index is None:
            return path, parts[0]

        if index.validate(path):
            owner = classes[(path, parts[0])]
            definitions = binding_occurrences(index.snapshots[path].body, parts[0])
            if len(definitions) == 1 and definitions[0] is owner:
                return path, parts[0]
    return None


def class_chain(index, path, name, imports, classes, audit):
    """Resolve and memoize a class inheritance chain only while the import, class, and audit views still match."""
    memo = getattr(index, "class_chain_memo", None)
    if memo is None:
        return _uncached_class_chain(index, path, name, imports, classes, audit)
    if not memo.matches(imports, classes, audit):
        return None
    return memo.resolve(
        path,
        name,
        lambda: _uncached_class_chain(index, path, name, imports, classes, audit),
    )


def _uncached_class_chain(index, path, name, imports, classes, audit):
    return resolve_class_chain(index, path, name, imports, classes, audit)


def _scope_assignments(function):
    rows = {}
    for statement in function.body:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            for target in targets:
                if isinstance(target, ast.Name):
                    rows.setdefault(target.id, []).append((statement, statement.value))
    return rows


def matches_fact(fact, path, node, index, imports, classes, audit, seen=()):
    """Match a credential fact to a name or attribute through bounded scope and import resolution; reject cycles and invalid snapshots."""
    if id(node) in seen or len(seen) > 8 or not index.validate(path):
        return False
    function, owner = _scope(node, index, path)
    if isinstance(node, ast.Name):
        return match_name(
            fact, path, node, function, index, imports, classes, audit, seen
        )
    if isinstance(node, ast.Attribute):
        return _match_attribute(fact, path, node, owner, index, imports, classes, audit)
    return False


def _scope(node, index, path):
    function = owner = None
    current = node
    while current is not None:
        current = index.parents[path].get(id(current))
        if (
            isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function is None
        ):
            function = current
        if isinstance(current, ast.ClassDef) and owner is None:
            owner = current
    return function, owner


def _match_attribute(fact, path, node, owner, index, imports, classes, audit):
    if isinstance(node.value, ast.Name) and node.value.id == "self":
        function, _ = _scope(node, index, path)
        chain = (
            class_chain(
                index, index.root / fact.path, fact.owner, imports, classes, audit
            )
            if owner
            else None
        )
        return bool(
            owner
            and instance_receiver(node, function, owner, index, path)
            and fact.owner != "<module>"
            and fact.source_role in {"class_literal", "instance_literal"}
            and node.attr == fact.member
            and chain
            and (path, owner.name) in {(p, name) for p, name, _ in chain}
        )
    function, _ = _scope(node, index, path)
    root = node.value

    if isinstance(root, ast.Attribute):
        while isinstance(root, ast.Attribute):
            root = root.value
    if isinstance(root, ast.Name) and function is not None:
        bindings = function_bindings(function, root.id, audit)
        if bindings is None or bindings:
            return False
    if fact.source_role not in {"class_literal", "module_literal"}:
        return False
    resolved = _class_ref(path, node.value, imports, classes, audit, index)
    ancestry = (
        class_chain(index, *resolved, imports, classes, audit) if resolved else ()
    )
    return bool(
        ancestry
        and node.attr == fact.member
        and (index.root / fact.path, fact.owner)
        in {(p, name) for p, name, _ in ancestry}
    )


def url_use(fact, record, evidence, publications):
    """Record URL user-info as an authentication use, matched publications as sanitized witnesses, and unmatched URLs as unknown links."""
    parsed = urlsplit(fact._literal)
    if parsed.username and parsed.password:
        record["slot"] = "http_url_userinfo"
        evidence["known_auth_uses"].append(record)
    elif fact._literal in publications:
        publication = dict(publications[fact._literal])
        publication.pop("value", None)
        record["publication"] = publication
        evidence["url_witnesses"].append(record)
    else:
        evidence["linked_unknown_uses"].append(
            {**record, "reason": "endpoint_publication_unmatched"}
        )


def _literal_target(node):
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    value = getattr(node, "value", None)
    if (
        len(targets) != 1
        or not isinstance(value, ast.Constant)
        or not isinstance(value.value, str)
    ):
        return None
    target = targets[0]
    if isinstance(target, ast.Name):
        return target.id
    if (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == "self"
    ):
        return target.attr
    return None


def auth_constructor_password(call, path, aliases):
    """Return the password expression only for the supported requests or httpx basic-auth constructor forms."""

    if _canonical(call, aliases[path]) not in {
        "requests.auth.HTTPBasicAuth",
        "httpx.BasicAuth",
    }:
        return None
    if len(call.args) == 2 and not call.keywords:
        return call.args[1]
    if not call.args and sorted(item.arg for item in call.keywords) == [
        "password",
        "username",
    ]:
        return next(item.value for item in call.keywords if item.arg == "password")
    return None


def candidate_facts(index, snapshots, sink_rows, publications):
    """Collect literal declaration facts whose member names or values occur in sink expressions or endpoint publications."""
    names = _sink_expression_names(sink_rows)
    facts = []
    for path, tree in snapshots.items():
        if not isinstance(tree, ast.Module):
            continue
        for node in ast.walk(tree):
            if (
                not isinstance(node, (ast.Assign, ast.AnnAssign))
                or _literal_target(node) is None
            ):
                continue
            fact = declaration_fact(index, path, node)
            if fact and (fact.member in names or fact._literal in publications):
                facts.append(fact)
    return facts


def _sink_expression_names(sink_rows):
    return {
        part
        for _, _, _, _, expr, *_ in sink_rows
        for node in ast.walk(expr)
        for part in (
            (node.id,)
            if isinstance(node, ast.Name)
            else (node.attr,)
            if isinstance(node, ast.Attribute)
            else ()
        )
    }


def constructor_provider_bindings_inert(chain, index, imports):
    """Reject source-bound constructor/selector mutation, escape, or unknowns."""
    if not chain or not index.bounded:
        return False
    selected = {_source_module(path) + "." + name for path, name, _ in chain}
    model = constructor_provider_model(
        selected, index, imports, _source_aliases, _has_opaque_owner_capture
    )
    if model is None:
        return False
    roots, aliases, filtered, shared, field_aliases, consumers = model
    return _captured_mutations_inert(
        index, roots, aliases, filtered, shared, field_aliases, consumers
    )


def _captured_mutations_inert(
    index, roots, aliases_by_path, filtered, shared, field_aliases, consumers
):
    audit = SimpleNamespace(_resolved_ast_name=_resolved_ast_name)
    for path, tree in index.snapshots.items():
        aliases = aliases_by_path[path]
        ignored = filtered.get(path, set())
        nodes = [node for node in ast.walk(tree) if id(node) not in ignored]
        mutations = finite_provider_mutation_index(
            nodes, aliases, audit, index.parents[path]
        )
        mutations = {
            (field_alias_path(provider, field_aliases), attribute)
            for provider, attribute in mutations
        }
        if any(
            _mutation_overlaps(provider, attribute, consumer)
            for provider, attribute in mutations
            for consumer in consumers
        ):
            return False
        owners = {root[:-13] for root in roots if root.endswith(".client_class")}
        if _owner_method_mutation(
            tree, aliases, owners, roots, audit, index.parents[path]
        ):
            return False
        if any(
            _mutation_overlaps(provider, attribute, root)
            for provider, attribute in mutations
            for root in roots
        ) or any(
            _shared_function_mutation(provider, attribute, item)
            for provider, attribute in mutations
            for item in shared
        ):
            return False
    return True


def _overlaps(provider, root):
    return provider == root or provider.startswith(root + ".")


def _mutation_overlaps(provider, attribute, root):
    return _overlaps(provider if attribute == "*" else provider + "." + attribute, root)


def _shared_function_mutation(provider, attribute, function):
    path = provider if attribute == "*" else provider + "." + attribute
    return path == function and attribute == "*" or path.startswith(function + ".")


def _source_aliases(path, tree, imports, index):
    module, aliases = _source_module(path), {}
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            defs = binding_occurrences(tree.body, node.name)
            if len(defs) == 1 and defs[0] is node:
                aliases[node.name] = f"{module}.{node.name}"
    for name, imported in imports.items():
        if _import_binding_is_exact(index, path, name, imported):
            target, symbol = imported
            aliases[name] = _source_module(target) + (f".{symbol}" if symbol else "")
    return aliases


def _source_module(path):
    return "captured_" + hashlib.sha256(str(path).encode()).hexdigest()


def _resolved_name(node, aliases):
    return _resolved_ast_name(node, aliases)


def _owner_method_mutation(tree, aliases, owners, roots, audit, parents):
    for owner in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        owner_class_path = _resolved_name(ast.Name(owner.name, ast.Load()), aliases)
        if owner_class_path not in owners:
            continue
        for method in (
            n
            for n in owner.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            params = [*method.args.posonlyargs, *method.args.args]
            if not params:
                continue
            scoped = dict(aliases, **{params[0].arg: owner_class_path})
            nodes = [
                node
                for node in ast.walk(method)
                if not (
                    isinstance(parents.get(id(node)), ast.Attribute)
                    and parents[id(node)].value is node
                )
            ]
            mutations = finite_provider_mutation_index(nodes, scoped, audit, parents)
            _owner_container_paths(nodes, scoped, audit, parents, mutations)
            if any(
                _mutation_overlaps(p, a, r) or (a == "*" and r.startswith(p + "."))
                for p, a in mutations
                for r in roots
            ):
                return True
    return False


def _owner_container_paths(nodes, aliases, audit, parents, mutations):
    bindings = finite_capture._provider_alias_bindings(nodes)
    containers = (
        ast.List,
        ast.Tuple,
        ast.Set,
        ast.Dict,
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
    )
    for node in nodes:
        if not isinstance(node, containers):
            continue
        for item in ast.walk(node):
            parent = parents.get(id(item))
            if isinstance(parent, ast.Attribute) and parent.value is item:
                continue
            if isinstance(item, (ast.Name, ast.Attribute)):
                finite_capture._record_provider_paths(
                    item, "*", aliases, audit, bindings, mutations
                )


def constructor_provider_helper_epoch():
    """Return semantic helper identities for batch-cache freshness checks."""
    from .mock_fixture_provenance import _django_import_rows
    from .finite_capture import _provider_alias_bindings
    from .import_context import import_source_bases, provider_registry_possible
    from .finite_capture import _provider_mutation_for_node
    from .review_audits import _module_security_aliases, _name, _resolved_ast_name
    from .review_audits import _security_aliases

    model_helpers = constructor_provider_model_helper_epoch()
    source_workspace_helpers = (
        _SourceBuiltAstWorkspace,
        *(
            helper
            for helper in vars(_SourceBuiltAstWorkspace).values()
            if callable(helper)
        ),
    )
    return (
        constructor_provider_bindings_inert,
        constructor_provider_model,
        constructor_provider_model_helper_epoch,
        _captured_mutations_inert,
        finite_provider_mutation_index,
        _import_binding_is_exact,
        resolve_class_chain_with_terminals,
        _terminal_contracts,
        _valid_terminal_contract,
        _class_mro,
        _class_base_reference,
        _external_class_terminal,
        _direct_terminal_import,
        _direct_terminal_import_statement,
        _terminal_alias_unmodified,
        _captured_module_shadows_terminal,
        _captured_terminal_provider_mutation,
        _terminal_source_context_valid,
        _terminal_provider_mutated,
        finite_capture._shell_import_aliases,
        _django_import_rows,
        _conditional_module_name,
        _terminal_imported_module_receiver,
        _terminal_namespace_import_prefix,
        django_user_identifier_contract,
        _django_user_projection_hooks_clear,
        _django_user_identifier_write,
        _django_ordinary_constructor_write,
        _django_unbound_constructors_absent,
        _terminal_provider_related,
        _terminal_mutation_overlaps,
        _terminal_registry_mutation,
        provider_registry_possible,
        _terminal_registry_node_targets,
        _terminal_registry_augmented_alias,
        _terminal_registry_target,
        _terminal_registry_target_paths,
        _terminal_registry_paths,
        _terminal_registry_call,
        _terminal_registry_call_items,
        _terminal_registry_call_operands,
        _terminal_registry_update_items,
        _terminal_registry_values_escape,
        _terminal_registry_escape,
        _terminal_registry_escape_use,
        _terminal_registry_alias_assignment,
        _terminal_registry_store_value_escape,
        _terminal_registry_key_related,
        _provider_alias_bindings,
        _provider_paths,
        import_source_bases,
        _resolved_ast_name,
        _module_security_aliases,
        _security_aliases,
        _name,
        _overlaps,
        _mutation_overlaps,
        _shared_function_mutation,
        _source_aliases,
        _source_module,
        _has_opaque_owner_capture,
        _owner_call_argument,
        _captured_builtins_mutate_isinstance,
        _owner_reflection_access,
        _contains_owner_escape,
        _safe_isinstance_type,
        _resolved_name,
        _owner_method_mutation,
        _owner_container_paths,
        *constructor_provider_provenance_epoch(),
        _provider_call_argument,
        finite_capture._record_provider_paths,
        finite_capture._record_provider_capture,
        finite_capture._provider_alias_bindings,
        finite_capture._provider_paths,
        finite_capture._provider_mutation_facts,
        _provider_mutation_for_node,
        finite_capture._reflective_provider_write,
        *source_workspace_helpers,
        *model_helpers,
    )


def _has_opaque_owner_capture(
    index, aliases_by_path, owners, filtered, field_aliases, consumers
):
    builtin_stable = not _captured_builtins_mutate_isinstance(index)
    classes = class_index(index, aliases_by_path)
    for path, tree in index.snapshots.items():
        aliases, parents = aliases_by_path[path], index.parents[path]
        fields = field_aliases

        ordinary_type = partial(
            ordinary_type_operand,
            tree=tree,
            parents=parents,
            index=index,
            classes=classes,
            aliases=aliases,
            owners=owners,
            aliases_by_path=aliases_by_path,
        )

        for node in ast.walk(tree):
            if id(node) in filtered.get(path, set()):
                continue
            if _owner_reflection_access(node, aliases, owners, fields):
                return True
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = node.value
                if (
                    isinstance(value, ast.Call)
                    and not value.args
                    and not value.keywords
                    and owner_path(value.func, aliases, fields) in owners
                ):
                    continue
                if _contains_owner_escape(
                    value,
                    tree,
                    parents,
                    aliases,
                    owners,
                    builtin_stable,
                    fields,
                    ordinary_type,
                ):
                    return True
            returned = _returned_value(node)
            if returned is not None and _contains_owner_escape(
                returned,
                tree,
                parents,
                aliases,
                owners,
                builtin_stable,
                fields,
                ordinary_type,
            ):
                return True
            if isinstance(node, (ast.Name, ast.Attribute)) and _owner_call_argument(
                node,
                path,
                tree,
                parents,
                index,
                aliases,
                classes,
                owners,
                builtin_stable,
                fields,
                consumers,
                ordinary_type,
                aliases_by_path,
            ):
                return True
    return False


def _returned_value(node):
    return (
        node.value if isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) else None
    )


def _captured_builtins_mutate_isinstance(index):
    return any(
        isinstance(node, ast.Name)
        and node.id == "__builtins__"
        or isinstance(node, ast.Constant)
        and node.value in {"builtins", "__builtins__"}
        or isinstance(node, ast.Import)
        and any(item.name == "builtins" for item in node.names)
        or isinstance(node, ast.ImportFrom)
        and node.module == "builtins"
        or isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"exec", "eval"}
        for tree in index.snapshots.values()
        for node in ast.walk(tree)
    )


def _owner_reflection_access(node, aliases, owners, fields):
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return owner_path(node.value, aliases, fields) in owners
    return bool(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == "client_class"
        and owner_path(node.args[0], aliases, fields) in owners
    )


def _owner_call_argument(
    node,
    path,
    tree,
    parents,
    index,
    aliases,
    classes,
    owners,
    builtin_stable,
    fields,
    consumers,
    ordinary_type,
    aliases_by_path,
):
    if (
        owner_path(node, aliases, fields) not in owners
        or not _provider_call_argument(node, parents)
        or _safe_isinstance_type(node, tree, parents, builtin_stable, ordinary_type)
    ):
        return False
    consumer = source_owner_consumer(
        node,
        path,
        tree,
        parents,
        index,
        aliases,
        classes,
        owners,
        builtin_stable,
        aliases_by_path,
    )
    if consumer is None:
        return True
    consumers.add(consumer)
    return False


def _contains_owner_escape(
    value, tree, parents, aliases, owners, builtin_stable, fields, ordinary_type
):
    return any(
        owner_path(item, aliases, fields) in owners
        and not _safe_isinstance_type(
            item, tree, parents, builtin_stable, ordinary_type
        )
        and getattr(parents.get(id(item)), "func", None) is not item
        for item in ast.walk(value)
        if isinstance(item, (ast.Name, ast.Attribute))
    )


def _safe_isinstance_type(node, tree, parents, builtin_stable, ordinary_type=None):
    call = parents.get(id(node))
    while call is not None and not isinstance(call, ast.Call):
        call = parents.get(id(call))
    if (
        not isinstance(call, ast.Call)
        or not isinstance(call.func, ast.Name)
        or call.func.id != "isinstance"
        or len(call.args) != 2
        or call.args[1] is not node
        or call.keywords
        or not builtin_stable
        or binding_occurrences(tree.body, "isinstance")
        or ordinary_type is None
        or not ordinary_type(call.args[1])
    ):
        return False
    scope = parents.get(id(call))
    while scope is not None:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
            args.extend(arg for arg in (scope.args.vararg, scope.args.kwarg) if arg)
            if any(arg.arg == "isinstance" for arg in args) or binding_occurrences(
                scope.body, "isinstance"
            ):
                return False
        elif isinstance(scope, ast.ClassDef) and binding_occurrences(
            scope.body, "isinstance"
        ):
            return False
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            isinstance(item, (ast.Global, ast.Nonlocal)) and "isinstance" in item.names
            for item in ast.walk(scope)
        ):
            return False
        scope = parents.get(id(scope))
    return True


def constructor_provider_model(selected, index, imports, source_aliases, capture_guard):
    """Construct the provider model only when every source snapshot and selector, inheritance, alias, and capture guard is complete."""

    roots, owners, shared = set(selected), set(), set()
    filtered, aliases_by_path, field_aliases, consumers = {}, {}, {}, set()
    for path, tree in index.snapshots.items():
        if not index.validate(path):
            return None
        aliases_by_path[path] = source_aliases(path, tree, imports.get(path, {}), index)
    if (
        not _class_selector_edges(
            index, aliases_by_path, roots, owners, filtered, _resolved_ast_name
        )
        or not _class_descendant_edges(
            index, aliases_by_path, selected, owners, roots, shared, _resolved_ast_name
        )
        or not _instance_aliases(
            index,
            aliases_by_path,
            owners,
            roots,
            filtered,
            field_aliases,
            _resolved_ast_name,
        )
        or capture_guard(
            index, aliases_by_path, owners, filtered, field_aliases, consumers
        )
    ):
        return None
    return roots, aliases_by_path, filtered, shared, field_aliases, consumers


def _class_selector_edges(index, aliases_by_path, roots, owners, filtered, resolve):
    for path, tree in index.snapshots.items():
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            owner = index.parents[path].get(id(node))
            if (
                len(targets) != 1
                or not isinstance(targets[0], ast.Name)
                or targets[0].id != "client_class"
                or not isinstance(node.value, (ast.Name, ast.Attribute))
                or not isinstance(owner, ast.ClassDef)
            ):
                continue
            owner = ast.Name(id=owner.name, ctx=ast.Load())
            owner_path = resolve(owner, aliases_by_path[path])
            if resolve(node.value, aliases_by_path[path]) not in roots:
                continue
            if not owner_path.startswith("captured_"):
                return False
            roots.add(owner_path + ".client_class")
            owners.add(owner_path)
            filtered.setdefault(path, set()).add(id(node))
    return True


def _class_descendant_edges(
    index, aliases_by_path, selected, owners, roots, shared, resolve
):
    init_classes = set(selected)
    for _ in range(16):
        changed = False
        for path, tree in index.snapshots.items():
            aliases, parents = aliases_by_path[path], index.parents[path]
            for child in (item for item in tree.body if isinstance(item, ast.ClassDef)):
                result = _descendant_edges_for_class(
                    child,
                    aliases,
                    parents,
                    owners,
                    roots,
                    init_classes,
                    shared,
                    resolve,
                )
                if result is None:
                    return False
                changed |= result
        if not changed:
            return True
    return False


def _descendant_edges_for_class(
    child, aliases, parents, owners, roots, init_classes, shared, resolve
):
    path = resolve(ast.Name(child.name, ast.Load()), aliases)
    bases = [resolve(base, aliases) for base in child.bases]
    selector_parent = any(base in owners for base in bases)
    init_parent = any(base in init_classes for base in bases)
    if not selector_parent and not init_parent:
        return False
    if len(bases) != 1 or not path.startswith("captured_"):
        return None
    changed = False
    if selector_parent and path not in owners:
        field = class_binding(child, "client_class", parents)
        value = (
            resolve(field, aliases) if field is not None and field is not False else ""
        )
        if field is False or (
            field is not None
            and value not in roots
            and not value.startswith("captured_")
        ):
            return None
        if field is None or value in roots:
            owners.add(path)
            roots.add(path + ".client_class")
            changed = True
    if init_parent:
        override = init_override(child, parents)
        if override is False:
            return None
        if override is None and path not in init_classes:
            init_classes.add(path)
            shared.add(path + ".__init__")
            changed = True
    return changed


def _instance_aliases(
    index, aliases_by_path, owners, roots, filtered, field_aliases, resolve
):
    for path, tree in index.snapshots.items():
        aliases = aliases_by_path[path]
        if not capture_holder_instances(
            tree,
            index.parents[path],
            aliases,
            owners,
            roots,
            path,
            filtered,
            field_aliases,
            resolve,
        ):
            return False
        if not instance_selector_edges(
            tree, aliases, owners, roots, path, filtered, resolve
        ):
            return False
    return True


def constructor_provider_model_helper_epoch():
    """Return the helper functions that determine constructor-provider model cache epochs."""

    return (
        constructor_provider_model,
        _class_selector_edges,
        _class_descendant_edges,
        _descendant_edges_for_class,
        _instance_aliases,
        binding_occurrences,
        _resolved_ast_name,
        *constructor_provider_provenance_epoch(),
    )


def constructor_bindings_inert(chain, index, imports):
    """Reject captured mutations/escapes of the selected constructor providers."""

    def derive():
        return _constructor_provider.constructor_provider_bindings_inert(
            chain, index, imports
        )

    memo = getattr(index, "class_chain_memo", None)
    if memo is None or index is not memo.index or imports is not memo.imports:
        return derive()
    key = (
        "constructor-provider-bindings",
        tuple((path, name, id(owner)) for path, name, owner in chain),
    )
    return memo.source_model(key, derive, helper_epoch=_constructor_provider_epoch)


def _constructor_provider_epoch():
    modules = (
        _finite_capture,
        *(
            import_module("." + name, __package__)
            for name in ("credential_role_constructor_provider",)
        ),
    )
    mutation_helpers = tuple(
        helper
        for module in modules
        for _, helper in sorted(vars(module).items())
        if callable(helper)
    )
    helpers = (
        constructor_bindings_inert,
        _constructor_provider_epoch,
        SourceSnapshotIndex._matches_snapshot,
        _ast_matches_source,
        *_constructor_provider.constructor_provider_helper_epoch(),
        *mutation_helpers,
    )
    return tuple(
        identity
        for helper in helpers
        for identity in (helper, getattr(helper, "__code__", None))
    )


def direct_factory_call(call, function, index, path):
    """Recognize a direct factory call only when it is the instance method's immediate return or assignment value."""
    owner = index.parents[path].get(id(function))
    if not instance_receiver(call, function, owner, index, path):
        return False
    statement = index.parents[path].get(id(call))
    return (
        statement in function.body
        and isinstance(statement, (ast.Return, ast.Assign, ast.AnnAssign))
        and statement.value is call
    )


def exact_parameter_field(ctor, assignment, param, index, path):
    """Accept a constructor field binding only when one parameter read feeds one instance-field write with no reflective mutation."""
    if assignment not in ctor.body or binding_occurrences(ctor.body, param):
        return False
    target = assignment.targets[0]
    owner = index.parents[path].get(id(ctor))
    if not instance_receiver(target, ctor, owner, index, path):
        return False
    return (
        _exact_parameter_read(ctor, assignment, param)
        and _unique_parameter_field_write(ctor, target)
        and not any(_reflective_mutation(n, target.attr) for n in ast.walk(ctor))
    )


def _exact_parameter_read(ctor, assignment, param):
    reads = [
        n
        for n in ast.walk(ctor)
        if isinstance(n, ast.Name) and n.id == param and isinstance(n.ctx, ast.Load)
    ]
    return len(reads) == 1 and reads[0] is assignment.value


def _unique_parameter_field_write(ctor, target):
    writes = [
        n
        for n in ast.walk(ctor)
        if isinstance(n, ast.Attribute)
        and n.attr == target.attr
        and isinstance(n.ctx, (ast.Store, ast.Del))
    ]
    return len(writes) == 1 and writes[0] is target


def _reflective_mutation(node, field):
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return isinstance(node.value, ast.Name) and node.value.id == "self"
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"setattr", "delattr", "exec", "locals", "vars"}
    ):
        return False
    if node.func.id in {"exec", "locals", "vars"}:
        return True
    return bool(
        node.args
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "self"
        and (
            len(node.args) < 2
            or not isinstance(node.args[1], ast.Constant)
            or node.args[1].value == field
        )
    )


def _function_alias(expression, function, source_name, use_line):
    if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
        return expression.value.id == "self" and expression.attr == source_name
    if not isinstance(expression, ast.Name):
        return False

    bindings = binding_occurrences(function.body, expression.id)
    if len(bindings) != 1 or not isinstance(bindings[0], ast.Name):
        return False
    rows = []
    for statement in function.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
        )
        if any(
            isinstance(target, ast.Name) and target.id == expression.id
            for target in targets
        ):
            rows.append(statement)
    return (
        len(rows) == 1
        and rows[0].lineno < use_line
        and isinstance(rows[0].value, ast.Attribute)
        and isinstance(rows[0].value.value, ast.Name)
        and rows[0].value.value.id == "self"
        and rows[0].value.attr == source_name
    )


def _hop(index, path, node, role):
    if not index.validate(path):
        return None
    relative = index.relative(path)
    if relative is None:
        return None
    raw = index.source_bytes[path]
    return {
        "path": relative,
        "line": node.lineno,
        "column": node.col_offset,
        "end_line": getattr(node, "end_lineno", node.lineno),
        "end_column": getattr(node, "end_col_offset", node.col_offset),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "role": role,
    }


def constructor_url_hops(
    fact, sink_path, call, expression, index, imports, classes, audit, integrity
):
    """Return verified transfer hops, or None when any source binding is ambiguous."""
    if not index.validate(sink_path):
        return None
    candidate = _constructor_candidate_context(fact, index, imports, classes, audit)
    if candidate is None:
        return None
    candidate_chain, client_path, client_expr, client_attr, client_ref, client_chain = (
        candidate
    )
    transfer = _find_constructor_transfer(
        fact, candidate_chain, client_chain, index, imports, classes, audit, integrity
    )
    if transfer is None:
        return None
    ctor_call, factory, ctor, assignment, param, factory_path, ctor_path = transfer
    sink = _verified_constructor_sink(
        call,
        expression,
        sink_path,
        ctor,
        assignment,
        client_ref,
        ctor_path,
        index,
        imports,
        classes,
        audit,
    )
    if sink is None:
        return None
    sink_function, field = sink
    return build_hops(
        fact,
        index,
        client_path,
        client_expr,
        client_attr,
        ctor_call,
        factory,
        ctor,
        assignment,
        call,
        param,
        factory_path,
        ctor_path,
        sink_path,
    )


def _constructor_candidate_context(fact, index, imports, classes, audit):
    candidate_path = index.root / fact.path
    candidate_chain = class_chain(
        index, candidate_path, fact.owner, imports, classes, audit
    )
    if not candidate_chain or fact.owner == "<module>":
        return None
    client_attr = class_attribute(candidate_chain, "client_class")
    if client_attr is None:
        return None
    client_path, client_expr = client_attr
    client_ref = resolve_class(client_path, client_expr, imports, classes)
    if client_ref is None:
        return None
    client_chain = class_chain(index, *client_ref, imports, classes, audit)
    if not client_chain or not constructor_bindings_inert(client_chain, index, imports):
        return None
    return (
        candidate_chain,
        client_path,
        client_expr,
        client_attr,
        client_ref,
        client_chain,
    )


def _verified_constructor_sink(
    call,
    expression,
    sink_path,
    ctor,
    assignment,
    client_ref,
    ctor_path,
    index,
    imports,
    classes,
    audit,
):
    sink_owner = scope_class(call, index, sink_path)
    if not _inherits_transfer(
        sink_path,
        sink_owner,
        client_ref,
        ctor_path,
        ctor,
        index,
        imports,
        classes,
        audit,
    ):
        return None
    sink_function = _enclosing_function(call, index, sink_path)
    field = _assignment_field(assignment)
    if not instance_receiver(call, sink_function, sink_owner, index, sink_path):
        return None
    if sink_function is None or not _function_alias(
        expression, sink_function, field, call.lineno
    ):
        return None
    return sink_function, field


def _inherits_transfer(
    path, owner, origin, ctor_path, ctor, index, imports, classes, audit
):
    if owner is None:
        return False
    chain = class_chain(index, path, owner.name, imports, classes, audit)
    selected = class_chain(index, *origin, imports, classes, audit)
    if not chain or not selected:
        return False
    descendant = origin in {(p, name) for p, name, _ in chain}
    ancestor = (path, owner.name) in {(p, name) for p, name, _ in selected}
    active_chain = chain if descendant else selected
    return bool(
        (descendant or ancestor)
        and effective_method(active_chain, "__init__") == (ctor_path, ctor)
    )


def _find_constructor_transfer(
    fact, chain, client_chain, index, imports, classes, audit, integrity
):
    factory_row = effective_method(chain, "get_client")
    ctor_row = effective_method(client_chain, "__init__")
    if factory_row is None or ctor_row is None:
        return None
    factory_path, factory = factory_row
    ctor_path, ctor = ctor_row
    candidates = []
    for call in (node for node in ast.walk(factory) if isinstance(node, ast.Call)):
        func = call.func
        if not isinstance(func, ast.Attribute) or func.attr != "client_class":
            continue
        if not isinstance(func.value, ast.Name) or func.value.id != "self":
            continue
        if not direct_factory_call(call, factory, index, factory_path):
            continue
        matching = [
            arg
            for arg in call.args
            if matches_fact(fact, factory_path, arg, index, imports, classes, audit)
        ]
        if len(matching) != 1:
            continue
        try:
            bound = integrity.bind_source_call(
                call, ctor, ast.Name("_bound_self", ast.Load()), apply_defaults=False
            )
        except (TypeError, ValueError):
            continue
        param = next(
            (name for name, value in bound.items() if value is matching[0]), None
        )
        if param is None:
            continue
        assignments = [
            node
            for node in ctor.body
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Attribute)
            and isinstance(node.targets[0].value, ast.Name)
            and node.targets[0].value.id == "self"
            and isinstance(node.value, ast.Name)
            and node.value.id == param
        ]
        assignments = [
            node
            for node in assignments
            if exact_parameter_field(ctor, node, param, index, ctor_path)
        ]
        if len(assignments) == 1:
            candidates.append(
                (call, factory, ctor, assignments[0], param, factory_path, ctor_path)
            )
    return candidates[0] if len(candidates) == 1 else None


def _assignment_field(node):
    target = node.targets[0]
    return target.attr if isinstance(target, ast.Attribute) else None


def _enclosing_function(node, index, path):
    current = node
    while current is not None:
        current = index.parents[path].get(id(current))
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
    return None


def build_hops(
    fact,
    index,
    client_path,
    client_expr,
    client_attr,
    ctor_call,
    factory,
    ctor,
    assignment,
    sink,
    param,
    factory_path,
    ctor_path,
    sink_path,
):
    """Build source-hashed provenance hops from the literal declaration through client selection and constructor binding to the HTTP sink."""
    fact_path = index.root / fact.path
    fact_node = next(
        (
            node
            for node in ast.walk(index.snapshots[fact_path])
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            and getattr(node, "lineno", 0) == fact.line
            and getattr(node, "value", None) is not None
            and isinstance(node.value, ast.Constant)
            and node.value.value == fact._literal
        ),
        None,
    )
    param_node = next((node for node in ctor.args.args if node.arg == param), None)
    value_argument = next(
        (
            arg
            for arg in ctor_call.args
            if isinstance(arg, ast.Attribute) and arg.attr == fact.member
        ),
        None,
    )
    nodes = [
        (fact_path, fact_node, "declared_literal"),
        (client_path, client_expr, "client_class_selection"),
        (factory_path, value_argument, "constructor_argument"),
        (ctor_path, param_node, "constructor_parameter"),
        (ctor_path, assignment.targets[0], "constructor_field_binding"),
        (sink_path, sink, "canonical_http_url_consumer"),
    ]
    hops = [_hop(index, path, node, role) for path, node, role in nodes]
    return hops if all(hops) else None


def security_snapshot_model(root, snapshots, sources, fingerprints, *, existing=None):
    """Own the producer maps; reject trees whose captured structure changed."""
    from .import_context import _uncached_structural_ast_fingerprint

    selected = {path: sources.get(path) for path in snapshots}
    check = audit._oracle_tree_fingerprint
    code = getattr(check, "__code__", None)
    if existing is not None and code is _STOCK_ORACLE_TREE_FP_CODE:
        check = _uncached_structural_ast_fingerprint
    if not _security_snapshot_inputs_valid(snapshots, selected, fingerprints, check):
        return None
    return _own_security_snapshot(root, snapshots, selected, fingerprints, existing)


_DEFAULT_SNAPSHOT_MODEL = security_snapshot_model
_STOCK_AST_PARSE = ast.parse
_STOCK_ORACLE_TREE_FP_CODE = audit._oracle_tree_fingerprint.__code__
_STOCK_MEASURE_PARSE = audit._measure_parse


def _captured_security_snapshot_model(
    audit, root, snapshots, sources, *, own, fresh_capture=False, verified_hashes=None
):
    """Fingerprint a just-captured generation once; own the model from those digests."""
    use_cache = (
        fresh_capture
        and ast.parse is _STOCK_AST_PARSE
        and getattr(audit._oracle_tree_fingerprint, "__code__", None)
        is _STOCK_ORACLE_TREE_FP_CODE
        and getattr(audit, "_measure_parse", None) is _STOCK_MEASURE_PARSE
    )
    if use_cache:
        fingerprints = {}
        for path, tree in snapshots.items():
            raw = sources.get(path)
            digest = getattr(tree, "_oracle_source_sha256", None)
            verified = isinstance(raw, bytes) or (
                verified_hashes is not None and digest == verified_hashes.get(path)
            )
            if verified and isinstance(digest, str):
                fingerprints[path] = captured_source_ast_fingerprint(
                    tree, raw if isinstance(raw, bytes) else True, digest, flush=False
                )
            else:
                fingerprints[path] = audit._oracle_tree_fingerprint(tree)
        flush_captured_ast_fingerprint_cache()
    else:
        fingerprints = {
            path: audit._oracle_tree_fingerprint(tree)
            for path, tree in snapshots.items()
        }
    selected = {path: sources.get(path) for path in snapshots}
    if not own or not all(isinstance(raw, bytes) for raw in selected.values()):
        return fingerprints, None
    if security_snapshot_model is not _DEFAULT_SNAPSHOT_MODEL:
        return fingerprints, security_snapshot_model(
            root, snapshots, sources, fingerprints
        )
    return fingerprints, _own_security_snapshot(root, snapshots, selected, fingerprints)


_SPAWN_LOCAL_KEYS = frozenset(
    {
        "_callback_source_trees",
        "_security_source_context",
        "_security_launch_configs",
        "_security_provider_mutation_cache",
        "_security_provider_batch_index",
        "_security_source_model",
    }
)


_SPAWN_WIRE_BYTES = 8 * 1024 * 1024


def _spawn_sources(retained, workers, parent=False):
    """Keep the wire limit per worker and bound total expanded bytes across workers."""
    size = sum(map(len, retained.values()))
    if size <= _SPAWN_WIRE_BYTES:
        return workers, dict(retained)
    slots = workers * _SPAWN_WIRE_BYTES // size
    if slots < (1 if parent else 2) or size > 32 * 1024 * 1024:
        return 0, None
    packed = {p: zlib.compress(raw, 1) for p, raw in retained.items()}
    if sum(map(len, packed.values())) > _SPAWN_WIRE_BYTES:
        return 0, None
    bindings = {p: (len(b), hashlib.sha256(b).digest()) for p, b in retained.items()}
    return slots, (bindings, packed)


def _restore_scan_sources(payload):
    if isinstance(payload, dict):
        return payload
    bindings, packed = payload
    if (
        bindings.keys() != packed.keys()
        or len(bindings) > 1024
        or sum(map(len, packed.values())) > _SPAWN_WIRE_BYTES
        or any(type(n) is not int or n < 0 for n, _ in bindings.values())
        or sum(n for n, _ in bindings.values()) > 32 * 1024 * 1024
    ):
        return None
    restored = {}
    for path, (size, digest) in bindings.items():
        stream = zlib.decompressobj()
        try:
            raw = stream.decompress(packed[path], size + 1)
        except zlib.error:
            return None
        if not stream.eof or stream.unused_data or len(raw) != size:
            return None
        if hashlib.sha256(raw).digest() != digest:
            return None
        restored[path] = raw
    return restored


def _rebind_worker_callbacks(context, snapshots, fingerprints):
    """Recreate callback context from the worker's verified model or fall back."""
    callbacks = {}
    for name, expected in context.pop("_spawn_callback_pins", {}).items():
        path = Path(name)
        if path not in snapshots or fingerprints.get(path) != expected:
            return False
        callbacks[name] = (snapshots[path], expected)
    if callbacks:
        context["_callback_source_trees"] = callbacks
    return True


def _spawn_scan_context(ctx, retained):
    """Send callback identities, never the parent process's ASTs."""
    kept = {k: v for k, v in ctx.items() if k not in _SPAWN_LOCAL_KEYS}
    callbacks = ctx.get("_callback_source_trees", {})
    if not isinstance(callbacks, dict):
        return None
    pins = {}
    for name, entry in callbacks.items():
        if not isinstance(name, str) or Path(name) not in retained:
            return None
        if not isinstance(entry, tuple) or len(entry) != 2:
            return None
        tree, fingerprint = entry
        if not isinstance(tree, ast.Module) or not isinstance(fingerprint, str):
            return None
        pins[name] = fingerprint
    if pins:
        kept["_spawn_callback_pins"] = pins
    return kept


def _spawn_scan_chunks(
    jobs,
    workers,
    workspace,
    retained,
    *settings,
    precomputed=None,
    parent=False,
    resident=None,
):
    """Snapshot the bounded source map once and LPT-balance chunks by byte size."""
    if len(retained) > 1024:
        return None
    share = parent and len(jobs) >= 4
    replicas, sources = (
        (1, resident) if resident else _spawn_sources(retained, workers, share)
    )
    if sources is None:
        return None
    # Only count the existing parent snapshot when _local_scan_batch uses it.
    use_parent = parent and replicas < workers and len(jobs) >= 2 * (replicas + 1)
    workers = replicas + int(use_parent)
    cleaned = []
    for path, calls, bindings, ctx, _tree in jobs:
        kept = _spawn_scan_context(ctx, retained)
        if kept is None:
            return None
        cleaned.append((path, calls, bindings, kept))
    bucket_count = max(1, min(workers, len(cleaned)))
    if len(cleaned) >= 64 and workers > 1:
        bucket_count = max(bucket_count, min(len(cleaned) // 12, workers * 4, 32))
    buckets, loads = [[] for _ in range(bucket_count)], [0] * bucket_count
    ranked = sorted(cleaned, key=lambda item: -len(retained.get(item[0]) or b""))
    for item in ranked:
        slot = min(range(bucket_count), key=loads.__getitem__)
        buckets[slot].append(item)
        loads[slot] += len(retained.get(item[0]) or b"") or 1
    head = (workspace, sources, *settings)
    tail = (precomputed,) if precomputed is not None else ()
    return [(*head, bucket, *tail) for bucket in buckets if bucket]


def _local_scan_batch(chunks, local):
    """Use the parent snapshot for one balanced bucket during worker startup."""
    if not local or local[1] is None or len(chunks) < 2:
        return []
    jobs, _, retained = local
    if len(jobs) < 2 * len(chunks):
        return []
    slot = max(range(len(chunks)), key=lambda i: len(chunks[i][6]))
    paths = {job[0] for job in chunks.pop(slot)[6]}
    selected = [job for job in jobs if job[0] in paths]
    return sorted(selected, key=lambda job: len(retained[job[0]]))


def _collect_scan_batches(pool, chunks, local, run_chunk, progress, settle):
    chunks = list(chunks)
    selected = _local_scan_batch(chunks, local)
    pending = {}
    parts = [None] * len(chunks)

    def drain(ready):
        from .runtime_audit_stateful import _drain_ready_futures

        return _drain_ready_futures(pending, ready, parts, progress, stop_on_error=True)

    try:
        for index, chunk in enumerate(chunks):
            pending[pool.submit(run_chunk, chunk)] = index
        if selected:
            rows = []
            for job in selected:
                row = local[1](*job)
                progress(job[0], row)
                rows.append((job[0], row))
                if drain([f for f in pending if f.done()]):
                    return parts
            # Parent rows already share the enclosing batch's freshness checks.
            parts.append((rows, None))
        drain(as_completed(pending))
    finally:
        settle(pending)
    return parts


def _own_security_snapshot(root, snapshots, selected, fingerprints, existing=None):
    inventory = {
        path: hashlib.sha256(raw).hexdigest() for path, raw in selected.items()
    }
    if existing is not None:
        return _reuse_security_snapshot(
            existing, root, snapshots, selected, inventory, fingerprints
        )
    model = SourceSnapshotIndex(root, dict(snapshots), selected, inventory)
    model.producer_fingerprints = dict(fingerprints)
    return model if model.bounded else None


def _security_snapshot_inputs_valid(snapshots, sources, fingerprints, fingerprint_tree):
    return all(isinstance(raw, bytes) for raw in sources.values()) and all(
        fingerprint_tree(tree) == fingerprints.get(path)
        for path, tree in snapshots.items()
    )


def _reuse_security_snapshot(
    existing, root, snapshots, sources, inventory, fingerprints
):
    if (
        type(existing) is SourceSnapshotIndex
        and existing.bounded
        and existing.root == root
        and existing.source_bytes == sources
        and existing.inventory == inventory
        and set(existing.snapshots) == set(snapshots)
        and all(existing.snapshots[path] is tree for path, tree in snapshots.items())
        and getattr(existing, "producer_fingerprints", None) == dict(fingerprints)
    ):
        return existing
    return None


def application_snapshot_index(root, modules, source_bytes, inventory, source_index):
    """Create a fresh capture or match the exact producer generation before reuse."""
    if source_index is None:
        return SourceSnapshotIndex(root, modules, source_bytes, inventory)
    fingerprints = getattr(source_index, "producer_fingerprints", None)
    if type(fingerprints) is not dict or fingerprints.keys() != modules.keys():
        return None
    source = security_snapshot_model(
        root, modules, source_bytes, fingerprints.copy(), existing=source_index
    )
    return source if source is not None and source.inventory == inventory else None


def verified_security_tree(
    audit, workspace, path, data, binding, tree, fingerprint, *, source_context=None
):
    """Validate transported producer trees; bind a fresh local model on cache fallbacks."""
    if (
        not isinstance(tree, ast.Module)
        or getattr(tree, "_oracle_source_sha256", None) != binding["sha256"]
        or fingerprint is None
        or audit._oracle_tree_fingerprint(tree) != fingerprint
    ):
        tree = audit._measure_parse(ast.parse, data, workspace, path)
    else:
        audit._measure_parse(lambda *args, **kwargs: tree, data, workspace, path)
        audit.contracts._clear_analysis_sidecars(tree)
    tree._oracle_source_sha256 = binding["sha256"]
    if (source_context or {}).get("_security_source_model") is None:
        if fingerprint is None:
            tree._security_source_model = SourceSnapshotIndex(
                workspace, {path: tree}, {path: data}, {path: binding["sha256"]}
            )
        else:
            # Transport validation above is independent of this local capture.
            _, tree._security_source_model = _captured_security_snapshot_model(
                audit, workspace, {path: tree}, {path: data}, own=True
            )
    return tree


def security_source_snapshots(
    audit, root, files, source_bytes, source_bindings, *, model_out=None
):
    """Validate one source-owned AST generation for cold scans and cached contexts."""
    snapshots = audit.contracts.bound_snapshots(
        root, files, source_bytes, source_bindings
    )
    file_paths = set(files)
    source_hashes = {
        root / binding["path"]: binding["sha256"] for binding in source_bindings
    }
    for path, tree in tuple(snapshots.items()):
        if path not in file_paths:
            snapshots.pop(path)
            continue
        if isinstance(tree, ast.Module) and getattr(
            tree, "_oracle_source_sha256", None
        ) == source_hashes.get(path):
            continue
        snapshots.pop(path)
        snapshots.update(
            audit.contracts._oracle_source_snapshots(
                root,
                [path],
                source_bytes,
                audit._security_source_bytes,
                audit._measure_parse,
                audit.RuntimeAuditError,
                audit.MAX_BYTES,
            )
        )
    native_parse = (
        getattr(audit.contracts, "bound_snapshots", None) is iq.bound_snapshots
        and getattr(audit.contracts, "_oracle_source_snapshots", None)
        is iq._oracle_source_snapshots
    )
    snapshot_fingerprints, model = _captured_security_snapshot_model(
        audit,
        root,
        snapshots,
        source_bytes,
        own=model_out is not None,
        fresh_capture=native_parse,
        verified_hashes=source_hashes,
    )
    if model_out is not None:
        model_out["source"] = model
    return snapshots, snapshot_fingerprints


def consume_cached_security_snapshots(
    audit, root, files, source_bytes, bindings, contexts, consumer, model_out
):
    """Reuse cached context data while deriving current scan-local source facts."""
    snapshots, fingerprints = security_source_snapshots(
        audit, root, files, source_bytes, bindings, model_out=model_out
    )
    try:
        consumer(snapshots, fingerprints, contexts, source_bytes)
    finally:
        snapshots.clear()


def model_field_identities(source_index):
    """Return source-bound declared model fields from a validated captured index."""

    if not isinstance(source_index, SourceSnapshotIndex) or not source_index.bounded:
        return {}
    captured = _db_python_captured_index(source_index)
    if captured is None:
        return {}
    inputs, trees, path_lookup = captured
    modules, paths, parsed = iq._db_python_parse_modules(inputs, trees)
    exports = iq._db_python_project_exports(inputs, modules=modules, paths=paths)
    contracted = _db_python_flask_contract_classes(source_index)
    return _db_python_model_field_rows(
        source_index, parsed, exports, path_lookup, contracted
    )


def _db_python_captured_index(source_index):
    inputs, trees, path_lookup = [], {}, {}
    for path, raw in source_index.source_bytes.items():
        if not source_index.validate(path):
            return None
        relative = source_index.relative(path)
        if relative is not None and not relative.lower().endswith(".py"):
            continue
        if relative is None:
            return None
        trees[relative] = source_index.snapshots[path]
        path_lookup[relative] = path
        inputs.append((relative, raw, source_index.inventory[path], "python"))
    return inputs, trees, path_lookup


def _db_python_model_field_rows(source_index, parsed, exports, path_lookup, contracted):
    from .mock_fixture_provenance import _app_source_symbol

    app_index = {
        "source": source_index,
        "modules": source_index.snapshots,
        "module_paths": source_index.module_paths() or {},
    }
    result = {}
    for path, tree in parsed.items():
        if tree is None:
            continue
        project = exports.get(path, {})
        symbols, shadowed = iq._db_python_symbols(tree)
        symbols.update(
            {k: v for k, v in project.get("symbols", {}).items() if k not in shadowed}
        )
        bases = iq._db_python_base_names(tree, symbols, shadowed) | {
            name for name in project.get("bases", ()) if name not in shadowed
        }
        model_bases = project.get("model_bases", {})
        model_bases = {
            name: value
            for name, value in model_bases.items()
            if value.get("class") == "flask_sqlalchemy.SQLAlchemy"
            or (value.get("source_path"), value.get("class")) in contracted
        }
        digest = source_index.inventory[path_lookup[path]]
        for node in tree.body:
            if not isinstance(node, ast.ClassDef) or not _db_python_has_model_base(
                node, bases, model_bases
            ):
                continue
            if not _db_python_exact_model_source(
                app_index, path_lookup[path], node, model_bases, _app_source_symbol
            ):
                continue
            table = iq._db_python_literal(node, "__tablename__")
            if table is None:
                continue
            identity = {
                "path": path,
                "sha256": digest,
                "line": node.lineno,
                "class": node.name,
            }
            fields = {}
            for child in node.body:
                target = (
                    child.targets[0]
                    if isinstance(child, ast.Assign) and len(child.targets) == 1
                    else getattr(child, "target", None)
                )
                if isinstance(target, ast.Name):
                    column = iq._db_python_column(
                        child.value, target.id, symbols, shadowed
                    )
                    if column:
                        fields[target.id] = {
                            "attribute": target.id,
                            "column": column["name"],
                            "type": column["type"],
                            "source": {
                                "path": path,
                                "sha256": digest,
                                "line": child.lineno,
                            },
                        }
            result[(path, node.name)] = {
                "table": table,
                "identity": identity,
                "api_contract_assumptions": _db_python_model_assumptions(
                    node, model_bases
                ),
                "fields": fields,
            }
    return result


def _db_python_flask_contract_classes(source_index):
    from .review_audits import (
        _module_security_aliases,
        _security_aliases,
        _resolved_ast_name,
    )

    classes = {
        (path, node.name): node
        for path, tree in source_index.snapshots.items()
        if source_index.validate(path)
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    audit = SimpleNamespace(
        _name=ast.unparse,
        _module_security_aliases=_module_security_aliases,
        _security_aliases=_security_aliases,
        _resolved_ast_name=_resolved_ast_name,
    )
    contract = {
        "flask_sqlalchemy.SQLAlchemy": "Unpinned Flask-SQLAlchemy default Model and SQLAlchemy(app) constructor assumption"
    }
    result = set()
    for (path, name), owner in classes.items():
        if not any(
            iq._db_python_resolve(
                base, iq._db_python_symbols(source_index.snapshots[path])[0], set()
            )
            == "flask_sqlalchemy.SQLAlchemy"
            for base in owner.bases
        ):
            continue
        resolved = resolve_class_chain_with_terminals(
            source_index, path, name, {}, classes, audit, contract
        )
        if resolved and any(
            item["canonical"] == "flask_sqlalchemy.SQLAlchemy"
            for item in resolved["terminal_assumptions"]
        ):
            result.add((source_index.relative(path), name))
    for path, tree in source_index.snapshots.items():
        if not source_index.validate(path):
            continue
        symbols, shadowed = iq._db_python_symbols(tree)
        for statement in tree.body:
            value = getattr(statement, "value", None)
            if (
                not isinstance(value, ast.Call)
                or iq._db_python_resolve(value.func, symbols, shadowed)
                != "flask_sqlalchemy.SQLAlchemy"
            ):
                continue
            if _external_class_terminal(
                source_index, path, value.func, {}, audit, contract
            ) == (None, "flask_sqlalchemy.SQLAlchemy"):
                result.add((source_index.relative(path), "flask_sqlalchemy.SQLAlchemy"))
    return result


def _db_python_exact_model_source(app_index, source_path, node, model_bases, resolver):
    for base in node.bases:
        if not (
            isinstance(base, ast.Attribute)
            and base.attr == "Model"
            and isinstance(base.value, ast.Name)
            and base.value.id in model_bases
        ):
            continue
        expected = model_bases[base.value.id]
        if resolver(app_index, source_path, base.value) != (
            app_index["source"].root / expected["source_path"],
            expected["binding"],
        ):
            return False
    return True


def bind_flask_model_exports(unique):
    """Add only source-bound default Flask-SQLAlchemy member exports."""

    for module, row in unique.items():
        row[3].update(
            _db_python_flask_model_bases(
                module, row, unique, iq._db_python_symbols, iq._db_python_resolve
            )
        )
    iq._db_python_local_reexports(unique)
    _db_python_flask_mutation_closure(unique, iq._db_python_import_module)
    iq._db_python_local_reexports(unique)


def _db_python_model(
    node,
    table_name,
    path,
    digest,
    symbols,
    shadowed,
    dialect,
    exp,
    tables,
    gaps,
    *,
    model_bases,
):
    """Project a source-owned ORM class, its model identity, and declared fields."""
    from .intent_quality import (
        _db_empty_table,
        _db_merge_python_column,
        _db_python_annotated,
        _db_python_column,
        _db_python_duplicate_table,
        _db_python_is_mapped_annotation,
    )

    if _db_python_duplicate_table(tables, table_name, path):
        gaps.append("duplicate_orm_table_declaration:" + table_name)
        return
    model_identity = {
        "path": path,
        "sha256": digest,
        "line": node.lineno,
        "class": node.name,
    }
    table = tables.setdefault(table_name, _db_empty_table(table_name))
    table.setdefault("models", []).append(
        {
            "class": node.name,
            "source": {
                "path": path,
                "sha256": digest,
                "line": node.lineno,
                "kind": "sqlalchemy_declarative",
            },
            "identity": model_identity,
            "api_contract_assumptions": _db_python_model_assumptions(node, model_bases),
        }
    )
    for child in node.body:
        if (
            isinstance(child, ast.Assign)
            and len(child.targets) == 1
            and isinstance(child.targets[0], ast.Name)
        ):
            if child.targets[0].id == "__table_args__":
                gaps.append("unsupported_orm_table_args:" + path)
                continue
            column = _db_python_column(
                child.value, child.targets[0].id, symbols, shadowed
            )
            if column:
                column["field_identity"] = {
                    "model": model_identity,
                    "attribute": child.targets[0].id,
                    "column": column["name"],
                }
                _db_merge_python_column(table, column, path, digest, child.lineno)
            elif isinstance(child.value, ast.Call) and child.targets[0].id not in {
                "__tablename__",
                "__table_args__",
            }:
                gaps.append("unsupported_orm_column:" + path)
        elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name):
            column = _db_python_annotated(
                child.annotation, child.value, child.target.id, symbols, shadowed
            )
            if column:
                column["field_identity"] = {
                    "model": model_identity,
                    "attribute": child.target.id,
                    "column": column["name"],
                }
                _db_merge_python_column(table, column, path, digest, child.lineno)
            elif child.value or _db_python_is_mapped_annotation(
                child.annotation, symbols, shadowed
            ):
                gaps.append("unsupported_orm_annotation:" + path)
    table["columns"].sort(key=lambda column: column["name"])
    table["primary_key"] = sorted(set(table["primary_key"]))
    table["unique"] = sorted(
        {
            json.dumps(item, separators=(",", ":")): item for item in table["unique"]
        }.values(),
        key=lambda item: json.dumps(item),
    )
    table["foreign_keys"].sort(key=lambda item: json.dumps(item, sort_keys=True))


def _db_python_unmutated_model_bases(tree, model_bases, shadowed):
    return {
        name: value
        for name, value in model_bases.items()
        if name not in shadowed and not _db_python_flask_mutated(tree, name)
    }


def credential_scope_api_contract(
    canonical, receiver, arguments, keywords, *, provider_stable
):
    """Delegate captured role contracts to the shared scope model."""
    from .credential_role_method_use_getter_audit import (
        credential_scope_api_contract as contract,
    )

    return contract(
        canonical, receiver, arguments, keywords, provider_stable=provider_stable
    )


def flask_model_identity_functions():
    """Return the exact source/provider helpers that affect Flask model identity."""
    return (
        flask_model_identity_functions,
        bind_flask_model_exports,
        database_project_exports,
        _db_python_imported_bindings,
        model_field_identities,
        _db_python_captured_index,
        _db_python_model_field_rows,
        _db_python_flask_contract_classes,
        _db_python_exact_model_source,
        _db_python_flask_model_bases,
        _db_python_flask_mutation_closure,
        _db_python_flask_model_class,
        _db_python_flask_mutated,
        _db_python_receiver_escape,
        _db_python_has_model_base,
        _db_python_model_assumptions,
        _db_python_unmutated_model_bases,
        SourceSnapshotIndex,
        resolve_class_chain_with_terminals,
        _class_mro,
        _external_class_terminal,
        _captured_terminal_provider_mutation,
    )
