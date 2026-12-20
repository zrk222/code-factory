"""Lower-layer helpers shared by the runtime audit integrity, xonsh and action-ref analyzers."""

from __future__ import annotations

import ast
from . import node_span as _source_span
from .late_binding_audit_base import _late_module as _late_module
from pathlib import PurePosixPath
from contextvars import ContextVar
import hashlib
import re
from typing import Any
from pathlib import Path
from .runtime_audit_common import RuntimeAuditError
from . import finite_capture_audit_base as _finite_capture
from .captured_security_audit_base import _native_span as _fixed_program_span
from . import node_span as _source_eval_span
import json
import keyword


def _exact_source_call(source_bytes, node):
    """Return the source call only when its complete AST and span match."""
    try:
        tree = ast.parse(source_bytes)
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return None
    matches = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and _source_span(item) == _source_span(node)
    ]
    if len(matches) != 1 or ast.dump(matches[0]) != ast.dump(node):
        return None
    return tree, matches[0]


def _declaration_bindings(nodes, names):
    from .security_effect_audit import _binding_name

    return {
        node
        for node in nodes
        if _binding_name(node) in names
        or isinstance(node, ast.alias)
        and (node.asname or node.name.split(".")[0]) in names
        or isinstance(node, (ast.Global, ast.Nonlocal))
        and names.intersection(node.names)
    }


_LOWER_LAYERS = {
    "audit_action_refs": "runtime_integrity_audit_base",
    "audit_log_flow": "review_integrity_audit_base",
    "captured_operand_audit": "captured_security_audit_base",
    "captured_security_audit": "captured_security_audit_base",
    "context_efficiency": "context_efficiency_audit_base",
    "context_protocol_audit": "context_efficiency_audit_base",
    "credential_endpoint_admission": "credential_endpoint_admission_audit_base",
    "credential_identity_audit": "credential_identity_audit_base",
    "credential_role_constructor_provider": "credential_role_constructor_provider_audit_base",
    "credential_role_identity_effects": "credential_role_identity_effects_audit_base",
    "credential_role_method_use_getter_audit": "credential_role_method_use_getter_audit_base",
    "credential_role_paths": "credential_role_paths_audit_base",
    "django_class_fixture_audit": "pytest_collection_audit_base",
    "finite_capture": "finite_capture_audit_base",
    "fixture_scope_value_audit": "pytest_collection_audit_base",
    "import_context": "import_context_audit_base",
    "intent_quality": "test_oracle_misuse_audit_base",
    "mock_fixture_provenance": "pytest_collection_audit_base",
    "pickle_model_audit": "pickle_model_audit_base",
    "primitive_observation_binding": "primitive_observation_binding_audit_base",
    "pytest_collection_audit": "pytest_collection_audit_base",
    "review_audits": "review_audits_base",
    "review_integrity": "review_integrity_audit_base",
    "runtime_audit_integrity": "runtime_integrity_audit_base",
    "security_configuration": "review_integrity_audit_base",
    "semantic_credential_sensor": "semantic_credential_sensor_audit_base",
    "source_provenance": "finite_capture_audit_base",
    "test_oracle_misuse": "test_oracle_misuse_audit_base",
    "xonsh_program_audit": "runtime_integrity_audit_base",
}


def _owned_names(module):
    """Name a module and the lower helper layer that holds its moved definitions."""
    name = module if isinstance(module, str) else module.__name__
    lower = _LOWER_LAYERS.get(name.rpartition(".")[2])
    return (name,) if lower is None else (name, f"factoryline.{lower}")


def assigned_sync_function_call(
    call: ast.Call, scope: ast.AST, module: ast.AST, async_only=False
) -> bool:
    """Resolve one stable direct helper; async mode reports discarded coroutines."""
    if isinstance(call.func, ast.Lambda):
        return not async_only
    if not isinstance(call.func, ast.Name):
        return False
    kind = ast.AsyncFunctionDef if async_only else ast.FunctionDef
    candidates, body = _oracle_call_candidates(call.func.id, scope, module, kind)
    return len(candidates) == 1 and _oracle_stable_call(
        candidates[0], call, scope, body, async_only
    )


def _oracle_call_candidates(name, scope, module, kind):
    from .review_audits_base import _scope_parameters

    local = [
        item for item in scope.body if isinstance(item, kind) and item.name == name
    ]
    body = scope.body if local else module.body
    if not local and (
        name in _scope_parameters(scope)
        or any(name in _oracle_bound_names(stmt) for stmt in scope.body)
    ):
        return [], body
    return local or [
        item for item in body if isinstance(item, kind) and item.name == name
    ], body


def _oracle_stable_call(candidate, call, scope, body, async_only):
    from .review_audits_base import _body_nodes

    if candidate.decorator_list:
        return False
    if candidate.lineno >= call.lineno and (body is scope.body or not async_only):
        return False
    if async_only and any(
        isinstance(child, ast.Yield)
        for stmt in candidate.body
        for child in _body_nodes(stmt)
    ):
        return False
    bindings = [name for stmt in body for name in _oracle_bound_names(stmt)]
    return [name for name in bindings if name in {call.func.id, "*"}] == [call.func.id]


def _oracle_bound_names(statement):
    from .review_integrity_audit_base import _oracle_bound_names as resolve

    return resolve(statement)


def _conditional_module_name(path):
    parts = PurePosixPath(path).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


_VERIFIER_BINDING_MEMO = ContextVar("factory_verifier_binding_memo", default=None)


def _verifier_binding_query(statements, name, per_pass_facts):
    memo = _VERIFIER_BINDING_MEMO.get()
    if memo is None or per_pass_facts is not None or type(name) is not str:
        return statements, None
    try:
        return memo.query(statements, name)
    except Exception:
        # The raw walker still owns ordinary errors on the uncached path.
        memo.changed = True
        return statements, None


def provider_expr_root(expr):
    """The Name at the bottom of an Attribute/Subscript chain, else None (as _provider_paths walks)."""
    while isinstance(expr, (ast.Attribute, ast.Subscript)):
        expr = expr.value
    return expr.id if isinstance(expr, ast.Name) else None


def provider_event_roots(node):
    """Root names through which _provider_mutation_for_node could record a fact for node.

    Facts come only from _provider_paths on the receiver or value below, and a
    bare name resolves only through the alias map or its recorded bindings.
    """
    if isinstance(node, ast.Call):
        exprs = node.args[:1]
        if isinstance(node.func, ast.Attribute):
            exprs = [*exprs, node.func.value]
    elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
        node.ctx, (ast.Store, ast.Del)
    ):
        exprs = [node.value]
    elif isinstance(node, (ast.Name, ast.Attribute)):
        exprs = [node]  # a provider passed as a call argument
    else:
        exprs = [getattr(node, "value", None)]
    return frozenset(root for root in map(provider_expr_root, exprs) if root)


def provider_reachable_names(aliases, binding_roots):
    """Alias keys plus every name whose recorded binding values reach one, transitively."""
    reachable, changed = set(aliases), True
    while changed:
        changed = False
        for name, roots in binding_roots.items():
            if name not in reachable and not roots.isdisjoint(reachable):
                reachable.add(name)
                changed = True
    return reachable


def _owning_module(nodes, parents):
    node = nodes[0] if nodes else None
    for _ in range(256):
        if node is None or isinstance(node, ast.Module):
            return node
        node = parents.get(id(node))
    return None


def _provider_event_index(nodes, parents):
    """Events, bindings and root names, kept on the owning module for this node tuple and parent map."""
    from .finite_capture_audit_base import _provider_alias_bindings, _provider_events

    module = _owning_module(nodes, parents)
    cached = getattr(module, "_security_provider_events", None)
    if not (
        cached and cached[1] is parents and (cached[0] is nodes or cached[0] == nodes)
    ):
        events, bindings = (
            _provider_events(nodes, parents),
            _provider_alias_bindings(nodes),
        )
        roots = tuple(map(provider_event_roots, events))
        values = {
            name: frozenset(filter(None, map(provider_expr_root, bound)))
            for name, bound in bindings.items()
        }
        cached = (nodes, parents, events, bindings, roots, values)
        if module is not None:
            module._security_provider_events = cached
    return cached[2:]


def provider_reachable_events(
    nodes, parents, aliases, audit, capture=False, argument=False
):
    """Provider events for nodes that can record a fact, and the alias bindings.

    Events, bindings and root names are kept on the owning module for this exact
    node tuple and parent map. With the plain alias resolver only events whose
    root names reach an alias key (directly or through bindings) are returned,
    plus every node whose capture or argument predicate would run, so predicates
    are evaluated on exactly the original nodes in the original order. The others
    cannot record a fact. Any other resolver gets every event.
    """
    from .review_audits_base import _resolved_ast_name

    events, bindings, roots, values = _provider_event_index(nodes, parents)
    if getattr(audit, "_resolved_ast_name", None) is not _resolved_ast_name:
        return events, bindings
    reachable = provider_reachable_names(aliases, values)
    gated = (ast.Assign, ast.AnnAssign, ast.NamedExpr) if capture else ()
    kept = tuple(
        e
        for e, r in zip(events, roots)
        if not r.isdisjoint(reachable)
        or isinstance(e, gated)
        or argument
        and _predicate_argument(e)
    )
    return kept, bindings


def _predicate_argument(node):
    """An event that reaches the argument-predicate branch: a name or loaded attribute."""
    return isinstance(node, ast.Name) or (
        isinstance(node, ast.Attribute)
        and not isinstance(node.ctx, (ast.Store, ast.Del))
    )


def _valid_owned_roots(query_facts, roots) -> bool:
    if not roots:
        return False
    valid_roots = getattr(query_facts, "valid_roots", None)
    if valid_roots is None:
        valid_roots = set()
        query_facts.valid_roots = valid_roots
    try:
        if roots in valid_roots:
            return True
    except TypeError:
        return False
    nodes = query_facts.nodes
    if any(nodes.get(id(node), (None,))[0] is not node for node in roots):
        return False
    if all(type(node).__eq__ is object.__eq__ for node in roots):
        valid_roots.add(roots)
    return True


def _pure_argument_predicate_token(argument_predicate):
    if argument_predicate is None:
        return None
    token = getattr(argument_predicate, "_pure_provider_predicate", None)
    if token is None:
        return None
    return (
        token,
        argument_predicate,
        getattr(argument_predicate, "__code__", None),
        id(getattr(argument_predicate, "__defaults__", None)),
    )


def _foreign_batch_file_facts(
    fc,
    module,
    data,
    source_hash,
    audit,
    alias_reader,
    argument_predicate,
    inventory_projector,
):
    try:
        nodes_f, foreign_aliases, parents_f, bindings_f = fc._foreign_provider_inputs(
            module, data, source_hash, alias_reader
        )
    except (SyntaxError, UnicodeError, AttributeError, TypeError, ValueError):
        return None
    nodes_f, bindings_f = fc._project_provider_inventory(
        nodes_f, foreign_aliases, parents_f, bindings_f, inventory_projector
    )
    if inventory_projector is None:
        nodes_f = fc._local_provider_events(
            nodes_f, parents_f, foreign_aliases, audit, None, argument_predicate
        )[0]
    file_facts = set()
    fc._provider_mutation_facts(
        nodes_f,
        foreign_aliases,
        audit,
        parents_f,
        bindings_f,
        file_facts,
        None,
        argument_predicate,
    )
    return frozenset(file_facts)


def _build_foreign_provider_batch_entry(
    fc, module, sources, audit, alias_reader, argument_predicate, inventory_projector
):
    from collections import defaultdict
    from . import import_context_audit_base as import_context

    by_hash, fact_counts, error_hashes = {}, defaultdict(int), set()
    wildcard_for_all, total = False, 0
    for source_path, source in sources.items():
        if not str(source_path).lower().endswith(".py"):
            continue
        data = fc._foreign_provider_source_bytes(source)
        if data is None:
            wildcard_for_all = True
            continue
        total += len(data)
        if total > 64 * 1024 * 1024:
            wildcard_for_all = True
            break
        source_hash = import_context._provider_source_digest(module, data)
        if source_hash in by_hash or source_hash in error_hashes:
            continue
        file_facts = _foreign_batch_file_facts(
            fc,
            module,
            data,
            source_hash,
            audit,
            alias_reader,
            argument_predicate,
            inventory_projector,
        )
        if file_facts is None:
            error_hashes.add(source_hash)
            continue
        by_hash[source_hash] = file_facts
        for fact in file_facts:
            fact_counts[fact] += 1
    return (
        by_hash,
        dict(fact_counts),
        frozenset(fact_counts.keys()),
        wildcard_for_all,
        frozenset(error_hashes),
    )


def _provider_batch_index(module, sources, capture_predicate):
    if capture_predicate is not None or len(sources) > 2048:
        return None
    context = getattr(module, "_security_oracle_context", None)
    return (
        context.get("_security_provider_batch_index")
        if isinstance(context, dict)
        else None
    )


def foreign_provider_batch_aggregate(
    fc,
    module,
    sources,
    current_hash,
    audit,
    aliases,
    alias_reader,
    capture_predicate,
    argument_predicate,
    inventory_projector,
    inventory_dependencies,
):
    """Share foreign facts while the source paths, bytes and resolver identity match."""
    batch_index = _provider_batch_index(module, sources, capture_predicate)
    if not isinstance(batch_index, dict):
        return None
    arg_token = _pure_argument_predicate_token(argument_predicate)
    if argument_predicate is not None and arg_token is None:
        return None
    cache, base_key = fc._foreign_provider_mutation_cache(
        module,
        "",
        audit,
        alias_reader,
        None,
        None,
        inventory_projector,
        inventory_dependencies,
    )
    if cache is None or base_key is None:
        return None
    agg_key = _provider_batch_key(sources, base_key, arg_token)
    val_snapshot = tuple(sources.items())
    cached = batch_index.get(agg_key)
    if cached is not None and cached[0] == val_snapshot:
        entry = cached[1]
    else:
        entry = _build_foreign_provider_batch_entry(
            fc,
            module,
            sources,
            audit,
            alias_reader,
            argument_predicate,
            inventory_projector,
        )
        if len(batch_index) < 512:
            batch_index[agg_key] = (val_snapshot, entry)

    return _other_provider_facts(entry, current_hash, aliases)


def _provider_batch_key(sources, base_key, arg_token):
    from . import review_audits_base as review_audits

    resolver = review_audits._resolved_ast_name if arg_token is not None else None
    return (
        id(sources),
        base_key,
        arg_token,
        resolver,
        getattr(resolver, "__code__", None),
    )


def _other_provider_facts(entry, current_hash, aliases):
    by_hash, fact_counts, all_facts, wildcard_for_all, error_hashes = entry
    my_facts = by_hash.get(current_hash)
    facts = (
        set(all_facts)
        if not my_facts
        else {
            fact for fact in all_facts if fact not in my_facts or fact_counts[fact] > 1
        }
    )
    if wildcard_for_all or any(h != current_hash for h in error_hashes):
        facts.update((path.partition(".")[0], "*") for path in aliases.values())
    return facts


def _closed_declaration_program(node, call_name):
    if (
        call_name != "exec"
        or not isinstance(node, ast.Call)
        or not isinstance(node.func, ast.Name)
        or node.func.id != "exec"
        or len(node.args) != 3
        or node.keywords
        or not isinstance(node.args[0], ast.Constant)
        or type(node.args[0].value) is not str
        or not isinstance(node.args[1], ast.Name)
        or not isinstance(node.args[2], ast.Constant)
        or node.args[2].value is not None
    ):
        return None

    match = re.fullmatch(r"type ([A-Za-z][A-Za-z0-9_]*) = int", node.args[0].value)
    if not match or keyword.iskeyword(match[1]) or match[1] in {"type", "int"}:
        return None
    return match[1]


def _closed_declaration_namespace(tree, call, alias):
    scope = next(
        (
            fn
            for fn in ast.walk(tree)
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(isinstance(s, ast.Expr) and s.value is call for s in fn.body)
        ),
        None,
    )
    if scope is None:
        return False
    name = call.args[1].id
    assignments = [
        s
        for s in scope.body
        if isinstance(s, (ast.Assign, ast.AnnAssign))
        and isinstance(s.value, ast.Dict)
        and not s.value.keys
        and (
            (
                isinstance(s, ast.Assign)
                and len(s.targets) == 1
                and isinstance(s.targets[0], ast.Name)
                and s.targets[0].id == name
            )
            or (
                isinstance(s, ast.AnnAssign)
                and isinstance(s.target, ast.Name)
                and s.target.id == name
            )
        )
    ]
    if len(assignments) != 1 or assignments[0].lineno >= call.lineno:
        return False
    target = (
        assignments[0].targets[0]
        if isinstance(assignments[0], ast.Assign)
        else assignments[0].target
    )
    if any(
        name in _oracle_bound_names(s) for s in scope.body if s is not assignments[0]
    ):
        return False
    parents = {
        child: parent
        for parent in ast.walk(scope)
        for child in ast.iter_child_nodes(parent)
    }
    for item in ast.walk(scope):
        if isinstance(item, ast.arg) and item.arg == name:
            return False
        if isinstance(item, (ast.Global, ast.Nonlocal)) and name in item.names:
            return False
        if (
            not isinstance(item, ast.Name)
            or item.id != name
            or item is target
            or item is call.args[1]
        ):
            continue
        parent = parents.get(item)
        if not (
            item.lineno > call.lineno
            and isinstance(parent, ast.Subscript)
            and parent.value is item
            and isinstance(parent.ctx, ast.Load)
            and isinstance(parent.slice, ast.Constant)
            and parent.slice.value == alias
        ):
            return False
    return True


def _closed_declaration_binding(tree, call):
    """Reject explicit source rebinding; this does not attest external runtime state."""
    from .security_effect_audit import _binding_name

    for item in ast.walk(tree):
        if item is call.func:
            continue
        if _binding_name(item) in {"exec", "int"}:
            return False
        if isinstance(item, (ast.Name, ast.arg)):
            name = item.id if isinstance(item, ast.Name) else item.arg
            if (
                name
                in {
                    "exec",
                    "eval",
                    "__builtins__",
                    "globals",
                    "locals",
                    "vars",
                    "setattr",
                    "delattr",
                }
                or name == "int"
                and (
                    isinstance(item, ast.arg)
                    or isinstance(item.ctx, (ast.Store, ast.Del))
                )
            ):
                return False
        if isinstance(
            item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ) and item.name in {"exec", "int"}:
            return False
        if isinstance(item, (ast.Import, ast.ImportFrom)) and any(
            (a.asname or a.name.split(".")[0]) in {"exec", "eval", "int"}
            or a.name == "*"
            for a in item.names
        ):
            return False
        if (
            isinstance(item, ast.ImportFrom)
            and item.module == "builtins"
            and any(
                a.name
                in {
                    "exec",
                    "eval",
                    "setattr",
                    "delattr",
                    "__dict__",
                    "__builtins__",
                    "globals",
                    "locals",
                    "vars",
                }
                for a in item.names
            )
        ):
            return False
        if isinstance(item, ast.Attribute) and (
            item.attr
            in {
                "exec",
                "eval",
                "__dict__",
                "__builtins__",
                "__setattr__",
                "__delattr__",
                "setattr",
                "delattr",
            }
            or item.attr == "int"
            and isinstance(item.ctx, (ast.Store, ast.Del))
        ):
            return False
    return True


def _closed_declaration_source_call(node, call_name, source_bytes, source_path):
    """Validate source binding for a fixed declaration input witness."""
    if (
        not isinstance(source_bytes, bytes)
        or not isinstance(source_path, str)
        or not source_path
    ):
        return None
    alias = _closed_declaration_program(node, call_name)
    if alias is None:
        return None
    parsed = _exact_source_call(source_bytes, node)
    if parsed is None:
        return None
    tree, call = parsed
    if not _closed_declaration_binding(tree, call):
        return None
    if not _closed_declaration_namespace(tree, call, alias):
        return None
    return call


def closed_declaration_input_witness(node, call_name, *, source_bytes, source_path):
    """Recognize fixed Python 3.12 alias input without compiling or executing it."""
    call = _closed_declaration_source_call(node, call_name, source_bytes, source_path)
    if call is None:
        return {}
    return {
        "schema": "factory.closed-declaration-input.v1",
        "disposition": "PROVEN_CLOSED_DECLARATION_INPUT",
        "source_path": source_path,
        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "call_span": _source_span(call),
        "literal_span": _source_span(call.args[0]),
        "program_sha256": hashlib.sha256(call.args[0].value.encode()).hexdigest(),
        "grammar_profile": "python3.12-type-alias-subset-v1",
        "hypothesis": "ARGUMENT_CODE_INJECTION",
        "input_effect": "CLOSED_INERT_DECLARATION",
        "runtime_assurance": "INCOMPLETE",
        "target_execution": "not_performed",
    }


def _source_eval_call(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "eval"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.JoinedStr)
    )


def _source_eval_tree(node, source_bytes):
    try:
        tree = ast.parse(source_bytes)
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return None
    nodes, parents, pending = [], {}, [tree]
    while pending:
        current = pending.pop()
        nodes.append(current)
        if len(nodes) > 20_000:
            return None
        children = list(ast.iter_child_nodes(current))
        parents.update((child, current) for child in children)
        pending.extend(children)
    matches = [
        item
        for item in nodes
        if isinstance(item, ast.Call)
        and _source_eval_span(item) == _source_eval_span(node)
    ]
    if len(matches) != 1 or ast.dump(matches[0]) != ast.dump(node):
        return None
    return nodes, parents, matches[0]


def _source_eval_comprehension(call, parents):
    comprehensions, current = [], parents.get(call)
    while current is not None:
        if isinstance(
            current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
        ):
            comprehensions.append(current)
        current = parents.get(current)
    if len(comprehensions) != 1 or not isinstance(comprehensions[0], ast.ListComp):
        return None
    result = comprehensions[0]
    if len(result.generators) != 1 or not isinstance(result.elt, ast.Tuple):
        return None
    generator = result.generators[0]
    return result if not generator.is_async and not generator.ifs else None


def _source_eval_calls(comprehension, nodes):
    calls = [
        item
        for item in nodes
        if isinstance(item, ast.Call)
        and isinstance(item.func, ast.Name)
        and item.func.id in {"eval", "exec"}
    ]
    direct = [item for item in comprehension.elt.elts if _source_eval_call(item)]
    if not direct or calls != [item for item in nodes if item in direct]:
        return []
    if comprehension.elt.elts[: len(direct)] != direct:
        return []
    for item in ast.walk(comprehension.elt):
        if isinstance(item, ast.Call) and item not in direct:
            return []
        if isinstance(
            item, (ast.If, ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Await, ast.Yield)
        ):
            return []
    return direct


def _source_eval_target_names(target):
    names = target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]
    if not names or any(
        not isinstance(item, ast.Name) or not isinstance(item.ctx, ast.Store)
        for item in names
    ):
        return []
    return names if len({item.id for item in names}) == len(names) else []


def _source_eval_rows(generator):
    names = _source_eval_target_names(generator.target)
    domain = generator.iter
    if (
        not names
        or not isinstance(domain, (ast.Tuple, ast.List))
        or not 1 <= len(domain.elts) <= 64
    ):
        return []
    destructures = isinstance(generator.target, (ast.Tuple, ast.List))
    result = []
    for row in domain.elts:
        if destructures != isinstance(row, (ast.Tuple, ast.List)):
            return []
        values = row.elts if destructures else [row]
        if len(values) != len(names) or not _source_eval_scalar_values(values):
            return []
        result.append({name.id: value.value for name, value in zip(names, values)})
    return result


def _source_eval_scalar_values(values):
    return all(
        isinstance(value, ast.Constant)
        and type(value.value) in {str, bytes, int, bool, type(None)}
        for value in values
    )


def _source_eval_render(template, values):
    pieces = []
    for part in template.values:
        if isinstance(part, ast.Constant) and type(part.value) is str:
            pieces.append(part.value)
        elif (
            isinstance(part, ast.FormattedValue)
            and part.conversion == 114
            and part.format_spec is None
            and isinstance(part.value, ast.Name)
            and part.value.id in values
        ):
            pieces.append(repr(values[part.value.id]))
        else:
            return None
    return "".join(pieces)


def _source_eval_program(program):
    if program is None:
        return None
    try:
        encoded = program.encode("utf-8")
        parsed = ast.parse(program, mode="eval")
    except (
        SyntaxError,
        ValueError,
        TypeError,
        MemoryError,
        RecursionError,
        UnicodeError,
    ):
        return None
    if (
        len(encoded) > 16 * 1024
        or not isinstance(parsed.body, ast.Lambda)
        or parsed.body.args.defaults
        or parsed.body.args.kw_defaults
    ):
        return None
    nodes = sum(1 for _ in ast.walk(parsed))
    return (len(encoded), nodes) if nodes <= 1024 else None


def _source_eval_programs(calls, rows):
    programs_by_call, total_bytes, total_nodes = {}, 0, 0
    for call in calls:
        programs = []
        for values in rows:
            program = _source_eval_render(call.args[0], values)
            size = _source_eval_program(program)
            if size is None:
                return {}
            total_bytes += size[0]
            total_nodes += size[1]
            if total_bytes > 16 * 1024 or total_nodes > 1024:
                return {}
            programs.append(program)
        programs_by_call[call] = programs
    return programs_by_call


def _source_eval_call_shape(call_name, node):
    return call_name == "eval" and _source_eval_call(node)


def _source_eval_source_bound(proven, source_bytes, source_path):
    return (
        proven is True
        and isinstance(source_bytes, bytes)
        and len(source_bytes) <= 1024 * 1024
        and isinstance(source_path, str)
        and bool(source_path)
    )


def _source_generated_eval_capture(node, call_name, source_bytes, source_path, proven):
    if not _source_eval_call_shape(call_name, node) or not _source_eval_source_bound(
        proven, source_bytes, source_path
    ):
        return None
    captured = _source_eval_tree(node, source_bytes)
    if captured is None:
        return None
    nodes, parents, call = captured
    comprehension = _source_eval_comprehension(call, parents)
    if comprehension is None:
        return None
    calls = _source_eval_calls(comprehension, nodes)
    rows = _source_eval_rows(comprehension.generators[0])
    programs = _source_eval_programs(calls, rows) if rows else {}
    if call not in programs:
        return None
    return call, comprehension, rows, programs


def source_generated_eval_input_witness(
    node, call_name, *, source_bytes, source_path, builtin_identity_proven=False
):
    """Bind finite source-generated lambda strings; never execute their bodies."""
    captured = _source_generated_eval_capture(
        node, call_name, source_bytes, source_path, builtin_identity_proven
    )
    if captured is None:
        return {}
    call, comprehension, rows, programs = captured

    return {
        "schema": "factory.finite-eval-input.v1",
        "disposition": "PROVEN_FINITE_LITERAL_EVAL_INPUT",
        "source_path": source_path,
        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "call_span": _source_eval_span(call),
        "domain_span": _source_eval_span(comprehension.generators[0].iter),
        "comprehension_span": _source_eval_span(comprehension),
        "program_sha256": hashlib.sha256(
            json.dumps(programs[call], separators=(",", ":")).encode()
        ).hexdigest(),
        "domain_size": len(rows),
        "hypothesis": "ARGUMENT_CODE_INJECTION",
        "scope_profile": "single-comprehension-source-template",
        "input_effect": "CLOSED_SOURCE_GENERATED_STRINGS",
        "runtime_assurance": "INCOMPLETE",
        "target_execution": "not_performed",
    }


def _runtime_callback_context(oracle_row, test_qualname, current_config_manifest):
    baseline, mutation = oracle_row.get("baseline"), oracle_row.get("mutation")
    if not isinstance(baseline, dict) or not isinstance(mutation, dict):
        return None, "v3 baseline and mutation records are required"
    lifecycle = (
        baseline.get("status") == "PASS"
        and baseline.get("phase") == "call"
        and baseline.get("setup_status") == "PASS"
        and baseline.get("teardown_status") == "PASS"
        and mutation.get("status") == "FAIL"
        and mutation.get("phase") == "call"
        and mutation.get("setup_status") == "PASS"
        and mutation.get("teardown_status") == "PASS"
        and mutation.get("failure_kind") == "assertion"
    )
    if not lifecycle:
        return None, "baseline or visible assertion mutation lifecycle is incomplete"
    baseline_catalog = baseline.get("collection_catalog")
    mutation_catalog = mutation.get("collection_catalog")
    if not isinstance(baseline_catalog, dict) or not isinstance(mutation_catalog, dict):
        return None, "complete v3 function collection catalogs are required"
    catalogs = (baseline_catalog, mutation_catalog)
    if any(
        item.get("status") != "PASS"
        or item.get("phase") != "collection"
        or item.get("complete") is not True
        or item.get("scope") != "test_function"
        or item.get("source_path") != oracle_row["path"]
        or item.get("source_sha256") != oracle_row["test_sha256"]
        for item in catalogs
    ):
        return None, "signed function collection catalog is incomplete"
    if current_config_manifest is None:
        return None, "current static configuration binding is unavailable"
    manifest = [
        {"path": path, "sha256": digest}
        for path, digest in sorted(current_config_manifest.items())
    ]
    identity = "manifest" if manifest else "pytest-default"
    if any(
        item["config_manifest"] != manifest or item["config_identity"] != identity
        for item in catalogs
    ):
        return None, "collection config does not match current scan config"
    if baseline_catalog["case_ids"] != mutation_catalog["case_ids"]:
        return None, "baseline and mutation collection scope differs"
    prefix = oracle_row["path"] + "::" + test_qualname.replace(".", "::")
    catalog_cases = baseline_catalog["case_ids"]
    if any(
        case != prefix and not case.startswith(prefix + "[") for case in catalog_cases
    ):
        return None, "collection catalog does not match the exact test qualname"
    if baseline["case_ids"] != mutation["case_ids"]:
        return None, "baseline and mutation selected cases differ"
    return (baseline, mutation, catalog_cases), None


def _nearest_native_function_scope(node: ast.AST, parents: dict) -> bool:
    current = node
    while current in parents:
        current = parents[current]
        if isinstance(
            current,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
        ):
            return isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
    return False


def _native_call_probe_lines(node: ast.AST) -> list[int]:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    walked = list(ast.walk(node))
    parents = {
        child: parent for parent in walked for child in ast.iter_child_nodes(parent)
    }
    statements: dict[int, list[ast.stmt]] = {}
    for child in walked:
        if isinstance(child, ast.stmt):
            statements.setdefault(child.lineno, []).append(child)
    lines = set()
    for child in walked:
        if not isinstance(child, ast.Expr):
            continue
        if not isinstance(child.value, ast.Call):
            continue
        if not _nearest_native_function_scope(child, parents):
            continue
        if statements.get(child.lineno) != [child]:
            continue
        if sum(isinstance(part, ast.Call) for part in ast.walk(child.value)) != 1:
            continue
        lines.add(child.lineno)
    return sorted(lines)[:32]


def native_test_probe(relative: str, node: ast.AST) -> dict[str, Any]:
    """Build advisory assertion and standalone-call probe guidance for one test."""
    lines = sorted(
        {child.lineno for child in ast.walk(node) if isinstance(child, ast.Assert)}
    )[:32]
    call_lines = _native_call_probe_lines(node)
    command = [
        "python",
        "-m",
        "factoryline.pytest_readiness",
        "--root",
        ".",
        "--nodeid",
        "<exact collected pytest node ID>",
        "--line",
        "<assertion line>",
        "--timeout",
        "30",
    ]
    call_command = [
        "python",
        "-m",
        "factoryline.pytest_readiness",
        "--kind",
        "call",
        "--root",
        ".",
        "--nodeid",
        "<exact collected pytest node ID>",
        "--line",
        "<call line>",
        "--timeout",
        "30",
    ]
    return {
        "available": bool(lines),
        "assertion_lines": lines,
        "nodeid_hint": relative + "::" + getattr(node, "name", ""),
        "exact_collection_id_required": True,
        "command": command,
        "execution": "Explicit local execution only; never started by a static scan",
        "interpretation": "Reachability and failure propagation only; review semantic strength separately; no automatic suppression",
        "call_available": bool(call_lines),
        "call_lines": call_lines,
        "call_command": call_command,
        "call_limits": [
            "Candidates are standalone call statements only; the runtime CLI validates the exact target again",
            "Injection is before the selected statement and reports reachability and failure escape only",
            "Production-function mutation sensitivity and semantic quality are not assessed",
            "No automatic detection change, finding clearance, or execution by static scan",
        ],
    }


def _finite_eval_profile(facts):
    return (
        type(facts.get("scope_profile")) is str
        and type(facts.get("input_effect")) is str
        and facts.get("schema") == "factory.finite-eval-input.v1"
        and facts.get("disposition") == "PROVEN_FINITE_LITERAL_EVAL_INPUT"
        and facts.get("hypothesis") == "ARGUMENT_CODE_INJECTION"
        and (facts.get("scope_profile"), facts.get("input_effect"))
        in {
            ("module-initializer-literal-table", "CLOSED_LITERAL_TYPE_EXPRESSIONS"),
            ("single-comprehension-source-template", "CLOSED_SOURCE_GENERATED_STRINGS"),
        }
        and facts.get("runtime_assurance") == "INCOMPLETE"
        and facts.get("target_execution") == "not_performed"
    )


def _finite_eval_domain_digest(facts):
    return (
        type(facts.get("domain_size")) is int
        and 1 <= facts["domain_size"] <= 64
        and isinstance(facts.get("program_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", facts["program_sha256"]) is not None
    )


def _finite_eval_spans(finding, facts, valid_source_span):
    if not valid_source_span(facts.get("call_span")):
        return False
    if facts["call_span"][:2] != [finding.get("line"), finding.get("column")]:
        return False
    if not valid_source_span(facts.get("domain_span")):
        return False
    if not valid_source_span(facts.get("comprehension_span")):
        return False
    return (
        tuple(facts["comprehension_span"][:2])
        <= tuple(facts["call_span"][:2])
        <= tuple(facts["call_span"][2:])
        <= tuple(facts["domain_span"][:2])
        <= tuple(facts["domain_span"][2:])
        <= tuple(facts["comprehension_span"][2:])
    )


def finite_eval_binding(finding, valid_source_span):
    """Validate finite-eval fields and source spans without implying execution proof."""
    facts = finding.get("facts", {})
    return (
        isinstance(facts, dict)
        and _finite_eval_profile(facts)
        and _finite_eval_domain_digest(facts)
        and _finite_eval_spans(finding, facts, valid_source_span)
    )


def _pickle_protocol_loop_range(loop, scope, module, aliases, audit):
    iterator = loop.iter
    if not (
        isinstance(iterator, ast.Call)
        and isinstance(iterator.func, ast.Name)
        and iterator.func.id == "range"
        and not iterator.keywords
        and len(iterator.args) in {1, 2}
    ):
        return None
    if (
        "range" in audit._scope_parameters(scope)
        or any("range" in audit._bound_names(item) for item in scope.body)
        or any(
            item is not scope and "range" in audit._bound_names(item)
            for item in module.body
        )
    ):
        return None
    lower_expr, upper = (
        (ast.Constant(value=0), iterator.args[0])
        if len(iterator.args) == 1
        else iterator.args
    )
    if not _pickle_protocol_integer(lower_expr):
        return None
    lower = ast.literal_eval(lower_expr)
    if isinstance(upper, ast.Constant) and type(upper.value) is int:
        maximum = upper.value - 1
        upper_shape = {"kind": "integer", "stop_exclusive": upper.value}
    elif (
        isinstance(upper, ast.BinOp)
        and isinstance(upper.op, ast.Add)
        and isinstance(upper.right, ast.Constant)
        and type(upper.right.value) is int
        and upper.right.value == 1
        and audit._resolved_ast_name(upper.left, aliases) == "pickle.HIGHEST_PROTOCOL"
    ):
        maximum = "pickle.HIGHEST_PROTOCOL"
        upper_shape = {
            "kind": "provider_constant",
            "stop_exclusive": "pickle.HIGHEST_PROTOCOL + 1",
        }
    else:
        return None
    if lower < 0 or (type(maximum) is int and lower > maximum):
        return None
    return {
        "name": loop.target.id,
        "minimum": lower,
        "maximum": maximum,
        "range": upper_shape,
        "same_iteration": True,
    }


def _simple_scope_assignment(statement, name):
    """Return a value only for one plain-name assignment in this scope."""
    if isinstance(statement, ast.Assign):
        if len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            return statement.value if statement.targets[0].id == name else None
    if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
        return statement.value if statement.target.id == name else None
    return None


def _conditional_v3_bound_method(use, expected, contract, trees):
    base = {
        "source_path",
        "class_name",
        "class_ast_sha256",
        "method_name",
        "span",
        "ast_sha256",
    }
    extra = (
        {"recipe", "cast_import_span", "cast_import_ast_sha256"}
        if expected == "__str__"
        else set()
    )
    if (
        not isinstance(use, dict)
        or set(use) != base | extra
        or use["method_name"] != expected
    ):
        return None
    if extra and use["recipe"] != "TYPING_CAST_IDENTITY_ARGS_INDEX_1":
        return None
    path = use["source_path"]
    if path not in trees or path not in contract["artifacts"]:
        return None
    rows = [
        row
        for row in contract["classes"]
        if (row["path"], row["name"], row["class_ast_sha256"])
        == (path, use["class_name"], use["class_ast_sha256"])
    ]
    classes = [
        node
        for node in trees[path].body
        if isinstance(node, ast.ClassDef)
        and node.name == use["class_name"]
        and _conditional_v3_ast_digest(node) == use["class_ast_sha256"]
    ]
    if len(rows) != 1 or len(classes) != 1:
        return None
    methods = [
        node
        for node in classes[0].body
        if isinstance(node, ast.FunctionDef)
        and node.name == expected
        and _fixed_program_span(node) == use["span"]
        and _conditional_v3_ast_digest(node) == use["ast_sha256"]
    ]
    return methods[0] if len(methods) == 1 else None


def _conditional_v3_ast_digest(node):
    return hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()


def _conditional_global_lookup_hazard(node, aliases, audit):
    name = audit._resolved_ast_name(node, aliases)
    if name.startswith(
        (
            "sys.modules",
            "sys.meta_path",
            "sys.path_hooks",
            "sys.path_importer_cache",
            "copyreg._extension_registry",
            "copyreg._inverted_registry",
            "copyreg._extension_cache",
            "pickle._extension_registry",
            "pickle._inverted_registry",
            "pickle._extension_cache",
            "copyreg.dispatch_table",
            "pickle.dispatch_table",
            "pickle.Pickler.dispatch_table",
        )
    ):
        return True
    if name in {
        "builtins.__import__",
        "__builtins__.__import__",
        "builtins.globals",
        "builtins.locals",
        "builtins.vars",
        "builtins.eval",
        "builtins.exec",
    }:
        return True
    if isinstance(node, ast.Name) and node.id in {
        "__builtins__",
        "__import__",
        "globals",
        "locals",
        "vars",
        "eval",
        "exec",
    }:
        return True
    if _conditional_reflection_alias_hazard(node, name):
        return True
    if _conditional_lookup_import_hazard(node):
        return True
    if isinstance(node, ast.Call):
        return _conditional_lookup_call_hazard(node, aliases, audit)
    if isinstance(node, ast.Attribute) and node.attr in {
        "persistent_id",
        "persistent_load",
        "find_class",
        "__module__",
        "__qualname__",
        "__bases__",
        "__mro__",
    }:
        return isinstance(node.ctx, (ast.Store, ast.Del))
    return False


def _conditional_lookup_call_hazard(node, aliases, audit):
    call = audit._resolved_ast_name(node.func, aliases)
    if _conditional_dynamic_namespace_call(node, call, aliases, audit):
        return True
    if call in {
        "sys.addaudithook",
        "importlib.reload",
        "builtins.reload",
        "copyreg.add_extension",
        "copyreg.remove_extension",
        "copyreg.clear_extension_cache",
    }:
        return True
    return call.startswith(
        (
            "copyreg._extension",
            "copyreg._inverted_registry",
            "pickle.Unpickler",
            "_pickle.Unpickler",
        )
    )


def _conditional_lookup_import_hazard(node):
    if not isinstance(node, ast.ImportFrom) or node.module not in {
        "sys",
        "importlib",
        "copyreg",
        "builtins",
    }:
        return False
    sensitive = {
        "addaudithook",
        "modules",
        "meta_path",
        "path_hooks",
        "reload",
        "add_extension",
        "remove_extension",
        "clear_extension_cache",
        "_extension_registry",
        "_inverted_registry",
        "_extension_cache",
        "dispatch_table",
        "globals",
        "locals",
        "vars",
        "eval",
        "exec",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
    }
    return any(item.name in sensitive for item in node.names)


def _conditional_reflection_alias_hazard(node, name):
    capabilities = {
        "getattr",
        "setattr",
        "delattr",
        "builtins.getattr",
        "builtins.setattr",
        "builtins.delattr",
    }
    if name not in capabilities or not isinstance(node, (ast.Name, ast.Attribute)):
        return False
    parent = getattr(node, "_security_parent", None)
    return not (isinstance(parent, ast.Call) and parent.func is node)


def _conditional_dynamic_namespace_call(node, call, aliases, audit):
    if call in {
        "globals",
        "locals",
        "vars",
        "eval",
        "exec",
        "builtins.globals",
        "builtins.locals",
        "builtins.vars",
        "builtins.eval",
        "builtins.exec",
    }:
        return True
    if (
        call
        not in {
            "getattr",
            "setattr",
            "delattr",
            "builtins.getattr",
            "builtins.setattr",
            "builtins.delattr",
        }
        or not node.args
    ):
        return False
    target = audit._resolved_ast_name(node.args[0], aliases)
    return target in {"sys", "copyreg", "pickle", "builtins", "__builtins__"}


def _conditional_file_aliases(path, tree, modules):
    module = modules[path]
    package = module if path.endswith("/__init__.py") else module.rpartition(".")[0]
    aliases = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for item in statement.names:
                aliases[item.asname or item.name.split(".")[0]] = (
                    item.name if item.asname else item.name.split(".")[0]
                )
        elif isinstance(statement, ast.ImportFrom):
            base = _conditional_relative_module(
                package, statement.level, statement.module
            )
            if base is None or any(item.name == "*" for item in statement.names):
                return None
            for item in statement.names:
                target = f"{base}.{item.name}" if base else item.name
                aliases[item.asname or item.name] = target
    return aliases


def _conditional_relative_module(package, level, module):
    if level == 0:
        return module
    parts = package.split(".") if package else []
    if level > len(parts) + 1:
        return None
    return ".".join(
        [*parts[: len(parts) - level + 1], *(module.split(".") if module else [])]
    )


def _conditional_provider_parents(tree):
    pending = [(tree, None, None)]
    while pending:
        node, parent, scope = pending.pop()
        if parent is not None:
            node._security_parent = parent
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            scope = node
            node._security_parent_scope = getattr(
                parent, "_security_parent_scope", tree
            )
        if isinstance(node, ast.Module):
            node._oracle_module = tree
        elif scope is not None:
            node._security_lexical_scope = scope
            node._oracle_scope = scope
            node._oracle_module = tree
        pending.extend((child, node, scope) for child in ast.iter_child_nodes(node))


def _conditional_provider_mutations(
    node_rows,
    aliases_by_path,
    selected_classes,
    audit,
    *,
    allowed_enum_leaf_nodes=frozenset(),
    typed_pickle_v3=False,
    active_escape_nodes_by_path=None,
    allowed_reconstruction_hooks=frozenset(),
):
    module_exports = _conditional_module_exports(selected_classes)
    for path, nodes in node_rows:
        aliases = aliases_by_path[path]
        if typed_pickle_v3:
            aliases = _conditional_v3_alias_closure(
                nodes, aliases, selected_classes, audit
            )
        active_escape_nodes = (active_escape_nodes_by_path or {}).get(path, set())
        parents = {
            id(child): node for node in nodes for child in ast.iter_child_nodes(node)
        }
        if typed_pickle_v3 and _conditional_enum_base_mutated(nodes, aliases, audit):
            return False
        fact_nodes = [
            node
            for node in nodes
            if id(node) not in allowed_enum_leaf_nodes
            and (
                not typed_pickle_v3
                or id(node) in active_escape_nodes
                or _conditional_v3_explicit_mutation_fact(
                    node, aliases, selected_classes, module_exports, audit
                )
            )
        ]

        def capture_predicate(statement):
            return (
                not typed_pickle_v3
                or id(statement) in active_escape_nodes
                or _conditional_v3_global_capture(statement, parents)
            )

        facts = _finite_capture.finite_provider_mutation_index(
            fact_nodes,
            aliases,
            audit,
            parents,
            capture_predicate=capture_predicate,
        )
        registry_roots = (
            "copyreg.dispatch_table",
            "pickle.dispatch_table",
            "pickle.Pickler.dispatch_table",
        )
        if any(
            owner in selected_classes
            or owner == "copyreg"
            or owner.startswith(registry_roots)
            for owner, _ in facts
        ):
            return False
        if any(
            not _conditional_provider_node_safe(
                node,
                path,
                aliases,
                selected_classes,
                module_exports,
                audit,
                allowed_enum_leaf_nodes=allowed_enum_leaf_nodes,
                active_escape_nodes=active_escape_nodes if typed_pickle_v3 else None,
                allowed_reconstruction_hooks=allowed_reconstruction_hooks,
            )
            for node in nodes
        ):
            return False
    return True


def _conditional_v3_alias_closure(nodes, aliases, selected_classes, audit):
    """Keep class, method and enum-member write aliases visible even in deferred bodies."""
    resolved = dict(aliases)
    for _ in range(8):
        previous = dict(resolved)
        for node in nodes:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            value = getattr(node, "value", None)
            if not isinstance(value, (ast.Name, ast.Attribute)):
                continue
            origin = audit._resolved_ast_name(value, resolved)
            if not any(
                origin == selected or origin.startswith(selected + ".")
                for selected in selected_classes
            ):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            resolved.update(
                {
                    target.id: origin
                    for target in targets
                    if isinstance(target, ast.Name)
                }
            )
        if resolved == previous:
            return resolved
    # A chain beyond the bound must not hide a write through its last alias.
    raise ValueError("provider alias closure exceeds eight steps")


def _conditional_v3_explicit_mutation_fact(
    node, aliases, selected_classes, module_exports, audit
):
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return True
    if not isinstance(node, ast.Call):
        return False
    callee = audit._resolved_ast_name(node.func, aliases)
    if callee in {
        "copyreg.pickle",
        "copyreg.add_extension",
        "copyreg.remove_extension",
        "copyreg.clear_extension_cache",
        "pickle.Pickler.dispatch_table.update",
        "copyreg.dispatch_table.update",
        "sys.addaudithook",
        "importlib.reload",
        "builtins.reload",
    }:
        return True
    if _conditional_module_export_write(node, aliases, module_exports, audit):
        return True
    if _conditional_module_dict_update(node, aliases, module_exports, audit):
        return True
    if callee in {"setattr", "delattr", "builtins.setattr", "builtins.delattr"}:
        return bool(
            node.args
            and _conditional_selected_reference(
                node.args[0], aliases, audit, selected_classes, module_exports
            )
        )
    return False


def _conditional_v3_global_capture(statement, parents):
    if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        return False
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    names = {
        node.id
        for target in targets
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    if not names:
        return False
    current = statement
    while current is not None and not isinstance(
        current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
    ):
        current = parents.get(id(current))
    if current is None:
        return False
    return any(
        isinstance(node, (ast.Global, ast.Nonlocal))
        and bool(names.intersection(node.names))
        for node in ast.walk(current)
    )


def _conditional_provider_node_safe(
    node,
    path,
    aliases,
    selected_classes,
    module_exports,
    audit,
    *,
    allowed_enum_leaf_nodes=frozenset(),
    active_escape_nodes=None,
    allowed_reconstruction_hooks=frozenset(),
):
    hooks = {
        "__reduce__",
        "__reduce_ex__",
        "__getstate__",
        "__setstate__",
        "__getattribute__",
        "__setattr__",
        "__init_subclass__",
    }
    if (
        isinstance(node, ast.ClassDef)
        and f"{_conditional_module_name(path)}.{node.name}" in selected_classes
    ):
        if any(
            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name in hooks
            and id(item) not in allowed_reconstruction_hooks
            for item in node.body
        ):
            return False
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
        targets = (
            node.targets
            if isinstance(node, (ast.Assign, ast.Delete))
            else [node.target]
        )
        if any(
            _conditional_selected_reference(
                target, aliases, audit, selected_classes, module_exports
            )
            for target in targets
        ):
            return False
        value = getattr(node, "value", None)
        if (
            (active_escape_nodes is None or id(node) in active_escape_nodes)
            and value is not None
            and _conditional_selected_reference(
                value, aliases, audit, selected_classes, module_exports
            )
        ):
            return False
        if any(
            _conditional_registry_path(target, audit, aliases) for target in targets
        ):
            return False
    if (
        isinstance(node, ast.Call)
        and (
            active_escape_nodes is None
            or id(node) in active_escape_nodes
            or _conditional_v3_explicit_mutation_fact(
                node, aliases, selected_classes, module_exports, audit
            )
        )
        and not _conditional_provider_call_safe(
            node,
            aliases,
            selected_classes,
            module_exports,
            audit,
            allowed_enum_leaf_nodes=allowed_enum_leaf_nodes,
        )
    ):
        return False
    return not (
        (active_escape_nodes is None or id(node) in active_escape_nodes)
        and isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom))
        and _conditional_selected_reference(
            node.value, aliases, audit, selected_classes, module_exports
        )
    )


def _conditional_provider_call_safe(
    node,
    aliases,
    selected_classes,
    module_exports,
    audit,
    *,
    allowed_enum_leaf_nodes=frozenset(),
):
    callee = audit._resolved_ast_name(node.func, aliases)
    registry = {
        "copyreg.pickle",
        "copyreg.add_extension",
        "pickle.Pickler.dispatch_table.update",
        "copyreg.dispatch_table.update",
    }
    if callee in registry or callee in {"__import__", "importlib.import_module"}:
        return False
    if _conditional_module_export_write(
        node, aliases, module_exports, audit
    ) or _conditional_module_dict_update(node, aliases, module_exports, audit):
        return False
    for argument in [*node.args, *(item.value for item in node.keywords)]:
        if id(argument) in allowed_enum_leaf_nodes:
            continue
        if _conditional_selected_reference(
            argument, aliases, audit, selected_classes, module_exports
        ):
            return False
    return True


def _conditional_enum_base_mutated(
    nodes, aliases, audit, *, additional_roots=frozenset()
):
    """Canonical base writes and their aliases remain global counterevidence."""
    roots = {
        "enum.Enum",
        "enum.IntEnum",
        "enum.EnumType",
        "enum.EnumMeta",
        "Exception",
        "BaseException",
        "builtins.Exception",
        "builtins.BaseException",
    }
    roots.update(additional_roots)
    aliases = _conditional_v3_alias_closure(nodes, aliases, roots, audit)
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
            targets = (
                node.targets
                if isinstance(node, (ast.Assign, ast.Delete))
                else [node.target]
            )
            value = getattr(node, "value", None)
            # Creating a fresh name for a canonical descriptor does not write
            # through it. Keep subsequent writes via that alias visible.
            if (
                isinstance(node, (ast.Assign, ast.AnnAssign))
                and isinstance(value, (ast.Name, ast.Attribute))
                and _conditional_enum_root_path(value, aliases, roots, audit)
            ):
                targets = [
                    target
                    for target in targets
                    if not isinstance(target, ast.Name) or target.id in roots
                ]
            if any(
                _conditional_enum_root_path(target, aliases, roots, audit)
                for target in targets
            ):
                return True
        if _conditional_enum_base_call_mutated(node, aliases, roots, audit):
            return True
    return False


def _conditional_enum_root_path(node, aliases, roots, audit):
    name = audit._resolved_ast_name(node, aliases)
    return any(name == root or name.startswith(root + ".") for root in roots)


def _conditional_enum_base_call_mutated(node, aliases, roots, audit):
    if not isinstance(node, ast.Call):
        return False
    callee = audit._resolved_ast_name(node.func, aliases)
    if (
        callee in {"setattr", "delattr", "builtins.setattr", "builtins.delattr"}
        and node.args
    ):
        return _conditional_enum_root_path(node.args[0], aliases, roots, audit)
    return isinstance(node.func, ast.Attribute) and _conditional_enum_root_path(
        node.func.value, aliases, roots, audit
    )


def _conditional_module_exports(selected_classes):
    exports = {}
    for path in selected_classes:
        module, _, name = path.rpartition(".")
        exports.setdefault(module, set()).add(name)
    return exports


def _conditional_module_export_write(call, aliases, module_exports, audit):
    name = audit._resolved_ast_name(call.func, aliases)
    if (
        name not in {"setattr", "delattr", "builtins.setattr", "builtins.delattr"}
        or not call.args
    ):
        return False
    module = audit._resolved_ast_name(call.args[0], aliases)
    if module not in module_exports:
        return False
    if (
        len(call.args) < 2
        or not isinstance(call.args[1], ast.Constant)
        or type(call.args[1].value) is not str
    ):
        return True
    return call.args[1].value in module_exports[module]


def _conditional_selected_reference(
    node, aliases, audit, selected_classes, module_exports
):
    if _conditional_selected_path(node, aliases, audit, selected_classes) or (
        isinstance(node, ast.Name)
        and audit._resolved_ast_name(node, aliases) in module_exports
    ):
        return True
    if isinstance(node, ast.Subscript):
        if _conditional_module_dict(node.value, aliases, audit, module_exports):
            key = node.slice
            if not isinstance(key, ast.Constant) or type(key.value) is not str:
                return True
            module = _conditional_module_dict_path(node.value, aliases, audit)
            return key.value in module_exports.get(module, set())
    if (
        isinstance(node, ast.Call)
        and audit._resolved_ast_name(node.func, aliases) == "getattr"
        and len(node.args) >= 2
    ):
        module = audit._resolved_ast_name(node.args[0], aliases)
        if module in module_exports:
            key = node.args[1]
            return (
                not isinstance(key, ast.Constant)
                or type(key.value) is not str
                or key.value in module_exports[module]
            )
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "__dict__"
        and audit._resolved_ast_name(node.value, aliases) in module_exports
    )


def _conditional_module_dict(node, aliases, audit, module_exports):
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return audit._resolved_ast_name(node.value, aliases) in module_exports
    return (
        isinstance(node, ast.Call)
        and audit._resolved_ast_name(node.func, aliases) == "vars"
        and bool(node.args)
        and audit._resolved_ast_name(node.args[0], aliases) in module_exports
    )


def _conditional_module_dict_path(node, aliases, audit):
    if isinstance(node, ast.Attribute):
        return audit._resolved_ast_name(node.value, aliases)
    if isinstance(node, ast.Call) and node.args:
        return audit._resolved_ast_name(node.args[0], aliases)
    return ""


def _conditional_module_dict_update(call, aliases, module_exports, audit):
    function = call.func
    if not isinstance(function, ast.Attribute) or function.attr != "update":
        return False
    if not _conditional_module_dict(function.value, aliases, audit, module_exports):
        return False
    if not call.args or not isinstance(call.args[0], ast.Dict):
        return True
    module = _conditional_module_dict_path(function.value, aliases, audit)
    exports = module_exports[module]
    keys = call.args[0].keys
    return any(
        key is None
        or not isinstance(key, ast.Constant)
        or type(key.value) is not str
        or key.value in exports
        for key in keys
    )


def _conditional_registry_path(node, audit, aliases):
    if isinstance(node, ast.Subscript):
        return _conditional_registry_path(node.value, audit, aliases)
    name = audit._resolved_ast_name(node, aliases)
    return name.startswith(
        (
            "copyreg.dispatch_table",
            "pickle.dispatch_table",
            "pickle.Pickler.dispatch_table",
        )
    )


def _conditional_selected_path(node, aliases, audit, selected_classes):
    return (
        isinstance(node, (ast.Name, ast.Attribute))
        and audit._resolved_ast_name(node, aliases) in selected_classes
    )


def _pickle_protocol_integer(value):
    if sum(1 for _ in ast.walk(value)) > 3:
        return False
    try:
        return type(ast.literal_eval(value)) is int
    except (ValueError, TypeError, SyntaxError):
        return False


def _local_pickle_value(scope, name, dump_index, dump_argument, audit):
    """Require one unaliased local generation to reach the exact dump argument."""
    if name in audit._scope_parameters(scope):
        return False
    candidates = [
        (index, statement, _simple_scope_assignment(statement, name))
        for index, statement in enumerate(scope.body[:dump_index])
        if _simple_scope_assignment(statement, name) is not None
    ]
    if len(candidates) != 1:
        return False
    index, initializer, value = candidates[0]
    if index >= dump_index or not isinstance(
        value, (ast.Call, ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Set)
    ):
        return False
    parameters = audit._scope_parameters(scope)
    if any(
        isinstance(item, ast.Name)
        and item.id in parameters
        and isinstance(item.ctx, ast.Load)
        for item in ast.walk(value)
    ):
        return False
    prefix = scope.body[: dump_index + 1]
    if any(
        isinstance(item, (ast.Global, ast.Nonlocal)) and name in item.names
        for statement in scope.body
        for item in audit._body_nodes(statement)
    ):
        return False
    for statement in prefix:
        if _pickle_nested_effect(statement, name, audit):
            return False
        if statement is not initializer and name in audit._bound_names(statement):
            return False
    observations = [
        statement.value.value
        for statement in prefix
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
        and statement.targets[0].id == "_"
        and isinstance(statement.value, ast.Attribute)
        and isinstance(statement.value.value, ast.Name)
        and statement.value.value.id == name
        and isinstance(statement.value.value.ctx, ast.Load)
    ]
    nodes = [item for statement in prefix for item in audit._body_nodes(statement)]
    stores = [
        item
        for item in nodes
        if isinstance(item, ast.Name)
        and item.id == name
        and isinstance(item.ctx, (ast.Store, ast.Del))
    ]
    target = (
        initializer.targets[0]
        if isinstance(initializer, ast.Assign)
        else initializer.target
    )
    occurrences = [
        item for item in nodes if isinstance(item, ast.Name) and item.id == name
    ]
    return (
        len(stores) == 1
        and stores[0] is target
        and isinstance(dump_argument, ast.Name)
        and dump_argument.id == name
        and isinstance(dump_argument.ctx, ast.Load)
        and len(occurrences) == 2 + len(observations)
        and {id(item) for item in occurrences}
        == {id(target), id(dump_argument), *(id(item) for item in observations)}
    )


def _pickle_nested_effect(statement, name, audit):
    """Reject captured values and evaluated headers without counting nested writes."""
    if isinstance(statement, ast.ClassDef):
        return _pickle_mentions((statement,), name)
    if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return any(
            isinstance(item, ast.Lambda)
            and (
                _pickle_mentions(
                    (
                        expression
                        for expression in (
                            *item.args.defaults,
                            *item.args.kw_defaults,
                        )
                        if expression is not None
                    ),
                    name,
                )
                or name not in _pickle_lambda_parameters(item)
                and _pickle_mentions((item.body,), name)
            )
            for item in ast.walk(statement)
        )
    headers = [
        *statement.decorator_list,
        *statement.args.defaults,
        *(item for item in statement.args.kw_defaults if item is not None),
        *(
            argument.annotation
            for argument in (
                *statement.args.posonlyargs,
                *statement.args.args,
                *statement.args.kwonlyargs,
            )
            if argument.annotation is not None
        ),
    ]
    if statement.args.vararg and statement.args.vararg.annotation:
        headers.append(statement.args.vararg.annotation)
    if statement.args.kwarg and statement.args.kwarg.annotation:
        headers.append(statement.args.kwarg.annotation)
    if statement.returns:
        headers.append(statement.returns)
    headers.extend(getattr(statement, "type_params", ()))
    if _pickle_mentions(headers, name):
        return True
    local_names = set(audit._scope_parameters(statement))
    for body_statement in statement.body:
        local_names.update(audit._bound_names(body_statement))
    if any(
        isinstance(item, ast.Nonlocal) and name in item.names
        for body_statement in statement.body
        for item in audit._body_nodes(body_statement)
    ):
        return True
    return name not in local_names and _pickle_mentions(statement.body, name)


def _pickle_lambda_parameters(node):
    arguments = node.args
    return {
        item.arg
        for item in (
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
            *([arguments.vararg] if arguments.vararg else []),
            *([arguments.kwarg] if arguments.kwarg else []),
        )
    }


def _pickle_mentions(nodes, name):
    """Check a small list of lexical expressions for one exact binding."""
    return any(
        isinstance(item, ast.Name) and item.id == name
        for node in nodes
        for item in ast.walk(node)
    )


def tenant_scope_read(audit, call: str, bindings: dict) -> dict:
    """Build a tenant-read contract row and raise ReviewAuditError when a call has multiple bindings."""
    values = bindings.get(call, ())
    if not isinstance(values, (tuple, list)) or len(values) > 1:
        raise audit.ReviewAuditError("Each scoped call requires at most one binding.")
    return {"call": call, "binding": values[0]} if values else {"call": call}


def validate_tenant_scopes(audit, workspace: Path, scopes: dict | None) -> dict:
    """Revalidate programmatic declarations through the same contract boundary."""
    if scopes is None:
        return {}
    if not isinstance(scopes, dict) or len(scopes) > audit.MAX_PATHS:
        raise audit.ReviewAuditError("Invalid tenant read scope map.")
    rows = [_tenant_scope_row(audit, path, scope) for path, scope in scopes.items()]
    return audit._tenant_scoped_entries(workspace, rows) if rows else {}


def _tenant_scope_row(audit, path, scope):
    if not isinstance(scope, dict) or set(scope) != {"calls", "bindings"}:
        raise audit.ReviewAuditError("Invalid scoped tenant calls and bindings.")
    if not isinstance(scope["calls"], (tuple, list)):
        raise audit.ReviewAuditError("Scoped calls must be a bounded sequence.")
    calls = audit._tenant_contract_calls(tuple(scope["calls"]))
    bindings = scope["bindings"]
    if not isinstance(bindings, dict) or set(bindings) - set(calls):
        raise audit.ReviewAuditError("Scoped bindings must name declared calls.")
    reads = [audit._tenant_scope_read(call, bindings) for call in calls]
    return {"path": path, "reads": reads}


def load_tenant_read_contract(
    audit, root: Path, path: str = ".factory/tenant-read-contract.json"
):
    """Load a bounded tenant-read declaration through the audit module's seams."""
    workspace = audit.Path(root).resolve()
    relative = audit._relative_path(path).as_posix()
    contract_path = (workspace / relative).resolve()
    if not contract_path.is_relative_to(workspace):
        raise audit.ReviewAuditError(
            "Tenant-read contract must remain inside the workspace."
        )
    if not contract_path.exists():
        return (), (), {"path": relative, "state": "missing", "policy_applies": False}
    try:
        data, evidence = audit._read(workspace, relative)
        contract = audit.json.loads(data, object_pairs_hook=audit._unique_fields)
    except (OSError, UnicodeError, audit.json.JSONDecodeError, ValueError) as exc:
        raise audit.ReviewAuditError(f"Invalid tenant-read contract: {exc}") from exc
    if not isinstance(contract, dict) or set(contract) != {"schema", "reads"}:
        raise audit.ReviewAuditError("Invalid tenant-read contract schema or fields.")
    if contract.get("schema") == "factory.tenant-read-contract.v2":
        evidence["scoped_reads"] = audit._tenant_scoped_entries(
            workspace, contract["reads"]
        )
        evidence["policy_applies"] = False
        evidence["state"] = "loaded"
        return (), (), evidence
    if contract.get("schema") != audit.TENANT_CONTRACT_SCHEMA:
        raise audit.ReviewAuditError("Invalid tenant-read contract schema or fields.")
    calls, bindings = audit._tenant_contract_entries(contract["reads"])
    normalized_calls = audit._tenant_contract_calls(calls)
    normalized_bindings = audit._tenant_contract_bindings(bindings, normalized_calls)
    flattened = tuple(
        f"{call}={binding}"
        for call, values in normalized_bindings.items()
        for binding in values
    )
    evidence["policy_applies"] = True
    evidence["state"] = "loaded"
    return normalized_calls, flattened, evidence


def tenant_contract_helpers(audit):
    """Return the tenant-contract loader, source reader, path checks, and binding validators used by audit reports."""
    return (
        load_tenant_read_contract,
        audit.Path,
        audit.ReviewAuditError,
        audit.json.loads,
        audit._relative_path,
        audit._read,
        audit._unique_fields,
        audit._tenant_scoped_entries,
        audit._tenant_scope_source,
        audit._tenant_contract_entries,
        audit._tenant_contract_calls,
        audit._tenant_contract_bindings,
    )


def _oracle_source_bindings(audit, row, sources):
    for path, digest in (
        (row["path"], row["test_sha256"]),
        (row["mutation"]["source_path"], row["mutation"]["source_sha256"]),
    ):
        if sources.get(path) != digest:
            raise audit.ReviewAuditError(
                "Runtime oracle source binding does not match this scan."
            )


def _oracle_test_identity(audit, raw, row):
    tree = ast.parse(raw, filename=row["path"])
    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, audit._FUNCTION_NODES)
        and node.name == row["symbol"]
        and node.lineno == row["line"]
    ]
    if len(matches) != 1:
        raise audit.ReviewAuditError(
            "Runtime oracle test identity does not match this scan."
        )
    parents = audit._oracle_ancestor_map(tree.body).get(id(matches[0]), ())
    classes = [
        parent.name for parent, _child in parents if isinstance(parent, ast.ClassDef)
    ]
    if any(isinstance(parent, audit._FUNCTION_NODES) for parent, _child in parents):
        raise audit.ReviewAuditError(
            "Runtime oracle cannot credit a nested helper as a collected test."
        )
    return "::".join([row["path"], *classes, row["symbol"]])


def _oracle_case_ids_match(prefix, row):
    return not any(
        case != prefix and not case.startswith(prefix + "[")
        for case in row["baseline"]["case_ids"]
    )


def oracle_bound_row(audit, workspace: Path, row: dict, sources: dict) -> None:
    """Require both original test and mutated production source in this scan."""
    _oracle_source_bindings(audit, row, sources)
    raw = audit._security_source_bytes(workspace, row["path"])
    if (
        len(raw) > audit.MAX_BYTES
        or audit.sha256(raw).hexdigest() != row["test_sha256"]
    ):
        raise audit.ReviewAuditError(
            "Runtime oracle test source changed during reconciliation."
        )
    prefix = _oracle_test_identity(audit, raw, row)
    if not _oracle_case_ids_match(prefix, row):
        raise audit.ReviewAuditError(
            "Runtime oracle collected node does not match the qualified test."
        )


def _full_repository_workspace_record_batch_evidence(
    engine,
    generation,
    start,
    stop,
    cached_prefix,
    files,
    batch,
    captured,
    consume_counts,
    source_capture_complete,
    all_primaries_assessed,
    finding_tiers,
    observations,
    partition_state,
    partition_error,
    context_findings,
    active_findings,
):
    generation["workspace_evidence"].update(
        {
            "finding_tiers": finding_tiers,
            "primitive_observations": observations,
            "primitive_partition": {
                "state": partition_state,
                "error_code": partition_error,
            },
            "primary_processing": {
                "checkpoint_rows_requested": start,
                "checkpoint_rows_reused_verified": start
                if cached_prefix is not None
                else 0,
                "checkpoint_rows_recomputed_and_matched": 0
                if cached_prefix is not None
                else start,
                "new_primary_rows_requested": stop - start,
                "new_primary_rows_assessed": len(batch),
                "total_prefix_rows_assessed": len(captured),
                "consume_call_limit": engine.FULL_REPOSITORY_BATCH_LIMIT,
                "consume_calls": consume_counts["calls"],
                "consume_rows_attempted": consume_counts["attempted_rows"],
                "consume_rows_completed": consume_counts["completed_rows"],
                "retained_source_reuse": generation.get(
                    "workspace_source_capture_reuse", {"files": 0, "bytes": 0}
                ),
            },
            "findings_authority": "native_source_bound_partition"
            if partition_state == "VALIDATED"
            else "raw_unverified_source_analysis",
            "raw_findings": context_findings,
            "findings": sorted(
                active_findings,
                key=lambda item: (item["path"], item.get("line", 0), item["code"]),
            ),
            "audit_coverage": {
                "complete": source_capture_complete and all_primaries_assessed,
                "files_processed": stop,
                "files_discovered": len(files),
            },
        }
    )


def _full_repository_workspace_primary_rows(
    engine,
    generation,
    audit,
    root,
    files,
    selected,
    source_by_name,
    rows,
    trees,
    source_bytes,
    results,
    deadline_monotonic,
):
    """Rebuild the selected primary prefix and compare trusted checkpoint rows."""
    eligible = {item.resolve(): item for item in files if not item.is_symlink()}
    captured, bindings, context_findings = [], [], []
    for path in selected:
        engine._full_repository_check_soft_deadline(deadline_monotonic)
        scanned = rows.get(path)
        tree = trees.get(path)
        source = source_by_name[path.relative_to(root).as_posix()]
        if scanned is None:
            raw, findings, status, tree = engine._full_repository_native_scan(
                root, path, source, generation["patterns"], audit
            )
            rows[path] = (raw, findings, status)
            if tree is not None:
                trees[path] = tree
        else:
            raw, findings, status = scanned
            tree = _full_repository_workspace_dependency_tree(
                engine,
                audit,
                root,
                path,
                source,
                source_bytes.get(path),
                raw,
                status,
            )
        if raw is not None:
            bindings.append(raw)
        context_findings.extend(findings)
        captured.append(
            engine._full_repository_primary(
                root,
                path,
                source,
                generation["patterns"],
                audit,
                eligible,
                (raw, findings, status, tree),
            )
        )
    for index, previous in enumerate(results):
        if captured[index] != previous:
            raise RuntimeAuditError(
                "INVALID_CHECKPOINT",
                "saved raw row differs under current workspace context",
            )
    return captured, bindings, context_findings


def _full_repository_workspace_consume(
    engine,
    generation,
    audit,
    root,
    selected,
    rows,
    trees,
    snapshot_state,
    consume_counts,
    deadline_monotonic,
    snapshots,
    fingerprints,
    captured_contexts,
    retained,
):
    """Consume captured security trees synchronously in bounded chunks."""
    snapshot_state["paths"] = set(snapshots)
    trees.update({path: snapshots[path] for path in selected if path in snapshots})
    try:
        for offset in range(0, len(selected), engine.FULL_REPOSITORY_BATCH_LIMIT):
            engine._full_repository_check_soft_deadline(deadline_monotonic)
            group = selected[offset : offset + engine.FULL_REPOSITORY_BATCH_LIMIT]
            consume_counts["calls"] += 1
            consume_counts["attempted_rows"] += len(group)
            group_rows = {}
            for path in group:
                tree = snapshots.get(path)
                if tree is None:
                    continue
                context = {
                    **captured_contexts.get(path, {}),
                    "_security_source_context": (root, retained),
                }
                group_rows[path] = audit._security_scan_file_snapshot(
                    root,
                    path,
                    (),
                    {},
                    context,
                    generation["patterns"],
                    retained.get(path),
                    tree,
                    fingerprints.get(path),
                    security_only=generation["context_profile"] == "workspace-v2",
                )
            rows.update(group_rows)
            consume_counts["completed_rows"] += len(group_rows)
    finally:
        snapshots.clear()


def _full_repository_workspace_dependency_tree(
    engine, audit, root, path, source, data, binding, status
):
    """Derive lexical imports from the same bytes as the audited native row."""
    if status != "audited":
        return None
    if (
        not isinstance(data, bytes)
        or len(data) > audit.MAX_BYTES
        or not isinstance(binding, dict)
        or engine.sha256_bytes(data) != binding.get("sha256")
        or binding.get("sha256") != source["sha256"]
    ):
        raise RuntimeAuditError(
            "SOURCE_DRIFT", "dependency source differs from audited bytes"
        )
    try:
        return audit._measure_parse(audit.ast.parse, data, root, path)
    except (SyntaxError, UnicodeError, RecursionError) as exc:
        raise RuntimeAuditError(
            "SOURCE_DRIFT", "audited dependency source no longer parses"
        ) from exc
