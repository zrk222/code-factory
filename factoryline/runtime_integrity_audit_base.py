"""Lower-layer helpers shared by the runtime audit integrity, xonsh and action-ref analyzers."""

from __future__ import annotations

import ast
from importlib import import_module
from . import node_span as _source_span
from pathlib import PurePosixPath
from contextvars import ContextVar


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


def _late_module(name):
    """Return a sibling analyzer module at call time, as ``from . import name`` would.

    Lower helpers that take an analyzer module as an explicit context object use
    this instead of a static import, so the module stays above them.
    """
    return import_module(f"factoryline.{name}")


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
