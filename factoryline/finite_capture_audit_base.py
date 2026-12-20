"""Lower-layer helpers re-exported by :mod:`factoryline.finite_capture`."""

import ast
from . import _fresh_tree_index
from . import import_context_audit_base as import_context
from collections import defaultdict
from .runtime_integrity_audit_base import _late_module
from functools import lru_cache


def _fixed_eval_builtin_aliases(tree, nodes=None):
    builtins_aliases, importlib_aliases, sys_aliases = set(), set(), set()
    importer_aliases = {"__import__"}
    for item in nodes if nodes is not None else ast.walk(tree):
        if isinstance(item, ast.Import):
            destinations = {
                "builtins": builtins_aliases,
                "importlib": importlib_aliases,
                "sys": sys_aliases,
            }
            for alias in item.names:
                if alias.name in destinations:
                    destinations[alias.name].add(alias.asname or alias.name)
        if isinstance(item, ast.ImportFrom) and item.module == "builtins":
            importer_aliases.update(
                alias.asname or alias.name
                for alias in item.names
                if alias.name == "__import__"
            )
        if isinstance(item, ast.ImportFrom) and item.module in {
            "importlib",
            "importlib.util",
        }:
            importer_aliases.update(
                alias.asname or alias.name
                for alias in item.names
                if alias.name == "import_module"
            )
    return builtins_aliases, importlib_aliases, sys_aliases, importer_aliases


def _fixed_eval_provider_root(node, builtins_aliases, importer_aliases, sys_aliases):
    if isinstance(node, ast.Name) and node.id in builtins_aliases:
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return (
            node.func.id in importer_aliases
            and bool(node.args)
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "builtins"
        )
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
        key = node.slice.value if isinstance(node.slice, ast.Constant) else None
        return (
            node.value.attr == "modules"
            and key == "builtins"
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id in sys_aliases
        )
    return False


def _fixed_eval_provider_capability(
    node, builtins_aliases, importer_aliases, sys_aliases
):
    if _fixed_eval_provider_root(node, builtins_aliases, importer_aliases, sys_aliases):
        return True
    if isinstance(node, ast.Attribute) and node.attr == "modules":
        return isinstance(node.value, ast.Name) and node.value.id in sys_aliases
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return _fixed_eval_provider_root(
            node.value, builtins_aliases, importer_aliases, sys_aliases
        )
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "vars"
        and bool(node.args)
        and _fixed_eval_provider_root(
            node.args[0], builtins_aliases, importer_aliases, sys_aliases
        )
    )


def _fixed_eval_provider_alias_escape(
    tree, builtins_aliases, importer_aliases, sys_aliases, nodes=None
):
    for node in nodes if nodes is not None else ast.walk(tree):
        if isinstance(node, ast.Call) and any(
            _fixed_eval_provider_capability(
                child, builtins_aliases, importer_aliases, sys_aliases
            )
            for arg in [*node.args, *(keyword.value for keyword in node.keywords)]
            for child in ast.walk(arg)
        ):
            return True
        if isinstance(node, ast.ImportFrom):
            if node.module in {
                "builtins",
                "sys",
                "importlib",
                "importlib.util",
            } and any(
                alias.name
                in {"__dict__", "__getattribute__", "__setattr__", "__getattr__"}
                for alias in node.names
            ):
                return True
            if node.module == "sys" and any(
                alias.name == "modules" for alias in node.names
            ):
                return True
        value = None
        targets = []
        if isinstance(node, ast.Assign):
            value, targets = node.value, node.targets
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            value, targets = node.value, [node.target]
        if value is None:
            continue
        binds_name = any(
            isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
            for target in targets
            for child in ast.walk(target)
        )
        if binds_name and any(
            _fixed_eval_provider_capability(
                child, builtins_aliases, importer_aliases, sys_aliases
            )
            for child in ast.walk(value)
        ):
            return True
    return False


def _fixed_eval_builtin_write(node, builtins_aliases, importer_aliases, sys_aliases):
    if isinstance(node, ast.Name) and node.id == "__builtins__":
        return True
    if (
        isinstance(node, ast.Name)
        and node.id in {"eval", "exec"}
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ):
        return True
    if isinstance(node, ast.Attribute) and node.attr in {"eval", "exec"}:
        return isinstance(node.ctx, (ast.Store, ast.Del)) and _fixed_eval_provider_root(
            node.value, builtins_aliases, importer_aliases, sys_aliases
        )
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return _fixed_eval_builtin_subscript(
            node, builtins_aliases, importer_aliases, sys_aliases
        )
    return False


def _fixed_eval_builtin_subscript(
    node, builtins_aliases, importer_aliases, sys_aliases
):
    if not isinstance(node.value, ast.Attribute) or node.value.attr != "__dict__":
        return False
    if not _fixed_eval_provider_root(
        node.value.value, builtins_aliases, importer_aliases, sys_aliases
    ):
        return False
    key = node.slice.value if isinstance(node.slice, ast.Constant) else None
    return key in {None, "eval", "exec"}


def _fixed_eval_builtin_reflection(
    node, builtins_aliases, importlib_aliases, importer_aliases, sys_aliases
):
    if isinstance(node, ast.Attribute) and node.attr in {"__globals__", "__builtins__"}:
        return True
    if isinstance(node, ast.Attribute) and node.attr in {
        "__dict__",
        "__getattribute__",
        "__setattr__",
        "eval",
        "exec",
    }:
        if _fixed_eval_provider_root(
            node.value, builtins_aliases, importer_aliases, sys_aliases
        ):
            return node.attr in {
                "__dict__",
                "__getattribute__",
                "__setattr__",
            } or isinstance(node.ctx, (ast.Store, ast.Del))
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    reflective = isinstance(func, ast.Name) and func.id in {
        "setattr",
        "delattr",
        "getattr",
    }
    if isinstance(func, ast.Attribute):
        reflective |= func.attr in {"setattr", "delattr", "getattr"}
    return (
        reflective
        and bool(node.args)
        and _fixed_eval_provider_root(
            node.args[0], builtins_aliases, importer_aliases, sys_aliases
        )
    )


def _fixed_eval_dynamic_import_risk(node, importlib_aliases, importer_aliases):
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    direct = isinstance(func, ast.Name) and func.id in importer_aliases
    imported = (
        isinstance(func, ast.Attribute)
        and func.attr == "import_module"
        and isinstance(func.value, ast.Name)
        and func.value.id in importlib_aliases
    )
    if not (direct or imported):
        return False
    if not node.args:
        return True
    name = node.args[0]
    return (
        not isinstance(name, ast.Constant)
        or type(name.value) is not str
        or name.value.split(".", 1)[0] in {"builtins", "sys", "importlib"}
    )


def _fixed_eval_module_alias_escape(tree, aliases):
    if not aliases:
        return False
    nodes, parents = _fresh_tree_index(tree)
    for node in nodes:
        if not (
            isinstance(node, ast.Name)
            and node.id in aliases
            and isinstance(node.ctx, ast.Load)
        ):
            continue
        parent = parents.get(id(node))
        if (
            isinstance(parent, ast.Attribute)
            and parent.value is node
            and parent.attr
            not in {"__dict__", "__getattribute__", "__setattr__", "__getattr__"}
        ):
            continue
        return True
    return False


def _fixed_eval_module_scope(tree, target, parents=None):
    if parents is None:
        parents = {}
    if not parents:
        parents.update(
            {
                id(child): node
                for node in ast.walk(tree)
                for child in ast.iter_child_nodes(node)
            }
        )
    current = target
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if current in parent.body:
                return False
        elif isinstance(parent, ast.Lambda) and current is parent.body:
            return False
        current = parent
    return True


def _fixed_eval_interpreter_aliases(tree, nodes=None):
    aliases = {"eval", "exec"}
    aliases.update(
        alias.asname or alias.name
        for item in (nodes if nodes is not None else ast.walk(tree))
        if isinstance(item, ast.ImportFrom) and item.module == "builtins"
        for alias in item.names
        if alias.name in {"eval", "exec"}
    )
    assignments = [
        item
        for item in (nodes if nodes is not None else ast.walk(tree))
        if isinstance(item, ast.Assign)
    ]
    for _ in range(len(assignments) + 1):
        before = set(aliases)
        for item in assignments:
            if isinstance(item.value, ast.Name) and item.value.id in aliases:
                aliases.update(
                    target.id for target in item.targets if isinstance(target, ast.Name)
                )
        if before == aliases:
            break
    return aliases


def _fixed_eval_interpreter_call(node, aliases):
    if not isinstance(node, ast.Call):
        return None
    function = node.func
    name = function.id if isinstance(function, ast.Name) else None
    if name is None and isinstance(function, ast.Attribute):
        name = function.attr
    return name if name in aliases else None


def _fixed_eval_callable_reaches_risk(node, aliases, risky, unresolved_classes):
    for item in ast.walk(node):
        if _fixed_eval_interpreter_call(item, aliases) is not None:
            return True
        if (
            isinstance(item, ast.Call)
            and isinstance(item.func, ast.Name)
            and item.func.id in risky | unresolved_classes
        ):
            return True
    return False


def _fixed_eval_class_init_hooks(node):
    hooks = [
        item
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        and item.name in {"__new__", "__init__"}
    ]
    unresolved = bool(node.bases or node.keywords or node.decorator_list)
    return hooks, unresolved


def _fixed_eval_local_class_aliases(tree, class_names):
    aliases = set()
    for _ in range(len(tree.body) + 1):
        added = False
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign):
                target, value = node.target, node.value
            else:
                continue
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.Name)
                and value.id in class_names | aliases
                and target.id not in class_names | aliases
            ):
                aliases.add(target.id)
                added = True
        if not added:
            break
    return aliases


def _fixed_eval_local_function_risks(functions, aliases, risky, constructors):
    added = False
    for name, function in functions.items():
        if name not in risky and _fixed_eval_callable_reaches_risk(
            function, aliases, risky, constructors
        ):
            risky.add(name)
            added = True
    return added


def _fixed_eval_local_class_risks(classes, aliases, risky, constructors):
    added = False
    for name, (hooks, _) in classes.items():
        if name in risky:
            continue
        if any(
            _fixed_eval_callable_reaches_risk(hook, aliases, risky, constructors)
            for hook in hooks
        ):
            risky.add(name)
            added = True
    return added


def _fixed_eval_module_init_constructor_call(
    tree, constructor_names, parents, nodes=None
):
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in constructor_names
        and _fixed_eval_module_scope(tree, node, parents)
        for node in (nodes if nodes is not None else ast.walk(tree))
    )


def _fixed_eval_module_init_risky_reference(tree, risky, parents, nodes=None):
    return any(
        isinstance(node, ast.Name)
        and node.id in risky
        and isinstance(node.ctx, ast.Load)
        and _fixed_eval_module_scope(tree, node, parents)
        for node in (nodes if nodes is not None else ast.walk(tree))
    )


def _fixed_eval_interpreter_payload(node, name):
    if not node.args or not isinstance(node.args[0], ast.Constant):
        return None
    code = node.args[0].value
    if type(code) is not str:
        return None
    try:
        if len(code.encode("utf-8")) > 16 * 1024:
            return None
    except UnicodeEncodeError:
        return None
    try:
        return ast.parse(code, mode="eval" if name == "eval" else "exec")
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return None


def _fixed_eval_nested_interpreter_risk(tree, depth, parents, nodes=None):
    aliases = _fixed_eval_interpreter_aliases(tree, nodes)
    for node in nodes if nodes is not None else ast.walk(tree):
        name = _fixed_eval_interpreter_call(node, aliases)
        if name is None:
            continue
        nested = _fixed_eval_interpreter_payload(node, name)
        if nested is None:
            if _fixed_eval_module_scope(tree, node, parents):
                return True
            continue
        if isinstance(nested, ast.Expression):
            expression = ast.copy_location(ast.Expr(value=nested.body), nested.body)
            nested = ast.Module(body=[expression], type_ignores=[])
        if _fixed_eval_builtin_provider_risk(nested, depth + 1):
            return True
    return False


def _fixed_eval_local_init_call_risk(tree, parents, nodes=None):
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    classes = {
        node.name: _fixed_eval_class_init_hooks(node)
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    if not functions and not classes:
        return False
    aliases = _fixed_eval_interpreter_aliases(tree, nodes)
    unresolved_classes = {
        name for name, (_, unresolved) in classes.items() if unresolved
    }
    class_aliases = _fixed_eval_local_class_aliases(tree, unresolved_classes)
    constructor_names = unresolved_classes | class_aliases
    risky = set()
    for _ in range(len(functions) + len(classes) + 1):
        added = _fixed_eval_local_function_risks(
            functions, aliases, risky, constructor_names
        )
        added |= _fixed_eval_local_class_risks(
            classes, aliases, risky, constructor_names
        )
        if not added:
            break
    return _fixed_eval_module_init_constructor_call(
        tree, constructor_names, parents, nodes
    ) or _fixed_eval_module_init_risky_reference(tree, risky, parents, nodes)


def _fixed_eval_builtin_provider_risk(tree, depth=0):
    """Reject source-visible provider writes and opaque module-init eval/exec effects.

    Dynamic sinks inside function bodies remain separate alerts; this source
    profile does not establish runtime isolation or order across invocations.
    """
    if depth > 4:
        return True
    # Snapshot only this invocation. Never reuse a walk across tree edits or nested payloads.
    nodes = tuple(ast.walk(tree))
    builtins_aliases, importlib_aliases, sys_aliases, importer_aliases = (
        _fixed_eval_builtin_aliases(tree, nodes)
    )
    if _fixed_eval_module_alias_escape(
        tree, builtins_aliases | importlib_aliases | sys_aliases
    ) or _fixed_eval_provider_alias_escape(
        tree, builtins_aliases, importer_aliases, sys_aliases, nodes
    ):
        return True
    for node in nodes:
        if _fixed_eval_builtin_write(
            node, builtins_aliases, importer_aliases, sys_aliases
        ):
            return True
        if _fixed_eval_builtin_reflection(
            node, builtins_aliases, importlib_aliases, importer_aliases, sys_aliases
        ):
            return True
        if _fixed_eval_dynamic_import_risk(node, importlib_aliases, importer_aliases):
            return True
    parents = {}
    if _fixed_eval_local_init_call_risk(tree, parents, nodes):
        return True
    return _fixed_eval_nested_interpreter_risk(tree, depth, parents, nodes)


def shell_execution_calls():
    """Return the shared canonical process primitives modeled by this scanner."""
    return (
        "os.system subprocess.run subprocess.Popen subprocess.call "
        "subprocess.check_call subprocess.check_output"
    ).split()


def _provider_mutation_for_node(
    node,
    aliases,
    audit,
    parents,
    bindings,
    facts,
    capture_predicate,
    argument_predicate,
):
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        _record_provider_paths(node.value, node.attr, aliases, audit, bindings, facts)
    elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        _record_provider_paths(node.value, "*", aliases, audit, bindings, facts)
    elif isinstance(node, ast.Call):
        _reflective_provider_write(node, aliases, audit, bindings, facts)
    elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        if capture_predicate is None or capture_predicate(node):
            _record_provider_capture(node, aliases, audit, bindings, facts)
    elif isinstance(node, (ast.Name, ast.Attribute)) and _provider_call_argument(
        node, parents
    ):
        if argument_predicate is None or argument_predicate(node, aliases, parents):
            _record_provider_paths(node, "*", aliases, audit, bindings, facts)
    elif isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)):
        _record_provider_paths(node.value, "*", aliases, audit, bindings, facts)


def finite_provider_mutation_index(
    nodes,
    aliases,
    audit,
    parents,
    *,
    capture_predicate=None,
    argument_predicate=None,
    inventory_projector=None,
    inventory_dependencies=(),
):
    """Collect provider mutation facts from writes, reflective calls, captured assignments, passed aliases, and returned aliases."""
    nodes = tuple(nodes)
    events, bindings = _local_provider_events(
        nodes, parents, aliases, audit, capture_predicate, argument_predicate
    )
    facts = set()
    _provider_mutation_facts(
        events,
        aliases,
        audit,
        parents,
        bindings,
        facts,
        capture_predicate,
        argument_predicate,
    )
    facts.update(
        _foreign_provider_mutation_facts(
            nodes,
            aliases,
            audit,
            capture_predicate,
            argument_predicate,
            inventory_projector,
            inventory_dependencies,
        )
    )
    return facts


_PROVIDER_EVENT_TYPES = (
    ast.Call,
    ast.Assign,
    ast.AnnAssign,
    ast.NamedExpr,
    ast.Return,
    ast.Yield,
    ast.YieldFrom,
)


def _provider_events(nodes, parents):
    """The nodes _provider_mutation_for_node can record from, in order; the rest are inert."""
    return tuple(
        node
        for node in nodes
        if isinstance(node, _PROVIDER_EVENT_TYPES)
        or isinstance(node, (ast.Attribute, ast.Subscript))
        and isinstance(node.ctx, (ast.Store, ast.Del))
        or isinstance(node, (ast.Name, ast.Attribute))
        and _provider_call_argument(node, parents)
    )


def _local_provider_events(nodes, parents, aliases, audit, capture=None, argument=None):
    """Alias-reachable events and the bindings for one node tuple (see provider_reachable_events)."""
    from .runtime_integrity_audit_base import provider_reachable_events

    return provider_reachable_events(
        nodes, parents, aliases, audit, capture is not None, argument is not None
    )


def _foreign_provider_batch_aggregate(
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
    from .runtime_integrity_audit_base import foreign_provider_batch_aggregate

    return foreign_provider_batch_aggregate(
        _late_module("finite_capture"),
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
    )


def _foreign_provider_mutation_facts(
    nodes,
    aliases,
    audit,
    capture_predicate,
    argument_predicate,
    inventory_projector,
    inventory_dependencies,
):
    facts = set()
    module = next((node for node in nodes if isinstance(node, ast.Module)), None)
    context = getattr(module, "_security_source_context", None)
    current_hash = getattr(module, "_oracle_source_sha256", None)
    if isinstance(context, tuple) and len(context) == 2 and current_hash:
        _, sources = context
        if isinstance(sources, dict):
            from .review_audits_base import _security_aliases

            fast = _foreign_provider_batch_aggregate(
                module,
                sources,
                current_hash,
                audit,
                aliases,
                _security_aliases,
                capture_predicate,
                argument_predicate,
                inventory_projector,
                inventory_dependencies,
            )
            if fast is not None:
                return fast
            if len(sources) > 2048:
                facts.update((path.partition(".")[0], "*") for path in aliases.values())
            total = 0
            for source_path, source in () if len(sources) > 2048 else sources.items():
                if not str(source_path).lower().endswith(".py"):
                    continue
                data = _foreign_provider_source_bytes(source)
                if data is None:
                    facts.update(
                        (path.partition(".")[0], "*") for path in aliases.values()
                    )
                    continue
                total += len(data)
                if total > 64 * 1024 * 1024:
                    facts.update(
                        (path.partition(".")[0], "*") for path in aliases.values()
                    )
                    break
                source_hash = import_context._provider_source_digest(module, data)
                if source_hash == current_hash:
                    continue
                facts.update(
                    _foreign_provider_source_mutations(
                        module,
                        data,
                        source_hash,
                        audit,
                        aliases,
                        _security_aliases,
                        capture_predicate,
                        argument_predicate,
                        inventory_projector,
                        inventory_dependencies,
                    )
                )
    return facts


def _foreign_provider_source_bytes(source):
    try:
        data = source.encode() if isinstance(source, str) else source
    except (UnicodeError, AttributeError, TypeError, ValueError):
        return None
    return data if isinstance(data, bytes) else None


def _foreign_provider_source_mutations(
    module,
    data,
    source_hash,
    audit,
    aliases,
    alias_reader,
    capture_predicate,
    argument_predicate,
    inventory_projector,
    inventory_dependencies,
):
    split_capture = (
        capture_predicate is not None
        and argument_predicate is None
        and inventory_projector is None
    )
    try:
        cache, key = _foreign_provider_mutation_cache(
            module,
            source_hash,
            audit,
            alias_reader,
            None if split_capture else capture_predicate,
            argument_predicate,
            inventory_projector,
            inventory_dependencies,
        )
        key = ("capture-independent", key) if split_capture else key
        if cache is not None and key in cache and not split_capture:
            return cache[key]
        nodes, foreign_aliases, parents, bindings = _foreign_provider_inputs(
            module, data, source_hash, alias_reader
        )
    except (SyntaxError, UnicodeError, AttributeError, TypeError, ValueError):
        return {(path.partition(".")[0], "*") for path in aliases.values()}
    nodes, bindings = _project_provider_inventory(
        nodes, foreign_aliases, parents, bindings, inventory_projector
    )
    if inventory_projector is None:
        nodes = _local_provider_events(
            nodes,
            parents,
            foreign_aliases,
            audit,
            capture_predicate,
            argument_predicate,
        )[0]
    captures = ()
    if split_capture:
        assignment = (ast.Assign, ast.AnnAssign, ast.NamedExpr)
        captures = tuple(node for node in nodes if isinstance(node, assignment))
        nodes = tuple(node for node in nodes if not isinstance(node, assignment))
    facts = set()
    if cache is not None and key in cache:
        facts.update(cache[key])
    else:
        _provider_mutation_facts(
            nodes,
            foreign_aliases,
            audit,
            parents,
            bindings,
            facts,
            capture_predicate,
            argument_predicate,
        )
        if cache is not None and len(cache) < 4096:
            cache[key] = frozenset(facts)
    if split_capture:
        # Full original bindings/parents are needed even for this event subset.
        _provider_mutation_facts(
            captures,
            foreign_aliases,
            audit,
            parents,
            bindings,
            facts,
            capture_predicate,
            argument_predicate,
        )
    return facts


def _project_provider_inventory(nodes, aliases, parents, bindings, projector):
    if projector is None or not nodes:
        return nodes, bindings
    tree = next(n for n in parents.values() if isinstance(n, ast.Module))
    from . import test_oracle_misuse_audit_base as contracts
    from .semantic_credential_sensor_audit_base import _new_security_request_alias_memo

    token = contracts._SECURITY_REQUEST_ALIAS_MEMO.set(
        _new_security_request_alias_memo(tree)
    )
    try:
        nodes = projector(tree, aliases, list(ast.walk(tree)))
    finally:
        contracts._SECURITY_REQUEST_ALIAS_MEMO.reset(token)
    return nodes, _provider_alias_bindings(nodes)


def _foreign_provider_inputs(module, data, source_hash, aliases):
    """Reuse native parse inputs; predicates and mutation interpretation still run."""
    context = getattr(module, "_security_oracle_context", {})
    cache = (
        context.get("_security_provider_mutation_cache")
        if isinstance(context, dict)
        else None
    )
    helpers = (
        ast.parse,
        ast.walk,
        ast.iter_child_nodes,
        aliases,
        _provider_alias_bindings,
        _provider_call_argument,
    )
    key = (
        "parsed",
        source_hash,
        tuple(
            (fn, getattr(fn, "__code__", None), id(getattr(fn, "__defaults__", None)))
            for fn in helpers
        ),
    )
    if isinstance(cache, dict) and key in cache:
        return cache[key]
    nodes = tuple(ast.walk(ast.parse(data.decode("utf-8"))))
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    # Keep source order and reevaluate every predicate; only inert nodes are omitted.
    events = _provider_events(nodes, parents)
    result = (events, aliases(nodes), parents, _provider_alias_bindings(nodes))
    if isinstance(cache, dict) and len(cache) < 4096:
        cache[key] = result
    return result


def _foreign_provider_mutation_cache(
    module,
    source_hash,
    audit,
    aliases,
    capture,
    argument,
    inventory_projector=None,
    inventory_dependencies=(),
):
    """Reuse only unpredicated, content-bound facts inside one native scan."""
    context = getattr(module, "_security_oracle_context", {})
    cache = (
        context.get("_security_provider_mutation_cache")
        if isinstance(context, dict)
        else None
    )
    if capture is not None or argument is not None or not isinstance(cache, dict):
        return None, None
    helpers = (
        ast.parse,
        ast.walk,
        ast.iter_child_nodes,
        aliases,
        audit._resolved_ast_name,
        _provider_mutation_facts,
        _provider_mutation_for_node,
        _record_provider_paths,
        _record_provider_capture,
        _provider_alias_bindings,
        _provider_paths,
        _provider_call_argument,
        _reflective_provider_write,
        _foreign_provider_inputs,
        _project_provider_inventory,
    )
    identity = tuple(
        (
            helper,
            getattr(helper, "__code__", None),
            id(getattr(helper, "__defaults__", None)),
        )
        for helper in helpers
    )
    projector_identity = (
        inventory_projector,
        getattr(inventory_projector, "__code__", None),
        inventory_dependencies,
    )
    return cache, (source_hash, identity, projector_identity)


def _provider_mutation_facts(
    nodes, aliases, audit, parents, bindings, facts, predicate, argument_predicate
):
    for node in nodes:
        _provider_mutation_for_node(
            node,
            aliases,
            audit,
            parents,
            bindings,
            facts,
            predicate,
            argument_predicate,
        )


def _record_provider_paths(node, attribute, aliases, audit, bindings, facts):
    paths, uncertain = _provider_paths(node, aliases, audit, bindings)
    facts.update((path, attribute) for path in paths)
    if uncertain:
        facts.update((path, "*") for path in paths)


def _record_provider_capture(node, aliases, audit, bindings, facts):
    value = node.value
    paths, _ = _provider_paths(value, aliases, audit, bindings)
    facts.update((path, "*") for path in paths)


def _provider_alias_bindings(nodes):
    bindings = defaultdict(list)
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bindings[target.id].append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                bindings[node.target.id].append(node.value)
    return bindings


def _provider_paths(
    node, aliases, audit, bindings, seen=frozenset(), depth=0, _memo=None
):
    """Resolve each branch once per query, retaining cycle and depth semantics."""
    if depth > 16 or not isinstance(node, (ast.Name, ast.Attribute)):
        if isinstance(node, ast.Subscript):
            paths, _ = _provider_paths(
                node.value, aliases, audit, bindings, seen, depth + 1, _memo
            )
            return paths, True
        return set(), True
    if isinstance(node, ast.Attribute):
        paths, uncertain = _provider_paths(
            node.value, aliases, audit, bindings, seen, depth + 1, _memo
        )
        return {path + "." + node.attr for path in paths}, uncertain
    canonical = audit._resolved_ast_name(node, aliases)
    if "." in canonical or (canonical and aliases.get(node.id) == canonical):
        return {canonical}, False
    if node.id in seen:
        return set(), True
    values = bindings.get(node.id)
    if not values:
        return set(), True
    # Binding values can converge on the same name many times. Never cache a
    # result across independent walks, different ancestors or depth cutoffs.
    memo = {} if _memo is None else _memo
    key = node.id, frozenset(seen), depth
    if key in memo:
        return memo[key]
    branch = seen | {node.id}
    paths = set()
    uncertain = False
    for value in values:
        found, unknown = _provider_paths(
            value, aliases, audit, bindings, branch, depth + 1, memo
        )
        paths.update(found)
        uncertain = uncertain or unknown or not found
    result = paths, uncertain and bool(paths)
    if len(memo) < 1024:
        memo[key] = result
    return result


def _provider_call_argument(node, parents):
    child = node
    parent = parents.get(id(child))
    receiver_only = False
    reflective = False
    while parent is not None and not isinstance(parent, ast.Call):
        if isinstance(parent, ast.Attribute) and parent.value is child:
            receiver_only = True
            reflective = reflective or parent.attr.startswith("__")
        child = parent
        parent = parents.get(id(parent))
    return bool(
        isinstance(parent, ast.Call)
        and (not receiver_only or reflective)
        and (
            any(argument is child for argument in parent.args)
            or any(
                keyword is child or keyword.value is child
                for keyword in parent.keywords
            )
        )
    )


def _reflective_provider_write(call, aliases, audit, bindings, facts):
    function = call.func
    canonical = audit._resolved_ast_name(function, aliases)
    receiver = None
    attribute = None
    if canonical in {"setattr", "builtins.setattr"} and len(call.args) >= 2:
        receiver, attribute = call.args[:2]
    elif (
        isinstance(function, ast.Attribute)
        and function.attr == "__setattr__"
        and call.args
    ):
        receiver, attribute = function.value, call.args[0]
    if receiver is None:
        return
    paths, uncertain = _provider_paths(receiver, aliases, audit, bindings)
    name = (
        attribute.value
        if isinstance(attribute, ast.Constant) and type(attribute.value) is str
        else "*"
    )
    facts.update((path, name) for path in paths)
    if uncertain:
        facts.update((path, "*") for path in paths)


def _fixed_eval_name_hazard(item, selected_func, sensitive_names):
    if isinstance(item, ast.Name) and item.id in sensitive_names:
        return item is not selected_func
    if isinstance(item, ast.arg) and item.arg in sensitive_names:
        return True
    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return item.name in sensitive_names
    return isinstance(item, ast.ExceptHandler) and item.name in sensitive_names


def _fixed_eval_import_hazard(item, sensitive_names):
    if isinstance(item, ast.alias):
        bound = item.asname or item.name.split(".", 1)[0]
        return item.name == "builtins" or bound in sensitive_names
    return isinstance(item, ast.ImportFrom) and (
        item.module == "builtins" or any(alias.name == "*" for alias in item.names)
    )


def _fixed_eval_attribute_hazard(item):
    sensitive = {
        "__dict__",
        "__globals__",
        "__builtins__",
        "__getattribute__",
        "__setattr__",
        "import_module",
    }
    return isinstance(item, ast.Attribute) and (
        item.attr in sensitive
        or (
            item.attr in {"exec", "eval"} and isinstance(item.ctx, (ast.Store, ast.Del))
        )
    )


def _fixed_eval_builtin_source_clear(tree, selected_call):
    names = {
        "__builtins__",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
        "__import__",
        "exec",
        "eval",
    }
    selected_func = selected_call.func
    return not any(
        _fixed_eval_name_hazard(item, selected_func, names)
        or _fixed_eval_import_hazard(item, names)
        or _fixed_eval_attribute_hazard(item)
        for item in ast.walk(tree)
    )


@lru_cache(maxsize=512)
def _reference_ast_for_bytes(raw: bytes):
    """Read-only reference AST parse cached strictly by immutable source bytes."""
    return ast.parse(raw)


def _ast_scalar_or_list_match(parsed, captured, pending) -> bool:
    kind = type(parsed)
    if kind is list:
        if len(parsed) != len(captured):
            return False
        pending.extend(zip(parsed, captured))
        return True
    if kind is float or kind is complex:
        return repr(parsed) == repr(captured)
    return parsed == captured


def _ast_values_match(pv, cv, pending, ast_cls, list_cls) -> bool:
    if pv is cv:
        return True
    pk = type(pv)
    if pk is not type(cv):
        return False
    if pk is list_cls:
        if len(pv) != len(cv):
            return False
        pending.extend(zip(pv, cv))
        return True
    if isinstance(pv, ast_cls):
        pending.append((pv, cv))
        return True
    if pk is float or pk is complex:
        return repr(pv) == repr(cv)
    return pv == cv


def _ast_node_fields_match(
    parsed, captured, pending, missing, ast_cls, list_cls
) -> bool:
    fields, attrs = parsed._fields, parsed._attributes
    if fields != captured._fields or attrs != captured._attributes:
        return False
    p_dict, c_dict = parsed.__dict__, captured.__dict__
    for name in fields:
        pv, cv = p_dict.get(name, missing), c_dict.get(name, missing)
        if pv is not cv and not _ast_values_match(pv, cv, pending, ast_cls, list_cls):
            return False
    for name in attrs:
        pv, cv = p_dict.get(name, missing), c_dict.get(name, missing)
        if pv != cv or type(pv) is not type(cv):
            return False
    return True


def _ast_matches_source(raw, tree):
    """Compare the parsed snapshot without serializing either AST."""
    try:
        parsed_root = (
            _reference_ast_for_bytes(raw)
            if isinstance(raw, bytes) and len(raw) <= 1_000_000
            else ast.parse(raw)
        )
        pending, missing, ast_cls, list_cls = (
            [(parsed_root, tree)],
            object(),
            ast.AST,
            list,
        )
        while pending:
            parsed, captured = pending.pop()
            if parsed is captured:
                continue
            if type(parsed) is not type(captured):
                return False
            if isinstance(parsed, ast_cls):
                if not _ast_node_fields_match(
                    parsed, captured, pending, missing, ast_cls, list_cls
                ):
                    return False
            elif not _ast_scalar_or_list_match(parsed, captured, pending):
                return False
        return True
    except (SyntaxError, ValueError, TypeError, RecursionError, MemoryError):
        return False
