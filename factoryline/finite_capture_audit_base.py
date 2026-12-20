"""Lower-layer helpers re-exported by :mod:`factoryline.finite_capture`."""

import ast
from . import _fresh_tree_index
from . import import_context_audit_base as import_context
from collections import defaultdict
from .late_binding_audit_base import _late_module
from functools import lru_cache
import hashlib
import re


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


def _finite_membership_reference(use, parent):
    if not isinstance(parent, ast.Compare) or use not in parent.comparators:
        return False
    index = parent.comparators.index(use)
    return isinstance(parent.ops[index], (ast.In, ast.NotIn))


def _finite_container_reference(use, parent, parents):
    if not isinstance(parent, ast.Starred):
        return False
    container = parents.get(id(parent))
    return isinstance(container, ast.Set) and parent.value is use


def _finite_call_reference(use, parent):
    if not isinstance(parent, ast.Call) or use not in parent.args or parent.keywords:
        return False
    target = parent.func
    if not isinstance(target, ast.Attribute):
        return False
    if target.attr == "intersection" and isinstance(
        target.value, (ast.Set, ast.SetComp)
    ):
        return True
    return (
        target.attr == "join"
        and isinstance(target.value, ast.Constant)
        and type(target.value.value) is str
    )


def finite_domain_reference_allowed(
    path, use, tail, capture_path, capture_name, capture, parents
):
    """Allow only modeled finite-domain capture and read shapes."""
    parent = parents.get(id(use))
    if not tail and path == capture_path and use is capture_name:
        return parent is capture and capture.args[0] is use
    if tail:
        return False
    return (
        _finite_membership_reference(use, parent)
        or _finite_container_reference(use, parent, parents)
        or _finite_call_reference(use, parent)
    )


def _finite_capture_decorator(function, aliases, audit):
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if len(function.decorator_list) != 1 or len(function.args.args) != 1:
        return None
    decorator = function.decorator_list[0]
    if not isinstance(decorator, ast.Call) or len(decorator.args) != 2:
        return None
    if (
        decorator.keywords
        or audit._resolved_ast_name(decorator.func, aliases)
        != "pytest.mark.parametrize"
    ):
        return None
    return decorator


def _finite_capture_parameter(function, decorator):
    if len(function.args.args) != 1 or len(decorator.args) != 2:
        return None
    if (
        not isinstance(decorator.args[0], ast.Constant)
        or type(decorator.args[0].value) is not str
        or function.args.args[0].arg != decorator.args[0].value
    ):
        return None
    return decorator.args[0].value


def _finite_sorted_capture(capture, integrity):
    if not isinstance(capture, ast.Call) or not isinstance(capture.func, ast.Name):
        return None
    if capture.func.id != "sorted" or len(capture.args) != 1 or capture.keywords:
        return None
    if integrity._builtin_repr_names_shadowed(capture, {"sorted"}):
        return None
    return capture


def finite_template_capture_shape(function, aliases, audit, integrity):
    """Recognize one pytest parameter capturing a sorted finite domain."""
    decorator = _finite_capture_decorator(function, aliases, audit)
    if decorator is None:
        return None
    parameter = _finite_capture_parameter(function, decorator)
    if parameter is None:
        return None
    capture = decorator.args[1]
    capture = _finite_sorted_capture(capture, integrity)
    return (parameter, capture) if capture is not None else None


class _FiniteInputCapture:
    def finite_template_inputs(self):
        """Build source-hashed finite-template witnesses only when snapshots, parameter domains, call sites, and template hashes are complete."""
        if not self.snapshot_complete:
            return {}
        rows = {}
        for path, tree in self.trees.items():
            for function in tree.body:
                profile = self._finite_template_profile(path, function)
                if profile is None:
                    continue
                parameter, capture, domain_path, domain_name, domain, values = profile
                calls = self._finite_template_exec_calls(function)
                if not calls:
                    continue
                for call in calls:
                    template_node = call.args[0]
                    program_proof = finite_template_program_hashes(
                        template_node, parameter, values
                    )
                    if program_proof is None:
                        continue
                    _, program_hashes = program_proof
                    rows[path, call.lineno, call.col_offset] = {
                        "schema": "factory.finite-template-input.v1",
                        "disposition": "PROVEN_FINITE_TEMPLATE_INPUT",
                        "hypothesis": "ARGUMENT_CODE_INJECTION",
                        "input_effect": "FINITE_SOURCE_TEMPLATE_INPUT",
                        "runtime_assurance": "INCOMPLETE",
                        "execution_effects": "UNASSESSED",
                        "target_execution": "not_performed",
                        "source_path": path.relative_to(self.root).as_posix(),
                        "source_sha256": self.inventory[path],
                        "capture_path": path.relative_to(self.root).as_posix(),
                        "capture_sha256": self.inventory[path],
                        "capture_span": self._finite_span(capture),
                        "domain_path": domain_path.relative_to(self.root).as_posix(),
                        "domain_sha256": self.inventory[domain_path],
                        "domain_span": self._finite_span(domain),
                        "call_span": self._finite_span(call),
                        "template_span": self._finite_span(template_node),
                        "template_sha256": hashlib.sha256(
                            ast.dump(template_node, include_attributes=False).encode()
                        ).hexdigest(),
                        "domain_size": len(values),
                        "program_hashes": program_hashes,
                        "scope_profile": "pytest-collection-finite-parameter",
                    }
        return rows if self.snapshot_complete else {}

    def _finite_template_profile(self, path, function):
        candidate = finite_template_capture_shape(
            function, self.aliases[path], self.audit, self.integrity
        )
        if candidate is None:
            return None
        parameter_name, capture = candidate
        if (
            not self._finite_pytest_provider_closed(path)
            or not self._provider_is_unmodified("builtins", {"sorted", "exec"})
            or not self._finite_module_initializer_safe(self.trees[path])
        ):
            return None
        if not isinstance(capture.args[0], ast.Name):
            return None
        name = capture.args[0].id
        origin = self.resolve(path, (name,))
        if (
            not origin
            or origin[0] != "value"
            or origin[3]
            or (path, name) in self.blocked
        ):
            return None
        domain_path, domain_name = origin[1:3]
        if not self._finite_module_initializer_safe(self.trees[domain_path]):
            return None
        domain = self.objects.get((domain_path, domain_name))
        declaration = self._finite_domain_declaration(domain_path, domain_name, domain)
        values = self._finite_domain_values(domain)
        if (
            not declaration
            or values is None
            or not self._finite_domain_uses(
                domain_path, domain_name, path, capture.args[0], capture
            )
        ):
            return None
        if not self._finite_function_closed(path, function, parameter_name):
            return None
        return (
            parameter_name,
            capture,
            domain_path,
            domain_name,
            declaration,
            values,
        )

    def _finite_domain_declaration(self, path, name, value):
        binding = self._unique_name_assignment(self.trees[path], name)
        target = (
            binding.targets[0]
            if isinstance(binding, ast.Assign) and len(binding.targets) == 1
            else binding.target
            if isinstance(binding, ast.AnnAssign)
            else None
        )
        return (
            value
            if isinstance(value, ast.Set)
            and (path, name) not in self.blocked
            and isinstance(binding, (ast.Assign, ast.AnnAssign))
            and binding.value is value
            and isinstance(target, ast.Name)
            and target.id == name
            else None
        )

    def _finite_domain_values(self, domain):
        if not isinstance(domain, ast.Set) or not 1 <= len(domain.elts) <= 64:
            return None
        if any(
            not isinstance(node, ast.Constant) or type(node.value) is not str
            for node in domain.elts
        ):
            return None
        values = [node.value for node in domain.elts]
        return sorted(values) if len(set(values)) == len(values) else None

    def _finite_domain_uses(
        self, domain_path, domain_name, capture_path, capture_name, capture
    ):
        refs = self.refs.get(("value", domain_path, domain_name), [])
        if not refs or any(
            source == domain_path and symbol in {None, domain_name}
            for source, symbol in self.unmodeled_imports
        ):
            return False
        return all(
            finite_domain_reference_allowed(
                path, use, tail, capture_path, capture_name, capture, self.parents
            )
            for path, use, tail in refs
        )

    def _finite_function_closed(self, path, function, parameter_name):
        return not (
            self.refs.get(("function", path, function.name))
            or any(
                source == path and symbol in {None, function.name}
                for source, symbol in self.unmodeled_imports
            )
            or any(
                item == (path, function.name) or item == (path, None)
                for view in self.imports.values()
                for item in view.values()
            )
            or any(
                argument.arg == parameter_name
                for statement in function.body
                for argument in ast.walk(statement)
                if isinstance(argument, ast.arg)
            )
            or any(
                parameter_name in self.audit._bound_names(statement)
                for statement in function.body
            )
        )

    def _finite_template_exec_calls(self, function):
        calls = [
            node
            for node in self._walk(function)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "exec"
        ]
        if not 1 <= len(calls) <= 64:
            return None
        for call in calls:
            if (
                not call.args
                or not isinstance(call.args[0], ast.JoinedStr)
                or self.integrity._builtin_repr_names_shadowed(call, {"exec"})
            ):
                return None
        return calls

    @staticmethod
    def _finite_span(node):
        return [
            getattr(node, name, None)
            for name in ("lineno", "col_offset", "end_lineno", "end_col_offset")
        ]


def _fixed_literal_value(node):
    literal_types = (str, bytes, int, float, complex, bool, type(None), type(Ellipsis))
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Constant):
            if type(current.value) not in literal_types:
                return False
        elif isinstance(current, ast.UnaryOp):
            if (
                not isinstance(current.op, (ast.UAdd, ast.USub))
                or not isinstance(current.operand, ast.Constant)
                or type(current.operand.value) not in {int, float, complex}
            ):
                return False
            stack.append(current.operand)
        elif isinstance(current, ast.Dict):
            if any(key is None for key in current.keys):
                return False
            stack.extend(ast.iter_child_nodes(current))
        elif isinstance(current, (ast.List, ast.Tuple, ast.Set, ast.Load)):
            stack.extend(ast.iter_child_nodes(current))
        else:
            return False
    try:
        ast.literal_eval(node)
    except (
        ValueError,
        TypeError,
        SyntaxError,
        MemoryError,
        RecursionError,
        OverflowError,
    ):
        return False
    return True


def _finite_eval_domain(cursor, call):
    if cursor is None:
        return None
    generator = cursor.generators[0]
    if (
        generator.is_async
        or generator.ifs
        or not isinstance(generator.target, ast.Tuple)
        or not all(isinstance(n, ast.Name) for n in generator.target.elts)
        or not isinstance(generator.iter, (ast.List, ast.Tuple))
        or not 1 <= len(generator.iter.elts) <= 64
    ):
        return None
    names = [n.id for n in generator.target.elts]
    if len(set(names)) != len(names) or call.args[0].id not in names:
        return None
    target = generator.target.elts[names.index(call.args[0].id)]
    if any(
        n.id == target.id and n is not target and n is not call.args[0]
        for n in ast.walk(cursor)
        if isinstance(n, ast.Name)
    ):
        return None
    programs = []
    for row in generator.iter.elts:
        if (
            not isinstance(row, (ast.Tuple, ast.List))
            or len(row.elts) != len(names)
            or not _fixed_literal_value(row)
        ):
            return None
        value = row.elts[names.index(target.id)]
        if (
            not isinstance(value, ast.Constant)
            or type(value.value) is not str
            or len(value.value) > 4096
        ):
            return None
        try:
            expression = ast.parse(value.value, mode="eval")
        except (SyntaxError, ValueError, RecursionError):
            return None
        allowed = (
            ast.Expression,
            ast.Name,
            ast.Subscript,
            ast.Tuple,
            ast.List,
            ast.Load,
            ast.Constant,
            ast.BinOp,
            ast.BitOr,
        )
        if any(not isinstance(n, allowed) for n in ast.walk(expression)):
            return None
        programs.append(value.value)
    return generator.iter, programs


def _finite_template_program_hash(program, value):
    import keyword

    if (
        not isinstance(value, str)
        or not value.isidentifier()
        or keyword.iskeyword(value)
    ):
        return None
    try:
        if len(program.encode("utf-8")) > 4096:
            return None
        tree = ast.parse(program, mode="exec")
    except (SyntaxError, ValueError, MemoryError, RecursionError, UnicodeError):
        return None
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.AsyncFunctionDef):
        return None
    function = tree.body[0]
    args = function.args
    if (
        function.decorator_list
        or args.posonlyargs
        or len(args.args) != 1
        or args.args[0].arg != value
        or args.vararg is not None
        or args.kwonlyargs
        or args.kwarg is not None
        or args.defaults
        or args.kw_defaults
        or not isinstance(function.returns, ast.Constant)
        or function.returns.value is not None
        or len(function.body) != 1
        or not isinstance(function.body[0], ast.Pass)
    ):
        return None
    args.args[0].arg = "FINITE_PARAMETER"
    return hashlib.sha256(program.encode("utf-8")).hexdigest(), ast.dump(
        tree, include_attributes=False
    )


def _source_built_ast_scope(node, parents):
    current = parents.get(node)
    while current is not None and not isinstance(
        current, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        current = parents.get(current)
    return current


def _source_built_ast_builder(tree, builder, sink, parents):
    if (
        not isinstance(builder, ast.FunctionDef)
        or builder.decorator_list
        or ast.unparse(builder.returns) != "t.Callable[..., tuple[str, str]]"
    ):
        return False

    def name(item):
        return ast.unparse(item.func) if isinstance(item, ast.Call) else ""

    calls = [item for item in ast.walk(tree) if isinstance(item, ast.Call)]
    helper_calls = [item for item in calls if name(item).endswith("_get_func_code")]
    compile_calls = [item for item in calls if name(item) == "compile"]
    if (
        len(helper_calls) != 1
        or len(compile_calls) != 1
        or _source_built_ast_scope(helper_calls[0], parents) is not builder
        or not isinstance(helper_calls[0].func, ast.Attribute)
        or ast.unparse(helper_calls[0]) != "self._get_func_code(code, func_ast.name)"
        or not isinstance(helper_calls[0], ast.Call)
        or helper_calls[0]
        not in [item for item in ast.walk(builder) if isinstance(item, ast.Call)]
        or not isinstance(parents.get(helper_calls[0]), ast.Return)
        or parents[helper_calls[0]].value is not helper_calls[0]
    ):
        return False
    compiled = compile_calls[0]
    if (
        _source_built_ast_scope(compiled, parents) is not builder
        or ast.unparse(compiled) != "compile(module, '<werkzeug routing>', 'exec')"
        or not isinstance(compiled.args[0], ast.Name)
        or compiled.args[0].id != "module"
        or not isinstance(parents.get(compiled), ast.Assign)
        or len(parents[compiled].targets) != 1
        or not isinstance(parents[compiled].targets[0], ast.Name)
        or parents[compiled].targets[0].id != "code"
    ):
        return False
    if not any(
        isinstance(item, ast.Assign)
        and len(item.targets) == 1
        and isinstance(item.targets[0], ast.Name)
        and item.targets[0].id == "module"
        and ast.unparse(item.value) == "ast.parse('')"
        for item in ast.walk(builder)
    ):
        return False
    if not any(
        isinstance(item, ast.Assign)
        and isinstance(item.targets[0], ast.Attribute)
        and ast.unparse(item.targets[0]) == "module.body"
        and ast.unparse(item.value) == "[func_ast]"
        for item in ast.walk(builder)
        if isinstance(item, ast.Assign) and len(item.targets) == 1
    ):
        return False
    if not any(
        isinstance(item, ast.Assign)
        and isinstance(item.targets[0], ast.Name)
        and item.targets[0].id == "func_ast"
        and ast.unparse(item.value) == "_prefix_names('def _(): pass', ast.FunctionDef)"
        for item in ast.walk(builder)
        if isinstance(item, ast.Assign) and len(item.targets) == 1
    ):
        return False
    if not _source_built_ast_effects_closed(tree, builder, sink, parents):
        return False
    if not _source_built_ast_owned_values(builder, compiled, parents):
        return False
    return True


def _source_built_ast_owned_values(builder, compiled, parents):
    """Keep generated code and its AST inputs under one closed set of writes."""
    writes = [
        item
        for item in ast.walk(builder)
        if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))
    ]

    def targets(statement):
        if isinstance(statement, ast.Assign):
            return statement.targets
        if isinstance(statement, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            return [statement.target]
        return []

    def name_writes(name):
        return [
            statement
            for statement in writes
            if any(
                isinstance(target, ast.Name) and target.id == name
                for target in targets(statement)
            )
        ]

    def exact_name_write(name, value):
        found = name_writes(name)
        return len(found) == 1 and ast.unparse(found[0].value) == value

    if not (
        exact_name_write("code", "compile(module, '<werkzeug routing>', 'exec')")
        and name_writes("code")[0].value is compiled
        and exact_name_write("module", "ast.parse('')")
        and exact_name_write(
            "func_ast", "_prefix_names('def _(): pass', ast.FunctionDef)"
        )
    ):
        return False

    return _source_built_ast_owned_mutations_closed(writes, compiled)


def _source_built_ast_owned_mutations_closed(writes, compiled):
    """Close writes and aliases over the owned generated AST objects."""
    observed = _source_built_ast_observed_writes(writes)
    allowed = {
        "module.body": 1,
        "func_ast.name": 1,
        "func_ast.args.kwarg": 1,
        "func_ast.body": 1,
    }
    if observed is None or observed != allowed:
        return False
    return _source_built_ast_aliases_closed(writes, compiled)


def _source_built_ast_targets(statement):
    if isinstance(statement, ast.Assign):
        return statement.targets
    if isinstance(statement, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return [statement.target]
    return []


def _source_built_ast_observed_writes(writes):
    observed = {}
    for statement in writes:
        for root in _source_built_ast_targets(statement):
            for target in ast.walk(root):
                if isinstance(target, ast.Attribute) and isinstance(
                    target.ctx, (ast.Store, ast.Del)
                ):
                    text = ast.unparse(target)
                    if text.startswith(("module", "func_ast")):
                        observed[text] = observed.get(text, 0) + 1
                if isinstance(target, ast.Subscript) and isinstance(
                    target.ctx, (ast.Store, ast.Del)
                ):
                    if any(
                        isinstance(part, ast.Name)
                        and part.id in {"module", "func_ast", "code"}
                        for part in ast.walk(target.value)
                    ):
                        return None
    return observed


def _source_built_ast_aliases_closed(writes, compiled):
    # Reject copied aliases of owned objects. Their later mutation or use in a
    # different call would otherwise escape the local write inventory.
    for statement in writes:
        value = getattr(statement, "value", None)
        if value is None:
            continue
        owned_loads = {
            item.id
            for item in ast.walk(value)
            if isinstance(item, ast.Name)
            and isinstance(item.ctx, ast.Load)
            and item.id in {"module", "func_ast", "code"}
        }
        if owned_loads and not (
            statement.value is compiled
            or isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and ast.unparse(statement.targets[0]) == "module.body"
            and ast.unparse(value) == "[func_ast]"
        ):
            return False
    return True


def _source_built_ast_initial_mutations_closed(tree):
    module_ast_imports = [
        item
        for item in tree.body
        if isinstance(item, ast.Import)
        and any(alias.name == "ast" and alias.asname is None for alias in item.names)
    ]
    if len(module_ast_imports) != 1:
        return False
    if any(
        isinstance(item, ast.Name)
        and item.id in {"ast", "compile", "exec"}
        and isinstance(item.ctx, (ast.Store, ast.Del))
        for item in ast.walk(tree)
    ):
        return False
    if any(
        isinstance(item, ast.Attribute)
        and item.attr
        in {
            "parse",
            "walk",
            "FunctionDef",
            "arg",
            "Call",
            "Name",
            "Constant",
            "Load",
            "Return",
            "Tuple",
            "JoinedStr",
            "If",
        }
        and isinstance(item.ctx, (ast.Store, ast.Del))
        for item in ast.walk(tree)
    ):
        return False
    if any(
        isinstance(item, ast.Attribute)
        and isinstance(item.ctx, (ast.Store, ast.Del))
        and (
            isinstance(item.value, ast.Name)
            and item.value.id == "ast"
            or isinstance(item.value, ast.Name)
            and item.value.id == "func_ast"
            and item.attr not in {"name", "args", "body"}
            or isinstance(item.value, ast.Name)
            and item.value.id == "module"
            and item.attr != "body"
            or isinstance(item.value, ast.Name)
            and item.value.id == "ret"
            and item.attr != "args"
        )
        for item in ast.walk(tree)
    ):
        return False
    return True


def _source_built_ast_prefix_closed(tree):
    prefix = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.FunctionDef) and item.name == "_prefix_names"
    ]
    expected_prefix = ast.parse('''
def _prefix_names(src: str, expected_type: type[_ASTT]) -> _ASTT:
    """ast parse and prefix names with `.` to avoid collision with user vars"""
    tree: ast.AST = ast.parse(src).body[0]
    if isinstance(tree, ast.Expr):
        tree = tree.value
    if not isinstance(tree, expected_type):
        raise TypeError(f"AST node is of type {type(tree).__name__}, not {expected_type.__name__}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            node.id = f".{node.id}"
    return tree
''').body[0]
    if len(prefix) != 1 or ast.dump(prefix[0], include_attributes=False) != ast.dump(
        expected_prefix, include_attributes=False
    ):
        return False
    prefix_calls = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and ast.unparse(item.func) == "_prefix_names"
    ]
    expected_prefix_calls = {
        "_prefix_names(_IF_KWARGS_URL_ENCODE_CODE, ast.If)",
        "_prefix_names('q', ast.Name)",
        "_prefix_names('params', ast.Name)",
        "_prefix_names(_CALL_CONVERTER_CODE_FMT.format(elem=elem), ast.Call)",
        "_prefix_names('def _(): pass', ast.FunctionDef)",
    }
    if (
        len(prefix_calls) != len(expected_prefix_calls)
        or {ast.unparse(item) for item in prefix_calls} != expected_prefix_calls
    ):
        return False
    return True


def _source_built_ast_builder_conforms(tree, builder, parents):
    nested = [item for item in builder.body if isinstance(item, ast.FunctionDef)]
    if {item.name for item in nested} != {"_convert", "_parts", "_join"} or len(
        nested
    ) != 3:
        return False
    if any(
        item.decorator_list
        or item.args.defaults
        or item.args.kw_defaults
        or item.args.kwarg is not None
        or item.args.vararg is not None
        or not _source_built_ast_annotations_static(item)
        for item in nested
    ):
        return False
    body_assignments = [
        item
        for item in ast.walk(builder)
        if isinstance(item, ast.Assign)
        and len(item.targets) == 1
        and isinstance(item.targets[0], ast.Name)
        and item.targets[0].id == "body"
    ]
    if len(body_assignments) != 2 or {
        ast.unparse(item) for item in body_assignments
    } != {
        "body = []",
        "body = [_IF_KWARGS_URL_ENCODE_AST]",
    }:
        return False
    if not any(
        isinstance(item, ast.Assign)
        and len(item.targets) == 1
        and isinstance(item.targets[0], ast.Attribute)
        and ast.unparse(item.targets[0]) == "func_ast.body"
        and ast.unparse(item.value) == "body"
        for item in ast.walk(builder)
    ):
        return False
    if not any(
        isinstance(item, ast.Assign)
        and len(item.targets) == 1
        and isinstance(item.targets[0], ast.Attribute)
        and ast.unparse(item.targets[0]) == "func_ast.args.kwarg"
        and ast.unparse(item.value) == "ast.arg('.kwargs', None)"
        for item in ast.walk(builder)
    ):
        return False
    if not any(
        isinstance(item, ast.Assign)
        and len(item.targets) == 1
        and isinstance(item.targets[0], ast.Attribute)
        and ast.unparse(item.targets[0]) == "func_ast.name"
        and ast.unparse(item.value) == "f'<builder:{self.rule!r}>'"
        for item in ast.walk(builder)
    ):
        return False
    generated_defaults = [
        item
        for item in ast.walk(builder)
        if isinstance(item, ast.Call)
        and ast.unparse(item.func) == "func_ast.args.defaults.append"
    ]
    if (
        len(generated_defaults) != 1
        or ast.unparse(generated_defaults[0])
        != "func_ast.args.defaults.append(ast.Constant(''))"
    ):
        return False
    generated_args = [
        item
        for item in ast.walk(builder)
        if isinstance(item, ast.Call)
        and ast.unparse(item.func) == "func_ast.args.args.append"
    ]
    if {ast.unparse(item) for item in generated_args} != {
        "func_ast.args.args.append(ast.arg('.self', None))",
        "func_ast.args.args.append(ast.arg(arg, None))",
    } or len(generated_args) != 2:
        return False
    return True


def _source_built_ast_workspace_contract(tree, builder, parents):
    for global_name in {"_IF_KWARGS_URL_ENCODE_AST", "_URL_ENCODE_AST_NAMES"}:
        writes = [
            item
            for item in ast.walk(tree)
            if isinstance(item, ast.Name)
            and item.id == global_name
            and isinstance(item.ctx, (ast.Store, ast.Del))
        ]
        if len(writes) != 1 or not isinstance(parents.get(writes[0]), ast.Assign):
            return False
    parse_calls = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and ast.unparse(item.func) == "ast.parse"
    ]
    if {ast.unparse(item) for item in parse_calls} != {
        "ast.parse(src)",
        "ast.parse('')",
    } or len(parse_calls) != 2:
        return False
    if (
        len(
            [
                item
                for item in ast.walk(tree)
                if isinstance(item, ast.Call)
                and isinstance(item.func, ast.Name)
                and item.func.id == "exec"
            ]
        )
        != 1
    ):
        return False
    if (
        len(
            [
                item
                for item in ast.walk(tree)
                if isinstance(item, ast.FunctionDef) and item.name == "_get_func_code"
            ]
        )
        != 1
    ):
        return False
    if any(
        isinstance(item, ast.Attribute)
        and item.attr in {"_get_func_code", "_compile_builder"}
        and isinstance(item.ctx, (ast.Store, ast.Del))
        for item in ast.walk(tree)
    ):
        return False
    return True


def _source_built_ast_effects_closed(tree, builder, sink, parents):
    if not _source_built_ast_declaration_contract(tree):
        return False
    if not _source_built_ast_workspace_contract(tree, builder, parents):
        return False
    if not _source_built_ast_constants(tree, builder, parents):
        return False
    if not _source_built_ast_builder_conforms(tree, builder, parents):
        return False
    nested = [item for item in builder.body if isinstance(item, ast.FunctionDef)]
    if any(
        isinstance(item, ast.Call)
        and ast.unparse(item.func) == "ast.parse"
        and _source_built_ast_scope(item, parents) in {builder, *nested}
        and ast.unparse(item) != "ast.parse('')"
        for item in ast.walk(builder)
    ):
        return False
    builder_scopes = {builder, *nested}
    for item in ast.walk(builder):
        if (
            isinstance(item, ast.Call)
            and _source_built_ast_scope(item, parents) in builder_scopes
        ):
            callee = ast.unparse(item.func)
            if callee in {"compile", "self._get_func_code"}:
                continue
            if callee not in {
                "_parts",
                "_join",
                "body.append",
                "_prefix_names",
                "ast.parse",
                "ast.walk",
                "ast.arg",
                "func_ast.args.args.append",
                "func_ast.args.defaults.append",
                "ast.Constant",
                "ast.Name",
                "ast.Load",
                "ast.JoinedStr",
                "ast.Return",
                "ast.Tuple",
                "str",
                "quote",
                "self._converters[data].to_url",
                "_CALL_CONVERTER_CODE_FMT.format",
                "_convert",
                "len",
                "isinstance",
                "opl.append",
                "ret.append",
                "url_parts.extend",
            }:
                return False
    return True


def _source_built_ast_declaration_contract(tree):
    return _source_built_ast_initial_mutations_closed(
        tree
    ) and _source_built_ast_prefix_closed(tree)


def _source_built_ast_annotations_static(function):
    allowed = (
        ast.Name,
        ast.Attribute,
        ast.Subscript,
        ast.Tuple,
        ast.Constant,
        ast.Load,
    )
    annotations = [
        arg.annotation
        for arg in (
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        )
        if arg.annotation is not None
    ]
    annotations.extend(
        item
        for item in (function.args.vararg, function.args.kwarg)
        if item is not None
        for item in (item.annotation,)
    )
    annotations.extend(item for item in (function.returns,) if item is not None)
    return all(
        all(isinstance(node, allowed) for node in ast.walk(annotation))
        for annotation in annotations
    )


def _source_built_ast_constants(tree, builder, parents):
    values = {}
    for item in tree.body:
        if (
            isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
        ):
            try:
                values[item.targets[0].id] = ast.literal_eval(item.value)
            except (ValueError, TypeError):
                pass
    if values.get("_CALL_CONVERTER_CODE_FMT") != "self._converters[{elem!r}].to_url()":
        return False
    expected = (
        "if kwargs:\n"
        "    params = self._encode_query_vars(kwargs)\n"
        '    q = "?" if params else ""\n'
        "else:\n"
        '    q = params = ""\n'
    )
    if values.get("_IF_KWARGS_URL_ENCODE_CODE") != expected:
        return False
    if (
        len(
            [
                item
                for item in tree.body
                if isinstance(item, ast.Assign)
                and len(item.targets) == 1
                and isinstance(item.targets[0], ast.Name)
                and item.targets[0].id == "_CALL_CONVERTER_CODE_FMT"
            ]
        )
        != 1
    ):
        return False
    rule_re = next(
        (
            item
            for item in tree.body
            if isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
            and item.targets[0].id == "_part_re"
        ),
        None,
    )
    if (
        rule_re is None
        or not isinstance(rule_re.value, ast.Call)
        or ast.unparse(rule_re.value.func) != "re.compile"
    ):
        return False
    pattern = rule_re.value.args[0] if rule_re.value.args else None
    if (
        not isinstance(pattern, ast.Constant)
        or type(pattern.value) is not str
        or not re.search(r"\(\?P<variable>\[a-zA-Z_\]\[a-zA-Z0-9_\]\*\)", pattern.value)
    ):
        return False
    return True


def _finite_template_piece(item, parameter):
    if isinstance(item, ast.Constant) and type(item.value) is str:
        return True, item.value, False
    if (
        isinstance(item, ast.FormattedValue)
        and isinstance(item.value, ast.Name)
        and item.value.id == parameter
        and item.conversion == -1
        and item.format_spec is None
    ):
        return True, None, True
    return False, None, False


def _finite_template_skeleton(template, parameter, values):
    if not isinstance(template, ast.JoinedStr) or not isinstance(parameter, str):
        return None
    pieces, holes = [], 0
    for item in template.values:
        valid, piece, is_hole = _finite_template_piece(item, parameter)
        if not valid:
            return None
        pieces.append(piece)
        holes += is_hole
    if holes != 1 or not 1 <= len(values) <= 64:
        return None
    return pieces


def _finite_template_hash_rows(pieces, values):
    hashes, skeleton = [], None
    for value in values:
        program = "".join(value if part is None else part for part in pieces)
        result = _finite_template_program_hash(program, value)
        if result is None or (skeleton is not None and result[1] != skeleton):
            return None
        hashes.append(result[0])
        skeleton = result[1]
    return hashlib.sha256(skeleton.encode()).hexdigest(), hashes


def finite_template_program_hashes(template, parameter, values):
    """Hash every bounded rendering after checking one fixed async-function grammar."""
    pieces = _finite_template_skeleton(template, parameter, values)
    if pieces is None:
        return None
    return _finite_template_hash_rows(pieces, values)
