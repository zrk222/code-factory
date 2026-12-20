"""Lower-layer helpers re-exported by :mod:`factoryline.credential_role_constructor_provider`."""

import ast
from collections import deque
import hashlib
import copy
from pathlib import Path
from types import FunctionType, MethodType
from .finite_capture_audit_base import _ast_matches_source
from .review_audits_base import _name, _resolved_ast_name
from . import finite_capture_audit_base as finite_capture, import_context_audit_base
from .finite_capture_audit_base import _provider_paths
from .database_context_audit import (
    _db_python_flask_mutated as _db_python_flask_mutated,
    _db_python_model_assumptions as _db_python_model_assumptions,
)
from dataclasses import dataclass, field as dataclass_field
from .finite_capture_audit_base import finite_provider_mutation_index
from urllib.parse import urlsplit
import json


def unresolved(reason):
    """Create an unresolved member-read result with no read records and the supplied explanation."""
    return {"reads": [], "unresolved_reason": reason}


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _binds(node, name):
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
    from .import_context_audit_base import epoch_binding_occurrences

    statements, rows = epoch_binding_occurrences(statements, name, per_pass_facts)
    if rows is not None:
        return list(rows)
    return _binding_occurrence_events(statements, name, per_pass_facts=per_pass_facts)


def _binding_occurrence_events(statements, name, *, per_pass_facts=None):
    """Retain raw traversal and the explicit per-pass structural event cache."""
    from .import_context_audit_base import binding_walker_epoch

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


def function_bindings(function, name, audit):
    """Return local binding statements unless a function parameter already shadows the requested name."""
    args = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
    args.extend(item for item in (function.args.vararg, function.args.kwarg) if item)
    if any(argument.arg == name for argument in args):
        return None

    return binding_statements(function.body, name)


def binding_statements(statements, name):
    """Return top-level statements that bind the requested name."""
    return [s for s in statements if binding_occurrences([s], name)]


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


class SourceSnapshotIndex:
    """Lazily bind used ASTs to producer-owned source bytes and inventory hashes."""

    def __init__(self, root, snapshots, source_bytes, inventory):
        self.root = Path(root)
        self.snapshots, self.source_bytes, self.inventory = (
            snapshots,
            source_bytes,
            inventory,
        )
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
        signature = (
            self.inventory.get(path),
            getattr(tree, "_oracle_source_sha256", None),
        )
        cached = self._validation_inputs.get(path)
        if cached and cached[0] is tree and cached[1] is raw and cached[2] == signature:
            return self.validated[path]
        digest = hashlib.sha256(raw).hexdigest() if isinstance(raw, bytes) else None
        valid = self._matches_snapshot(path, tree, raw, digest)
        self.validated[path] = valid
        self._validation_inputs[path] = tree, raw, signature
        self.parents.pop(path, None)
        if valid:
            from .security_effect_audit import _direct_ast_children

            parents_map = {}
            queue = deque([tree])
            while queue:
                node = queue.popleft()
                for child in _direct_ast_children(node):
                    parents_map[id(child)] = node
                    queue.append(child)
            self.parents[path] = parents_map
        return valid

    def _matches_snapshot(self, path, tree, raw, digest):
        if not (
            self.bounded
            and isinstance(tree, ast.Module)
            and isinstance(raw, bytes)
            and len(raw) <= 1_000_000
            and self.inventory.get(path) == digest
            and getattr(tree, "_oracle_source_sha256", None) == digest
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


def _presentation_provider_shadow(expression, name, source, path, audit):
    """An enclosing lexical binder prevents credit for a module import."""
    current, parents = expression, source.parents[path]
    while (current := parents.get(id(current))) is not None:
        if (
            isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function_bindings(current, name, audit) != []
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


_FUNCTION = object()


_BOUND_METHOD = object()


_PROVIDER = object()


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
    from .import_context_audit_base import provider_walk
    from .runtime_integrity_audit_base import _conditional_module_name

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
    return not any(
        str(path).lower().endswith(".py")
        and (
            Path(path) not in index.source_bytes
            or index.source_bytes[Path(path)] != raw
        )
        for path, raw in sources.items()
    )


def _terminal_provider_mutated(
    nodes, audit, canonical, path, local_binding, package, readonly_argument
):
    aliases = import_context_audit_base._shell_import_aliases(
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
    from .import_context_audit_base import provider_inputs

    parents, bindings = provider_inputs(nodes)
    mutations = set()
    receiver_facts = {} if readonly_argument is None else None
    # The validated outer inventory owns the full closure; avoid rewalking foreign sources.
    finite_capture._provider_mutation_facts(
        nodes,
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
    from .import_context_audit_base import provider_inputs, provider_registry_possible

    if not provider_registry_possible(nodes, aliases, audit, _REGISTRY_PATH_HELPERS):
        return False
    parents, bindings = provider_inputs(nodes)
    for node in nodes:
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


def _overlaps(provider, root):
    return provider == root or provider.startswith(root + ".")


DYNAMIC_HOOKS = set(
    "__getattr__ __getattribute__ __setattr__ __delattr__ __dict__ __mro__ __bases__".split()
)


def _receiver(method):
    args = [*method.args.posonlyargs, *method.args.args]
    return args[0].arg if args else None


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


def _presentation_assignment_name(node):
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
    elif isinstance(node, ast.AnnAssign):
        target = node.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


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


def helper_epochs_valid(epochs):
    """Check that cached helper epochs still match the current helper snapshots."""
    return all(
        snapshot is not None and _same_helper_epoch(_helper_snapshot(epoch), snapshot)
        for epoch, snapshot in epochs.values()
    )


def _view(imports, classes):
    return (copy.deepcopy(imports), {key: id(value) for key, value in classes.items()})


def _captured_module_shadows_terminal(index, path, statement, canonical):
    try:
        from .import_context_audit_base import (
            captured_import_inventory,
            import_source_bases,
        )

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
    from .review_integrity_audit_base import _canonical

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


def security_source_snapshots(audit, root, files, source_bytes, source_bindings):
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
    snapshot_fingerprints = {
        path: audit._oracle_tree_fingerprint(tree) for path, tree in snapshots.items()
    }
    return snapshots, snapshot_fingerprints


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
    from .database_context_audit import (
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
