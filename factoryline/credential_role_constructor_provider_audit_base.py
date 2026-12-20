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
