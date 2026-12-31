"""Bounded AST evidence for provider analysis and hollow type-intent tests."""

from __future__ import annotations

import ast
import tokenize
import threading as _threading
from collections.abc import Mapping
from types import MappingProxyType
from weakref import WeakKeyDictionary

from . import (
    _ORIG_AST_WALK,
    _ORIG_ITER_CHILD_NODES,
    _ORIG_ITER_FIELDS,
    _fresh_tree_index,
)
from hashlib import sha256
from pathlib import Path

from . import type_intent_provider_provenance as provider
from io import StringIO


def _provider_context_metadata_closed(context, relative):
    if not isinstance(context, dict) or not _valid_relative(relative):
        return False
    if not context.get("provider_source_inventory_complete"):
        return False
    if not context.get("provider_source_closure_complete"):
        return False
    if not isinstance(context.get("provider_source_closure"), list):
        return False
    if not isinstance(context.get("provider_owner_local_imports"), list):
        return False
    if any(
        not isinstance(alias, str) for alias in context["provider_owner_local_imports"]
    ):
        return False
    return True


def _provider_source_tuple(source):
    return (
        isinstance(source, tuple)
        and len(source) == 2
        and isinstance(source[0], Path)
        and isinstance(source[1], dict)
    )


def _provider_context_source(module, relative):
    context = getattr(module, "_security_oracle_context", None)
    if not _provider_context_metadata_closed(context, relative):
        return None
    source = getattr(module, "_security_source_context", None)
    if not _provider_source_tuple(source):
        return None
    root, sources = source
    digest = getattr(module, "_oracle_source_sha256", None)
    raw = sources.get(root / relative)
    if not isinstance(digest, str) or len(digest) != 64:
        return None
    if not isinstance(raw, bytes) or sha256(raw).hexdigest() != digest:
        return None
    return context, root, sources


def captured_provider_context_closed(
    module, relative, selected_test, canonical, noop_write
) -> bool:
    """Confirm the owner source, imports, effects, and captured closure are complete."""
    source = _provider_context_source(module, relative)
    if source is None:
        return False
    context, root, sources = source
    if not provider.owner_module_effects_closed(
        module,
        selected_test,
        canonical,
        noop_write,
        context["provider_owner_local_imports"],
    ):
        return False
    return provider._captured_closure_closed(
        root, sources, context["provider_source_closure"]
    )


def _valid_relative(value):
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    path = Path(value)
    return not path.is_absolute() and ".." not in path.parts


def _captured_unittest_source_closed(module):
    context = getattr(module, "_security_oracle_context", None)
    source = getattr(module, "_security_source_context", None)
    if (
        not isinstance(context, dict)
        or context.get("provider_source_inventory_complete") is not True
        or context.get("provider_source_closure_complete") is not True
        or context.get("provider_source_closure") != []
        or context.get("provider_owner_local_imports") != []
        or not isinstance(source, tuple)
        or len(source) != 2
        or not isinstance(source[0], Path)
        or not isinstance(source[1], dict)
    ):
        return False
    root, sources = source
    digest = getattr(module, "_oracle_source_sha256", None)
    if not isinstance(digest, str) or len(digest) != 64:
        return False
    return _captured_unittest_source_ast_matches(module, root, sources, digest)


def _captured_unittest_source_ast_matches(module, root, sources, digest):
    lines = getattr(module, "_oracle_source_lines", None)
    if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
        return False
    raw = _unique_captured_unittest_source(root, sources, digest)
    if raw is None:
        return False
    try:
        if raw.decode("utf-8").splitlines() != lines:
            return False
        reparsed = ast.parse(raw, type_comments=True)
        return ast.dump(module, include_attributes=True) == ast.dump(
            reparsed, include_attributes=True
        )
    except (RecursionError, SyntaxError, UnicodeDecodeError, ValueError):
        return False


def _unique_captured_unittest_source(root, sources, digest):
    if root / "unittest.py" in sources or root / "unittest" / "__init__.py" in sources:
        return None
    matching_source = None
    for path, raw in sources.items():
        if not isinstance(path, Path) or not isinstance(raw, bytes):
            return None
        try:
            relative = path.relative_to(root).as_posix().casefold()
        except ValueError:
            return None
        if relative == "unittest.py" or (
            relative.startswith("unittest/") and relative.endswith(".py")
        ):
            return None
        if sha256(raw).hexdigest() == digest:
            if matching_source is not None:
                return None
            matching_source = raw
    return matching_source


def _direct_unittest_owner(module, node):
    owners = [
        item
        for item in module.body
        if isinstance(item, ast.ClassDef) and node in item.body
    ]
    return owners[0] if len(owners) == 1 else None


def _closed_unittest_module(module, owner):
    alias = None
    seen_class = False
    for item in module.body:
        if item is owner:
            seen_class = True
        elif _ignorable(item):
            continue
        elif (
            seen_class
            or alias is not None
            or not isinstance(item, ast.Import)
            or len(item.names) != 1
            or item.names[0].name != "unittest"
        ):
            return None
        else:
            alias = item.names[0].asname or item.names[0].name
    return alias if seen_class else None


def _closed_unittest_testcase(owner, node, alias):
    if (
        owner.decorator_list
        or owner.keywords
        or len(owner.bases) != 1
        or getattr(owner, "type_params", ())
    ):
        return False
    base = owner.bases[0]
    if (
        not isinstance(base, ast.Attribute)
        or base.attr != "TestCase"
        or not isinstance(base.value, ast.Name)
        or base.value.id != alias
    ):
        return False
    return (
        all(item is node or _ignorable(item) for item in owner.body)
        and sum(item is node for item in owner.body) == 1
    )


def _closed_unittest_test_method(node):
    args = node.args
    if (
        node.decorator_list
        or node.returns is not None
        or node.type_comment is not None
        or getattr(node, "type_params", ())
        or args.posonlyargs
        or len(args.args) != 1
        or args.args[0].arg != "self"
        or args.args[0].annotation is not None
        or getattr(args.args[0], "type_comment", None) is not None
        or args.vararg is not None
        or args.kwarg is not None
        or args.kwonlyargs
        or args.defaults
        or args.kw_defaults
    ):
        return False
    calls = 0
    for item in node.body:
        if _ignorable(item):
            continue
        if not isinstance(item, ast.Expr) or not _vacuous_unittest_call(item.value):
            return False
        calls += 1
    return calls > 0


def _literal_unittest_value(node):
    if isinstance(node, ast.Constant):
        value = node.value
        allowed = (str, bytes, int, float, complex, bool, type(None), type(Ellipsis))
        return type(value) in allowed, value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        operand = node.operand
        if isinstance(operand, ast.Constant) and type(operand.value) in (
            int,
            float,
            complex,
        ):
            value = operand.value
            return True, value if isinstance(node.op, ast.UAdd) else -value
        return False, None
    if isinstance(node, (ast.Tuple, ast.List)):
        values = [_literal_unittest_value(item) for item in node.elts]
        if not all(valid for valid, _value in values):
            return False, None
        result = [value for _valid, value in values]
        return True, tuple(result) if isinstance(node, ast.Tuple) else result
    return False, None


def _vacuous_unittest_call(node):
    if (
        not isinstance(node, ast.Call)
        or node.keywords
        or not isinstance(node.func, ast.Attribute)
        or not isinstance(node.func.value, ast.Name)
        or node.func.value.id != "self"
    ):
        return False
    name = node.func.attr
    if name in {"assertTrue", "assertFalse"}:
        if len(node.args) != 1:
            return False
        valid, value = _literal_unittest_value(node.args[0])
        return valid and type(value) is bool and value is (name == "assertTrue")
    if name not in {"assertEqual", "assertTupleEqual", "assertListEqual"}:
        return False
    if len(node.args) != 2:
        return False
    left_ok, left = _literal_unittest_value(node.args[0])
    right_ok, right = _literal_unittest_value(node.args[1])
    if not left_ok or not right_ok or type(left) is not type(right):
        return False
    if name == "assertTupleEqual" and type(left) is not tuple:
        return False
    if name == "assertListEqual" and type(left) is not list:
        return False
    try:
        return left == right
    except RecursionError:
        return False


def source_proven_unittest_vacuity(node):
    """Recognize unittest vacuity only for a test tied to a source-closed unittest.TestCase owner and method."""
    if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
        return False
    module = getattr(node, "_oracle_module", None)
    if not isinstance(module, ast.Module) or not _captured_unittest_source_closed(
        module
    ):
        return False
    owner = _direct_unittest_owner(module, node)
    if owner is None:
        return False
    alias = _closed_unittest_module(module, owner)
    return bool(
        alias
        and _closed_unittest_testcase(owner, node, alias)
        and _closed_unittest_test_method(node)
    )


def _type_assertion_oracle_call(node, aliases, module_aliases, scope_parameters):
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    module = getattr(node, "_oracle_module", None)
    if not isinstance(module, ast.Module):
        return None
    source_aliases = dict(module_aliases)
    source_aliases.update(aliases)
    body = [statement for statement in node.body if not _ignorable(statement)]
    call, local_assignment = _test_call(body, scope_parameters)
    if call is None or not provider._simple_type_call(call):
        return None
    canonical = provider._source_name(call.func, source_aliases)
    if canonical not in {"typing.assert_type", "typing_extensions.assert_type"}:
        return None
    lexical = provider._source_name(call.func, aliases)
    if lexical != canonical and local_assignment is None:
        return None
    if not _provider_references_are_closed(
        module, call, local_assignment, source_aliases, canonical
    ):
        return None
    return module, call, source_aliases, canonical


def inert_type_assertion_only_oracle(
    node,
    aliases,
    *,
    module_aliases,
    scope_parameters,
    provider_mutated,
    relative,
    provider_context_closed,
) -> bool:
    """Identify a sole closed typing.assert_type oracle without certifying execution."""
    candidate = _type_assertion_oracle_call(
        node, aliases, module_aliases, scope_parameters
    )
    if candidate is None:
        return False
    module, call, source_aliases, canonical = candidate
    noop_write = None
    if provider_mutated(module, source_aliases):
        noop_write = _single_noop_provider_write(
            module, source_aliases, canonical, call
        )
        if noop_write is None:
            return False
    return provider_context_closed(module, relative, node, canonical, noop_write)


def _ignorable(statement: ast.stmt, *, ellipsis: bool = False) -> bool:
    if isinstance(statement, ast.Pass):
        return True
    if not isinstance(statement, ast.Expr) or not isinstance(
        statement.value, ast.Constant
    ):
        return False
    value = statement.value.value
    return isinstance(value, str) or ellipsis and value is Ellipsis


def _test_call(body: list[ast.stmt], parameters: set[str]):
    if len(body) == 1 and isinstance(body[0], ast.Expr):
        return body[0].value, None
    if (
        len(body) == 2
        and isinstance(body[0], ast.Assign)
        and isinstance(body[1], ast.Expr)
        and isinstance(body[1].value, ast.Call)
        and len(body[0].targets) == 1
        and isinstance(body[0].targets[0], ast.Name)
        and isinstance(body[1].value.func, ast.Name)
        and body[0].targets[0].id == body[1].value.func.id
        and body[0].lineno < body[1].lineno
        and body[0].targets[0].id not in parameters
        and _none_lambda(body[0].value)
    ):
        return body[1].value, body[0]
    return None, None


def _provider_references_are_closed(module, call, local_assignment, aliases, canonical):
    provider_name = canonical.split(".", 1)[0]
    parent = {
        child: current
        for current in ast.walk(module)
        for child in ast.iter_child_nodes(current)
    }
    for reference in (item for item in ast.walk(module) if isinstance(item, ast.Name)):
        target = aliases.get(reference.id)
        if target not in {provider_name, canonical}:
            continue
        if target == provider_name:
            attribute = parent.get(reference)
            if not (
                isinstance(attribute, ast.Attribute)
                and attribute.value is reference
                and attribute.attr == "assert_type"
                and _allowed_provider_attribute(
                    parent.get(attribute), call, aliases, canonical
                )
            ):
                return False
            continue
        use = parent.get(reference)
        if isinstance(use, ast.Call) and use.func is reference:
            if use is call or (
                provider._source_name(use.func, aliases) == canonical
                and provider._simple_type_call(use)
            ):
                continue
        if local_assignment is not None and reference is local_assignment.targets[0]:
            continue
        if _allowed_provider_attribute(use, call, aliases, canonical):
            continue
        return False
    return not any(
        isinstance(item, ast.Name) and item.id in {"exec", "eval"}
        for item in ast.walk(module)
    )


def _allowed_provider_attribute(
    parent: ast.AST | None, call: ast.Call, aliases: dict[str, str], canonical: str
) -> bool:
    if isinstance(parent, ast.Call):
        return parent is call or (
            provider._source_name(parent.func, aliases) == canonical
            and provider._simple_type_call(parent)
        )
    return isinstance(parent, ast.Assign) and any(
        isinstance(target, ast.Attribute) and target.attr == "assert_type"
        for target in parent.targets
    )


def _single_noop_provider_write(
    module: ast.Module, aliases: dict[str, str], canonical: str, call: ast.Call
):
    writes = [
        item
        for item in ast.walk(module)
        if isinstance(item, ast.Attribute)
        and isinstance(item.ctx, (ast.Store, ast.Del))
        and item.attr == "assert_type"
        and provider._source_name(item, aliases)
        in {"typing.assert_type", "typing_extensions.assert_type"}
    ]
    if len(writes) != 1 or provider._source_name(writes[0], aliases) != canonical:
        return None
    assignments = [
        statement
        for statement in module.body
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and statement.targets[0] is writes[0]
    ]
    if (
        len(assignments) == 1
        and assignments[0].lineno < call.lineno
        and _none_lambda(assignments[0].value)
    ):
        return assignments[0]
    return None


def _none_lambda(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Lambda)
        and isinstance(node.body, ast.Constant)
        and node.body.value is None
        and not node.args.defaults
        and not node.args.kw_defaults
    )


def bind_negative_checker_context(root, contexts, identity):
    """Keep declared negative-check scope inside the source/config cache identity."""
    selected = set(identity.get("negative_typecheck_selected", ()))
    for path, context in contexts.items():
        context["negative_typecheck"] = path.relative_to(root).as_posix() in selected


def _negative_type_ignore_comment(statement, lines):
    try:
        comments = [
            token
            for token in tokenize.generate_tokens(StringIO("\n".join(lines)).readline)
            if token.type == tokenize.COMMENT
        ]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return False
    if any(
        token.string.lstrip("# ").startswith(("pyright:", "basedpyright:"))
        for token in comments
    ):
        return False
    return any(
        token.start[0] == statement.end_lineno
        and token.string.strip() == "# type: ignore"
        for token in comments
    )


def negative_type_expectation(node, context):
    """Recognize a declared negative typing check, without certifying its execution."""
    if not context.get("negative_typecheck") or not isinstance(node, ast.FunctionDef):
        return False
    module = getattr(node, "_oracle_module", None)
    lines = getattr(module, "_oracle_source_lines", None)
    if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
        return False
    body = [item for item in node.body if not _ignorable(item)]
    if len(body) != 1 or not isinstance(body[0], ast.AnnAssign):
        return False
    statement = body[0]
    if not isinstance(statement.target, ast.Name) or statement.value is None:
        return False
    return _negative_type_ignore_comment(statement, lines)


CACHE_HELPERS = tuple(
    helper
    for helper in globals().values()
    if callable(helper)
    and getattr(helper, "__module__", None) == __name__
    and hasattr(helper, "__code__")
)


class _BoundedParents(Mapping):
    """Thread-safe immutable LRU parent view for a verified tree in large scans."""

    def __init__(self, tree, cache, lock):
        self.tree, self.cache, self._lock = tree, cache, lock

    def _parents(self):
        with self._lock:
            cached = self.cache.get(self.tree)
            if cached is not None:
                self.cache[self.tree] = self.cache.pop(self.tree)
                return cached
            if len(self.cache) >= 24:
                del self.cache[next(iter(self.cache))]
            cached = MappingProxyType(_fresh_tree_index(self.tree)[1])
            self.cache[self.tree] = cached
            return cached

    def copy(self):
        return dict(self._parents())

    def __getitem__(self, key):
        return self._parents()[key]

    def __contains__(self, key):
        return key in self._parents()

    def get(self, key, default=None):
        return self._parents().get(key, default)

    def keys(self):
        return self._parents().keys()

    def values(self):
        return self._parents().values()

    def items(self):
        return self._parents().items()

    def __iter__(self):
        return iter(self._parents())

    def __len__(self):
        return len(self._parents())


def _index_source_tree(index, path, tree, epoch):
    """Index parent pointers without pinning all 400+ parent maps in RAM at once."""
    owned_large = (
        epoch is not None
        and epoch.active
        and epoch.index is index
        and tree in epoch.owned
        and len(index.snapshots) > 16
    )
    if owned_large:
        ivars = vars(index)
        cache = ivars.setdefault("_parent_cache", {})
        lock = ivars.setdefault("_parent_lock", _threading.Lock())
        with lock:
            cache.pop(tree, None)
        index.parents[path] = _BoundedParents(tree, cache, lock)
        return
    nodes, parents = _fresh_tree_index(tree)
    index.parents[path] = parents
    if epoch and epoch.active and epoch.index is index:
        if ast.walk is _ORIG_AST_WALK and tree in epoch.owned:
            if len(epoch.provider_walks) < 12:
                if epoch.provider_walks.setdefault(tree, nodes) is nodes:
                    epoch.provider_parents[tree] = parents.copy()


_SCOPE_SIDECARS = (
    "_security_flow_cache",
    "_security_flow_fast",
    "_security_flow_final",
    "_security_tree_index",
    "_security_sanitizer_provider_cache",
)


def release_tree_sidecars(tree):
    """Drop heavy scope-level caches after a file finishes scanning (O(scopes), not O(nodes))."""
    if not isinstance(tree, ast.Module):
        return
    scope_cls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    stack = [tree]
    while stack:
        node = stack.pop()
        ndict = node.__dict__
        for key in _SCOPE_SIDECARS:
            ndict.pop(key, None)
        body = ndict.get("body")
        if type(body) is list:
            for stmt in body:
                if isinstance(stmt, scope_cls):
                    stack.append(stmt)


_FRESH_AST_PROVENANCE: WeakKeyDictionary = WeakKeyDictionary()
_COMPUTED_FP_TREES: WeakKeyDictionary = WeakKeyDictionary()


def mark_computed_fp(tree, fingerprint):
    """Record that _uncached_structural_ast_fingerprint computed fingerprint on tree."""
    if type(tree) is ast.Module and isinstance(fingerprint, str):
        _COMPUTED_FP_TREES[tree] = fingerprint


def record_fresh_ast(tree, digest, fingerprint):
    """Bind a stock-parsed AST only when its structural fingerprint was computed in-process."""
    if (
        type(tree) is ast.Module
        and isinstance(digest, str)
        and isinstance(fingerprint, str)
        and _COMPUTED_FP_TREES.get(tree) == fingerprint
    ):
        _FRESH_AST_PROVENANCE[tree] = (digest, fingerprint)


def fresh_ast_matches(tree, digest, index, epoch, uncached_fp_fn):
    """Recompute structural digest live so in-place AST mutations always fail closed."""
    if uncached_fp_fn is None or type(tree) is not ast.Module:
        return False
    entry = _FRESH_AST_PROVENANCE.get(tree)
    if entry is None or entry[0] != digest:
        return False
    return uncached_fp_fn(tree) == entry[1]


def _push_call_arg_children(cur, recv, refl, stack, ast_cls, list_cls):
    ndict = cur.__dict__
    if "_fields" in ndict or ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES:
        for child in ast.iter_child_nodes(cur):
            stack.append((child, recv, refl))
        return
    for field in cur._fields:
        val = ndict.get(field)
        if isinstance(val, ast_cls):
            stack.append((val, recv, refl))
        elif type(val) is list_cls:
            for item in val:
                if isinstance(item, ast_cls):
                    stack.append((item, recv, refl))


def _push_receiver(cur, refl, stack):
    val = cur.value
    if isinstance(val, ast.AST):
        is_refl = refl or (isinstance(cur.attr, str) and cur.attr.startswith("__"))
        stack.append((val, True, is_refl))


def fast_provider_call_args(nodes):
    """Top-down O(calls) equivalent of _provider_call_argument over ast.Name/Attribute."""
    out = set()
    ast_cls, list_cls = ast.AST, list
    call_cls, name_attr = ast.Call, (ast.Name, ast.Attribute)
    attr_cls = ast.Attribute
    for node in nodes:
        if not isinstance(node, call_cls):
            continue
        stack = [(arg, False, False) for arg in node.args]
        stack.extend((kw.value, False, False) for kw in node.keywords)
        while stack:
            cur, recv, refl = stack.pop()
            if isinstance(cur, call_cls):
                continue
            if isinstance(cur, name_attr) and (not recv or refl):
                out.add(id(cur))
            if isinstance(cur, attr_cls) and "_fields" not in cur.__dict__:
                _push_receiver(cur, refl, stack)
            else:
                _push_call_arg_children(cur, recv, refl, stack, ast_cls, list_cls)
    return out


def _provider_write(node):
    return isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
        node.ctx, (ast.Store, ast.Del)
    )


def provider_event_nodes(nodes, parents, event_types, call_arg_fn, stock_call_arg):
    """Exact event filter using top-down O(calls) arg discovery when unpatched."""
    can_fast = (
        call_arg_fn is stock_call_arg
        and ast.iter_child_nodes is _ORIG_ITER_CHILD_NODES
        and ast.iter_fields is _ORIG_ITER_FIELDS
        and (not nodes or id(nodes[0]) not in parents)
    )
    call_args = fast_provider_call_args(nodes) if can_fast else None
    return tuple(
        node
        for node in nodes
        if isinstance(node, event_types)
        or _provider_write(node)
        or (
            isinstance(node, (ast.Name, ast.Attribute))
            and (
                id(node) in call_args
                if call_args is not None
                else call_arg_fn(node, parents)
            )
        )
    )


def _snapshot_source_matches(index, path, tree, raw, digest):
    return (
        index.bounded
        and isinstance(tree, ast.Module)
        and isinstance(raw, bytes)
        and len(raw) <= 1_000_000
        and index.inventory.get(path) == digest
        and getattr(tree, "_oracle_source_sha256", None) == digest
    )


def snapshot_tree_matches(
    index, path, tree, raw, digest, stock_parse, match_fn, stock_match, fp_mod, stock_fp
):
    """Verify snapshot bytes/AST using proven-fresh digest before falling back to re-parse."""
    if not _snapshot_source_matches(index, path, tree, raw, digest):
        return False
    if (
        ast.parse is stock_parse
        and match_fn is stock_match
        and fp_mod.structural_ast_fingerprint is stock_fp
        and fresh_ast_matches(
            tree,
            digest,
            index,
            fp_mod._FINGERPRINT_EPOCH.get(),
            fp_mod._uncached_structural_ast_fingerprint,
        )
    ):
        return True
    return match_fn(raw, tree)


def _loop_for_sets(loop):
    if not isinstance(loop, (ast.For, ast.AsyncFor)):
        return set(), set()
    reads = {
        n.id
        for n in ast.walk(loop.iter)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    targets = {
        n.id
        for n in ast.walk(loop.target)
        if isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Store)
        and n.id not in reads
    }
    return reads, targets


def _loop_node_step(n, written, targets, reads, stack):
    if isinstance(n, (ast.For, ast.AsyncFor)):
        targets.update(
            t.id
            for t in ast.walk(n.target)
            if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)
        )
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        written.add(n.name)
        return 0
    if isinstance(n, ast.Name):
        (written if isinstance(n.ctx, (ast.Store, ast.Del)) else reads).add(n.id)
    elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
        written.add(n.name)
    elif isinstance(n, ast.MatchMapping) and n.rest:
        written.add(n.rest)
    stack.extend(ast.iter_child_nodes(n))
    return int(isinstance(n, (ast.Call, ast.Subscript, ast.Attribute)))


def _loop_subtree_stats(loop):
    reads, targets = _loop_for_sets(loop)
    written, rhs, nested = set(), 0, False
    stack = [*loop.body, *([loop.test] if isinstance(loop, ast.While) else ())]
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            return None
        nested = nested or isinstance(n, (ast.For, ast.AsyncFor, ast.While))
        rhs += _loop_node_step(n, written, targets, reads, stack)
    return written, targets, reads, rhs, nested


def loop_can_exhaust(loop, scope):
    """Return False only when _security_fixpoint_loop_findings provably converges in < 64 passes."""
    if ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES:
        return True
    stats = _loop_subtree_stats(loop)
    if stats is None:
        return True
    written, for_targets, reads, rhs, nested = stats
    if nested:
        return True
    carried = (written - for_targets) & reads
    if not carried:
        return False
    params = len(getattr(scope, "_security_parameter_names", ()))
    return (6 + len(carried) * (6 + params + rhs)) >= 64


_FP_EMPTY_EMITTERS = {ast.Load: "Load()", ast.Store: "Store()", ast.Del: "Del()"}
_FP_DUMP_OPTS = dict.fromkeys(
    {"show_empty"} & (ast.dump.__kwdefaults__ or {}).keys(), True
)
_FP_SHOW_NONE = "kind=None" in ast.dump(
    ast.Constant(value=0, kind=None), **_FP_DUMP_OPTS
)


def _fp_loc_tail(ndict):
    try:
        eln, eco = ndict["end_lineno"], ndict["end_col_offset"]
        if eln is None or eco is None:
            return None
        return f", lineno={ndict['lineno']!r}, col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
    except KeyError:
        return None


def _fp_ctx_str(ndict):
    ctx_v = ndict.get("ctx")
    ctx_s = None if ctx_v is None else _FP_EMPTY_EMITTERS.get(type(ctx_v))
    if ctx_s is None:
        return None
    ctx_d = ctx_v.__dict__
    return None if ("_fields" in ctx_d or "_attributes" in ctx_d) else ctx_s


def _fp_emit_name(ndict, emit) -> bool:
    try:
        eln, eco, name_id, ctx_v = (
            ndict["end_lineno"],
            ndict["end_col_offset"],
            ndict["id"],
            ndict["ctx"],
        )
        ctx_s = _FP_EMPTY_EMITTERS.get(type(ctx_v))
        if (
            eln is None
            or eco is None
            or type(name_id) is not str
            or ctx_s is None
            or "_fields" in ctx_v.__dict__
            or "_attributes" in ctx_v.__dict__
        ):
            return False
        emit(
            f"Name(id={name_id!r}, ctx={ctx_s}, lineno={ndict['lineno']!r}, "
            f"col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
        )
        return True
    except KeyError:
        return False


def _fp_emit_constant(ndict, emit) -> bool:
    try:
        eln, eco, val = ndict["end_lineno"], ndict["end_col_offset"], ndict["value"]
        if eln is None or eco is None or isinstance(val, (ast.AST, list)):
            return False
        kind = ndict.get("kind")
        extra = "" if kind is None and not _FP_SHOW_NONE else f", kind={kind!r}"
        emit(
            f"Constant(value={val!r}{extra}, lineno={ndict['lineno']!r}, "
            f"col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
        )
        return True
    except KeyError:
        return False


def _clear_worker_snapshot_sidecars(audit, snapshots):
    clear = getattr(getattr(audit, "contracts", None), "_clear_analysis_sidecars", None)
    for tree in snapshots.values():
        if clear is not None:
            clear(tree)
        for attr in ("_security_provider_events", "_security_helper_table"):
            if hasattr(tree, attr):
                delattr(tree, attr)


def _worker_chunk_paths(items):
    check_paths = {item[0] for item in items}
    for _, _, _, ctx in items:
        for name in ctx.get("_spawn_callback_pins", ()):
            check_paths.add(Path(name))
    return check_paths


def _verify_worker_chunk_paths(audit, snapshots, fingerprints, items):
    """Verify exact tree fingerprints for every item and callback pin in this chunk."""
    check_paths = _worker_chunk_paths(items)
    for path in check_paths:
        tree = snapshots.get(path)
        if tree is None or audit._oracle_tree_fingerprint(tree) != fingerprints.get(
            path
        ):
            return None
    return check_paths


def _spawn_precomputed_fingerprints(source):
    """Extract structural AST fingerprints indexed by path and SHA-256."""
    fps = getattr(source, "producer_fingerprints", None)
    if not fps:
        return None
    inv = getattr(source, "inventory", {})
    return {
        (p, inv[p]): fp for p, fp in fps.items() if p in inv and isinstance(fp, str)
    }


_FP_HELPERS = (
    "_bounded_dump_digest",
    "_subtree_ast_sizes",
    "_fast_subtree_ast_sizes",
    "_measure_ast_branch",
    "_fp_is_plain_leaf",
    "_py_structural_ast_fingerprint",
)


def fingerprint_helpers(mod):
    """Capture the helper identities and hash function used by the Python fingerprint."""
    return (*(getattr(mod, name, None) for name in _FP_HELPERS), mod.hashlib.sha256)
