"""Lower-layer helpers re-exported by :mod:`factoryline.finite_capture`."""

import ast
from . import _fresh_tree_index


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
