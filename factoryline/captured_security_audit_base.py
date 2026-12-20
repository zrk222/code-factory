"""Lower-layer helpers re-exported by :mod:`factoryline.captured_security_audit`."""

from .late_binding_audit_base import _late_module
import ast
from functools import partial
import hashlib
from hashlib import sha256
import json
import re
from copy import deepcopy
from pathlib import Path, PurePosixPath
import io
import shlex
import tokenize
from importlib.util import resolve_name
from types import SimpleNamespace


def _native_span(node):
    span = [
        getattr(node, key, None)
        for key in ("lineno", "col_offset", "end_lineno", "end_col_offset")
    ]
    if (
        any(type(value) is not int for value in span)
        or span[0] < 1
        or min(span[1], span[3]) < 0
        or tuple(span[:2]) > tuple(span[2:])
    ):
        return None
    return span


def _captured_named_provider_unchanged(
    index, owner, name, providers=(), *, readonly_argument=None, readonly_nodes=()
):
    audit = _late_module("review_audits")
    from .credential_role_constructor_provider_audit_base import (
        _captured_terminal_provider_mutation,
    )
    from .runtime_integrity_audit_base import _conditional_module_name

    paths = index.module_paths()
    if paths is None:
        return False
    bindings = [
        (_conditional_module_name(module) + "." + name, (owner, name))
        for module, path in paths.items()
        if path == owner
    ]
    if not bindings:
        return False
    canonical, local = bindings[0]
    return not _captured_terminal_provider_mutation(
        index,
        audit,
        canonical,
        local_binding=local,
        additional_bindings=(
            *bindings[1:],
            *((provider, None) for provider in providers),
        ),
        readonly_argument=readonly_argument,
        readonly_nodes=readonly_nodes,
    )


def _captured_call_provider(call, aliases, source, path):
    """Resolve one imported callable only when its lexical root stays unshadowed."""
    audit = _late_module("review_audits")
    from .credential_role_constructor_provider_audit_base import (
        _presentation_provider_shadow,
    )
    from .pytest_collection_audit_base import _root_name
    from .review_integrity_audit_base import _canonical

    root = _root_name(call.func)
    if not root or _presentation_provider_shadow(call.func, root, source, path, audit):
        return None
    return _canonical(call, aliases)


def _text_binding_reads(source, symbols, selected, name):
    from .credential_role_identity_effects_audit_base import _enclosing_function
    from .pytest_collection_audit_base import _app_source_symbol

    reads = set()
    for path, tree in source.snapshots.items():
        if not source.validate(path):
            return None
        parents = source.parents[path]
        for ref in ast.walk(tree):
            candidate = (
                ref.id if isinstance(ref, ast.Name) else getattr(ref, "attr", "")
            )
            if (name is not None and candidate != name) or not isinstance(
                getattr(ref, "ctx", None), ast.Load
            ):
                continue
            if (
                _app_source_symbol(
                    symbols, path, ref, _enclosing_function(ref, parents)
                )
                == selected
            ):
                reads.add(ref if name is not None else (ref, path))
    return reads


def _captured_hmac_operands(call):
    """Bind a one-shot HMAC constructor with explicit message and digest operands."""
    from . import _bind_source_call

    signature = ast.parse("def new(key, msg, digestmod): pass").body[0]
    try:
        bound = _bind_source_call(call, signature, apply_defaults=False)
    except ValueError:
        return None
    return bound["key"], bound["msg"], bound["digestmod"]


def _yaml_instance_origin(module, name, aliases):
    """Use a single constructor with no raw receiver escapes or local mutation."""
    from .review_integrity_audit_base import _canonical

    references = [
        ref for ref in ast.walk(module) if isinstance(ref, ast.Name) and ref.id == name
    ]
    stores = [ref for ref in references if isinstance(ref.ctx, ast.Store)]
    match stores:
        case [origin]:
            pass
        case _:
            return None
    assignment = getattr(origin, "_security_parent", None)
    if not isinstance(assignment, ast.Assign) or assignment.targets != [origin]:
        return None
    if isinstance(getattr(assignment, "_security_lexical_scope", None), ast.ClassDef):
        return None
    constructor = assignment.value
    if not (
        isinstance(constructor, ast.Call)
        and _canonical(constructor, aliases) == "ruamel.yaml.YAML"
        and _yaml_safe_constructor_mode(constructor)
        and all(ref is origin or _yaml_instance_read_call(ref) for ref in references)
    ):
        return None
    return origin


def _yaml_safe_constructor_mode(constructor):
    if constructor.args:
        return False
    match constructor.keywords:
        case []:
            return True
        case [ast.keyword(arg="typ", value=ast.Constant(value=str() as mode))]:
            return mode in {"rt", "safe", "base"}
        case _:
            return False


def _yaml_instance_read_call(reference):
    access = getattr(reference, "_security_parent", None)
    call = getattr(access, "_security_parent", None)
    return (
        isinstance(reference.ctx, ast.Load)
        and isinstance(access, ast.Attribute)
        and access.attr in {"load", "load_all"}
        and isinstance(call, ast.Call)
        and call.func is access
    )


_CLI_METADATA_FACTORIES = {
    "argparse.ArgumentParser": (
        "argparse.ArgumentParser",
        {"prog", "description", "epilog"},
        0,
    ),
    "argparse.ArgumentParser.add_subparsers": (
        "argparse._SubParsersAction",
        {"dest", "required", "help"},
        0,
    ),
    "argparse._SubParsersAction.add_parser": (
        "argparse.ArgumentParser",
        {"help", "description"},
        1,
    ),
}


def _cli_metadata_factory(factory, call):
    """Resolve metadata-only standard argparse allocations with literal arguments."""
    profile = _CLI_METADATA_FACTORIES.get(factory)
    if profile is None:
        return None
    result, keys, arity = profile
    return (
        result
        if len(call.args) == arity
        and all(isinstance(value, ast.Constant) for value in call.args)
        and all(
            kw.arg in keys and isinstance(kw.value, ast.Constant)
            for kw in call.keywords
        )
        else None
    )


def _captured_immutable_module_text(site, name):
    """Locate one unconditional module binding and gather every source-visible use."""
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .security_effect_audit import _security_module_scope
    from .semantic_credential_sensor_audit_base import _security_source_path

    module = _security_module_scope(getattr(site, "_security_lexical_scope", None))
    index = getattr(module, "_security_source_model", None)
    owner = _security_source_path(index, module)
    if owner is None or not index.validate(owner):
        return None
    match binding_occurrences(module.body, name):
        case [ast.Name() as target]:
            pass
        case _:
            return None
    declaration = getattr(target, "_security_parent", None)
    if declaration not in module.body or not isinstance(declaration, ast.Assign):
        return None
    if declaration.targets != [target] or not isinstance(
        declaration.value, ast.Constant
    ):
        return None
    value = declaration.value.value
    if type(value) is not str or len(value) > 4096:
        return None
    uses = [
        ref
        for ref in ast.walk(module)
        if isinstance(ref, ast.Name) and ref.id == name and ref is not target
    ]
    if any(
        not isinstance(ref.ctx, ast.Load) or not _uses_module_binding(ref, module)
        for ref in uses
    ):
        return None
    return index, owner, target, value, uses


def _uses_module_binding(reference, module):
    scope = getattr(reference, "_security_lexical_scope", None)
    while scope is not module:
        if scope is None or any(
            reference.id in getattr(scope, field, ())
            for field in (
                "_security_local_names",
                "_security_parameter_names",
                "_security_nonlocal_names",
            )
        ):
            return False
        scope = getattr(scope, "_security_parent_scope", None)
    return True


def _captured_module_text_unchanged(
    index, owner, target, references, providers=(), *, scalar_reads=()
):
    return _captured_named_provider_unchanged(
        index,
        owner,
        target.id,
        providers,
        readonly_argument=lambda node, _aliases, _parents: node in references,
        readonly_nodes=(target, *scalar_reads),
    )


def _cli_metadata_receiver(call, aliases, source, path, depth=0):
    """Resolve a local, non-escaping argparse receiver before this call."""
    from .credential_role_constructor_provider_audit_base import (
        _scope_scope_bindings,
        binding_occurrences,
    )

    func = call.func
    if (
        depth >= 3
        or not isinstance(func, ast.Attribute)
        or not isinstance(func.value, ast.Name)
    ):
        return None
    parents = source.parents[path]
    scope = _scope_scope_bindings(call, parents, None)
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    name = func.value.id
    match binding_occurrences(scope.body, name):
        case [ast.Name() as target]:
            pass
        case _:
            return None
    declaration = parents.get(id(target))
    if not (
        isinstance(declaration, ast.Assign)
        and declaration in scope.body
        and declaration.lineno < call.lineno
        and declaration.targets == [target]
        and isinstance(declaration.value, ast.Call)
    ):
        return None
    if not _cli_receiver_uses_closed(scope, name, call.lineno, parents):
        return None
    constructor = declaration.value
    factory = _captured_call_provider(constructor, aliases, source, path)
    if factory == "argparse.ArgumentParser":
        return _cli_metadata_factory(factory, constructor)
    parent = _cli_metadata_receiver(constructor, aliases, source, path, depth + 1)
    return (
        _cli_metadata_factory(f"{parent}.{constructor.func.attr}", constructor)
        if parent and isinstance(constructor.func, ast.Attribute)
        else None
    )


def _cli_receiver_uses_closed(scope, name, before, parents):
    methods = {"add_argument", "add_subparsers", "add_parser", "set_defaults"}
    for ref in ast.walk(scope):
        if not (
            isinstance(ref, ast.Name)
            and ref.id == name
            and isinstance(ref.ctx, ast.Load)
            and ref.lineno <= before
        ):
            continue
        member = parents.get(id(ref))
        call = parents.get(id(member))
        if not (
            isinstance(member, ast.Attribute)
            and member.attr in methods
            and isinstance(call, ast.Call)
            and call.func is member
        ):
            return False
    return True


def _local_transport_value(node, reference):
    """Resolve a direct local allocation and its complete set of lexical uses."""
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    scope = getattr(node, "_security_lexical_scope", None)
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if reference.id not in getattr(scope, "_security_local_names", ()):
        return None
    match binding_occurrences(scope.body, reference.id):
        case [ast.Name() as definition]:
            pass
        case _:
            return None
    assignment = getattr(definition, "_security_parent", None)
    if not (
        isinstance(assignment, ast.Assign)
        and assignment in scope.body
        and assignment.targets == [definition]
    ):
        return None
    uses = [
        item
        for item in ast.walk(scope)
        if isinstance(item, ast.Name)
        and item.id == reference.id
        and item is not definition
    ]
    if any(
        not isinstance(item.ctx, ast.Load)
        or getattr(item, "_security_lexical_scope", None) is not scope
        or item.lineno <= assignment.end_lineno
        for item in uses
    ):
        return None
    return assignment.value, uses


_COMPOSE_PROFILE_FILES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)


_LAUNCH_BLOCKERS = (
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
)


def is_launch_configuration(name):
    """Identify only bounded Compose selectors and declared Docker build inputs."""
    return isinstance(name, str) and (
        name.casefold() in (*_COMPOSE_PROFILE_FILES, *_LAUNCH_BLOCKERS)
        or bool(
            re.fullmatch(
                r"(?:[\w.-]+/)*(?:Dockerfile(?:\.[\w.-]+)?|\.dockerignore)",
                name,
                re.ASCII | re.IGNORECASE,
            )
        )
        and all(part not in {".", ".."} for part in name.split("/"))
    )


def _compose_services(raw):
    import yaml

    if not isinstance(raw, bytes) or len(raw) > 65_536:
        return None
    try:
        if any(
            getattr(event, "anchor", None) or getattr(event, "tag", None)
            for event in yaml.parse(raw, Loader=yaml.SafeLoader)
        ):
            return None
        node = yaml.compose(raw, Loader=yaml.SafeLoader)
        pending = [node]
        while pending:
            current = pending.pop()
            if isinstance(current, yaml.MappingNode):
                keys = [
                    key.value
                    for key, _ in current.value
                    if isinstance(key, yaml.ScalarNode)
                ]
                if len(keys) != len(current.value) or len(set(keys)) != len(keys):
                    return None
                pending.extend(value for _, value in current.value)
            elif isinstance(current, yaml.SequenceNode):
                pending.extend(current.value)
        document = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeError, ValueError, RecursionError, TypeError):
        return None
    if not isinstance(document, dict) or "include" in document:
        return None
    services = document.get("services")
    return services if isinstance(services, dict) else None


def _compose_build(service):
    build = service.get("build") if isinstance(service, dict) else None
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict) or not set(build) <= {"context", "dockerfile"}:
        return None
    context, file = build.get("context", "."), build.get("dockerfile", "Dockerfile")
    if not all(isinstance(part, str) for part in (context, file)):
        return None
    root, docker = PurePosixPath(context), PurePosixPath(file)
    if (
        root.is_absolute()
        or docker.is_absolute()
        or ".." in (*root.parts, *docker.parts)
    ):
        return None
    path = (root / docker).as_posix()
    return (root, path) if is_launch_configuration(path) else None


def _observed_launcher_path(root, declared):
    """Bind a selector to its actual spelling on case-insensitive filesystems."""
    try:
        (root / declared).resolve(strict=True).relative_to(root)
        path = root
        for part in PurePosixPath(declared.casefold()).parts:
            (path,) = [p for p in path.iterdir() if p.name.casefold() == part]
        return path.relative_to(root).as_posix()
    except (OSError, ValueError, RuntimeError):
        return declared


def capture_launch_configuration(root, read_source, limit, paths):
    """Discover only local build inputs referenced by the captured Compose files."""
    cached = {}
    selected = set(paths)
    observe = partial(_observed_launcher_path, Path(root).resolve())
    for declared in (*_COMPOSE_PROFILE_FILES, *_LAUNCH_BLOCKERS):
        name = observe(declared)
        try:
            raw = read_source(root, name)
        except (OSError, ValueError, RuntimeError) as exc:
            if not (
                isinstance(exc, FileNotFoundError)
                or getattr(exc, "code", None) == "E_SOURCE_MISSING"
            ):
                selected.add(name)
            continue
        cached[name] = raw
        selected.add(name)
        services = (
            _compose_services(raw) if name == declared and len(raw) <= limit else None
        )
        builds = map(_compose_build, (services or {}).values())
        for directory, docker in filter(None, builds):
            ignore = (directory / ".dockerignore").as_posix()
            selected.update(map(observe, (docker, ignore, docker + ".dockerignore")))

    def read(workspace, name):
        return cached[name] if name in cached else read_source(workspace, name)

    read.order = lambda name: (name not in cached, name)
    return selected, read


def _launch_import_roots(source, configs, focal_path):
    """Map fixed launches and reject unresolved builds that may own the focal source."""
    folded = {name.casefold() for name in configs}
    if folded.intersection(_LAUNCH_BLOCKERS):
        return frozenset()
    focal = PurePosixPath(focal_path.relative_to(source.root).as_posix().casefold())
    roots = set()
    for path in sorted(folded.intersection(_COMPOSE_PROFILE_FILES)):
        services = _compose_services(configs.get(path))
        if services is None or not all(
            isinstance(item, dict) for item in services.values()
        ):
            return frozenset()
        for service in (item for item in services.values() if "build" in item):
            if (selected := _compose_build(service)) is None:
                return frozenset()
            directory, docker_path = selected
            if not _launch_service_closed(service, directory, docker_path, configs):
                return frozenset()
            launched = _fixed_python_launch(configs.get(docker_path), directory)
            if launched is None:
                overlap = focal.is_relative_to(PurePosixPath(str(directory).casefold()))
                if (
                    overlap
                    or service.get("volumes")
                    or (docker_path.casefold() in folded and docker_path not in configs)
                ):
                    return frozenset()
                continue
            work, copies, entry = launched
            mapped = _mapped_launch_sources(source, copies, work, entry)
            if len(mapped) != 1 or not _launch_mounts_closed(
                service, work, entry, mapped
            ):
                return frozenset()
            roots.add(next(iter(mapped))[0])
    return frozenset(roots) if len(roots) == 1 else frozenset()


def _fixed_python_launch(raw, context):
    if not isinstance(raw, bytes) or len(raw) > 65_536:
        return None
    try:
        parsed = _docker_launch_steps(
            raw.decode("utf-8").replace("\\\n", " ").splitlines(), context
        )
    except (UnicodeError, ValueError, TypeError, IndexError):
        return None
    if parsed is None:
        return None
    work, copies, argv = parsed
    entry = _asgi_launch_entry(argv)
    return (work, copies, entry) if entry else None


def _docker_launch_steps(lines, context):
    work, copies, argv = PurePosixPath("/"), [], []
    first = False
    for line in lines:
        directive, _, value = line.strip().partition(" ")
        if not directive or directive.startswith("#"):
            continue
        match directive.upper():
            case "FROM" if not first:
                first = True
            case "WORKDIR" if re.fullmatch(r"/(?:[A-Za-z0-9_-]+/?)+", value):
                work = PurePosixPath(value)
            case "COPY":
                copy = _docker_fixed_copy(value, context, work)
                if copy is None:
                    return None
                copies.append(copy)
            case "CMD" if not argv:
                argv = _docker_json_argv(value)
            case instruction if _launch_build_metadata(instruction, value, copies):
                pass
            case "USER" | "EXPOSE" | "HEALTHCHECK" | "LABEL":
                pass
            case _:
                return None
    return (work, copies, argv) if first else None


def _docker_json_argv(value):
    argv = json.loads(value)
    if not isinstance(argv, list) or any(type(arg) is not str for arg in argv):
        raise ValueError("expected literal Docker CMD")
    return argv


def _docker_fixed_copy(value, context, work):
    rows = shlex.split(value)
    if rows and re.fullmatch(r"--chown=[\w-]+:[\w-]+", rows[0], re.ASCII):
        rows = rows[1:]
    if len(rows) != 2 or not all(
        re.fullmatch(r"[A-Za-z0-9_./-]+", item) for item in rows
    ):
        return None
    src, dst = map(PurePosixPath, rows)
    if src.is_absolute() or ".." in (*src.parts, *dst.parts):
        return None
    return context / src, work / dst


def _asgi_launch_entry(argv):
    match argv:
        case ["uvicorn", target, *flags] | ["python", "-m", "uvicorn", target, *flags]:
            module, sep, variable = target.partition(":")
            if (
                sep
                and variable.isidentifier()
                and all(part.isidentifier() for part in module.split("."))
                and len(flags) % 2 == 0
                and set(flags[::2]) <= {"--host", "--port", "--workers", "--log-level"}
            ):
                return tuple(module.split("."))
    return ()


def _launch_build_metadata(instruction, value, copies):
    if instruction == "ENV":
        return _launch_environment_closed(value.split())
    return instruction == "RUN" and _launch_build_step_closed(value, copies)


def _launch_build_step_closed(value, copied):
    """Decline late opaque build effects; admit only allocation/ownership metadata."""
    if not any(src.suffix != ".txt" for src, _ in copied):
        return True
    if not re.fullmatch(r"[A-Za-z0-9_:/ .&-]+", value):
        return False
    return all(
        command.split()[0] in {"mkdir", "chown", "useradd"}
        for command in value.split("&&")
        if command.strip()
    )


def _launch_environment_closed(entries):
    return all(
        isinstance(entry, str)
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key := entry.split("=")[0])
        and (
            not key.startswith(("PYTHON", "UVICORN", "LD_", "DYLD_"))
            or key in {"PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED"}
        )
        and key not in {"PATH", "BASH_ENV", "ENV", "GUNICORN_CMD_ARGS"}
        for entry in entries
    )


def _launch_service_closed(service, context, docker, configs):
    env = service.get("environment", {})
    return (
        not set(service).intersection(
            {
                "command",
                "entrypoint",
                "working_dir",
                "env_file",
                "extends",
                "volumes_from",
                "configs",
                "secrets",
                "develop",
                "post_start",
                "pre_stop",
            }
        )
        and isinstance(env, (dict, list))
        and _launch_environment_closed(env)
        and not set(name.casefold() for name in configs).intersection(
            {
                (context / ".dockerignore").as_posix().casefold(),
                (docker + ".dockerignore").casefold(),
            }
        )
    )


def _mapped_launch_sources(index, copies, work, entry):
    mapped = set()
    module_path = work.joinpath(*entry).with_suffix(".py")
    protected = work / entry[0]
    for origin, destination in copies:
        if destination.is_relative_to(protected) and not module_path.is_relative_to(
            destination
        ):
            return set()
        if not module_path.is_relative_to(destination):
            continue
        relative = origin / module_path.relative_to(destination)
        path = index.root / relative.as_posix()
        if path in index.snapshots and index.validate(path):
            mapped.add((path.parents[len(entry) - 1], relative))
        elif origin.suffix != ".txt" or destination != work:
            return set()
    return mapped


def _launch_mounts_closed(service, work, entry, mapped):
    protected = work / entry[0]
    _, launch = next(iter(mapped))
    source_dir = launch.parents[len(entry) - 2] if len(entry) >= 2 else launch
    mounts = service.get("volumes", [])
    if not isinstance(mounts, list):
        return False
    for mount in mounts:
        if not isinstance(mount, str):
            return False
        origin, sep, target = mount.partition(":")
        target, _, mode = target.partition(":")
        path = PurePosixPath(target)
        if not sep or not path.is_absolute() or ".." in path.parts:
            return False
        if (path.is_relative_to(protected) or protected.is_relative_to(path)) and not (
            path == protected
            and origin.startswith("./")
            and PurePosixPath(origin) == source_dir
            and mode == "ro"
        ):
            return False
    return True


def _rejection_call_statement(stmt):
    return (
        stmt.value
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
        else None
    )


def _digest_return_shape(value, formal):
    match value:
        case ast.Call(
            func=ast.Attribute(value=inner, attr=("upper" | "lower")),
            args=[],
            keywords=[],
        ):
            value = inner
    match value:
        case ast.Call(
            func=ast.Attribute(
                value=ast.Call(
                    args=[
                        ast.Call(
                            func=ast.Attribute(
                                value=ast.Name(id=selected), attr="encode"
                            ),
                            args=[ast.Constant(value=("utf-8" | "ascii"))],
                            keywords=[],
                        )
                    ],
                    keywords=[],
                ) as digest,
                attr="hexdigest",
            ),
            args=[],
            keywords=[],
        ) if selected == formal:
            return digest
    return None


def _captured_text_operand(source, symbols, path, function, expression):
    """Resolve a copied immutable module string while checking live slot writes."""
    from .pytest_collection_audit_base import _app_source_symbol

    if isinstance(expression, ast.Constant):
        return expression.value
    if not isinstance(expression, ast.Name):
        return None
    selected = _app_source_symbol(symbols, path, expression, function)
    if selected is None:
        return None
    owner, binding = selected
    match binding:
        case ast.Assign(
            targets=[ast.Name() as target], value=ast.Constant(value=str() as text)
        ):
            if binding not in source.snapshots[owner].body:
                return None
        case _:
            return None
    immutable = _text_binding_reads(source, symbols, selected, target.id)
    return (
        text
        if immutable
        and expression in immutable
        and _captured_module_text_unchanged(source, owner, target, immutable)
        else None
    )


_SETTINGS_CONFIG_KEYS = {"env_file", "env_file_encoding", "case_sensitive", "extra"}


def _launch_settings_fields(symbols, path, owner):
    """Allow plain data fields; dynamic class features have no negative authority."""
    if owner.decorator_list or owner.keywords:
        return None
    fields = {}
    configurations = []
    for statement in owner.body:
        match statement:
            case ast.Expr(value=ast.Constant(value=str())):
                continue
            case ast.AnnAssign(
                target=ast.Name(id=name), annotation=annotation, value=value
            ):
                if not _plain_settings_field(
                    symbols, path, fields, name, annotation, value
                ):
                    return None
                fields[name] = annotation
            case ast.Assign(
                targets=[ast.Name(id="model_config")], value=ast.Call() as call
            ):
                configurations.append(_launch_safe_settings_config(symbols, path, call))
            case ast.ClassDef(name="Config") as config:
                configurations.append(_legacy_literal_settings_config(config))
            case _:
                return None
    return fields if len(configurations) <= 1 and all(configurations) else None


def _plain_settings_field(symbols, path, fields, name, annotation, value):
    if name in fields or name.startswith("_") or value is None:
        return False
    if not all(
        _settings_annotation_node(symbols, path, item) for item in ast.walk(annotation)
    ):
        return False
    if isinstance(value, ast.Call):
        value = _literal_settings_default(symbols, path, value)
        if value is None:
            return False
    try:
        ast.literal_eval(value)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return False
    return True


def _literal_settings_default(symbols, path, call):
    from .pytest_collection_audit_base import _app_expression_name

    match call:
        case ast.Call(
            func=provider,
            args=[],
            keywords=[
                ast.keyword(arg="default_factory", value=ast.Lambda() as factory)
            ],
        ) if _app_expression_name(symbols, path, provider) == "pydantic.Field":
            if not any(ast.iter_child_nodes(factory.args)) and not any(
                isinstance(node, (ast.Call, ast.Name))
                for node in ast.walk(factory.body)
            ):
                return factory.body
    return None


def _settings_annotation_node(symbols, path, item):
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .pytest_collection_audit_base import _app_expression_name

    if isinstance(item, ast.Name):
        if item.id in {"str", "int", "float", "bool", "list", "dict", "tuple", "set"}:
            return not binding_occurrences(symbols["modules"][path].body, item.id)
        return _app_expression_name(symbols, path, item) in {
            "typing.Optional",
            "typing.List",
            "typing.Dict",
            "typing.Tuple",
            "typing.Set",
            "typing.Union",
        }
    return isinstance(item, (ast.Load, ast.Subscript, ast.Tuple)) or (
        isinstance(item, ast.Constant) and item.value is None
    )


def _launch_safe_settings_config(symbols, path, call):
    from .pytest_collection_audit_base import _app_expression_name

    return (
        not call.args
        and len(call.keywords) == len({key.arg for key in call.keywords})
        and _app_expression_name(symbols, path, call.func)
        == "pydantic_settings.SettingsConfigDict"
        and all(
            key.arg in _SETTINGS_CONFIG_KEYS and isinstance(key.value, ast.Constant)
            for key in call.keywords
        )
    )


def _legacy_literal_settings_config(config):
    if config.bases or config.keywords or config.decorator_list:
        return False
    keys = set()
    for statement in config.body:
        match statement:
            case ast.Expr(value=ast.Constant(value=str())):
                continue
            case ast.Assign(
                targets=[ast.Name(id=name)], value=ast.Constant(value=value)
            ) if name in _SETTINGS_CONFIG_KEYS and name not in keys:
                if name == "case_sensitive" and type(value) is not bool:
                    return False
                if name != "case_sensitive" and type(value) not in {str, type(None)}:
                    return False
                keys.add(name)
            case _:
                return False
    return True


def _launch_settings_carrier(symbols, path, tree, owner):
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .pytest_collection_audit_base import _app_expression_name

    wrappers = []
    allowed = set()
    for statement in tree.body:
        match statement:
            case ast.FunctionDef(
                args=args,
                body=[
                    ast.Return(
                        value=ast.Call(func=ast.Name() as ctor, args=[], keywords=[])
                    )
                ],
            ) if ctor.id == owner.name and not any(ast.iter_child_nodes(args)):
                decorators = [
                    _app_expression_name(symbols, path, item)
                    for item in statement.decorator_list
                ]
                if decorators not in ([], ["functools.lru_cache"]):
                    return None
                wrappers.append((statement.name, statement))
                if (
                    isinstance(statement.returns, ast.Name)
                    and statement.returns.id == owner.name
                ):
                    allowed.add(statement.returns)
                allowed.add(ctor)
            case ast.Assign(
                targets=[ast.Name() as binding],
                value=ast.Call(func=ast.Name() as ctor, args=[], keywords=[]),
            ) if ctor.id == owner.name and binding.lineno > owner.end_lineno:
                wrappers.append((binding.id, binding))
                allowed.add(ctor)
    if len(wrappers) != 1 or binding_occurrences(tree.body, owner.name) != [owner]:
        return None
    return wrappers[0] if set(_settings_names(tree, owner.name)) == allowed else None


def _settings_names(tree, name):
    return (
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and isinstance(node.ctx, ast.Load)
        and node.id == name
    )


def _settings_qualified_aliases_closed(index, symbols, root, reexports):
    """Check the second namespace edge before declaring a first-edge read closed."""
    from .pytest_collection_audit_base import _django_import_rows, _django_package
    from .runtime_integrity_audit_base import _conditional_module_name

    modules = {
        _conditional_module_name(name): reexports[path]
        for name, path in symbols["module_paths"].items()
        if path in reexports
    }
    modules.update(
        {
            _conditional_module_name(path.relative_to(root).as_posix()): names
            for path, names in reexports.items()
            if path.is_relative_to(root)
        }
    )
    if not modules:
        return True
    for path, tree in index.snapshots.items():
        package = _django_package(symbols, path)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for _, selected in _django_import_rows(node, package) or ():
                module, _, member = selected.rpartition(".")
                if selected in modules or member in modules.get(module, ()):
                    return False
    return True


def _settings_consumer_aliases(symbols, path, tree, modules, carrier_name, owner):
    from .credential_role_constructor_provider_audit_base import binding_occurrences
    from .pytest_collection_audit_base import _django_import_rows, _django_package

    package = _django_package(symbols, path)
    aliases = set()
    for statement in ast.walk(tree):
        if not isinstance(statement, (ast.Import, ast.ImportFrom)):
            continue
        rows = _django_import_rows(statement, package)
        if rows is None:
            return None
        for local, canonical in rows:
            if any(
                value == canonical or value.startswith(canonical + ".")
                for value in modules
            ):
                return None
            module, _, member = canonical.rpartition(".")
            if module not in modules:
                continue
            if member == owner.name or (
                member == carrier_name
                and (
                    statement not in tree.body
                    or binding_occurrences(tree.body, local) != [statement]
                )
            ):
                return None
            if member == carrier_name:
                aliases.add(local)
    return aliases


def _captured_sink_failure(schema, code, reason, base=None):
    return {
        **(base or {"schema": schema, "status": "INCOMPLETE"}),
        "code": code,
        "truncation": [reason],
    }


def _captured_sink_source(
    path_arg, expected, index, raw, tree, max_sources, max_states, max_output, schema
):
    limits = (max_sources, max_states, max_output)
    if any(type(value) is not int or value < 1 for value in limits) or max_output < 256:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_BUDGET_INVALID", "invalid_limit"
            )
        }
    limits = tuple(
        min(value, ceiling) for value, ceiling in zip(limits, (64, 512, 64000))
    )
    path = path_arg.as_posix() if hasattr(path_arg, "as_posix") else path_arg
    tree_supplied = tree is not None
    indexed = index is not None
    if indexed:
        capture = _captured_sink_index(index, path_arg, raw, path, schema)
        if "error" in capture:
            return capture
        raw, tree, parents = capture["raw"], capture["tree"], capture["parents"]
    else:
        parents = None
    if not isinstance(path, str) or not path:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "invalid_source_path"
            )
        }
    if not isinstance(raw, bytes) or len(raw) > 1_000_000:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_BUDGET_EXHAUSTED", "max_source_bytes"
            )
        }
    digest = hashlib.sha256(raw).hexdigest()
    if not isinstance(expected, str) or expected != digest:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_hash_mismatch"
            )
        }
    if not indexed:
        capture = _captured_sink_raw_tree(path, raw, tree, schema)
        if "error" in capture:
            return capture
        tree, parents = capture["tree"], capture["parents"]
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(encoding)
    except (SyntaxError, UnicodeError, LookupError):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_encoding_invalid"
            )
        }
    base = {
        "schema": schema,
        "status": "INCOMPLETE",
        "source": {"path": path[:1024], "sha256": digest, "bytes": len(raw)},
        "source_count": 1,
    }
    return {
        "tree": tree,
        "parents": parents,
        "text": text,
        "base": base,
        "digest": digest,
        "limits": limits,
        "indexed": indexed,
        "tree_supplied": tree_supplied,
    }


def _captured_sink_index(index, path_arg, raw, path, schema):
    inventory = getattr(index, "source_bytes", {})
    if not isinstance(path, str) or path_arg not in getattr(index, "snapshots", {}):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_not_indexed"
            )
        }
    if (
        sum(len(value) for value in inventory.values() if isinstance(value, bytes))
        > 32_000_000
    ):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_BUDGET_EXHAUSTED", "max_inventory_bytes"
            )
        }
    captured = inventory.get(path_arg)
    if raw is not None and raw != captured:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_bytes_changed"
            )
        }
    if not isinstance(captured, bytes) or len(captured) > 1_000_000:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_BUDGET_EXHAUSTED", "max_source_bytes"
            )
        }
    validation_inputs = getattr(index, "_validation_inputs", None)
    if not isinstance(validation_inputs, dict):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_validation_cache_unavailable"
            )
        }
    validation_inputs.pop(path_arg, None)
    if not index.validate(path_arg):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_snapshot_invalid"
            )
        }
    return {
        "raw": captured,
        "tree": index.snapshots[path_arg],
        "parents": index.parents[path_arg],
    }


def _captured_sink_raw_tree(path, raw, tree, schema):
    try:
        parsed = ast.parse(raw, filename=path)
        if tree is not None and ast.dump(parsed, include_attributes=True) != ast.dump(
            tree, include_attributes=True
        ):
            return {
                "error": _captured_sink_failure(
                    schema, "SINK_SOURCE_STALE", "ast_source_mismatch"
                )
            }
        tree = tree or parsed
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return {
            "error": _captured_sink_failure(
                schema, "SINK_SOURCE_STALE", "source_parse_failed"
            )
        }
    return {"tree": tree, "parents": {}}


def _captured_sink_location(node, ctx):
    base, tree, parents = ctx["base"], ctx["tree"], ctx["parents"]
    schema = base["schema"]
    span = _native_span(node) if isinstance(node, ast.AST) else None
    if span is None:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_LOCATION_UNRESOLVED", "invalid_sink_span", base
            )
        }
    if ctx["indexed"] and isinstance(node, ast.Call) and id(node) in parents:
        return {"node": node, "parents": parents, "source_ast_nodes_examined": 0}
    if ctx["indexed"]:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_LOCATION_UNRESOLVED", "sink_not_in_captured_tree", base
            )
        }
    matches = []
    for count, item in enumerate(ast.walk(tree), 1):
        if count > 200_000:
            return {
                "error": _captured_sink_failure(
                    schema, "SINK_BUDGET_EXHAUSTED", "max_source_ast_nodes", base
                )
            }
        parents.update({id(child): item for child in ast.iter_child_nodes(item)})
        if (
            isinstance(item, ast.Call)
            and _native_span(item) == span
            and ast.dump(item, include_attributes=True)
            == ast.dump(node, include_attributes=True)
        ):
            matches.append(item)
    if ctx["tree_supplied"] and id(node) not in parents:
        return {
            "error": _captured_sink_failure(
                schema, "SINK_LOCATION_UNRESOLVED", "sink_not_in_supplied_tree", base
            )
        }
    if len(matches) == 1:
        return {
            "node": matches[0],
            "parents": parents,
            "source_ast_nodes_examined": count,
        }
    return {
        "error": _captured_sink_failure(
            schema, "SINK_LOCATION_UNRESOLVED", "sink_span_not_unique", base
        )
    }


def _captured_sink_fact(item, path, digest, status="OBSERVED"):
    span = _native_span(item)
    return (
        {"status": status, "source": {"path": path, "sha256": digest, "span": span}}
        if span is not None
        else {"status": "UNKNOWN", "reason": "span_unavailable"}
    )


def _captured_sink_excerpt(item, text, truncation):
    excerpt = ast.get_source_segment(text, item)
    if not isinstance(excerpt, str):
        return ""
    if len(excerpt) > 512:
        if "excerpt_truncated" not in truncation:
            truncation.append("excerpt_truncated")
        return excerpt[:512] + "[truncated]"
    return excerpt


def _captured_sink_scope(node, parents, fact, budget, base):
    scope = node
    while id(scope) in parents:
        scope = parents[id(scope)]
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            break
    else:
        scope = None
    row, body, statement = (
        {"status": "UNKNOWN", "reason": "no_enclosing_callable"},
        None,
        None,
    )
    if scope is not None:
        statement = node
        while id(statement) in parents and parents[id(statement)] is not scope:
            statement = parents[id(statement)]
        if (
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            and statement in scope.body
        ):
            body = scope.body
            row = {
                "status": "OBSERVED",
                "name": scope.name,
                "kind": type(scope).__name__,
                **fact(scope),
            }
        else:
            row = {
                "status": "UNKNOWN",
                "reason": "sink_outside_callable_body",
                **fact(scope),
            }
    nodes, stack = [], [scope] if body is not None else []
    while stack:
        item = stack.pop()
        nodes.append(item)
        if len(nodes) > budget:
            return {
                "error": _captured_sink_failure(
                    base["schema"], "SINK_BUDGET_EXHAUSTED", "max_states", base
                )
            }
        if item is not scope and isinstance(
            item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        stack.extend(ast.iter_child_nodes(item))
    return {
        "scope": scope,
        "body": body,
        "statement": statement,
        "nodes": nodes,
        "row": row,
    }


def _captured_sink_arguments(node, fact, excerpt):
    arguments, names = [], set()
    for index, value in enumerate(node.args):
        arguments.append(
            {
                "position": index,
                "kind": "starred" if isinstance(value, ast.Starred) else "positional",
                "expression": excerpt(value),
                "span": _native_span(value),
                **fact(value),
            }
        )
        names.update(
            item.id
            for item in ast.walk(value)
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)
        )
    for keyword in node.keywords:
        value = keyword.value
        arguments.append(
            {
                "keyword": keyword.arg,
                "kind": "expanded_keyword" if keyword.arg is None else "keyword",
                "expression": excerpt(value),
                "span": _native_span(value),
                **fact(value),
            }
        )
        names.update(
            item.id
            for item in ast.walk(value)
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)
        )
    callees = [
        item
        for item in ast.walk(node.func)
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)
    ]
    names.update(item.id for item in callees)
    return arguments, names, callees


def _captured_sink_imports(tree, scope, nodes, parents, fact, budget, base):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    modules = [
        item for item in tree.body if isinstance(item, (ast.Import, ast.ImportFrom))
    ]
    if len(nodes) + len(modules) > budget:
        return {
            "error": _captured_sink_failure(
                base["schema"], "SINK_BUDGET_EXHAUSTED", "max_states", base
            )
        }
    rows, params = [], _captured_sink_parameter_names(scope)
    for item in modules + [
        row for row in nodes if isinstance(row, (ast.Import, ast.ImportFrom))
    ]:
        owner = _captured_sink_enclosing_callable(item, parents)
        if owner not in (None, scope):
            continue
        container = owner.body if owner is not None else tree.body
        for alias in item.names:
            name = alias.asname or (
                alias.name.split(".")[0] if isinstance(item, ast.Import) else alias.name
            )
            wildcard = isinstance(item, ast.ImportFrom) and alias.name == "*"
            stable = (
                not wildcard
                and binding_occurrences(container, name) == [item]
                and name not in params
            )
            status = "OBSERVED" if stable else "UNKNOWN"
            rows.append(
                {
                    "name": name,
                    "module": (
                        item.module if isinstance(item, ast.ImportFrom) else alias.name
                    ),
                    "kind": type(item).__name__,
                    "status": status,
                    "reason": None if stable else "binding_replaced_or_ambiguous",
                    "span": _native_span(item),
                    **fact(item, status),
                }
            )
    return {
        "rows": rows,
        "module_imports": modules,
        "states_used": sum(len(item.names) for item in modules),
        "binding_occurrences": binding_occurrences,
    }


def _captured_sink_values(
    node, names, scope, body, statement, nodes, parents, tree, fact, excerpt
):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    if body is None:
        return [
            {
                "name": name,
                "status": "UNKNOWN",
                "reason": "no_supported_callable_scope",
                "origin": "UNRESOLVED",
                "definitions": [],
                "replacements": [],
            }
            for name in sorted(names)
        ]
    params = _captured_sink_parameter_names(scope)
    reflective = _captured_sink_reflective_barrier(node, scope, nodes, parents)
    pending, visited, result = sorted(names), set(), []
    while pending:
        name = pending.pop(0)
        if name in visited:
            continue
        visited.add(name)
        evidence = _captured_sink_value(
            name,
            scope,
            body,
            statement,
            parents,
            tree,
            params,
            fact,
            excerpt,
            binding_occurrences,
        )
        value, assignment = evidence["value"], evidence["assignment"]
        if assignment is not None:
            pending.extend(
                row.id
                for row in ast.walk(assignment.value)
                if isinstance(row, ast.Name)
                and isinstance(row.ctx, ast.Load)
                and row.id not in visited
                and row.id not in pending
            )
        if reflective:
            value.update(
                status="UNKNOWN",
                reason="reflective_binding_possible",
                origin="UNRESOLVED",
            )
            value["replacements"].append(
                {"kind": "REFLECTIVE_WRITE_POSSIBLE", **fact(node, "UNKNOWN")}
            )
        result.append(value)
    return result


def _captured_sink_reflective_barrier(node, scope, nodes, parents):
    """Return whether a reflective call can precede or feed this selected sink."""
    reflective_names = {
        "exec",
        "eval",
        "globals",
        "locals",
        "vars",
        "setattr",
        "delattr",
    }
    selected_span = _native_span(node)
    selected_start = tuple(selected_span[:2]) if selected_span else None
    selected_subtree = {id(item) for item in ast.walk(node)}
    for item in nodes:
        if (
            not isinstance(item, ast.Call)
            or not isinstance(item.func, ast.Name)
            or item.func.id not in reflective_names
            or item is node
        ):
            continue
        if id(item) in selected_subtree:
            return True
        if _captured_sink_enclosing_callable(item, parents) is not scope:
            continue
        span = _native_span(item)
        if selected_start is None or span is None:
            return True
        if tuple(span[:2]) <= selected_start:
            return True
    return False


def _captured_sink_value(
    name,
    scope,
    body,
    statement,
    parents,
    tree,
    params,
    fact,
    excerpt,
    binding_occurrences,
):
    bindings = binding_occurrences(body, name)
    rows = []
    for binding in bindings:
        statement_node = (
            parents.get(id(binding)) if isinstance(binding, ast.Name) else binding
        )
        if statement_node is None:
            statement_node = binding
        rows.append(
            {
                "kind": type(binding).__name__,
                "binding_span": _native_span(binding),
                "expression": excerpt(statement_node),
                **fact(statement_node, "UNKNOWN"),
            }
        )
    assignment = None
    if (
        len(bindings) == 1
        and isinstance(bindings[0], ast.Name)
        and isinstance(bindings[0].ctx, ast.Store)
    ):
        candidate = parents.get(id(bindings[0]))
        targets = (
            candidate.targets
            if isinstance(candidate, ast.Assign)
            else [candidate.target]
            if isinstance(candidate, ast.AnnAssign)
            else []
        )
        if (
            candidate in body
            and body.index(candidate) < body.index(statement)
            and getattr(candidate, "value", None) is not None
            and len(targets) == 1
            and targets[0] is bindings[0]
        ):
            assignment = candidate
    if assignment is not None:
        value = {
            "name": name,
            "status": "INFERRED",
            "reason": None,
            "origin": "LOCAL_DEFINITION",
            "definitions": [
                {
                    "expression": excerpt(assignment.value),
                    "span": _native_span(assignment),
                    **fact(assignment),
                }
            ],
            "replacements": [],
        }
        value["definitions"][0]["target_source"] = fact(
            assignment.targets[0]
            if isinstance(assignment, ast.Assign)
            else assignment.target
        )
    elif not bindings and name in params:
        args = (
            *scope.args.posonlyargs,
            *scope.args.args,
            *scope.args.kwonlyargs,
            *([scope.args.vararg] if scope.args.vararg else []),
            *([scope.args.kwarg] if scope.args.kwarg else []),
        )
        arg = next(row for row in args if row.arg == name)
        value = {
            "name": name,
            "status": "INFERRED",
            "reason": None,
            "origin": "CALLABLE_PARAMETER",
            "definitions": [
                {"kind": "PARAMETER", "span": _native_span(arg), **fact(arg)}
            ],
            "replacements": [],
        }
    elif not bindings and any(
        row in tree.body for row in binding_occurrences(tree.body, name)
    ):
        module_bindings = binding_occurrences(tree.body, name)
        if len(module_bindings) == 1 and isinstance(
            module_bindings[0], (ast.Import, ast.ImportFrom)
        ):
            value = {
                "name": name,
                "status": "INFERRED",
                "reason": None,
                "origin": "LEXICAL_IMPORT",
                "definitions": [
                    {
                        "kind": type(module_bindings[0]).__name__,
                        "span": _native_span(module_bindings[0]),
                        **fact(module_bindings[0]),
                    }
                ],
                "replacements": [],
            }
        else:
            value = {
                "name": name,
                "status": "UNKNOWN",
                "reason": "module_binding_ambiguous",
                "origin": "UNRESOLVED",
                "definitions": [],
                "replacements": rows,
            }
    else:
        value = {
            "name": name,
            "status": "UNKNOWN",
            "reason": (
                "binding_replaced_or_not_straight_line"
                if bindings
                else "no_source_definition_or_parameter"
            ),
            "origin": "UNRESOLVED",
            "definitions": [],
            "replacements": rows,
        }
    return {"value": value, "assignment": assignment}


def _captured_sink_guards(node, scope, parents, fact, excerpt):
    guards, current = [], node
    control = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.Try,
        getattr(ast, "TryStar", ast.Try),
        ast.With,
        ast.AsyncWith,
        ast.Match,
        ast.Assert,
    )
    while id(current) in parents and parents[id(current)] is not scope:
        current = parents[id(current)]
        if isinstance(current, control):
            test = getattr(current, "test", None) or getattr(current, "subject", None)
            guards.append(
                {
                    "kind": type(current).__name__,
                    "expression": excerpt(test) if test is not None else "",
                    "semantics": "UNKNOWN",
                    "span": _native_span(current),
                    **fact(current),
                }
            )
    return guards


def _captured_sink_callee_binding(names, scope, body, tree, module_imports, fact):
    from .credential_role_constructor_provider_audit_base import binding_occurrences

    name = names[0].id if names else None
    row = {"status": "UNKNOWN", "reason": "unresolved_callee_binding", "name": name}
    if name is None or body is None:
        return row
    if any(
        isinstance(item, ast.ImportFrom)
        and any(alias.name == "*" for alias in item.names)
        for item in module_imports
    ):
        row["reason"] = "wildcard_import_may_bind_name"
    elif not binding_occurrences(
        body, name
    ) and name not in _captured_sink_parameter_names(scope):
        bindings = binding_occurrences(tree.body, name)
        if (
            len(bindings) == 1
            and bindings[0] in tree.body
            and isinstance(bindings[0], (ast.Import, ast.ImportFrom))
        ):
            row = {
                "status": "INFERRED",
                "reason": None,
                "name": name,
                "declaration": fact(bindings[0]),
            }
    return row


def _captured_sink_enclosing_callable(node, parents):
    current = node
    while id(current) in parents:
        current = parents[id(current)]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return current
    return None


def _captured_sink_parameter_names(scope):
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        return set()
    args = scope.args
    parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    parameters.extend(item for item in (args.vararg, args.kwarg) if item is not None)
    return {item.arg for item in parameters}


def _security_shell_call_shape_for_flow(call, canonical):
    """Allow inert process options around an explicitly enabled shell sink."""
    if (
        canonical
        not in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
            "subprocess.Popen",
        }
        or len(call.args) != 1
        or isinstance(call.args[0], ast.Starred)
    ):
        return False
    keywords = {item.arg: item.value for item in call.keywords}
    if (
        None in keywords
        or len(keywords) != len(call.keywords)
        or "shell" not in keywords
        or (not isinstance(keywords["shell"], ast.Constant))
        or (keywords["shell"].value is not True)
    ):
        return False
    inert_options = {
        "shell",
        "stdin",
        "stdout",
        "stderr",
        "timeout",
        "check",
        "cwd",
        "env",
        "text",
        "encoding",
        "errors",
        "universal_newlines",
        "bufsize",
        "close_fds",
        "start_new_session",
        "creationflags",
    }
    return set(keywords).issubset(inert_options)


def _security_local_provider_identity_uncertain(module, aliases, roots, *, audit):
    """Ignore only read-only subprocess stream constants in otherwise exact provider checks."""
    from .finite_capture_audit_base import finite_provider_mutation_index
    from .review_audits_base import _resolved_ast_name

    nodes = list(ast.walk(module))
    parents = {
        id(child): parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    mutations = finite_provider_mutation_index(
        nodes, aliases, SimpleNamespace(_resolved_ast_name=_resolved_ast_name), parents
    )
    if "subprocess" in roots:
        inert = set()
        for node in nodes:
            if not (
                isinstance(node, ast.Attribute)
                and node.attr in {"STDOUT", "PIPE", "DEVNULL"}
                and isinstance(node.ctx, ast.Load)
                and (audit._resolve(node, aliases) == f"subprocess.{node.attr}")
            ):
                continue
            keyword = parents.get(id(node))
            call = (
                parents.get(id(keyword)) if isinstance(keyword, ast.keyword) else None
            )
            if (
                isinstance(keyword, ast.keyword)
                and keyword.value is node
                and (keyword.arg in {"stdin", "stdout", "stderr"})
                and isinstance(call, ast.Call)
                and audit.security_call_name(call, aliases).startswith("subprocess.")
            ):
                inert.add((f"subprocess.{node.attr}", "*"))
        mutations = [item for item in mutations if item not in inert]
    return any(
        (
            path == root or path.startswith(root + ".")
            for path, _attribute in mutations
            for root in roots
        )
    )


_NATIVE_INPUT_EPOCH_BINDINGS = tuple(
    (module, names.split())
    for module, names in {
        "factoryline.semantic_credential_sensor": """
        _signing_provider_clear _signing_provider_reads _signing_bound_providers_clear
        _security_builtin_identity_closed _provider_identity_uncertain _provider_path_conflicts
        _native_input_provider_inventory http_request_payload
        _http_request_subscript_payload _http_request_call_payload
        _http_request_attribute_payload _flask_request_body_kind
        _credential_get_source_key _http_request_mapping
        _request_mapping_value_unchanged _request_mapping_aliases
        _request_mapping_mutation _django_http_body_payload
        _native_request_data_member _new_security_request_alias_memo
        _security_scope_request_aliases _security_scope_request_aliases_uncached
        _security_request_alias_module_bindings
        _security_store_request_alias_bindings
        supported_security_precondition tls_finding log_security_precondition
        bind_request_sink_precondition _security_request_sink_slot
        security_precondition_providers_stable _native_input_precondition_eligible
        """,
        "factoryline.captured_security_audit": """
        _security_request_binary_decode_kind _security_bind_local_native_input_precondition _security_local_request_provider_identity_uncertain _security_shell_call_shape_for_flow _security_local_provider_identity_uncertain _native_input_inventory_epoch
        """,
        "factoryline.import_context": """
        finite_key_reflection_reads _finite_loop_reflection_reads _finite_dictionary_key_domain _finite_dictionary_key_use_closed _finite_key_reflection_call _finite_table_peers_closed import_resolution_helpers close_selected_import_sources eager_import_closure _eager_import_model_roots _eager_import_edges _eager_import_target
        """,
        "factoryline.credential_endpoint_admission": """
        _django_setting_import_closure _django_setting_import_aliases _django_setting_import_sites _django_setting_import_operand _django_import_namespace_unknown _django_importer_external
        """,
        "factoryline.credential_role_constructor_provider": """
        binding_occurrences _binds
        """,
        "factoryline.credential_role_identity_effects": """
        source_symbol_index
        """,
        "factoryline.mock_fixture_provenance": """
        _django_import_rows _django_name _django_assignment
        """,
        "factoryline.review_integrity": """
        _security_request_binary_decode_kind _security_bind_local_native_input_precondition _security_local_request_provider_identity_uncertain _security_shell_call_shape_for_flow _security_local_provider_identity_uncertain
        bind_security_call_scopes _bind_security_scope_node _bind_security_function
        _bind_security_class _function_annotations _security_scope_local_names
        _security_scope_nonlocal_names _security_scope_declared_names
        _security_module_scope _security_apply_import_bindings
        security_precondition_providers_confirmed _security_source_sink_findings_bound
        _security_scope_request_aliases
        _security_unsafe_flask_file_save _security_upload_path_expression
        tls_verification_disabled
        """,
        "factoryline.audit_log_flow": """
        audit_log_source_findings
        """,
        "factoryline.finite_capture": """
        finite_provider_mutation_index _provider_mutation_for_node
        _provider_mutation_facts _record_provider_paths _record_provider_capture
        _provider_alias_bindings _provider_paths _provider_call_argument
        _reflective_provider_write _foreign_provider_inputs
        _foreign_provider_source_mutations _project_provider_inventory
        """,
        "factoryline.credential_role_paths": """
        matches_regenerated_security_precondition valid_security_precondition
        security_effect_fact_matches logging_consumer_configuration
        logging_security_effect_witness logging_security_precondition source_span
        upload_path_expression bind_request_sink_precondition tls_security_finding
        upload_name_origin upload_join_effect upload_concat_effect source_domain_guarded
        _literal_domain _domain_choices _domain_corridor _upload_domain
        _logging_plain_source logging_domain_guarded module_binding
        _upload_control_path _upload_definition_reaches _upload_receiver_names
        _upload_prior_field_write _upload_filename_mutated
        bind_upload_sink_precondition
        regenerate_security_source_model
        _logging_configuration _logging_direct_configuration
        _logging_declared_configuration _logging_active_settings
        _logging_node_possible _logging_reference _logging_dict_fields
        _logging_literal _logging_assignment _logging_receiver
        _logging_receiver_name _logging_receiver_assignments _logging_call_level
        _logging_logger_route _logging_logger_entry _logging_root_route
        _logging_plain_handler_routes _logging_plain_handler_route
        _logging_plain_formatter _logging_route_facts _logging_config_sections
        _logging_mutation_present _logging_local_mutation_present
        _logging_filter_provider_uncertain
        logging_input_value_trace logging_merge_log_flow
        """,
        "factoryline.review_audits": """
        _name _resolved_ast_name _security_aliases _bound_names _binding_name
        _iter_ast_nodes
        """,
        "factoryline.intent_quality": """
        _security_scope_request_aliases
        """,
        "factoryline": """
        _source_binding_helpers _bind_source_call _source_call_signature
        """,
    }.items()
)


def _mapped_scope_referenced(tree, relative, prefix):
    package = ".".join(relative.parts[:-1])
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                try:
                    module = resolve_name("." * node.level + module, package)
                except ImportError:
                    continue
            names = [module, *(f"{module}.{a.name}" for a in node.names)]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Includes literal module arguments and module:object entrypoints.
            names = [node.value.partition(":")[0]]
        else:
            continue
        if any(
            name.casefold().startswith(prefix + ".") or name.casefold() == prefix
            for name in names
        ):
            return True
    return False


def _source_role_support_hashes(support, bindings):
    """Return hashes only when every auxiliary source is valid and bound."""
    if not (
        isinstance(support, dict)
        and all(
            isinstance(path, str) and isinstance(raw, bytes) and len(raw) <= 1_000_000
            for path, raw in support.items()
        )
    ):
        return {}
    hashes = {}
    for path, raw in support.items():
        digest = hashlib.sha256(raw).hexdigest()
        if path in bindings and digest != bindings[path]:
            return {}
        hashes[path] = digest
    return hashes


def source_role_capture_context(source_bytes, bindings, context):
    """Bind auxiliary role bytes without modifying the Python inventory."""
    support = getattr(source_bytes, "source_role_sources", {})
    support_hashes = _source_role_support_hashes(support, bindings)
    if not support_hashes:
        support = {}
    role_bindings = dict(bindings)
    role_bindings.update(support_hashes)
    role_context = context
    if (
        support
        and isinstance(context, dict)
        and isinstance(context.get("captured"), dict)
    ):
        capture = getattr(source_bytes, "source_role_capture", None)
        role_context = {
            **context,
            "captured": {**context["captured"], **support},
            "hatch_alternate_absent": isinstance(capture, dict)
            and capture.get("hatch_alternate_absent") is True,
        }
    return role_context, role_bindings


def _archive_redaction_domain(captured, path, *, line, credential_name):
    if (
        not isinstance(line, int)
        or not isinstance(credential_name, str)
        or not re.search(
            r"secret|password|token|credential|api[_-]?key|private[_-]?key",
            credential_name,
            re.IGNORECASE,
        )
    ):
        return None
    candidate_path = path.as_posix()
    source = captured.get(candidate_path)
    manifest = captured.get("archive/manifest.json")
    readme = captured.get("archive/README.md")
    if not all(isinstance(raw, bytes) for raw in (source, manifest, readme)):
        return None
    try:
        source_hash = hashlib.sha256(source).hexdigest()
        manifest_rows = json.loads(manifest)
        document = ast.parse(source.decode("utf-8"))
        readme_text = readme.decode("utf-8").lower()
    except (UnicodeDecodeError, SyntaxError, ValueError, TypeError):
        return None
    if not isinstance(manifest_rows, list) or not all(
        phrase in readme_text
        for phrase in ("historical source archive", "sanitized", "secret")
    ):
        return None
    manifest_row = next(
        (
            row
            for row in manifest_rows
            if isinstance(row, dict)
            and row.get("published") == candidate_path
            and row.get("published_sha256") == source_hash
            and isinstance(row.get("transformations"), list)
            and any(
                isinstance(item, str)
                and "secret" in item.lower()
                and re.search(r"(?:removed|redacted|sanitized)", item, re.I)
                for item in row["transformations"]
            )
        ),
        None,
    )
    if manifest_row is None:
        return None
    for node in ast.walk(document):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.lineno != line:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names = {
            target.id if isinstance(target, ast.Name) else target.attr
            for root in targets
            for target in ast.walk(root)
            if isinstance(target, ast.Name | ast.Attribute)
        }
        value = node.value
        if (
            credential_name in names
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and re.fullmatch(
                r"[\[({<]\s*(?:removed|redacted|sanitized)"
                r"(?:[-_\s]+[A-Za-z][A-Za-z0-9]{0,23}){1,4}\s*[\])}>]",
                value.value,
                re.I,
            )
        ):
            return {
                "schema": "factory.security.source-role-archive-redaction.v1",
                "role": "archive",
                "application_authority": "UNKNOWN",
                "proof_scope": "source_bound_archive_redaction_manifest",
                "redaction": "DECLARED_SECRET_REMOVAL",
                "candidate_path": candidate_path,
                "candidate_sha256": source_hash,
                "credential_name": credential_name,
                "assignment_line": line,
                "manifest_path": "archive/manifest.json",
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                "documentation_path": "archive/README.md",
                "documentation_sha256": hashlib.sha256(readme).hexdigest(),
                "claim_boundary": (
                    "The captured archive manifest identifies this exact credential "
                    "assignment as sanitized; the raw finding remains and runtime "
                    "or deployment safety is unassessed."
                ),
                "supporting_sources": {
                    candidate_path: source_hash,
                    "archive/manifest.json": hashlib.sha256(manifest).hexdigest(),
                    "archive/README.md": hashlib.sha256(readme).hexdigest(),
                },
            }
    return None


def _hatch_alternate_absent(workspace):
    try:
        (workspace / "hatch.toml").lstat()
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def _tier_report_auxiliary_role_paths(tier_report):
    expected = {"archive/README.md", "archive/manifest.json"}
    paths = set()
    for row in (tier_report or {}).get("ledger", []):
        if not isinstance(row, dict):
            continue
        observation = row.get("credential_authority_observation")
        domain = (
            observation.get("authority_domain")
            if isinstance(observation, dict)
            else None
        )
        if (
            isinstance(domain, dict)
            and domain.get("selection_basis") == "hatch_explicit_consumer_root"
        ):
            paths.update(
                ("pyproject.toml", f"{domain.get('scope_root')}/pyproject.toml")
            )
        supporting = (
            observation.get("supporting_sources", [])
            if isinstance(observation, dict)
            else []
        )
        if any(
            isinstance(source, dict) and source.get("path") in expected
            for source in supporting
        ):
            paths.update(expected)
    return paths


def _auxiliary_role_support_current(audit, capture):
    support = capture.get("sources")
    bindings = capture.get("bindings")
    workspace = capture.get("workspace")
    if not (
        isinstance(support, dict)
        and isinstance(bindings, list)
        and len(bindings) == len(support)
        and isinstance(workspace, Path)
    ):
        return False
    by_path = {
        row["path"]: row
        for row in bindings
        if isinstance(row, dict) and isinstance(row.get("path"), str)
    }
    if set(by_path) != set(support) or not _archive_support_matches(support, by_path):
        return False
    if capture.get("hatch_alternate_absent") is True and not _hatch_alternate_absent(
        workspace
    ):
        return False
    try:
        audit._verify_security_bindings(workspace, bindings)
    except (OSError, audit.ReviewAuditError, audit.RuntimeAuditError):
        return False
    return True


def _archive_support_matches(support, bindings):
    return all(
        isinstance(raw, bytes)
        and len(raw) == bindings[path].get("bytes")
        and sha256(raw).hexdigest() == bindings[path].get("sha256")
        for path, raw in support.items()
    )


def _revalidate_scan_role_support(audit, core, captured, primitive, native_rows):
    role_capture = getattr(captured, "source_role_capture", None)
    required = _tier_report_auxiliary_role_paths(core.get("finding_tier_report"))
    if (
        isinstance(role_capture, dict)
        and isinstance(role_capture.get("sources"), dict)
        and role_capture["sources"]
    ):
        invalidate_role_support = (
            not required.issubset(role_capture["sources"])
            or (
                "pyproject.toml" in required
                and role_capture.get("hatch_alternate_absent") is not True
            )
            or not _auxiliary_role_support_current(audit, role_capture)
        )
    else:
        invalidate_role_support = bool(required)
    if invalidate_role_support:
        if isinstance(role_capture, dict):
            role_capture.update(
                sources={}, bindings=[], workspace=None, hatch_alternate_absent=False
            )
        ledger = core.get("finding_tier_report", {}).get("ledger", [])
        raw_findings = [
            deepcopy(row["raw_finding"])
            for row in ledger
            if isinstance(row, dict) and isinstance(row.get("raw_finding"), dict)
        ]
        coverage_complete = core.get("audit_coverage", {}).get("complete") is True
        core["finding_tier_report"] = primitive.build_finding_tier_report(
            raw_findings,
            core.get("primitive_observations", []),
            core.get("sources", []),
            captured,
            coverage_state=coverage_complete,
            partition_state="VALIDATED" if coverage_complete else "INCOMPLETE",
            _verifier_native_rows=native_rows,
        )
