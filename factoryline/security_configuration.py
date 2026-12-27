"""Read bounded Python AST evidence for selected security configurations."""

from __future__ import annotations

import ast
from .precision_memory import file_role as file_role


_SCOPE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_CONTROL_TYPES = tuple(
    getattr(ast, n) for n in "If For AsyncFor While Try With AsyncWith Match".split()
)
_DEFERRED_TYPES = tuple(
    getattr(ast, n) for n in "Lambda ListComp SetComp DictComp GeneratorExp".split()
)


def _canonical(node, aliases, expression=None):
    from .review_integrity import (
        _security_flow_bindings,
        _security_scope_request_aliases,
    )
    from .review_audits import _name

    if expression is None:
        resolved, _ = _security_flow_bindings(node, aliases)
    else:
        resolved = _security_scope_request_aliases(
            getattr(node, "_security_lexical_scope", None),
            aliases,
            getattr(node, "_security_flow_statement", None),
        )
    raw = _name(node.func if expression is None else expression)
    head, _, tail = raw.partition(".")
    if head not in resolved or _relative_binding(node, head):
        return ""
    reference = resolved[head]
    return (
        raw
        if raw == reference or raw.startswith(reference + ".")
        else reference + ("." + tail if tail else "")
    )


def _relative_binding(node, head):
    from .review_integrity import _security_module_scope, _security_scope_body
    from .review_audits import _bound_names

    scope = getattr(node, "_security_lexical_scope", None)
    module = _security_module_scope(scope)
    for owner in (scope, module):
        relative = None
        for statement in _security_scope_body(owner):
            if owner is scope and statement is getattr(
                node, "_security_flow_statement", None
            ):
                break
            if isinstance(
                statement, (ast.Import, ast.ImportFrom)
            ) and head in _bound_names(statement):
                relative = bool(getattr(statement, "level", 0))
        if relative is not None:
            return relative
    return False


def _expanded(node):
    return any(isinstance(arg, ast.Starred) for arg in node.args) or any(
        kw.arg is None for kw in node.keywords
    )


def _keyword(call, name, position=None):
    value = next((item.value for item in call.keywords if item.arg == name), None)
    if value is None and position is not None and len(call.args) > position:
        return call.args[position]
    return value


def _literal_bool(node):
    value = getattr(node, "value", None)
    return value if type(value) is bool else None


def yaml_safe_loader(call, aliases):
    """Credit only an unmutated canonical safe loader in an exact argument slot."""
    from .semantic_credential_sensor import yaml_load_call_signature

    if not yaml_load_call_signature(call):
        return False
    loader = _keyword(call, "Loader", 1)
    if loader is None:
        return False
    selected = _canonical(call, aliases, loader)
    if selected not in {
        "yaml.SafeLoader",
        "yaml.CSafeLoader",
        "yaml.BaseLoader",
        "yaml.CBaseLoader",
        "yaml.loader.SafeLoader",
        "yaml.loader.BaseLoader",
        "yaml.cyaml.CSafeLoader",
        "yaml.cyaml.CBaseLoader",
    }:
        return False
    from .review_integrity import _security_module_scope
    from .semantic_credential_sensor import yaml_loader_provider_uncertain

    module = _security_module_scope(getattr(call, "_security_lexical_scope", None))
    if module is None:
        return False
    provider_nodes = tuple(ast.walk(module))
    if any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and _canonical(call, aliases, n.func.value) == selected
        for n in provider_nodes
    ):
        return False
    return not yaml_loader_provider_uncertain(module, aliases, selected)


def _environment_autoescape(call):
    if _expanded(call):
        return "dynamic"
    value = _keyword(call, "autoescape")
    if value is None and len(call.args) > 16:
        value = call.args[16]
    if value is None:
        return "omitted"
    if _literal_bool(value) is False:
        return "explicit_false"
    if _literal_bool(value) is True:
        return "explicit_true"
    return "dynamic"


def _record(code, node, message, **facts):
    return code, node, "MEDIUM", message, facts


def _jinja_assignment(node, environments, aliases):
    from .review_audits import _bound_names

    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    value = node.value
    for target in targets:
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            if target.attr == "autoescape" and target.value.id in environments:
                environments[target.value.id] = {
                    False: "explicit_false",
                    True: "explicit_true",
                }.get(_literal_bool(value), "dynamic")
    for target in _bound_names(node):
        environments.pop(target, None)
    if (
        isinstance(value, ast.Call)
        and _canonical(value, aliases) == "jinja2.Environment"
    ):
        for target in targets:
            if isinstance(target, ast.Name):
                environments[target.id] = _environment_autoescape(value)


def _jinja_load(node, environments):
    if not isinstance(node.func, ast.Attribute) or not isinstance(
        node.func.value, ast.Name
    ):
        return None
    setting = environments.get(node.func.value.id)
    if (
        node.func.attr != "get_template"
        or setting not in {"omitted", "explicit_false"}
        or not node.args
    ):
        return None
    template = node.args[0]
    if not isinstance(template, ast.Constant) or not isinstance(template.value, str):
        return None
    if not template.value.lower().endswith((".html", ".htm", ".xhtml")):
        return None
    return _record(
        "SECURITY_JINJA_AUTOESCAPE_DISABLED",
        node,
        "An HTML template is loaded with autoescape disabled; output context and input trust are unknown.",
        template=template.value,
        configuration=setting,
        input_trust="unknown",
        output_context="unknown",
        exploitability="not_established",
    )


def _jinja_records(tree, aliases):
    records = []
    for scope in [tree] + [n for n in ast.walk(tree) if isinstance(n, _SCOPE_TYPES)]:
        environments = {}
        for statement in scope.body:
            if isinstance(statement, _CONTROL_TYPES):
                environments.clear()
                continue
            if isinstance(statement, _SCOPE_TYPES):
                environments.pop(statement.name, None)
                continue
            if any(isinstance(n, _DEFERRED_TYPES) for n in ast.walk(statement)):
                environments.clear()
                continue
            for node in ast.walk(statement):
                if isinstance(node, ast.Call):
                    record = _jinja_load(node, environments)
                    if record:
                        records.append(record)
            _jinja_assignment(statement, environments, aliases)
    return records


def _xml_records(tree, passed_aliases):
    records = []
    aliases = passed_aliases
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _canonical(node, aliases)
        if name == "lxml.etree.XMLParser":
            if _literal_bool(_keyword(node, "resolve_entities")) is True:
                records.append(
                    _record(
                        "SECURITY_XML_ENTITY_RESOLUTION",
                        node,
                        "XML entity resolution is explicitly enabled; local input and exploitability are unknown.",
                        capability="resolve_entities",
                        configuration="explicit_true",
                        parser_no_network=_literal_bool(_keyword(node, "no_network")),
                        input_trust="unknown",
                        exploitability="not_established",
                    )
                )
        elif name == "lxml.etree.XSLTAccessControl":
            unknown_kwargs = _expanded(node)
            if unknown_kwargs:
                continue
            for index, capability in ((0, "read_file"), (3, "read_network")):
                value = _keyword(node, capability)
                if value is None and len(node.args) > index:
                    value = node.args[index]
                enabled = _literal_bool(value)
                defaulted = value is None and not unknown_kwargs
                if enabled is not True and not defaulted:
                    continue
                setting = (
                    "explicit_true" if enabled is True else "documented_default_enabled"
                )
                records.append(
                    _record(
                        "SECURITY_XSLT_EXTERNAL_ACCESS",
                        node,
                        "XSLT external resource access is enabled by configuration; stylesheet trust and runtime availability are unknown.",
                        capability=capability,
                        configuration=setting,
                        runtime_default_version_dependent=defaulted,
                        input_trust="unknown",
                        exploitability="not_established",
                    )
                )
    return records


def configuration_findings(tree, aliases, relative="<source>"):
    """Return conditional Jinja and lxml configuration findings for one AST."""
    from .review_audits import _security_finding

    from .review_integrity import bind_security_call_scopes

    if not any(v.startswith(("jinja2", "lxml")) for v in aliases.values()):
        return []
    if not hasattr(tree, "_security_scope_kind"):
        bind_security_call_scopes(tree)
    messages = _jinja_records(tree, aliases) + _xml_records(tree, aliases)
    return [
        _security_finding(code, relative, node, message, severity, **facts)
        for code, node, severity, message, facts in messages
    ]


def legacy_tls_verification_risk(call, node, aliases=None):
    """Delegate canonical client TLS configuration analysis to the semantic lane."""
    from .semantic_credential_sensor import legacy_tls_verification_risk as analyze

    return analyze(call, node, aliases)


def tls_finding(call, relative, node, aliases=None):
    """Preserve the existing TLS finding entry point and live helper identity."""
    from .semantic_credential_sensor import tls_finding as analyze

    return analyze(call, relative, node, aliases)
