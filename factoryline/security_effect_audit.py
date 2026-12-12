"""Immutable security effect contracts and pure AST checks for operand slots."""

import ast
from types import MappingProxyType
from urllib.parse import urlsplit

HTTP_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)

SECURITY_EFFECT_WITNESS_SCHEMA = "factory.security.effect-witness.v1"
SECURITY_EFFECT_CONTRACTS = MappingProxyType(
    {
        "SECURITY_PATH_TRAVERSAL": MappingProxyType(
            {
                "source_role": "untrusted_request_filename",
                "consumer_role": "flask_file_storage_save",
                "effect_kind": "path_escape",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": "werkzeug.FileStorage.save",
                        "path_composition": ("os.path.join", "raw_string_concat"),
                        "destination_relation": "escape_capable",
                        "normalized_counterexample_relation": "outside_intended_base",
                        "normalization_profile": "python_os_path",
                        "intended_base_span": None,
                    }
                ),
                "effect_variants": MappingProxyType(
                    {
                        "direct_filename": MappingProxyType(
                            {
                                "effect_kind": "unbounded_upload_target",
                                "effect_facts": MappingProxyType(
                                    {
                                        "provider_id": "werkzeug.FileStorage.save",
                                        "path_composition": "direct_filename",
                                        "destination_relation": "attacker_selected_path",
                                        "normalized_counterexample_relation": "absolute_or_parent_relative_path",
                                        "normalization_profile": "python_os_path",
                                        "intended_base_span": None,
                                    }
                                ),
                            }
                        )
                    }
                ),
            }
        ),
        "SECURITY_TLS_VERIFY_DISABLED": MappingProxyType(
            {
                "source_role": "tls_verification_configuration",
                "consumer_role": "known_tls_client_request",
                "effect_kind": "tls_peer_authentication_bypass",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": (
                            "httpx.AsyncClient",
                            "httpx.Client",
                            "httpx.stream",
                            "urllib.request.urlopen",
                            *(
                                f"{module}.{method}"
                                for module in ("httpx", "requests")
                                for method in sorted(HTTP_CLIENT_METHODS)
                            ),
                        ),
                        "verification_setting": ("literal_false", "unverified_context"),
                        "transport_relation": ("static_https", "https_capable"),
                        "https_operation_span": None,
                    }
                ),
            }
        ),
        "SECURITY_LOG_INJECTION": MappingProxyType(
            {
                "source_role": "newline_capable_untrusted_text",
                "consumer_role": "line_delimited_log",
                "effect_kind": "log_record_boundary_injection",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": tuple(
                            f"logging.{level}"
                            for level in (
                                "debug",
                                "info",
                                "warning",
                                "error",
                                "critical",
                                "exception",
                                "log",
                            )
                        ),
                        "newline_capability": "CR_LF",
                        "neutralization": "none",
                        "consumer_format": "%(message)s",
                        "consumer_config_path": None,
                        "consumer_config_sha256": None,
                        "consumer_config_span": None,
                        "consumer_handler_id": (
                            "logging.FileHandler",
                            "logging.StreamHandler",
                            "logging.handlers.RotatingFileHandler",
                            "logging.handlers.TimedRotatingFileHandler",
                            "logging.handlers.WatchedFileHandler",
                        ),
                        "consumer_handler_span": None,
                        "consumer_handler_key": None,
                        "consumer_logger_id": None,
                        "consumer_call_level": (
                            "debug",
                            "info",
                            "warning",
                            "error",
                            "critical",
                        ),
                        "consumer_effective_level": (
                            "NOTSET",
                            "DEBUG",
                            "INFO",
                            "WARNING",
                            "ERROR",
                            "CRITICAL",
                        ),
                        "consumer_formatter_id": "logging.Formatter",
                        "consumer_formatter_span": None,
                        "consumer_formatter_key": None,
                        "activation_path": None,
                        "activation_sha256": None,
                        "activation_span": None,
                    }
                ),
            }
        ),
    }
)


_AUTH_CALLS = frozenset({"requests.auth.HTTPBasicAuth", "httpx.BasicAuth"})

_HTTP_PROVIDERS = frozenset(
    f"{module}.{method}"
    for module in ("requests", "httpx")
    for method in HTTP_CLIENT_METHODS
)


def _basic_auth_password(call, raw):
    if raw not in _AUTH_CALLS:
        return None
    if len(call.args) == 2 and not call.keywords:
        return call.args[1]
    if call.args or sorted(item.arg for item in call.keywords) != [
        "password",
        "username",
    ]:
        return None
    return next(item.value for item in call.keywords if item.arg == "password")


def _url_password(node):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return ""
    try:
        parsed = urlsplit(node.value)
        if parsed.scheme not in {"http", "https"} or not parsed.username:
            return ""
        return parsed.password or ""
    except (ValueError, UnicodeError):
        return ""


def _authorization_header_value(headers):
    exact_keys = {}
    for key, value in zip(headers.keys, headers.values):
        if (
            key is None
            or not isinstance(key, ast.Constant)
            or not isinstance(key.value, str)
        ):
            return None
        exact_keys[key.value] = value
    selected = None
    for key, value in exact_keys.items():
        if key.casefold() == "authorization":
            selected = value
    return selected


def _provider_path_conflicts(path, attribute, selected):
    effective = path if attribute == "*" else path + "." + attribute
    return (
        effective == selected
        or effective.startswith(selected + ".")
        or selected.startswith(effective + ".")
    )


def _yaml_consumer_call(node, parents):
    child = node
    parent = parents.get(id(child))
    while parent is not None and not isinstance(parent, ast.Call):
        if isinstance(parent, ast.keyword):
            child = parent.value
            parent = parents.get(id(parent))
            continue
        child = parent
        parent = parents.get(id(parent))
    call = parent
    return (call, child) if isinstance(call, ast.Call) else (None, child)


def _yaml_consumer_slot_present(call, child):
    return any(
        item.arg in {"Loader", "Dumper"} and item.value is child
        for item in call.keywords
    ) or any(index < len(call.args) and call.args[index] is child for index in (1, 2))


def _yaml_consumer_module(call, parents):
    module = call
    while id(module) in parents:
        module = parents[id(module)]
    return module if isinstance(module, ast.Module) else None


def _yaml_consumer_binding(call, child, aliases, canonicalize):
    canonical = canonicalize(call, aliases)
    if canonical in {"yaml.load", "yaml.load_all"} and not yaml_load_call_signature(
        call
    ):
        return None
    parameter = _YAML_TYPED_CONSUMER_SLOTS.get(canonical)
    if parameter is None or len({item.arg for item in call.keywords}) != len(
        call.keywords
    ):
        return None
    if any(item.arg is None for item in call.keywords):
        return None
    keyword = next((item for item in call.keywords if item.arg == parameter[0]), None)
    if keyword is not None:
        if len(call.args) > parameter[1] or keyword.value is not child:
            return None
    elif len(call.args) <= parameter[1] or call.args[parameter[1]] is not child:
        return None
    return canonical


def yaml_load_call_signature(call):
    """Validate the modeled PyYAML load/load_all call binding without guessing defaults."""
    return isinstance(call, ast.Call) and _yaml_load_signature_shape(call)


def _yaml_load_signature_shape(call):
    if any(isinstance(argument, ast.Starred) for argument in call.args):
        return False
    names = [keyword.arg for keyword in call.keywords]
    return (
        all(name is not None for name in names)
        and len(names) == len(set(names))
        and all(name in {"stream", "Loader"} for name in names)
        and len(call.args) <= 2
        and not (call.args and "stream" in names)
        and not (len(call.args) > 1 and "Loader" in names)
        and bool(call.args or "stream" in names)
    )


_YAML_TYPED_CONSUMER_SLOTS = MappingProxyType(
    {
        "yaml.load": ("Loader", 1),
        "yaml.load_all": ("Loader", 1),
        "yaml.compose": ("Loader", 1),
        "yaml.compose_all": ("Loader", 1),
        "yaml.parse": ("Loader", 1),
        "yaml.scan": ("Loader", 1),
        "yaml.dump": ("Dumper", 2),
        "yaml.dump_all": ("Dumper", 2),
    }
)
