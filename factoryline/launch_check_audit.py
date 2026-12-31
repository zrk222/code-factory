"""Offline Launch Check rules, inventory and review rendering."""

from __future__ import annotations
from functools import cache
from pathlib import Path
import ast
import base64
import json
import os
import re
import stat
from typing import Any
from .runtime_audit_process import git_inventory_names
from .runtime_audit_policy import structured_text_shape
from .worker_budget import optimal_worker_count, ordered_work
from .security_sensors.core import EXT_LANG
from . import read_bounded

# Launch Check: plain-English blockers that generated apps often ship with.
_LAUNCH_SKIP = frozenset(
    "node_modules .git dist build vendor .venv __pycache__ .factory".split()
)
_LAUNCH_MAX_BYTES = 1_048_576
_ENV_TEMPLATES = (".example", ".sample", ".template", ".dist")
_CLIENT_SUFFIXES = frozenset(
    {ext for ext, lang in EXT_LANG.items() if lang == "ts_js"}
    | {".vue", ".svelte", ".astro"}
)
_PUBLIC_PREFIX = (
    r"(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)"
)
_PUBLIC_NAME = re.compile(rf"^{_PUBLIC_PREFIX}\w+$")
_SECRET_NAME = re.compile(
    rf"^{_PUBLIC_PREFIX}\w*?(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|PASSWORD)\w*$"
)
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$")
_CLIENT_PUBLIC_HINT = re.compile(
    r"(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)"
)
_CLIENT_ENV = re.compile(
    rf"(?:process\.env|import\.meta\.env)(?:\??\.|\??\[\s*['\"])((?:{_PUBLIC_PREFIX[1:-1]})\w+)"
)
_CLIENT_DESTRUCTURE = re.compile(
    r"\{([^{}]*)\}\s*=\s*(?:process\.env|import\.meta\.env)\b",
    re.S,
)
_CLIENT_DESTRUCTURE_KEY = re.compile(
    rf"(?:^|[,{{])\s*((?:{_PUBLIC_PREFIX[1:-1]})\w+)\b"
)
_CLIENT_CODE_TOKEN = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
    r"|(?P<env>(?:process\.env|import\.meta\.env)\s*(?:\?\.)?\s*\[\s*['\"][^'\"\n]+['\"]\s*\])"
    r"|'(?:\\.|[^'\\\n])*(?:'|\Z)|\"(?:\\.|[^\"\\\n])*(?:\"|\Z)|\x60(?:\\[\s\S]|[^\x60\\])*(?:\x60|\Z)"
)
_JWT = re.compile(r"eyJ[\w-]+\.([\w-]+)\.[\w-]*")
_STRIPE_SECRET = re.compile(r"\b(?:sk|rk)_(?:live|test)_\w{8,}")
_SQL_NAME = r'(?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?'
_SQL_COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
_SQL_TABLE = re.compile(
    rf"\b(?:(create)\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_SQL_NAME})"
    rf"|(drop)\s+table\s+(?:if\s+exists\s+)?({_SQL_NAME})"
    rf"|alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_SQL_NAME})\s+"
    r"(enable|disable)\s+row\s+level\s+security)",
    re.I,
)


def _launch_row(rule, rel, line, message, severity="error", **extra) -> dict:
    cwe = {"LAUNCH-RLS-001": "862", "LAUNCH-KEY-002": "200"}.get(rule, "538")
    return {
        "source": "launch",
        "rule_id": rule,
        "severity": severity,
        "path": rel,
        "line": line,
        "message": message,
        "cwe": cwe,
        **extra,
    }


def _private_env_name(name: str) -> bool:
    return not name.endswith(_ENV_TEMPLATES) and bool(
        re.fullmatch(r"\.env(?:\.[A-Za-z0-9_-]+)*", name)
    )


def _launch_kind(rel: str) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    suffix = os.path.splitext(name)[1].lower()
    if suffix == ".sql":
        return "sql"
    if name.startswith(".env"):
        return "env"
    return "client" if suffix in _CLIENT_SUFFIXES else None


def _launch_text(path: Path, limit: int = _LAUNCH_MAX_BYTES) -> str | None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        with path.open("rb") as stream:
            data = read_bounded(stream, limit)
        return data.decode("utf-8-sig") if len(data) <= limit else None
    except (OSError, UnicodeError):
        return None


def _launch_paths(root, skip, errors, *, hidden=True):
    """Prune before descending and account for directories we could not inspect."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    root_str = os.fspath(root)
    root_prefix = root_str.rstrip("\\/") + os.sep

    def descend(folder_str: str, name: str) -> bool:
        if name in skip or (not hidden and name.startswith(".")):
            return False
        try:
            info = os.lstat(os.path.join(folder_str, name))
            if stat.S_ISDIR(info.st_mode) and not (
                getattr(info, "st_file_attributes", 0) & reparse_flag
            ):
                return True
        except OSError:
            pass
        errors.append(None)
        return False

    for current, dirs, files in os.walk(root, onerror=errors.append):
        cur_str = os.fspath(current)
        dirs[:] = sorted(d for d in dirs if descend(cur_str, d))
        if cur_str == root_str:
            prefix = ""
        elif cur_str.startswith(root_prefix):
            prefix = cur_str[len(root_prefix) :].replace("\\", "/") + "/"
        else:
            rel = Path(cur_str).relative_to(root).as_posix()
            prefix = "" if rel == "." else rel + "/"
        for name in sorted(files):
            yield prefix + name


def _launch_inputs(root: Path, names, limit: int) -> tuple[dict, int, bool]:
    errors = []
    if names is None:
        names = _launch_paths(root, _LAUNCH_SKIP, errors, hidden=False)
    relevant = sorted((n, kind) for n in names if (kind := _launch_kind(n)) is not None)
    files: dict[str, list[tuple[str, str]]] = {"sql": [], "env": [], "client": []}
    omitted = len(errors) + max(0, len(relevant) - limit)
    batch = relevant[:limit]
    if len(batch) >= 16:
        workers = optimal_worker_count(
            "io_bound", items=len(batch), env_var="FACTORY_SCAN_WORKERS", cap=12
        )
        loaded = ordered_work(
            lambda item: (item[0], item[1], _launch_text(root / item[0])),
            batch,
            workers,
        )
    else:
        loaded = ((rel, kind, _launch_text(root / rel)) for rel, kind in batch)
    for rel, kind, text in loaded:
        if text is None:
            omitted += 1
        else:
            files[kind].append((rel, text))
    manifest = _launch_text(root / "package.json")
    if manifest is None and (root / "package.json").exists():
        omitted += 1
    supabase = '"@supabase/' in (manifest or "") or any(
        f"/{rel}".find("/supabase/") >= 0 for rel, _ in relevant
    )
    return files, omitted, supabase


def _sql_table(name: str) -> str:
    parts = [part.strip() for part in name.split(".")]
    parts = [p[1:-1] if p.startswith('"') else p.lower() for p in parts]
    return ".".join(parts if len(parts) == 2 else ["public", *parts])


def _creates_table(text: str) -> bool:
    clean = _SQL_COMMENT.sub("", text)
    return any(match[1] for match in _SQL_TABLE.finditer(clean))


def _rls_rows(sql_files: list[tuple[str, str]]) -> tuple[list[dict], int]:
    """Track each public table across migrations in path order."""
    tables: dict[str, list] = {}
    created: set[str] = set()
    migrations = [f for f in sql_files if "supabase/migrations/" in f"/{f[0]}"]
    others = [f for f in sql_files if f not in migrations]
    # Migrations that create tables are the history; alter-only ones are later steps.
    history = any(_creates_table(text) for _rel, text in migrations)
    for rel, text in migrations if history else others + migrations:
        clean = _SQL_COMMENT.sub(lambda m: "\n" * m[0].count("\n"), text)
        line, position = 1, 0
        for match in _SQL_TABLE.finditer(clean):
            line += clean.count("\n", position, match.start())
            position = match.start()
            if match[1]:
                name = _sql_table(match[2])
                created.add(name)
                tables[name] = [rel, line, False]
            elif match[3]:
                tables.pop(_sql_table(match[4]), None)
            elif (name := _sql_table(match[5])) in tables:
                tables[name][2] = match[6].lower() == "enable"
    rows = [
        _launch_row(
            "LAUNCH-RLS-001",
            rel,
            line,
            f"Anyone with your app's public key can read and change the {name} "
            "table, because row level security is never turned on for it. Add "
            f"`alter table {name} enable row level security;` and policies that "
            "say who may read and write it.",
            table=name,
        )
        for name, (rel, line, enabled) in tables.items()
        if not enabled and name.startswith("public.")
    ]
    return rows, sum(name.startswith("public.") for name in created)


def _service_role(value: str) -> bool:
    for match in _JWT.finditer(value):
        payload = match[1] + "=" * (-len(match[1]) % 4)
        try:
            data = json.loads(base64.urlsafe_b64decode(payload))
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("role") == "service_role":
            return True
    return False


def _exposed_secret(name: str, value: str) -> str | None:
    if not _PUBLIC_NAME.match(name):
        return None
    if _STRIPE_SECRET.search(value):
        return "a Stripe secret key"
    if _service_role(value):
        return "a Supabase service-role key"
    return "a secret" if _SECRET_NAME.match(name) else None


def _key_message(name: str, kind: str, reader: str) -> str:
    prefix = _PUBLIC_NAME.match(name)[1]
    return (
        f"{reader} {name}, which holds {kind}, but the {prefix} prefix builds it "
        "into the browser bundle, so every visitor can read it. Use a server-only "
        "variable instead and rotate the key."
    )


def _env_warning(rel: str, name: str, staged: bool) -> str:
    base = rel.rsplit("/", 1)[-1]
    if staged:
        return (
            f"{rel} holds server keys such as {name} and is staged for commit, so "
            f"they would be pushed to GitHub. Run `git rm --cached {rel}`, add "
            f"{base} to .gitignore and rotate any key that was already pushed."
        )
    return (
        f"{rel} holds server keys such as {name}, but .gitignore does not cover "
        f"it, so they would be pushed to GitHub. Add {base} to .gitignore and "
        "rotate any key that was already pushed."
    )


def _env_rows(
    rel: str, text: str, ignored, staged: bool = False, tracked: bool = False
) -> list[dict]:
    rows, server_line, server_name = [], 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        match = None if line.lstrip().startswith("#") else _ENV_LINE.match(line)
        if not match:
            continue
        name, value = match[1], match[2].strip("'\"")
        if kind := _exposed_secret(name, value):
            message = _key_message(name, kind, "This file sets")
            rows.append(_launch_row("LAUNCH-KEY-002", rel, number, message))
        elif value and not server_line and not _PUBLIC_NAME.match(name):
            server_line, server_name = number, name
    if server_line and not rel.endswith(_ENV_TEMPLATES):
        rows.extend(
            _env_exposure(rel, server_line, server_name, ignored, staged, tracked)
        )
    return rows


def _mask_client_code(text: str) -> str:
    """Strip comments and non-index string literals while preserving line numbers."""

    def replace(match: re.Match[str]) -> str:
        if match["env"]:
            return match["env"]
        raw = match.group(0)
        newlines = raw.count("\n")
        return "\n" * newlines if newlines else " "

    return _CLIENT_CODE_TOKEN.sub(replace, text)


def _client_rows(rel: str, text: str) -> list[dict]:
    if (
        "process.env" not in text and "import.meta.env" not in text
    ) or not _CLIENT_PUBLIC_HINT.search(text):
        return []
    masked = _mask_client_code(text)
    if (
        "process.env" not in masked and "import.meta.env" not in masked
    ) or not _CLIENT_PUBLIC_HINT.search(masked):
        return []
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for match in _CLIENT_ENV.finditer(masked):
        name = match[1]
        if _SECRET_NAME.match(name):
            line = masked.count("\n", 0, match.start()) + 1
            key = (line, name)
            if key not in seen:
                seen.add(key)
                hits.append(key)
    for block in _CLIENT_DESTRUCTURE.finditer(masked):
        body = block[1]
        base_pos = block.start(1)
        for item in _CLIENT_DESTRUCTURE_KEY.finditer(body):
            name = item[1]
            if _SECRET_NAME.match(name):
                line = masked.count("\n", 0, base_pos + item.start(1)) + 1
                key = (line, name)
                if key not in seen:
                    seen.add(key)
                    hits.append(key)
    hits.sort()
    return [
        _launch_row(
            "LAUNCH-KEY-002",
            rel,
            number,
            _key_message(name, "a secret", "Browser code reads"),
        )
        for number, name in hits
    ]


def _glob_char(pattern: str, i: int) -> tuple[str, int]:
    char = pattern[i]
    if char in "*?":
        return ("[^/]*" if char == "*" else "[^/]"), i + 1
    if char == "\\" and i + 1 < len(pattern):
        return re.escape(pattern[i + 1]), i + 2
    end = pattern.find("]", i + 2)
    if char == "[" and end > 0:
        body = pattern[i + 1 : end].replace("\\", "\\\\").replace("[", "\\[")
        return "[" + ("^" + body[1:] if body[0] in "!^" else body) + "]", end + 1
    return re.escape(char), i + 1


def _glob_regex(pattern: str) -> re.Pattern:
    """Git wildmatch: * and ? stop at /, **/ spans zero or more folders."""
    out, i = [], 0
    while i < len(pattern):
        whole = i == 0 or pattern[i - 1] == "/"
        if whole and pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif whole and pattern[i:] == "**":
            out.append(".*")
            i += 2
        else:
            part, i = _glob_char(pattern, i)
            out.append(part)
    return re.compile("".join(out))


def _ignore_rule(line: str):
    line = line.rstrip()
    if not line or line.startswith("#"):
        return None
    negate = line.startswith("!")
    pattern = line[negate:]
    directory = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    return negate, "/" in pattern, directory, _glob_regex(pattern.lstrip("/"))


def _ignore_state(path: str, is_dir: bool, layers) -> bool | None:
    """Last matching rule wins; deeper .gitignore files come later."""
    state = None
    for base, rules in layers:
        if base and not path.startswith(base + "/"):
            continue
        rel = path[len(base) + 1 :] if base else path
        for negate, anchored, directory, regex in rules:
            if (is_dir or not directory) and regex.fullmatch(
                rel if anchored else rel.rsplit("/", 1)[-1]
            ):
                state = not negate
    return state


def _launch_env_finding(rel: str, *, tracked: bool = False) -> dict:
    if tracked:
        return dict(
            id="tracked_env",
            category="secrets",
            blocker=True,
            severity_label="Must fix before launch",
            title=f"Secret file '{rel}' is tracked by Git",
            consequence="Ignore rules do not remove files from the Git index.",
            where=rel,
            fix_label="Untrack the file and rotate any exposed keys",
            fix_preview="Use git rm --cached to keep the local file. Keep its path ignored.",
            undoable=False,
        )
    return dict(
        id="unignored_env",
        category="secrets",
        blocker=True,
        severity_label="Must fix before launch",
        title=f"Secret file '{rel}' is not protected by .gitignore",
        consequence="Pushing to GitHub will expose your private keys.",
        where=rel,
        fix_label="Add .env files to .gitignore",
        fix_preview=f"{Path(rel).name}\n",
        undoable=True,
    )


def _env_exposure(rel, line, name, ignored, staged, tracked):
    covered = not staged and ignored(rel)
    if covered and not tracked:
        return []
    message = (
        f"{rel} is tracked by Git. Ignore rules cannot remove it from the index. "
        "Untrack the file, keep it ignored and rotate any exposed keys."
        if tracked
        else _env_warning(rel, name, staged)
    )
    return [
        _launch_row(
            "LAUNCH-ENV-003",
            rel,
            line,
            message,
            "warning",
            tracked=tracked,
            already_ignored=covered,
        )
    ]


def _ignore_rules(text):
    if text is None:
        raise ValueError("unreadable ignore rules")
    return filter(None, map(_ignore_rule, text.splitlines()))


def _gitignored(root: Path, *, captured=None) -> tuple[Any, set[str], Any]:
    """Git's ignore check for one path, with nested .gitignore files."""
    rules_by_folder: dict[str, list] = {}
    unreadable: set[str] = set()

    def rules(folder: str) -> list:
        if folder not in rules_by_folder:
            path = root / folder / ".gitignore"
            if captured is not None:
                text = captured.get(path.relative_to(root).as_posix(), "")
            else:
                text = _launch_text(path) if path.exists() else ""
            try:
                rules_by_folder[folder] = list(_ignore_rules(text))
            except (ValueError, re.error):
                unreadable.add(f"{folder}/.gitignore".lstrip("/"))
                rules_by_folder[folder] = []
        return rules_by_folder[folder]

    def ignored(rel: str) -> bool:
        parts = rel.split("/")
        folders = ["/".join(parts[:end]) for end in range(len(parts))]
        layers = [(folder, rules(folder)) for folder in folders]
        if any(_ignore_state(folder, True, layers) for folder in folders[1:]):
            return True
        return bool(_ignore_state(rel, False, layers))

    @cache
    def index():
        if not any(os.path.lexists(p / ".git") for p in (root, *root.parents)):
            return set()
        try:
            return git_inventory_names(root, True, pathspecs=(".env*", "*/.env*"))
        except (ValueError, OSError):
            unreadable.add(".git/index")
            return set()

    return ignored, unreadable, lambda rel: rel in index()


def launch_headline(fc: dict | None) -> str | None:
    """The scan headline when Launch Check found blockers other lanes do not judge."""
    launch = (fc or {}).get("launch") or {}
    count = launch.get("finding_count", 0)
    partial = launch.get("state") in {"INCOMPLETE", "ERROR"}
    if not count:
        return (
            "Launch Check incomplete. See coverage limits below." if partial else None
        )
    suffix = " Launch Check incomplete." if partial else ""
    return f"{count} problem{'s' if count != 1 else ''} to fix before you launch your app; see launch below.{suffix}"


def _launch_summary(launch: dict, rows: list[dict]) -> list[str]:
    state = launch.get("state")
    if state == "ERROR":
        return [f"launch   : could not run ({launch.get('message', 'error')})."]
    if state not in {"OK", "INCOMPLETE"}:
        return []
    count = sum(row["source"] == "launch" for row in rows)
    text = (
        f"{count} problem{'s' if count != 1 else ''} to fix before you launch your app."
        if count
        else "no open Supabase tables or browser-exposed keys found."
    )
    lines = [f"launch   : {text}"]
    if state == "INCOMPLETE":
        lines.append(
            f"launch   : {launch['omitted_count']} file(s) or folders skipped "
            "(size or count limit, linked path, or unreadable input)."
        )
    return lines


def _is_standalone_test_file(rel: str, name: str) -> bool:
    low = rel.lower()
    return (
        low.startswith(("test/", "tests/"))
        or ".test." in low
        or name.startswith("test_")
    )


def _standalone_summary(files, tests, blockers, skipped):
    n = len(blockers)
    partial = skipped or not files
    headline = (
        "Launch Check incomplete — review coverage before launch"
        if partial
        else "Ready to launch"
    )
    limits = [
        "Live preview URL and hosted dashboard secrets cannot be checked locally."
    ]
    if partial:
        limits.append(
            f"Checked {files} files. Skipped {skipped} input(s) due to limits, links, or unreadable data."
        )
    return dict(
        schema="factory.launch-check.v1",
        coverage="INCOMPLETE" if partial else "OK",
        skipped_files=skipped,
        verdict="not_ready" if n else "review" if partial else "ready",
        headline=f"Not ready to launch — {n} blocker(s)" if n else headline,
        blocker_count=n,
        warning_count=0,
        blockers=blockers,
        warnings=[],
        stack=dict(
            stacks=[],
            has_tests=bool(tests),
            test_file_count=tests,
            source_file_count=files,
            routes=[],
        ),
        no_tests_detected=not tests,
        what_we_checked=[
            f"Checked {files} local workspace files and .gitignore secret protection."
        ],
        what_we_could_not_check=limits,
        authority=dict(
            auto_apply=False, workspace_modified=False, publish=False, deploy=False
        ),
    )


def standalone_launch_check(root: Path) -> dict:
    """Bounded read-only local Launch Check fallback when no-tests lane is standalone."""
    ws = Path(root).resolve()
    ignored, unreadable, tracked = _gitignored(ws)
    errors, blockers = [], []
    files = tests = skipped = 0
    for rel in _launch_paths(ws, _LAUNCH_SKIP | {"venv"}, errors):
        name = rel.rsplit("/", 1)[-1]
        if _is_standalone_test_file(rel, name) and not name.startswith(".env"):
            tests += 1
        elif files >= 256:
            skipped += 1
        else:
            files += 1
            if _private_env_name(name) and (tracked(rel) or not ignored(rel)):
                blockers.append(_launch_env_finding(rel, tracked=tracked(rel)))
    return _standalone_summary(
        files, tests, blockers, skipped + len(errors) + len(unreadable)
    )


def _launch_row_lines(items: list[dict], heading: str, md_cell) -> list[str]:
    if not items:
        return []
    out = [
        f"### {heading}",
        "",
        "| What will happen | Where | Suggested fix |",
        "| --- | --- | --- |",
    ]
    for item in items[:12]:
        title = md_cell(str(item.get("title") or "Issue"))
        consequence = md_cell(str(item.get("consequence") or ""))
        where = md_cell(str(item.get("where") or "workspace"))
        fix = md_cell(str(item.get("fix_label") or "Review before launch"))
        out.append(f"| **{title}** — {consequence} | `{where}` | {fix} |")
    out.append("")
    return out


def _launch_header_lines(
    report: dict, app_name: str | None, md_cell, marker
) -> list[str]:
    verdict = str(report.get("verdict") or "review")
    icon = {"ready": "READY", "not_ready": "NOT READY"}.get(verdict, "REVIEW")
    headline = str(report.get("headline") or "Launch Check summary")
    title = f"{app_name} — {headline}" if app_name else headline
    lines = [marker, f"## [{icon}] Launch Check: {md_cell(title)}", ""]
    tags = [md_cell(s) for s in ((report.get("stack") or {}).get("stacks") or [])]
    if tags:
        lines.append(f"**Detected stack:** {', '.join(tags)}")
    if report.get("no_tests_detected"):
        lines.append(
            "**Tests:** No automated tests were found yet — this check still ran full static, secret, and database-rule checks."
        )
    lines.append("")
    return lines


def _launch_bullet_section(heading: str, items: list, md_cell) -> list[str]:
    return [f"### {heading}", *(f"- {md_cell(item)}" for item in items[:6]), ""]


def _render_launch_pr_comment(
    report: dict,
    *,
    md_cell,
    marker,
    smoke: dict | None = None,
    app_name: str | None = None,
) -> str:
    """Render a plain-English, zero-jargon sticky GitHub PR Launch Check comment."""
    blockers = list(report.get("blockers") or [])
    warnings = list(report.get("warnings") or [])
    lines = _launch_header_lines(report, app_name, md_cell, marker)
    lines.extend(_launch_row_lines(blockers, "Must fix before launch", md_cell))
    lines.extend(_launch_row_lines(warnings, "Worth reviewing", md_cell))
    if not blockers and not warnings:
        lines.extend(
            ["No launch blockers or warnings were found in the checked files.", ""]
        )
    if smoke and smoke.get("target_path"):
        lines.extend(
            [
                "### Starter smoke test ready to preview",
                f"Add `{md_cell(str(smoke['target_path']))}` and run `{md_cell(str(smoke.get('run_command') or ''))}` to guard desktop & mobile (`390x844`) routes.",
                "",
            ]
        )
    for heading, key in (
        ("What we checked", "what_we_checked"),
        ("What we couldn't check", "what_we_could_not_check"),
    ):
        items = list(report.get(key) or [])
        lines.extend(_launch_bullet_section(heading, items, md_cell))
    lines.append(
        "_Proof report generated read-only by Code Factory. Fixes are never applied or deployed without your approval, and every applied fix can be undone._\n"
    )
    return "\n".join(lines)


_RAW_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_GITATTR_TOKEN = re.compile(r"^[-!]?[A-Za-z0-9_.-]+(?:=[^\s]+)?$")
_CODEOWNER_TOKEN = re.compile(
    r"^(?:@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?|[^\s@]+@[^\s@]+\.[^\s@]+)$"
)
_CHECKSUM_LINE = re.compile(r"^[0-9a-f]{64} [ *](\S.*)$")
_HEX_DIGEST = re.compile(r"\b[0-9a-f]{40}(?:[0-9a-f]{24})?\b")
_PATCH_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_CODEQL_TOK = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|/\*|"(?:\\.|[^"\\\n])*"|"|[()\[\]{}]'
)
_CODEQL_KEYWORD = re.compile(
    r"\b(?:import|from|select|predicate|class|module|bindingset)\b"
)
_RULE_ANNOTATION = re.compile(
    r"(?:^|\s)(?://|#|/\*|--)\s*(ruleid|ok|todoruleid|todook)\s*:(.*)$"
)
_RULE_ID_TOKEN = re.compile(r"^[A-Za-z0-9._-]+$")
_LICENSE_NAMES = frozenset({"license", "license-apache", "license-mit", "notice"})


_TXT_SUFFIX_TAGS = ("license", "identities", "ignore", "table")


def _txt_format_tag(name: str) -> str:
    if not name.endswith(".txt"):
        return ""
    stem = name[:-4]
    for tag in _TXT_SUFFIX_TAGS:
        if stem.endswith("-" + tag):
            return tag
    if stem == "prompt" or "_prompt" in stem or stem.endswith("-prompt"):
        return "prompt"
    return "workflow" if stem.startswith("workflow") else ""


def _cred_signals(text: str, cred_re) -> list[tuple[str, int]]:
    if "AKIA" not in text and "ASIA" not in text and "PRIVATE KEY" not in text:
        return []
    return [
        ("credential", number)
        for number, line in enumerate(text.splitlines(), 1)
        if cred_re.search(line)
    ]


def _syntax_err(msg: str, line: int) -> ValueError:
    exc = ValueError(msg)
    exc.lineno = line
    return exc


def _mdc_policy(text: str, policy_yaml, markdown_policy):
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is None:
            raise _syntax_err("unterminated frontmatter", 1)
        signals = [
            (r, (ln + 1 if ln else None))
            for r, ln in policy_yaml("\n".join(lines[1:end]))
        ]
        signals.extend(
            (r, (ln + end + 1 if ln else None))
            for r, ln in markdown_policy("\n".join(lines[end + 1 :]))
        )
        return "markdown", signals
    return "markdown", list(markdown_policy(text))


def _ui_policy(text: str, html_policy, policy_xml):
    head = text.lstrip()[:64].lower()
    if head.startswith(("<!doctype html", "<html")):
        return "html", html_policy(text)
    if head.startswith(("<?xml", "<ui")):
        return "xml", policy_xml(text)
    raise _syntax_err("invalid UI markup", 1)


def _pyi_policy(text: str, row: dict, cred_re):
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise _syntax_err("invalid python stub", exc.lineno or 1) from None
    row["rules_checked"] = len(tree.body)
    return "python_stub", _cred_signals(text, cred_re)


def _line_rules_policy(
    text: str, row: dict, cred_re, token_re, kind: str, *, allow_section: bool = False
):
    count = 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if allow_section and line.startswith("[") and "]" in line:
            count += 1
            continue
        parts = line.split()
        if len(parts) < 2 or not all(token_re.fullmatch(t) for t in parts[1:]):
            raise _syntax_err(f"invalid {kind}", number)
        count += 1
    row["rules_checked"] = count
    return kind, _cred_signals(text, cred_re)


def _checksums_policy(text: str, row: dict):
    seen: set[str] = set()
    for number, raw in enumerate(text.splitlines(), 1):
        if not (line := raw.strip()):
            continue
        if not (match := _CHECKSUM_LINE.fullmatch(line)):
            raise _syntax_err("invalid checksum", number)
        if (target := match.group(1)) in seen:
            raise ValueError("duplicate setting")
        seen.add(target)
    if not seen:
        raise _syntax_err("empty checksums", 1)
    row["rules_checked"] = len(seen)
    return "checksums", ()


def _identities_policy(text: str, row: dict, cred_re):
    if _RAW_CONTROL.search(text):
        return "binary", ()
    count = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not (line := raw.strip()):
            continue
        if len(line.split()) < 2 or not _HEX_DIGEST.search(line):
            raise _syntax_err("invalid identity digest", number)
        count += 1
    if not count:
        raise _syntax_err("empty identities", 1)
    row["rules_checked"] = count
    return "checksums", _cred_signals(text, cred_re)


def _prompt_policy(text: str, row: dict, cred_re):
    if _RAW_CONTROL.search(text):
        return "binary", ()
    if not text.strip():
        raise _syntax_err("empty prompt", 1)
    opens: list[int] = []
    for number, line in enumerate(text.splitlines(), 1):
        for ch in line:
            if ch == "{":
                opens.append(number)
            elif ch == "}":
                if not opens:
                    raise _syntax_err("unbalanced prompt braces", number)
                opens.pop()
    if opens:
        raise _syntax_err("unbalanced prompt braces", opens[-1])
    row["rules_checked"] = len(text.splitlines())
    return "prompt_text", _cred_signals(text, cred_re)


def _text_table_policy(text: str, row: dict, cred_re):
    if _RAW_CONTROL.search(text):
        return "binary", ()
    rows = [(i, ln.split()) for i, ln in enumerate(text.splitlines(), 1) if ln.strip()]
    if len(rows) < 2 or len(rows[0][1]) < 2 or len(rows[1][1]) < 2:
        raise _syntax_err("invalid text table", 1 if len(rows) < 2 else rows[1][0])
    expected = len(rows[1][1])
    for number, cols in rows[1:]:
        if len(cols) != expected:
            raise _syntax_err("ragged text table", number)
    row["rules_checked"] = len(rows) - 1
    return "text_table", _cred_signals(text, cred_re)


def _patch_policy(text: str, row: dict, cred_re):
    lines = text.splitlines()
    hunks, i, n, signals = 0, 0, len(lines), []
    while i < n:
        match = _PATCH_HUNK.match(lines[i])
        if not match:
            i += 1
            continue
        old_rem, new_rem = int(match.group(2) or "1"), int(match.group(4) or "1")
        i = _consume_hunk(lines, i + 1, old_rem, new_rem, signals, cred_re)
        hunks += 1
    if not hunks:
        raise _syntax_err("missing patch hunks", 1)
    row["rules_checked"] = hunks
    return "patch", signals


def _consume_hunk(lines, hunk_line, old_rem, new_rem, signals, cred_re):
    i, n = hunk_line, len(lines)
    while (old_rem > 0 or new_rem > 0) and i < n:
        ln = lines[i]
        if ln.startswith("\\"):
            i += 1
            continue
        if ln.startswith("+"):
            new_rem -= 1
            if cred_re.search(ln):
                signals.append(("credential", i + 1))
        elif ln.startswith("-"):
            old_rem -= 1
        elif ln == "" or ln.startswith(" "):
            old_rem, new_rem = old_rem - 1, new_rem - 1
        else:
            raise _syntax_err("invalid patch hunk", i + 1)
        i += 1
    if old_rem != 0 or new_rem != 0:
        raise _syntax_err("truncated patch hunk", hunk_line)
    return i


def _codeql_policy(text: str, row: dict, cred_re):
    stack, pairs = [], {"{": "}", "(": ")", "[": "]"}
    for m in _CODEQL_TOK.finditer(text):
        tok = m.group(0)
        pos = m.start()
        if tok in {"/*", '"'}:
            raise _syntax_err("unbalanced CodeQL syntax", text.count("\n", 0, pos) + 1)
        if tok in pairs:
            stack.append((pairs[tok], pos))
        elif tok in {"}", ")", "]"} and (not stack or stack.pop()[0] != tok):
            raise _syntax_err("unbalanced delimiter", text.count("\n", 0, pos) + 1)
    if stack:
        line = text.count("\n", 0, stack[-1][1]) + 1
        raise _syntax_err("unbalanced CodeQL syntax", line)
    found = _CODEQL_KEYWORD.findall(text)
    if not found:
        raise _syntax_err("missing CodeQL declarations", 1)
    row["rules_checked"] = len(found)
    return "codeql", _cred_signals(text, cred_re)


def _rule_fixture_policy(text: str, row: dict, cred_re):
    if _RAW_CONTROL.search(text):
        return "binary", ()
    lines, annotations = text.splitlines(), 0
    for idx, line in enumerate(lines):
        if not (match := _RULE_ANNOTATION.search(line)):
            continue
        tail = match.group(2).strip().rstrip("*/")
        ids = [t.strip() for t in tail.split(",") if t.strip()]
        valid = ids and all(_RULE_ID_TOKEN.fullmatch(t) for t in ids)
        if not valid or idx + 1 >= len(lines):
            raise _syntax_err("invalid rule directive", idx + 1)
        annotations += 1
    row["rules_checked"] = annotations or len(lines)
    return "rule_fixture", _cred_signals(text, cred_re)


def metadata_only_review(args, report, snapshot):
    """A Team review of policy-checked metadata has no changed code to test."""
    if (
        report.get("profile") != "team"
        or args.agent
        or args.task
        or args.feature
        or getattr(args, "require_complete", False)
        or report["missions"]
        or report["required_security"]
    ):
        return False
    return any(
        lane.get("lane") == "scan"
        and lane.get("state") == "PASS"
        and lane.get("metadata_checks", {}).get("files", {}).keys()
        == set(snapshot["paths"])
        for lane in report["lanes"]
    )


def _checked_metadata_files(policy, names, kinds):
    if (
        not names
        or not names <= kinds.keys()
        or policy.get("state") != "OBSERVED"
        or policy.get("gaps") != 0
        or policy.get("leads") != []
    ):
        return None
    files = [f for f in policy.get("files", []) if f["path"] in names]
    if len(files) != len(names) or {f["path"] for f in files} != names:
        return None
    if any(
        f.get("handling") != kinds[f["path"]]
        or f.get("language") != "data"
        or type(f.get("rules_checked")) is not int
        or f["rules_checked"] < 1
        for f in files
    ):
        return None
    return files


def bind_repository_metadata(root, deadline, snapshot, row):
    """Bind reviewed metadata to regular blobs in the exact committed diff."""
    if snapshot["base"] == snapshot["head"]:
        return

    from hashlib import sha256
    from .repo_coordination import (
        _check_git,
        _commit_diff,
        _index_changes,
    )
    from .security_sensors.fast_checks import _policy_format, _staged_text_problem

    kinds = {".gitignore": "gitignore", "LICENSE": "license_text"}
    names = {p for p in snapshot["paths"] if not Path(p).suffix}
    files = _checked_metadata_files(row.get("file_policy", {}), names, kinds)
    if not files:
        return
    raw = _check_git(root, deadline, *_commit_diff(snapshot["base"], snapshot["head"]))
    if sha256(raw).hexdigest() != snapshot["change_sha256"]:
        return
    blobs = [(p, oid) for p, oid in _index_changes(raw)[1] if p in names]
    if {p for p, _ in blobs} != names:
        return
    expected = {f["path"]: f.get("sha256") for f in files}
    pins = {}
    for path, oid in blobs:
        if int(_check_git(root, deadline, "cat-file", "-s", oid)) > _LAUNCH_MAX_BYTES:
            return
        data = _check_git(root, deadline, "cat-file", "blob", oid)
        pins[path] = sha256(data).hexdigest()
        if _staged_text_problem(data, "plain", None, path):
            return
        if pins[path] != expected[path]:
            # Windows checkouts can expand LF. Recheck the actual committed bytes.
            expanded = sha256(data.replace(b"\n", b"\r\n")).hexdigest()
            if expanded != expected[path] or _policy_format(data, path, {}) != (
                kinds[path],
                [],
            ):
                return
    row["metadata_checks"] = {"files": pins}


def _plain_text_policy(kind: str, text: str, row: dict, cred_re, *, req: bool = False):
    if _RAW_CONTROL.search(text):
        return "binary", ()
    if req and not text.strip():
        raise _syntax_err(f"empty {kind}", 1)
    row["rules_checked"] = len(text.splitlines())
    return kind, _cred_signals(text, cred_re)


def _text_format_policy(name: str, text: str, ext: str, row: dict, helpers):
    """Genuine offline structural checks for tracked non-code text formats."""
    policy_yaml, markdown_policy, html_policy, policy_xml, cred_re = helpers
    if name == ".gitattributes":
        return _line_rules_policy(text, row, cred_re, _GITATTR_TOKEN, "gitattributes")
    if name == "codeowners":
        return _line_rules_policy(
            text, row, cred_re, _CODEOWNER_TOKEN, "codeowners", allow_section=True
        )
    if name in {"sha256sums", "sha256sums.txt"}:
        return _checksums_policy(text, row)
    if name in _LICENSE_NAMES or name.startswith("license-"):
        return _plain_text_policy("license_text", text, row, cred_re, req=True)
    if ext == ".mdc":
        return _mdc_policy(text, policy_yaml, markdown_policy)
    if ext == ".ui":
        return _ui_policy(text, html_policy, policy_xml)
    checker = {
        ".pyi": _pyi_policy,
        ".patch": _patch_policy,
        ".ql": _codeql_policy,
        ".qll": _codeql_policy,
        ".fixture": _rule_fixture_policy,
    }.get(ext)
    if checker:
        return checker(text, row, cred_re)
    if ext == ".log":
        return _plain_text_policy("log_text", text, row, cred_re)
    if ext == ".txt":
        return _txt_policy(
            _txt_format_tag(name), text, row, cred_re, policy_yaml, markdown_policy
        )


def _txt_policy(tag, text, row, cred_re, policy_yaml, markdown):
    handlers = dict(
        identities=_identities_policy, table=_text_table_policy, prompt=_prompt_policy
    )
    if checker := handlers.get(tag):
        return checker(text, row, cred_re)
    if tag == "license":
        return _plain_text_policy("license_text", text, row, cred_re, req=True)
    if tag == "ignore":
        return _plain_text_policy("ignore_rules", text, row, cred_re)
    if tag == "workflow":
        return "yaml", list(policy_yaml(text))
    if "ruleid:" in text or "ok:" in text:
        return _rule_fixture_policy(text, row, cred_re)
    if shape := structured_text_shape(text):
        kind, row["rules_checked"] = shape
        return kind, markdown(text)
