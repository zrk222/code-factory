"""Offline Launch Check rules, inventory and review rendering."""

from __future__ import annotations
from functools import cache
from pathlib import Path
import base64
import json
import os
import re
import stat
from typing import Any
from .runtime_audit_process import git_inventory_names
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
