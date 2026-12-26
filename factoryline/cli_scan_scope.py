"""Select Git working-tree inputs for the default scan."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from . import compat_sha as _sha
from .runtime_audit_common import MAX_SECURITY_SOURCE_FILES
from .worker_budget import scan_progress
import subprocess
from .deep_audit_io import _source_bytes
from .repo_coordination import git_environment_without_overrides, run_workspace_git


def changed_scan_paths(root: Path):
    """Select current paths from the branch, index, working tree and untracked set."""
    if not (root / ".git").exists():
        return None, [], []

    def git(*args, optional=False):
        try:
            return run_workspace_git(
                root,
                "-c",
                "core.fsmonitor=false",
                *args,
                env=git_environment_without_overrides(),
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(
                "Git inventory timed out. Retry factory scan --full."
            ) from exc
        except ValueError:
            if optional:
                return b""
            raise

    head = git("rev-parse", "--verify", "HEAD", optional=True).strip()
    base = None
    if head:
        default_ref = git(
            "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", optional=True
        ).strip()
        if not default_ref:
            default_ref = git(
                "rev-parse",
                "--verify",
                "refs/remotes/origin/HEAD^{commit}",
                optional=True,
            ).strip()
        fallback_refs = ("origin/main", "origin/master", "main", "master")
        for ref in (default_ref.decode("utf-8"),) if default_ref else fallback_refs:
            merge = git("merge-base", ref, "HEAD", optional=True).strip()
            if merge:
                base = merge.decode("ascii")
                break
        if base is None:
            # A checkout without an identifiable default branch needs full coverage.
            return None, [], []
    diff = (
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--name-only",
        "-z",
    )

    def names(raw):
        return {name.decode("utf-8") for name in raw.split(b"\0") if name}

    unstaged = names(git(*diff, "--"))
    staged = names(git(*diff, "--cached", "--"))
    paths = staged | unstaged
    if base:
        paths.update(names(git(*diff, base, "HEAD", "--")))
    others = git("ls-files", "--others", "--exclude-standard", "-z")
    paths.update(name for name in names(others) if not name.startswith(".factory/"))
    return base, sorted(paths), sorted(staged & unstaged)


def capture_changed_sources(root, base, paths, divergent, target):
    if len(paths) > MAX_SECURITY_SOURCE_FILES:
        raise ValueError(
            "Changed path inventory exceeds the limit. Run factory scan --full."
        )
    bindings, omitted, total = {}, [], 0
    for name in paths:
        source = root / name
        if not source.exists() and not source.is_symlink():
            omitted.append(name)
            continue
        raw, _ = _source_bytes(root, name)
        total += len(raw)
        if total > 96_000_000:
            raise ValueError("Changed source snapshot exceeds its byte budget.")
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        bindings[name] = sha256(raw).hexdigest()
    config = {}
    for name in (
        "factory.toml",
        "pyproject.toml",
        "pytest.ini",
        "setup.cfg",
        "tox.ini",
        "mypy.ini",
        "pyrightconfig.json",
    ):
        if name in bindings:
            config[name] = bindings[name]
        elif name not in omitted and (
            (root / name).exists() or (root / name).is_symlink()
        ):
            raw, _ = _source_bytes(root, name)
            config[name] = sha256(raw).hexdigest()
            if name != "factory.toml":
                (target / name).write_bytes(raw)
    scope = dict(
        scope="changed",
        merge_base=base,
        changed_paths=paths,
        source_hashes=bindings,
        supporting_inputs={
            name: digest for name, digest in config.items() if name not in bindings
        },
        unavailable_paths=omitted,
        divergent_index_paths=divergent,
    )
    return scope, f"changed:{root}:{_sha(config)}"


def _scan_partition(value: str | None) -> tuple[int, int] | None:
    if value is None:
        return None
    try:
        index, count = map(int, value.split("/"))
        if 1 <= index <= count <= 2000 and count >= 2:
            return index, count
    except ValueError:
        pass
    raise ValueError(
        "--partition needs INDEX/COUNT with 1 <= INDEX <= COUNT and 2 <= COUNT <= 2000"
    )


def default_changed(args):
    selected = args.deep and not any(
        getattr(args, flag, None)
        for flag in (
            "full",
            "staged",
            "worktree",
            "partition",
            "max_files",
            "require_complete",
            "worker_config",
            "oracle_evidence",
            "oracle_trust_root",
            "oracle_trust_sha256",
            "oracle_environment_sha256",
            "check_deps",
            "update_baseline",
            "fix",
            "triage",
            "sarif",
            "sarif_out",
            "fail_on",
            "baseline",
        )
    )
    if getattr(args, "since_last", False) and not (selected or args.full):
        raise ValueError("--since-last requires a default or --full workspace scan")
    return selected


def analyze(args, stats, workspace_scan, attach_fast_checks):
    scope = None
    if getattr(args, "changed_default", False):
        root = Path(args.root).resolve()
        base, paths, divergent = changed_scan_paths(root)
        if paths:
            with TemporaryDirectory(
                prefix="factory-changed-", dir=getattr(args, "_scratch", None)
            ) as tmp:
                captured = Path(tmp)
                scope, identity = capture_changed_sources(
                    root, base, paths, divergent, captured
                )
                stats["workspace"] = identity
                result = workspace_scan(args, root=captured, scan_scope=scope)
                attach_fast_checks(result, args, root=captured)
                return result
        scope = {"scope": "full"}
    elif getattr(args, "full", False):
        scope = {"scope": "full"}
    result = workspace_scan(args, scan_scope=scope) if scope else workspace_scan(args)
    stats["phase"] = "fast checks"
    scan_progress(phase=stats["phase"])
    attach_fast_checks(result, args)
    return result


def print_changed(result, elapsed):
    if result.get("scope") == "changed":
        reused = result.get("timing", {}).get("python_files_reused", 0)
        print(
            f"changed: {len(result['changed_paths'])} files in {elapsed:.2f}s ({reused} Python files reused)"
        )
        print("Scan the entire workspace with factory scan --full.")
