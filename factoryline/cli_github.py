"""Lazy CLI boundary for local GitHub proof and assurance payloads."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .cli_foundations import (
    add_github_parser as add_parser,  # noqa: F401 - compatibility
)
from . import canonical_json_compat_bytes
from collections import Counter
import os
import re
import subprocess


_REPOSITORY = re.compile(
    r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}"
)
_BABYSIT_QUERY = """
query($owner: String!, $repository: String!, $number: Int!) {
  repository(owner: $owner, name: $repository) {
    pullRequest(number: $number) {
      headRefOid baseRefName state mergeStateStatus isDraft
      baseRef { target { oid } }
      mergeCommit { oid }
    }
  }
}
"""
_BABYSIT_ACTIONS = {
    "INVALID_INPUT": "Use a positive PR number, owner/repository, exact SHA and valid timeout.",
    "T3_HANDOFF": "Use watch_pull_request from the owning T3 thread.",
    "WATCHER_MISSING": "Install babysit-pr so scripts/pr-wait is in your home skill directory.",
    "GITHUB_UNAVAILABLE": "Check GitHub CLI installation and authentication, then retry.",
    "STALE_HEAD": "Review the new PR head and restart with its exact SHA.",
    "STALE_BASE": "Review the new base and restart against the current PR.",
    "DRAFT": "Mark the PR ready for review before starting the watcher.",
    "CLOSED": "Review the closed pull request.",
    "MERGED": "Verify the reported merge commit on the target branch.",
    "TIMEOUT": "Review the latest checks and resume the PR watch.",
    "INTERRUPTED": "Resume the PR watch when needed.",
    "WATCH_UNAVAILABLE": "Check watcher setup or use the existing watcher for this PR.",
    "ACTION_REQUIRED": "Inspect the current checks and review threads on GitHub.",
    "CHECKS_UNVERIFIED": "Review required checks, branch freshness, and merge policy on GitHub.",
    "CHECKS_GREEN": "Check merge eligibility, base freshness, and review state before merging.",
    "GITHUB_CLEAN": "Fetch the latest base and recheck merge eligibility immediately before merging.",
}


def _babysit_sha(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def _babysit_gh(
    command: list[str], env: dict[str, str], *, exit_codes: tuple[int, ...] = (0,)
) -> tuple[int, object]:
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        cwd=Path(command[0]).parent,
        env=env,
    )
    if result.returncode not in exit_codes:
        return result.returncode, None
    return result.returncode, json.loads(result.stdout)


def _babysit_merge(payload: dict, item: dict) -> str:
    commit = item.get("mergeCommit")
    sha = commit.get("oid") if isinstance(commit, dict) else None
    if not _babysit_sha(sha):
        return "GITHUB_UNAVAILABLE"
    payload["merge_sha"] = sha
    return "MERGED"


def _babysit_base(item: dict) -> str | None:
    ref = item.get("baseRef")
    target = ref.get("target") if isinstance(ref, dict) else None
    oid = target.get("oid") if isinstance(target, dict) else None
    return oid if _babysit_sha(oid) else None


def _babysit_snapshot(payload: dict, item: object) -> str | None:
    """Record bounded provider fields and return terminal or stale states."""
    if not isinstance(item, dict) or not _babysit_sha(item.get("headRefOid")):
        return "GITHUB_UNAVAILABLE"
    state = item.get("state")
    merge_state = item.get("mergeStateStatus")
    base = _babysit_base(item)
    payload["github"] = {
        "head_sha": item["headRefOid"],
        "base_sha": base,
        "state": state if state in ("OPEN", "MERGED", "CLOSED") else "UNKNOWN",
        "merge_state": (
            merge_state
            if merge_state
            in ("BEHIND", "BLOCKED", "CLEAN", "DIRTY", "DRAFT", "HAS_HOOKS", "UNSTABLE")
            else "UNKNOWN"
        ),
    }
    if item["headRefOid"] != payload["head_sha"]:
        return "STALE_HEAD"
    if state == "MERGED":
        return _babysit_merge(payload, item)
    if state == "CLOSED":
        return "CLOSED"
    if state != "OPEN" or base is None or not item.get("baseRefName"):
        return "GITHUB_UNAVAILABLE"
    if not isinstance(item.get("isDraft"), bool):
        return "GITHUB_UNAVAILABLE"
    return "DRAFT" if item["isDraft"] else None


def _babysit_checks(
    payload: dict, gh: str, target: list[str], env: dict[str, str]
) -> bool:
    command = [gh, "pr", "checks", *target, "--required", "--json", "name,bucket"]
    try:
        exit_code, rows = _babysit_gh(command, env, exit_codes=(0, 1, 8))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
    if not isinstance(rows, list) or not 1 <= len(rows) <= 100:
        return False
    counts = Counter()
    blockers = []
    for check in rows:
        if not isinstance(check, dict):
            return False
        name, bucket = check.get("name"), check.get("bucket")
        if not isinstance(name, str) or bucket not in (
            "pass",
            "skipping",
            "pending",
            "fail",
            "cancel",
        ):
            return False
        label = "".join(c for c in name[:160] if c.isprintable()).strip()
        if not label:
            return False
        counts[bucket] += 1
        if bucket in ("pending", "fail", "cancel"):
            blockers.append({"name": label, "bucket": bucket})
    payload["required_checks"] = {
        "counts": dict(counts),
        "blockers": blockers[:20],
        "omitted_blockers": max(0, len(blockers) - 20),
    }
    return exit_code == 0 and not blockers


def _babysit_wait(
    a, payload: dict, watcher: Path, gh: str, env: dict[str, str]
) -> str | None:
    command = [
        sys.executable,
        "-I",
        str(watcher),
        str(a.number),
        "--repo",
        payload["repository"],
        "--until",
        a.until,
    ]
    output = subprocess.DEVNULL if a.json else None
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            timeout=a.timeout,
            cwd=Path(gh).parent,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except KeyboardInterrupt:
        return "INTERRUPTED"
    except OSError:
        return "WATCH_UNAVAILABLE"
    payload["watch_exit"] = result.returncode
    return None


def _github_query(gh, repository, query, number=None):
    owner, repo = repository.split("/")
    args = [str(gh), "api", "graphql", "--hostname", "github.com"]
    args.extend(
        ["-f", f"query={query}", "-f", f"owner={owner}", "-f", f"repository={repo}"]
    )
    if number is None:
        return [*args, "--jq", ".data.repository"]
    return [*args, "-F", f"number={number}", "--jq", ".data.repository.pullRequest"]


def _babysit_readback(
    a, payload: dict, watcher: Path, gh: str, env: dict[str, str]
) -> str:
    target = [str(a.number), "--repo", "github.com/" + payload["repository"]]
    view = _github_query(gh, payload["repository"], _BABYSIT_QUERY, a.number)
    _, before = _babysit_gh(view, env)
    status = _babysit_snapshot(payload, before) or _babysit_wait(
        a, payload, watcher, gh, env
    )
    if status:
        return status
    watch_exit = payload["watch_exit"]
    checks_green = watch_exit in (0, 1) and _babysit_checks(payload, gh, target, env)
    _, after = _babysit_gh(view, env)
    status = _babysit_snapshot(payload, after)
    if not status and (_babysit_base(before), before["baseRefName"]) != (
        _babysit_base(after),
        after["baseRefName"],
    ):
        status = "STALE_BASE"
    if status:
        payload.pop("required_checks", None)
        return status
    if watch_exit != 0:
        return "WATCH_UNAVAILABLE" if watch_exit == 2 else "ACTION_REQUIRED"
    if not checks_green or after.get("mergeStateStatus") != "CLEAN":
        return "CHECKS_UNVERIFIED"
    return "CHECKS_GREEN" if a.until == "green" else "GITHUB_CLEAN"


def _babysit_gh_path(workspace=None) -> Path | None:
    """Resolve the authenticated CLI outside the current checkout."""

    cwd = Path.cwd().resolve()
    checkout = next((p for p in (cwd, *cwd.parents) if (p / ".git").exists()), cwd)
    filename = "gh.exe" if os.name == "nt" else "gh"
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute() or directory.is_relative_to(checkout):
            continue
        candidate = (directory / filename).resolve()
        if (
            candidate.is_file()
            and os.access(candidate, os.X_OK)
            and not candidate.is_relative_to(checkout)
            and (not workspace or not candidate.is_relative_to(workspace.resolve()))
        ):
            return candidate
    return None


def _babysit_local(a, payload: dict) -> str:
    watcher = next(
        (
            candidate
            for root in (".codex", ".claude", ".agents")
            if (
                candidate := Path.home() / root / "skills/babysit-pr/scripts/pr-wait"
            ).is_file()
        ),
        None,
    )
    if watcher is None:
        return "WATCHER_MISSING"
    gh = _babysit_gh_path()
    if gh is None:
        return "GITHUB_UNAVAILABLE"
    try:
        return _babysit_readback(a, payload, watcher, str(gh), _github_env(gh))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return "GITHUB_UNAVAILABLE"


def _github_env(gh):
    return {
        **os.environ,
        "GH_HOST": "github.com",
        "GH_PROMPT_DISABLED": "1",
        "GH_DEBUG": "",
        "PATH": os.pathsep.join((str(gh.parent), *os.get_exec_path())),
    }


def _run_babysit(a) -> int:
    valid = (
        1 <= a.number <= 2_147_483_647
        and _REPOSITORY.fullmatch(a.repository)
        and _babysit_sha(a.head_sha)
        and 1 <= a.timeout <= 3600
    )
    payload = {
        "schema": "factory.github.babysit.v1",
        "repository": a.repository.lower() if valid else None,
        "number": a.number if valid else None,
        "head_sha": a.head_sha if valid else None,
        "until": a.until,
        "merge_authority": False,
    }
    if not valid:
        status = "INVALID_INPUT"
    else:
        payload["url"] = f"https://github.com/{payload['repository']}/pull/{a.number}"
        status = "T3_HANDOFF" if a.t3 else _babysit_local(a, payload)
    payload["status"] = status
    payload["next_action"] = _BABYSIT_ACTIONS[status]
    payload["observed_at"] = datetime.now(timezone.utc).isoformat()
    payload["payload_sha256"] = sha256(canonical_json_compat_bytes(payload)).hexdigest()
    print(
        json.dumps(payload, sort_keys=True)
        if a.json
        else f"{status}: {payload['next_action']}"
    )
    if status in {"GITHUB_CLEAN", "CHECKS_GREEN", "MERGED", "T3_HANDOFF"}:
        return 0
    if status == "INTERRUPTED":
        return 130
    return 2 if status == "INVALID_INPUT" else 3


_QUEUE_QUERY = """
query($owner: String!, $repository: String!) {
  repository(owner: $owner, name: $repository) {
    defaultBranchRef { name target { oid } }
    pullRequests(first: 50, states: [OPEN], orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage }
      nodes {
        number state isDraft isCrossRepository baseRefName headRefOid
        baseRef { target { oid } } headRef { target { oid } }
        reviewDecision mergeStateStatus autoMergeRequest { enabledAt mergeMethod }
        contents: commits(last: 100) { nodes { commit { oid } } }
        files(first: 100) { totalCount nodes { path changeType } }
        commits(last: 1) { nodes { commit { oid statusCheckRollup { state } } } }
      }
    }
  }
}
"""


def _queue_signal(pr):
    nodes = pr["commits"]["nodes"]
    ref = pr["headRef"]
    if not ref or len(nodes) != 1:
        return "UNVERIFIED"
    commit = nodes[0]["commit"]
    if not pr["headRefOid"] == ref["target"]["oid"] == commit["oid"]:
        return "UNVERIFIED"
    checks = (commit["statusCheckRollup"] or {}).get("state")
    if checks in {"ERROR", "FAILURE"}:
        return "FIX_CHECKS"
    state = pr["mergeStateStatus"]
    if state == "DIRTY":
        return "CONFLICT"
    if checks in {"PENDING", "EXPECTED"}:
        return "WATCH"
    if checks != "SUCCESS":
        return "UNVERIFIED"
    if pr["reviewDecision"] not in (None, "APPROVED"):
        return "REVIEW"
    if not pr["autoMergeRequest"]:
        return "MANUAL"
    return {"BEHIND": "WAIT_BASE", "CLEAN": "VERIFY", "BLOCKED": "REVIEW"}.get(
        state, "UNVERIFIED"
    )


def _queue_action(pr, branch):
    if pr["state"] != "OPEN" or not _babysit_sha(pr["headRefOid"]):
        raise ValueError
    if pr["baseRefName"] != branch["name"]:
        return "STACK"
    if _babysit_base(pr) != branch["target"]["oid"]:
        raise ValueError
    if type(pr["isDraft"]) is not bool or type(pr["isCrossRepository"]) is not bool:
        return "UNVERIFIED"
    if pr["isCrossRepository"]:
        return "FORK"
    if pr["isDraft"]:
        return "DRAFT"
    return _queue_signal(pr)


_QUEUE_LANDING = {"VERIFY", "WATCH", "WAIT_BASE"}
_QUEUE_MAY_LAND = {"VERIFY", "WATCH", "REVIEW", "FORK", "UNVERIFIED"}
_QUEUE_CARRIED = _QUEUE_LANDING | {"FIX_CHECKS", "CONFLICT", "REVIEW", "MANUAL"}


def _queue_contents(pr):
    """Return the PR's commits, or none when the list lacks its own head."""
    rows = (pr.get("contents") or {"nodes": []})["nodes"]
    commits = {row["commit"]["oid"] for row in rows}
    return commits if pr["headRefOid"] in commits else set()


def _queue_lands(item, pr):
    """Report whether a PR can merge without another push, review or approval."""
    return (
        item["auto"]
        and item["action"] in _QUEUE_LANDING
        and pr["reviewDecision"] in (None, "APPROVED")
    )


def _queue_carry(items, prs):
    """Mark PRs whose exact head a landing PR already contains.

    An unlisted commit only hides a match, so truncated history never invents one.
    """
    landing = [n for n, pr in prs.items() if _queue_lands(items[n], pr)]
    contents = {n: _queue_contents(prs[n]) for n in landing}
    carried = {}
    for n, item in items.items():
        head = item["head_sha"]
        holders = [
            m
            for m in landing
            if m != n
            and head in contents[m]
            and (items[m]["head_sha"] != head or m < n)
        ]
        if holders and item["action"] in _QUEUE_CARRIED:
            # The widest holder is the bundle; a holder inside it lands with it.
            carried[n] = max(holders, key=lambda m: (len(contents[m]), -m))
            _queue_warn_squash(holders, items, prs)
    for n, holder in carried.items():
        items[n].update(action="CARRIED", carried_by=holder)
    return Counter(carried.values())


def _queue_warn_squash(holders, items, prs):
    """Any holder may merge first, so each one needs a merge commit."""
    for m in holders:
        if prs[m]["autoMergeRequest"].get("mergeMethod") not in (None, "MERGE"):
            items[m]["warning"] = "BUNDLE_NEEDS_MERGE_COMMIT"


def _queue_files(pr):
    """Return every changed path, or None when the list may miss one.

    GitHub lists a renamed file by its new path only.
    """
    files = pr.get("files")
    if not files or files["totalCount"] != len(files["nodes"]):
        return None
    if any(row.get("changeType") == "RENAMED" for row in files["nodes"]):
        return None
    paths = {row["path"] for row in files["nodes"]}
    return paths if all(isinstance(p, str) and p for p in paths) else None


def _queue_claimed(items, prs):
    """Collect files of PRs that may merge first, or None when any is unknown."""
    claimed = set()
    for n, item in items.items():
        if not item["auto"] or item["action"] not in _QUEUE_MAY_LAND:
            continue
        paths = _queue_files(prs[n])
        if item["action"] == "UNVERIFIED" or paths is None:
            return None
        claimed |= paths
    return claimed


def _queue_batch(items, prs):
    """Pick green, behind PRs that share no file, so one CI run can test them all."""
    waiting = [n for n in sorted(items) if items[n]["action"] == "WAIT_BASE"]
    claimed = _queue_claimed(items, prs)
    if claimed is None:
        return []
    batch = []
    for n in waiting:
        paths = _queue_files(prs[n])
        if paths and claimed.isdisjoint(paths):
            batch.append(n)
            claimed |= paths
    return batch if len(batch) > 1 else []


def _queue_plan(data):
    """Select at most one update after active automatic merges settle."""
    branch, page = data["defaultBranchRef"], data["pullRequests"]
    base = branch["target"]["oid"]
    if not _babysit_sha(base) or page["pageInfo"]["hasNextPage"] is not False:
        raise ValueError
    items, prs = {}, {}
    for pr in page["nodes"]:
        n = pr["number"]
        if type(n) is not int or n < 1 or n in items:
            raise ValueError
        auto = pr["autoMergeRequest"]
        if auto is not None and not auto.get("enabledAt"):
            raise ValueError
        prs[n] = pr
        items[n] = dict(
            number=n,
            head_sha=pr["headRefOid"],
            action=_queue_action(pr, branch),
            auto=auto is not None,
        )
    carries = _queue_carry(items, prs)
    batch = _queue_batch(items, prs)
    first = {}
    for n in sorted(items, key=lambda n: (-carries[n], n)):
        if items[n]["auto"]:
            first.setdefault(items[n]["action"], n)
    selected = first.get("VERIFY") or first.get("WATCH")
    if not selected and "UNVERIFIED" not in first and "WAIT_BASE" in first:
        selected = first["WAIT_BASE"]
        items[selected]["action"] = "UPDATE_ONE"
    plan = dict(base_sha=base, items=list(items.values()), next=selected)
    return {**plan, "batch": batch} if batch else plan


def github_queue_snapshot(repository, *, workspace=None):
    """Read one bounded GitHub queue snapshot without watching or writing."""
    payload = dict(
        schema="factory.github.queue.v1",
        merge_authority=False,
        items=[],
        next=None,
        status="UNVERIFIED",
    )
    if not _REPOSITORY.fullmatch(repository):
        payload["status"] = "INVALID_INPUT"
    elif gh := _babysit_gh_path(workspace):
        payload["repository"] = repository.lower()
        command = _github_query(gh, payload["repository"], _QUEUE_QUERY)
        try:
            code, data = _babysit_gh(command, _github_env(gh))
            if code == 0:
                payload.update(_queue_plan(data), status="OBSERVED")
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            subprocess.TimeoutExpired,
        ):
            pass
    payload["observed_at"] = datetime.now(timezone.utc).isoformat()
    payload["payload_sha256"] = sha256(canonical_json_compat_bytes(payload)).hexdigest()
    return payload


def _run_queue(a):
    payload = github_queue_snapshot(a.repository)
    if a.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            payload["status"],
            "· read only · verify current head, base and required checks",
        )
        for item in payload["items"]:
            holder = f" by #{item['carried_by']}" if "carried_by" in item else ""
            note = f" · {item['warning']}" if "warning" in item else ""
            print(
                f"#{item['number']} {item['head_sha'][:12]} {item['action']}{holder}{note}"
            )
        if payload["next"]:
            print(f"next: #{payload['next']}")
        if payload.get("batch"):
            print("one CI run can cover:", *(f"#{n}" for n in payload["batch"]))
    return {"OBSERVED": 0, "INVALID_INPUT": 2}.get(payload["status"], 3)


def _compile_policy_snapshot(a) -> dict:
    from .github_assurance_dossier import validate_policy_snapshot

    return validate_policy_snapshot(
        json.loads(Path(a.snapshot).read_text(encoding="utf-8"))
    )


def _compile_assurance_dossier(a) -> dict:
    from .github_assurance_dossier import build_assurance_dossier_from_paths

    return build_assurance_dossier_from_paths(
        Path(a.proof_review),
        Path(a.policy_snapshot),
        Path(a.baseline_policy_snapshot) if a.baseline_policy_snapshot else None,
        [Path(path) for path in a.exception],
    )


def _compile_plan_review(a) -> dict:
    from .github_plan_proof_review import compile_github_plan_proof_review

    return compile_github_plan_proof_review(
        Path(a.root),
        Path(a.plan),
        base=a.base,
        changed=a.changed or None,
        head_sha=a.head_sha,
    )


def _compile_diff_review(a) -> dict:
    from .github_proof_review import compile_github_proof_review

    return compile_github_proof_review(
        Path(a.root), base=a.base, changed=a.changed or None, head_sha=a.head_sha
    )


def _compile_payload(a) -> dict:
    """Dispatch to the command-specific local evidence compiler."""
    if a.github_cmd == "overview":
        from .github_account_overview import build_github_account_overview

        return build_github_account_overview(Path(a.root), limit=a.limit)
    if a.github_cmd == "policy-snapshot":
        return _compile_policy_snapshot(a)
    if a.github_cmd == "assurance-dossier":
        return _compile_assurance_dossier(a)
    if a.github_cmd == "plan-proof-review":
        return _compile_plan_review(a)
    return _compile_diff_review(a)


def _write_payload_artifacts(a, payload: dict) -> dict:
    """Write artifacts only when an explicit output directory was supplied."""
    if not getattr(a, "out_dir", None):
        return payload
    destination = Path(a.out_dir)
    if a.github_cmd == "plan-proof-review":
        from .github_plan_proof_review import write_github_plan_proof_review_artifacts

        payload["artifacts"] = write_github_plan_proof_review_artifacts(
            payload, destination
        )
    elif a.github_cmd == "assurance-dossier":
        from .github_assurance_dossier import write_assurance_dossier_artifacts

        payload["artifacts"] = write_assurance_dossier_artifacts(payload, destination)
    elif a.github_cmd == "policy-snapshot":
        from .github_assurance_dossier import GitHubAssuranceDossierError

        raise GitHubAssuranceDossierError(
            "GITHUB_ASSURANCE_INPUT_INVALID",
            "policy-snapshot validation never writes artifacts",
        )
    else:
        from .github_proof_review import write_github_proof_review_artifacts

        payload["artifacts"] = write_github_proof_review_artifacts(payload, destination)
    return payload


def _error_payload(a, exc: Exception) -> dict:
    """Map a caught command failure to its stable public error envelope."""
    if a.github_cmd == "overview":
        code = getattr(exc, "code", "GITHUB_OVERVIEW_FAILED")
        return {
            "schema": "factory.github-account-overview.error.v1",
            "marker": code,
            "code": code,
            "message": str(exc),
        }
    assurance = a.github_cmd in {"policy-snapshot", "assurance-dossier"}
    fallback = (
        "GITHUB_ASSURANCE_INPUT_INVALID"
        if assurance
        else "GITHUB_PLAN_PROOF_REVIEW_INPUT_INVALID"
        if a.github_cmd == "plan-proof-review"
        else "GITHUB_PROOF_REVIEW_INPUT_INVALID"
    )
    schema = (
        "factory.github_assurance_dossier.error.v1"
        if assurance
        else "factory.github_plan_proof_review.error.v1"
        if a.github_cmd == "plan-proof-review"
        else "factory.github_proof_review.error.v1"
    )
    code = getattr(exc, "code", fallback)
    return {
        "schema": schema,
        "marker": code,
        "code": code,
        "message": str(exc),
    }


def _report_error(a, exc: Exception) -> int:
    """Print the command failure in JSON or human-readable form."""
    error = _error_payload(a, exc)
    command = "github overview" if a.github_cmd == "overview" else "github proof review"
    message = (
        json.dumps(error, indent=2, sort_keys=True)
        if a.json
        else f"{command} failed: {error['code']}: {exc}"
    )
    print(message, file=sys.stderr)
    return 2


def _print_success(a, payload: dict) -> None:
    """Render the stable concise terminal summary for a successful command."""
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if a.github_cmd == "overview":
        repository = payload.get("repository") or {}
        account = payload.get("connected_account") or {}
        sections = payload.get("sections") or {}
        print("factory github overview (read-only, connected account context)")
        print("=" * 58)
        print(f"state        : {payload['state']}")
        print(
            f"repository   : {repository.get('hostname', 'unknown')}/{repository.get('owner', '')}/{repository.get('name', '')}"
        )
        print(f"account      : {account.get('login') or 'not connected'}")
        print(f"branch       : {payload['local_checkout'].get('branch') or 'unknown'}")
        inventory = sections.get("account_repositories") or {}
        repository_detail = inventory.get("state", "UNAVAILABLE")
        if "returned_count" in inventory:
            repository_detail = (
                f"{inventory['returned_count']} rows ({repository_detail})"
            )
        print(f"repositories : {repository_detail}")
        for name in (
            "pull_requests",
            "issues",
            "actions",
            "releases",
            "rulesets",
            "branch_protection",
        ):
            section = sections.get(name) or {}
            count = section.get("returned_count")
            detail = (
                f"{count} rows"
                if count is not None
                else section.get("state", "UNAVAILABLE")
            )
            print(f"{name:15}: {detail}")
        print(f"next action  : {payload['next_action']}")
        print(
            "authority    : read-only repository context; no token access or persistence"
        )
        return
    print(f"factory github {a.github_cmd} (local, advisory only)")
    print("=" * 54)
    if a.github_cmd == "policy-snapshot":
        print(
            f"scope        : {payload['scope']['owner']}/{payload['scope']['repository']}"
        )
        print(f"rulesets     : {len(payload['rulesets'])}")
    elif a.github_cmd == "assurance-dossier":
        print(f"head SHA     : {payload['head_sha']}")
        print(f"status       : {payload['status']}")
        print(f"next action  : {payload['next_action']['action']}")
        print(f"high drift   : {payload['drift']['unresolved_high_count']}")
    else:
        print(f"head SHA     : {payload['head_sha']}")
        print(f"review SHA   : {payload['review_sha256']}")
        print(f"next action  : {payload['next_action']['action']}")
        print(f"cohorts      : {len(payload['path_cohorts'])}")
    if payload.get("artifacts"):
        print(f"packet       : {payload['artifacts']['paths']['markdown']}")
    print(
        "authority    : no network, source write, test execution, approval, merge, or credential access"
    )


def _success_exit_code(a, payload: dict) -> int:
    """Return review-required status only when explicitly requested."""
    if a.github_cmd == "overview":
        return 0 if payload.get("state") == "COMPLETE" else 3
    if (
        a.github_cmd == "assurance-dossier"
        and a.require_aligned
        and payload["status"] == "review_required"
    ):
        return 3
    return 0


def run(a) -> int:
    """Run bounded GitHub reads/local intake or compile advisory proof."""
    if a.github_cmd in {"redteam", "report-card"}:
        return run_redteam_or_card(a)
    if a.github_cmd == "babysit":
        return _run_babysit(a)
    if a.github_cmd == "queue":
        return _run_queue(a)
    if a.github_cmd in {"workflow-sync", "workflow-history"}:
        return _run_workflow_sync(a)
    from .github_assurance_dossier import GitHubAssuranceDossierError
    from .github_plan_proof_review import GitHubPlanProofReviewError
    from .github_proof_review import GitHubProofReviewError
    from .github_account_overview import GitHubOverviewError
    from .plan_proof_review import PlanProofReviewError
    from .change_review import ChangeReviewError

    try:
        payload = _compile_payload(a)
        payload = _write_payload_artifacts(a, payload)
    except (
        ChangeReviewError,
        PlanProofReviewError,
        GitHubProofReviewError,
        GitHubPlanProofReviewError,
        GitHubAssuranceDossierError,
        GitHubOverviewError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        return _report_error(a, exc)
    _print_success(a, payload)
    return _success_exit_code(a, payload)


def _run_workflow_sync(a) -> int:
    import sqlite3
    from .agentic_control import (
        AgenticControlError,
        WorkflowEventStore,
        sync_github_workflow_source,
    )

    try:
        store = WorkflowEventStore(Path(a.root), [("github", a.account, a.repository)])
        payload = (
            store.history(a.source_key, after=a.after, limit=a.limit)
            if a.github_cmd == "workflow-history"
            else sync_github_workflow_source(store, a.repository, a.number, kind=a.kind)
        )
    except (AgenticControlError, OSError, sqlite3.Error) as error:
        code = getattr(error, "code", "E_WORKFLOW_STORAGE")
        payload = dict(
            schema="factory.workflow-runtime.error.v1",
            status="error",
            code=code,
            summary="Workflow operation failed; no dispatch or remote write occurred",
            next_actions=[
                "Check the connected account, repository scope and local storage; retry only this read"
            ],
            artifacts=[],
        )
        print(
            json.dumps(payload, sort_keys=True)
            if a.json
            else f"{code}: {payload['summary']}"
        )
        return 2
    if a.json:
        print(json.dumps(payload, sort_keys=True))
    elif a.github_cmd == "workflow-history":
        print(
            f"recorded transitions: {len(payload['events'])}; more: {payload['has_more']}"
        )
        print(f"next cursor: {payload['next_cursor']}")
        print("Local history only; no network, replay, dispatch or approval")
    else:
        print(f"workflow {payload['status']}: {payload['item']['phase']}")
        print(f"source key: {payload['item']['source_key']}")
        print("next action: " + "; ".join(payload["next_actions"]))
        print("GitHub read; local workflow state persisted; no agent dispatch or merge")
    return 0


# --- factory github redteam / report-card ----------------------------------


def run_redteam_or_card(a) -> int:
    """Dispatch the new ``factory github`` subcommands."""
    from .redteam_bridge import GitHubCommandError

    try:
        if a.github_cmd == "report-card":
            return _report_card(a)
        if a.redteam_cmd == "today":
            from .redteam_bridge import run_command
            from .redteam_bridge import load_today

            _emit(load_today(run_command))
            return 0
        return _redteam_run(a)
    except GitHubCommandError as exc:
        print(f"GitHub CLI failed: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Could not read or write a file: {exc}", file=sys.stderr)
        return 2


def _load(path: Path | None):
    if not path:
        return None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _commit_sha(root: Path, ref: str) -> str:
    """Resolve ``HEAD``, a branch or a short SHA: the Checks API needs a full SHA."""
    from .redteam_bridge import GitHubCommandError, run_command

    code, out, err = run_command(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        cwd=str(root),
    )
    if code != 0:
        raise GitHubCommandError(err.strip() or f"unknown git ref: {ref}")
    return out.strip()


def _github_step(a, action):
    """Run one GitHub call; in advisory mode a failure warns instead of failing."""
    from .redteam_bridge import GitHubCommandError

    try:
        return action()
    except GitHubCommandError as exc:
        if a.blocking:
            raise
        print(f"GitHub CLI failed (advisory, job not failed): {exc}", file=sys.stderr)
        return None


def _changed_files(root: Path, base: str, head: str) -> list[str]:
    from .redteam_bridge import GitHubCommandError, run_command

    code, out, err = run_command(
        # Three dots: only what the PR changed since it branched, not later base-branch commits.
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
        cwd=str(root),
    )
    if code != 0:
        raise GitHubCommandError(err.strip() or "git diff failed")
    return [line.strip() for line in out.splitlines() if line.strip()]


def _mcp_jobs(root: Path, target: str, tools: list[str], wait_s: float) -> dict:
    """Run each tool as a RED-TEAM MCP worker job (job_submit, then job_report)."""
    from . import redteam_bridge as bridge

    findings: list = []
    for tool in tools:
        submitted = bridge.submit_job(root, tool, {"target": target})
        if submitted.get("state") != "OK":
            return {**submitted, "target": target}
        result = (
            submitted.get("result") if isinstance(submitted.get("result"), dict) else {}
        )
        job_id = result.get("job_id") or result.get("id")
        if not job_id:
            return {
                "state": "TOOL_ERROR",
                "detail": f"{tool}: job_submit returned no job id",
                "target": target,
            }
        report = bridge.fetch_report(root, str(job_id), wait=True, max_wait=wait_s)
        brief = report.get("result") if isinstance(report.get("result"), dict) else {}
        status = str(brief.get("status") or "DONE").upper()
        if (
            report.get("state") != "OK"
            or status != "DONE"
            or not isinstance(brief.get("findings"), list)
        ):
            return {**report, "target": target}
        findings.extend(brief["findings"])
    return {
        "state": "OK",
        "tool": "job_report",
        "target": target,
        "result": {
            "status": "DONE",
            "target": target,
            "tools": tools,
            "findings": findings,
        },
    }


def _mcp_report(a, root: Path):
    """Load a saved RED-TEAM MCP report, or call the MCP now when a target is given."""
    if a.mcp_report:
        return _load(a.mcp_report)
    if not a.mcp_target:
        return None
    report = _mcp_jobs(
        root, a.mcp_target, a.mcp_tool or ["header_strike"], a.mcp_wait_s
    )
    if a.mcp_save:
        Path(a.mcp_save).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _redteam_run(a) -> int:
    from .redteam_bridge import (
        append_step_summary,
        list_comments,
        run_command,
        SENSOR_EXTENSIONS,
        build_scoreboard,
        exit_code,
        lane_sabotage,
        lane_mcp,
        lane_scope,
        lane_sensors,
        previous_state,
        publish,
        render_scoreboard,
    )
    from .security_sensors.core import scan_tree

    root = Path(a.root).resolve()
    head = _commit_sha(root, a.head)
    changed = _changed_files(root, _commit_sha(root, a.base), head)
    targets = [
        root / p
        for p in changed
        if Path(p).suffix.lower() in SENSOR_EXTENSIONS and (root / p).is_file()
    ]
    sensor_lane, findings = lane_sensors(scan_tree(root, files=targets), changed)
    mcp_lane, mcp_findings = lane_mcp(
        _mcp_report(a, root), configured=bool(a.mcp_report or a.mcp_target)
    )
    lanes = [
        lane_sabotage(_load(a.first_proof)),
        sensor_lane,
        lane_scope(_load(a.scope)),
        mcp_lane,
    ]
    findings = findings + mcp_findings
    comments = (
        _github_step(a, lambda: list_comments(run_command, a.repo, a.pr))
        if a.publish or os.environ.get("FACTORY_READ_SCOREBOARD") == "1"
        else None
    )
    previous = (
        previous_state(a.repo, a.pr, run_command, comments=comments)
        if comments is not None
        else None
    )
    state = build_scoreboard(
        lanes,
        findings,
        repo=a.repo,
        head_sha=head,
        pr=a.pr,
        previous=previous,
        blocking=a.blocking,
        strict=a.strict,
    )
    body = render_scoreboard(state)
    if a.out:
        Path(a.out).write_text(body, encoding="utf-8")
    append_step_summary(body)
    if a.publish:
        _github_step(a, lambda: publish(state, run_command, comments=comments))
    _show(state, a.json, body)
    return exit_code(state)


def _report_card(a) -> int:
    from .app_builder import (
        collect_report_facts,
        publish_report_card,
        render_report_card,
    )
    from .redteam_bridge import append_step_summary, run_command

    facts = collect_report_facts(
        Path(a.root),
        junit=a.junit,
        first_proof=a.first_proof,
        duration_s=a.duration_s,
        run_url=a.run_url,
    )
    body = render_report_card(facts)
    if a.out:
        Path(a.out).write_text(body, encoding="utf-8")
    append_step_summary(body)
    if a.publish:
        if not (a.repo and a.pr):
            print("--publish needs --repo and --pr", file=sys.stderr)
            return 2
        publish_report_card(body, run_command, repo=a.repo, pr=a.pr)
    _emit(body)
    return 0


def _emit(text: str) -> None:
    from .cli_app import _emit as emit

    emit(text)


def _show(payload, as_json: bool, text: str) -> None:
    from .cli_app import _show as show

    show(payload, as_json, text)
