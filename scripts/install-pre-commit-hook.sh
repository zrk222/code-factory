#!/bin/sh
# Code Factory pre-commit hook installer.
#
#   curl -fsSL https://raw.githubusercontent.com/zrk222/code-factory/main/scripts/install-pre-commit-hook.sh | sh
#
# It writes .git/hooks/pre-commit in the repository you run it in. The hook
# prints one line per commit: what was checked and what it found, or that it
# could not check. It blocks a commit only when the staged check found a
# blocking problem.
#
#   sh install-pre-commit-hook.sh --status
#   sh install-pre-commit-hook.sh --uninstall
#   sh install-pre-commit-hook.sh --force   (keep an existing hook as a backup)
set -eu

MARKER="# code-factory pre-commit hook v1"
BACKUP="pre-commit.pre-code-factory"
MODE="install"
FORCE="no"
for arg in "$@"; do
  case "$arg" in
    --uninstall) MODE="uninstall" ;;
    --status) MODE="status" ;;
    --force) FORCE="yes" ;;
    -h|--help)
      echo "usage: install-pre-commit-hook.sh [--status|--uninstall|--force]"
      exit 0
      ;;
    *)
      echo "unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if ! root=$(git rev-parse --show-toplevel 2>/dev/null); then
  echo "code-factory: this is not a git repository, so there is nothing to install" >&2
  exit 2
fi
if ! hooks=$(git -C "$root" rev-parse --path-format=absolute --git-path hooks 2>/dev/null); then
  echo "code-factory: git could not say where hooks live here" >&2
  exit 2
fi
hooks_dir="$hooks"
if [ "$hooks" = "/dev/null" ] || { [ -e "$hooks_dir" ] && [ ! -d "$hooks_dir" ]; }; then
  echo "code-factory: git hooks are disabled in this repository (core.hooksPath is $hooks), so there is nowhere to install" >&2
  exit 2
fi
hook="$hooks_dir/pre-commit"

backup="$hooks_dir/$BACKUP"
for file in "$hook" "$backup"; do
  if [ -L "$file" ] || { [ -e "$file" ] && [ ! -f "$file" ]; }; then
    echo "code-factory: refusing non-regular hook $file" >&2
    exit 2
  fi
done
is_ours() {
  [ -f "$hook" ] && grep -Fxq "$MARKER" "$hook" 2>/dev/null
}

case "$MODE" in
  status)
    if is_ours; then
      echo "$hook: installed"
    elif [ -f "$hook" ]; then
      echo "$hook: a different pre-commit hook is installed"
    else
      echo "$hook: not installed"
    fi
    exit 0
    ;;
  uninstall)
    if [ -f "$hook" ] && ! is_ours; then
      echo "code-factory: $hook was not installed by Code Factory; remove it by hand" >&2
      exit 2
    fi
    if ! is_ours; then
      echo "$hook: was not installed"
    elif [ -f "$backup" ]; then
      mv -f "$backup" "$hook"
      echo "restored your previous hook at $hook"
    else
      rm -f "$hook"
      echo "$hook: removed"
    fi
    exit 0
    ;;
esac

if [ -f "$hook" ] && ! is_ours; then
  if [ "$FORCE" != "yes" ]; then
    echo "code-factory: $hook already exists and was not installed by Code Factory." >&2
    echo "code-factory: re-run with --force to keep it as $BACKUP and run it first." >&2
    exit 2
  fi
  if [ -e "$backup" ]; then
    echo "code-factory: backup already exists at $backup" >&2
    exit 2
  fi
  cp -p "$hook" "$backup"
elif ! is_ours && [ -e "$backup" ]; then
  echo "code-factory: orphaned backup at $backup" >&2
  exit 2
fi

mkdir -p "$hooks_dir"
tmp=$(mktemp "$hooks_dir/.factory-hook.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'HOOK'
#!/bin/sh
# code-factory pre-commit hook v1
# Installed by scripts/install-pre-commit-hook.sh.
# Remove it with: sh install-pre-commit-hook.sh --uninstall
# One line per commit: what was checked and what it found, or that it could not
# check. It blocks only when the staged check found a blocking problem.
set -u
here=$(dirname "$0")
if [ -x "$here/pre-commit.pre-code-factory" ]; then
  "$here/pre-commit.pre-code-factory" "$@" || exit $?
fi
if ! command -v factory >/dev/null 2>&1; then
  echo "code-factory: could not check staged files (factory is not on PATH) - commit allowed"
  exit 0
fi
reader=python3
case "${OS:-$(uname -s 2>/dev/null || :)}" in
  Windows_NT|MINGW*|MSYS*|CYGWIN*) command -v python >/dev/null 2>&1 && reader=python ;;
esac
command -v "$reader" >/dev/null 2>&1 || reader=python
result=$(
  factory check --staged --json 2>/dev/null | "$reader" -I -c '
import json, sys

def say(code, text):
    print(f"{code}|{text}")
    raise SystemExit(0)

try:
    report = json.load(sys.stdin)
except Exception:
    say(0, "code-factory: could not check staged files (unreadable result) - commit allowed")

verdict = str(report.get("verdict") or "")
lanes = report.get("lanes") or []
if verdict == "NO_CHANGES":
    say(0, "code-factory: nothing staged to check - commit allowed")
if not lanes:
    reason = (report.get("actions") or [verdict or "unknown"])[0]
    reason = " ".join(str(reason).split())[:90]
    say(0, f"code-factory: could not check staged files ({reason}) - commit allowed")
files = sum(int((lane.get("file_policy") or {}).get("total") or 0) for lane in lanes)
findings = sum(int((lane.get("review_index") or {}).get("total") or 0) for lane in lanes)
rule = ""
for lane in lanes:
    for item in (lane.get("review_index") or {}).get("items") or []:
        if isinstance(item, (list, tuple)) and len(item) > 4:
            rule = f" ({item[4]})"
            break
    if rule:
        break
if findings and verdict in ("BLOCK", "HOLLOW_TEST_DETECTED"):
    say(1, f"code-factory: {findings} finding(s) in {files} staged file(s){rule} - commit blocked, run factory check --staged")
if findings:
    say(0, f"code-factory: checked {files} staged file(s), {findings} finding(s){rule} ({verdict.lower()}, not blocking)")
elapsed = int(report.get("elapsed_ms") or 0)
if verdict in ("PASS", "WARN"):
    say(0, f"code-factory: checked {files} staged file(s), no findings ({elapsed} ms)")
label = verdict or "unknown"
say(0, f"code-factory: could not finish checking staged files ({label}) - commit allowed")
'
)
code=${result%%|*}
line=${result#*|}
if [ -z "$result" ] || [ -z "$line" ]; then
  echo "code-factory: could not check staged files (no result) - commit allowed"
  exit 0
fi
echo "$line"
if [ "$code" = "1" ]; then
  exit 1
fi
exit 0
HOOK
chmod 755 "$tmp"
mv -f "$tmp" "$hook"
echo "$hook: installed"
echo "Next: commit as usual. It prints one line per commit and blocks only on a blocking finding."
