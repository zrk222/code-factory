#!/usr/bin/env bash
# Build the complete Code Factory app from the validated core wheel.
set -euo pipefail

python - "$@" <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

wheel, output, intel = (Path(arg).resolve() for arg in sys.argv[1:])
name, version, _ = wheel.name.split("-", 2)
if name != "factoryline_code_factory" or not wheel.is_file():
    raise SystemExit("Expected the validated Code Factory wheel.")

if not intel.is_file() or intel.is_symlink():
    raise SystemExit("Expected the verified Intel dependency.")

installer = r'''
"""Install the Code Factory app and all six bricks into a new environment."""
import argparse
import hashlib
import sys
import venv
from pathlib import Path
from subprocess import run

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("environment", type=Path, help="New virtual environment directory")
args = parser.parse_args()
if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 11):
    parser.error("This bundle requires CPython 3.11.")
bundle = Path(__file__).resolve().parent
wheels = bundle / "wheelhouse"
manifest = {
    name: digest
    for digest, name in (
        line.split("  ", 1)
        for line in (bundle / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    )
}
actual = {
    path.name: hashlib.sha256(path.read_bytes()).hexdigest()
    for path in wheels.glob("*.whl")
}
if not actual or actual != manifest:
    raise SystemExit("Application bundle wheel inventory or digest mismatch.")
environment = args.environment.resolve()
environment.mkdir(parents=True, exist_ok=False)
venv.EnvBuilder(with_pip=True).create(environment)
python = environment / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
run([
    str(python), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
    "install", "--no-index", "--only-binary=:all:", "--find-links", str(wheels),
    "-r", str(bundle / "requirements.txt"),
], check=True)
run([str(python), "-I", "-m", "pip", "check"], check=True)
print(f"Code Factory installed. Commands are in {python.parent}.")
'''

targets = (
    ("win_amd64",),
    ("manylinux_2_28_x86_64", "manylinux2014_x86_64"),
    ("macosx_11_0_x86_64",),
    ("macosx_11_0_arm64",),
)
with TemporaryDirectory(prefix="factory-app-") as work:
    app = Path(work) / "factory-app"
    wheels = app / "wheelhouse"
    wheels.mkdir(parents=True)
    for target in targets:
        platforms = [arg for platform in target for arg in ("--platform", platform)]
        extra = [str(intel)] if target == ("macosx_11_0_x86_64",) else []
        if target == ("win_amd64",):
            # Cross-platform pip download evaluates pytest markers on the build host.
            extra.append("colorama==0.4.6")
        subprocess.run([
            sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
            "download", "--index-url", "https://pypi.org/simple",
            "--only-binary=:all:", "--implementation", "cp", "--python-version", "3.11",
            "--abi", "cp311", *platforms, "--dest", str(wheels), f"{wheel}[factory]", "pytest==9.0.2", *extra,
        ], check=True)
    if (wheels / intel.name).read_bytes() != intel.read_bytes():
        raise SystemExit("Intel dependency mismatch.")
    wheel_files = sorted(wheels.glob("*.whl"))
    (app / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in wheel_files
    ), encoding="ascii")
    (app / "install.py").write_text(installer.lstrip(), encoding="utf-8")
    (app / "requirements.txt").write_text(
        f"factoryline-code-factory[factory]=={version}\npytest==9.0.2\n", encoding="ascii",
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x") as archive:
        for path in sorted(app.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(work))
print(f"Built {output} with {len(wheel_files)} wheels.")
PY
