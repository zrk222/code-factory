"""Credential hygiene, provenance and incident workflow tests."""

import datetime as _dt
import json as _json
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from factoryline import the_janitor_core as _janitor


def test_repair_input_pin_tracks_index_head_and_unstaged_scope(tmp_path, monkeypatch):
    git = {"ls-files": b"index", "rev-parse": b"head"}
    monkeypatch.setattr(_janitor, "_git_bytes", lambda root, cmd, *args: git[cmd])
    original = _janitor.repair_input_pin(tmp_path, ["check"], "first")
    pin = _janitor.repair_input_pin
    assert pin(tmp_path, ["check", "--root", str(tmp_path)], "second") == original
    assert pin(tmp_path, ["check", "--root=."], "third") == original
    git["rev-parse"] = b"new head"
    changed = pin(tmp_path, ["check"], "first")
    assert changed != original
    git["ls-files"] = b"new index"
    assert pin(tmp_path, ["check"], "first") != changed
    git["ls-files"] = None
    assert pin(tmp_path, ["scan", "--staged"], "first") is None
    args = ["check", "--since=HEAD"]
    assert pin(tmp_path, args, "first") != pin(tmp_path, args, "second")


@pytest.fixture(autouse=True)
def _isolate_janitor_git(monkeypatch, tmp_path_factory):
    # A nested --basetemp must never let fixture Git commands discover the checkout.
    for name in (
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path_factory.getbasetemp()))


def _janitor_make_repo(tmp_path):
    (tmp_path / "a.py").write_text('token = "ghp_' + "x" * 36 + '"\n', encoding="utf-8")
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    _janitor._run_git(tmp_path, "init")
    _janitor._run_git(tmp_path, "config", "--local", "user.name", "t")
    _janitor._run_git(tmp_path, "config", "--local", "user.email", "t@t")
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(tmp_path, "commit", "-qm", "seed")


def test_janitor_blame_has_core_fields(tmp_path, monkeypatch):
    _janitor_make_repo(tmp_path)
    monkeypatch.setattr(_janitor, "LEAD_FAMILIES", ((r"J0BCANDIDATE", "synthetic"),))
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "b.py").write_text("J0BCANDIDATE", encoding="utf-8")
    (tmp_path / "tokens.json").write_text("{}", encoding="utf-8")
    (tmp_path / "literal[1].py").write_text("J0BCANDIDATE", encoding="utf-8")
    (tmp_path / "gitleaks.toml").write_text("J0BCANDIDATE", encoding="utf-8")
    (tmp_path / "validator.py").write_text("validate(J0BCANDIDATE)", encoding="utf-8")
    (tmp_path / "tracked1.py").write_text("x = 1", encoding="utf-8")
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(tmp_path, "commit", "-qm", "tracked files")
    (tmp_path / "tracked[1].py").write_text("J0BCANDIDATE", encoding="utf-8")
    result = _janitor.blame(tmp_path)
    assert result["schema"] == "factory.janitor.blame.v1"
    assert isinstance(result["remotes"], list)
    assert [entry["file"] for entry in result["traced"]] == [
        "literal[1].py",
        "nested/b.py",
        "tokens.json",
    ]
    for entry in result["traced"]:
        assert entry["introducing_commit"]
        assert {
            "file",
            "introduced_by",
            "introduced_at",
            "introducing_commit",
            "touch_commits",
        } <= set(entry)


def test_janitor_guard_returns_leads_not_findings(tmp_path):
    _janitor_make_repo(tmp_path)
    leads = _janitor.guard(tmp_path)
    assert isinstance(leads, list)
    for lead in leads:
        assert "basis" in lead and lead["basis"]
        assert "kind" in lead
        # Lead shape check: suspicion record carries no verdict field
        assert "severity" not in lead and "verdict" not in lead


def test_janitor_guard_batches_git_and_keeps_untracked_leads(tmp_path, monkeypatch):
    _janitor_make_repo(tmp_path)
    specimen = "ghp_" + "37gZ" * 9
    for name in ("a.py", "untracked.py"):
        (tmp_path / name).write_text(specimen, encoding="utf-8")
    calls = []
    run = _janitor.subprocess.run

    def count(argv, **kwargs):
        calls.append(argv)
        return run(argv, **kwargs)

    monkeypatch.setattr(_janitor.subprocess, "run", count)
    leads = _janitor.guard(tmp_path)
    assert [(row["path"], row["tracked_in_git"]) for row in leads] == [
        ("a.py", True),
        ("untracked.py", False),
    ]
    assert len(calls) == 1 and "ls-files" in calls[0] and "-z" in calls[0]
    assert specimen not in json.dumps(leads)


def test_janitor_guard_refuses_incomplete_file_reads(tmp_path, monkeypatch):
    _janitor_make_repo(tmp_path)
    read = Path.read_text

    def unavailable(path, *args, **kwargs):
        if path.name == "a.py":
            raise PermissionError("unavailable")
        return read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", unavailable)
    with pytest.raises(PermissionError):
        _janitor.guard(tmp_path)


def test_janitor_sweep_no_delete_without_flag(tmp_path):
    victim = tmp_path / "stale.pid"
    victim.write_text("123", encoding="utf-8")
    before = victim.read_text()
    _janitor.sweep(tmp_path)  # default: manifest only
    assert victim.exists() and victim.read_text() == before
    manifest = _janitor.sweep(tmp_path)
    assert manifest["deletion_executed"] is False
    assert any(c["path"].endswith("stale.pid") for c in manifest["candidate_files"])
    # explicit flag flips executed bit
    done = _janitor.sweep(tmp_path, execute=True)
    assert done["deletion_executed"] is True
    assert not victim.exists()


def test_janitor_rotation_90day_boundary():
    now = _dt.datetime(2026, 12, 6, 12, 0, 0)
    keys = [
        {
            "identity": "edge-89d",
            "created": "2026-09-08T12:00:00",
            "source": "t",
        },  # 89 days -> HOLD
        {
            "identity": "edge-90d",
            "created": "2026-09-07T12:00:00",
            "source": "t",
        },  # 90 days -> ROTATE
        {"identity": "no-date", "created": None, "source": "t"},
    ]
    out = _janitor.rotation_check(keys, now)
    by_id = {r["identity"]: r for r in out}
    assert by_id["edge-89d"]["recommendation"] == "HOLD"
    assert by_id["edge-89d"]["within_policy"] is True
    assert by_id["edge-90d"]["recommendation"] == "ROTATE"
    assert by_id["edge-90d"]["within_policy"] is False
    assert by_id["no-date"]["recommendation"] == "UNKNOWN_AGE"


def test_janitor_ir_phase_order_and_human_revoke():
    plan = _janitor.ir_phases({"leads": [1, 2], "severity": "HIGH"})
    orders = [p["order"] for p in plan]
    names = [p["name"] for p in plan]
    assert orders == sorted(orders) == [1, 2, 3, 4]
    assert names == ["guard", "revoke", "sweep", "rotate"]
    revoke = next(p for p in plan if p["name"] == "revoke")
    assert revoke["human_required"] is True and revoke["reversible"] is False
    others = [p for p in plan if p["name"] != "revoke"]
    assert all(not p["human_required"] for p in others)


@pytest.mark.filterwarnings("error::DeprecationWarning:factoryline.the_janitor_core")
def test_janitor_receipt_payload_stable_and_signable():
    obj = {"b": 2, "a": [1, 3]}
    before = _dt.datetime.now(_dt.UTC).replace(microsecond=0)
    r1 = _janitor.receipt_payload(obj)
    generated = _dt.datetime.strptime(r1["generated_at"], "%Y-%m-%dT%H:%M:%S")
    assert before <= generated.replace(tzinfo=_dt.UTC) <= _dt.datetime.now(_dt.UTC)
    r2 = _janitor.receipt_payload(obj)
    assert r1["payload_digest"] == r2["payload_digest"]
    # canonical form must parse back
    _json.loads(r1["signable_input"])
    assert r1["schema"] == "factory.janitor.receipt.v1"


@pytest.mark.parametrize("prefix", ["", "RSA ", "EC ", "OPENSSH "])
def test_janitor_guard_respects_validator_shapes(tmp_path, prefix):
    # Only the header is needed. Exercise each format with and without a validator.
    header = f"-----BEGIN {prefix}PRIVATE KEY-----"
    p = tmp_path / "validator.py"
    p.write_text(f'assert blob.contains("{header}")\n', encoding="utf-8")
    _janitor._run_git(tmp_path, "init")
    assert (tmp_path / ".git").is_dir()
    _janitor._run_git(tmp_path, "add", "--", p.name)
    assert _janitor._is_git_tracked(tmp_path, p)
    assert _janitor.guard(tmp_path) == []
    p.write_text(f'content = "{header}"\n', encoding="utf-8")
    (lead,) = _janitor.guard(tmp_path)
    assert (lead["kind"], lead["line"], lead["tracked_in_git"]) == (
        "private-key-block",
        1,
        True,
    )


@pytest.fixture
def janitor_signers(tmp_path):
    from factoryline.enterprise_receipts import generate_key_material

    signers = {}
    for name in ("workspace", "human", "ledger"):
        folder = tmp_path / name
        generate_key_material(
            out_dir=folder, keyid=name, identity=name, issuer="fixture"
        )
        signers[name] = (folder / f"{name}.private.pem", folder / f"{name}.public.b64")
    return signers


def test_janitor_bootstrap_blame_signs_exact_payload_and_binds_git(
    tmp_path, janitor_signers, capsys
):
    from base64 import urlsafe_b64decode

    from factoryline.cli_bootstrap import main
    from factoryline.cli_ops import _janitor_trust

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    fake_remote = "https://placeholder@example.invalid/project"
    _janitor._run_git(repo, "remote", "add", "origin", fake_remote)
    private, public = janitor_signers["workspace"]
    assert (
        main(
            [
                "blame",
                str(repo / "a.py"),
                "--root",
                str(repo),
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    raw = capsys.readouterr().out
    envelope = json.loads(raw)
    traced = envelope["body"]["traced"][0]
    assert envelope["schema"] == "factory.janitor.blame.v1"
    assert len(traced["introducing_commit"]) == 40 and traced["introduced_at"]
    assert (
        envelope["body"]["branch"]
        and envelope["body"]["remotes"][0]["name"] == "origin"
    )
    assert fake_remote not in raw
    signature = envelope["signature"]["sig"]
    _janitor_trust(public).verify(
        urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
        envelope["receipt"]["signable_input"].encode("utf-8"),
    )


def test_daily_pre_commit_hook_is_opt_in_and_empty_index_passes(tmp_path, capsys):
    import shlex

    import yaml

    from factoryline.cli_bootstrap import main

    manifest = Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml"
    hooks = {
        hook["id"]: hook
        for hook in yaml.safe_load(manifest.read_text(encoding="utf-8"))
    }
    assert hooks["code-factory-scan"]["entry"] == "factory scan --staged --sarif"
    hook = hooks["code-factory-check"]
    assert hook["language"] == "system"
    assert hook["stages"] == ["pre-commit"]
    assert hook["pass_filenames"] is False and hook["require_serial"] is True
    assert not hook.get("always_run", False)
    executable, *args = shlex.split(hook["entry"])
    assert [executable, *args] == ["factory", "check", "--staged"]

    _janitor._run_git(tmp_path, "init")
    _janitor._run_git(
        tmp_path,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "fixture",
    )
    assert main([*args, "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verdict"] == "NO_CHANGES" and result["snapshot"]["paths"] == []


def test_janitor_pre_commit_hook_handles_fresh_and_initialized_homes(
    tmp_path, monkeypatch, capsys
):
    import shlex

    import yaml

    from factoryline.cli_bootstrap import main

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.delenv("FACTORY_JANITOR_SIGNING_KEY", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor._run_git(repo, "init")
    (repo / "sample.py").write_text("value = 1\n", encoding="utf-8")
    _janitor._run_git(repo, "add", "sample.py")

    manifest = Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml"
    hooks = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    entry = next(
        hook["entry"] for hook in hooks if hook["id"] == "code-factory-janitor"
    )
    executable, *args = shlex.split(entry)
    assert executable == "factory"
    hook = [*args, "--root", str(repo)]
    assert main(hook) == 0
    result = capsys.readouterr()
    assert result.out == ""
    assert "factory ops janitor keygen" in result.err
    assert not (repo / ".factory" / "janitor").exists()

    assert main([*hook, "--ci"]) == 2
    assert "skipped" not in capsys.readouterr().err

    assert main(["ops", "janitor", "keygen", "--json"]) == 0
    keys = json.loads(capsys.readouterr().out)
    private = home / ".factoryline" / "janitor" / "janitor.private.pem"
    assert Path(keys["private_key"]) == private
    assert main(hook) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["body"]["source"] == "staged"
    assert (
        receipt["signature"]["public_key"]
        == Path(keys["public_key"]).read_text().strip()
    )

    manual_guard = [arg for arg in hook if arg != "--pre-commit"]
    assert main(manual_guard) == 0
    manual_receipt = json.loads(capsys.readouterr().out)
    assert (
        manual_receipt["signature"]["public_key"] == receipt["signature"]["public_key"]
    )

    invalid = tmp_path / "invalid.pem"
    invalid.write_text("invalid key", encoding="ascii")
    monkeypatch.setenv("FACTORY_JANITOR_SIGNING_KEY", str(invalid))
    assert main(hook) == 2
    assert "skipped" not in capsys.readouterr().err
    assert main([*hook, "--signing-key", str(private)]) == 0
    capsys.readouterr()

    monkeypatch.setenv("FACTORY_JANITOR_SIGNING_KEY", str(private))
    assert main([*hook, "--signing-key", str(invalid)]) == 2
    assert "skipped" not in capsys.readouterr().err

    monkeypatch.delenv("FACTORY_JANITOR_SIGNING_KEY")
    private.unlink()
    assert main(hook) == 2
    assert "skipped" not in capsys.readouterr().err


def test_janitor_keygen_provisions_a_new_private_directory(
    tmp_path, monkeypatch, capsys
):
    import os

    from factoryline.cli_bootstrap import main

    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.delenv("FACTORY_JANITOR_SIGNING_KEY", raising=False)
    assert main(["ops", "janitor", "guard", "--root", str(tmp_path)]) == 2
    assert "factory ops janitor keygen" in capsys.readouterr().err
    out_dir = tmp_path / "keys"
    command = ["ops", "janitor", "keygen", "--out-dir", str(out_dir), "--json"]
    assert main(command) == 0
    keys = json.loads(capsys.readouterr().out)
    private = Path(keys["private_key"])
    original = private.read_bytes()
    assert Path(keys["public_key"]).is_file()
    if os.name != "nt":
        assert private.stat().st_mode & 0o077 == 0
        assert out_dir.stat().st_mode & 0o077 == 0
    assert main(command) == 2
    assert "already exists" in capsys.readouterr().err
    assert private.read_bytes() == original


def test_janitor_terminal_explains_ci_advisories_and_keeps_signed_json(
    tmp_path, janitor_signers, monkeypatch, capsys
):
    import sys

    from factoryline.cli_bootstrap import main
    from factoryline.cli_ops import _janitor_trust, _janitor_verify

    root = tmp_path / "repo"
    root.mkdir()
    _janitor_make_repo(root)
    specimen = "ghp_" + "37gZ" * 9
    (root / "pending.txt").write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(root, "add", "pending.txt")
    private, public = janitor_signers["workspace"]
    receipt = tmp_path / "guard.json"
    command = [
        "ops",
        "janitor",
        "guard",
        "--staged",
        "--ci",
        "--root",
        str(root),
        "--signing-key",
        str(private),
        "--receipt-out",
        str(receipt),
    ]
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert main(command) == 0
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 1
    assert "CI passed with advisory leads" in output
    assert "requires supported source evidence" in output
    assert "0 supported findings" in output and str(receipt) in output
    assert specimen not in output
    assert main([*command, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document == json.loads(receipt.read_text(encoding="utf-8"))
    body = _janitor_verify(document, _janitor_trust(public), "guard")
    assert body["findings"] == [] and len(body["leads"]) == 1

    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert main(command) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == json.loads(receipt.read_text(encoding="utf-8"))
    assert "CI passed with advisory leads" in captured.err
    assert "requires supported source evidence" in captured.err
    assert specimen not in captured.err


def test_janitor_precommit_uses_index_and_preserves_advisory_lead(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    target = repo / "pending.txt"
    target.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "pending.txt")
    target.write_text("unstaged replacement\n", encoding="utf-8")
    private, _ = janitor_signers["workspace"]
    assert (
        main(
            [
                "ops",
                "janitor",
                "guard",
                "--staged",
                "--ci",
                "--root",
                str(repo),
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    raw = capsys.readouterr().out
    body = json.loads(raw)["body"]
    assert body["source"] == "staged" and not body["blocked"]
    assert [lead["path"] for lead in body["leads"]] == ["pending.txt"]
    assert set(body["leads"][0]) == set(_janitor.Lead.__dataclass_fields__)
    assert specimen not in raw


def test_janitor_signs_pattern_context_separately_from_credentials(
    tmp_path, janitor_signers, capsys
):
    from factoryline import cli_ops, canonical_sha
    from factoryline.cli import main
    from factoryline.security_sensors.core import scan_tree

    _janitor_make_repo(tmp_path)
    path = tmp_path / "review.ps1"
    path.write_bytes(b"Invoke-RestMethod -SkipCertificateCheck $url # PRIVATE_SAMPLE")
    _janitor._run_git(tmp_path, "add", "review.ps1")
    expected = canonical_sha(scan_tree(tmp_path, files=[path])["observer"])
    path.write_bytes(b"Invoke-RestMethod $url")
    private, public = janitor_signers["workspace"]
    assert (
        main(
            [
                "ops",
                "janitor",
                "guard",
                "--ci",
                "--staged",
                "--root",
                str(tmp_path),
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    output = capsys.readouterr()
    assert "advisory patterns" in output.err
    envelope = json.loads(output.out)
    trust = cli_ops._janitor_trust(public)
    body = cli_ops._janitor_verify(envelope, trust, "guard")
    review = body["pattern_review"]
    assert review["state"] == "OK" and review["observations_sha256"] == expected
    assert review["lead_count"] == review["by_language"]["powershell"] == 1
    assert not body["blocked"] and not body["leads"] and not body["findings"]
    assert "PRIVATE_SAMPLE" not in output.out
    review["lead_count"] = 0
    with pytest.raises(ValueError):
        cli_ops._janitor_verify(envelope, trust, "guard")


def test_janitor_only_admits_supported_source_role_finding():
    from factoryline.cli_ops import _janitor_admitted

    lead = {"path": "service.py", "line": 13, "snippet_hash": "abcdef"}
    raw = {
        "code": "SECURITY_HARDCODED_SECRET",
        "path": lead["path"],
        "line": lead["line"],
    }
    decision = {
        "raw_finding": raw,
        "tier": "SUPPORTED_DEFECT",
        "source_identity": {"identity_sha256": "b" * 64},
    }
    location = ("service.py", 13)
    index = {
        location: [
            {**decision, "tier": "NEEDS_CONTEXT"},
            decision,
            {**decision, "source_role_review": {"state": "unknown"}},
        ]
    }
    result = _janitor_admitted(index, {location: lead})
    assert len(result) == 1 and result[0]["classification"] == "real_secret"


def test_janitor_signed_allowlist_suppresses_only_a_current_exact_advisory_lead(
    tmp_path, janitor_signers, capsys, monkeypatch
):
    from datetime import datetime, timedelta, timezone

    from factoryline import cli_ops
    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    fixture = repo / "fixture.py"
    fixture.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    private, workspace_public = janitor_signers["workspace"]
    reviewer, public = janitor_signers["human"]
    common = ["--root", str(repo), "--signing-key", str(private)]
    guard = ["ops", "janitor", "guard", "--staged", "--ci", *common]
    assert main(guard) == 0
    review = json.loads(capsys.readouterr().out)["body"]["lead_reviews"][0]
    assert review["disposition"] == "REVIEW_CREDENTIAL_OWNER"
    receipt = tmp_path / "allowlist.json"
    expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    assert (
        main(
            [
                "ops",
                "janitor",
                "bind-allowlist",
                "--root",
                str(repo),
                "--signing-key",
                str(reviewer),
                "--receipt-out",
                str(receipt),
                "--fingerprint",
                review["fingerprint"],
                "--who",
                "reviewer",
                "--why",
                "Synthetic fixture reviewed",
                "--expires",
                expiry,
            ]
        )
        == 0
    )
    approval = json.loads(capsys.readouterr().out)["body"]
    allowed_guard = [
        *guard,
        "--allowlist",
        str(receipt),
        "--allowlist-public-key",
        str(public),
    ]
    assert main([*allowed_guard[:-1], str(workspace_public)]) == 2
    rejected = capsys.readouterr()
    assert "binding differs" in rejected.err
    assert specimen not in rejected.err + rejected.out

    def observed(status, code=0):
        assert main(allowed_guard) == code
        raw = capsys.readouterr().out
        assert specimen not in raw
        output = json.loads(raw)["body"]
        assert output["lead_reviews"][0].get("allowlist_status") == status
        assert output["blocked"] == bool(code)
        return output["lead_reviews"][0]

    assert (
        observed("SUPPRESSED_ADVISORY")["allowlist_receipt_id"]
        == approval["receipt_id"]
    )
    fixture.write_text(f'value = "{specimen}"\n# changed context\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    changed = observed(None)
    assert changed["snippet_hash"] == review["snippet_hash"]
    assert changed["source_sha256"] != review["source_sha256"]
    assert changed["fingerprint"] != review["fingerprint"]
    fixture.write_text(f'\nvalue = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    assert observed(None)["fingerprint"] != review["fingerprint"]
    fixture.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    expired = {**approval, "expires": "2025-01-01T00:00:00+00:00"}
    cli_ops._janitor_store(repo, expired, cli_ops._janitor_key(reviewer), receipt)
    assert observed("EXPIRED")["fingerprint"] == review["fingerprint"]
    cli_ops._janitor_store(repo, approval, cli_ops._janitor_key(reviewer), receipt)
    from factoryline.primitive_observation_binding import _tier_sha256
    from factoryline.review_audits import security_scan

    stale_source = False

    def classified_snapshot(*args, **kw):
        report = security_scan(*args, **kw)
        tiers = report["finding_tier_report"]
        row = next(
            e for e in tiers["ledger"] if e["raw_finding"]["path"] == "fixture.py"
        )
        row["tier"] = "SUPPORTED_DEFECT"
        if stale_source:
            row["source_identity"]["source_sha256"] = "a" * 64
        tiers["ledger_sha256"] = _tier_sha256(tiers["ledger"])
        return report

    monkeypatch.setattr("factoryline.review_audits.security_scan", classified_snapshot)
    assert observed(None, code=1)["disposition"] == "SUPPORTED_FINDING"
    stale_source = True
    assert main(allowed_guard) == 2
    stale = json.loads(capsys.readouterr().out)["body"]
    assert stale["state"] == "INCOMPLETE" and not stale["findings"]
    assert "allowlist_status" not in stale["lead_reviews"][0]


def test_janitor_sweep_refuses_drift_and_keeps_tracked_and_build_assets(
    tmp_path, janitor_signers, monkeypatch
):
    from factoryline import cli_ops

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    scope = repo / "sandbox"
    scope.mkdir()
    tracked = scope / "tracked.tmp"
    tracked.write_text("preserve", encoding="utf-8")
    _janitor._run_git(repo, "add", "sandbox/tracked.tmp")
    discard = scope / "scratch.tmp"
    discard.write_text("candidate", encoding="utf-8")
    unreadable = scope / "blocked.tmp"
    unreadable.write_text("recoverable", encoding="utf-8")
    open_path = Path.open

    def open_reviewed(path, *args, **kwargs):
        if path == unreadable and args == ("rb",):
            raise PermissionError("Fixture read refused")
        return open_path(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_reviewed)
    probe = scope / "probe.tmp"
    marker = "gh" + "p_" + "1234567890abcdefABCDEF1234567890abcd"
    probe.write_text(f"unexpected credential {marker}", encoding="utf-8")
    build = scope / ".next"
    build.mkdir()
    (build / "index.js").write_text("preserve build", encoding="utf-8")
    private, _ = janitor_signers["workspace"]
    key = cli_ops._janitor_key(private)
    output = tmp_path / "plan.json"
    args = SimpleNamespace(scope=Path("sandbox"), execute=False, plan=output)
    initial = cli_ops._janitor_sweep(repo.resolve(), args, key)
    cli_ops._janitor_store(repo.resolve(), initial, key, output)
    assert discard.exists() and initial["plan"]["directories"] == []
    assert (
        initial["plan"]["protected"]["probe.tmp"] == "Credential lead requires review"
    )
    assert (
        initial["plan"]["protected"]["blocked.tmp"]
        == "Guard could not read the reviewed path"
    )
    assert marker not in json.dumps(initial)
    args.execute = True

    def change_during_confirmation(*_):
        discard.write_text("replacement", encoding="utf-8")

    monkeypatch.setattr(cli_ops, "_janitor_confirm", change_during_confirmation)
    with pytest.raises(ValueError, match="changed during"):
        cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert discard.exists()
    args.execute = False
    cli_ops._janitor_store(
        repo.resolve(), cli_ops._janitor_sweep(repo.resolve(), args, key), key, output
    )
    args.execute = True
    monkeypatch.setattr(cli_ops, "_janitor_confirm", lambda *_: None)
    moved = cli_ops._janitor_sweep(repo.resolve(), args, key)
    [entry] = moved["quarantined"]
    assert entry["path"] == "scratch.tmp"
    recovered = repo / entry["quarantine_path"]
    assert recovered.read_text(encoding="utf-8") == "replacement"
    assert (
        not discard.exists()
        and tracked.exists()
        and probe.exists()
        and (build / "index.js").exists()
    )
    args.purge = tmp_path / "quarantine.json"
    cli_ops._janitor_store(repo.resolve(), moved, key, args.purge)
    monkeypatch.setattr(
        cli_ops,
        "_janitor_confirm",
        lambda *_: (_ for _ in ()).throw(ValueError("declined")),
    )
    with pytest.raises(ValueError, match="declined"):
        cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert recovered.exists()
    monkeypatch.setattr(cli_ops, "_janitor_confirm", lambda *_: None)
    purged = cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert purged["purged"] == ["scratch.tmp"]
    assert not recovered.exists() and probe.exists()
    discard.write_text("replacement", encoding="utf-8")
    first = args.purge
    args.purge = None
    again = cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert again["quarantine_id"] != moved["quarantine_id"]
    args.purge = first
    assert cli_ops._janitor_sweep(repo.resolve(), args, key)["purged"] == []
    assert (repo / again["quarantined"][0]["quarantine_path"]).is_file()
    args.purge = None
    discard.write_text("replacement", encoding="utf-8")
    move = cli_ops._janitor_move_quarantine

    def move_changed(source, target):
        source.write_text("newer bytes", encoding="utf-8")
        move(source, target)

    monkeypatch.setattr(cli_ops, "_janitor_move_quarantine", move_changed)
    drifted = cli_ops._janitor_sweep(repo.resolve(), args, key)
    [entry] = drifted["recovery_required"]
    assert not drifted["quarantined"]
    assert (repo / entry["quarantine_path"]).read_text(
        encoding="utf-8"
    ) == "newer bytes"


def _janitor_fixture_ledger(home, cli_ops, signer):
    path = home / "mcp_full_keys.json"
    path.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "identity": "hold",
                        "source": "fixture",
                        "created": "2026-09-02",
                    },
                    {"identity": "due", "source": "fixture", "created": "2026-09-01"},
                    {"identity": "untracked", "source": "fixture"},
                ]
            }
        ),
        encoding="utf-8",
    )
    private, public = signer
    rows, digest = cli_ops._janitor_ledger(path)
    key = cli_ops._janitor_key(private)
    receipt = home / "ledger-receipt.json"
    cli_ops._janitor_store(
        home,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        key,
        receipt,
    )
    return SimpleNamespace(
        ledger=path,
        ledger_receipt=receipt,
        ledger_public_key=public,
        as_of="2026-11-30",
    )


def test_janitor_git_timeout_preserves_process_contract(tmp_path, monkeypatch):
    from subprocess import TimeoutExpired

    from factoryline import cli_ops, repo_coordination

    def timeout(argv, **options):
        raise TimeoutExpired(
            argv, options["timeout"], output=b"partial", stderr=b"error"
        )

    monkeypatch.setattr(repo_coordination.subprocess, "run", timeout)
    with pytest.raises(TimeoutExpired) as failure:
        cli_ops._janitor_git(tmp_path, "status")
    assert isinstance(failure.value, repo_coordination.WORKSPACE_GIT_ERRORS)
    assert failure.value.timeout == 30
    assert failure.value.stdout == b"partial" and failure.value.stderr == b"error"


def test_janitor_core_guard_isolates_git_environment(tmp_path, monkeypatch):
    from factoryline import cli_ops

    _janitor_make_repo(tmp_path)
    expected = _janitor.guard(tmp_path)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "unrelated"))
    assert cli_ops._janitor_core_guard(tmp_path) == expected


def test_janitor_hsf_command_preserves_argv_and_directory(tmp_path):
    import sys

    from factoryline import cli_ops

    code = "import json,os,sys;print(json.dumps([os.getcwd(),sys.argv[1:]]))"
    result = cli_ops._janitor_hsf_command(sys.executable, tmp_path, ["-c", code, "a b"])
    assert result == [str(tmp_path), ["a b"]]


@pytest.mark.parametrize(
    "reason", ["stage timed out", "launch failed", "cleanup unconfirmed"]
)
def test_janitor_rejects_unconfirmed_child_results(tmp_path, monkeypatch, reason):
    from factoryline import assembly_process, cli_ops

    def failed(*args, **kwargs):
        assert kwargs["timeout"] == 90
        return {"ok": False, "reason": reason, "stdout": b"[]", "exit_code": 0}

    monkeypatch.setattr(assembly_process, "run_cli_detailed", failed)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "unrelated"))
    with pytest.raises(ValueError, match="isolated Git snapshot"):
        cli_ops._janitor_core_guard(tmp_path)
    with pytest.raises(ValueError, match="HSF policy failed"):
        cli_ops._janitor_hsf_command("hsf", tmp_path, [])


def test_janitor_hsf_rotation_keeps_bounds_separate_from_unknown_age(
    tmp_path, monkeypatch
):
    from factoryline import cli_ops

    def respond(_tool, _directory, args):
        data = json.loads(args[-1])
        reason = (
            "Suspicious age_days" if data["known_age"] else "Creation date unavailable"
        )
        return {"status": "HUMAN_REVIEW", "reason": reason}

    monkeypatch.setattr(cli_ops, "_janitor_hsf_command", respond)
    result = cli_ops._janitor_policy_run(
        "hsf",
        tmp_path,
        {"artifact": "policy", "artifact_sha256": "0" * 64},
        tmp_path / "public",
        {None, -4000000, 4000000},
    )
    assert result == {
        None: "UNKNOWN_AGE",
        -4000000: "REVIEW_BOUNDS",
        4000000: "REVIEW_BOUNDS",
    }


def test_janitor_hsf_rotation_uses_signed_ledger(tmp_path, janitor_signers):
    import shutil

    from factoryline import cli_ops

    if not shutil.which("hsf"):
        pytest.skip("HSF runtime is required for the compiled policy integration")
    args = _janitor_fixture_ledger(tmp_path, cli_ops, janitor_signers["ledger"])
    receipt = cli_ops._janitor_rotation(tmp_path, args)
    assert (
        receipt["policy"]["model_calls"] == 0 and receipt["policy"]["golden_cases"] == 6
    )
    assert [row["recommendation"] for row in receipt["recommendations"]] == [
        "WARN",
        "ROTATE",
        "UNKNOWN_AGE",
    ]
    assert "fixture token" not in json.dumps(receipt)
    args.ledger.write_text('{"keys":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="differ"):
        cli_ops._janitor_rotation(tmp_path, args)


@pytest.mark.parametrize("legacy", [False, True])
def test_janitor_incident_pauses_and_resumes_with_independent_human_evidence(
    tmp_path, janitor_signers, monkeypatch, legacy
):
    from factoryline import cli_ops

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    (repo / "sandbox").mkdir()
    evidence = tmp_path / "provider-confirmation.txt"
    evidence.write_text(
        "Synthetic proof that the human revoked the credential.", encoding="utf-8"
    )
    workspace, _ = janitor_signers["workspace"]
    human_key, human = janitor_signers["human"]
    args = SimpleNamespace(
        run_id="fixture",
        human_public_key=human,
        resume=False,
        record_revocation=None,
        human_signing_key=human_key,
        sweep_scope=Path("sandbox"),
    )
    key = cli_ops._janitor_key(workspace)
    paused = cli_ops._janitor_ir(repo.resolve(), args, key)
    mission = repo / ".factory/janitor/ir/fixture"
    if legacy:
        paused["body"]["result"]["stages"] = paused["body"]["result"]["stages"][:4]
        paused = cli_ops._janitor_store(
            repo, paused["body"], key, mission / "1-guard.json"
        )
    assert paused["body"]["status"] == "PAUSED_HUMAN"
    args.resume = True
    assert cli_ops._janitor_ir(repo.resolve(), args, key) == paused
    args.resume = False
    args.record_revocation = evidence
    attestations = []
    monkeypatch.setattr(
        cli_ops, "_janitor_confirm", lambda digest, *_: attestations.append(digest)
    )
    human_receipt = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert (
        human_receipt["body"]["human_required"]
        and not human_receipt["body"]["reversible"]
    )
    assert attestations == [paused["receipt"]["payload_digest"][:16]]
    args.resume = True
    args.record_revocation = None
    monkeypatch.setattr(
        cli_ops,
        "_janitor_rotation",
        lambda *_: {
            "recommendations": [{"source": "fixture", "identity": "due"}],
            "ledger_sha256": "a" * 64,
            "ledger_receipt_id": "old-ledger",
        },
    )
    rotation = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert rotation["body"]["status"] == "AWAITING_VERIFICATION"
    if legacy:
        rotation["body"]["status"] = "COMPLETE"
        rotation = cli_ops._janitor_store(
            repo, rotation["body"], key, mission / "4-rotate.json"
        )
        with pytest.raises(ValueError, match="planning only"):
            cli_ops._janitor_ir(repo.resolve(), args, key)
    assert len(list(mission.glob("[1-4]-*.json"))) == 4
    args.resume = False
    ledger = _janitor_fixture_ledger(repo, cli_ops, janitor_signers["ledger"])
    ledger.ledger.write_text(
        json.dumps(
            [{"identity": "replacement", "source": "fixture", "created": "2026-11-30"}]
        ),
        encoding="utf-8",
    )
    rows, digest = cli_ops._janitor_ledger(ledger.ledger)
    ledger_key = cli_ops._janitor_key(janitor_signers["ledger"][0])
    cli_ops._janitor_store(
        repo,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        ledger_key,
        ledger.ledger_receipt,
    )
    args.updated_ledger = ledger.ledger
    args.updated_ledger_receipt = ledger.ledger_receipt
    args.ledger_public_key = ledger.ledger_public_key
    args.provider = "fixture"
    args.revoked_id = "due"
    args.replacement_id = "replacement"
    provider_evidence = tmp_path / "provider-replacement.txt"
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    args.record_replacement = provider_evidence
    replacement = cli_ops._janitor_ir(repo.resolve(), args, key)
    args.record_replacement = None
    args.verify = mission / "wrong-run.json"
    signer = cli_ops._janitor_key(human_key)
    cli_ops._janitor_store(
        repo, {**replacement["body"], "run_id": "another-run"}, signer, args.verify
    )
    with pytest.raises(ValueError, match="does not match"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    args.verify = mission / "human-replacement.json"
    updated_ledger_receipt = ledger.ledger_receipt.read_bytes()
    cli_ops._janitor_store(
        repo,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        ledger_key,
        ledger.ledger_receipt,
    )
    with pytest.raises(ValueError, match="does not match"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    ledger.ledger_receipt.write_bytes(updated_ledger_receipt)
    provider_evidence.write_text("changed provider evidence", encoding="utf-8")
    with pytest.raises(ValueError, match="Replacement provider evidence drifted"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    cli_ops._janitor_git(repo, "update-index", "--assume-unchanged", "clean.py")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    cli_ops._janitor_git(repo, "update-index", "--no-assume-unchanged", "clean.py")
    (repo / "clean.py").write_text("x = 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    cli_ops._janitor_git(repo, "add", "clean.py")
    cli_ops._janitor_git(
        repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "cleaned"
    )
    verified = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert verified["body"]["status"] == "VERIFIED"
    assert verified["body"]["result"]["source_head"] != paused["body"]["head"]
    assert verified == cli_ops._janitor_ir(repo.resolve(), args, key)
    args.verify = None
    args.resume = True
    provider_evidence.write_text("stale after verification", encoding="utf-8")
    with pytest.raises(ValueError, match="Replacement provider evidence drifted"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    assert verified == cli_ops._janitor_ir(repo.resolve(), args, key)
    args.resume = False
    args.record_lessons = tmp_path / "lessons.json"
    details = {
        "root_cause": "Missing source review",
        "prevention": "Review the source coverage",
        "forgeline_gate": "janitor-guard",
    }
    args.record_lessons.write_text(json.dumps(details), encoding="utf-8")
    complete = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert complete["body"]["status"] == "COMPLETE"
    assert complete["body"]["result"]["disposition"] == "FORGELINE_REVIEW_REQUIRED"
    assert complete["body"]["result"]["lessons"] == details
    assert complete == cli_ops._janitor_ir(repo.resolve(), args, key)
    assert len(list(mission.glob("[1-6]-*.json"))) == 6
    receipts = {path: path.read_bytes() for path in mission.glob("[1-6]-*.json")}
    args.record_lessons = None
    args.resume = True
    assert complete == cli_ops._janitor_ir(repo.resolve(), args, key)
    (repo / "clean.py").write_text("x = 3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    assert all(path.read_bytes() == raw for path, raw in receipts.items())
    (mission / "human-revocation.json").unlink()
    with pytest.raises(ValueError, match="no longer"):
        cli_ops._janitor_ir(repo.resolve(), args, key)


def test_janitor_ci_blocks_native_bound_secret_and_leaves_leads_unchanged(
    tmp_path, janitor_signers, capsys
):
    from hashlib import sha256

    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = (
        "ghp_" + sha256(b"synthetic Janitor scanner test material").hexdigest()[:36]
    )
    (repo / "config.py").write_text(f'SECRET_KEY = "{specimen}"\n', encoding="utf-8")
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import *\n"
        "from flask_login import LoginManager, login_user, login_required\n"
        "app = Flask(__name__)\n"
        "app.config.from_object('config')\n"
        "login_manager = LoginManager()\n"
        "login_manager.init_app(app)\n"
        "@app.route('/login', methods=['POST'])\n"
        "def login():\n"
        "    if user.check_password(password):\n"
        "        login_user(user)\n"
        "        return 'ok'\n"
        "    return 'denied'\n"
        "@app.route('/profile')\n"
        "@login_required\n"
        "def profile():\n"
        "    return current_user.id\n",
        encoding="utf-8",
    )
    _janitor._run_git(repo, "add", "config.py", "app.py", "requirements.txt")
    private, _ = janitor_signers["workspace"]
    exit_code = main(
        [
            "ops",
            "janitor",
            "guard",
            "--staged",
            "--ci",
            "--root",
            str(repo),
            "--signing-key",
            str(private),
        ]
    )
    raw = capsys.readouterr().out
    assert specimen not in raw
    data = json.loads(raw)["body"]
    finding = next(row for row in data["findings"] if row["path"] == "config.py")
    review = next(row for row in data["lead_reviews"] if row["path"] == "config.py")
    assert finding["finding_sha256"] in review["classifier_evidence_sha256"]
    from factoryline.cli_ops import _janitor_git

    assert (
        review["source_sha256"]
        == sha256(_janitor_git(repo, "show", ":config.py")).hexdigest()
    )
    assert exit_code == 1, data
    assert any(
        row["path"] == "config.py" and row["classification"] == "real_secret"
        for row in data["findings"]
    )
    assert all(
        set(row) == set(_janitor.Lead.__dataclass_fields__) for row in data["leads"]
    )


def test_required_janitor_release_evidence_binds_scope_and_signer(
    tmp_path, janitor_signers, monkeypatch
):
    from hashlib import sha256

    from factoryline import cli_ops
    from factoryline.release_contract import _external_evidence

    root = tmp_path / "repo"
    root.mkdir()
    root = root.resolve()
    _janitor_make_repo(root)
    specimen = "ghp_" + "37gZ" * 9
    (root / "advisory.txt").write_text(f'value = "{specimen}"\n', encoding="utf-8")
    cli_ops._janitor_git(root, "add", "advisory.txt")
    cli_ops._janitor_git(
        root,
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "Add inert advisory fixture",
    )
    private, public = janitor_signers["workspace"]
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(public))
    key = cli_ops._janitor_key(private)
    monkeypatch.setenv(
        "FACTORY_JANITOR_PUBLIC_KEY_SHA256",
        sha256(cli_ops._janitor_public(key.public_key())).hexdigest(),
    )
    body = cli_ops._janitor_guard(root)
    assert body["leads"] and not body["findings"]
    receipt = root / "guard.json"
    declared = {"janitor:guard"}
    candidate = {"source_commit": body["head"]}

    def check(value, expected_sha256=None):
        receipt.write_text(
            json.dumps(cli_ops._janitor_seal(value, key)), encoding="utf-8"
        )
        return _external_evidence(
            root,
            declared,
            {
                "janitor:guard": {
                    "receipt": receipt.name,
                    "sha256": expected_sha256
                    or sha256(receipt.read_bytes()).hexdigest(),
                }
            },
            candidate,
        )

    digests, issue = check(body)
    assert issue is None and digests.keys() == declared
    for wrong in ("NO_LEADS", "CLASSIFIED"):
        assert check({**body, "classification": wrong})[1]["marker"] == (
            "JANITOR_RELEASE_EVIDENCE_INCOMPLETE"
        )
    forged = {**body["leads"][0], "path": "outside.py"}
    assert check({**body, "leads": [forged]})[1]["marker"] == (
        "JANITOR_RELEASE_EVIDENCE_INCOMPLETE"
    )
    digests, issue = check(body)
    assert issue is None
    digest = digests["janitor:guard"]
    assert cli_ops.verify_janitor_release_guard(
        root, receipt, body["head"], digest
    ) == {
        "complete": True,
        "blocked": False,
        "receipt_sha256": digest,
    }
    replacement = {**body, "receipt_id": "replacement"}
    assert check(replacement)[1] is None
    assert check(replacement, digests["janitor:guard"])[1]["marker"] == (
        "JANITOR_RELEASE_RECEIPT_CHANGED"
    )
    assert _external_evidence(root, set(), {}, candidate) == ({}, None)
    assert _external_evidence(root, declared, {}, candidate)[1]["marker"] == (
        "RELEASE_CONTRACT_EVIDENCE_REQUIRED"
    )
    diff = cli_ops._janitor_guard(root, base="HEAD")
    assert diff["scope"] == "diff" and diff["base"] == body["head"]
    assert check(diff)[1]["marker"] == "JANITOR_RELEASE_EVIDENCE_INVALID"
    assert check({**body, "state": "INCOMPLETE"})[1]["marker"] == (
        "JANITOR_RELEASE_EVIDENCE_INCOMPLETE"
    )
    assert check({**body, "inputs": body["inputs"][1:]})[1]["marker"] == (
        "JANITOR_RELEASE_EVIDENCE_INCOMPLETE"
    )
    finding = {
        "classification": "real_secret",
        "code": "SECURITY_HARDCODED_SECRET",
        "path": body["leads"][0]["path"],
        "line": body["leads"][0]["line"],
        "lead_snippet_hash": body["leads"][0]["snippet_hash"],
        "classifier": "source-role-v3",
    }
    assert check({**body, "blocked": True, "findings": [finding]})[1]["marker"] == (
        "JANITOR_RELEASE_FINDING"
    )
    _, issue = check(
        {**body, "blocked": True, "findings": [finding], "state": "INCOMPLETE"}
    )
    assert issue["marker"] == "JANITOR_RELEASE_FINDING"
    assert issue["evidence_complete"] is False
    with monkeypatch.context() as context:
        context.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(janitor_signers["human"][1]))
        assert check(body)[1]["marker"] == "JANITOR_RELEASE_EVIDENCE_INVALID"
    (root / "clean.py").write_text("x = 2\n", encoding="utf-8")
    assert check(body)[1]["marker"] == "JANITOR_RELEASE_WORKTREE_CHANGED"
    for flag in ("assume-unchanged", "skip-worktree"):
        cli_ops._janitor_git(root, "update-index", f"--{flag}", "clean.py")
        assert not cli_ops._janitor_git(
            root, "status", "--porcelain", "-z", "--untracked-files=no"
        )
        assert check(body)[1]["marker"] == "JANITOR_RELEASE_WORKTREE_CHANGED"
        cli_ops._janitor_git(root, "update-index", f"--no-{flag}", "clean.py")
    cli_ops._janitor_git(root, "restore", "--", "clean.py")
    cli_ops._janitor_git(
        root,
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "user.name=fixture",
        "commit",
        "--allow-empty",
        "-m",
        "New HEAD",
    )
    assert check(body)[1]["marker"] == "JANITOR_RELEASE_EVIDENCE_INVALID"


def test_janitor_receipt_replacement_halts_ship_and_resume(
    tmp_path, janitor_signers, monkeypatch
):
    from hashlib import sha256
    from types import SimpleNamespace

    from factoryline import assembly, cli_ops, release_contract
    from factoryline import canonical_sha

    root = (tmp_path / "repo").resolve()
    root.mkdir()
    _janitor_make_repo(root)
    private, public = janitor_signers["workspace"]
    key = cli_ops._janitor_key(private)
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(public))
    monkeypatch.setenv(
        "FACTORY_JANITOR_PUBLIC_KEY_SHA256",
        sha256(cli_ops._janitor_public(key.public_key())).hexdigest(),
    )
    body = cli_ops._janitor_guard(root)
    receipt = root / "guard.json"
    receipt.write_text(json.dumps(cli_ops._janitor_seal(body, key)), encoding="utf-8")
    original_receipt = receipt.read_bytes()
    contract = root / "release.json"
    policy = {
        "schema": release_contract.SCHEMA,
        "feature": "fixture",
        "approved_by": "fixture",
        "oracle_contract": "oracle.json",
        "oracle_contract_sha256": "0" * 64,
        "candidate": {"source_commit": body["head"], "source_version": "1.0.0"},
        "required_stages": ["janitor:guard"],
        "evidence": {
            "janitor:guard": {
                "receipt": receipt.name,
                "sha256": sha256(original_receipt).hexdigest(),
            }
        },
    }
    policy["policy_digest"] = canonical_sha(policy)
    contract.write_text(json.dumps(policy), encoding="utf-8")
    monkeypatch.setattr(
        release_contract,
        "_oracle_binding",
        lambda _, value: (
            (value["oracle_contract_sha256"], value["policy_digest"]),
            None,
        ),
    )
    monkeypatch.setattr(
        cli_ops,
        "_janitor_capture",
        lambda *args: pytest.fail("release verification tried to recapture source"),
    )
    assert release_contract.verify_release_contract(root, "fixture", contract, set())[
        "ok"
    ]
    checkpoint = {
        "policy_path": assembly._release_contract_path_ref(root, contract),
        "policy_sha256": sha256(contract.read_bytes()).hexdigest(),
        "policy_digest": policy["policy_digest"],
    }
    replacement = {**body, "receipt_id": "second-valid-receipt"}
    receipt.write_text(
        json.dumps(cli_ops._janitor_seal(replacement, key)), encoding="utf-8"
    )
    with pytest.raises(
        ValueError, match="resume release contract is missing or invalid"
    ):
        assembly._resolve_checkpointed_release_contract(
            root, "fixture", None, checkpoint
        )
    stage = assembly._AssemblyStage(
        "forgeline",
        "forge",
        ["ship", "fixture"],
        "ship",
        "forgeline:ship",
        True,
        True,
        contract,
        policy["policy_digest"],
    )
    invoked = []
    monkeypatch.setattr(assembly, "run_cli_detailed", lambda *a, **k: invoked.append(a))
    report = {"stages": []}
    activity = SimpleNamespace(stage_finished=lambda *args: None)
    assert assembly._assembly_stage_halts(
        root, "fixture", False, stage, {}, None, "fixture-run", report, activity
    )
    assert not invoked
    assert report["stages"][0]["marker"] == "JANITOR_RELEASE_RECEIPT_CHANGED"
    receipt.write_bytes(original_receipt)
    resumed_path, resumed_policy, resumed_hash = (
        assembly._resolve_checkpointed_release_contract(
            root, "fixture", None, checkpoint
        )
    )
    assert (resumed_path, resumed_policy, resumed_hash) == (
        contract,
        policy,
        checkpoint["policy_sha256"],
    )


def test_janitor_ci_returns_incomplete_for_a_signed_partial_capture(
    tmp_path, janitor_signers, monkeypatch, capsys
):
    from factoryline import cli_ops
    from factoryline.cli_bootstrap import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    monkeypatch.setattr(cli_ops, "_JANITOR_FILE_BYTES", 5)
    private, public = janitor_signers["workspace"]
    result = main(
        [
            "ops",
            "janitor",
            "guard",
            "--ci",
            "--root",
            str(repo),
            "--signing-key",
            str(private),
        ]
    )
    body = cli_ops._janitor_verify(
        json.loads(capsys.readouterr().out), cli_ops._janitor_trust(public), "guard"
    )
    assert result == 2
    assert body["state"] == "INCOMPLETE" and not body["findings"]


def test_janitor_studio_checks_signature_workspace_and_safe_projection(
    tmp_path, janitor_signers, monkeypatch
):
    from factoryline import cli_ops
    from factoryline.studio import _janitor_html

    repo = tmp_path / "repo"
    repo.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    private, public = janitor_signers["workspace"]
    key = cli_ops._janitor_key(private)
    assert cli_ops.janitor_workspace_summary(repo)["state"] == "trust-required"
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(public))
    body = cli_ops._janitor_body(
        "guard",
        leads=[{"path": "private/path.py"}],
        findings=[],
        excluded_paths=[],
        next_action="Review one advisory lead.",
    )
    cli_ops._janitor_store(repo, body, key)
    location = repo / ".factory" / "janitor" / "receipts" / "foreign.json"
    cli_ops._janitor_store(foreign, body, key, location)
    result = cli_ops.janitor_workspace_summary(repo)
    assert result["rejected"] == 1
    assert result["records"][0]["counts"]["Leads"] == 1
    assert result["records"][0]["next_action"] == body["next_action"]
    assert "private/path" not in json.dumps(result)
    assert '"/api/janitor"' in _janitor_html("test-token")
    assert json.dumps("test-token") in _janitor_html("test-token")


def test_janitor_operational_error_is_receipted_without_creating_a_finding(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main
    from factoryline.cli_ops import _janitor_trust, _janitor_verify

    private, public = janitor_signers["workspace"]
    output = tmp_path / "incomplete.json"
    assert (
        main(
            [
                "ops",
                "janitor",
                "guard",
                "--root",
                str(tmp_path),
                "--ci",
                "--signing-key",
                str(private),
                "--receipt-out",
                str(output),
            ]
        )
        == 2
    )
    packet = json.loads(capsys.readouterr().out)
    assert packet == json.loads(output.read_text(encoding="utf-8"))
    body = _janitor_verify(packet, _janitor_trust(public), "guard")
    assert (
        body["state"] == "INCOMPLETE" and not body["blocked"] and body["findings"] == []
    )


def test_janitor_command_requires_an_independent_human_key(capsys):
    from factoryline.cli_ops import janitor_command

    with pytest.raises(SystemExit) as rejected:
        janitor_command(["ir-runbook", "--run-id", "incident-1"])
    assert rejected.value.code == 2
    assert "--human-public-key" in capsys.readouterr().err


def test_janitor_history_signs_deduplicated_advisory_leads(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main
    from factoryline.cli_ops import _janitor_git, _janitor_history

    repo = tmp_path / "history-repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    original = repo / "old.txt"
    original.write_text(specimen, encoding="utf-8")
    _janitor_git(repo, "add", "old.txt")
    _janitor_git(repo, "commit", "-m", "Add synthetic test data")
    oid = _janitor_git(repo, "rev-parse", "HEAD:old.txt").decode().strip()
    introduced = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    assert _janitor_history(repo)["lead_evidence"][0]["present_at_head"] is True
    _janitor_git(repo, "mv", "old.txt", "new.txt")
    _janitor_git(repo, "commit", "-m", "Rename synthetic test data")
    renamed = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    _janitor_git(repo, "rm", "new.txt")
    _janitor_git(repo, "commit", "-m", "Remove synthetic test data")
    removed = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    private, _ = janitor_signers["workspace"]
    scope = ["--root", str(repo), "--signing-key", str(private)]
    assert main(["ops", "janitor", "guard", "--ci", *scope]) == 0
    assert json.loads(capsys.readouterr().out)["body"]["leads"] == []
    (repo / "untracked.txt").write_text("sk_test_" + "9gZ7" * 5, encoding="utf-8")
    assert main(["ops", "janitor", "guard", "--history", "--ci", *scope]) == 0
    raw = capsys.readouterr().out
    envelope = json.loads(raw)
    body = envelope["body"]
    assert body["source"] == "history" and body["state"] == "OBSERVED"
    assert specimen not in raw and "untracked.txt" not in raw
    assert oid in envelope["receipt"]["signable_input"]
    assert sum(record["blob"] == oid for record in body["inputs"]) == 1
    assert len(body["leads"]) == 1
    assert body["leads"][0]["path"] in ("old.txt", "new.txt")
    evidence = body["lead_evidence"][0]
    assert evidence["blob"] == oid and evidence["present_at_head"] is False
    assert evidence["path"] == body["leads"][0]["path"]
    assert evidence["lead_snippet_hashes"] == [body["leads"][0]["snippet_hash"]]
    exact_path_events = {
        "old.txt": (introduced, renamed),
        "new.txt": (renamed, removed),
    }
    introduction, removal = exact_path_events[evidence["path"]]
    assert evidence["observed_introduction_commits"] == [introduction]
    assert evidence["observed_removal_commits"] == [removal]
    assert body["findings"] == [] and body["blocked"] is False
    [review] = body["lead_reviews"]
    assert review["blob"] == oid
    assert review["disposition"] == "REVIEW_UNCLASSIFIED"
    assert review["source_role_status"] == "UNSUPPORTED_SOURCE"


def test_janitor_history_binds_source_role_to_deleted_python_blobs(
    tmp_path, janitor_signers, capsys, monkeypatch
):
    from hashlib import sha256

    from factoryline import cli_ops
    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    raw = {
        "old.py": ('value = "' + "ghp_" + "37gZ" * 9 + '"\n').encode(),
        "other.py": ('value = "' + "ghp_" + "42kB" * 9 + '"\n').encode(),
    }
    for name, contents in raw.items():
        (repo / name).write_bytes(contents)
    git = cli_ops._janitor_git
    git(repo, "add", "--", *raw)
    git(repo, "commit", "-m", "Historical synthetic credential shapes")
    commit = git(repo, "rev-parse", "HEAD").decode().strip()
    blobs = {
        name: git(repo, "rev-parse", f"HEAD:{name}").decode().strip() for name in raw
    }
    git(repo, "rm", "--", *raw)
    git(repo, "commit", "-m", "Remove historical shapes")
    (repo / "old.py").write_text("value = None\n", encoding="utf-8")

    key, _ = janitor_signers["workspace"]
    args = [
        "ops",
        "janitor",
        "guard",
        "--history",
        "--ci",
        "--root",
        str(repo),
        "--signing-key",
        str(key),
    ]
    assert main(args) == 0
    output = capsys.readouterr().out
    envelope = json.loads(output)
    body = envelope["body"]
    assert body["findings"] == [] and not body["blocked"]
    assert body["classifier_policy"] == "source-role-v3"
    assert len(body["leads"]) == 2
    for review in body["lead_reviews"]:
        name = review["path"]
        assert review["blob"] == blobs[name]
        assert review["source_sha256"] == sha256(raw[name]).hexdigest()
        assert review["source_role_commit"] == commit
        assert review["source_role_status"] == "CAPTURED"
        assert review["disposition"] == "REVIEW_CREDENTIAL_OWNER"
        assert blobs[name] in envelope["receipt"]["signable_input"]
        assert raw[name].decode().split('"')[1] not in output

    monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_ROLE_BYTES", 1)
    limited = cli_ops._janitor_history(repo)
    assert limited["leads"] == body["leads"]
    assert {review["source_role_status"] for review in limited["lead_reviews"]} == {
        "SNAPSHOT_BUDGET"
    }
    assert not limited["blocked"] and limited["findings"] == []


def test_janitor_history_reports_budgets_and_shallow_clone(tmp_path, monkeypatch):
    from factoryline import cli_ops

    repo = tmp_path / "history-repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    (repo / "next.txt").write_text("next", encoding="utf-8")
    cli_ops._janitor_git(repo, "add", "next.txt")
    cli_ops._janitor_git(repo, "commit", "-m", "Second fixture commit")
    shallow = tmp_path / "history-shallow"
    cli_ops._janitor_git(tmp_path, "clone", "--depth=1", repo.as_uri(), str(shallow))
    result = cli_ops._janitor_history(shallow)
    assert result["state"] == "INCOMPLETE"
    assert "shallow_history" in result["limitations"]
    monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_COMMITS", 1)
    monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_OBJECTS", 1)
    result = cli_ops._janitor_history(repo)
    assert result["state"] == "INCOMPLETE"
    assert {"commit_budget", "object_budget"} <= set(result["limitations"])

    def drift(root, snapshot):
        assert snapshot
        cli_ops._janitor_git(root, "branch", "concurrent-local-ref")
        return {"leads": [], "state": "OBSERVED"}

    monkeypatch.setattr(cli_ops, "_janitor_history_scan", drift)
    with pytest.raises(ValueError, match="refs changed"):
        cli_ops._janitor_history(repo)


def test_janitor_lineage_records_removal_and_bounds_remote_claims(tmp_path):
    from factoryline.cli_ops import _janitor_git, _janitor_lineage

    _janitor_make_repo(tmp_path)
    initial = _janitor_git(tmp_path, "rev-parse", "HEAD").decode().strip()
    _janitor_git(tmp_path, "branch", "starts/with-slash")
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/seen", initial)
    _janitor_git(
        tmp_path, "symbolic-ref", "refs/remotes/demo/HEAD", "refs/remotes/demo/seen"
    )
    _janitor_git(tmp_path, "rm", "a.py")
    _janitor_git(tmp_path, "commit", "-m", "Remove fixture path")
    removal = _janitor_git(tmp_path, "rev-parse", "HEAD").decode().strip()
    result = _janitor_lineage(tmp_path, "a.py")
    assert result["introducing_commit"] == initial
    assert [row["commit"] for row in result["observed_path_removals"]] == [removal]
    assert "refs/heads/starts/with-slash" in result["local_refs"]
    assert result["remote_tracking_refs"] == ["refs/remotes/demo/seen"]
    assert result["historical_push"] == result["downstream_exposure"] == "UNKNOWN"


def test_janitor_history_tracks_credential_blob_edits_and_ref_ancestry(tmp_path):
    from factoryline.cli_ops import _janitor_blame, _janitor_git, _janitor_history

    _janitor_make_repo(tmp_path)
    clean = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    specimen = "ghp_" + "37gZ" * 9
    path = tmp_path / "clean.py"
    path.write_text("value = '" + specimen + "'\n", encoding="utf-8")
    _janitor_git(tmp_path, "add", "clean.py")
    _janitor_git(tmp_path, "commit", "-m", "Introduce synthetic blob")
    introduced = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/clean", clean)
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/observed", introduced)
    [blamed] = _janitor_blame(path)["traced"]
    assert blamed["introducing_commit"] == clean
    assert blamed["head_lead_evidence"]["observed_introduction_commits"] == [introduced]
    assert blamed["head_lead_evidence"]["present_at_head"] is True
    assert "refs/remotes/demo/clean" not in {
        row["ref"] for row in blamed["head_lead_evidence"]["ref_ancestry"]
    }
    path.write_text("value = 'rotated fixture'\n", encoding="utf-8")
    _janitor_git(tmp_path, "add", "clean.py")
    _janitor_git(tmp_path, "commit", "-m", "Remove synthetic blob by editing")
    removed = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    body = _janitor_history(tmp_path)
    [evidence] = body["lead_evidence"]
    assert evidence["observed_introduction_commits"] == [introduced]
    assert evidence["observed_removal_commits"] == [removed]
    assert evidence["present_at_head"] is False
    remote_ancestry = {
        row["ref"]: row["tip"]
        for row in evidence["ref_ancestry"]
        if row["kind"] == "remote_tracking"
    }
    assert remote_ancestry == {"refs/remotes/demo/observed": introduced}
    assert evidence["historical_push"] == evidence["downstream_exposure"] == "UNKNOWN"
    assert specimen not in json.dumps(body)
