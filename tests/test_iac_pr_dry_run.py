"""D24 regression: --dry-run must reach the IaC leg of --mode iac/all (no git writes, no PR)."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("iac_pr", ROOT / "scripts" / "iac_pr.py")
iac_pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iac_pr)

WRITES = ("checkout", "add", "commit", "push")


def make_args(**kw):
    base = dict(tf_dir="terraform/fixture", admin_cidr="10.0.0.0/8", tf_bin="terraform",
                validate_mode="offline", kms_key_arn=None, iac_findings=["f.json"],
                dry_run=False, local_only=True)
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture
def calls(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # remediate() writes reports/ relative to cwd
    log = {"sh": [], "run": []}

    def fake_sh(*cmd):
        log["sh"].append(cmd)
        return ""  # clean worktree, nothing staged

    def fake_run(cmd, *a, **k):
        log["run"].append(list(cmd))
        out = cmd[cmd.index("--summary") + 1]
        Path(out).write_text(json.dumps({"files_changed": log.get("files", ["main.tf"]),
                                         "results": [], "validated": True, "validate_mode": "offline"}))
        return SimpleNamespace(returncode=log.get("rc", 0))

    monkeypatch.setattr(iac_pr, "sh", fake_sh)
    monkeypatch.setattr(iac_pr.subprocess, "run", fake_run)
    return log


def git_writes(log):
    return [c for c in log["sh"] if c[0] == "gh" or (c[0] == "git" and any(w in c for w in WRITES))]


def test_dry_run_passes_flag_and_performs_no_git_write_and_no_pr(calls, capsys):
    iac_pr.run_iac(make_args(dry_run=True, local_only=False), "main")
    assert "--dry-run" in calls["run"][0]
    assert git_writes(calls) == []          # no branch, add, commit, push, gh pr create
    assert "[dry-run] would change: main.tf" in capsys.readouterr().out


def test_dry_run_never_pushes_even_when_not_local_only(calls):
    iac_pr.run_iac(make_args(dry_run=True, local_only=False), "main")
    assert not any("push" in c or c[0] == "gh" for c in calls["sh"])


def test_real_run_is_unchanged(calls):
    iac_pr.run_iac(make_args(dry_run=False, local_only=True), "main")
    assert "--dry-run" not in calls["run"][0]
    assert any("commit" in c for c in calls["sh"]) and any("checkout" in c and "-b" in c for c in calls["sh"])


def test_dry_run_with_no_changes_creates_nothing(calls, capsys):
    calls["files"] = []
    iac_pr.run_iac(make_args(dry_run=True), "main")
    assert git_writes(calls) == []
    assert "No auto-fixable IaC changes" in capsys.readouterr().out


def test_autofixer_failure_still_aborts_in_dry_run(calls):
    calls["rc"] = 1
    with pytest.raises(SystemExit):
        iac_pr.run_iac(make_args(dry_run=True), "main")
    assert git_writes(calls) == []
