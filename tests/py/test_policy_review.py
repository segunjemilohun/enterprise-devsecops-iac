
import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import check_policy_review


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/iac-security-pipeline.yml",
        ".github/CODEOWNERS",
        ".checkov.yaml",
        "policies/cloud_security.rego",
        "security/gitleaks.toml",
        "scripts/check_policy_review.py",
        "tests/py/test_policy_review.py",
        "terraform_autofixer.py",
        "terraform_graph_fixer.py",
        "requirements-ci.txt",
    ],
)
def test_protected_paths_require_security_review(path):
    assert check_policy_review.requires_security_review(path)


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/architecture.md",
        "examples/main.tf",
        "terraform/main.tf",
        "requirements.txt",
        "LICENSE",
    ],
)
def test_unprotected_paths_do_not_require_security_review(path):
    assert not check_policy_review.requires_security_review(path)


def write_event(tmp_path, labels=None, base_sha="BASE123"):
    event = {
        "pull_request": {
            "base": {"sha": base_sha},
            "labels": [
                {"name": label}
                for label in (labels or [])
            ],
        }
    }

    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event), encoding="utf-8")
    return event_path


def configure_pull_request(monkeypatch, event_path):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))


def test_changed_files_uses_three_dot_git_diff(monkeypatch):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            stdout="policies/example.rego\nREADME.md\n"
        )

    monkeypatch.setattr(
        check_policy_review.subprocess,
        "run",
        fake_run,
    )

    result = check_policy_review.changed_files("BASE123", "HEAD")

    assert result == ["README.md", "policies/example.rego"]
    assert captured["command"] == [
        "git",
        "diff",
        "--name-only",
        "--no-renames",
        "--diff-filter=ACMRTD",
        "BASE123...HEAD",
    ]
    assert captured["kwargs"]["check"] is True
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True


def test_non_pull_request_event_skips_gate(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    def unexpected_call(*args, **kwargs):
        pytest.fail("Git diff must not run for a push event")

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        unexpected_call,
    )

    assert check_policy_review.main() == 0
    assert "SKIP" in capsys.readouterr().out


def test_missing_event_path_fails_closed(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    assert check_policy_review.main() == 2
    assert "GITHUB_EVENT_PATH is missing" in capsys.readouterr().out


def test_protected_changes_without_label_fail(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(tmp_path)
    configure_pull_request(monkeypatch, event_path)

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        lambda base: ["policies/cloud_security.rego"],
    )

    assert check_policy_review.main() == 1
    output = capsys.readouterr().out
    assert "policies/cloud_security.rego" in output
    assert check_policy_review.REQUIRED_LABEL in output

def test_deleted_protected_file_requires_security_review(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(tmp_path)
    configure_pull_request(monkeypatch, event_path)

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        lambda base: ["policies/removed.rego"],
    )

    assert check_policy_review.main() == 1
    assert "policies/removed.rego" in capsys.readouterr().out

def test_renamed_protected_file_requires_security_review(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(tmp_path)
    configure_pull_request(monkeypatch, event_path)

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        lambda base: [
            "policies/renamed.rego",
            "archive/renamed.rego",
        ],
    )

    assert check_policy_review.main() == 1
    assert "policies/renamed.rego" in capsys.readouterr().out

def test_protected_changes_with_label_pass(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(
        tmp_path,
        labels=[check_policy_review.REQUIRED_LABEL],
    )
    configure_pull_request(monkeypatch, event_path)

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        lambda base: ["policies/cloud_security.rego"],
    )

    assert check_policy_review.main() == 0
    assert "label is present" in capsys.readouterr().out


def test_unprotected_changes_pass_without_label(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(tmp_path)
    configure_pull_request(monkeypatch, event_path)

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        lambda base: ["README.md", "docs/architecture.md"],
    )

    assert check_policy_review.main() == 0
    assert "No protected security files changed" in capsys.readouterr().out


def test_missing_base_sha_fails_closed(monkeypatch, tmp_path, capsys):
    event_path = tmp_path / "event.json"
    event_path.write_text(
        json.dumps({
            "pull_request": {
                "base": {"sha": ""},
                "labels": [],
            }
        }),
        encoding="utf-8",
    )
    configure_pull_request(monkeypatch, event_path)

    assert check_policy_review.main() == 2
    assert "base SHA is missing" in capsys.readouterr().out


@pytest.mark.parametrize(
    "event_content",
    [
        "{invalid json",
        "{}",
        '{"pull_request": {}}',
        '{"pull_request": {"base": {}}}',
    ],
)
def test_malformed_event_data_fails_closed(
    monkeypatch, tmp_path, capsys, event_content
):
    event_path = tmp_path / "event.json"
    event_path.write_text(event_content, encoding="utf-8")
    configure_pull_request(monkeypatch, event_path)

    assert check_policy_review.main() == 2
    assert "ERROR" in capsys.readouterr().out


def test_git_diff_failure_fails_closed(
    monkeypatch, tmp_path, capsys
):
    event_path = write_event(tmp_path)
    configure_pull_request(monkeypatch, event_path)

    def fail_git(base):
        raise subprocess.CalledProcessError(
            128,
            ["git", "diff"],
            stderr="unknown revision",
        )

    monkeypatch.setattr(
        check_policy_review,
        "changed_files",
        fail_git,
    )

    assert check_policy_review.main() == 2
    assert "could not calculate the PR changes" in capsys.readouterr().out
