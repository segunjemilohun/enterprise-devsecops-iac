"""Governance tests for security workflow and scanner exclusions."""

from pathlib import Path
import re

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
MANDATORY_WORKFLOW = WORKFLOWS / "iac-security-pipeline.yml"

EXPECTED_CHECKOV_EXCLUSIONS = {
    "CKV2_AWS_62",
    "CKV_AWS_144",
}

EXPECTED_CHECKOV_SKIP_PATHS = {
    "terraform-policy-test/aws-real-plan",
    "tests/phase5/critical-gate",
    "tests/fixtures",
    "terraform/fixture",
}

REQUIRED_CODEOWNERS_PATTERNS = {
    "/.github/workflows/",
    "/.github/CODEOWNERS",
    "/.checkov.yaml",
    "/policies/",
    "/tests/",
    "/scripts/",
    "/terraform_autofixer.py",
    "/terraform_graph_fixer.py",
}

REQUIRED_GOVERNANCE_TESTS = {
    "tests/py/test_workflow_pins.py",
    "tests/py/test_workflow_permissions.py",
    "tests/py/test_policy_bypass.py",
    "tests/py/test_policy_review.py",
}

def load_yaml(path):
    # BaseLoader preserves GitHub's "on" key as a string.
    return yaml.load(path.read_text(), Loader=yaml.BaseLoader) or {}


def test_mandatory_security_workflow_runs_on_unfiltered_pull_requests():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    triggers = workflow.get("on", {})
    pull_request = triggers.get("pull_request")

    assert "pull_request" in triggers, (
        "The mandatory IaC security workflow must run on pull requests"
    )

    if isinstance(pull_request, dict):
        forbidden_filters = {"paths", "paths-ignore", "branches-ignore"}
        configured = forbidden_filters.intersection(pull_request)
        assert not configured, (
            "The mandatory IaC security workflow must not use filters "
            f"that can silently bypass PR checks: {sorted(configured)}"
        )


def test_security_review_gate_is_present_and_runs_on_pull_requests():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    steps = workflow.get("jobs", {}).get("iac-security", {}).get("steps", [])

    gate = next(
        (
            step for step in steps
            if step.get("name")
            == "Require security review label for protected changes"
        ),
        None,
    )

    assert gate is not None, "Security-review label gate is missing"
    assert gate.get("run") == "python scripts/check_policy_review.py"
    assert gate.get("if") == "github.event_name == 'pull_request'"


def test_security_review_label_changes_trigger_workflow():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    pull_request = workflow.get("on", {}).get("pull_request")

    assert isinstance(pull_request, dict), (
        "Pull-request trigger must explicitly declare event types"
    )

    event_types = set(pull_request.get("types", []))

    assert {"labeled", "unlabeled"}.issubset(event_types), (
        "Adding or removing the security-review label must trigger "
        "the mandatory workflow"
    )


def test_required_ci_workflow_executes_governance_tests():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    jobs = workflow.get("jobs", {})
    assert "iac-security" in jobs, "Required IaC security job is missing"

    steps = jobs["iac-security"].get("steps", [])
    run_text = "\n".join(
        str(step.get("run", ""))
        for step in steps
        if isinstance(step, dict)
    )

    missing = sorted(
        test_path for test_path in REQUIRED_GOVERNANCE_TESTS
        if test_path not in run_text
    )

    assert not missing, (
        "Required CI job does not execute these governance tests:\n"
        + "\n".join(missing)
    )


def test_codeowners_protect_security_sensitive_paths():
    path = ROOT / ".github" / "CODEOWNERS"
    assert path.is_file(), "Missing .github/CODEOWNERS"

    lines = [
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

    configured = {
        line.split()[0]: line.split()[1:]
        for line in lines
        if len(line.split()) >= 2
    }

    missing = REQUIRED_CODEOWNERS_PATTERNS - configured.keys()
    assert not missing, (
        "CODEOWNERS is missing required protected paths: "
        + ", ".join(sorted(missing))
    )

    for pattern in REQUIRED_CODEOWNERS_PATTERNS:
        assert "@segunjemilohun" in configured[pattern], (
            f"{pattern} must be assigned to @segunjemilohun"
        )


def test_checkov_exclusions_match_documented_approved_allowlist():
    config = load_yaml(ROOT / ".checkov.yaml")
    exclusions = set(config.get("skip-check", []))

    assert exclusions == EXPECTED_CHECKOV_EXCLUSIONS, (
        "Checkov exclusions changed. Review and explicitly approve the "
        f"new list. Expected {sorted(EXPECTED_CHECKOV_EXCLUSIONS)}, "
        f"found {sorted(exclusions)}"
    )


def test_checkov_workflow_skip_paths_match_approved_allowlist():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    steps = workflow.get("jobs", {}).get("iac-security", {}).get("steps", [])

    checkov_step = next(
        (
            step for step in steps
            if step.get("name") == "Checkov Terraform Scan"
        ),
        None,
    )
    assert checkov_step is not None, "Checkov Terraform Scan step is missing"

    action_skip_path = checkov_step.get("with", {}).get("skip_path")
    assert action_skip_path == "terraform/fixture", (
        "The Checkov action exclusion changed without review"
    )

    repository_scan = next(
        (
            step for step in steps
            if step.get("name") == "Run Checkov Repository Scan"
        ),
        None,
    )
    assert repository_scan is not None, "Repository Checkov scan is missing"

    command = str(repository_scan.get("run", ""))
    actual_paths = set(
        re.findall(r"--skip-path\s+([^\s\\]+)", command)
    )

    assert actual_paths == EXPECTED_CHECKOV_SKIP_PATHS, (
        "Repository Checkov skip paths changed. "
        f"Expected {sorted(EXPECTED_CHECKOV_SKIP_PATHS)}, "
        f"found {sorted(actual_paths)}"
    )
def test_phase5_checkov_gate_skip_paths_match_approved_allowlist():
    script = ROOT / "scripts" / "phase5_checkov_gate.sh"
    assert script.is_file(), "Phase 5 Checkov gate script is missing"

    command = script.read_text()
    actual_paths = set(
        re.findall(r"--skip-path\s+([^\s\\]+)", command)
    )

    expected_paths = {"terraform/fixture"}

    assert actual_paths == expected_paths, (
        "Phase 5 Checkov gate exclusions changed. "
        f"Expected {sorted(expected_paths)}, "
        f"found {sorted(actual_paths)}"
    )


def test_semgrep_terraform_exclusions_match_approved_allowlist():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    steps = workflow.get("jobs", {}).get("iac-security", {}).get("steps", [])

    step = next(
        (
            item for item in steps
            if item.get("name") == "Run Semgrep Terraform Scan"
        ),
        None,
    )
    assert step is not None, "Terraform Semgrep scan step is missing"

    command = str(step.get("run", ""))
    actual_paths = set(
        re.findall(r"--exclude\s+([^\s\\]+)", command)
    )
    expected_paths = {"tests/fixtures", "terraform/fixture"}

    assert actual_paths == expected_paths, (
        "Terraform Semgrep exclusions changed. "
        f"Expected {sorted(expected_paths)}, "
        f"found {sorted(actual_paths)}"
    )


def test_semgrep_appsec_exclusions_match_approved_allowlist():
    workflow = load_yaml(MANDATORY_WORKFLOW)
    steps = workflow.get("jobs", {}).get("iac-security", {}).get("steps", [])

    step = next(
        (
            item for item in steps
            if item.get("name") == "Run Semgrep AppSec Scan (Phase 6)"
        ),
        None,
    )
    assert step is not None, "Phase 6 Semgrep scan step is missing"

    command = str(step.get("run", ""))
    actual_paths = set(
        re.findall(r"--exclude\s+([^\s\\]+)", command)
    )
    expected_paths = {"venv", "backups", "reports"}

    assert actual_paths == expected_paths, (
        "Phase 6 Semgrep exclusions changed. "
        f"Expected {sorted(expected_paths)}, "
        f"found {sorted(actual_paths)}"
    )
