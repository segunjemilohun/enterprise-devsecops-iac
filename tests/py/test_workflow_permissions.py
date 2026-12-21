"""Least-privilege guard for active GitHub Actions workflows."""

from pathlib import Path

import yaml


WORKFLOWS_DIR = (
    Path(__file__).resolve().parents[2]
    / ".github"
    / "workflows"
)

# Jobs that require AWS OIDC authentication.
OIDC_JOBS = {
    "drift-demo.yml": ["drift-demo"],
    "drift-detection.yml": [
        "drift-detection",
    ],
}

# Job that uploads SARIF results to GitHub code scanning.
SARIF_JOBS = {
    "iac-security-pipeline.yml": ["iac-security"],
}


def active_workflows():
    files = (
        list(WORKFLOWS_DIR.glob("*.yml"))
        + list(WORKFLOWS_DIR.glob("*.yaml"))
    )
    return sorted(
        path for path in files
        if (
            not path.name.endswith(".phase1-backup")
            and path.name != "drift-remediation.yml"
        )
    )


def load_workflow(path):
    return yaml.safe_load(path.read_text()) or {}


def effective_permissions(workflow, job):
    """Return job permissions, falling back to workflow permissions."""
    return job.get(
        "permissions",
        workflow.get("permissions", {}),
    )


def test_every_active_workflow_has_explicit_permissions():
    workflows = active_workflows()

    assert workflows, "No active workflow YAML files found"

    for path in workflows:
        workflow = load_workflow(path)
        jobs = workflow.get("jobs", {})

        assert jobs, f"{path.name}: no jobs defined"

        workflow_permissions = workflow.get("permissions")

        for job_name, job in jobs.items():
            job_permissions = job.get("permissions")
            permissions = effective_permissions(workflow, job)

            assert permissions, (
                f"{path.name}/{job_name}: "
                "no explicit workflow or job permissions"
            )

            assert permissions != "write-all", (
                f"{path.name}/{job_name}: write-all is prohibited"
            )

            assert permissions != "read-all", (
                f"{path.name}/{job_name}: use explicit permission scopes"
            )

            if isinstance(permissions, dict):
                assert not any(
                    value == "write-all"
                    for value in permissions.values()
                ), (
                    f"{path.name}/{job_name}: "
                    "write-all permission value is prohibited"
                )


def test_aws_oidc_permissions_are_job_scoped():
    for filename, job_names in OIDC_JOBS.items():
        workflow = load_workflow(WORKFLOWS_DIR / filename)

        workflow_permissions = workflow.get("permissions", {})

        assert not (
            isinstance(workflow_permissions, dict)
            and workflow_permissions.get("id-token") == "write"
        ), (
            f"{filename}: id-token: write must not be granted "
            "at workflow level"
        )

        jobs = workflow.get("jobs", {})

        for job_name in job_names:
            assert job_name in jobs, (
                f"{filename}: missing expected job {job_name}"
            )

            permissions = jobs[job_name].get("permissions", {})

            assert permissions.get("contents") == "read", (
                f"{filename}/{job_name}: contents: read is required"
            )

            assert permissions.get("id-token") == "write", (
                f"{filename}/{job_name}: "
                "job-scoped id-token: write is required"
            )


def test_only_intended_jobs_receive_oidc_write_permission():
    intended = {
        (filename, job_name)
        for filename, job_names in OIDC_JOBS.items()
        for job_name in job_names
    }

    for path in active_workflows():
        workflow = load_workflow(path)

        for job_name, job in workflow.get("jobs", {}).items():
            permissions = job.get("permissions", {})

            if (
                isinstance(permissions, dict)
                and permissions.get("id-token") == "write"
            ):
                assert (path.name, job_name) in intended, (
                    f"{path.name}/{job_name}: unexpected "
                    "id-token: write permission"
                )


def test_sarif_upload_job_has_required_permissions():
    for filename, job_names in SARIF_JOBS.items():
        workflow = load_workflow(WORKFLOWS_DIR / filename)
        jobs = workflow.get("jobs", {})

        for job_name in job_names:
            assert job_name in jobs, (
                f"{filename}: missing expected job {job_name}"
            )

            permissions = effective_permissions(
                workflow,
                jobs[job_name],
            )

            assert permissions.get("contents") == "read", (
                f"{filename}/{job_name}: contents: read is required"
            )

            assert permissions.get("security-events") == "write", (
                f"{filename}/{job_name}: "
                "security-events: write is required"
            )


def test_write_permissions_are_allowlisted():
    allowed = {
        ("drift-demo.yml", "drift-demo", "id-token"),
        ("drift-detection.yml", "drift-detection", "id-token"),
        ("drift-remediation.yml", "drift-remediation", "id-token"),
        ("iac-security-pipeline.yml", "iac-security", "security-events"),
    }

    for path in active_workflows():
        workflow = load_workflow(path)

        workflow_permissions = workflow.get("permissions", {})
        if isinstance(workflow_permissions, dict):
            for scope, value in workflow_permissions.items():
                if value == "write":
                    assert (
                        path.name, "<workflow>", scope
                    ) in allowed, (
                        f"{path.name}: unauthorized workflow-level "
                        f"{scope}: write"
                    )

        for job_name, job in workflow.get("jobs", {}).items():
            permissions = job.get("permissions", {})

            if not isinstance(permissions, dict):
                continue

            for scope, value in permissions.items():
                if value == "write":
                    assert (
                        path.name, job_name, scope
                    ) in allowed, (
                        f"{path.name}/{job_name}: unauthorized "
                        f"{scope}: write"
                    )
def test_every_active_workflow_has_read_only_workflow_baseline():
    """Every active workflow must default to contents: read only."""

    for path in active_workflows():
        workflow = load_workflow(path)

        assert workflow.get("permissions") == {
            "contents": "read"
        }, (
            f"{path.name}: workflow-level permissions must be "
            "exactly {{'contents': 'read'}}"
        )
