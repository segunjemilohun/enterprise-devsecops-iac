
"""Regression tests for the Phase 3 Terraform remediation gate."""

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.verify_drift_plan import evaluate_plan


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_drift_plan.py"


def valid_plan():
    return {
        "resource_changes": [
            {
                "address": "aws_ssm_parameter.drift_demo",
                "type": "aws_ssm_parameter",
                "change": {
                    "actions": ["update"],
                    "before": {
                        "name": "/enterprise-devsecops/drift-demo",
                        "type": "String",
                        "value": "NONCOMPLIANT",
                        "tags": {
                            "Environment": "dev",
                            "Owner": "DevSecOps",
                            "CostCenter": "IT-SEC-001",
                            "Purpose": "Terraform Drift Detection Demo",
                        },
                    },
                    "after": {
                        "name": "/enterprise-devsecops/drift-demo",
                        "type": "String",
                        "value": "COMPLIANT",
                        "tags": {
                            "Environment": "dev",
                            "Owner": "DevSecOps",
                            "CostCenter": "IT-SEC-001",
                            "Purpose": "Terraform Drift Detection Demo",
                        },
                    },
                    "after_unknown": {},
                },
            }
        ]
    }


def test_approves_exact_compliant_ssm_update():
    approved, reason = evaluate_plan(valid_plan())

    assert approved is True
    assert "approved SSM remediation configuration" in reason


def test_allows_unchanged_additional_provider_attribute():
    plan = valid_plan()
    change = plan["resource_changes"][0]["change"]

    change["before"] = {
        **change["after"],
        "description": "Existing description",
    }
    change["after"]["description"] = "Existing description"

    approved, reason = evaluate_plan(plan)

    assert approved is True, reason

@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("name", "/unexpected/parameter"),
        ("type", "SecureString"),
        ("value", "NONCOMPLIANT"),
        ("tags", {"Environment": "production"}),
    ],
)

def test_blocks_unapproved_after_values(field, value):
    plan = valid_plan()
    plan["resource_changes"][0]["change"]["after"][field] = value

    approved, _ = evaluate_plan(plan)

    assert approved is False


def test_blocks_changed_additional_provider_attribute():
    plan = valid_plan()
    change = plan["resource_changes"][0]["change"]

    change["before"]["description"] = "Existing description"
    change["after"]["description"] = "Unauthorized change"

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "Additional provider attribute changes" in reason

def test_blocks_new_additional_provider_attribute():
    plan = valid_plan()
    change = plan["resource_changes"][0]["change"]

    change["after"]["description"] = "Unexpected new attribute"

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "Additional provider attribute" in reason

def test_blocks_removed_additional_provider_attribute():
    plan = valid_plan()
    change = plan["resource_changes"][0]["change"]

    change["before"]["description"] = "Existing description"

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "Additional provider attribute" in reason

def test_blocks_unknown_planned_value():
    plan = valid_plan()
    plan["resource_changes"][0]["change"]["after_unknown"] = {
        "value": True
    }

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "unknown" in reason


@pytest.mark.parametrize(
    "unknown_metadata",
    [
        {"tags": True},
        {"tags": {"Owner": True}},
        {"tags": {"nested": {"Owner": True}}},
        {"name": {"nested": True}},
        {"value": [False, True]},
        {"value": "unknown"},
        {"name": 1},
        {"tags": {"Owner": 1}},
        {"tags": ["unexpected"]},
    ],
)
def test_blocks_nested_unknown_planned_values(unknown_metadata):
    plan = valid_plan()
    plan["resource_changes"][0]["change"]["after_unknown"] = (
        unknown_metadata
    )

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "unknown" in reason


def test_blocks_missing_planned_field():
    plan = valid_plan()
    del plan["resource_changes"][0]["change"]["after"]["value"]

    approved, _ = evaluate_plan(plan)

    assert approved is False


@pytest.mark.parametrize(
    "actions",
    [
        ["create"],
        ["delete"],
        ["delete", "create"],
        ["read"],
        ["no-op", "update"],
    ],
)
def test_blocks_non_update_actions(actions):
    plan = valid_plan()
    plan["resource_changes"][0]["change"]["actions"] = actions

    approved, _ = evaluate_plan(plan)

    assert approved is False


def test_blocks_wrong_resource_address():
    plan = valid_plan()
    plan["resource_changes"][0]["address"] = (
        "aws_ssm_parameter.other"
    )

    approved, _ = evaluate_plan(plan)

    assert approved is False


def test_blocks_wrong_resource_type():
    plan = valid_plan()
    plan["resource_changes"][0]["type"] = "aws_instance"

    approved, _ = evaluate_plan(plan)

    assert approved is False


def test_blocks_additional_changed_resource():
    plan = valid_plan()
    extra = copy.deepcopy(plan["resource_changes"][0])
    extra["address"] = "aws_ssm_parameter.other"

    plan["resource_changes"].append(extra)

    approved, _ = evaluate_plan(plan)

    assert approved is False


def test_allows_unrelated_no_op_resource():
    plan = valid_plan()
    plan["resource_changes"].append(
        {
            "address": "aws_ssm_parameter.unchanged",
            "type": "aws_ssm_parameter",
            "change": {
                "actions": ["no-op"],
                "after": {},
            },
        }
    )

    approved, _ = evaluate_plan(plan)

    assert approved is True


@pytest.mark.parametrize(
    "plan",
    [
        None,
        [],
        {},
        {"resource_changes": None},
        {"resource_changes": [{}]},
        {"resource_changes": [{"change": {"actions": "update"}}]},
    ],
)
def test_blocks_malformed_plan(plan):
    approved, _ = evaluate_plan(plan)

    assert approved is False

def test_blocks_unknown_additional_provider_attribute():
    plan = valid_plan()
    change = plan["resource_changes"][0]["change"]

    change["before"]["version"] = 1
    change["after"]["version"] = 1
    change["after_unknown"] = {"version": True}

    approved, reason = evaluate_plan(plan)

    assert approved is False
    assert "unknown attribute values" in reason

def test_cli_approves_compliant_plan_without_printing_parameter_value(tmp_path):
    plan_path = tmp_path / "plan.json"
    output_path = tmp_path / "github-output.txt"

    plan_path.write_text(
        json.dumps(valid_plan()),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["GITHUB_OUTPUT"] = str(output_path)

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(plan_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "Remediation decision: APPROVED" in result.stdout
    assert "COMPLIANT" not in result.stdout
    assert output_path.read_text(encoding="utf-8").strip() == (
        "approved=true"
    )

def test_cli_policy_rejection_is_reported_without_checker_error(tmp_path):
    plan_path = tmp_path / "plan.json"
    output_path = tmp_path / "github-output.txt"

    plan = valid_plan()
    plan["resource_changes"][0]["change"]["after"]["value"] = (
        "UNEXPECTED"
    )

    plan_path.write_text(
        json.dumps(plan),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["GITHUB_OUTPUT"] = str(output_path)

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(plan_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "Remediation decision: BLOCKED" in result.stdout
    assert "UNEXPECTED" not in result.stdout
    assert output_path.read_text(encoding="utf-8").strip() == (
        "approved=false"
    )
def test_cli_rejects_invalid_json_with_execution_error(tmp_path):
    plan_path = tmp_path / "invalid-plan.json"
    output_path = tmp_path / "github-output.txt"

    plan_path.write_text("{ invalid json", encoding="utf-8")

    env = os.environ.copy()
    env["GITHUB_OUTPUT"] = str(output_path)

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(plan_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1
    assert "Remediation decision: BLOCKED" in result.stdout
    assert output_path.read_text(encoding="utf-8").strip() == (
        "approved=false"
    )
