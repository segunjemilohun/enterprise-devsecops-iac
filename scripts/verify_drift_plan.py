
#!/usr/bin/env python3
"""Fail-closed policy gate for the Phase 3 SSM drift remediation plan."""

import argparse
import json
import os
import sys
from pathlib import Path


EXPECTED_ADDRESS = "aws_ssm_parameter.drift_demo"
EXPECTED_TYPE = "aws_ssm_parameter"

EXPECTED_AFTER = {
    "name": "/enterprise-devsecops/drift-demo",
    "type": "String",
    "value": "COMPLIANT",
    "tags": {
        "Environment": "dev",
        "Owner": "DevSecOps",
        "CostCenter": "IT-SEC-001",
        "Purpose": "Terraform Drift Detection Demo",
    },
}


def evaluate_plan(plan):
    """Return (approved, reason) without exposing planned values."""

    if not isinstance(plan, dict):
        return False, "Plan root must be a JSON object"

    resource_changes = plan.get("resource_changes")

    if not isinstance(resource_changes, list):
        return False, "Plan resource_changes must be a list"

    changed = []

    for resource in resource_changes:
        if not isinstance(resource, dict):
            return False, "Malformed resource change entry"

        change = resource.get("change")

        if not isinstance(change, dict):
            return False, "Resource change is missing its change object"

        actions = change.get("actions")

        if not isinstance(actions, list):
            return False, "Resource change actions must be a list"

        if actions != ["no-op"]:
            changed.append(resource)

    if len(changed) != 1:
        return False, "Expected exactly one changed resource"

    resource = changed[0]

    if resource.get("address") != EXPECTED_ADDRESS:
        return False, "Changed resource is outside the remediation allowlist"

    if resource.get("type") != EXPECTED_TYPE:
        return False, "Changed resource type is not approved"

    change = resource["change"]

    if change.get("actions") != ["update"]:
        return False, "Only an in-place update is approved"

    after = change.get("after")

    if not isinstance(after, dict):
        return False, "Planned resource after-state is missing"

    before = change.get("before")

    if not isinstance(before, dict):
        return False, "Missing or malformed before-state metadata"

    if not set(EXPECTED_AFTER).issubset(after):
        return False, "Planned resource is missing required attributes"

    extra_attributes = (set(before) | set(after)) - set(EXPECTED_AFTER)

    for field in extra_attributes:
        if field not in before or field not in after:
            return False, "Additional provider attribute is missing from before or after state"

        if before[field] != after[field]:
            return False, "Additional provider attribute changes are not approved"

    unknown = change.get("after_unknown")

    if not isinstance(unknown, dict) or not valid_unknown_metadata(unknown):
        return False, "Missing or malformed after_unknown metadata"

    if contains_unknown(unknown):
        return False, "Planned resource contains unknown attribute values"

    for field in EXPECTED_AFTER:
        if contains_unknown(unknown.get(field, False)):
            return False, f"Planned {field} contains unknown values"

        if after[field] != EXPECTED_AFTER[field]:
            return False, f"Planned {field} does not match the approved configuration"

    return True, "Plan matches the approved SSM remediation configuration"

def valid_unknown_metadata(value):
    """Accept only Terraform's boolean, object, and array metadata shapes."""

    if isinstance(value, bool):
        return True

    if isinstance(value, dict):
        return all(valid_unknown_metadata(item) for item in value.values())

    if isinstance(value, list):
        return all(valid_unknown_metadata(item) for item in value)

    return False


def contains_unknown(value):
    """Return True if Terraform marks any nested value as unknown."""
    if value is True:
        return True

    if isinstance(value, dict):
        return any(contains_unknown(item) for item in value.values())

    if isinstance(value, list):
        return any(contains_unknown(item) for item in value)

    return False

def main():
    parser = argparse.ArgumentParser(
        description="Validate the Phase 3 Terraform remediation plan."
    )
    parser.add_argument(
        "plan",
        type=Path,
        help="Path to terraform show -json output",
    )
    args = parser.parse_args()

    try:
        with args.plan.open(encoding="utf-8") as handle:
            plan = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        approved = False
        reason = f"Unable to read valid plan JSON: {type(exc).__name__}"
        execution_error = True
    else:
        approved, reason = evaluate_plan(plan)
        execution_error = False

    output_path = os.environ.get("GITHUB_OUTPUT")

    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            output.write(f"approved={'true' if approved else 'false'}\n")

    print(f"Remediation decision: {'APPROVED' if approved else 'BLOCKED'}")
    print(f"Reason: {reason}")

    # A valid policy rejection is handled by the workflow's final
    # enforcement step. Only an input/JSON execution error fails here.
    return 1 if execution_error else 0

if __name__ == "__main__":
    sys.exit(main())
