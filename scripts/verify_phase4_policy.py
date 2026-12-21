#!/usr/bin/env python3
"""Verify positive and negative Phase 4 OPA policy results."""

import json
import subprocess
import sys

CASES = [
    {
        "name": "Genuine AWS secure plan",
        "file": "terraform-policy-test/aws-secure-plan/tfplan.json",
        "expected": "pass",
    },
    {
        "name": "Genuine AWS insecure plan",
        "file": "terraform-policy-test/aws-real-plan/tfplan.json",
        "expected": "fail",
        "required_findings": [
            "lacks matching SSE-KMS encryption",
            "lacks matching public-access-block protection",
            "exposes port 22 publicly",
        ],
    },
    {
        "name": "Phase 2 compliant fixture",
        "file": "terraform-policy-test/tfplan-phase2-compliant.json",
        "expected": "pass",
    },
    {
        "name": "Phase 2 insecure fixture",
        "file": "terraform-policy-test/tfplan-phase2-insecure.json",
        "expected": "fail",
        "required_findings": [
            "prohibited region",
            "EBS volume",
            "missing mandatory Project tag",
        ],
    },
    {
        "name": "Phase 17 secure plan — CloudTrail present",
        "file": "terraform-policy-test/aws-secure-plan/tfplan.json",
        "expected": "pass",
        "policy": "policies",
        "namespace": "phase17_security",
    },
    {
        "name": "Phase 17 real plan — CloudTrail missing",
        "file": "terraform-policy-test/aws-real-plan/tfplan.json",
        "expected": "fail",
        "policy": "policies",
        "namespace": "phase17_security",
        "required_findings": [
           "[CLOUDTRAIL_LOGGING_UNVERIFIED]",
        ],
    },
    {
        "name": "Phase 17 Lambda insecure — public principal denied",
        "file": "terraform-policy-test/phase17-lambda/lambda-insecure.json",
        "expected": "fail",
        "policy": "policies",
        "namespace": "phase17_security",
        "required_findings": [
            "[LAMBDA_PERMISSION_TOO_BROAD]",
        ],
    },
    {
        "name": "Phase 17 Lambda secure — scoped service permission allowed",
        "file": "terraform-policy-test/phase17-lambda/lambda-secure.json",
        "expected": "pass",
        "policy": "policies",
        "namespace": "phase17_security",
    },
    {
        "name": "Phase 17 EBS snapshot insecure — public sharing denied",
        "file": "terraform-policy-test/phase17-ebs-snapshot/snapshot-public.json",
        "expected": "fail",
        "policy": "policies",
        "namespace": "phase17_security",
        "required_findings": [
            "[EBS_SNAPSHOT_PUBLIC_SHARING]",
        ],
    },
    {
        "name": "Phase 17 EBS snapshot secure — restricted account allowed",
        "file": "terraform-policy-test/phase17-ebs-snapshot/snapshot-restricted.json",
        "expected": "pass",
        "policy": "policies",
        "namespace": "phase17_security",
    },
]


def verify(case):
    command = [
        "conftest",
        "test",
        case["file"],
        "--policy",
        case.get("policy", "policy/"),
    ]

    if case.get("namespace"):
        command.extend(["--namespace", case["namespace"]])

    command.extend(["--output", "json"])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )

    try:
        reports = json.loads(result.stdout)
        if not isinstance(reports, list) or not reports:
            raise ValueError("Missing Conftest result records")

        failures = []
        errors = []

        for report in reports:
            failures.extend(
                item.get("msg", "")
                for item in report.get("failures", [])
            )
            errors.extend(report.get("exceptions", []))
            errors.extend(report.get("errors", []))

        if errors:
            raise ValueError(f"Policy exceptions: {errors}")

        if case["expected"] == "pass":
            if result.returncode != 0 or failures:
                raise ValueError(
                    f"Expected pass; exit={result.returncode}, "
                    f"findings={failures}"
                )
        else:
            if result.returncode != 1 or not failures:
                raise ValueError(
                    f"Expected policy rejection; exit={result.returncode}, "
                    f"findings={failures}, stderr={result.stderr}"
                )

            for expected in case["required_findings"]:
                if not any(expected in msg for msg in failures):
                    raise ValueError(
                        f"Expected security finding not detected: {expected}"
                    )

        print(
            f"PASS: {case['name']} "
            f"({len(failures)} expected policy violations)"
        )
        return True

    except (ValueError, TypeError, KeyError) as exc:
        print(f"FAIL: {case['name']}: {exc}")
        if result.stderr:
            print(result.stderr)
        return False


if __name__ == "__main__":
    outcomes = [verify(case) for case in CASES]

    if not all(outcomes):
        sys.exit(1)

    print("\nSUCCESS: All Phase 4 policy regression tests passed.")
