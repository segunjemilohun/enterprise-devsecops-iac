
#!/usr/bin/env python3
"""Require a security-review label for protected changes in pull requests."""

import json
import os
import subprocess
import sys
from pathlib import Path


PROTECTED_PATHS = (
    ".github/workflows/",
    ".github/CODEOWNERS",
    ".checkov.yaml",
    "policies/",
    "security/",
    "scripts/",
    "tests/",
    "terraform_autofixer.py",
    "terraform_graph_fixer.py",
    "requirements-ci.txt",
)

REQUIRED_LABEL = "security-policy-review"


def changed_files(base, head="HEAD"):
    result = subprocess.run(
        [
            "git",
            "diff",
            "--name-only",
            "--no-renames",
            "--diff-filter=ACMRTD",
            f"{base}...{head}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return sorted(
        path.strip()
        for path in result.stdout.splitlines()
        if path.strip()
    )


def requires_security_review(path):
    return any(
        path == protected or path.startswith(protected)
        for protected in PROTECTED_PATHS
    )


def main():
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")

    if event_name != "pull_request":
        print("SKIP: Security-review label gate applies only to pull requests.")
        return 0

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path:
        print("ERROR: GITHUB_EVENT_PATH is missing.")
        return 2

    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        pull_request = event["pull_request"]
        base = pull_request["base"]["sha"]
        labels = {
            label["name"]
            for label in pull_request.get("labels", [])
        }
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: Cannot read valid pull-request event data: {exc}")
        return 2

    if not base:
        print("ERROR: Pull-request base SHA is missing.")
        return 2

    try:
        files = changed_files(base)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: Git could not calculate the PR changes: {exc}")
        return 2

    protected = [
        path for path in files
        if requires_security_review(path)
    ]

    if not protected:
        print("PASS: No protected security files changed.")
        return 0

    print("Protected security-sensitive changes detected:")
    for path in protected:
        print(f"  - {path}")

    if REQUIRED_LABEL not in labels:
        print(
            f"FAIL: Add the '{REQUIRED_LABEL}' label "
            "to this pull request."
        )
        return 1

    print(f"PASS: Required '{REQUIRED_LABEL}' label is present.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
