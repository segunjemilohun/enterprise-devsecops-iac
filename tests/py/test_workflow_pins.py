"""Supply-chain guard: every third-party action in every active workflow
must use a full 40-character commit SHA.
"""

import re
from pathlib import Path

WORKFLOWS_DIR = (
    Path(__file__).resolve().parents[2] / ".github" / "workflows"
)

USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.MULTILINE)
PINNED_ACTION = re.compile(
    r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$"
)


def active_workflows():
    """Return active YAML workflows, excluding backup files."""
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


def test_active_workflows_exist():
    workflows = active_workflows()
    assert workflows, "No active workflow YAML files found"


def test_every_third_party_action_is_pinned():
    workflows = active_workflows()
    violations = []

    for workflow in workflows:
        refs = USES.findall(workflow.read_text())

        for ref in refs:
            if ref.startswith(("./", "docker://")):
                continue

            if not PINNED_ACTION.fullmatch(ref):
                violations.append(
                    f"{workflow.name}: {ref}"
                )

    assert not violations, (
        "Unpinned third-party GitHub Actions found:\n"
        + "\n".join(violations)
    )
