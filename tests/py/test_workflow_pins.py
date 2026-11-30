"""Supply-chain guard: every third-party action in the new workflow is pinned to a full commit SHA."""
import re
from pathlib import Path

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-policy-fixer.yml"
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.M)


def test_every_action_is_pinned_to_a_full_commit_sha():
    refs = [r for r in USES.findall(WF.read_text()) if not r.startswith(("./", "docker://"))]
    assert refs, "no third-party uses: lines found; is the path right?"
    bad = [r for r in refs if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", r)]
    assert not bad, f"not pinned to a commit SHA: {bad}"
