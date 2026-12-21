#!/usr/bin/env python3
"""Pin GitHub Actions `uses:` references to full commit SHAs (supply-chain hardening, $0: git ls-remote only).

    python3 scripts/pin_actions.py [workflow.yml ...]   # rewrite  uses: owner/repo@v4  ->  owner/repo@<sha> # v4
    python3 scripts/pin_actions.py --check [files ...]  # no network; exit 1 if anything is not a 40-hex SHA
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

USES = re.compile(r"^(?P<pre>\s*-?\s*uses:\s*)(?P<action>[^\s@]+)@(?P<ref>[^\s#]+)(?P<post>.*)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
DEFAULT = sorted(
    list(Path(".github/workflows").glob("*.yml"))
    + list(Path(".github/workflows").glob("*.yaml"))
)


def repo_of(action: str) -> str:
    return "/".join(action.split("/")[:2])  # owner/repo[/subpath] -> owner/repo


def resolve(repo: str, ref: str) -> str:
    out = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{repo}.git",
         f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}", f"refs/heads/{ref}"],
        capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"git ls-remote failed for {repo}@{ref}: {out.stderr.strip()}")
    peeled = direct = head = None
    for line in out.stdout.splitlines():
        sha, _, name = line.partition("\t")
        if name.endswith("^{}"):
            peeled = sha          # annotated tag: this is the commit the tag points at
        elif name.startswith("refs/tags/"):
            direct = sha          # lightweight tag: already a commit
        elif name.startswith("refs/heads/"):
            head = sha
    sha = peeled or direct or head
    if not sha:
        raise SystemExit(f"could not resolve {repo}@{ref}")
    return sha


def is_local(action: str) -> bool:
    return action.startswith("./") or action.startswith("docker://")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", default=DEFAULT)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    cache: dict[tuple[str, str], str] = {}
    unpinned = 0
    for f in a.files:
        path, out = Path(f), []
        for line in path.read_text().splitlines():
            m = USES.match(line)
            if not m or is_local(m["action"]) or SHA.match(m["ref"]):
                out.append(line)
                continue
            unpinned += 1
            if a.check:
                print(f"{f}: not pinned: {m['action']}@{m['ref']}")
                out.append(line)
                continue
            key = (repo_of(m["action"]), m["ref"])
            cache.setdefault(key, resolve(*key))
            print(f"{m['action']}@{m['ref']}  ->  {cache[key]}")
            out.append(f"{m['pre']}{m['action']}@{cache[key]} # {m['ref']}")
        if not a.check:
            path.write_text("\n".join(out) + "\n")
    if a.check:
        return 1 if unpinned else 0
    print(f"pinned {unpinned} reference(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
