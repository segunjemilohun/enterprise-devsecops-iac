
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import scripts.generate_security_pr as generator  # noqa: E402


def finding(path, line=1):
    return {
        "check_id": "python.sec002-python-weak-hash",
        "path": str(path),
        "start": {"line": line},
        "extra": {"metadata": {}},
    }


def write_report(path, results):
    path.write_text(json.dumps({"results": results, "errors": []}))
    return path


def test_analyse_accepts_nested_repository_file(tmp_path):
    source = tmp_path / "src" / "security.py"
    source.parent.mkdir()
    source.write_text("value = hashlib.md5(data)\n")

    report = write_report(
        tmp_path / "semgrep.json",
        [finding("src/security.py")],
    )

    changes, fixed, report_only = generator.analyse(
        report,
        lambda path: (tmp_path / path).read_text(),
        repo_root=tmp_path,
    )

    assert list(changes) == ["src/security.py"]
    assert "hashlib.sha256(data)" in changes["src/security.py"][1]
    assert len(fixed) == 1
    assert report_only == []


def test_analyse_rejects_parent_directory_traversal(tmp_path):
    outside = tmp_path.parent / "outside.py"
    outside.write_text("value = hashlib.md5(data)\n")

    report = write_report(
        tmp_path / "semgrep.json",
        [finding("../outside.py")],
    )

    with pytest.raises(SystemExit, match="outside repository"):
        generator.analyse(
            report, lambda path: Path(path).read_text(),
            repo_root=tmp_path,
        )


def test_analyse_rejects_absolute_path_outside_repository(tmp_path):
    outside = tmp_path.parent / "outside.py"
    outside.write_text("value = hashlib.md5(data)\n")

    report = write_report(
        tmp_path / "semgrep.json",
        [finding(str(outside))],
    )

    with pytest.raises(SystemExit, match="outside repository"):
        generator.analyse(
            report, lambda path: Path(path).read_text(),
            repo_root=tmp_path,
        )


def test_analyse_rejects_symlink_escaping_repository(tmp_path):
    outside = tmp_path.parent / "outside.py"
    outside.write_text("value = hashlib.md5(data)\n")

    link = tmp_path / "linked.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are unavailable")

    report = write_report(
        tmp_path / "semgrep.json",
        [finding("linked.py")],
    )

    with pytest.raises(SystemExit, match="outside repository"):
        generator.analyse(
            report, lambda path: Path(path).read_text(),
            repo_root=tmp_path,
        )
