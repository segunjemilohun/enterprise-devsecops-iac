import os
import sys
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import terraform_graph_fixer as tfg  # noqa: E402


PROPERTY_SETTINGS = settings(
    max_examples=60,
    deadline=None,
    derandomize=True,
)


@st.composite
def disjoint_edit_cases(draw):
    """Generate byte data and edits with independently known output."""
    chunks = draw(
        st.lists(
            st.tuples(
                st.binary(min_size=1, max_size=12),
                st.binary(min_size=1, max_size=12),
                st.text(max_size=8),
            ),
            min_size=1,
            max_size=6,
        )
    )

    data = bytearray()
    expected = bytearray()
    edits = []
    path = Path("generated.tf")

    for untouched, original, replacement in chunks:
        start = len(data)
        data.extend(untouched)
        expected.extend(untouched)

        edit_start = len(data)
        data.extend(original)
        edit_end = len(data)

        expected.extend(replacement.encode("utf-8"))
        edits.append(
            tfg.Edit(path, edit_start, edit_end, replacement)
        )

    suffix = draw(st.binary(max_size=12))
    data.extend(suffix)
    expected.extend(suffix)

    return bytes(data), edits, bytes(expected)


@PROPERTY_SETTINGS
@given(case=disjoint_edit_cases())
def test_property_byte_edits_match_independent_oracle(case):
    data, edits, expected = case

    actual = tfg.apply_edits_to_bytes(data, edits)

    assert actual == expected


@PROPERTY_SETTINGS
@given(
    resource_type=st.from_regex(
        r"[A-Za-z_][A-Za-z0-9_-]{0,12}", fullmatch=True
    ),
    resource_name=st.from_regex(
        r"[A-Za-z_][A-Za-z0-9_-]{0,12}", fullmatch=True
    ),
    decoy=st.text(
        alphabet="abcXYZ0123 {}#/",
        min_size=1,
        max_size=30,
    ),
    newline=st.sampled_from(["\n", "\r\n"]),
)
def test_property_scanner_ignores_generated_decoy_resource_text(
    resource_type, resource_name, decoy, newline
):
    nl = newline

    source = (
        f"/* resource \"comment\" \"decoy\" {{{nl}}} */{nl}"
        f'resource "{resource_type}" "{resource_name}" {{{nl}'
        f'  description = "{decoy}"{nl}'
        f"  script = <<EOF{nl}"
        f'resource "heredoc" "decoy" {{{nl}'
        f"}}{nl}"
        f"EOF{nl}"
        f"  nested {{{nl}"
        f'    value = "}}"{nl}'
        f"  }}{nl}"
        f"}}{nl}"
    ).encode("utf-8")

    blocks = tfg.scan_blocks(source)

    assert len(blocks) == 1
    assert blocks[0].address == f"{resource_type}.{resource_name}"
    assert source[blocks[0].start:blocks[0].end].startswith(
        f'resource "{resource_type}" "{resource_name}"'.encode()
    )


@PROPERTY_SETTINGS
@given(
    name=st.from_regex(
        r"[a-z][a-z0-9_-]{0,12}", fullmatch=True
    ),
    newline=st.sampled_from(["\n", "\r\n"]),
)
def test_property_s3_fix_preserves_original_bytes_and_is_idempotent(
    name, newline
):
    with tempfile.TemporaryDirectory() as directory:
        tmp_path = Path(directory)
        _run_s3_property(tmp_path, name, newline)


def _run_s3_property(tmp_path, name, newline):
    nl = newline
    source = (
        f'resource "aws_s3_bucket" "{name}" {{{nl}'
        f'  bucket = "bucket-{name}"{nl}'
        f"}}{nl}"
    ).encode("utf-8")

    path = tmp_path / "main.tf"
    path.write_bytes(source)

    _, findings = tfg.plan_fixes(tmp_path)

    assert len(findings) == 1
    assert findings[0].cls == "AUTO"

    edits = [
        edit
        for finding in findings
        for edit in finding.edits
    ]

    results = tfg.apply_transaction(
        edits,
        tmp_path,
        checks=lambda _: [tfg.CheckResult("property-test", "PASS")],
    )

    assert all(result.status == "PASS" for result in results)

    updated = path.read_bytes()

    # The fixer must not rewrite or normalize the original source.
    assert updated.startswith(source)

    # The resulting Terraform must still have valid scanner boundaries.
    blocks = tfg.scan_blocks(updated)
    addresses = {block.address for block in blocks}

    assert f"aws_s3_bucket.{name}" in addresses
    assert f"{tfg.SSE_TYPE}.{name}" in addresses

    # Running the planner again must not propose another fix.
    _, second_findings = tfg.plan_fixes(tmp_path)
    assert second_findings == []


@PROPERTY_SETTINGS
@given(
    files=st.lists(
        st.tuples(
            st.binary(max_size=80),
            st.text(max_size=30),
            st.sampled_from([0o600, 0o640, 0o644]),
        ),
        min_size=1,
        max_size=4,
    )
)
def test_property_failed_transaction_restores_bytes_and_modes(
    files
):
    with tempfile.TemporaryDirectory() as directory:
        tmp_path = Path(directory)
        _run_rollback_property(tmp_path, files)


def _run_rollback_property(tmp_path, files):
    original = {}

    edits = []

    for index, (content, replacement, mode) in enumerate(files):
        path = tmp_path / f"generated-{index}.tf"
        path.write_bytes(content)
        os.chmod(path, mode)

        original[path] = (content, mode)

        edits.append(
            tfg.Edit(path, 0, len(content), replacement)
        )

    def fail_checks(_):
        return [
            tfg.CheckResult(
                "property-test",
                "FAIL",
                "intentional rollback test",
            )
        ]

    with pytest.raises(tfg.CheckFailed):
        tfg.apply_transaction(
            edits,
            tmp_path,
            checks=fail_checks,
        )

    for path, (expected_bytes, expected_mode) in original.items():
        assert path.read_bytes() == expected_bytes
        assert (path.stat().st_mode & 0o777) == expected_mode


@PROPERTY_SETTINGS
@given(
    files=st.lists(
        st.tuples(
            st.binary(max_size=80),
            st.sampled_from([0o600, 0o640, 0o644]),
        ),
        min_size=2,
        max_size=4,
    )
)
def test_property_write_failure_restores_all_bytes_and_modes(files):
    with tempfile.TemporaryDirectory() as directory:
        tmp_path = Path(directory)
        original = {}
        edits = []

        for index, (content, mode) in enumerate(files):
            path = tmp_path / f"generated-{index}.tf"
            path.write_bytes(content)
            os.chmod(path, mode)
            original[path] = (content, mode)
            edits.append(
                tfg.Edit(path, 0, len(content), content.hex() + "-replacement")
            )

        real_atomic_write = tfg._atomic_write
        calls = {"n": 0}

        def fail_second_write(path, data, mode=None):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated disk write failure")
            return real_atomic_write(path, data, mode)

        tfg._atomic_write = fail_second_write
        try:
            with pytest.raises(OSError, match="simulated disk write failure"):
                tfg.apply_transaction(edits, tmp_path, checks=lambda _: [])
        finally:
            tfg._atomic_write = real_atomic_write

        assert calls["n"] >= 3

        for path, (expected_bytes, expected_mode) in original.items():
            assert path.read_bytes() == expected_bytes
            assert (path.stat().st_mode & 0o777) == expected_mode
