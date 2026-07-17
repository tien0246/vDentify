"""Build smoke test for the small blind-diff fixture."""

import shutil
import subprocess
from pathlib import Path

import pytest


def test_bounds_check_fixture_builds_two_native_binaries(tmp_path):
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("C compiler is unavailable")
    fixture = Path(__file__).parent / "fixtures" / "bounds_check"
    binaries = []
    for role in ("before", "after"):
        output = tmp_path / role
        subprocess.run(
            [compiler, "-O0", "-g", "-fno-inline", "-o", output, fixture / f"{role}.c"],
            check=True,
        )
        binaries.append(output)

    assert all(binary.is_file() and binary.stat().st_size > 0 for binary in binaries)
    assert binaries[0].read_bytes() != binaries[1].read_bytes()
