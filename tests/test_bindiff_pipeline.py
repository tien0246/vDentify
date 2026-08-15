"""Tests for deterministic BinDiff artifact generation."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from preprocessor.pipeline.bindiff import run_bindiff


def test_bindiff_requires_output_artifact(monkeypatch, tmp_path):
    fake_bindiff = SimpleNamespace(
        from_binexport_files=lambda *args: SimpleNamespace(),
    )
    monkeypatch.setitem(sys.modules, "bindiff", SimpleNamespace(BinDiff=fake_bindiff))

    with pytest.raises(RuntimeError, match="did not produce"):
        run_bindiff(
            tmp_path / "before.BinExport",
            tmp_path / "after.BinExport",
            tmp_path / "diff.BinDiff",
        )


def test_bindiff_accepts_only_materialized_artifact(monkeypatch, tmp_path):
    output = tmp_path / "output" / "diff.BinDiff"

    def write_output(*args):
        Path(args[2]).write_bytes(b"SQLite format 3\0")
        return SimpleNamespace()

    fake_bindiff = SimpleNamespace(from_binexport_files=write_output)
    monkeypatch.setitem(sys.modules, "bindiff", SimpleNamespace(BinDiff=fake_bindiff))

    assert run_bindiff(
        tmp_path / "before.BinExport",
        tmp_path / "after.BinExport",
        output,
    ) == output
