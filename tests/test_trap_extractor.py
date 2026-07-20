"""Tests for the isolated ida-domain extraction worker contract."""

import subprocess
from pathlib import Path
from unittest.mock import patch

from preprocessor.pipeline.trap_extractor import (
    extract_trap_isolated,
    start_trap_extraction,
)


@patch("preprocessor.pipeline.trap_extractor.subprocess.run")
def test_worker_uses_script_path_and_non_application_working_directory(run, tmp_path):
    run.return_value = subprocess.CompletedProcess(args=[], returncode=0)
    output_dir = tmp_path / "trap"

    result = extract_trap_isolated(
        tmp_path / "binary",
        output_dir,
        tmp_path / "source-archive",
        tmp_path / "binary.BinExport",
        "comparison",
        "before",
        0,
        tmp_path / "signatures",
    )

    command = run.call_args.args[0]
    assert command[1] == str(Path("preprocessor/pipeline/trap_extractor.py").resolve())
    assert "-m" not in command
    assert run.call_args.kwargs["cwd"] == output_dir
    assert output_dir.is_dir()
    assert result == output_dir


@patch("preprocessor.pipeline.trap_extractor.subprocess.Popen")
def test_live_worker_receives_ready_marker(popen, tmp_path):
    output_dir = tmp_path / "trap"
    ready_marker = tmp_path / "signals" / "before.ready"

    start_trap_extraction(
        tmp_path / "binary",
        output_dir,
        tmp_path / "source-archive",
        tmp_path / "binary.BinExport",
        "comparison",
        "before",
        0,
        tmp_path / "signatures",
        ready_marker,
    )

    command = popen.call_args.args[0]
    assert command[command.index("--ready-marker") + 1] == str(ready_marker.resolve())
    assert popen.call_args.kwargs == {"cwd": output_dir.resolve(), "text": True}
