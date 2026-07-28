"""Tests for the isolated ida-domain extraction worker contract."""

import subprocess
from pathlib import Path
from unittest.mock import patch

from preprocessor.pipeline.trap_extractor import extract_trap_isolated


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
    assert command[1:4] == ["-X", "faulthandler", "-u"]
    assert command[4] == str(Path("preprocessor/pipeline/trap_extractor.py").resolve())
    assert "-m" not in command
    assert run.call_args.kwargs["cwd"] == output_dir
    assert output_dir.is_dir()
    assert result == output_dir
