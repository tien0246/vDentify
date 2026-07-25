"""Tests for separating shared preprocessing artifacts from per-run state."""

from __future__ import annotations

from pathlib import Path

from patchpoc.cli import _to_mcp_path, build_parser


def test_artifacts_dir_defaults_to_output() -> None:
    args = build_parser().parse_args(
        ["--vuln", "a", "--patched", "b", "--output", "/tmp/run"]
    )
    assert args.artifacts_dir is None
    assert args.output == Path("/tmp/run")


def test_artifacts_dir_is_independent_of_output() -> None:
    args = build_parser().parse_args(
        [
            "--vuln", "a", "--patched", "b",
            "--output", "/tmp/trial-1",
            "--artifacts-dir", "/tmp/shared",
        ]
    )
    assert args.artifacts_dir == Path("/tmp/shared")
    assert args.output == Path("/tmp/trial-1")


def test_model_can_be_selected_on_the_command_line() -> None:
    args = build_parser().parse_args(
        ["--vuln", "a", "--patched", "b", "--model", "claude-opus-5"]
    )
    assert args.model == "claude-opus-5"


def test_model_defaults_to_the_configured_one() -> None:
    args = build_parser().parse_args(["--vuln", "a", "--patched", "b"])
    assert args.model is None


def test_execute_reads_every_argument_the_parser_defines() -> None:
    """The parser must supply every attribute ``execute`` touches on ``args``."""
    args = build_parser().parse_args(["--vuln", "a", "--patched", "b"])
    for name in (
        "before",
        "after",
        "output",
        "artifacts_dir",
        "count",
        "audit_all",
        "expand_depth",
        "skip_preprocessing",
        "preprocess_only",
        "docker_image",
        "start_servers",
        "output_json",
        "model",
        "verbose",
    ):
        assert hasattr(args, name), f"parser does not define --{name.replace('_', '-')}"


def test_artifact_paths_map_relative_to_the_mounted_artifacts_dir(tmp_path: Path) -> None:
    artifacts = tmp_path / "shared"
    (artifacts / "inputs" / "before").mkdir(parents=True)

    assert _to_mcp_path(artifacts / "diff.BinDiff", artifacts) == "/data/output/diff.BinDiff"
    assert (
        _to_mcp_path(artifacts / "inputs" / "before", artifacts)
        == "/data/output/inputs/before"
    )


def test_a_trial_path_outside_the_artifacts_dir_stays_absolute(tmp_path: Path) -> None:
    artifacts = tmp_path / "shared"
    artifacts.mkdir()
    trial = tmp_path / "trial-1"
    trial.mkdir()

    mapped = _to_mcp_path(trial / "analysis-metrics.json", artifacts)
    assert not mapped.startswith("/data/output")
    assert mapped == str((trial / "analysis-metrics.json").resolve())
