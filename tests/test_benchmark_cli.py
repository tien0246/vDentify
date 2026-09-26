from pathlib import Path
from types import SimpleNamespace

import pytest

from vdentify.benchmark.cli import build_parser, execute
from vdentify.benchmark.models import BuildRecord, RunRecord


def test_cli_has_one_dataset_without_model_or_split_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(["run", "--project", "curl"])
    assert args.command == "run"
    assert args.project == "curl"
    assert not hasattr(args, "model")
    assert not hasattr(args, "split")
    assert not hasattr(args, "jobs")


def test_cli_build_and_run_default_to_both_platforms() -> None:
    parser = build_parser()

    assert parser.parse_args(["build"]).platform == "both"
    assert parser.parse_args(["run"]).platform == "both"
    assert parser.parse_args(["run", "--platform", "linux"]).platform == "linux"


def test_cli_run_modes_are_explicit_and_mutually_exclusive() -> None:
    parser = build_parser()

    args = parser.parse_args(["run", "--skip-preprocessing"])
    assert args.skip_preprocessing is True
    assert args.rerun_analysis is False
    assert args.force is False

    args = parser.parse_args(["run", "--rerun-analysis"])
    assert args.rerun_analysis is True
    assert args.skip_preprocessing is False

    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--force", "--skip-preprocessing"])
    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--force", "--rerun-analysis"])


def test_cli_exposes_only_the_benchmark_stages() -> None:
    parser = build_parser()
    for command in ("sync", "build", "run", "evaluate", "report"):
        assert parser.parse_args([command]).command == command


def test_case_failures_do_not_abort_later_benchmark_stages(
    monkeypatch,
    tmp_path: Path,
) -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["--workspace", str(tmp_path), "build"],
    )
    monkeypatch.setattr(
        "vdentify.config.llm_config.load_llm_config",
        lambda: SimpleNamespace(benchmark_concurrency=4),
    )
    monkeypatch.setattr("vdentify.benchmark.cli._selected_cases", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        "vdentify.benchmark.cli.build_cases",
        lambda *_args, **_kwargs: (
            BuildRecord(
                case_id="a" * 16,
                ok=False,
                failure_stage="BuildError",
                detail="failed",
            ),
        ),
    )

    assert execute(args) == 0


def test_a_failed_case_is_reported_and_reflected_in_the_status_code(
    monkeypatch,
    tmp_path: Path,
) -> None:
    """The run still processes every case; it just stops calling that success.

    Returning 0 with failed cases read as success to anything driving this from a
    script, and a run whose cases had all failed was taken for a completed one.
    """
    parser = build_parser()
    args = parser.parse_args(
        ["--workspace", str(tmp_path), "run"],
    )
    monkeypatch.setattr(
        "vdentify.config.llm_config.load_llm_config",
        lambda: SimpleNamespace(
            benchmark_concurrency=4,
            benchmark_mcp_base_port=18891,
            benchmark_case_memory_mb=0,
        ),
    )
    monkeypatch.setattr("vdentify.benchmark.cli._selected_cases", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        "vdentify.benchmark.cli.run_cases",
        lambda *_args, **_kwargs: (
            RunRecord(
                case_id="a" * 16,
                status="pipeline_error",
                exit_code=1,
                detail="failed",
            ),
        ),
    )

    assert execute(args) == 1
