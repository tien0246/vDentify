from pathlib import Path
from types import SimpleNamespace

from patchpoc.benchmark.cli import build_parser, execute
from patchpoc.benchmark.models import BuildRecord, RunRecord


def test_cli_has_one_dataset_without_model_or_split_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(["run", "--project", "curl"])
    assert args.command == "run"
    assert args.project == "curl"
    assert not hasattr(args, "model")
    assert not hasattr(args, "split")
    assert not hasattr(args, "jobs")


def test_cli_exposes_only_the_benchmark_stages() -> None:
    parser = build_parser()
    for command in ("sync", "build", "run", "evaluate", "report"):
        assert parser.parse_args([command]).command == command


def test_case_failures_do_not_abort_later_benchmark_stages(
    monkeypatch, tmp_path: Path
) -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["--workspace", str(tmp_path), "build"]
    )
    monkeypatch.setattr(
        "patchpoc.config.llm_config.load_llm_config",
        lambda: SimpleNamespace(benchmark_concurrency=4),
    )
    monkeypatch.setattr("patchpoc.benchmark.cli._selected_cases", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        "patchpoc.benchmark.cli.build_cases",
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


def test_run_case_failures_do_not_abort_evaluation(
    monkeypatch, tmp_path: Path
) -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["--workspace", str(tmp_path), "run"]
    )
    monkeypatch.setattr(
        "patchpoc.config.llm_config.load_llm_config",
        lambda: SimpleNamespace(
            benchmark_concurrency=4,
            benchmark_mcp_base_port=18891,
        ),
    )
    monkeypatch.setattr("patchpoc.benchmark.cli._selected_cases", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        "patchpoc.benchmark.cli.run_cases",
        lambda *_args, **_kwargs: (
            RunRecord(
                case_id="a" * 16,
                status="pipeline_error",
                exit_code=1,
                detail="failed",
            ),
        ),
    )

    assert execute(args) == 0
