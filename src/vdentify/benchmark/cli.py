"""Command line interface for the official AIxCC native C/C++ benchmark."""

from __future__ import annotations

import argparse
import json
import logging
import shlex
import sys
from pathlib import Path
from typing import Literal

from vdentify.benchmark.build import build_cases
from vdentify.benchmark.dataset import DatasetError, load_cases, sync_dataset
from vdentify.benchmark.models import BenchmarkCase
from vdentify.benchmark.runner import run_cases
from vdentify.benchmark.scoring import ScoringError, evaluate, write_report
from vdentify.benchmark.workspace import BenchmarkWorkspace

logger = logging.getLogger(__name__)


class BenchmarkError(RuntimeError):
    """Raised for invalid benchmark commands or state."""


def _selected_cases(
    workspace: BenchmarkWorkspace,
    *,
    project: str = "",
    challenge: str = "",
    platform: Literal["linux", "windows", "both"] = "linux",
) -> tuple[BenchmarkCase, ...]:
    cases = load_cases(workspace, platform=platform)
    if project:
        cases = tuple(case for case in cases if case.project == project)
    if challenge:
        cases = tuple(
            case
            for case in cases
            if challenge in {
                case.case_id,
                case.source_case_id,
                case.challenge_id,
                case.challenge_name,
                case.vulnerability_id,
            }
        )
    if not cases:
        msg = "no benchmark cases match the requested filters"
        raise BenchmarkError(msg)
    return cases


def _add_filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--project", default="", help="Run one AIxCC project")
    parser.add_argument(
        "--challenge",
        default="",
        help="Run one case, challenge, vulnerability, or exact challenge name",
    )
    parser.add_argument(
        "--platform",
        choices=("linux", "windows", "both"),
        default="both",
        help="Build/run Linux cases, Windows cases, or both (default: both)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vdentify-benchmark",
        description="Benchmark vDentify on official AIxCC native C/C++ challenges",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path("./benchmark-workspace"),
        help="Dataset, build, run, and report directory",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sync = subparsers.add_parser("sync", help="Fetch and pin official AIxCC metadata")
    sync.add_argument("--force", action="store_true")

    build = subparsers.add_parser("build", help="Build and strip AIxCC binary pairs")
    _add_filters(build)
    build.add_argument("--force", action="store_true")

    run = subparsers.add_parser(
        "run", help="Run vDentify using the model configured in .env",
    )
    _add_filters(run)
    run_modes = run.add_mutually_exclusive_group()
    run_modes.add_argument(
        "--force",
        action="store_true",
        help="Delete prior run artifacts and rerun preprocessing and analysis",
    )
    run_modes.add_argument(
        "--skip-preprocessing",
        action="store_true",
        help="Rerun analysis while requiring existing preprocessing artifacts",
    )
    run_modes.add_argument(
        "--rerun-analysis",
        action="store_true",
        help=(
            "Rerun analysis for every case; reuse complete preprocessing "
            "artifacts and rebuild incomplete ones"
        ),
    )
    run_modes.add_argument(
        "--preprocess-only",
        action="store_true",
        help=(
            "Build preprocessing artifacts for every case and stop before "
            "analysis, so the LLM phase can be run separately afterwards"
        ),
    )
    run.add_argument(
        "--vdentify-command",
        default="vdentify",
        help="vDentify executable used by the black-box runner",
    )

    subparsers.add_parser("evaluate", help="Score all available case outputs")
    subparsers.add_parser("report", help="Render aggregate JSON and Markdown reports")
    return parser


def execute(args: argparse.Namespace) -> int:
    workspace = BenchmarkWorkspace(args.workspace.resolve())
    workspace.ensure()
    if args.command == "sync":
        summary = sync_dataset(workspace, force=args.force)
        print(summary.model_dump_json(indent=2))
        return 0
    if args.command == "build":
        from vdentify.config.llm_config import load_llm_config

        concurrency = load_llm_config().benchmark_concurrency
        cases = _selected_cases(
            workspace,
            project=args.project,
            challenge=args.challenge,
            platform=args.platform,
        )
        build_records = build_cases(
            workspace, cases, jobs=concurrency, force=args.force,
        )
        build_failures = [record for record in build_records if not record.ok]
        print(
            f"Built {len(build_records) - len(build_failures)}/{len(build_records)} cases",
        )
        for failure in build_failures:
            print(f"  {failure.case_id}: {failure.failure_stage}: {failure.detail}")
        return 0
    if args.command == "run":
        from vdentify.config.llm_config import load_llm_config

        config = load_llm_config()
        cases = _selected_cases(
            workspace,
            project=args.project,
            challenge=args.challenge,
            platform=args.platform,
        )
        run_records = run_cases(
            workspace,
            cases,
            jobs=config.benchmark_concurrency,
            mcp_base_port=config.benchmark_mcp_base_port,
            vdentify_command=tuple(shlex.split(args.vdentify_command)),
            force=args.force,
            skip_preprocessing=args.skip_preprocessing,
            rerun_analysis=args.rerun_analysis,
            preprocess_only=args.preprocess_only,
            case_memory_mb=config.benchmark_case_memory_mb,
        )
        expected = "preprocessed" if args.preprocess_only else "complete"
        run_failures = [
            record for record in run_records if record.status != expected
        ]
        verb = "Preprocessed" if args.preprocess_only else "Completed"
        print(
            f"{verb} {len(run_records) - len(run_failures)}/{len(run_records)} cases",
        )
        for run_failure in run_failures:
            print(
                f"  {run_failure.case_id}: "
                f"{run_failure.status}: {run_failure.detail}",
            )
        # A run where every case failed exited 0 and read as success to anything
        # driving this from a script. The failures are printed either way; the
        # status code now says whether the run produced what was asked for.
        return 1 if run_failures else 0
    if args.command == "evaluate":
        scores = evaluate(workspace)
        completed = sum(score.completed for score in scores)
        print(f"Scored {len(scores)} cases ({completed} complete)")
        return 0
    if args.command == "report":
        report = write_report(workspace)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    msg = f"unsupported command: {args.command}"
    raise BenchmarkError(msg)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        return execute(args)
    except (BenchmarkError, DatasetError, ScoringError, OSError, ValueError):
        # A handled, explained failure reported to the operator, not a crash.
        logger.exception("benchmark command failed")
        return 1


if __name__ == "__main__":
    sys.exit(main())
