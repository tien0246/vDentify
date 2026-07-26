"""``patchpoc-benchmark`` command line interface.

The benchmark is a separate program from ``patchpoc`` because it has a
different contract: it owns a dataset, a deterministic selection, and a scoring
model, and it drives ``patchpoc`` as a black box. Keeping the two apart stops
benchmark-specific logic from leaking into the analysis pipeline.

Stages are idempotent and resumable. Each writes its own manifest, so a stage
can be re-run without repeating the one before it.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from patchpoc.benchmark import provenance, stages
from patchpoc.benchmark.arvo import (
    ArvoSyncError,
    DEFAULT_ARVO_RELEASE,
    get_release,
    load_records,
    sync_database,
    verify_database,
)
from patchpoc.benchmark.build import BUILD_CFLAGS, BuildConfig
from patchpoc.benchmark.git import GitError, qualify_repository_commit
from patchpoc.benchmark.manifest import ManifestError
from patchpoc.benchmark.models import BenchmarkCase, RejectedRecord
from patchpoc.benchmark.qualify import qualify_records
from patchpoc.benchmark.selection import (
    DEFAULT_GOLD_SIZE,
    DEFAULT_SALT,
    DEFAULT_SILVER_SIZE,
    select_cases,
)
from patchpoc.benchmark.report import MINIMUM_CLASS_SUPPORT
from patchpoc.benchmark.stages import StageError
from patchpoc.benchmark.stats import DEFAULT_BOOTSTRAP_SAMPLES
from patchpoc.benchmark.workspace import BenchmarkWorkspace

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class BenchmarkError(RuntimeError):
    """Raised when a benchmark stage cannot complete."""


# --- sync ---


def command_sync(args: argparse.Namespace) -> int:
    """Download and verify the pinned ARVO database."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()
    release = get_release(args.release)

    destination = workspace.arvo_db
    sync_database(destination, release, force=args.force)
    digest = verify_database(destination, release)

    print(f"ARVO {release.tag} ready at {destination}")
    print(f"  records: {release.record_count}")
    print(f"  sha256:  {digest}")
    return 0


# --- qualify ---


def _git_verify(
    cases: tuple[BenchmarkCase, ...],
    workspace: BenchmarkWorkspace,
    jobs: int,
) -> tuple[list[BenchmarkCase], list[RejectedRecord]]:
    """Confirm each case's fix commit exists, has one parent, and changes source."""
    accepted: list[BenchmarkCase] = []
    rejected: list[RejectedRecord] = []

    by_repo: dict[str, list[BenchmarkCase]] = {}
    for case in cases:
        by_repo.setdefault(case.repo_url, []).append(case)

    def verify_repo(repo_url: str) -> tuple[list[BenchmarkCase], list[RejectedRecord]]:
        """Qualify every case of one repository serially to avoid ref-lock contention.

        Verification fetches from hundreds of independent hosts, so an unexpected
        failure on one repository is isolated and recorded rather than allowed to
        discard every other repository's completed work.
        """
        local_accepted: list[BenchmarkCase] = []
        local_rejected: list[RejectedRecord] = []
        for case in by_repo[repo_url]:
            try:
                outcome = qualify_repository_commit(
                    repo_url, case.fix_commit, workspace.repo_cache
                )
            except Exception as error:  # noqa: BLE001 - isolate one repository
                logger.warning("Verification of %s raised: %s", repo_url, error)
                local_rejected.append(
                    RejectedRecord(
                        local_ids=case.arvo_local_ids,
                        case_id=case.case_id,
                        project=case.project,
                        reason="unknown_commit",
                        detail=f"verification raised {type(error).__name__}: {error}",
                    )
                )
                continue
            if not outcome.ok:
                local_rejected.append(
                    RejectedRecord(
                        local_ids=case.arvo_local_ids,
                        case_id=case.case_id,
                        project=case.project,
                        reason=outcome.rejection_reason(),
                        detail=outcome.detail,
                    )
                )
                continue

            # The benchmark covers C. This is decided from the files the patch
            # actually changes, because ARVO's language column describes the
            # OSS-Fuzz project setting rather than the patched code.
            if outcome.language != "c":
                local_rejected.append(
                    RejectedRecord(
                        local_ids=case.arvo_local_ids,
                        case_id=case.case_id,
                        project=case.project,
                        reason="unsupported_language",
                        detail=(
                            f"patch changes {outcome.language} sources: "
                            f"{', '.join(outcome.changed_paths[:5])}"
                        ),
                    )
                )
                continue

            local_accepted.append(
                case.with_git_qualification(
                    parent_commit=outcome.parent_commit,
                    source_diff_sha256=outcome.source_diff_sha256,
                    language=outcome.language,
                )
            )
        return local_accepted, local_rejected

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for repo_accepted, repo_rejected in pool.map(verify_repo, sorted(by_repo)):
            accepted.extend(repo_accepted)
            rejected.extend(repo_rejected)

    accepted.sort(key=lambda case: case.case_id)
    rejected.sort(key=lambda entry: entry.case_id)
    return accepted, rejected


def command_qualify(args: argparse.Namespace) -> int:
    """Re-qualify the ARVO snapshot into benchmark cases and a deterministic split."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()
    release = get_release(args.release)
    digest = verify_database(workspace.arvo_db, release)

    records = load_records(workspace.arvo_db)
    result = qualify_records(records, release_tag=release.tag, db_sha256=digest)
    cases = result.cases
    rejected = list(result.rejected)
    logger.info(
        "Static qualification: %d records -> %d cases (%d rejected, %d merged)",
        result.stats.input_records,
        result.stats.cases,
        result.stats.rejected_records,
        result.stats.merged_records,
    )

    build_rejected = stages.read_build_rejections(workspace)
    if build_rejected:
        before = len(cases)
        cases = tuple(case for case in cases if case.case_id not in build_rejected)
        rejected.extend(build_rejected.values())
        logger.info(
            "Excluding %d cases a previous build rejected", before - len(cases)
        )

    pinned = _load_pinned_splits(workspace, args.repin)

    if args.git_verify:
        if args.verify_top > 0:
            # A shortlist is sized before the language of each patch is known,
            # and roughly a third of verified patches turn out not to be C, so a
            # limit set to the split sizes would leave the splits short.
            preliminary = select_cases(
                cases,
                salt=args.salt,
                gold_size=args.verify_top,
                silver_size=0,
                pinned_splits=None,
            )
            shortlist_ids = set(preliminary.case_ids("gold"))
            shortlist_ids.update(pinned)
            shortlist = tuple(case for case in cases if case.case_id in shortlist_ids)
        else:
            shortlist = cases
        logger.info("Git-verifying %d cases", len(shortlist))

        verified, git_rejected = _git_verify(shortlist, workspace, args.jobs)
        rejected.extend(git_rejected)
        cases = tuple(sorted(verified, key=lambda case: case.case_id))
        logger.info(
            "Git qualification: %d verified, %d rejected", len(verified), len(git_rejected)
        )

    surviving = {case.case_id for case in cases}
    pinned = {
        case_id: split for case_id, split in pinned.items() if case_id in surviving
    }

    selection = select_cases(
        cases,
        salt=args.salt,
        gold_size=args.gold_size,
        silver_size=args.silver_size,
        pinned_splits=pinned,
    )

    manifest = workspace.manifest
    manifest.write_cases(cases)
    manifest.write_rejected(rejected)
    manifest.write_selection(selection)

    stamp = provenance.capture(PROJECT_ROOT)
    workspace.qualification_path.write_text(
        json.dumps(
            {
                "release_tag": release.tag,
                "db_sha256": digest,
                "git_verified": bool(args.git_verify),
                "stats": result.stats.model_dump(),
                "qualified_cases": len(cases),
                "rejected_entries": len(rejected),
                "provenance": stamp.model_dump(),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    gold = selection.case_ids("gold")
    silver = selection.case_ids("silver")
    print(f"Qualified {len(cases)} cases from ARVO {release.tag}")
    print(f"  rejected entries: {len(rejected)}")
    print(f"  gold:   {len(gold)} cases across {_projects(selection, 'gold')} projects")
    print(f"  silver: {len(silver)} cases across {_projects(selection, 'silver')} projects")
    print(f"  manifest: {workspace.manifest_dir}")
    return 0


def _projects(selection, split: str) -> int:
    return len({entry.project for entry in selection.ranking if entry.split == split})


def _load_pinned_splits(workspace: BenchmarkWorkspace, repin: bool) -> dict[str, str]:
    """Carry a previously published split forward unless the caller opts out."""
    if repin or not workspace.manifest.selection_path.is_file():
        return {}
    previous = workspace.manifest.read_selection()
    return {
        entry.case_id: entry.split
        for entry in previous.ranking
        if entry.split in ("gold", "silver")
    }


# --- build ---


def command_build(args: argparse.Namespace) -> int:
    """Build both revisions of every selected case and derive their oracles."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()

    cases = stages.split_cases(workspace, args.split)
    if args.limit:
        cases = cases[: args.limit]

    config = BuildConfig(
        cflags=args.cflags,
        image_suffix=args.image_suffix,
        timeout_seconds=args.build_timeout,
    )
    records, rejected = stages.run_build_stage(
        workspace,
        cases,
        config=config,
        project_root=PROJECT_ROOT,
        force=args.force,
        keep_unstripped=not args.discard_unstripped,
        prune_images=args.prune_images,
        jobs=args.jobs,
    )

    succeeded = [record for record in records if record.ok]
    print(f"Built {len(succeeded)}/{len(records)} cases for split {args.split}")
    if rejected:
        counts: dict[str, int] = {}
        for entry in rejected:
            counts[entry.reason] = counts.get(entry.reason, 0) + 1
        for reason, count in sorted(counts.items()):
            print(f"  {reason}: {count}")
    print(f"  builds: {workspace.builds_dir}")
    return 0


# --- run ---


def command_run(args: argparse.Namespace) -> int:
    """Preprocess each case once, then run the configured number of trials."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()

    cases = stages.split_cases(workspace, args.split)
    if args.limit:
        cases = cases[: args.limit]

    trials = stages.trials_for_split(args.split)
    command = tuple(args.patchpoc_command.split())
    completed = 0
    attempted = 0

    for index, case in enumerate(cases, start=1):
        logger.info(
            "[%d/%d] %s (%s %s)", index, len(cases), case.case_id, case.project,
            case.fuzz_target,
        )
        if not workspace.case_oracle_path(case.case_id).is_file():
            logger.info("  skipping: case was not built")
            continue

        # One case's preprocessing failure must not end a run that may span
        # hundreds of cases and many hours.
        try:
            preprocessed = stages.preprocess_case(
                workspace,
                case,
                patchpoc_command=command,
                docker_image=args.docker_image,
                force=args.force,
                timeout=args.preprocess_timeout,
            )
        except StageError as error:
            logger.warning("  skipping case: %s", error)
            continue
        if not preprocessed:
            logger.warning("  skipping trials: preprocessing failed")
            continue

        for trial_index in range(trials):
            attempted += 1
            _, ok, elapsed = stages.run_trial(
                workspace,
                case,
                split=args.split,
                model_identifier=args.model,
                trial_index=trial_index,
                patchpoc_command=command,
                count=args.count,
                force=args.force,
                timeout=args.analysis_timeout,
            )
            completed += int(ok)
            logger.info(
                "  trial %d %s (%.1fs)", trial_index, "ok" if ok else "failed", elapsed
            )

    print(f"Completed {completed}/{attempted} trials for split {args.split}")
    print(f"  trials: {workspace.trials_dir}")
    return 0


# --- evaluate ---


def command_evaluate(args: argparse.Namespace) -> int:
    """Score every trial against its oracle and adjudicated annotation."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()

    cases = stages.split_cases(workspace, args.split)
    if args.limit:
        cases = cases[: args.limit]

    trials, scores, stability = stages.run_evaluate_stage(
        workspace, cases, split=args.split, model_identifier=args.model
    )
    completed = sum(1 for score in scores if score.completed)
    detected = sum(1 for score in scores if score.detected)

    print(f"Evaluated {len(trials)} trials over {len(cases)} cases")
    print(f"  completed: {completed}")
    print(f"  detected:  {detected}")
    print(f"  stability records: {len(stability)}")
    print(f"  reports: {workspace.reports_dir}")
    return 0


# --- report ---


def command_report(args: argparse.Namespace) -> int:
    """Aggregate scores into macro and micro averages with bootstrap intervals."""
    workspace = BenchmarkWorkspace(args.workspace)
    workspace.ensure()

    scores, stability = stages.read_scores(workspace, args.split, args.model)
    cases = stages.split_cases(workspace, args.split)
    dataset = stages.build_dataset_summary(
        workspace, stages.case_build_records(workspace, cases)
    )
    text_path = stages.run_report_stage(
        workspace,
        split=args.split,
        model_identifier=args.model,
        scores=scores,
        stability=stability,
        dataset=dataset,
        provenance=provenance.capture(
            PROJECT_ROOT,
            config_fingerprint=provenance.preprocessing_fingerprint(),
            model_identifier=args.model,
        ),
        resamples=args.bootstrap_samples,
        minimum_class_support=args.minimum_class_support,
    )
    print(text_path.read_text(encoding="utf-8"))
    print(f"Report written to {text_path}")
    return 0


# --- parser ---


def build_parser() -> argparse.ArgumentParser:
    """Build the ``patchpoc-benchmark`` parser."""
    parser = argparse.ArgumentParser(
        prog="patchpoc-benchmark",
        description="Static-only research benchmark for PatchPOC, built from ARVO",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path("./benchmark-workspace"),
        help="Benchmark workspace root (default: ./benchmark-workspace)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    subparsers = parser.add_subparsers(dest="command", required=True)

    sync = subparsers.add_parser("sync", help="Download and verify the pinned ARVO database")
    sync.add_argument("--release", default=DEFAULT_ARVO_RELEASE, help="Pinned ARVO release tag")
    sync.add_argument(
        "--force", action="store_true", help="Replace a database that fails the digest check"
    )
    sync.set_defaults(handler=command_sync)

    qualify = subparsers.add_parser(
        "qualify", help="Re-qualify ARVO records into cases and a deterministic split"
    )
    qualify.add_argument("--release", default=DEFAULT_ARVO_RELEASE, help="Pinned ARVO release tag")
    qualify.add_argument("--salt", default=DEFAULT_SALT, help="Selection salt")
    qualify.add_argument("--gold-size", type=int, default=DEFAULT_GOLD_SIZE)
    qualify.add_argument("--silver-size", type=int, default=DEFAULT_SILVER_SIZE)
    qualify.add_argument(
        "--git-verify",
        action="store_true",
        help="Clone each shortlisted repository to confirm a single-parent fix commit",
    )
    qualify.add_argument(
        "--verify-top",
        type=int,
        default=0,
        help="Verify only the first N ranked cases instead of all of them. "
             "Useful for a quick pass; note that a patch's language is only "
             "known after verification, so a small N can leave the splits short "
             "(default: 0, meaning verify every case)",
    )
    qualify.add_argument(
        "--jobs", type=int, default=8, help="Parallel repository verifications (default: 8)"
    )
    qualify.add_argument(
        "--repin",
        action="store_true",
        help="Recompute the split from scratch instead of preserving the published one",
    )
    qualify.set_defaults(handler=command_qualify)

    def add_split(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument(
            "--split", choices=("gold", "silver"), default="gold", help="Split to operate on"
        )
        subparser.add_argument(
            "--limit", type=int, default=0, help="Process only the first N ranked cases"
        )

    build = subparsers.add_parser(
        "build", help="Build both revisions of each case and derive its oracle"
    )
    add_split(build)
    build.add_argument("--cflags", default=BUILD_CFLAGS, help="Compiler flags for both revisions")
    build.add_argument(
        "--image-suffix",
        default="fix",
        choices=("fix", "vul"),
        help="ARVO image variant used as the build environment",
    )
    build.add_argument(
        "--build-timeout", type=int, default=5400, help="Per-revision build timeout in seconds"
    )
    build.add_argument(
        "--discard-unstripped",
        action="store_true",
        help="Delete the unstripped binaries after deriving the oracle",
    )
    build.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="Cases to build concurrently. Most project build scripts run a "
             "serial make, so one case uses one core; raising this is the main "
             "lever on total build time (default: 1)",
    )
    build.add_argument(
        "--prune-images",
        action="store_true",
        help="Delete each ARVO image once its case is built; they run from under "
             "3 GB to over 14 GB each",
    )
    build.add_argument("--force", action="store_true", help="Rebuild cases already built")
    build.set_defaults(handler=command_build)

    run = subparsers.add_parser(
        "run", help="Preprocess each case once, then run its trials"
    )
    add_split(run)
    run.add_argument("--model", required=True, help="Model identifier under test")
    run.add_argument(
        "--patchpoc-command", default="patchpoc", help="Command used to invoke patchpoc"
    )
    run.add_argument(
        "--docker-image", default="patchpoc-preprocessor", help="Preprocessing image"
    )
    run.add_argument(
        "--count", type=int, default=10, help="Candidate functions per analysis"
    )
    run.add_argument(
        "--preprocess-timeout",
        type=int,
        default=0,
        help="Seconds before preprocessing is abandoned; 0 means no limit. IDA "
             "and CodeQL can legitimately run for hours (default: 0)",
    )
    run.add_argument(
        "--analysis-timeout",
        type=int,
        default=0,
        help="Seconds before an analysis trial is abandoned; 0 means no limit "
             "(default: 0)",
    )
    run.add_argument(
        "--force", action="store_true", help="Re-run trials and preprocessing that exist"
    )
    run.set_defaults(handler=command_run)

    evaluate = subparsers.add_parser(
        "evaluate", help="Score trials against oracles and annotations"
    )
    add_split(evaluate)
    evaluate.add_argument("--model", required=True, help="Model identifier to score")
    evaluate.set_defaults(handler=command_evaluate)

    report = subparsers.add_parser(
        "report", help="Aggregate scores with macro and micro bootstrap intervals"
    )
    add_split(report)
    report.add_argument("--model", required=True, help="Model identifier to report")
    report.add_argument(
        "--bootstrap-samples",
        type=int,
        default=DEFAULT_BOOTSTRAP_SAMPLES,
        help="Bootstrap resamples per interval",
    )
    report.add_argument(
        "--minimum-class-support",
        type=int,
        default=MINIMUM_CLASS_SUPPORT,
        help="Cases a weakness family or project needs before it enters the "
             "macro-F1 average; classes below it are reported separately rather "
             f"than averaged in (default: {MINIMUM_CLASS_SUPPORT})",
    )
    report.set_defaults(handler=command_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``patchpoc-benchmark`` console script."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        return int(args.handler(args))
    except (ArvoSyncError, BenchmarkError, ManifestError, GitError, StageError) as error:
        logger.error("%s", error)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
