"""The build, run, evaluate, and report stages.

Each stage is idempotent and resumable: it reads the previous stage's manifest,
skips work whose output already exists, and writes its own manifest. A run that
dies halfway can be restarted without repeating a container build or an LLM
trial.

``patchpoc`` is driven as a subprocess rather than imported. The benchmark scores
the shipped program, so it invokes the same entry point a user would, and no
benchmark-specific behaviour can leak into the analysis pipeline.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from patchpoc.benchmark.build import BuildConfig, remove_image
from patchpoc.benchmark.evaluate import (
    EvaluationError,
    METRICS_FILENAME,
    REPORT_FILENAME,
    affected_functions,
    build_trial_result,
    failed_trial,
    load_diff_candidates,
    load_performance,
    load_report,
    score_stability,
    score_trial,
)
from patchpoc.benchmark.git import GitError, ensure_commit
from patchpoc.benchmark.manifest import merge_jsonl, read_jsonl, write_jsonl
from patchpoc.benchmark.models import BenchmarkCase, RejectedRecord, SplitName
from patchpoc.benchmark.prepare import (
    CaseBuildRecord,
    load_case_oracle,
    prepare_case,
    write_case_artifacts,
)
from patchpoc.benchmark.provenance import (
    Provenance,
    capture,
    docker_image_digest,
    hash_artifacts,
    preprocessing_fingerprint,
)
from patchpoc.benchmark.report import (
    MINIMUM_CLASS_SUPPORT,
    DatasetSummary,
    build_report,
    render_report,
)
from patchpoc.benchmark.results import CaseScore, GoldAnnotation, StabilityScore, TrialResult
from patchpoc.benchmark.workspace import BenchmarkWorkspace
from patchpoc.preprocessing.artifacts import PreprocessingArtifacts

logger = logging.getLogger(__name__)

ANNOTATIONS_FILENAME = "annotations.jsonl"
TRIALS_FILENAME = "trials.jsonl"
SCORES_FILENAME = "scores.jsonl"
STABILITY_FILENAME = "stability.jsonl"
BUILD_REJECTED_FILENAME = "build-rejected.jsonl"
RESOURCES_FILENAME = "resources.json"
PREPROCESS_TIMING_FILENAME = "preprocess-timing.json"
ARTIFACT_HASHES_FILENAME = "artifact-hashes.json"

GOLD_TRIALS = 3
SILVER_TRIALS = 1

# IDA, CodeQL, and a large analysis can legitimately run for many hours, so
# these are generous ceilings against an unattended hang rather than an opinion
# about how long the work should take. Zero disables the limit entirely.
PREPROCESS_TIMEOUT_SECONDS = 0
ANALYSIS_TIMEOUT_SECONDS = 0

_POLL_INTERVAL_SECONDS = 1.0

DIFF_CANDIDATES_FILENAME = "diff-candidates.json"


class StageError(RuntimeError):
    """Raised when a stage cannot proceed."""


def model_slug(model_identifier: str) -> str:
    """Filesystem-safe directory name for a model identifier."""
    return "".join(
        character if character.isalnum() or character in "-_." else "-"
        for character in model_identifier
    ) or "model"


def split_cases(
    workspace: BenchmarkWorkspace, split: SplitName
) -> tuple[BenchmarkCase, ...]:
    """Cases assigned to one split, in deterministic ranking order."""
    selection = workspace.manifest.read_selection()
    wanted = list(selection.case_ids(split))
    by_id = {case.case_id: case for case in workspace.manifest.read_cases()}
    missing = [case_id for case_id in wanted if case_id not in by_id]
    if missing:
        raise StageError(
            f"{len(missing)} selected cases are absent from the case manifest; "
            "re-run qualify"
        )
    return tuple(by_id[case_id] for case_id in wanted)


def trials_for_split(split: SplitName) -> int:
    """Gold cases run three trials per model; silver runs one."""
    return GOLD_TRIALS if split == "gold" else SILVER_TRIALS


# --- build ---


def run_build_stage(
    workspace: BenchmarkWorkspace,
    cases: Sequence[BenchmarkCase],
    *,
    config: BuildConfig | None = None,
    project_root: Path | None = None,
    force: bool = False,
    keep_unstripped: bool = True,
    prune_images: bool = False,
    jobs: int = 1,
) -> tuple[list[CaseBuildRecord], list[RejectedRecord]]:
    """Prepare every case, skipping those already built.

    ``prune_images`` deletes each ARVO image once its case is done. The images
    run from under 3 GB to over 14 GB, so a long build fills a disk without it;
    the cost is re-pulling if that case is rebuilt.

    ``jobs`` builds several cases at once. Most OSS-Fuzz ``build.sh`` scripts
    run a serial ``make``, so one case saturates a single core while the rest of
    the machine idles; a large project can take an hour per revision, which
    makes a several-hundred-case build impractical one at a time. Cases are
    independent, but two that share a repository must not fetch into the same
    bare cache concurrently, so fetches are serialised per repository.
    """
    repository_locks: dict[str, threading.Lock] = {}
    locks_guard = threading.Lock()

    def repository_lock(repo_url: str) -> threading.Lock:
        with locks_guard:
            return repository_locks.setdefault(repo_url, threading.Lock())

    def prepare_one(
        numbered: tuple[int, BenchmarkCase],
    ) -> tuple[CaseBuildRecord, RejectedRecord | None]:
        index, case = numbered
        build_path = workspace.case_build_path(case.case_id)
        if build_path.is_file() and not force:
            existing = CaseBuildRecord.model_validate_json(
                build_path.read_text(encoding="utf-8")
            )
            logger.info("[%d/%d] %s already built", index, len(cases), case.case_id)
            if not existing.ok and existing.reason is not None:
                return existing, RejectedRecord(
                    local_ids=case.arvo_local_ids,
                    case_id=case.case_id,
                    project=case.project,
                    reason=existing.reason,
                    detail=existing.detail,
                )
            return existing, None

        logger.info(
            "[%d/%d] building %s (%s %s)",
            index,
            len(cases),
            case.case_id,
            case.project,
            case.fuzz_target,
        )
        # Fetch under the repository's lock so two cases sharing a repository
        # never write the same bare cache at once. Only the fetch is serialised:
        # once the commit is present, the build below re-uses it without
        # touching the network, so same-repository cases still build in
        # parallel. A failure here is left for prepare_case to classify.
        with repository_lock(case.repo_url):
            try:
                ensure_commit(case.repo_url, case.fix_commit, workspace.repo_cache)
            except (GitError, OSError) as error:
                logger.warning("  %s prefetch failed: %s", case.case_id, error)

        record, oracle, rejection = prepare_case(
            case,
            workspace,
            config=config,
            project_root=project_root,
            keep_unstripped=keep_unstripped,
        )
        write_case_artifacts(workspace, record, oracle)
        if prune_images:
            remove_image(record.image)
        if rejection is not None:
            logger.info(
                "  %s rejected: %s (%s)",
                case.case_id,
                rejection.reason,
                rejection.detail[:160],
            )
        else:
            logger.info(
                "  %s affected functions: %s",
                case.case_id,
                ", ".join(record.affected_functions),
            )
        return record, rejection

    numbered = list(enumerate(cases, start=1))
    if jobs > 1:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            outcomes = list(pool.map(prepare_one, numbered))
    else:
        outcomes = [prepare_one(entry) for entry in numbered]

    records = [record for record, _ in outcomes]
    rejected = [rejection for _, rejection in outcomes if rejection is not None]

    write_build_rejections(workspace, records, rejected)
    return records, rejected


def read_build_rejections(workspace: BenchmarkWorkspace) -> dict[str, RejectedRecord]:
    """Cases a previous build stage rejected, keyed by case."""
    path = workspace.manifest_dir / BUILD_REJECTED_FILENAME
    if not path.is_file():
        return {}
    return {entry.case_id: entry for entry in read_jsonl(path, RejectedRecord)}


def write_build_rejections(
    workspace: BenchmarkWorkspace,
    records: Sequence[CaseBuildRecord],
    rejected: Sequence[RejectedRecord],
) -> None:
    resolved = {record.case_id for record in records if record.ok}
    entries = {
        case_id: entry
        for case_id, entry in read_build_rejections(workspace).items()
        if case_id not in resolved
    }
    entries.update({entry.case_id: entry for entry in rejected})
    write_jsonl(
        workspace.manifest_dir / BUILD_REJECTED_FILENAME,
        [entries[case_id] for case_id in sorted(entries)],
    )


def build_dataset_summary(
    workspace: BenchmarkWorkspace, records: Sequence[CaseBuildRecord]
) -> DatasetSummary:
    """Summarize dataset and build yield from the qualification and build records."""
    qualification = {}
    if workspace.qualification_path.is_file():
        qualification = json.loads(workspace.qualification_path.read_text(encoding="utf-8"))
    stats = qualification.get("stats") or {}

    succeeded = [record for record in records if record.ok]
    patch_in_binary = sum(1 for record in succeeded if record.affected_functions)
    preprocessed = sum(
        1
        for record in succeeded
        if PreprocessingArtifacts(
            workspace.case_artifacts_dir(record.case_id)
        ).is_complete()
    )
    input_records = int(stats.get("input_records", 0) or 0)
    accepted = int(stats.get("accepted_records", 0) or 0)

    return DatasetSummary(
        arvo_release=str(qualification.get("release_tag", "")),
        arvo_db_sha256=str(qualification.get("db_sha256", "")),
        input_records=input_records,
        qualified_cases=int(qualification.get("qualified_cases", 0) or 0),
        qualification_yield=(accepted / input_records) if input_records else 0.0,
        build_attempted=len(records),
        build_succeeded=len(succeeded),
        patch_in_binary=patch_in_binary,
        preprocessing_succeeded=preprocessed,
        rejections_by_reason=dict(stats.get("rejections_by_reason") or {}),
    )


# --- run ---


def directory_size(path: Path) -> int:
    """Total size in bytes of every regular file under ``path``."""
    if not path.is_dir():
        return 0
    total = 0
    for entry in path.rglob("*"):
        if entry.is_file() and not entry.is_symlink():
            total += entry.stat().st_size
    return total


def _rss_to_bytes(ru_maxrss: int) -> int:
    """Convert a platform ``ru_maxrss`` to bytes."""
    # Linux reports kilobytes; the BSDs and macOS report bytes.
    return int(ru_maxrss) * (1024 if sys.platform.startswith("linux") else 1)


@dataclass(frozen=True)
class InvocationResult:
    """Outcome and measured cost of one subprocess invocation."""

    exit_code: int
    peak_rss_bytes: int
    timed_out: bool


def _invoke(command: Sequence[str], timeout: int, log_path: Path) -> InvocationResult:
    """Run a subprocess, logging its output and measuring its own peak RSS.

    ``os.wait4`` reports the resource usage of *this* child and the descendants
    it waited for, which is a true per-invocation peak. ``getrusage`` with
    ``RUSAGE_CHILDREN`` would only give a high-water mark across every child the
    benchmark has ever spawned, so a later trial that used less memory than an
    earlier one would be indistinguishable from one that used none.

    The figure still excludes the preprocessing and MCP containers: those are
    children of the Docker daemon, not of this process. It is therefore a floor
    on total memory rather than the whole picture, and is named accordingly.

    ``timeout`` of zero or less means no limit, for stages where IDA, CodeQL, or
    a large analysis can legitimately run for many hours.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as handle:
        handle.write(f"$ {' '.join(command)}\n\n")
        handle.flush()

        process = subprocess.Popen(
            list(command), stdout=handle, stderr=subprocess.STDOUT
        )
        deadline = time.monotonic() + timeout if timeout > 0 else None
        while True:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid != 0:
                process.returncode = os.waitstatus_to_exitcode(status)
                break
            if deadline is not None and time.monotonic() > deadline:
                process.kill()
                os.wait4(process.pid, 0)
                handle.write(f"\nPATCHPOC_TIMEOUT after {timeout}s\n")
                return InvocationResult(
                    exit_code=124, peak_rss_bytes=0, timed_out=True
                )
            time.sleep(_POLL_INTERVAL_SECONDS)

    return InvocationResult(
        exit_code=process.returncode,
        peak_rss_bytes=_rss_to_bytes(usage.ru_maxrss),
        timed_out=False,
    )


def preprocess_case(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    patchpoc_command: Sequence[str] = ("patchpoc",),
    docker_image: str = "patchpoc-preprocessor",
    force: bool = False,
    timeout: int = PREPROCESS_TIMEOUT_SECONDS,
) -> bool:
    """Produce this case's preprocessing artifacts once, for every trial to share."""
    artifacts = workspace.case_artifacts_dir(case.case_id)
    build_dir = workspace.case_build_dir(case.case_id)
    before = build_dir / "before"
    after = build_dir / "after"
    if not before.is_file() or not after.is_file():
        raise StageError(f"{case.case_id} has no stripped binaries; run build first")

    # Completeness is judged on every artifact the analysis needs, not on the
    # first one produced. Preprocessing writes the BinDiff well before the
    # CodeQL database, so a run that dies in between leaves a directory that
    # looks finished; keying on the BinDiff alone would skip the retry and fail
    # later, during analysis, with a far less obvious error.
    if PreprocessingArtifacts(artifacts).is_complete() and not force:
        logger.info("  preprocessing artifacts already present")
        return True

    artifacts.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    outcome = _invoke(
        [
            *patchpoc_command,
            "--vuln",
            str(before),
            "--patched",
            str(after),
            "--artifacts-dir",
            str(artifacts),
            "--output",
            str(artifacts),
            "--docker-image",
            docker_image,
            "--preprocess-only",
        ],
        timeout,
        artifacts / "preprocess.log",
    )
    elapsed = time.monotonic() - started
    if outcome.exit_code != 0:
        logger.warning("  preprocessing failed with exit %d", outcome.exit_code)
        return False

    # Preprocessing runs once and is shared by every trial, so its cost is
    # recorded against the case and read back by each trial rather than being
    # re-measured or reported as zero.
    (artifacts / PREPROCESS_TIMING_FILENAME).write_text(
        json.dumps({"preprocessing_seconds": elapsed}, indent=2) + "\n",
        encoding="utf-8",
    )
    # Digest the freshly produced artifacts once, here, so no trial has to walk
    # a multi-gigabyte CodeQL database for a value that cannot change between
    # trials.
    case_artifact_hashes(workspace, case, refresh=True)
    return True


def run_trial(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    split: SplitName,
    model_identifier: str,
    trial_index: int,
    patchpoc_command: Sequence[str] = ("patchpoc",),
    count: int = 10,
    force: bool = False,
    timeout: int = ANALYSIS_TIMEOUT_SECONDS,
) -> tuple[Path, bool, float]:
    """Run one trial into its own directory; return ``(dir, ok, seconds)``."""
    trial_dir = workspace.trial_dir(model_slug(model_identifier), case.case_id, trial_index)
    report_path = trial_dir / REPORT_FILENAME
    if report_path.is_file() and not force:
        logger.info("  trial %d already complete", trial_index)
        return trial_dir, True, 0.0

    if force and trial_dir.exists():
        shutil.rmtree(trial_dir)
    trial_dir.mkdir(parents=True, exist_ok=True)

    artifacts = workspace.case_artifacts_dir(case.case_id)
    started = time.monotonic()
    outcome = _invoke(
        [
            *patchpoc_command,
            "--vuln",
            str(workspace.case_build_dir(case.case_id) / "before"),
            "--patched",
            str(workspace.case_build_dir(case.case_id) / "after"),
            "--artifacts-dir",
            str(artifacts),
            "--output",
            str(trial_dir),
            "--count",
            str(count),
            # The model must be selected here, not left to whatever .env holds.
            # Without it a run could be served by one model and reported under
            # another, which would make every cross-model comparison wrong in a
            # way no downstream check could detect.
            "--model",
            model_identifier,
            "--skip-preprocessing",
            # The MCP servers bind one host directory at /data/output, and every
            # case resolves its artifacts to paths relative to that mount. Without
            # this the servers keep whichever directory they were last started
            # with, so every case after the first would be analysed against
            # another case's binaries while being scored against its own oracle.
            "--start-servers",
            "--output-json",
            str(report_path),
        ],
        timeout,
        trial_dir / "analysis.log",
    )
    elapsed = time.monotonic() - started

    (trial_dir / RESOURCES_FILENAME).write_text(
        json.dumps(
            {
                "preprocessing_seconds": _preprocessing_seconds(artifacts),
                "host_peak_rss_bytes": outcome.peak_rss_bytes,
                "disk_bytes": directory_size(trial_dir) + directory_size(artifacts),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    stamp = capture(
        Path(__file__).resolve().parents[3],
        config_fingerprint=preprocessing_fingerprint(),
        model_identifier=model_identifier,
        image_digests={
            name: docker_image_digest(name)
            for name in (
                "patchpoc-binql-server",
                "patchpoc-diff-server",
                "patchpoc-preprocessor",
            )
        },
        # Shared artifacts come from the per-case cache; only this trial's own
        # report is hashed here.
        artifact_hashes={
            **case_artifact_hashes(workspace, case),
            **hash_artifacts({"report.json": report_path}),
        },
    )
    (trial_dir / "provenance.json").write_text(
        stamp.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
    return trial_dir, outcome.exit_code == 0 and report_path.is_file(), elapsed


# --- evaluate ---


def case_artifact_hashes(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, *, refresh: bool = False
) -> dict[str, str]:
    """Digest a case's shared artifacts once and cache the result.

    A CodeQL database runs to gigabytes, and every trial of a case reads the
    same one -- that is the point of sharing preprocessing. Hashing it per trial
    would walk the same files three times per gold case for a value that cannot
    have changed, so the digest is computed once and reused.

    The cache is refreshed whenever preprocessing actually runs, so a rebuilt
    database is never reported under a stale digest.
    """
    artifacts = workspace.case_artifacts_dir(case.case_id)
    manifest = artifacts / ARTIFACT_HASHES_FILENAME

    if manifest.is_file() and not refresh:
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            logger.warning("Recomputing unreadable artifact hashes %s: %s", manifest, error)
        else:
            return {str(name): str(digest) for name, digest in payload.items()}

    build_dir = workspace.case_build_dir(case.case_id)
    digests = hash_artifacts(
        {
            "before": build_dir / "before",
            "after": build_dir / "after",
            "diff.BinDiff": artifacts / "diff.BinDiff",
            "codeql-db": artifacts / "codeql-db",
        }
    )
    artifacts.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(digests, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return digests


def _recorded_model(metrics_path: Path) -> str:
    """The model the pipeline recorded as having served the run, if any."""
    try:
        payload = json.loads(metrics_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        logger.warning("Ignoring unreadable metrics %s: %s", metrics_path, error)
        return ""
    return str(payload.get("model", ""))


def _preprocessing_seconds(artifacts: Path) -> float:
    """Wall time of the preprocessing this case's trials share, or 0 if unrecorded."""
    path = artifacts / PREPROCESS_TIMING_FILENAME
    if not path.is_file():
        return 0.0
    try:
        return float(json.loads(path.read_text(encoding="utf-8"))["preprocessing_seconds"])
    except (OSError, ValueError, KeyError) as error:
        logger.warning("Ignoring unreadable preprocessing timing %s: %s", path, error)
        return 0.0


def _read_resources(path: Path) -> dict[str, float]:
    """Read a trial's recorded resource usage, defaulting to unmeasured zeros."""
    defaults: dict[str, float] = {
        "preprocessing_seconds": 0.0,
        "host_peak_rss_bytes": 0.0,
        "disk_bytes": 0.0,
    }
    if not path.is_file():
        return defaults
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        logger.warning("Ignoring unreadable resource record %s: %s", path, error)
        return defaults
    return {key: float(payload.get(key, value)) for key, value in defaults.items()}


def validate_annotations(
    annotations: dict[str, GoldAnnotation], cases: Sequence[BenchmarkCase]
) -> None:
    """Check adjudicated annotations against the case manifest.

    Annotation is a human process, so its output is verified rather than
    trusted: a typo in a case id or a single reviewer signing off twice would
    otherwise silently become ground truth.
    """
    known = {case.case_id for case in cases}
    problems: list[str] = []

    for case_id, annotation in sorted(annotations.items()):
        if case_id not in known:
            problems.append(f"{case_id}: not a case in this split")
        if len(set(annotation.reviewers)) < 2:
            problems.append(
                f"{case_id}: needs two distinct reviewers, got "
                f"{sorted(set(annotation.reviewers))}"
            )
        if annotation.primary_cwe in annotation.acceptable_ancestors:
            problems.append(
                f"{case_id}: primary CWE {annotation.primary_cwe} is also listed as an "
                "acceptable ancestor"
            )

    if problems:
        raise StageError(
            "Gold annotations are invalid:\n  " + "\n  ".join(problems)
        )


def load_annotations(workspace: BenchmarkWorkspace) -> dict[str, GoldAnnotation]:
    """Read adjudicated gold annotations, keyed by case."""
    path = workspace.manifest_dir / ANNOTATIONS_FILENAME
    if not path.is_file():
        return {}
    return {
        annotation.case_id: annotation
        for annotation in read_jsonl(path, GoldAnnotation)
    }


def evaluate_trial_dir(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    split: SplitName,
    model_identifier: str,
    trial_index: int,
    annotation: GoldAnnotation | None,
) -> TrialResult:
    """Reduce one trial directory to a resolved trial result."""
    trial_dir = workspace.trial_dir(model_slug(model_identifier), case.case_id, trial_index)

    def failure(stage, detail: str) -> TrialResult:
        return failed_trial(
            case_id=case.case_id,
            project=case.project,
            split=split,
            model_identifier=model_identifier,
            trial_index=trial_index,
            stage=stage,
            detail=detail,
        )

    if not trial_dir.is_dir():
        return failure("infrastructure", f"trial directory missing: {trial_dir}")

    try:
        oracle = load_case_oracle(workspace, case.case_id)
    except Exception as error:  # noqa: BLE001 - a missing oracle is a build failure
        return failure("build", f"oracle unavailable: {error}")

    try:
        candidates = load_diff_candidates(trial_dir / DIFF_CANDIDATES_FILENAME)
        report = load_report(trial_dir / REPORT_FILENAME)
    except EvaluationError as error:
        return failure("pipeline", str(error))

    # The pipeline writes its metrics before its report, so a report without
    # metrics means the run did not finish. Scoring it would contribute zero
    # tokens and zero seconds to the performance means as though measured.
    if not (trial_dir / METRICS_FILENAME).is_file():
        return failure(
            "pipeline", f"{METRICS_FILENAME} is missing; the run did not complete"
        )

    # Verify rather than assume. Requesting a model does not prove one served
    # the run, and a silently mislabelled trial would corrupt every cross-model
    # comparison without ever looking wrong.
    served = _recorded_model(trial_dir / METRICS_FILENAME)
    if served and served != model_identifier:
        return failure(
            "infrastructure",
            f"trial was served by {served!r} but is labelled {model_identifier!r}",
        )

    resources = _read_resources(trial_dir / RESOURCES_FILENAME)
    performance = load_performance(
        trial_dir / METRICS_FILENAME,
        preprocessing_seconds=resources["preprocessing_seconds"],
        peak_rss_bytes=int(resources["host_peak_rss_bytes"]),
        disk_bytes=int(resources["disk_bytes"]),
    )
    return build_trial_result(
        case_id=case.case_id,
        project=case.project,
        split=split,
        model_identifier=model_identifier,
        trial_index=trial_index,
        before=oracle.before,
        after=oracle.after,
        candidates=candidates,
        report=report,
        performance=performance,
        annotation=annotation,
    )


def run_evaluate_stage(
    workspace: BenchmarkWorkspace,
    cases: Sequence[BenchmarkCase],
    *,
    split: SplitName,
    model_identifier: str,
) -> tuple[list[TrialResult], list[CaseScore], list[StabilityScore]]:
    """Score every trial of every case, then measure cross-trial stability."""
    annotations = load_annotations(workspace)
    # Validate against the whole manifest, not the subset being scored: a
    # --limit run must not report annotations for the cases it skipped as
    # belonging to no case.
    validate_annotations(annotations, workspace.manifest.read_cases())
    trials: list[TrialResult] = []
    scores: list[CaseScore] = []
    stability: list[StabilityScore] = []

    for case in cases:
        annotation = annotations.get(case.case_id)
        try:
            oracle = load_case_oracle(workspace, case.case_id)
            targets = affected_functions(oracle.before, oracle.after, annotation)
        except Exception:  # noqa: BLE001 - unbuilt cases are scored as build failures
            targets = tuple(annotation.affected_functions) if annotation else ()

        case_trials = [
            evaluate_trial_dir(
                workspace,
                case,
                split=split,
                model_identifier=model_identifier,
                trial_index=index,
                annotation=annotation,
            )
            for index in range(trials_for_split(split))
        ]
        trials.extend(case_trials)
        scores.extend(
            score_trial(trial, targets, annotation) for trial in case_trials
        )
        if len(case_trials) > 1:
            stability.append(score_stability(case_trials))

    # Merge rather than overwrite: a --limit or resumed run recomputes a subset,
    # and replacing the file with only that subset would discard every other
    # case's completed evaluation.
    slug = model_slug(model_identifier)
    merge_jsonl(
        workspace.reports_dir / f"{split}-{slug}-{TRIALS_FILENAME}",
        trials,
        TrialResult,
        lambda entry: (entry.case_id, entry.trial_index),
    )
    merge_jsonl(
        workspace.reports_dir / f"{split}-{slug}-{SCORES_FILENAME}",
        scores,
        CaseScore,
        lambda entry: (entry.case_id, entry.trial_index),
    )
    merge_jsonl(
        workspace.reports_dir / f"{split}-{slug}-{STABILITY_FILENAME}",
        stability,
        StabilityScore,
        lambda entry: (entry.case_id,),
    )
    return trials, scores, stability


# --- report ---


def read_scores(
    workspace: BenchmarkWorkspace, split: SplitName, model_identifier: str
) -> tuple[list[CaseScore], list[StabilityScore]]:
    """Read a previously evaluated split back from disk."""
    slug = model_slug(model_identifier)
    scores_path = workspace.reports_dir / f"{split}-{slug}-{SCORES_FILENAME}"
    stability_path = workspace.reports_dir / f"{split}-{slug}-{STABILITY_FILENAME}"
    if not scores_path.is_file():
        raise StageError(f"No scores for {split}/{model_identifier}; run evaluate first")

    scores = list(read_jsonl(scores_path, CaseScore))
    stability = (
        list(read_jsonl(stability_path, StabilityScore))
        if stability_path.is_file()
        else []
    )
    return scores, stability


def run_report_stage(
    workspace: BenchmarkWorkspace,
    *,
    split: SplitName,
    model_identifier: str,
    scores: Sequence[CaseScore],
    stability: Sequence[StabilityScore],
    dataset: DatasetSummary,
    provenance: Provenance | None = None,
    resamples: int,
    minimum_class_support: int = MINIMUM_CLASS_SUPPORT,
) -> Path:
    """Aggregate scores into a report and write both JSON and text forms."""
    report = build_report(
        split=split,
        model_identifier=model_identifier,
        scores=scores,
        stability=stability,
        dataset=dataset,
        provenance=provenance,
        resamples=resamples,
        minimum_class_support=minimum_class_support,
    )
    slug = model_slug(model_identifier)
    json_path = workspace.reports_dir / f"{split}-{slug}-report.json"
    text_path = workspace.reports_dir / f"{split}-{slug}-report.txt"
    json_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    text_path.write_text(render_report(report), encoding="utf-8")
    return text_path


def case_build_records(
    workspace: BenchmarkWorkspace, cases: Iterable[BenchmarkCase]
) -> list[CaseBuildRecord]:
    """Read whatever build records exist for the given cases."""
    records: list[CaseBuildRecord] = []
    for case in cases:
        path = workspace.case_build_path(case.case_id)
        if path.is_file():
            records.append(
                CaseBuildRecord.model_validate_json(path.read_text(encoding="utf-8"))
            )
    return records
