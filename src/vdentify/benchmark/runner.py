"""Run vDentify as a black box on prepared benchmark cases."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import queue
import shutil
import socket
import subprocess
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from vdentify.benchmark.models import (
    BenchmarkCase,
    BuildRecord,
    PerformanceRecord,
    RunRecord,
    RunStatus,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace
from vdentify.preprocessing.artifacts import PreprocessingArtifacts
from vdentify.preprocessing.cache import manifest_matches_binaries
from vdentify.preprocessing.docker import (
    stop_mcp_servers,
    stop_preprocess_containers,
)

logger = logging.getLogger(__name__)
# Below this a lane cannot complete IDA export or a CodeQL database build.
MINIMUM_CASE_MEMORY_MB = 4096


@dataclass(frozen=True)
class CaseRuntime:
    """Process, MCP, and preprocessing resources leased to one benchmark case."""

    compose_project: str
    diff_port: int
    binql_port: int
    preprocess_memory_mb: int
    codeql_ram_mb: int
    codeql_disk_cache_mb: int


def _docker_memory_mb() -> int:
    """Return memory available to the Docker engine."""
    result = subprocess.run(
        ["docker", "info", "--format", "{{.MemTotal}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0 and result.stdout.strip().isdigit():
        return int(result.stdout.strip()) // (1024 * 1024)
    return (
        os.sysconf("SC_PAGE_SIZE")
        * os.sysconf("SC_PHYS_PAGES")
        // (1024 * 1024)
    )


def _case_resources(
    workspace: BenchmarkWorkspace,
    jobs: int,
    *,
    case_memory_mb: int = 0,
) -> tuple[int, int, int]:
    """Size one lane's container memory, CodeQL heap, and CodeQL disk cache.

    ``case_memory_mb`` states the per-lane budget in MiB; ``0`` divides host
    memory across lanes instead.

    CodeQL gets the whole lane rather than a fraction of it. IDA export finishes
    before the CodeQL build starts, so the two never hold memory at the same
    time, and taking a fraction would cap CodeQL below the container it runs
    inside — a 6 GiB lane would give CodeQL 3 GiB.
    """
    if not case_memory_mb:
        case_memory_mb = int(_docker_memory_mb() * 0.90) // jobs
    if case_memory_mb < MINIMUM_CASE_MEMORY_MB:
        msg = (
            f"{case_memory_mb} MiB per lane is below the "
            f"{MINIMUM_CASE_MEMORY_MB} MiB floor; lower "
            "VDENTIFY_BENCHMARK_CONCURRENCY or set "
            "VDENTIFY_BENCHMARK_CASE_MEMORY_MB"
        )
        raise ValueError(
            msg,
        )
    free_disk_mb = shutil.disk_usage(workspace.root).free // (1024 * 1024)
    codeql_disk_cache_mb = max(1024, int(free_disk_mb * 0.50) // jobs)
    return case_memory_mb, case_memory_mb, codeql_disk_cache_mb


def _validate_ports(base_port: int, jobs: int) -> None:
    last_port = base_port + jobs * 2 - 1
    if base_port < 1024 or last_port > 65535:
        msg = f"benchmark MCP port range {base_port}-{last_port} is invalid"
        raise ValueError(
            msg,
        )
    for port in range(base_port, last_port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            try:
                listener.bind(("127.0.0.1", port))
            except OSError as error:
                msg = f"benchmark MCP port {port} is unavailable"
                raise ValueError(msg) from error


def _directory_size(path: Path) -> int:
    return sum(
        entry.stat().st_size
        for entry in path.rglob("*")
        if entry.is_file() and not entry.is_symlink()
    )


def _discard_directory(path: Path) -> tuple[str, ...]:
    """Remove a directory tree and name whatever survived.

    Suppressing the errors instead hides the one failure that matters here: an
    artifact this process is not permitted to delete, because a container wrote
    it as another account. Removal then stops being all-or-nothing — files
    directly under the run directory go while a foreign-owned subtree stays —
    and preprocessing restarts against a directory that is part old and part
    gone. Naming the survivors turns that into a diagnosable error rather than
    a rebuild on top of stale artifacts.
    """
    if not path.exists():
        return ()
    survivors: list[str] = []
    shutil.rmtree(
        path,
        onexc=lambda _function, target, _error: survivors.append(str(target)),
    )
    return tuple(survivors)


#: The image whose container wrote the artifacts, reused to hand them back. Any image
#: with a shell would do; this one is already required for preprocessing to have run at
#: all, so reclaiming never pulls anything.
_RECLAIM_IMAGE = "vdentify-preprocessor"


def _reclaim_directory(path: Path) -> None:
    """Take ownership of artifacts a container wrote as another account.

    Preprocessing runs in a container as root and writes into the bind-mounted run
    directory, so both the files and the directories holding them belong to root.
    Unlinking a file needs write permission on its parent, which the host account does
    not have, so ``--force`` could not rebuild any case that had ever been
    preprocessed: one measured run failed all eight such cases, each naming the same
    CodeQL page dump. Ownership is handed back with the same privileges that took it,
    and the removal itself stays in this process, where the survivor check can see it.

    Best effort by design. A host with no Docker, or a tree already owned correctly,
    leaves the caller's own error to be reported rather than replacing it with one
    about reclaiming.
    """
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                # The image runs the preprocessor, so without this the arguments
                # below arrive as its command line and it exits on them.
                "--entrypoint",
                "chown",
                "-v",
                f"{path}:/reclaim",
                _RECLAIM_IMAGE,
                "-R",
                f"{os.getuid()}:{os.getgid()}",
                "/reclaim",
            ],
            check=True,
            capture_output=True,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError) as error:
        logger.warning("Could not reclaim %s for removal: %s", path, error)


def _performance(path: Path, disk_bytes: int) -> PerformanceRecord:
    if not path.is_file():
        return PerformanceRecord(disk_bytes=disk_bytes)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return PerformanceRecord(disk_bytes=disk_bytes)

    phases = payload.get("phases") or {}
    totals = payload.get("totals") or {}
    usage = payload.get("llm_usage") or {}
    return PerformanceRecord(
        preprocessing_seconds=float(
            phases.get("preprocessing_seconds", 0.0) or 0.0,
        ),
        analysis_seconds=float(
            phases.get("analysis_seconds", 0.0) or 0.0,
        ),
        llm_calls=int(usage.get("calls", 0) or 0),
        tool_calls=int(totals.get("tool_calls", 0) or 0),
        prompt_tokens=int(usage.get("prompt_tokens", 0) or 0),
        completion_tokens=int(usage.get("completion_tokens", 0) or 0),
        total_tokens=int(usage.get("total_tokens", 0) or 0),
        cached_prompt_tokens=int(usage.get("cached_prompt_tokens", 0) or 0),
        reasoning_tokens=int(usage.get("reasoning_tokens", 0) or 0),
        failed_calls=int(usage.get("failed_calls", 0) or 0),
        disk_bytes=disk_bytes,
    )


def _configured_model() -> str:
    """Return the model the case subprocess will run under.

    ``load_llm_config`` reads the ``.env`` file exclusively, so an exported
    environment variable is never what a case uses. Reading one here compared the
    recorded model against a value nothing sets, so the guard below never fired and
    switching models silently reused the previous model's results.
    """
    from dotenv import dotenv_values

    env_path = Path(".env")
    if not env_path.is_file():
        return ""
    return (dotenv_values(env_path).get("VDENTIFY_LLM_MODEL") or "").strip()


def run_case(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    vdentify_command: Sequence[str] = ("vdentify",),
    force: bool = False,
    skip_preprocessing: bool = False,
    rerun_analysis: bool = False,
    preprocess_only: bool = False,
    runtime: CaseRuntime | None = None,
) -> RunRecord:
    """Run one case using the model and endpoint configured in ``.env``."""
    if force and (skip_preprocessing or rerun_analysis):
        msg = "force cannot be combined with another run mode"
        raise ValueError(msg)
    if skip_preprocessing and rerun_analysis:
        msg = "skip_preprocessing and rerun_analysis cannot be used together"
        raise ValueError(
            msg,
        )
    if preprocess_only and skip_preprocessing:
        msg = "preprocess_only and skip_preprocessing cannot be used together"
        raise ValueError(msg)
    build_dir = workspace.case_build_dir(case.case_id)
    before = build_dir / "before"
    after = build_dir / "after"
    run_dir = workspace.case_run_dir(case.case_id)
    analysis_dir = run_dir / "analysis"
    record_path = run_dir / "run.json"
    report_path = run_dir / "report.json"
    existing_record: RunRecord | None = None
    if record_path.is_file():
        existing_record = RunRecord.model_validate_json(
            record_path.read_text(encoding="utf-8"),
        )
    build_record_path = build_dir / "build.json"
    oracle_path = build_dir / "oracle.json"
    build_record = (
        BuildRecord.model_validate_json(build_record_path.read_text(encoding="utf-8"))
        if build_record_path.is_file()
        else None
    )
    if (
        build_record is None
        or not build_record.ok
        or not before.is_file()
        or not after.is_file()
        or not oracle_path.is_file()
    ):
        run_dir.mkdir(parents=True, exist_ok=True)
        record = RunRecord(
            case_id=case.case_id,
            platform=case.platform,
            status="missing_build",
            exit_code=1,
            detail="validated build artifacts or oracle are missing",
        )
        record_path.write_text(
            record.model_dump_json(indent=2) + "\n", encoding="utf-8",
        )
        return record

    # A completed run was reused whatever had changed since, so switching the
    # model and re-running the benchmark silently reported the previous model's
    # results. The record already carries the model it ran under; comparing it
    # against the configured one makes a model change a re-run rather than a
    # cache hit. An empty value on either side means "unknown", which is not
    # evidence of a mismatch.
    configured_model = _configured_model()
    model_changed = bool(
        configured_model
        and existing_record is not None
        and existing_record.model
        and existing_record.model != configured_model,
    )
    if model_changed and existing_record is not None:
        logger.info(
            "Re-running %s: recorded model %s differs from configured %s",
            case.case_id,
            existing_record.model,
            configured_model,
        )
    # The same reasoning applies to the binaries themselves. Preprocessing
    # artifacts describe the pair they were produced from, and nothing in their
    # file names says which pair that was, so rebuilding the binaries leaves a
    # directory that reads as complete while describing binaries that no longer
    # exist. Measured: after one rebuild, seven of ten cases carried artifacts
    # whose recorded input hashes no longer matched their built binaries. The
    # manifest already records those hashes; this consults them.
    binaries_match = manifest_matches_binaries(run_dir, before, after)
    if not binaries_match and record_path.is_file():
        logger.info(
            "Re-preprocessing %s: artifacts do not describe the built binaries",
            case.case_id,
        )
    if (
        existing_record is not None
        and existing_record.status == "complete"
        and not force
        and not skip_preprocessing
        and not rerun_analysis
        and not model_changed
        and binaries_match
    ):
        logger.info("Skipping completed case %s", case.case_id)
        return existing_record

    artifacts = PreprocessingArtifacts(run_dir)
    if force:
        logger.info(
            "Force rebuilding preprocessing artifacts for case %s",
            case.case_id,
        )
        undeletable = _discard_directory(run_dir)
        if undeletable:
            # Everything that survives is foreign-owned, which is the one cause this
            # can address. Reclaim once and repeat the removal; a survivor after that
            # is a real failure and is reported as before.
            _reclaim_directory(run_dir)
            undeletable = _discard_directory(run_dir)
        if undeletable:
            record = RunRecord(
                case_id=case.case_id,
                platform=case.platform,
                status="pipeline_error",
                exit_code=1,
                detail=(
                    "cannot rebuild: "
                    f"{len(undeletable)} artifact(s) survived the force clean, "
                    f"starting with {undeletable[0]}"
                ),
            )
            run_dir.mkdir(parents=True, exist_ok=True)
            record_path.write_text(
                record.model_dump_json(indent=2) + "\n", encoding="utf-8",
            )
            return record
        preprocessing_ready = False
    else:
        try:
            preprocessing_ready = artifacts.is_complete() and binaries_match
        except RuntimeError as error:
            logger.warning(
                "Cannot reuse preprocessing artifacts for %s: %s",
                case.case_id,
                error,
            )
            preprocessing_ready = False

        if (
            existing_record is not None
            and existing_record.status == "complete"
            and preprocessing_ready
            and (skip_preprocessing or rerun_analysis)
        ):
            shutil.rmtree(analysis_dir, ignore_errors=True)
            report_path.unlink(missing_ok=True)
            record_path.unlink(missing_ok=True)
        elif (
            existing_record is not None
            and existing_record.status == "complete"
            and not preprocessing_ready
        ):
            shutil.rmtree(run_dir, ignore_errors=True)
    if skip_preprocessing and not preprocessing_ready:
        record = RunRecord(
            case_id=case.case_id,
            platform=case.platform,
            status="pipeline_error",
            exit_code=1,
            detail="--skip-preprocessing requested but artifacts are incomplete",
        )
        run_dir.mkdir(parents=True, exist_ok=True)
        record_path.write_text(
            record.model_dump_json(indent=2) + "\n", encoding="utf-8",
        )
        return record
    run_dir.mkdir(parents=True, exist_ok=True)
    analysis_dir.mkdir(parents=True, exist_ok=True)

    command = [
        *vdentify_command,
        "--before",
        str(before),
        "--after",
        str(after),
        "--output",
        str(analysis_dir),
        "--artifacts-dir",
        str(run_dir),
        "--start-servers",
        "--output-json",
        str(report_path),
    ]
    if preprocessing_ready or skip_preprocessing:
        command.append("--skip-preprocessing")
        if preprocessing_ready:
            logger.info("Reusing preprocessing artifacts for case %s", case.case_id)
    if preprocess_only:
        # Build artifacts and stop. Combined with --skip-preprocessing above -- which
        # happens when the artifacts are already complete -- vDentify does neither
        # half and exits, which is the correct no-op for an already-preprocessed case.
        command.append("--preprocess-only")
    process_env = os.environ.copy()
    if runtime is not None:
        command.extend([
            "--compose-project-name",
            runtime.compose_project,
            "--mcp-diff-port",
            str(runtime.diff_port),
            "--mcp-binql-port",
            str(runtime.binql_port),
        ])
        process_env.update({
            "VDENTIFY_PREPROCESS_MEMORY_MB": str(runtime.preprocess_memory_mb),
            "VDENTIFY_CODEQL_RAM_MB": str(runtime.codeql_ram_mb),
            "VDENTIFY_CODEQL_DISK_CACHE_MB": str(
                runtime.codeql_disk_cache_mb,
            ),
        })
    started = time.monotonic()
    execution_error = ""
    try:
        with (run_dir / "analysis.log").open("w", encoding="utf-8") as log:
            log.write(f"$ {' '.join(command)}\n\n")
            log.flush()
            try:
                completed = subprocess.run(
                    command,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                    env=process_env,
                )
            except OSError as error:
                execution_error = f"{type(error).__name__}: {error}"
                log.write(f"\nBenchmark runner error: {execution_error}\n")
                completed = subprocess.CompletedProcess(command, 127)
    finally:
        if runtime is not None:
            stop_mcp_servers(project_name=runtime.compose_project)
    duration = time.monotonic() - started
    metrics_path = analysis_dir / "analysis-metrics.json"
    model = ""
    if metrics_path.is_file():
        with contextlib.suppress(OSError, ValueError):
            model = str(json.loads(metrics_path.read_text(encoding="utf-8")).get("model") or "")
    try:
        preprocessing_success = artifacts.is_complete()
    except RuntimeError:
        logger.exception("Invalid preprocessing artifacts for %s", case.case_id)
        preprocessing_success = False
    binary_diff_success = (
        artifacts.diff_file.is_file() and artifacts.diff_file.stat().st_size > 0
    )
    # A preprocess-only pass exits before analysis, so it writes no report and
    # requiring one would report every such case as a failure.
    ok = completed.returncode == 0 and preprocessing_success
    if not preprocess_only:
        ok = ok and report_path.is_file()
    if ok:
        status: RunStatus = "preprocessed" if preprocess_only else "complete"
    else:
        status = "pipeline_error"
    record = RunRecord(
        case_id=case.case_id,
        platform=case.platform,
        status=status,
        exit_code=completed.returncode,
        model=model,
        duration_seconds=duration,
        detail=(
            ""
            if ok
            else execution_error or f"vDentify exited {completed.returncode}"
        ),
        preprocessing_success=preprocessing_success,
        binary_diff_success=binary_diff_success,
        performance=_performance(metrics_path, _directory_size(run_dir)),
    )
    record_path.write_text(record.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return record


def run_cases(
    workspace: BenchmarkWorkspace,
    cases: Sequence[BenchmarkCase],
    *,
    jobs: int = 1,
    mcp_base_port: int = 18891,
    vdentify_command: Sequence[str] = ("vdentify",),
    force: bool = False,
    skip_preprocessing: bool = False,
    rerun_analysis: bool = False,
    preprocess_only: bool = False,
    case_memory_mb: int = 0,
) -> tuple[RunRecord, ...]:
    """Run cases concurrently with isolated Compose projects and MCP ports."""
    if jobs < 1:
        msg = "benchmark run jobs must be at least 1"
        raise ValueError(msg)
    if not cases:
        return ()
    # The slot number alone is not unique across processes: two benchmark runs
    # on one machine both claim slot 0 and each stops the other's containers.
    # The workspace is what distinguishes them, so its identity joins the name.
    project_prefix = (
        "vdentify-benchmark-"
        + hashlib.sha256(str(workspace.root.resolve()).encode("utf-8")).hexdigest()[:8]
    )
    active_jobs = min(jobs, len(cases))
    for slot in range(active_jobs):
        stop_mcp_servers(project_name=f"{project_prefix}-{slot}")
    _validate_ports(mcp_base_port, active_jobs)
    case_memory_mb, codeql_ram_mb, codeql_disk_cache_mb = _case_resources(
        workspace,
        active_jobs,
        case_memory_mb=case_memory_mb,
    )
    slots: queue.Queue[int] = queue.Queue()
    for slot in range(active_jobs):
        slots.put(slot)

    logger.info(
        "Running %d cases with concurrency=%d, memory=%d MiB/case, "
        "CodeQL RAM=%d MiB/case, MCP memory=%d MiB/container",
        len(cases),
        active_jobs,
        case_memory_mb,
        codeql_ram_mb,
        case_memory_mb // 2,
    )

    def execute_case(case: BenchmarkCase) -> RunRecord:
        slot = slots.get()
        runtime = CaseRuntime(
            compose_project=f"{project_prefix}-{slot}",
            diff_port=mcp_base_port + slot * 2,
            binql_port=mcp_base_port + slot * 2 + 1,
            preprocess_memory_mb=case_memory_mb,
            codeql_ram_mb=codeql_ram_mb,
            codeql_disk_cache_mb=codeql_disk_cache_mb,
        )
        try:
            stop_mcp_servers(project_name=runtime.compose_project)
            logger.info(
                "Running case %s in slot %d (MCP %d/%d)",
                case.case_id,
                slot,
                runtime.diff_port,
                runtime.binql_port,
            )
            return run_case(
                workspace,
                case,
                vdentify_command=vdentify_command,
                force=force,
                skip_preprocessing=skip_preprocessing,
                preprocess_only=preprocess_only,
                rerun_analysis=rerun_analysis,
                runtime=runtime,
            )
        finally:
            slots.put(slot)

    executor = ThreadPoolExecutor(max_workers=active_jobs)
    futures = [executor.submit(execute_case, case) for case in cases]
    try:
        return tuple(future.result() for future in futures)
    except KeyboardInterrupt:
        # Shutting down first would join workers that are blocked on a
        # container, so nothing moves until that container finishes on its own
        # — which is how an abandoned run kept writing for over an hour. Drop
        # the queued cases, then take the containers away so the blocked
        # workers return.
        for future in futures:
            future.cancel()
        for case in cases:
            stop_preprocess_containers(workspace.case_run_dir(case.case_id))
        raise
    finally:
        executor.shutdown(wait=True)
