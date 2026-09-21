import json
import threading
from pathlib import Path

import pytest

from vdentify.benchmark.models import BenchmarkCase, BuildRecord, RunRecord
from vdentify.benchmark.runner import (
    CaseRuntime,
    _case_resources,
    _performance,
    run_case,
    run_cases,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace
from vdentify.preprocessing.cache import write_cache_manifest


def _write_cache_manifest(run_dir: Path, before: Path, after: Path) -> None:
    """Record the manifest a real preprocessing pass leaves behind.

    run_case reuses artifacts only when this says they describe the binaries on
    disk, so a test asserting reuse has to have one -- otherwise it passes on the
    absence of evidence rather than on the behaviour it names.
    """
    write_cache_manifest(run_dir, before, after)



def _case() -> BenchmarkCase:
    return BenchmarkCase(
        case_id="a" * 16,
        challenge_id="b" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="c" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )


def test_run_stage_supports_parallel_processes(monkeypatch, tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    cases = tuple(_case().model_copy(update={"case_id": str(index) * 16}) for index in range(4))
    active: set[str] = set()
    observed: list[tuple[str, int, int]] = []
    lock = threading.Lock()

    monkeypatch.setattr(
        "vdentify.benchmark.runner._validate_ports", lambda *_args: None,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.runner._case_resources",
        lambda *_args, **_kwargs: (4096, 2867, 1024),
    )
    monkeypatch.setattr(
        "vdentify.benchmark.runner.stop_mcp_servers", lambda **_kwargs: True,
    )

    def fake_run_case(_workspace, case, *, runtime, **_kwargs):
        with lock:
            assert runtime.compose_project not in active
            active.add(runtime.compose_project)
            observed.append((runtime.compose_project, runtime.diff_port, runtime.binql_port))
        with lock:
            active.remove(runtime.compose_project)
        return RunRecord(case_id=case.case_id, status="complete", exit_code=0)

    monkeypatch.setattr("vdentify.benchmark.runner.run_case", fake_run_case)
    records = run_cases(workspace, cases, jobs=2)

    assert [record.case_id for record in records] == [case.case_id for case in cases]
    # The project name carries a workspace fingerprint: the slot number alone is
    # not unique across processes, so two benchmark runs on one machine both
    # claimed slot 0 and each stopped the other's containers.
    projects = {item[0] for item in observed}
    assert len(projects) == 2
    assert all(project.startswith("vdentify-benchmark-") for project in projects)
    assert {project.rsplit("-", 1)[1] for project in projects} == {"0", "1"}
    assert len({project.rsplit("-", 1)[0] for project in projects}) == 1
    assert len({item[1:] for item in observed}) == 2


def test_codeql_gets_the_whole_lane_not_a_fraction(
    monkeypatch, tmp_path: Path,
) -> None:
    """A 6 GiB lane must give CodeQL 6 GiB.

    IDA export finishes before the CodeQL build starts, so halving the lane would
    cap CodeQL at half the container it runs inside for no benefit.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    monkeypatch.setattr(
        "vdentify.benchmark.runner._docker_memory_mb", lambda: 24_000,
    )

    derived_memory, derived_codeql, _ = _case_resources(workspace, jobs=2)
    assert (derived_memory, derived_codeql) == (10_800, 10_800)

    stated_memory, stated_codeql, _ = _case_resources(
        workspace, jobs=16, case_memory_mb=6144,
    )
    assert (stated_memory, stated_codeql) == (6144, 6144)


def test_lane_below_the_floor_is_rejected(monkeypatch, tmp_path: Path) -> None:
    """Derivation shrinks with lane count, so 32 lanes on 24 GiB starve."""
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    monkeypatch.setattr(
        "vdentify.benchmark.runner._docker_memory_mb", lambda: 24_000,
    )

    with pytest.raises(ValueError, match="below the 4096 MiB floor"):
        _case_resources(workspace, jobs=32)

    with pytest.raises(ValueError, match="below the 4096 MiB floor"):
        _case_resources(workspace, jobs=1, case_memory_mb=2048)


def test_runner_reads_full_pipeline_metrics(tmp_path: Path) -> None:
    metrics = tmp_path / "analysis-metrics.json"
    metrics.write_text(
        json.dumps(
            {
                "phases": {
                    "preprocessing_seconds": 12.5,
                    "analysis_seconds": 8.25,
                },
                "totals": {"tool_calls": 7},
                "llm_usage": {
                    "calls": 4,
                    "prompt_tokens": 100,
                    "completion_tokens": 25,
                    "total_tokens": 125,
                },
            },
        ),
        encoding="utf-8",
    )

    performance = _performance(metrics, disk_bytes=4096)

    assert performance.preprocessing_seconds == 12.5
    assert performance.analysis_seconds == 8.25
    assert performance.tool_calls == 7
    assert performance.total_tokens == 125


def test_runner_requires_oracle_and_successful_build_record(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )

    record = run_case(workspace, case)

    assert record.status == "missing_build"
    assert (workspace.case_run_dir(case.case_id) / "run.json").is_file()


def test_run_case_passes_isolated_endpoints_and_resource_budget(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)

    def fake_subprocess(command, **kwargs):
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )
    stopped: list[str] = []
    def stop_case_servers(*, project_name: str) -> bool:
        stopped.append(project_name)
        return True

    monkeypatch.setattr(
        "vdentify.benchmark.runner.stop_mcp_servers",
        stop_case_servers,
    )
    runtime = CaseRuntime(
        compose_project="vdentify-benchmark-3",
        diff_port=19007,
        binql_port=19008,
        preprocess_memory_mb=8192,
        codeql_ram_mb=5734,
        codeql_disk_cache_mb=4096,
    )

    record = run_case(workspace, case, runtime=runtime)

    assert record.status == "complete"
    first_line = (run_dir / "analysis.log").read_text(encoding="utf-8").splitlines()[0]
    assert "--compose-project-name vdentify-benchmark-3" in first_line
    assert "--mcp-diff-port 19007" in first_line
    assert "--mcp-binql-port 19008" in first_line
    assert "--audit-all" not in first_line
    assert stopped == ["vdentify-benchmark-3"]


def test_run_case_skips_completed_analysis_by_default(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        RunRecord(
            case_id=case.case_id,
            status="complete",
            exit_code=0,
        ).model_dump_json(),
        encoding="utf-8",
    )
    preserved = run_dir / "codeql-db" / "sentinel"
    preserved.parent.mkdir()
    preserved.write_text("keep", encoding="utf-8")
    _write_cache_manifest(run_dir, build_dir / "before", build_dir / "after")
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )

    record = run_case(workspace, case)

    assert record.status == "complete"
    assert preserved.read_text(encoding="utf-8") == "keep"


def test_run_case_reruns_completed_analysis_with_skip_preprocessing(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        RunRecord(
            case_id=case.case_id,
            status="complete",
            exit_code=0,
        ).model_dump_json(),
        encoding="utf-8",
    )
    preserved = run_dir / "codeql-db" / "sentinel"
    preserved.parent.mkdir()
    preserved.write_text("keep", encoding="utf-8")
    _write_cache_manifest(run_dir, build_dir / "before", build_dir / "after")
    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )

    record = run_case(workspace, case, skip_preprocessing=True)

    assert record.status == "complete"
    assert "--skip-preprocessing" in commands[0]
    assert preserved.read_text(encoding="utf-8") == "keep"


def test_run_case_reruns_analysis_and_rebuilds_incomplete_preprocessing(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        RunRecord(
            case_id=case.case_id,
            status="complete",
            exit_code=0,
        ).model_dump_json(),
        encoding="utf-8",
    )
    commands: list[list[str]] = []
    completeness = iter([False, True])

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: next(completeness),
    )

    record = run_case(workspace, case, rerun_analysis=True)

    assert record.status == "complete"
    assert "--skip-preprocessing" not in commands[0]


def test_run_case_force_rebuilds_preprocessing(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    preserved = run_dir / "codeql-db" / "sentinel"
    preserved.parent.mkdir(parents=True)
    preserved.write_text("stale", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )

    record = run_case(workspace, case, force=True)

    assert record.status == "complete"
    assert "--skip-preprocessing" not in commands[0]
    assert not preserved.exists()


def test_interrupting_a_batch_takes_away_the_containers_it_left_running(
    monkeypatch, tmp_path: Path,
) -> None:
    """A worker blocked on ``docker run`` never sees the interrupt itself.

    Joining the pool first would wait for that container to finish on its own,
    so the containers have to go before the shutdown.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    stopped: list[Path] = []

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("vdentify.benchmark.runner.run_case", interrupted)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.stop_mcp_servers",
        lambda **_kwargs: True,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.runner.stop_preprocess_containers",
        lambda output_dir: stopped.append(output_dir) or (),
    )

    with pytest.raises(KeyboardInterrupt):
        run_cases(workspace, [case], jobs=1)

    assert stopped == [workspace.case_run_dir(case.case_id)]


def test_force_reports_artifacts_it_cannot_delete_instead_of_rebuilding_over_them(
    monkeypatch, tmp_path: Path,
) -> None:
    """A container writes artifacts as another account; the rebuild must stop.

    Removal is not all-or-nothing when part of the tree is foreign-owned, so
    proceeding would preprocess into a directory that is part old and part
    gone.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    sealed = run_dir / "codeql-db"
    sealed.mkdir(parents=True)
    (sealed / "sentinel").write_text("stale", encoding="utf-8")
    sealed.chmod(0o500)
    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    try:
        record = run_case(workspace, case, force=True)
    finally:
        sealed.chmod(0o700)

    assert record.status == "pipeline_error"
    assert "survived the force clean" in record.detail
    # One reclaim is attempted, because foreign ownership is the cause this can
    # address, and it is the only command: preprocessing must not start over a
    # directory that is part old and part gone.
    assert [command[0] for command in commands] == ["docker"]
    # The image runs the preprocessor, so the entrypoint has to be replaced or the
    # arguments arrive as its command line and it exits on them without chowning.
    assert commands[0][commands[0].index("--entrypoint") + 1] == "chown"
    assert not any("--before" in command for command in commands)


def test_force_reclaims_container_owned_artifacts_and_rebuilds(
    monkeypatch, tmp_path: Path,
) -> None:
    """The measured failure this reclaim exists for.

    Preprocessing runs in a container as root and writes into the bind-mounted run
    directory, so the directories holding the artifacts belong to root and the host
    account cannot unlink what is inside them. One run of --force failed all eight
    cases that had ever been preprocessed, each naming the same CodeQL page dump.
    Handing ownership back with the privileges that took it lets the removal proceed.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    sealed = run_dir / "codeql-db"
    sealed.mkdir(parents=True)
    (sealed / "sentinel").write_text("stale", encoding="utf-8")
    sealed.chmod(0o500)
    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        # Stand in for the container: the reclaim is what makes the tree writable.
        if "--entrypoint" in command and "chown" in command:
            sealed.chmod(0o700)
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    try:
        record = run_case(workspace, case, force=True)
    finally:
        if sealed.exists():
            sealed.chmod(0o700)

    assert "survived the force clean" not in record.detail
    assert not sealed.exists()
    # Reclaim first, then the preprocessing the force clean was making room for.
    assert commands[0][commands[0].index("--entrypoint") + 1] == "chown"
    assert any("--before" in command for command in commands)


def test_run_case_preprocesses_when_artifacts_are_incomplete(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    commands: list[list[str]] = []
    completeness = iter([False, True])

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: next(completeness),
    )

    record = run_case(workspace, case)

    assert record.status == "complete"
    assert "--skip-preprocessing" not in commands[0]


def test_preprocess_only_stops_before_analysis_without_reporting_failure(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "before").write_bytes(b"before")
    (build_dir / "after").write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    commands: list[list[str]] = []
    completeness = iter([False, True])

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        # A --preprocess-only pass exits before analysis, so it writes the diff
        # but no report. Requiring one would call every such case a failure.
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: next(completeness),
    )

    record = run_case(workspace, case, preprocess_only=True)

    assert record.status == "preprocessed"
    assert record.preprocessing_success
    assert not (run_dir / "report.json").is_file()
    assert "--preprocess-only" in commands[0]


def test_preprocess_only_rejects_skip_preprocessing(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    with pytest.raises(ValueError, match="preprocess_only and skip_preprocessing"):
        run_case(
            workspace, _case(), preprocess_only=True, skip_preprocessing=True,
        )


def test_rebuilt_binaries_are_not_analysed_with_the_previous_artifacts(
    monkeypatch, tmp_path: Path,
) -> None:
    """A completed case whose binaries changed must not be skipped.

    Preprocessing artifacts describe the pair they were produced from and nothing
    in their names says which pair that was, so a rebuild leaves a directory that
    reads as complete while describing binaries that no longer exist.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    before = build_dir / "before"
    after = build_dir / "after"
    before.write_bytes(b"before")
    after.write_bytes(b"after")
    (build_dir / "oracle.json").write_text("{}", encoding="utf-8")
    (build_dir / "build.json").write_text(
        BuildRecord(case_id=case.case_id, ok=True).model_dump_json(),
        encoding="utf-8",
    )
    run_dir = workspace.case_run_dir(case.case_id)
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        RunRecord(
            case_id=case.case_id, status="complete", exit_code=0,
        ).model_dump_json(),
        encoding="utf-8",
    )
    write_cache_manifest(run_dir, before, after)
    # The rebuild: same paths, different contents.
    before.write_bytes(b"before-rebuilt")
    after.write_bytes(b"after-rebuilt")

    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        (run_dir / "diff.BinDiff").write_bytes(b"diff")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("vdentify.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "vdentify.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )

    record = run_case(workspace, case)

    # It ran rather than returning the recorded result, and it preprocessed
    # rather than reusing artifacts belonging to the previous binaries.
    assert commands, "a rebuilt case was skipped as already complete"
    assert "--skip-preprocessing" not in commands[0]
    assert record.status == "complete"


class TestConfiguredModelSource:
    """Where the cache guard reads the model it compares a recorded run against."""

    @staticmethod
    def _configured(tmp_path, monkeypatch, env_text=None):
        from vdentify.benchmark.runner import _configured_model

        monkeypatch.chdir(tmp_path)
        if env_text is not None:
            (tmp_path / ".env").write_text(env_text, encoding="utf-8")
        return _configured_model()

    def test_the_model_comes_from_the_env_file_the_case_will_read(
        self, tmp_path, monkeypatch,
    ):
        """load_llm_config reads .env exclusively, so the file is the only source.

        Reading an exported variable compared the recorded model against a value
        nothing sets, so the guard never fired and switching models silently
        reused the previous model's results.
        """
        monkeypatch.setenv("VDENTIFY_LLM_MODEL", "exported-model")

        assert self._configured(
            tmp_path, monkeypatch, "VDENTIFY_LLM_MODEL=model-from-env-file\n",
        ) == "model-from-env-file"

    def test_an_exported_variable_alone_names_no_model(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VDENTIFY_LLM_MODEL", "exported-model")

        assert self._configured(tmp_path, monkeypatch) == ""
