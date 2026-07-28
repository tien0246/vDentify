import json
import threading
from pathlib import Path

from patchpoc.benchmark.models import BenchmarkCase, BuildRecord, RunRecord
from patchpoc.benchmark.runner import CaseRuntime, _performance, run_case, run_cases
from patchpoc.benchmark.workspace import BenchmarkWorkspace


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
        "patchpoc.benchmark.runner._validate_ports", lambda *_args: None
    )
    monkeypatch.setattr(
        "patchpoc.benchmark.runner._case_resources",
        lambda *_args: (4096, 2867, 1024),
    )
    monkeypatch.setattr(
        "patchpoc.benchmark.runner.stop_mcp_servers", lambda **_kwargs: True
    )

    def fake_run_case(_workspace, case, *, runtime, **_kwargs):
        with lock:
            assert runtime.compose_project not in active
            active.add(runtime.compose_project)
            observed.append((runtime.compose_project, runtime.diff_port, runtime.binql_port))
        with lock:
            active.remove(runtime.compose_project)
        return RunRecord(case_id=case.case_id, status="complete", exit_code=0)

    monkeypatch.setattr("patchpoc.benchmark.runner.run_case", fake_run_case)
    records = run_cases(workspace, cases, jobs=2)

    assert [record.case_id for record in records] == [case.case_id for case in cases]
    assert {item[0] for item in observed} == {
        "patchpoc-benchmark-0",
        "patchpoc-benchmark-1",
    }
    assert len({item[1:] for item in observed}) == 2


def test_runner_reads_full_pipeline_metrics(tmp_path: Path) -> None:
    metrics = tmp_path / "analysis-metrics.json"
    metrics.write_text(
        json.dumps(
            {
                "phases": {
                    "preprocessing_seconds": 12.5,
                    "analysis_seconds": 8.25,
                },
                "totals": {"tool_calls": 19},
                "llm_usage": {
                    "calls": 4,
                    "prompt_tokens": 100,
                    "completion_tokens": 25,
                    "total_tokens": 125,
                },
            }
        ),
        encoding="utf-8",
    )

    performance = _performance(metrics, disk_bytes=4096)

    assert performance.preprocessing_seconds == 12.5
    assert performance.analysis_seconds == 8.25
    assert performance.tool_calls == 19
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
    monkeypatch, tmp_path: Path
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

    monkeypatch.setattr("patchpoc.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "patchpoc.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )
    stopped: list[str] = []
    def stop_case_servers(*, project_name: str) -> bool:
        stopped.append(project_name)
        return True

    monkeypatch.setattr(
        "patchpoc.benchmark.runner.stop_mcp_servers",
        stop_case_servers,
    )
    runtime = CaseRuntime(
        compose_project="patchpoc-benchmark-3",
        diff_port=19007,
        binql_port=19008,
        preprocess_memory_mb=8192,
        codeql_ram_mb=5734,
        codeql_disk_cache_mb=4096,
    )

    record = run_case(workspace, case, runtime=runtime)

    assert record.status == "complete"
    first_line = (run_dir / "analysis.log").read_text(encoding="utf-8").splitlines()[0]
    assert "--compose-project-name patchpoc-benchmark-3" in first_line
    assert "--mcp-diff-port 19007" in first_line
    assert "--mcp-binql-port 19008" in first_line
    assert "--audit-all" not in first_line
    assert stopped == ["patchpoc-benchmark-3"]


def test_run_case_reruns_completed_analysis_and_reuses_preprocessing(
    monkeypatch, tmp_path: Path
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
    commands: list[list[str]] = []

    def fake_subprocess(command, **kwargs):
        commands.append(command)
        (run_dir / "report.json").write_text("{}", encoding="utf-8")
        return __import__("subprocess").CompletedProcess(command, 0)

    monkeypatch.setattr("patchpoc.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "patchpoc.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: True,
    )

    record = run_case(workspace, case)

    assert record.status == "complete"
    assert "--skip-preprocessing" in commands[0]
    assert commands[0][commands[0].index("--artifacts-dir") + 1] == str(run_dir)
    assert commands[0][commands[0].index("--output") + 1] == str(
        run_dir / "analysis"
    )
    assert preserved.read_text(encoding="utf-8") == "keep"


def test_run_case_preprocesses_when_artifacts_are_incomplete(
    monkeypatch, tmp_path: Path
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

    monkeypatch.setattr("patchpoc.benchmark.runner.subprocess.run", fake_subprocess)
    monkeypatch.setattr(
        "patchpoc.benchmark.runner.PreprocessingArtifacts.is_complete",
        lambda _self: next(completeness),
    )

    record = run_case(workspace, case)

    assert record.status == "complete"
    assert "--skip-preprocessing" not in commands[0]
