"""Run-stage plumbing tests.

The benchmark drives ``patchpoc`` as a subprocess, so a flag it passes that the
real CLI does not accept would only surface at run time, after an expensive
build. These tests capture the argv the stage produces and feed it back through
the real ``build_parser()``, so the two stay in step.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from patchpoc.benchmark.models import BenchmarkCase
from patchpoc.benchmark.stages import (
    StageError,
    preprocess_case,
    run_trial,
    trials_for_split,
)
from patchpoc.benchmark.workspace import BenchmarkWorkspace
from patchpoc.cli import build_parser

CASE_ID = "0123456789abcdef"


@pytest.fixture
def case() -> BenchmarkCase:
    return BenchmarkCase(
        case_id=CASE_ID,
        project="example",
        repo_url="https://github.com/example/lib",
        fix_commit="a" * 40,
        parent_commit="b" * 40,
        fuzz_target="parse_fuzzer",
        language="c",
        arvo_local_ids=(1,),
        source_diff_sha256="sha256:" + "c" * 64,
    )


@pytest.fixture
def workspace(tmp_path: Path, case: BenchmarkCase) -> BenchmarkWorkspace:
    space = BenchmarkWorkspace(tmp_path / "bench")
    space.ensure()
    build_dir = space.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "before").write_bytes(b"\x7fELF-before")
    (build_dir / "after").write_bytes(b"\x7fELF-after")
    return space


def make_stub(tmp_path: Path, *, produce_report: bool = True, exit_code: int = 0) -> Path:
    """A fake ``patchpoc`` that records its argv and writes plausible outputs."""
    argv_log = tmp_path / "argv.jsonl"
    script = tmp_path / "fake-patchpoc"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys, pathlib\n"
        f"log = pathlib.Path({str(argv_log)!r})\n"
        "with log.open('a') as handle:\n"
        "    handle.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "args = sys.argv[1:]\n"
        "def value(name):\n"
        "    return args[args.index(name) + 1] if name in args else None\n"
        "artifacts = value('--artifacts-dir')\n"
        "if '--preprocess-only' in args:\n"
        "    root = pathlib.Path(artifacts)\n"
        "    for side in ('before', 'after'):\n"
        "        d = root / 'inputs' / side\n"
        "        d.mkdir(parents=True, exist_ok=True)\n"
        "        (d / (side + '.BinExport')).write_text('export')\n"
        "    db = root / 'codeql-db' / 'db-binary'\n"
        "    db.mkdir(parents=True, exist_ok=True)\n"
        "    (db / 'binary.dbscheme').write_text('scheme')\n"
        "    (root / 'codeql-db' / 'codeql-database.yml').write_text('db: 1')\n"
        "    (root / 'diff.BinDiff').write_text('diff')\n"
        f"elif {produce_report!r}:\n"
        "    out = pathlib.Path(value('--output'))\n"
        "    out.mkdir(parents=True, exist_ok=True)\n"
        "    (out / 'diff-candidates.json').write_text('{}')\n"
        "    report = value('--output-json')\n"
        "    pathlib.Path(report).write_text('{}')\n"
        f"sys.exit({exit_code})\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def recorded_argv(tmp_path: Path) -> list[list[str]]:
    log = tmp_path / "argv.jsonl"
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


# --- Flag compatibility with the real CLI ---


def test_preprocess_invocation_parses_under_the_real_cli(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    assert preprocess_case(workspace, case, patchpoc_command=(str(stub),))

    (argv,) = recorded_argv(tmp_path)
    args = build_parser().parse_args(argv)
    assert args.preprocess_only
    assert args.artifacts_dir == workspace.case_artifacts_dir(case.case_id)


def test_trial_invocation_parses_under_the_real_cli(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    _, ok, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
        count=7,
    )
    assert ok

    (argv,) = recorded_argv(tmp_path)
    args = build_parser().parse_args(argv)
    assert args.skip_preprocessing
    assert args.count == 7
    assert args.artifacts_dir == workspace.case_artifacts_dir(case.case_id)
    assert args.output == workspace.trial_dir("model-x", case.case_id, 0)


# --- Artifact sharing and state separation ---


def test_the_trial_selects_the_model_rather_than_inheriting_it(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    """Without this the run is served by whatever .env holds, and a DeepSeek run
    could be reported under a Claude label with nothing downstream to catch it."""
    stub = make_stub(tmp_path)
    run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="claude-opus-5",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    (argv,) = recorded_argv(tmp_path)
    assert "--model" in argv
    assert argv[argv.index("--model") + 1] == "claude-opus-5"
    assert build_parser().parse_args(argv).model == "claude-opus-5"


def test_every_trial_rebinds_the_mcp_mount_to_its_own_case(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    """The MCP servers bind one host directory at /data/output.

    Without --start-servers they keep whichever directory they were last started
    with, so every case after the first would be analysed against another case's
    binaries while being scored against its own oracle.
    """
    stub = make_stub(tmp_path)
    run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    (argv,) = recorded_argv(tmp_path)
    assert "--start-servers" in argv
    assert build_parser().parse_args(argv).start_servers


def test_every_trial_shares_one_artifacts_directory(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    for trial_index in range(trials_for_split("gold")):
        run_trial(
            workspace,
            case,
            split="gold",
            model_identifier="model-x",
            trial_index=trial_index,
            patchpoc_command=(str(stub),),
        )

    invocations = recorded_argv(tmp_path)
    assert len(invocations) == 3

    artifact_dirs = {
        argv[argv.index("--artifacts-dir") + 1] for argv in invocations
    }
    output_dirs = {argv[argv.index("--output") + 1] for argv in invocations}
    assert len(artifact_dirs) == 1
    assert len(output_dirs) == 3


def test_trial_output_never_lands_in_the_artifacts_directory(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    trial_dir, _, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    artifacts = workspace.case_artifacts_dir(case.case_id)
    assert (trial_dir / "report.json").is_file()
    assert not (artifacts / "report.json").exists()
    assert not (artifacts / "diff-candidates.json").exists()


def test_each_trial_records_its_own_provenance(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    trial_dir, _, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    provenance = json.loads((trial_dir / "provenance.json").read_text())
    assert provenance["model_identifier"] == "model-x"
    assert provenance["created_at"]
    assert "patchpoc_commit" in provenance


# --- Idempotence and failure handling ---


def test_a_completed_trial_is_not_repeated(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    for _ in range(2):
        run_trial(
            workspace,
            case,
            split="gold",
            model_identifier="model-x",
            trial_index=0,
            patchpoc_command=(str(stub),),
        )
    assert len(recorded_argv(tmp_path)) == 1


def test_force_re_runs_a_completed_trial(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    for force in (False, True):
        run_trial(
            workspace,
            case,
            split="gold",
            model_identifier="model-x",
            trial_index=0,
            patchpoc_command=(str(stub),),
            force=force,
        )
    assert len(recorded_argv(tmp_path)) == 2


def test_existing_preprocessing_artifacts_are_reused(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    assert preprocess_case(workspace, case, patchpoc_command=(str(stub),))
    assert preprocess_case(workspace, case, patchpoc_command=(str(stub),))
    assert len(recorded_argv(tmp_path)) == 1


def test_a_half_finished_preprocessing_directory_is_retried(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    """Preprocessing writes the BinDiff long before the CodeQL database.

    A run that dies in between leaves a directory that looks finished. Skipping
    the retry would surface the gap much later, as an obscure analysis failure.
    """
    artifacts = workspace.case_artifacts_dir(case.case_id)
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "diff.BinDiff").write_text("diff")

    stub = make_stub(tmp_path)
    assert preprocess_case(workspace, case, patchpoc_command=(str(stub),))
    assert len(recorded_argv(tmp_path)) == 1


def test_a_nonzero_exit_marks_the_trial_failed(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path, produce_report=False, exit_code=1)
    _, ok, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )
    assert not ok


def test_a_missing_report_marks_the_trial_failed(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path, produce_report=False, exit_code=0)
    _, ok, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )
    assert not ok


def test_preprocessing_without_built_binaries_is_refused(
    tmp_path: Path, case: BenchmarkCase
) -> None:
    empty = BenchmarkWorkspace(tmp_path / "empty")
    empty.ensure()
    with pytest.raises(StageError, match="no stripped binaries"):
        preprocess_case(empty, case)


def test_shared_artifacts_are_hashed_once_not_once_per_trial(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path, monkeypatch
) -> None:
    """A CodeQL database is gigabytes and identical across a case's trials."""
    from patchpoc.benchmark import stages

    artifacts = workspace.case_artifacts_dir(case.case_id)
    database = artifacts / "codeql-db"
    database.mkdir(parents=True)
    (database / "big.trap").write_bytes(b"x" * 4096)
    (artifacts / "diff.BinDiff").write_bytes(b"diff")

    walked: list[tuple[str, ...]] = []
    original = stages.hash_artifacts

    def counting_hash(paths):
        walked.append(tuple(sorted(paths)))
        return original(paths)

    monkeypatch.setattr(stages, "hash_artifacts", counting_hash)

    stub = make_stub(tmp_path)
    for trial_index in range(3):
        run_trial(
            workspace,
            case,
            split="gold",
            model_identifier="model-x",
            trial_index=trial_index,
            patchpoc_command=(str(stub),),
        )

    database_walks = [names for names in walked if "codeql-db" in names]
    assert len(database_walks) == 1, "the database was re-hashed for a later trial"
    assert (artifacts / "artifact-hashes.json").is_file()


def test_cached_artifact_hashes_are_reused_verbatim(
    workspace: BenchmarkWorkspace, case: BenchmarkCase
) -> None:
    from patchpoc.benchmark.stages import case_artifact_hashes

    artifacts = workspace.case_artifacts_dir(case.case_id)
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "diff.BinDiff").write_bytes(b"original")

    first = case_artifact_hashes(workspace, case)
    (artifacts / "diff.BinDiff").write_bytes(b"changed underneath")

    assert case_artifact_hashes(workspace, case) == first
    # Preprocessing re-running is what invalidates the cache.
    assert case_artifact_hashes(workspace, case, refresh=True) != first


def test_a_trial_still_records_its_own_report_digest(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    trial_dir, _, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    provenance = json.loads((trial_dir / "provenance.json").read_text())
    assert "report.json" in provenance["artifact_hashes"]


def test_each_trial_records_measured_disk_and_host_memory(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    trial_dir, _, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )

    resources = json.loads((trial_dir / "resources.json").read_text())
    assert resources["disk_bytes"] > 0
    assert resources["host_peak_rss_bytes"] >= 0


def test_every_planned_stage_is_reachable_from_the_cli() -> None:
    from patchpoc.benchmark.cli import build_parser as benchmark_parser

    parser = benchmark_parser()
    for stage in ("sync", "qualify", "build", "run", "evaluate", "report"):
        args = parser.parse_args(
            [stage, *(["--model", "m"] if stage in ("run", "evaluate", "report") else [])]
        )
        assert args.command == stage
        assert callable(args.handler)


def test_benchmark_cli_defaults_match_the_planned_split_sizes() -> None:
    from patchpoc.benchmark.cli import build_parser as benchmark_parser

    args = benchmark_parser().parse_args(["qualify"])
    assert args.gold_size == 100
    assert args.silver_size == 500


def test_directory_size_counts_only_regular_files(tmp_path: Path) -> None:
    from patchpoc.benchmark.stages import directory_size

    assert directory_size(tmp_path / "absent") == 0

    root = tmp_path / "tree"
    (root / "nested").mkdir(parents=True)
    (root / "a.bin").write_bytes(b"x" * 10)
    (root / "nested" / "b.bin").write_bytes(b"y" * 5)
    assert directory_size(root) == 15


def test_the_invocation_log_is_written_next_to_the_trial(
    workspace: BenchmarkWorkspace, case: BenchmarkCase, tmp_path: Path
) -> None:
    stub = make_stub(tmp_path)
    trial_dir, _, _ = run_trial(
        workspace,
        case,
        split="gold",
        model_identifier="model-x",
        trial_index=0,
        patchpoc_command=(str(stub),),
    )
    log = (trial_dir / "analysis.log").read_text()
    assert log.startswith("$ ")
    assert os.fspath(stub) in log
