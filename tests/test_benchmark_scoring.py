from pathlib import Path
from types import SimpleNamespace

from vdentify.benchmark.build import CaseOracle
from vdentify.benchmark.models import (
    BenchmarkCase,
    CaseScore,
    DatasetSummary,
)
from vdentify.benchmark.oracle import BinaryOracle, FunctionRange, SectionDigest
from vdentify.benchmark.scoring import (
    ScoringError,
    _mean,
    _wilson_interval,
    evaluate,
    score_case,
    write_report,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace
from vdentify.cwe_taxonomy import get_cwe_taxonomy


def _oracle(case_id: str, function: str = "vulnerable") -> CaseOracle:
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=32,
        sha256="sha256:" + "a" * 64,
    )
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "b" * 64,
        text=section,
        functions=(FunctionRange(name=function, start=0x1000, end=0x1020),),
        line_map_size=1,
        changed_functions=(function,),
        source_language="c",
    )
    after = before.model_copy(update={"role": "after"})
    return CaseOracle(
        case_id=case_id,
        kind="vulnerability",
        vulnerability_id="example-001",
        expected_cwes=("CWE-787",),
        before=before,
        after=after,
    )


def _reported_finding(**overrides) -> SimpleNamespace:
    """One report finding carrying every field the scorer reads.

    ``_report_quality_score`` reads confidence, root cause, and the structured-evidence
    fields alongside the identity ones, so a fixture naming only the identity fields
    raised ``AttributeError`` from inside scoring. Defaults stand for "nothing recorded"
    so each test states only what it is about.
    """
    fields = {
        "function_name": "",
        "function_address": "",
        "cwe_id": "",
        "confidence": None,
        "root_cause": "",
        "call_chain": [],
        "edge_evidence": [],
        "ordered_evidence": [],
        "source_instruction_address": None,
        "sink_instruction_address": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _case(case_id: str = "1" * 16, kind: str = "vulnerability") -> BenchmarkCase:
    return BenchmarkCase(
        case_id=case_id,
        challenge_id="2" * 16,
        kind=kind,
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="3" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
        vulnerability_id="" if kind == "negative" else "example-001",
        expected_cwes=() if kind == "negative" else ("CWE-787",),
    )


def test_scoring_uses_function_and_cwe_evidence(monkeypatch, tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    workspace.case_build_dir(case.case_id).mkdir(parents=True)
    (workspace.case_build_dir(case.case_id) / "oracle.json").write_text(
        _oracle(case.case_id).model_dump_json(),
        encoding="utf-8",
    )
    (workspace.case_run_dir(case.case_id)).mkdir(parents=True)
    (workspace.case_run_dir(case.case_id) / "run.json").write_text(
        '{"case_id": "' + case.case_id + '", "status": "complete", "exit_code": 0}',
        encoding="utf-8",
    )
    report = SimpleNamespace(
        findings=[
            _reported_finding(
                function_name="vulnerable",
                function_address="0x1000",
                cwe_id="CWE-787",
            ),
        ],
        analysis_diagnostics=[],
    )
    candidates = SimpleNamespace(
        candidate_functions=[
            SimpleNamespace(
                primary_name="vulnerable",
                primary_address="0x1000",
                secondary_name="vulnerable",
                secondary_address="0x1000",
            ),
        ],
        unmatched_functions=[],
    )
    monkeypatch.setattr(
        "vdentify.benchmark.scoring._load_outputs",
        lambda *_: (report, candidates),
    )
    taxonomy = get_cwe_taxonomy()
    score = score_case(workspace, case, taxonomy)
    assert score.detected
    assert score.true_positive == 1
    assert score.cwe_true_positive == 1
    assert score.recall_at_1 == 1.0


def test_load_outputs_reads_isolated_analysis_artifacts(tmp_path: Path) -> None:
    from vdentify.benchmark.scoring import _load_outputs
    from vdentify.schemas.models import DiffCheckResult, VulnerabilityReport

    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case()
    run_dir = workspace.case_run_dir(case.case_id)
    analysis_dir = run_dir / "analysis"
    analysis_dir.mkdir(parents=True)
    report = VulnerabilityReport(
        executive_summary="No findings.",
        binary_info="Synthetic benchmark pair.",
        total_findings=0,
        findings=[],
        overall_risk_assessment="No supported risk.",
        recommendations=[],
    )
    candidates = DiffCheckResult(
        total_functions=0,
        candidate_functions=[],
        summary="No changed functions.",
    )
    (run_dir / "report.json").write_text(
        report.model_dump_json(),
        encoding="utf-8",
    )
    (analysis_dir / "diff-candidates.json").write_text(
        candidates.model_dump_json(),
        encoding="utf-8",
    )

    loaded_report, loaded_candidates = _load_outputs(workspace, case)

    assert loaded_report == report
    assert loaded_candidates == candidates


def test_negative_case_counts_reported_finding_as_false_positive(
    monkeypatch,
    tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case("4" * 16, "negative")
    workspace.case_build_dir(case.case_id).mkdir(parents=True)
    (workspace.case_build_dir(case.case_id) / "oracle.json").write_text(
        _oracle(case.case_id).model_copy(update={"kind": "negative"}).model_dump_json(),
        encoding="utf-8",
    )
    (workspace.case_run_dir(case.case_id)).mkdir(parents=True)
    (workspace.case_run_dir(case.case_id) / "run.json").write_text(
        '{"case_id": "' + case.case_id + '", "status": "complete", "exit_code": 0}',
        encoding="utf-8",
    )
    report = SimpleNamespace(
        findings=[
            _reported_finding(
                function_name="vulnerable",
                function_address="0x1000",
                cwe_id="",
            ),
        ],
        analysis_diagnostics=[],
    )
    candidates = SimpleNamespace(candidate_functions=[], unmatched_functions=[])
    monkeypatch.setattr(
        "vdentify.benchmark.scoring._load_outputs",
        lambda *_: (report, candidates),
    )
    taxonomy = get_cwe_taxonomy()
    score = score_case(workspace, case, taxonomy)
    assert score.detected
    assert score.false_positive == 1


def test_positive_case_uses_case_level_confusion_units(
    monkeypatch,
    tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case("8" * 16)
    workspace.case_build_dir(case.case_id).mkdir(parents=True)
    (workspace.case_build_dir(case.case_id) / "oracle.json").write_text(
        _oracle(case.case_id).model_dump_json(),
        encoding="utf-8",
    )
    workspace.case_run_dir(case.case_id).mkdir(parents=True)
    (workspace.case_run_dir(case.case_id) / "run.json").write_text(
        '{"case_id": "' + case.case_id + '", "status": "complete", "exit_code": 0}',
        encoding="utf-8",
    )
    report = SimpleNamespace(
        findings=[
            _reported_finding(
                function_name="unrelated",
                function_address="",
                cwe_id="CWE-787",
            ),
        ],
        analysis_diagnostics=[],
    )
    candidates = SimpleNamespace(candidate_functions=[], unmatched_functions=[])
    monkeypatch.setattr(
        "vdentify.benchmark.scoring._load_outputs",
        lambda *_: (report, candidates),
    )
    taxonomy = get_cwe_taxonomy()

    score = score_case(workspace, case, taxonomy)

    assert score.true_positive == 0
    assert score.false_negative == 1
    assert score.false_positive == 0


def test_pipeline_failure_is_not_scored_as_model_miss(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = _case("5" * 16)
    workspace.case_run_dir(case.case_id).mkdir(parents=True)
    (workspace.case_run_dir(case.case_id) / "run.json").write_text(
        '{"case_id": "' + case.case_id + '", "status": "pipeline_error", "exit_code": 1}',
        encoding="utf-8",
    )
    taxonomy = get_cwe_taxonomy()

    score = score_case(workspace, case, taxonomy)

    assert not score.completed
    assert score.true_positive == 0
    assert score.false_negative == 0
    assert score.pipeline_limitations == 0


def test_localization_mean_excludes_negative_cases() -> None:
    scores = [
        CaseScore(
            case_id="1" * 16,
            kind="vulnerability",
            project="example",
            completed=True,
            detected=True,
            recall_at_1=1.0,
        ),
        CaseScore(
            case_id="2" * 16,
            kind="negative",
            project="example",
            completed=True,
            detected=False,
            recall_at_1=0.0,
        ),
    ]

    assert _mean(scores, "recall_at_1", kind="vulnerability") == 1.0


def test_report_separates_answer_metrics_by_platform(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    scores = [
        CaseScore(
            case_id="1" * 16,
            kind="vulnerability",
            project="example",
            completed=True,
            detected=True,
            true_positive=1,
            recall_at_1=1.0,
        ),
        CaseScore(
            case_id="2" * 16,
            platform="windows",
            kind="vulnerability",
            project="example",
            completed=True,
            detected=False,
            false_negative=1,
            recall_at_1=0.0,
        ),
    ]
    workspace.summary_path.write_text(
        DatasetSummary(
            generated_at="2026-01-01T00:00:00Z",
            organization="example",
            repositories=1,
            challenges=2,
            cases=2,
            vulnerability_cases=2,
            negative_cases=0,
            excluded=0,
            cwe_catalog_sha256="sha256:" + "c" * 64,
        ).model_dump_json(),
        encoding="utf-8",
    )
    workspace.scores_path.write_text(
        "".join(score.model_dump_json() + "\n" for score in scores),
        encoding="utf-8",
    )

    report = write_report(workspace)

    by_platform = report["by_platform"]
    assert by_platform["linux"]["detection"]["recall"] == 1.0
    assert by_platform["windows"]["detection"]["recall"] == 0.0
    assert by_platform["windows"]["execution"]["scored_cases"] == 1
    assert "## By Platform" in workspace.report_markdown_path.read_text(encoding="utf-8")


def test_wilson_interval_exposes_small_negative_sample_uncertainty() -> None:
    interval = _wilson_interval(9, 10)
    assert interval is not None
    assert interval["low"] < 0.9 < interval["high"]


def test_evaluate_isolates_scoring_failure_per_case(
    monkeypatch,
    tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    failed_case = _case("6" * 16)
    completed_case = _case("7" * 16)
    completed_score = CaseScore(
        case_id=completed_case.case_id,
        kind="vulnerability",
        project="example",
        completed=True,
        detected=True,
    )

    monkeypatch.setattr(
        "vdentify.benchmark.scoring.get_cwe_taxonomy",
        object,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.scoring.load_cases",
        lambda _workspace, **_kwargs: (failed_case, completed_case),
    )

    def fake_score(_workspace, case, _taxonomy):
        if case.case_id == failed_case.case_id:
            raise ScoringError("malformed case output")
        return completed_score

    monkeypatch.setattr("vdentify.benchmark.scoring.score_case", fake_score)

    scores = evaluate(workspace)

    assert len(scores) == 2
    assert not scores[0].completed
    assert scores[0].pipeline_limitations == 1
    assert scores[1].completed
