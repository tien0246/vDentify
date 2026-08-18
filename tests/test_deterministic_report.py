from types import SimpleNamespace

from vdentify.cli import _build_deterministic_report, _validate_report_provenance
from vdentify.schemas.models import (
    CandidateAssessment,
    DeepAnalysisEntry,
    SeverityLevel,
    VulnerabilityFinding,
)


def test_deterministic_report_preserves_classified_finding_fields() -> None:
    finding = VulnerabilityFinding(
        function_name="sub_1000",
        function_address="0x1000",
        vulnerability_type="Out-of-bounds write",
        cwe_id="CWE-787",
        root_cause="A boundary check permits a write beyond the destination extent.",
        severity=SeverityLevel.HIGH,
        exploitability="Attacker-controlled length reaches the write operation.",
        attack_vectors=["crafted input"],
        confidence=0.91,
        analysis_status="supported",
    )
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[
            DeepAnalysisEntry(
                function_name="sub_1000",
                function_address="0x1000",
                change_description="Changed > to >= before the write.",
                reasoning="The static diff establishes a boundary correction.",
            ),
        ],
        findings=[finding],
        conclusion="supported",
        conclusion_reason="Static evidence supports the finding.",
    )
    diff_result = SimpleNamespace(candidate_functions=[object()], summary="BinDiff summary")

    report = _build_deterministic_report(diff_result, [assessment])
    _validate_report_provenance(report, [assessment])

    assert report.total_findings == 1
    assert report.findings[0].cwe_id == finding.cwe_id
    assert report.findings[0].root_cause == finding.root_cause
    assert report.findings[0].confidence == finding.confidence
    assert report.findings[0].patch_description.what_changed == (
        "Changed > to >= before the write."
    )
    assert "analysis_quality" not in report.model_dump()


def test_deterministic_report_marks_unresolved_candidate_incomplete() -> None:
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        conclusion="unresolved",
        conclusion_reason="More body evidence is required.",
    )
    diff_result = SimpleNamespace(candidate_functions=[object()], summary="")

    report = _build_deterministic_report(
        diff_result,
        [],
        analysis_assessments=[assessment],
    )

    assert report.total_findings == 0
    assert report.analysis_incomplete is True
    assert report.executive_summary.startswith("No reportable vulnerabilities")
    assert any(
        diagnostic.code == "analysis_incomplete"
        for diagnostic in report.analysis_diagnostics
    )


def test_deterministic_report_marks_pipeline_diagnostic_incomplete() -> None:
    diff_result = SimpleNamespace(candidate_functions=[object()], summary="")

    report = _build_deterministic_report(
        diff_result,
        [],
        analysis_assessments=[],
        additional_incomplete=True,
    )

    assert report.total_findings == 0
    assert report.analysis_incomplete is True
    assert report.executive_summary.startswith("No reportable vulnerabilities")
    assert any(
        diagnostic.code == "analysis_incomplete"
        for diagnostic in report.analysis_diagnostics
    )


def test_deterministic_report_counts_expanded_assessments() -> None:
    assessments = [
        CandidateAssessment(
            candidate_id=f"candidate-{index}",
            analyses=[],
            findings=[],
            conclusion="rejected",
            conclusion_reason="No security-relevant invariant was supported.",
        )
        for index in range(3)
    ]
    diff_result = SimpleNamespace(candidate_functions=[object()], summary="")

    report = _build_deterministic_report(
        diff_result,
        [],
        analysis_assessments=assessments,
    )

    assert "3 candidate function(s)" in report.executive_summary
