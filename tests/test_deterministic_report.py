"""Regression tests for deterministic report fields and finding-free output."""

from types import SimpleNamespace

from vdentify.cli import _build_report_without_findings, _reconcile_report_findings
from vdentify.schemas.models import (
    CandidateAssessment,
    PatchDescription,
    VulnerabilityFinding,
    VulnerabilityReportEntry,
)


def test_reconciliation_builds_findings_from_classified_values() -> None:
    source = VulnerabilityFinding(
        function_name="sub_1000",
        function_address="0x1000",
        vulnerability_type="Out-of-bounds write",
        cwe_id="CWE-787",
        root_cause="A boundary check permits a write beyond the destination extent.",
        exploitability="Runtime delivery is not established by static evidence.",
        confidence=0.91,
        analysis_status="supported",
    )
    draft = VulnerabilityReportEntry(
        **source.model_dump(exclude={"cwe_id", "confidence"}),
        cwe_id="CWE-120",
        confidence=0.1,
        patch_description=PatchDescription(
            what_changed="Changed the boundary condition before the write.",
            how_it_fixes="Keeps the write within the destination extent.",
        ),
    )
    report = SimpleNamespace(findings=[draft], total_findings=1)

    _reconcile_report_findings(
        report,
        [SimpleNamespace(findings=[source])],
    )

    assert report.findings[0].cwe_id == "CWE-787"
    assert report.findings[0].confidence == 0.91
    assert report.findings[0].patch_description is draft.patch_description


def test_finding_free_report_marks_an_unresolved_candidate_incomplete() -> None:
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        findings=[],
        conclusion="unresolved",
        conclusion_reason="More body evidence is required.",
    )

    report = _build_report_without_findings(
        SimpleNamespace(candidate_functions=[object()], summary=""),
        [assessment],
    )

    assert report.total_findings == 0
    assert report.analysis_incomplete is True
    assert report.executive_summary.startswith("No reportable vulnerabilities")
    assert any(
        diagnostic.code == "analysis_incomplete_without_findings"
        for diagnostic in report.analysis_diagnostics
    )


def test_a_writer_failure_does_not_discard_classified_findings() -> None:
    """The findings are already classified and gated; the writer only authors prose.

    A run that lost its report to a provider timeout used to be scored as producing
    nothing, even with every candidate assessment complete on disk.
    """
    from vdentify.cli import _build_report_from_findings

    source = VulnerabilityFinding(
        function_name="sub_1000",
        function_address="0x1000",
        vulnerability_type="Out-of-bounds write",
        cwe_id="CWE-787",
        root_cause="A boundary check permits a write beyond the destination extent.",
        exploitability="Runtime delivery is not established by static evidence.",
        confidence=0.91,
        analysis_status="supported",
    )
    assessments = [SimpleNamespace(findings=[source])]

    report = _build_report_from_findings(
        SimpleNamespace(candidate_functions=[object()], summary=""),
        assessments,
        "Request timed out.",
    )
    _reconcile_report_findings(report, assessments)

    assert report.total_findings == 1
    assert report.findings[0].cwe_id == "CWE-787"
    assert report.findings[0].root_cause == source.root_cause
    assert "CWE-787" in report.executive_summary
    diagnostic = next(
        diagnostic
        for diagnostic in report.analysis_diagnostics
        if diagnostic.code == "report_narrative_unavailable"
    )
    assert "Request timed out." in diagnostic.message
