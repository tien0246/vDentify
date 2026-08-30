"""Tests for report finalization: tool diagnostics and result synchronization."""

import itertools
from types import SimpleNamespace

from vdentify.agents.analysis_loop import (
    attach_tool_diagnostics,
    synchronize_result,
)
from vdentify.schemas.models import (
    CallEdgeEvidence,
    PatchDescription,
    SeverityLevel,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)


def _make_entry(
    *,
    func_name: str = "test_func",
    confidence: float = 0.9,
    call_chain: list[str] | None = None,
    with_edges: bool = True,
) -> VulnerabilityReportEntry:
    chain = call_chain if call_chain is not None else ["recv", "parse", "test_func", "memcpy"]
    edges = [
        CallEdgeEvidence(
            caller=caller,
            callee=callee,
            kind="direct",
            evidence=f"Static direct edge: {caller} calls {callee}",
        )
        for caller, callee in itertools.pairwise(chain)
    ] if with_edges else []
    return VulnerabilityReportEntry(
        function_name=func_name,
        function_address="0x1234",
        vulnerability_type="Buffer Overflow",
        cwe_id="CWE-121",
        root_cause="Missing bounds check on user-supplied buffer length",
        patch_description=PatchDescription(
            what_changed="Added length check",
            how_it_fixes="Prevents overflow",
        ),
        severity=SeverityLevel.HIGH,
        exploitability="Crafted input can exceed the destination extent",
        attack_vectors=["network"],
        call_chain=chain,
        edge_evidence=edges,
        confidence=confidence,
    )


def _make_report(findings: list[VulnerabilityReportEntry]) -> VulnerabilityReport:
    return VulnerabilityReport(
        executive_summary="Test summary",
        binary_info="Test binary",
        total_findings=len(findings),
        findings=findings,
        overall_risk_assessment="High",
        recommendations=["Apply patch"],
    )


class TestToolDiagnostics:
    def test_any_pipeline_diagnostic_marks_the_report_incomplete(self):
        report = _make_report([])

        attach_tool_diagnostics(
            report,
            tool_diagnostics=((
                "pipeline_limitation",
                "classifier_unavailable",
                "The classifier did not return a usable result.",
            ),),
        )

        assert report.analysis_incomplete is True
        assert {item.code for item in report.analysis_diagnostics} == {
            "classifier_unavailable",
        }

    def test_a_repeated_diagnostic_code_is_attached_once(self):
        report = _make_report([])
        diagnostic = (
            "pipeline_limitation",
            "classifier_unavailable",
            "The classifier did not return a usable result.",
        )

        attach_tool_diagnostics(report, tool_diagnostics=(diagnostic, diagnostic))

        assert [item.code for item in report.analysis_diagnostics] == [
            "classifier_unavailable",
        ]

    def test_a_report_without_diagnostics_stays_complete(self):
        report = _make_report([_make_entry()])

        attach_tool_diagnostics(report)

        assert report.analysis_incomplete is False
        assert report.analysis_diagnostics == []

    def test_finalization_syncs_every_result_representation(self):
        report = _make_report([_make_entry()])
        result = SimpleNamespace(pydantic=None, json_dict=None, raw=None)

        attach_tool_diagnostics(report)
        synchronize_result(result, report)

        assert result.pydantic is report
        assert result.json_dict == report.model_dump(mode="json")
        assert result.raw == report.model_dump_json()
