"""Tests for report finalization: tool-evidence gating and provenance."""

import itertools
from types import SimpleNamespace

from vdentify.agents.analysis_loop import (
    _enforce_tool_provenance,
    finalize_tool_provenance,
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
    source: str | None = "recv",
    sink: str | None = "memcpy",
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
        source_function=source,
        sink_function=sink,
        source_instruction_address="0x1234" if source else None,
        sink_instruction_address="0x1240" if sink else None,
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


def _observed_flow(entry: VulnerabilityReportEntry):
    return frozenset({(
        "before",
        entry.function_name,
        entry.function_address,
        entry.source_instruction_address,
        entry.sink_instruction_address,
    )})


class TestToolProvenance:
    def test_unobserved_value_flow_is_removed_and_diagnosed(self):
        entry = _make_entry()
        report = _make_report([entry])

        downgraded = _enforce_tool_provenance(report)

        assert downgraded == 1
        assert entry.source_function is None
        assert entry.sink_function is None
        assert {item.code for item in report.analysis_diagnostics} == {
            "unsupported_data_flow_claim",
        }

    def test_observed_value_flow_is_preserved(self):
        entry = _make_entry()
        report = _make_report([entry])

        downgraded = _enforce_tool_provenance(report, _observed_flow(entry))

        assert downgraded == 0
        assert entry.source_function == "recv"
        assert entry.sink_function == "memcpy"

    def test_any_pipeline_diagnostic_marks_the_report_incomplete(self):
        report = _make_report([])

        finalize_tool_provenance(
            report,
            tool_diagnostics=((
                "pipeline_limitation",
                "classifier_unavailable",
                "The classifier did not return a usable result.",
            ),),
        )

        assert report.analysis_incomplete is True

    def test_finalization_syncs_every_result_representation(self):
        entry = _make_entry()
        report = _make_report([entry])
        result = SimpleNamespace(pydantic=None, json_dict=None, raw=None)

        assert finalize_tool_provenance(report) == 1
        synchronize_result(result, report)

        assert result.pydantic is report
        assert result.json_dict == report.model_dump(mode="json")
        assert result.raw == report.model_dump_json()


class TestToolEvidenceRegistry:
    def test_records_only_machine_verified_direct_edges(self):
        from vdentify.agents.llm_hooks import (
            _record_verified_direct_edges,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_verified_direct_edges(
            "verify_call_chain",
            {
                "status": "success",
                "role": "before",
                "edges": [
                    {
                        "caller": "entry",
                        "caller_address": "0x1000",
                        "callee": "consume",
                        "callee_address": "0x1100",
                        "provenance": "assembly_direct_xref",
                        "verified": True,
                    },
                    {
                        "caller": "entry",
                        "caller_address": "0x1000",
                        "callee": "other",
                        "callee_address": "0x1200",
                        "provenance": "assembly_direct_xref",
                        "verified": False,
                    },
                ],
            },
        )

        assert get_verified_direct_edges() == frozenset({
            ("before", "entry", "0x1000", "consume", "0x1100"),
        })
