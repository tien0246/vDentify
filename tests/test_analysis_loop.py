"""Tests for report finalization: quality scoring and tool-evidence gating."""

import itertools
from types import SimpleNamespace

from vdentify.agents.analysis_loop import (
    _enforce_tool_provenance,
    finalize_quality,
    finalize_tool_provenance,
    score_report,
    synchronize_result,
)
from vdentify.schemas.models import (
    CallEdgeEvidence,
    PatchDescription,
    SeverityLevel,
    StaticEvidenceStep,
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


class TestQualityScoring:
    def test_empty_report_scores_zero(self):
        score = score_report(_make_report([]))
        assert score.score == 0.0
        assert score.findings_count == 0

    def test_structured_finding_scores_high(self):
        score = score_report(_make_report([_make_entry()]))
        assert score.score >= 0.7
        assert score.has_static_evidence == 1.0
        assert score.has_call_chains == 1.0

    def test_call_chain_without_edge_evidence_gets_no_path_credit(self):
        score = score_report(_make_report([_make_entry(with_edges=False)]))
        assert score.has_call_chains == 0.0

    def test_ordered_events_count_as_structured_evidence(self):
        entry = _make_entry(call_chain=[], source=None, sink=None)
        entry.ordered_evidence = [
            StaticEvidenceStep(
                role="before",
                function_name=entry.function_name,
                function_address=entry.function_address,
                kind="lifetime",
                evidence_id="before-reference",
                description="The object remains live across the operation.",
            ),
            StaticEvidenceStep(
                role="after",
                function_name=entry.function_name,
                function_address=entry.function_address,
                kind="lifetime",
                evidence_id="after-reference",
                description="The changed operation records the lifetime boundary.",
            ),
        ]
        score = score_report(_make_report([entry]))
        assert score.has_static_evidence == 1.0

    def test_low_confidence_scores_lower(self):
        low = _make_entry(confidence=0.2, call_chain=[], source=None, sink=None)
        high = _make_entry(confidence=0.9)
        assert score_report(_make_report([low])).score < score_report(_make_report([high])).score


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
        finalize_quality(report)
        synchronize_result(result, report)

        assert report.analysis_quality is not None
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
