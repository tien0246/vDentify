"""Tests for crew assembly and structured task completion events."""

import json
from io import StringIO
from types import SimpleNamespace


def test_select_tools_uses_stage_allowlist():
    from vdentify.agents.crew import _select_tools

    tools = [
        SimpleNamespace(name="get_callers"),
        SimpleNamespace(name="get_code_slice"),
        SimpleNamespace(name="unrelated_tool"),
    ]

    selected = _select_tools(tools, {"get_callers"})

    assert [tool.name for tool in selected] == ["get_callers"]


def test_llm_context_strips_internal_evidence_identifiers():
    from vdentify.agents.evidence_binding import strip_internal_evidence_ids

    context = strip_internal_evidence_ids({
        "evidence_id": "internal-root",
        "nested": {
            "evidence_ids": ["internal-child"],
            "conclusion_evidence_ids": ["internal-conclusion"],
            "reasoning": "retained",
        },
    })

    assert context == {"nested": {"reasoning": "retained"}}


def test_deep_analysis_tool_set_matches_surviving_binql_tools():
    from vdentify.agents.crew import DEEP_ANALYSIS_TOOLS

    focused_tools = {
        "get_address_references",
        "get_assembly_diff",
        "get_callers",
        "get_callees",
        "get_code_slice",
        "get_function_types",
        "get_microcode_slice",
        "read_memory",
        "trace_value_flow",
        "verify_call_chain",
    }
    assert DEEP_ANALYSIS_TOOLS == focused_tools


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from vdentify.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda name, default: 0)

    assert crew._agent_max_iterations() == sys.maxsize


def test_investigation_task_states_the_patch_direction():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    # Normalized because the template is hard-wrapped, so a phrase may span lines.
    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    # A 1-day diff is analyzed against the vulnerable build: an after-only operation
    # is the remediation, so the weakness is the before side's missing invariant.
    assert "before side is the vulnerable build" in template
    assert "after side is the fixed build" in template
    assert "remediation" in template
    # Object lifetime is a first-class invariant family, not a footnote to bounds.
    assert "object lifetime and reclamation" in template
    # A collector is not co-located with the allocator, so finding no release in the
    # allocation or resize path is not grounds to withdraw a reclamation hypothesis.
    assert "unresolved is not refuted" in template
    assert "allocation-time check" in template


def test_investigation_task_discriminates_capacity_from_lifetime():
    """Two families fit one instruction shape, so the task supplies a tie-breaker.

    A bounds test, a store, and a cursor move are what both a capacity reservation and
    a publication into a scanned structure compile to. Without a rule for choosing, the
    same diff is read as bounds on one run and as lifetime on the next, and the CWE
    scope handed to the classifier follows that coin flip.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    assert "when two families fit" in template
    # Each discriminator is a property of the diff, not of what the code resembles.
    assert "present on both sides, capacity is not what changed" in template
    assert "never read is not a buffer" in template
    assert "does not need to know what occupies" in template


def test_candidate_scope_block_lists_both_side_identities():
    from vdentify.agents.crew import candidate_scope_block
    from vdentify.schemas.models import FunctionEvidencePair, FunctionSideEvidence

    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="parse_chunk",
            function_address="0x1000",
        ),
        after=FunctionSideEvidence(
            role="after",
            function_name="parse_chunk_fixed",
            function_address="0x1020",
        ),
    )

    assert candidate_scope_block(candidate) == (
        "  before: parse_chunk@0x1000\n  after: parse_chunk_fixed@0x1020"
    )


def test_candidate_scope_block_omits_an_absent_side():
    from vdentify.agents.crew import candidate_scope_block
    from vdentify.schemas.models import FunctionEvidencePair, FunctionSideEvidence

    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        after=FunctionSideEvidence(
            role="after",
            function_name="added_check",
            function_address="0x2000",
        ),
    )

    assert candidate_scope_block(candidate) == "  after: added_check@0x2000"


def test_classification_evidence_references_raw_value_flow():
    from vdentify.agents.crew import _classification_evidence
    from vdentify.schemas.models import (
        EvidenceRequest,
        FunctionEvidencePair,
        TargetedEvidence,
    )

    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        reason="Classify the demonstrated microcode def-use relationship.",
    )
    evidence = FunctionEvidencePair(
        candidate_id="candidate",
        similarity=0.5,
        confidence=0.9,
        targeted_evidence=[
            TargetedEvidence(
                request=request,
                payload={
                    "status": "success",
                    "role": "before",
                    "function_name": "copy_field",
                    "function_address": "0x1000",
                    "offset": 0,
                    "total": 1,
                    "has_more": False,
                    "instructions": [[0, 1, 2, "0x1010", "MOV", "mov r0, r1"]],
                    "operands": [[0, 0, 0, "dest", "REGISTER", 8, "r0"]],
                    "edge_columns": [
                        "source_operand_id",
                        "sink_operand_id",
                        "storage_kind",
                        "storage_key",
                        "provenance",
                    ],
                    "edges": [[0, 0, "register", "0", "microcode_def_use"]],
                },
            )
        ],
    )

    compact = _classification_evidence(evidence)
    payload = compact.targeted_evidence[0].payload

    assert payload["edge_count"] == 1
    assert payload["instruction_count"] == 1
    assert payload["operand_count"] == 1
    assert payload["provenance_counts"] == {"microcode_def_use": 1}
    assert len(payload["content_digest"]) == 64
    assert "edges" not in payload


class TestTaskCompletionCallback:
    """Tests for _task_completion_callback()."""

    def test_callback_with_pydantic_output(self):
        from vdentify.agents.crew import _task_completion_callback

        VulnReport = type(
            "VulnerabilityReport",
            (),
            {
                "model_dump": lambda self: {
                    "total_findings": 2,
                    "executive_summary": "Test summary",
                }
            },
        )
        model = VulnReport()
        model.total_findings = 2
        model.executive_summary = "Test summary"

        output = SimpleNamespace(
            name="Report Writing",
            agent="Report Writer",
            summary="Done",
            pydantic=model,
            raw="",
        )

        from vdentify.runtime import (
            EventGroup,
            StdoutEventSink,
            configure_event_sink,
            event_scope,
            reset_event_sink,
        )

        stream = StringIO()
        configure_event_sink(StdoutEventSink(stream))
        try:
            with event_scope(
                run_id="run",
                scope_id="report:writer",
                group=EventGroup.REPORT,
                stage="writer",
            ):
                _task_completion_callback(output)
        finally:
            reset_event_sink()

        event = json.loads(stream.getvalue())
        assert event["name"] == "diagnostic.info"
        assert event["data"]["output_type"] == "VulnerabilityReport"

    def test_callback_with_raw_output(self):
        from vdentify.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name="Test Task",
            agent="Test Agent",
            summary="Completed",
            pydantic=None,
            raw="Some raw output text here",
        )

        _task_completion_callback(output)

    def test_callback_with_no_output(self):
        from vdentify.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name=None,
            agent="Agent",
            summary=None,
            pydantic=None,
            raw="",
        )

        _task_completion_callback(output)


def _report_finding(function_name: str, function_address: str):
    from vdentify.schemas.models import (
        CVSS31Metrics,
        SeverityLevel,
        VulnerabilityFinding,
    )

    return VulnerabilityFinding(
        function_name=function_name,
        function_address=function_address,
        hypothesis_id="hypothesis-1",
        vulnerability_type="Buffer Overflow",
        cwe_id="CWE-120",
        root_cause="A caller-controlled length reaches a fixed-size copy.",
        severity=SeverityLevel.MEDIUM,
        cvss_estimate=6.2,
        cvss_metrics=CVSS31Metrics(
            attack_vector="local",
            attack_complexity="low",
            privileges_required="none",
            user_interaction="none",
            scope="unchanged",
            confidentiality="none",
            integrity="none",
            availability="high",
        ),
        exploitability="An oversized argument terminates the process.",
        attack_vectors=["Oversized command-line argument"],
        confidence=0.8,
    )


def _report_crew(*, correlate: bool):
    from unittest.mock import patch

    from vdentify.agents import crew as crew_module
    from vdentify.schemas.models import CandidateAssessment, DiffCheckResult

    diff_result = DiffCheckResult(
        total_functions=2,
        candidate_functions=[],
        summary="Two functions changed.",
    )
    assessments = [
        CandidateAssessment(
            candidate_id="candidate-1",
            analyses=[],
            findings=[_report_finding("parse_record", "0x1000")],
        )
    ]
    with (
        patch.object(
            crew_module, "get_config_value", lambda key, default=None: default
        ),
        patch("vdentify.agents.vuln_analysis.get_llm", return_value=None),
        patch("vdentify.agents.report_writer.get_llm", return_value=None),
    ):
        return crew_module.create_evidence_report_crew(
            diff_result, assessments, correlate=correlate
        )


def test_report_crew_runs_correlation_when_a_merge_is_possible():
    crew = _report_crew(correlate=True)

    assert len(crew.tasks) == 2
    assert len(crew.agents) == 2
    # No prebuilt output: the correlation task is executed by its agent.
    assert crew.tasks[0].output is None


def test_report_crew_substitutes_a_deterministic_correlation_pass_through():
    """With no possible merge the correlator can only echo its input.

    The report task still reads the correlation task's output, so it is filled in
    from the candidate findings rather than paid for with an LLM call.
    """
    crew = _report_crew(correlate=False)

    assert len(crew.tasks) == 1
    assert len(crew.agents) == 1

    correlation_task = crew.tasks[0].context[0]
    assert correlation_task.output is not None
    assert [
        finding.function_name for finding in correlation_task.output.pydantic.findings
    ] == ["parse_record"]
    # Standalone: the pass-through must not invent a cross-function merge.
    assert correlation_task.output.pydantic.findings[0].correlated_from == []
    # Provenance keys stay out of the prompt, as with every other prebuilt context.
    assert '"evidence_id"' not in correlation_task.output.raw
