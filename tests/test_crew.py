"""Tests for crew assembly and structured task completion events."""

import json
from io import StringIO
from types import SimpleNamespace


def test_select_tools_uses_stage_allowlist():
    from vdentify.agents.crew import _select_tools

    tools = [
        SimpleNamespace(name="get_call_edges"),
        SimpleNamespace(name="compare_function_context"),
        SimpleNamespace(name="unrelated_tool"),
    ]

    selected = _select_tools(tools, {"get_call_edges"})

    assert [tool.name for tool in selected] == ["get_call_edges"]


def test_stage_tool_sets_prevent_unbounded_query_expansion():
    from vdentify.agents.crew import _DEEP_ANALYSIS_TOOLS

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
    assert _DEEP_ANALYSIS_TOOLS == focused_tools

    unbounded_tools = {"trace_callers", "trace_callees", "run_query", "validate_query"}
    assert not unbounded_tools & _DEEP_ANALYSIS_TOOLS


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from vdentify.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda name, default: 0)

    assert crew._agent_max_iterations() == sys.maxsize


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
