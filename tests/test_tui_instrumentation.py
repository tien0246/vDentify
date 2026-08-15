"""Candidate observer projects stable IDs, rounds, and frontier scopes."""

from __future__ import annotations

import json
from io import StringIO

from vdentify.agents.candidate_pipeline import CandidatePipeline
from vdentify.runtime import StdoutEventSink, configure_event_sink, reset_event_sink
from vdentify.runtime.candidate_observer import EventCandidatePipelineObserver
from vdentify.schemas.models import (
    CandidateAssessment,
    CandidateRunMetrics,
    EvidenceRequest,
    FunctionEvidencePair,
    TargetedEvidence,
)


def _candidate() -> FunctionEvidencePair:
    return FunctionEvidencePair(candidate_id="stable-candidate", similarity=0.8, confidence=0.9)


def test_initial_observer_preserves_candidate_id_and_round(tmp_path):
    stream = StringIO()
    configure_event_sink(StdoutEventSink(stream))
    try:
        observer = EventCandidatePipelineObserver(run_id="run", pipeline_group="initial")
        pipeline = CandidatePipeline(
            [_candidate()],
            tmp_path / "state.json",
            observer=observer,
            pipeline_group="initial",
        )

        def analyze(call):
            assert call.candidate.candidate_id == "stable-candidate"
            assert call.round_number == 1
            assert call.pipeline_group == "initial"
            return (
                CandidateAssessment(candidate_id=call.candidate.candidate_id),
                CandidateRunMetrics(),
            )

        pipeline.run(analyze)
    finally:
        reset_event_sink()

    payload = stream.getvalue()
    assert "candidate:stable-candidate:investigation:r1" in payload
    assert '"candidate_id":"stable-candidate"' in payload


def test_frontier_scope_contains_frontier_round(tmp_path):
    stream = StringIO()
    configure_event_sink(StdoutEventSink(stream))
    try:
        observer = EventCandidatePipelineObserver(
            run_id="run", pipeline_group="frontier", frontier_round=2,
        )
        pipeline = CandidatePipeline(
            [_candidate()],
            tmp_path / "state.json",
            observer=observer,
            pipeline_group="frontier",
            frontier_round=2,
        )

        def analyze(call):
            assert call.frontier_round == 2
            return CandidateAssessment(candidate_id="stable-candidate"), CandidateRunMetrics()

        pipeline.run(analyze)
    finally:
        reset_event_sink()

    assert "frontier:2:candidate:stable-candidate:investigation:r1" in stream.getvalue()


def test_targeted_work_orders_emit_paired_tool_operations(tmp_path):
    stream = StringIO()
    configure_event_sink(StdoutEventSink(stream))
    request = EvidenceRequest(
        kind="pseudocode",
        role="before",
        function_name_or_address="0x1000",
        reason="Inspect the complete changed function body",
    )
    try:
        observer = EventCandidatePipelineObserver(run_id="run", pipeline_group="initial")
        pipeline = CandidatePipeline(
            [_candidate()],
            tmp_path / "state.json",
            observer=observer,
            pipeline_group="initial",
            work_order_executor=lambda requests: [
                TargetedEvidence(request=requests[0], payload={"status": "success"}),
            ],
        )

        def analyze(call):
            assessment = CandidateAssessment(
                candidate_id=call.candidate.candidate_id,
                analyses=[],
                findings=[],
            )
            if call.round_number == 1:
                assessment.evidence_requests = [request]
            return assessment, CandidateRunMetrics()

        pipeline.run(analyze)
    finally:
        reset_event_sink()

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    operations = [event for event in events if event["name"].startswith("operation.")]
    assert [event["name"] for event in operations] == [
        "operation.started",
        "operation.completed",
    ]
    assert operations[0]["operation_id"] == operations[1]["operation_id"]
    assert operations[0]["data"]["tool_name"] == "get_pseudocode"
    assert operations[0]["data"]["arguments"]["function_name_or_address"] == "0x1000"
    assert json.loads(operations[1]["data"]["result_preview"])["status"] == "success"


def test_failed_targeted_work_order_closes_tool_operation(tmp_path):
    stream = StringIO()
    configure_event_sink(StdoutEventSink(stream))
    request = EvidenceRequest(
        kind="callers",
        role="before",
        function_name_or_address="missing_function",
        reason="Resolve callers needed for the proposed reachability chain",
    )

    def fail_work_order(_requests):
        raise RuntimeError("selector resolved to 0 functions")

    try:
        observer = EventCandidatePipelineObserver(run_id="run", pipeline_group="initial")
        pipeline = CandidatePipeline(
            [_candidate()],
            tmp_path / "state.json",
            observer=observer,
            pipeline_group="initial",
            work_order_executor=fail_work_order,
        )

        def analyze(call):
            return (
                CandidateAssessment(
                    candidate_id=call.candidate.candidate_id,
                    analyses=[],
                    findings=[],
                    evidence_requests=[request],
                ),
                CandidateRunMetrics(),
            )

        pipeline.run(analyze)
    finally:
        reset_event_sink()

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    operations = [event for event in events if event["name"].startswith("operation.")]
    assert [event["name"] for event in operations] == [
        "operation.started",
        "operation.failed",
    ]
    assert operations[0]["operation_id"] == operations[1]["operation_id"]
    assert operations[1]["data"]["error_preview"] == "selector resolved to 0 functions"


def test_structured_tool_failure_is_visible_without_aborting_candidate(tmp_path):
    stream = StringIO()
    configure_event_sink(StdoutEventSink(stream))
    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="function_without_microcode",
        reason="Verify the proposed typed source-to-sink evidence path",
    )

    try:
        observer = EventCandidatePipelineObserver(run_id="run", pipeline_group="initial")
        pipeline = CandidatePipeline(
            [_candidate()],
            tmp_path / "state.json",
            observer=observer,
            pipeline_group="initial",
            work_order_executor=lambda requests: [
                TargetedEvidence(
                    request=requests[0],
                    payload={
                        "status": "failure",
                        "failure": {
                            "reason": "microcode status is missing",
                            "remediation": ["Withdraw unsupported value-flow claims."],
                        },
                    },
                ),
            ],
        )

        def analyze(call):
            assessment = CandidateAssessment(
                candidate_id=call.candidate.candidate_id,
                analyses=[],
                findings=[],
            )
            if call.round_number == 1:
                assessment.evidence_requests = [request]
            return assessment, CandidateRunMetrics()

        pipeline.run(analyze)
    finally:
        reset_event_sink()

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    operation = next(event for event in events if event["name"] == "operation.failed")
    assert operation["message"] == "microcode status is missing"
    payload = json.loads(operation["data"]["result_preview"])
    assert payload["failure"]["remediation"] == [
        "Withdraw unsupported value-flow claims.",
    ]
