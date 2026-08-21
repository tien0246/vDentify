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
    FunctionEvidencePair,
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






def test_a_failed_tool_result_is_recorded_without_aborting_the_candidate(tmp_path):
    """A tool that answers "I could not" is evidence about the pipeline, not a crash.

    The failure has to survive into the transcript: it is what tells a later round,
    and the report, that the question was asked and could not be answered. It used to
    reach the event stream from the deterministic executor; the analyst makes the call
    itself now, so the record is what carries it.
    """
    from vdentify.agents.llm_hooks import _record_tool_evidence
    from vdentify.schemas.models import CandidateState

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    def analyze(call):
        _record_tool_evidence(
            "get_microcode_slice",
            {
                "role": "before",
                "function_name_or_address": "function_without_microcode",
            },
            json.dumps({
                "status": "failure",
                "failure": {
                    "reason": "microcode status is missing",
                    "remediation": ["Withdraw unsupported value-flow claims."],
                },
            }),
        )
        return (
            CandidateAssessment(
                candidate_id=call.candidate.candidate_id,
                analyses=[],
                findings=[],
            ),
            CandidateRunMetrics(),
        )

    pipeline.run(analyze)

    state = pipeline.states["stable-candidate"]
    assert state.state is not CandidateState.AGENT_ERROR
    record = next(
        evidence
        for evidence in state.targeted_evidence
        if evidence.tool_name == "get_microcode_slice"
    )
    assert record.payload["failure"]["reason"] == "microcode status is missing"
    assert record.payload["failure"]["remediation"] == [
        "Withdraw unsupported value-flow claims.",
    ]
