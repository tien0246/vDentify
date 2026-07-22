"""Candidate observer projects stable IDs, rounds, and frontier scopes."""

from __future__ import annotations

from io import StringIO

from patchpoc.runtime import StdoutEventSink, configure_event_sink, reset_event_sink
from patchpoc.runtime.candidate_observer import EventCandidatePipelineObserver
from patchpoc.schemas.models import (
    CandidateAssessment,
    CandidateRunMetrics,
    FunctionEvidencePair,
)
from patchpoc.agents.candidate_pipeline import CandidatePipeline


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
            run_id="run", pipeline_group="frontier", frontier_round=2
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
