"""Tests for isolated candidate scheduling, scoring, and resume behavior."""

import json
from types import SimpleNamespace

from patchpoc.agents.candidate_pipeline import CandidatePipeline
from patchpoc.cvss import calculate_cvss31, severity_for_score
from patchpoc.schemas.models import (
    CandidateAssessment,
    CandidateRunMetrics,
    CandidateState,
    CallEdgeEvidence,
    CVSS31Metrics,
    EvidenceRequest,
    FunctionEvidencePair,
    SeverityLevel,
    TargetedEvidence,
    VulnerabilityFinding,
)


def _candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    return FunctionEvidencePair(
        candidate_id=candidate_id,
        similarity=0.5,
        confidence=0.9,
    )


def _rejected(candidate_id: str = "candidate-1") -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[],
    )


def _verified_with_flow_claim(
    candidate_id: str = "candidate-1",
) -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[VulnerabilityFinding(
            function_name="copy_field",
            function_address="0x1000",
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
            exploitability="A long argument terminates the process.",
            attack_vectors=["Oversized command-line argument"],
            confidence=0.9,
            source_function="main",
            sink_function="memcpy",
            call_chain=["main", "copy_field", "memcpy"],
            edge_evidence=[
                CallEdgeEvidence(
                    caller="main",
                    callee="copy_field",
                    kind="direct",
                    evidence="CodeQL confirmed the direct caller edge.",
                ),
                CallEdgeEvidence(
                    caller="copy_field",
                    callee="memcpy",
                    kind="direct",
                    evidence="CodeQL confirmed the direct sink edge.",
                ),
            ],
            verified=True,
            verification_evidence=(
                "Static code and ordered direct edges establish the vulnerable copy."
            ),
        )],
    )


def test_rejected_candidate_is_checkpointed_and_not_reanalyzed(tmp_path):
    checkpoint = tmp_path / "state.json"
    calls = 0

    def analyze(candidate, requests):
        nonlocal calls
        calls += 1
        assert requests == ()
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    first = CandidatePipeline([_candidate()], checkpoint)
    assert first.run(analyze) == [_rejected()]
    assert first.states["candidate-1"].state is CandidateState.REJECTED
    assert first.states["candidate-1"].metrics.total_tokens == 10
    assert first.states["candidate-1"].metrics.rounds == 1

    resumed = CandidatePipeline([_candidate()], checkpoint)
    assert resumed.run(analyze) == [_rejected()]
    assert calls == 1


def test_metrics_summary_aggregates_candidate_execution(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    def analyze(candidate, requests):
        assert requests == ()
        return _rejected(candidate.candidate_id), CandidateRunMetrics(
            prompt_tokens=120,
            completion_tokens=30,
            total_tokens=150,
        )

    pipeline.run(analyze)
    summary = pipeline.metrics_summary()

    aggregate = summary["aggregate"]
    assert aggregate["candidates"] == 1
    assert aggregate["rounds"] == 1
    assert aggregate["tool_calls"] == 0
    assert aggregate["prompt_tokens"] == 120
    assert aggregate["completion_tokens"] == 30
    assert aggregate["total_tokens"] == 150
    assert aggregate["elapsed_seconds"] >= 0
    assert summary["candidates"]["candidate-1"]["state"] == "rejected"


def test_verified_claim_schedules_only_missing_provenance(tmp_path):
    from patchpoc.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()
    calls = 0

    def analyze(_candidate, requests):
        nonlocal calls
        calls += 1
        if calls == 1:
            assert requests == ()
        else:
            assert requests == ()
            assert {
                item.request.function_name_or_address
                for item in _candidate.targeted_evidence
            } == {"main"}
        return _verified_with_flow_claim(), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
        assert len(requests) == 1
        request = requests[0]
        assert request.kind == "value_flow"
        assert request.function_name_or_address == "main"
        return [TargetedEvidence(
            request=request,
            payload={
                "status": "success",
                "role": "before",
                "function_name": "main",
                "function_address": "0x2000",
                "edges": [{"source": {}, "sink": {}}],
            },
        )]

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        work_order_executor=execute,
    )
    state = pipeline.states[candidate.candidate_id]
    state.verified_direct_edges = [
        ("before", "main", "0x2000", "copy_field", "0x1000"),
        ("before", "copy_field", "0x1000", "memcpy", "0x3000"),
    ]
    state.value_flow_functions = [("before", "copy_field", "0x1000")]

    pipeline.run(analyze)

    assert calls == 2
    assert state.state is CandidateState.VERIFIED
    assert state.completed_work_orders == ["value_flow:before:main"]


def test_resume_passes_saved_targeted_work_orders(tmp_path):
    checkpoint = tmp_path / "state.json"
    request = EvidenceRequest(
        kind="type_context",
        role="before",
        function_name_or_address="0x1000",
        reason="The parameter type is required to verify controllability.",
    )
    initial = CandidatePipeline([_candidate()], checkpoint)
    checkpoint.write_text(json.dumps({
        "version": 1,
        "evidence_digest": initial.evidence_digest,
        "states": {
            "candidate-1": {
                "candidate_id": "candidate-1",
                "state": "investigating",
                "evidence_requests": [request.model_dump(mode="json")],
                "completed_work_orders": [],
                "failure_reason": "",
            }
        },
        "assessments": {},
    }), encoding="utf-8")

    def analyze(candidate, requests):
        assert requests == ()
        assert candidate.targeted_evidence[0].request == request
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
        assert requests == (request,)
        return [TargetedEvidence(
            request=request,
            payload={"status": "success", "entries": []},
        )]

    pipeline = CandidatePipeline(
        [_candidate()], checkpoint, work_order_executor=execute
    )
    pipeline.run(analyze)
    assert pipeline.states["candidate-1"].state is CandidateState.REJECTED
    assert pipeline.states["candidate-1"].metrics.tool_calls == 1
    assert pipeline.states["candidate-1"].completed_work_orders == [
        "type_context:before:0x1000"
    ]


def test_resume_rejects_checkpoint_for_different_evidence(tmp_path):
    checkpoint = tmp_path / "state.json"
    CandidatePipeline([_candidate("first")], checkpoint)._checkpoint()

    try:
        CandidatePipeline([_candidate("second")], checkpoint)
    except RuntimeError as error:
        assert "does not match current evidence" in str(error)
    else:
        raise AssertionError("stale checkpoint was accepted")


def test_agent_output_error_is_isolated_and_checkpointed(tmp_path):
    first = _candidate("first")
    second = _candidate("second")

    def analyze(candidate, requests):
        if candidate.candidate_id == "first":
            raise ValueError("invalid structured output")
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline([first, second], tmp_path / "state.json")
    assessments = pipeline.run(analyze)

    assert assessments == [_rejected("second")]
    assert pipeline.states["first"].state is CandidateState.AGENT_ERROR
    assert pipeline.states["second"].state is CandidateState.REJECTED
    assert pipeline.diagnostics()[0][:2] == (
        "agent_error",
        "candidate_output_error",
    )


def test_cvss31_known_critical_vector():
    metrics = CVSS31Metrics(
        attack_vector="network",
        attack_complexity="low",
        privileges_required="none",
        user_interaction="none",
        scope="unchanged",
        confidentiality="high",
        integrity="high",
        availability="high",
    )

    score = calculate_cvss31(metrics)

    assert score == 9.8
    assert severity_for_score(score) is SeverityLevel.CRITICAL


def test_cvss31_zero_impact_is_informational():
    metrics = CVSS31Metrics(
        attack_vector="network",
        attack_complexity="low",
        privileges_required="none",
        user_interaction="none",
        scope="unchanged",
        confidentiality="none",
        integrity="none",
        availability="none",
    )

    assert calculate_cvss31(metrics) == 0.0
    assert severity_for_score(0.0) is SeverityLevel.INFO


def test_evidence_builder_sends_explicit_batch_limits():
    from patchpoc.schemas.models import CandidateFunction
    from patchpoc.tools.codeql_builder import build_deterministic_evidence_bundle

    received = {}

    def run(**kwargs):
        received.update(kwargs)
        return json.dumps({"status": "success", "candidates": []})

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    candidate = CandidateFunction(
        primary_name="before_name",
        primary_address="0x1000",
        secondary_name="after_name",
        secondary_address="0x1100",
        similarity=0.5,
        confidence=0.9,
    )

    build_deterministic_evidence_bundle([tool], [candidate])

    assert received["hunk_offset"] == 0
    assert received["hunk_limit"] == 20
    assert received["context_lines"] == 3
    assert received["hunk_line_limit"] == 120
