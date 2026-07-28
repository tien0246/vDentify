"""Tests for isolated candidate scheduling, scoring, and resume behavior."""

import json
import threading
import time
from types import SimpleNamespace

from vdentify.agents.candidate_pipeline import (
    CandidateInvestigationCache,
    CandidatePipeline,
)
from vdentify.cvss import calculate_cvss31, severity_for_score
from vdentify.schemas.models import (
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CallEdgeEvidence,
    CodeDiffHunk,
    CVSS31Metrics,
    EvidenceRequest,
    FunctionEvidencePair,
    FunctionSideEvidence,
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


def _scoped_candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    return FunctionEvidencePair(
        candidate_id=candidate_id,
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="copy_field",
            function_address="0x00001000",
        ),
        after=FunctionSideEvidence(
            role="after",
            function_name="copy_field_fixed",
            function_address="0x00001020",
        ),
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
        findings=[
            VulnerabilityFinding(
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
            )
        ],
    )


def test_rejected_candidate_is_checkpointed_and_not_reanalyzed(tmp_path):
    checkpoint = tmp_path / "state.json"
    calls = 0

    def analyze(call):
        nonlocal calls
        candidate, requests = call.candidate, call.work_orders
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


def test_investigation_cache_is_scoped_to_targeted_evidence(tmp_path):
    candidate = _candidate()
    cache = CandidateInvestigationCache(tmp_path / "investigations.json")
    initial_investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
    )
    cache.put(candidate, initial_investigation)

    resumed = CandidateInvestigationCache(tmp_path / "investigations.json")
    assert resumed.get(candidate) == initial_investigation

    candidate.targeted_evidence.append(TargetedEvidence(
        request=EvidenceRequest(
            kind="code_slice",
            role="before",
            function_name_or_address="0x1000",
            reason="Resolve the omitted operation.",
        ),
        payload={"status": "success"},
    ))
    assert resumed.get(candidate) is None

    refined_investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        evidence_requests=[],
    )
    resumed.put(candidate, refined_investigation)
    reloaded = CandidateInvestigationCache(tmp_path / "investigations.json")
    assert reloaded.get(candidate) == refined_investigation

    candidate.targeted_evidence[0].payload["status"] = "changed"
    assert reloaded.get(candidate) is None

    candidate.similarity = 0.75
    assert resumed.get(candidate) is None


def test_work_order_deduplication_preserves_distinct_code_ranges():
    first = EvidenceRequest(
        kind="code_slice",
        role="before",
        function_name_or_address="0x1000",
        start_line=1,
        line_count=40,
        reason="Inspect the first unresolved operation in this function.",
    )
    second = first.model_copy(update={"start_line": 81})

    assert CandidatePipeline._dedupe_requests([first, second]) == [first, second]


def test_work_order_deduplication_reuses_completed_immutable_evidence():
    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="0x1000",
        reason="Verify whether the changed value reaches the sensitive operation.",
    )
    candidate = _candidate()
    candidate.targeted_evidence = [
        TargetedEvidence(request=request, payload={"status": "success", "edges": []})
    ]

    assert CandidatePipeline._dedupe_requests([request], candidate) == []


def test_work_order_deduplication_canonicalizes_candidate_name_and_address():
    candidate = _scoped_candidate()
    by_name = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        reason="Inspect the candidate flow using its recovered function name.",
    )
    by_address = by_name.model_copy(
        update={"function_name_or_address": "0x00001000"}
    )

    assert CandidatePipeline._dedupe_requests([by_name, by_address], candidate) == [
        by_address
    ]


def test_truncated_hunk_requests_only_its_pseudocode_window():
    candidate = _scoped_candidate()
    candidate.diff_hunks = [
        CodeDiffHunk(
            before_start=300,
            before_end=340,
            after_start=305,
            after_end=345,
            lines=["-omitted"],
            truncated=True,
        )
    ]

    requests = CandidatePipeline._derive_work_orders(candidate, _rejected())
    code_request = next(request for request in requests if request.kind == "code_slice")

    assert code_request.start_line == 290
    assert code_request.line_count == 60


def test_unclassified_candidate_can_request_evidence_before_rejection(tmp_path):
    request = EvidenceRequest(
        kind="code_slice",
        role="before",
        function_name_or_address="0x1000",
        reason="The omitted operation determines whether the invariant is violated.",
    )
    calls = 0

    def analyze(call):
        nonlocal calls
        candidate, requests = call.candidate, call.work_orders
        calls += 1
        if calls == 1:
            assert requests == ()
            return (
                CandidateAssessment(
                    candidate_id=candidate.candidate_id,
                    analyses=[],
                    findings=[],
                    evidence_requests=[request],
                ),
                CandidateRunMetrics(total_tokens=10),
            )
        assert candidate.targeted_evidence[0].request == request
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(
        [_candidate()],
        tmp_path / "state.json",
        max_evidence_rounds=2,
        work_order_executor=lambda requests: [
            TargetedEvidence(request=requests[0], payload={"status": "success"})
        ],
    )

    pipeline.run(analyze)

    assert calls == 2
    assert pipeline.states["candidate-1"].state is CandidateState.REJECTED
    assert pipeline.states["candidate-1"].metrics.tool_calls == 1


def test_metrics_summary_aggregates_candidate_execution(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    def analyze(call):
        candidate, requests = call.candidate, call.work_orders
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
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()
    calls = 0

    def analyze(call):
        _candidate, requests = call.candidate, call.work_orders
        nonlocal calls
        calls += 1
        if calls == 1:
            assert requests == ()
        else:
            assert requests == ()
            assert {
                item.request.function_name_or_address for item in _candidate.targeted_evidence
            } == {"main", "memcpy"}
        return _verified_with_flow_claim(), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
        assert len(requests) == 2
        assert {request.function_name_or_address for request in requests} == {"main", "memcpy"}
        return [
            TargetedEvidence(
                request=request,
                payload={
                    "status": "success",
                    "role": "before",
                    "function_name": request.function_name_or_address,
                    "function_address": "0x2000",
                    "edges": [{"source": {}, "sink": {}}],
                },
            )
            for request in requests
        ]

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
    assert state.completed_work_orders == [
        "value_flow:before:main",
        "value_flow:before:memcpy",
    ]


def test_resume_passes_saved_targeted_work_orders(tmp_path):
    checkpoint = tmp_path / "state.json"
    request = EvidenceRequest(
        kind="type_context",
        role="before",
        function_name_or_address="0x1000",
        reason="The parameter type is required to verify controllability.",
    )
    initial = CandidatePipeline([_candidate()], checkpoint)
    checkpoint.write_text(
        json.dumps(
            {
                "contract_digest": initial.contract_digest,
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
            }
        ),
        encoding="utf-8",
    )

    def analyze(call):
        candidate, requests = call.candidate, call.work_orders
        assert requests == ()
        assert candidate.targeted_evidence[0].request == request
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
        assert requests == (request,)
        return [
            TargetedEvidence(
                request=request,
                payload={"status": "success", "entries": []},
            )
        ]

    pipeline = CandidatePipeline([_candidate()], checkpoint, work_order_executor=execute)
    pipeline.run(analyze)
    assert pipeline.states["candidate-1"].state is CandidateState.REJECTED
    assert pipeline.states["candidate-1"].metrics.tool_calls == 1
    assert pipeline.states["candidate-1"].completed_work_orders == ["type_context:before:0x1000"]


def test_resume_ignores_checkpoint_for_different_evidence(tmp_path):
    checkpoint = tmp_path / "state.json"
    CandidatePipeline([_candidate("first")], checkpoint)._checkpoint()

    resumed = CandidatePipeline([_candidate("second")], checkpoint)

    assert resumed.states["second"].state is CandidateState.CONTEXT_READY
    assert resumed.assessments == {}


def test_resume_ignores_checkpoint_without_current_contract(tmp_path):
    checkpoint = tmp_path / "state.json"
    checkpoint.write_text(
        json.dumps({"contract_digest": "obsolete", "evidence_digest": "old"}),
        encoding="utf-8",
    )

    resumed = CandidatePipeline([_candidate()], checkpoint)

    assert resumed.states["candidate-1"].state is CandidateState.CONTEXT_READY
    assert resumed.assessments == {}


def test_resume_ignores_unreadable_checkpoint(tmp_path):
    checkpoint = tmp_path / "state.json"
    checkpoint.write_text("not-json", encoding="utf-8")

    resumed = CandidatePipeline([_candidate()], checkpoint)

    assert resumed.states["candidate-1"].state is CandidateState.CONTEXT_READY
    assert resumed.assessments == {}


def test_resume_migrates_checkpoint_matching_unfiltered_frontier(tmp_path):
    checkpoint = tmp_path / "state.json"
    changed = _candidate("changed")
    semantic_noop = _candidate("semantic-noop")
    original = CandidatePipeline([changed, semantic_noop], checkpoint)
    original.states["changed"].state = CandidateState.REJECTED
    original.assessments["changed"] = _rejected("changed")
    original._checkpoint()

    filtered = CandidatePipeline(
        [changed],
        checkpoint,
        compatible_evidence_digests=frozenset({original.evidence_digest}),
    )

    assert filtered.states["changed"].state is CandidateState.REJECTED
    assert filtered.assessments["changed"] == _rejected("changed")


def test_agent_output_error_is_isolated_and_checkpointed(tmp_path):
    first = _candidate("first")
    second = _candidate("second")

    def analyze(call):
        candidate = call.candidate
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


def test_out_of_scope_finding_is_rejected(tmp_path):
    candidate = _scoped_candidate()
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "unrelated_function"

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda _call: (
            assessment,
            CandidateRunMetrics(total_tokens=10),
        )
    )

    state = pipeline.states[candidate.candidate_id]
    assert state.state is CandidateState.AGENT_ERROR
    assert "out-of-scope function" in state.failure_reason
    assert candidate.candidate_id not in pipeline.assessments


def test_resume_discards_out_of_scope_checkpoint_assessment(tmp_path):
    candidate = _scoped_candidate()
    checkpoint = tmp_path / "state.json"
    initial = CandidatePipeline([candidate], checkpoint)
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "unrelated_function"
    initial.states[candidate.candidate_id].state = CandidateState.INSUFFICIENT
    initial.assessments[candidate.candidate_id] = assessment
    initial._checkpoint()

    resumed = CandidatePipeline([candidate], checkpoint)

    assert resumed.states[candidate.candidate_id].state is CandidateState.CONTEXT_READY
    assert candidate.candidate_id not in resumed.assessments


def test_candidates_run_concurrently_with_deterministic_checkpoint(tmp_path):
    candidates = [_candidate(f"candidate-{index}") for index in range(10)]
    checkpoint = tmp_path / "state.json"
    lock = threading.Lock()
    active = 0
    max_active = 0

    def analyze(call):
        candidate, requests = call.candidate, call.work_orders
        nonlocal active, max_active
        assert requests == ()
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(candidates, checkpoint, concurrency=5)
    assessments = pipeline.run(analyze)

    assert max_active == 5
    assert [item.candidate_id for item in assessments] == [item.candidate_id for item in candidates]
    payload = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert set(payload["states"]) == {item.candidate_id for item in candidates}
    assert {state["state"] for state in payload["states"].values()} == {"rejected"}

    resumed_calls = 0

    def resumed_analyze(candidate, requests):
        nonlocal resumed_calls
        resumed_calls += 1
        return _rejected(candidate.candidate_id), CandidateRunMetrics()

    resumed = CandidatePipeline(candidates, checkpoint, concurrency=5)
    assert resumed.run(resumed_analyze) == assessments
    assert resumed_calls == 0


def test_checkpoint_ready_fires_per_candidate_as_each_one_finishes(tmp_path):
    # Regression test: artifact.ready used to only be emitted in a batch loop
    # in cli.py after the *entire* pipeline finished, so the TUI's Result tab
    # showed nothing for any candidate until the slowest one in the run was
    # also done. checkpoint_ready must fire once per candidate, right as
    # that candidate reaches a terminal state — independent of the others.
    from vdentify.agents.candidate_pipeline import NullCandidatePipelineObserver

    calls: list[tuple[str, int, str]] = []

    class RecordingObserver(NullCandidatePipelineObserver):
        def checkpoint_ready(self, candidate, round_number, assessment_path):
            calls.append((candidate.candidate_id, round_number, assessment_path))

    checkpoint = tmp_path / "state.json"

    def analyze(call):
        return _rejected(call.candidate.candidate_id), CandidateRunMetrics(total_tokens=5)

    pipeline = CandidatePipeline(
        [_candidate("candidate-1"), _candidate("candidate-2")],
        checkpoint,
        observer=RecordingObserver(),
    )
    pipeline.run(analyze)

    assert sorted(calls) == [
        ("candidate-1", 1, "state.json"),
        ("candidate-2", 1, "state.json"),
    ]


def test_checkpoint_ready_uses_the_pipeline_own_checkpoint_filename(tmp_path):
    # A frontier expansion round writes its own "analysis-state-expand-N.json",
    # distinct from the initial pipeline's "analysis-state.json" — the
    # notification must report whichever file this specific pipeline uses,
    # not a hardcoded name.
    from vdentify.agents.candidate_pipeline import NullCandidatePipelineObserver

    calls: list[str] = []

    class RecordingObserver(NullCandidatePipelineObserver):
        def checkpoint_ready(self, candidate, round_number, assessment_path):
            calls.append(assessment_path)

    checkpoint = tmp_path / "analysis-state-expand-1.json"

    def analyze(call):
        return _rejected(call.candidate.candidate_id), CandidateRunMetrics(total_tokens=5)

    pipeline = CandidatePipeline(
        [_candidate()], checkpoint, observer=RecordingObserver(), pipeline_group="frontier",
    )
    pipeline.run(analyze)

    assert calls == ["analysis-state-expand-1.json"]


def test_transient_structured_output_error_is_retried(tmp_path):
    calls = 0

    def analyze(call):
        nonlocal calls
        candidate = call.candidate
        calls += 1
        if calls == 1:
            raise ValueError("invalid structured output")
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    assert pipeline.run(analyze) == [_rejected()]
    assert calls == 2
    assert pipeline.states["candidate-1"].state is CandidateState.REJECTED


def test_agent_error_is_terminal_but_not_reportable(tmp_path):
    def analyze(call):
        raise ValueError("invalid structured output")

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.run(analyze)

    pipeline.require_complete()

    assert pipeline.reportable_assessments() == []
    assert pipeline.states["candidate-1"].state is CandidateState.AGENT_ERROR


def test_single_function_call_chain_becomes_bidirectional_discovery():
    request = EvidenceRequest(
        kind="call_chain",
        role="before",
        function_name_or_address="target",
        related_functions=["target"],
        reason="Verify the proposed reachability path.",
    )

    normalized = CandidatePipeline._normalize_requests([request])

    assert [item.kind for item in normalized] == ["callers", "callees"]
    assert {item.function_name_or_address for item in normalized} == {"target"}
    assert all(item.related_functions == [] for item in normalized)


def test_assembly_diff_uses_deterministic_candidate_pair():
    request = EvidenceRequest(
        kind="assembly_diff",
        role="after",
        function_name_or_address="0x00002000",
        paired_function_name_or_address="",
        reason="Inspect the machine-level delta hidden by equivalent pseudocode.",
    )

    normalized = CandidatePipeline._normalize_requests([request], _scoped_candidate())

    assert len(normalized) == 1
    assert normalized[0].role == "before"
    assert normalized[0].function_name_or_address == "0x00001000"
    assert normalized[0].paired_function_name_or_address == "0x00001020"


def test_failed_evidence_is_returned_to_next_analysis_round(tmp_path):
    request = EvidenceRequest(
        kind="assembly_diff",
        role="before",
        function_name_or_address="0x1000",
        reason="Inspect an assembly delta that needs a paired function selector.",
    )
    calls = 0

    def return_failed_evidence(requests):
        return [
            TargetedEvidence(
                request=requests[0],
                payload={
                    "status": "failure",
                    "tool_status": "invalid_request",
                    "failure": {
                        "code": "missing_paired_selector",
                        "reason": "assembly_diff requires both selectors",
                        "remediation": ["Use the deterministic candidate pair."],
                        "retryable": True,
                    },
                },
            )
        ]

    def analyze_with_recovery(call):
        nonlocal calls
        calls += 1
        if calls == 1:
            return (
                CandidateAssessment(
                    candidate_id=call.candidate.candidate_id,
                    analyses=[],
                    findings=[],
                    evidence_requests=[request],
                ),
                CandidateRunMetrics(total_tokens=10),
            )
        assert call.candidate.targeted_evidence[0].payload["failure"]["retryable"]
        return _rejected(call.candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(
        [_candidate()],
        tmp_path / "state.json",
        max_evidence_rounds=2,
        work_order_executor=return_failed_evidence,
    )

    pipeline.run(analyze_with_recovery)

    state = pipeline.states["candidate-1"]
    assert calls == 2
    assert state.state is CandidateState.REJECTED
    assert state.completed_work_orders == []


def test_insufficient_assessment_is_reported_as_suspected(tmp_path):
    assessment = _verified_with_flow_claim()
    assessment.findings[0].verified = False

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.assessments["candidate-1"] = assessment
    pipeline.states["candidate-1"].state = CandidateState.INSUFFICIENT

    reportable = pipeline.reportable_assessments()

    assert len(reportable) == 1
    assert reportable[0].findings[0].verified is False


def test_agent_error_assessment_is_not_reportable(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.assessments["candidate-1"] = _verified_with_flow_claim()
    pipeline.states["candidate-1"].state = CandidateState.AGENT_ERROR

    assert pipeline.reportable_assessments() == []
    pipeline.require_complete()


def test_last_valid_assessment_survives_later_agent_output_error(tmp_path):
    calls = 0
    assessment = _verified_with_flow_claim()
    assessment.findings[0].verified = False
    assessment.evidence_requests = [
        EvidenceRequest(
            kind="code_slice",
            role="before",
            function_name_or_address="copy_field",
            reason="Inspect the complete changed function.",
        )
    ]

    def analyze(call):
        nonlocal calls
        calls += 1
        if calls == 1:
            return assessment, CandidateRunMetrics(total_tokens=10)
        raise ValueError("invalid structured output")

    pipeline = CandidatePipeline(
        [_candidate()],
        tmp_path / "state.json",
        work_order_executor=lambda requests: [],
    )

    assert pipeline.run(analyze) == [assessment]
    assert pipeline.states["candidate-1"].state is CandidateState.AGENT_ERROR
    pipeline.require_complete()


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
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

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


def test_evidence_builder_splits_large_candidate_sets_into_query_batches():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    batch_sizes: list[int] = []

    def run(**kwargs):
        requests = kwargs["candidates"]
        batch_sizes.append(len(requests))
        return json.dumps(
            {
                "status": "success",
                "candidates": [
                    {
                        "candidate_id": request["candidate_id"],
                        "similarity": request["similarity"],
                        "confidence": request["confidence"],
                        "changed_evidence": ["pseudocode"],
                    }
                    for request in requests
                ],
            }
        )

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    candidates = [
        CandidateFunction(
            primary_name=f"before_{index}",
            primary_address=hex(0x1000 + index),
            secondary_name=f"after_{index}",
            secondary_address=hex(0x2000 + index),
            similarity=0.9,
            confidence=1.0,
        )
        for index in range(205)
    ]

    bundle = build_deterministic_evidence_bundle([tool], candidates)

    assert batch_sizes == [100, 100, 5]
    assert len(bundle.candidates) == 205


def test_evidence_builder_excludes_semantic_noops():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    def run(**kwargs):
        return json.dumps(
            {
                "status": "success",
                "candidates": [
                    {
                        "candidate_id": "same",
                        "similarity": 0.99,
                        "confidence": 1.0,
                        "changed_evidence": [],
                    },
                    {
                        "candidate_id": "changed",
                        "similarity": 0.9,
                        "confidence": 1.0,
                        "changed_evidence": ["pseudocode"],
                    },
                ],
            }
        )

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    candidates = [
        CandidateFunction(
            primary_name=name,
            primary_address=address,
            secondary_name=name,
            secondary_address=address,
            similarity=0.9,
            confidence=1.0,
        )
        for name, address in (("same", "0x1000"), ("changed", "0x2000"))
    ]

    bundle = build_deterministic_evidence_bundle([tool], candidates)

    assert [item.candidate_id for item in bundle.candidates] == ["changed"]
    assert [item.candidate_id for item in bundle.semantic_noops] == ["same"]


def test_evidence_builder_skips_unmatched_symbols_without_internal_functions():
    from vdentify.schemas.models import CandidateFunction, UnmatchedFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    calls = []

    def run(**kwargs):
        requests = kwargs["candidates"]
        calls.append(requests)
        request = requests[0]
        if request["before_function"] == "0x9000":
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "before",
                    "selector": "0x9000",
                    "error": "before selector not found: 0x9000",
                }
            )
        return json.dumps(
            {
                "status": "success",
                "candidates": [
                    {
                        "candidate_id": request["candidate_id"],
                        "similarity": request["similarity"],
                        "confidence": request["confidence"],
                        "changed_evidence": ["pseudocode"],
                    }
                ],
            }
        )

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    matched = CandidateFunction(
        primary_name="before_name",
        primary_address="0x1000",
        secondary_name="after_name",
        secondary_address="0x1100",
        similarity=0.9,
        confidence=1.0,
    )
    external = UnmatchedFunction(
        name="external_symbol",
        address="0x9000",
        binary="vulnerable",
    )

    bundle = build_deterministic_evidence_bundle([tool], [matched], [external])

    assert len(calls) == 2
    assert [candidate["before_function"] for candidate in calls[0]] == ["0x1000"]
    assert calls[1][0]["before_function"] == "0x9000"
    assert len(bundle.candidates) == 1
    assert bundle.candidates[0].before is None
    assert bundle.unresolved_identities[0].role == "before"
    assert bundle.unresolved_identities[0].selector == "0x9000"


def test_evidence_builder_isolates_matched_pairs_without_codeql_identity():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    calls: list[list[dict]] = []

    def run(**kwargs):
        requests = kwargs["candidates"]
        calls.append(requests)
        if any(request["before_function"] == "0x2000" for request in requests):
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "before",
                    "selector": "0x2000",
                    "error": "before selector not found: 0x2000",
                }
            )
        return json.dumps(
            {
                "status": "success",
                "candidates": [
                    {
                        "candidate_id": request["candidate_id"],
                        "similarity": request["similarity"],
                        "confidence": request["confidence"],
                        "changed_evidence": ["assembly"],
                    }
                    for request in requests
                ],
            }
        )

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    candidates = [
        CandidateFunction(
            primary_name=f"before_{index}",
            primary_address=hex(0x1000 + index * 0x1000),
            secondary_name=f"after_{index}",
            secondary_address=hex(0x1100 + index * 0x1000),
            similarity=0.9,
            confidence=1.0,
        )
        for index in range(3)
    ]

    bundle = build_deterministic_evidence_bundle([tool], candidates)

    assert [[request["before_function"] for request in call] for call in calls] == [
        ["0x1000", "0x2000", "0x3000"],
        ["0x1000", "0x3000"],
    ]
    assert len(bundle.candidates) == 2
    assert len(bundle.unresolved_identities) == 1
    assert bundle.unresolved_identities[0].role == "before"
    assert bundle.unresolved_identities[0].selector == "0x2000"
