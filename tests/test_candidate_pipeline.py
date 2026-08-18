"""Tests for isolated candidate scheduling, scoring, and resume behavior."""

import json
import threading
import time
from types import SimpleNamespace
from typing import Literal

import pytest

from vdentify.agents.candidate_pipeline import (
    UNREAD_FUNCTION_ORDER_LIMIT,
    CandidateInvestigationCache,
    CandidatePipeline,
)
from vdentify.schemas.models import (
    AnalysisProcedureRefutation,
    AnalysisSkillProvenance,
    CallEdgeEvidence,
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    CodeDiffHunk,
    CweAdjudication,
    CweChainLink,
    EvidenceReference,
    EvidenceRequest,
    FunctionEvidencePair,
    FunctionSideEvidence,
    HypothesisEvidenceRef,
    HypothesisRefutation,
    HypothesisRevision,
    SemanticChangeInstance,
    SemanticChangeUnit,
    SeverityLevel,
    StaticEvidenceStep,
    StructuredSignalProfile,
    TargetedEvidence,
    VulnerabilityFinding,
    WeaknessHypothesis,
)


def _candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    return FunctionEvidencePair(
        candidate_id=candidate_id,
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="copy_field",
            function_address="0x1000",
            code_reference=EvidenceReference(
                evidence_id="before-code-evidence",
                role="before",
                function_name="copy_field",
                function_address="0x1000",
                kind="decompiled_code",
            ),
        ),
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


def _managed_root_candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    """A scoped candidate whose changed hunks carry the managed-root signature."""
    candidate = _scoped_candidate(candidate_id)
    candidate.structured_diff_hunks = [
        CodeDiffHunk(
            before_start=1,
            before_end=2,
            after_start=1,
            after_end=2,
            lines=["before: registry write", "after: registry write"],
            selection_signals=[
                StructuredSignalProfile(
                    side="before",
                    signals=["call", "control", "memory_write", "arithmetic"],
                    operation_count=4,
                ),
            ],
        ),
    ]
    return candidate


def _semantic_candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    candidate = _scoped_candidate(candidate_id)
    candidate.before.code_reference = EvidenceReference(
        evidence_id="before-code-evidence",
        role="before",
        function_name="copy_field",
        function_address="0x00001000",
        kind="decompiled_code",
    )
    candidate.change_units = [
        SemanticChangeUnit(
            change_id="change-1",
            fingerprint="fingerprint-1",
            instances=[
                SemanticChangeInstance(
                    candidate_id=candidate_id,
                    before_start=10,
                    before_end=12,
                    after_start=10,
                    after_end=13,
                    representations=["pseudocode"],
                ),
            ],
            occurrence_count=1,
            provenance="normalized_ctree",
        ),
    ]
    return candidate


def _rejected(candidate_id: str = "candidate-1") -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[],
        conclusion="rejected",
        conclusion_reason=(
            "The fixture contains no semantic change requiring additional analysis."
        ),
    )


def _non_security_assessment(
    candidate_id: str = "candidate-1",
) -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[],
        conclusion="rejected",
        conclusion_reason=(
            "The changed operation preserves the relevant security invariant."
        ),
        conclusion_evidence_ids=["before-code-evidence"],
    )


def _verified_with_flow_claim(
    candidate_id: str = "candidate-1",
) -> CandidateAssessment:
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="copy-overflow-hypothesis",
        invariant="The destination must remain within its allocated object.",
        causal_operation="A caller-controlled length reaches a fixed-size copy.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent memory can be overwritten by the copy.",
        causal_chain=[
            "The caller controls the copy length.",
            "The copy writes beyond the destination object.",
        ],
        candidate_cwe_ids=["CWE-120"],
        evidence_ids=["before-code-evidence"],
    )
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[
            VulnerabilityFinding(
                function_name="copy_field",
                function_address="0x1000",
                hypothesis_id=hypothesis.hypothesis_id,
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                root_cause="A caller-controlled length reaches a fixed-size copy.",
                severity=SeverityLevel.MEDIUM,
                exploitability="A long argument terminates the process.",
                attack_vectors=["Oversized command-line argument"],
                confidence=0.9,
                source_function="main",
                sink_function="memcpy",
                source_instruction_address="0x1010",
                sink_instruction_address="0x1018",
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
            ),
        ],
        weakness_hypotheses=[hypothesis],
        conclusion="supported",
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-120",
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The evidence supports an unbounded copy into a fixed destination."
                ),
            ),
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
    first_results = first.run(analyze)
    assert len(first_results) == 1
    assert first_results[0].conclusion == "rejected"
    assert first_results[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert first.states["candidate-1"].state is CandidateState.REJECTED
    assert first.states["candidate-1"].metrics.total_tokens == 10
    assert first.states["candidate-1"].metrics.rounds == 1

    resumed = CandidatePipeline([_candidate()], checkpoint)
    resumed_results = resumed.run(analyze)
    assert len(resumed_results) == 1
    assert resumed_results[0].conclusion == "rejected"
    assert resumed_results[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert calls == 1


def test_negative_assessment_requires_semantic_evidence_review(tmp_path):
    """The review is scoped to what changed, not to every tool the server offers.

    This candidate changes pseudocode only, so it owes type and microcode evidence
    for both sides — four queries. Call-graph evidence is not owed: the call
    structure did not change and the deterministic bundle already carries this
    function's callers and callees untruncated.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        work_order_executor=lambda requests: [
            TargetedEvidence(request=request, payload={"status": "success"})
            for request in requests
        ],
    )

    pipeline.run(
        lambda _call: (
            _non_security_assessment(candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    assert pipeline.states[candidate.candidate_id].state is CandidateState.REJECTED
    assert pipeline.states[candidate.candidate_id].metrics.tool_calls == 4
    assert {
        evidence.request.kind
        for evidence in pipeline.states[candidate.candidate_id].targeted_evidence
    } == {"type_context", "microcode_slice"}
    reportable = pipeline.reportable_assessments()
    assert len(reportable) == 1
    assert reportable[0].conclusion == "rejected"
    assert "before-code-evidence" in reportable[0].conclusion_evidence_ids


def test_negative_review_uses_assembly_when_microcode_is_unavailable(tmp_path):
    candidate = _semantic_candidate()

    def execute(requests):
        return [
            TargetedEvidence(
                request=request,
                payload={
                    "status": (
                        "unavailable"
                        if request.kind == "microcode_slice"
                        else "success"
                    ),
                },
            )
            for request in requests
        ]

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        max_evidence_rounds=3,
        work_order_executor=execute,
    )

    pipeline.run(
        lambda _call: (
            _non_security_assessment(candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    state = pipeline.states[candidate.candidate_id]
    assert state.state is CandidateState.REJECTED
    # Round 1 issues the four scoped queries; microcode comes back unavailable on
    # both sides, so round 2 issues only the assembly-diff substitute. The failed
    # microcode queries are not re-issued — only successful evidence is recorded as
    # completed, so retrying would consume every remaining round.
    assert state.metrics.tool_calls == 5
    assert any(
        evidence.request.kind == "assembly_diff"
        for evidence in state.targeted_evidence
    )
    assert (
        sum(
            evidence.request.kind == "microcode_slice"
            for evidence in state.targeted_evidence
        )
        == 2
    )


def _change_unit(
    representations: list[str],
    provenance: str = "normalized_ctree",
    change_id: str = "change-1",
) -> SemanticChangeUnit:
    return SemanticChangeUnit(
        change_id=change_id,
        fingerprint=f"fingerprint-{change_id}",
        instances=[
            SemanticChangeInstance(
                candidate_id="candidate-1",
                before_start=10,
                before_end=12,
                after_start=10,
                after_end=13,
                representations=representations,
            ),
        ],
        occurrence_count=1,
        provenance=provenance,
    )


def _requirement_kinds(candidate: FunctionEvidencePair) -> set[str]:
    return {
        kind
        for kind, _role, _selector, _reason in (
            CandidatePipeline._negative_review_requirements(candidate)
        )
    }


def test_string_only_change_owes_no_type_call_or_microcode_evidence():
    """A changed string reference raises none of the memory-semantics questions."""
    candidate = _semantic_candidate()
    candidate.change_units = [_change_unit(["strings"])]

    assert _requirement_kinds(candidate) == set()


def test_call_graph_change_owes_call_context_evidence():
    candidate = _semantic_candidate()
    candidate.change_units = [_change_unit(["call_graph"])]

    assert _requirement_kinds(candidate) == {"callers", "callees"}


def test_truncated_call_context_owes_call_evidence_even_without_a_graph_change():
    """The prefetched bundle only substitutes for the tool when it is complete."""
    candidate = _semantic_candidate()
    candidate.before.context_truncated = True

    requirements = CandidatePipeline._negative_review_requirements(candidate)

    assert ("callers", "before", "0x00001000") in {
        (kind, role, selector) for kind, role, selector, _reason in requirements
    }
    assert ("callers", "after", "0x00001020") not in {
        (kind, role, selector) for kind, role, selector, _reason in requirements
    }


def test_representation_delta_owes_microcode_without_a_body_hunk():
    """No line-level hunk means pseudocode cannot localize the change."""
    candidate = _semantic_candidate()
    candidate.change_units = [
        _change_unit(["analysis_status"], provenance="representation_delta"),
    ]

    assert _requirement_kinds(candidate) == {"microcode_slice"}


def test_unavailable_evidence_the_change_never_needed_does_not_block_rejection():
    """An unrelated tool gap is a diagnostic, not grounds to withhold a rejection.

    Blocking on a fixed set of kinds meant a candidate whose change never raised a
    call-graph question was still failed as a pipeline limitation when the callers
    query happened to be unsupported.
    """
    candidate = _semantic_candidate()
    candidate.targeted_evidence = [
        TargetedEvidence(
            request=EvidenceRequest(
                kind="callers",
                role="before",
                function_name_or_address="0x00001000",
                reason="Inspect incoming semantic context.",
            ),
            payload={"status": "unsupported"},
        ),
    ]

    assert "callers" not in _requirement_kinds(candidate)
    assert not CandidatePipeline._negative_review_is_blocked(candidate)


def test_unavailable_required_evidence_still_blocks_rejection():
    candidate = _semantic_candidate()
    candidate.targeted_evidence = [
        TargetedEvidence(
            request=EvidenceRequest(
                kind="type_context",
                role="before",
                function_name_or_address="0x00001000",
                reason="Resolve object and value types.",
            ),
            payload={"status": "unavailable"},
        ),
    ]

    assert "type_context" in _requirement_kinds(candidate)
    assert CandidatePipeline._negative_review_is_blocked(candidate)


def test_candidate_without_semantic_changes_is_never_blocked():
    candidate = _scoped_candidate()

    assert CandidatePipeline._negative_review_requirements(candidate) == []
    assert not CandidatePipeline._negative_review_is_blocked(candidate)


class TestPriorsForRound:
    @staticmethod
    def _revision(hypothesis_id: str, action: str = "support") -> HypothesisRevision:
        return HypothesisRevision(
            hypothesis_id=hypothesis_id,
            action=action,
            evidence_status="supported",
            invariant="The cursor must constrain every destination offset.",
            causal_operation="The cursor is narrowed before it is reused.",
            exploitation_primitive="Direct a later write to a wrapped offset.",
            demonstrated_effect="A later write lands at the wrapped offset.",
            candidate_cwe_ids=["CWE-197"],
            evidence_ids=["before-code-evidence"],
        )

    def test_every_latest_standing_hypothesis_is_visible(self):
        first = self._revision("H-1")
        first_refined = first.model_copy(
            update={"demonstrated_effect": "The write uses the narrowed cursor."},
        )
        second = self._revision("H-2")
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[first, second, first_refined],
        )

        assert CandidatePipeline._priors_for_round(state) == (first_refined, second)

    def test_a_refuted_hypothesis_is_not_visible(self):
        standing = self._revision("H-1")
        refuted = standing.model_copy(update={"action": "refute"})
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[standing, refuted],
        )

        assert CandidatePipeline._priors_for_round(state) == ()

    def test_an_empty_ledger_has_no_priors(self):
        state = CandidateWorkState(candidate_id="candidate-1")
        assert CandidatePipeline._priors_for_round(state) == ()


class TestContractDigest:
    """The investigation cache key tracks the contract, not the whole repository.

    Hashing entire source files meant an argparse help string or a vendored CWE
    catalog update discarded every cached investigation. The catalog especially has
    no bearing: the investigation completes before taxonomy retrieval.
    """

    def test_digest_ignores_modules_the_investigation_does_not_depend_on(self):
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()

        from vdentify.cwe_taxonomy import get_cwe_taxonomy

        get_cwe_taxonomy()

        assert candidate_analysis_contract_digest() == baseline

    def test_reworded_instructions_invalidate_the_cache(self, monkeypatch):
        from vdentify.agents import crew
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()
        monkeypatch.setattr(
            crew,
            "INVESTIGATION_TASK_TEMPLATE",
            crew.INVESTIGATION_TASK_TEMPLATE + "\nAn added instruction.\n",
        )

        assert candidate_analysis_contract_digest() != baseline

    def test_edited_selected_analysis_skill_invalidates_the_cache(self, monkeypatch):
        from vdentify.agents import candidate_analyst
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest(["bounds-capacity-guard"])
        monkeypatch.setattr(
            candidate_analyst,
            "analysis_skill_contract",
            lambda: {"bounds-capacity-guard": "A reworded proof obligation."},
        )

        assert (
            candidate_analysis_contract_digest(["bounds-capacity-guard"])
            != baseline
        )

    def test_editing_a_procedure_the_selector_did_not_name_invalidates_it_too(
        self, monkeypatch,
    ):
        """Unselected is not unseen: the analyst is offered the whole catalog.

        It may load any procedure regardless of what the selector named, so an
        edit to one it actually loaded has to discard the investigation made
        before the edit rather than being reused through it.
        """
        from vdentify.agents import candidate_analyst
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        original = candidate_analyst.analysis_skill_contract
        baseline = candidate_analysis_contract_digest(["bounds-capacity-guard"])

        def changed_unselected():
            contract = original()
            contract["object-lifetime-reclamation"] += "\nChanged elsewhere."
            return contract

        monkeypatch.setattr(
            candidate_analyst,
            "analysis_skill_contract",
            changed_unselected,
        )

        assert (
            candidate_analysis_contract_digest(["bounds-capacity-guard"])
            != baseline
        )

    def test_a_different_selection_invalidates_the_contract(self):
        """Which procedures the prompt points at is part of what was asked."""
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        assert candidate_analysis_contract_digest(
            ["bounds-capacity-guard"],
        ) != candidate_analysis_contract_digest(["object-lifetime-reclamation"])

    def test_changed_tool_set_invalidates_the_cache(self, monkeypatch):
        from vdentify.agents import crew
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()
        monkeypatch.setattr(
            crew,
            "DEEP_ANALYSIS_TOOLS",
            crew.DEEP_ANALYSIS_TOOLS | {"a_newly_exposed_tool"},
        )

        assert candidate_analysis_contract_digest() != baseline

    def test_changed_agent_prompt_invalidates_the_cache(self, monkeypatch):
        from vdentify.agents import candidate_analyst
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()
        monkeypatch.setattr(
            candidate_analyst,
            "candidate_analyst_prompt_contract",
            lambda: {"role": "Someone Else", "goal": "", "backstory": ""},
        )

        assert candidate_analysis_contract_digest() != baseline

    def test_manual_version_bump_invalidates_the_cache(self, monkeypatch):
        """The escape hatch for a semantic change the digest cannot observe."""
        from vdentify.agents import candidate_pipeline
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()
        monkeypatch.setattr(
            candidate_pipeline,
            "CANDIDATE_CONTRACT_VERSION",
            candidate_pipeline.CANDIDATE_CONTRACT_VERSION + 1,
        )

        assert candidate_analysis_contract_digest() != baseline

    def test_cache_is_dropped_when_the_contract_changes(self, tmp_path, monkeypatch):
        """A stale contract must not resurrect an investigation from disk."""
        from vdentify.agents import crew

        candidate = _candidate()
        investigation = CandidateInvestigation(
            candidate_id=candidate.candidate_id,
            analyses=[],
            conclusion="rejected",
            conclusion_reason=(
                "The fixture establishes equivalent behavior on both binary sides."
            ),
        )
        path = tmp_path / "investigations.json"
        CandidateInvestigationCache(path).put(candidate, investigation)

        assert CandidateInvestigationCache(path).get(candidate) == investigation

        monkeypatch.setattr(
            crew,
            "INVESTIGATION_TASK_TEMPLATE",
            crew.INVESTIGATION_TASK_TEMPLATE + "\nAn added instruction.\n",
        )

        assert CandidateInvestigationCache(path).get(candidate) is None


def test_candidate_disposition_is_derived_from_analysis_conclusion():
    assert (
        CandidatePipeline._candidate_disposition(_rejected()) == "non_security"
    )
    unresolved = CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        evidence_requests=[
            EvidenceRequest(
                kind="type_context",
                role="before",
                function_name_or_address="0x1000",
                reason="Resolve the changed object's type before classification.",
            ),
        ],
    )
    assert CandidatePipeline._candidate_disposition(unresolved) == "unresolved"
    supported = _verified_with_flow_claim()
    assert CandidatePipeline._candidate_disposition(supported) == "security_relevant"


def test_investigation_cache_is_scoped_to_targeted_evidence(tmp_path):
    candidate = _candidate()
    cache = CandidateInvestigationCache(tmp_path / "investigations.json")
    initial_investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        conclusion="rejected",
        conclusion_reason=(
            "The fixture establishes equivalent behavior on both binary sides."
        ),
        conclusion_evidence_ids=["fixture-evidence"],
    )
    cache.put(candidate, initial_investigation)

    resumed = CandidateInvestigationCache(tmp_path / "investigations.json")
    assert resumed.get(candidate) == initial_investigation

    candidate.targeted_evidence.append(TargetedEvidence(
        request=EvidenceRequest(
            kind="pseudocode",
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
        conclusion="rejected",
        conclusion_reason=(
            "The refined fixture establishes equivalent behavior on both sides."
        ),
        conclusion_evidence_ids=["fixture-evidence"],
        evidence_requests=[],
    )
    resumed.put(candidate, refined_investigation)
    reloaded = CandidateInvestigationCache(tmp_path / "investigations.json")
    assert reloaded.get(candidate) == refined_investigation

    candidate.targeted_evidence[0].payload["status"] = "changed"
    assert reloaded.get(candidate) is None

    candidate.similarity = 0.75
    assert resumed.get(candidate) is None


def test_work_order_deduplication_reuses_complete_function_body():
    first = EvidenceRequest(
        kind="pseudocode",
        role="before",
        function_name_or_address="0x1000",
        reason="Inspect the unresolved operation in this function.",
    )
    second = first.model_copy(update={"reason": "Inspect the same function body again."})

    assert CandidatePipeline._dedupe_requests([first, second]) == [second]


def test_work_order_deduplication_reuses_completed_immutable_evidence():
    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="0x1000",
        source_instruction_address="0x1010",
        sink_instruction_address="0x1018",
        reason="Verify whether the changed value reaches the sensitive operation.",
    )
    candidate = _candidate()
    candidate.targeted_evidence = [
        TargetedEvidence(request=request, payload={"status": "success", "edges": []}),
    ]

    assert CandidatePipeline._dedupe_requests([request], candidate) == []


def test_work_order_deduplication_canonicalizes_candidate_name_and_address():
    candidate = _scoped_candidate()
    by_name = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        source_instruction_address="0x1010",
        sink_instruction_address="0x1018",
        reason="Inspect the candidate flow using its recovered function name.",
    )
    by_address = by_name.model_copy(
        update={"function_name_or_address": "0x00001000"},
    )

    assert CandidatePipeline._dedupe_requests([by_name, by_address], candidate) == [
        by_address,
    ]


def test_vague_value_flow_request_becomes_microcode_selection_work():
    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        reason="Identify whether the changed value reaches the later operation.",
    )

    normalized = CandidatePipeline._normalize_requests([request])

    assert len(normalized) == 1
    assert normalized[0].kind == "microcode_slice"


def test_source_sink_claim_requests_its_exact_local_instruction_pair():
    assessment = _verified_with_flow_claim()
    state = CandidateWorkState(candidate_id="candidate-1")

    requests = CandidatePipeline._derive_provenance_work_orders(assessment, state)

    value_flow = next(request for request in requests if request.kind == "value_flow")
    assert value_flow.function_name_or_address == "0x1000"
    assert value_flow.source_instruction_address == "0x1010"
    assert value_flow.sink_instruction_address == "0x1018"


def test_a_pair_the_def_use_query_already_answered_is_not_asked_again():
    """No same-block edge is an answer, and the answer does not change.

    The query reads a fixed database, so a second order returns what the first
    did and only the round is spent. Across every saved run the query answered
    this way 352 times against 79 successes, and each one was reordered every
    round for the rest of the candidate's budget.
    """
    assessment = _verified_with_flow_claim()
    state = CandidateWorkState(candidate_id="candidate-1")
    state.value_flow_absences = [("before", "0x1000", "0x1010", "0x1018")]

    requests = CandidatePipeline._derive_provenance_work_orders(assessment, state)

    assert [request for request in requests if request.kind == "value_flow"] == []


def test_the_answer_reaches_the_ledger_through_the_wrapper_the_cli_applies():
    """The recorder reads a payload the CLI has already rewritten.

    Every non-success result is wrapped before this stage: the tool's status
    moves to ``tool_status`` and ``status`` becomes ``"failure"`` so the analyst
    gets a reason and remediation. Matching on ``status`` therefore recorded
    nothing in the run, only in a test that built the payload by hand — so the
    settled pair was reordered every round exactly as before.
    """
    from vdentify.cli import _evidence_failure_payload

    payload = _evidence_failure_payload(
        "value_flow",
        {
            "status": "not_found",
            "function_address": "0x1000",
            "source_instruction_address": "0x1010",
            "sink_instruction_address": "0x1018",
        },
    )
    assert payload["status"] == "failure"
    state = CandidateWorkState(candidate_id="candidate-1")

    CandidatePipeline._record_targeted_provenance(
        state,
        [
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="value_flow",
                    role="before",
                    function_name_or_address="0x1000",
                    source_instruction_address="0x1010",
                    sink_instruction_address="0x1018",
                    reason="Whether the read reaches the store decides the claim.",
                ),
                payload=payload,
            ),
        ],
    )

    assert state.value_flow_absences == [("before", "0x1000", "0x1010", "0x1018")]


def test_a_pair_the_query_answered_against_cannot_reach_verified(tmp_path):
    """No further order is derived, and that silence used to satisfy the gate.

    The tool established only that the pair has no direct same-block edge. It
    says nothing about longer or cross-block flow, so it neither proves nor
    disproves the claim — and a finding may not be called verified on it.
    """
    candidate = _scoped_candidate()
    assessment = _verified_with_flow_claim()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    state.value_flow_absences = [("before", "0x1000", "0x1010", "0x1018")]

    assert CandidatePipeline._refuted_flow_findings(assessment, state) == ["0x1000"]
    # No value_flow order remains, which is precisely why the gate stopped
    # noticing that the claim was never established.
    requests = CandidatePipeline._derive_provenance_work_orders(assessment, state)
    assert [request for request in requests if request.kind == "value_flow"] == []


def test_a_pair_the_query_confirmed_is_not_treated_as_refuted(tmp_path):
    candidate = _scoped_candidate()
    assessment = _verified_with_flow_claim()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    finding = assessment.findings[0]
    state.value_flow_paths = [
        (
            "before",
            finding.function_name,
            finding.function_address,
            finding.source_instruction_address,
            finding.sink_instruction_address,
        ),
    ]

    assert CandidatePipeline._refuted_flow_findings(assessment, state) == []


def test_an_unanswered_pair_is_still_asked_after_a_different_one_settles():
    assessment = _verified_with_flow_claim()
    state = CandidateWorkState(candidate_id="candidate-1")
    state.value_flow_absences = [("before", "0x1000", "0x2220", "0x2228")]

    requests = CandidatePipeline._derive_provenance_work_orders(assessment, state)

    value_flow = next(request for request in requests if request.kind == "value_flow")
    assert value_flow.source_instruction_address == "0x1010"


def test_truncated_hunk_requests_complete_pseudocode():
    candidate = _scoped_candidate()
    candidate.structured_diff_hunks = [
        CodeDiffHunk(
            before_start=300,
            before_end=340,
            after_start=305,
            after_end=345,
            lines=["-omitted"],
            truncated=True,
        ),
    ]

    requests = CandidatePipeline._derive_work_orders(candidate, _rejected())
    code_request = next(request for request in requests if request.kind == "pseudocode")

    assert code_request.function_name_or_address == "0x00001000"
    assert "start_line" not in type(code_request).model_fields
    assert "line_count" not in type(code_request).model_fields


def test_unclassified_candidate_can_request_evidence_before_rejection(tmp_path):
    request = EvidenceRequest(
        kind="pseudocode",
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
            TargetedEvidence(request=requests[0], payload={"status": "success"}),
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
        assert requests == ()
        return _verified_with_flow_claim(), CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
    )
    state = pipeline.states[candidate.candidate_id]
    state.verified_direct_edges = [
        ("before", "main", "0x2000", "copy_field", "0x1000"),
        ("before", "copy_field", "0x1000", "memcpy", "0x3000"),
    ]
    state.value_flow_paths = [
        ("before", "copy_field", "0x1000", "0x1010", "0x1018"),
    ]

    pipeline.run(analyze)

    assert calls == 1
    assert state.state is CandidateState.VERIFIED


def test_finding_that_reverses_a_negative_review_is_supported_not_verified(tmp_path):
    """Negative review may be overturned, but the reversal cannot certify itself."""
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()

    def analyze(call):
        return _verified_with_flow_claim(), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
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
    state.value_flow_paths = [
        ("before", "copy_field", "0x1000", "0x1010", "0x1018"),
    ]
    # An earlier round already concluded the change was not security relevant and
    # spent a round proving it.
    state.negative_review_rounds = 1

    pipeline.run(analyze)

    assert state.state is CandidateState.SUPPORTED
    assessment = pipeline.assessments[candidate.candidate_id]
    assert assessment.findings


class TestUnobtainableEvidence:
    """A tool that cannot produce a record must not be asked again every round.

    ``cli._evidence_failure_payload`` normalizes every failure to
    ``status="failure"`` and records the tool's own verdict under ``tool_status``, so
    readers that inspect ``status`` alone never see permanent unavailability.
    """

    @staticmethod
    def _normalized_failure(tool_status: str) -> dict:
        """The exact shape `_evidence_failure_payload` produces."""
        return {
            "status": "failure",
            "tool_status": tool_status,
            "edges": [],
            "failure": {
                "code": f"value_flow_{tool_status}",
                "reason": "microcode status is missing for the selected function",
                "remediation": ["Use assembly when microcode is unavailable."],
                "retryable": tool_status not in {"unavailable", "unsupported"},
            },
        }

    @staticmethod
    def _request() -> EvidenceRequest:
        return EvidenceRequest(
            kind="value_flow",
            role="before",
            function_name_or_address="copy_field",
            source_instruction_address="0x1010",
            sink_instruction_address="0x1018",
            reason="Establish whether the retained pointer is later dereferenced.",
        )

    def test_normalized_unavailable_failure_is_unobtainable(self):
        from vdentify.agents.candidate_pipeline import _evidence_unobtainable

        payload = self._normalized_failure("unavailable")
        # The outer status alone would say nothing but "failure".
        assert payload["status"] == "failure"
        assert _evidence_unobtainable(payload)

    def test_raw_unavailable_status_is_unobtainable(self):
        """A payload that never passed through the normalizer keeps its raw status."""
        from vdentify.agents.candidate_pipeline import _evidence_unobtainable

        assert _evidence_unobtainable({"status": "unavailable"})
        assert _evidence_unobtainable({"status": "unsupported"})

    def test_retryable_failure_is_not_unobtainable(self):
        from vdentify.agents.candidate_pipeline import (
            _evidence_attempt_settled,
            _evidence_unobtainable,
        )

        payload = self._normalized_failure("error")
        assert payload["failure"]["retryable"] is True
        assert not _evidence_unobtainable(payload)
        assert not _evidence_attempt_settled(payload)

    def test_not_found_settles_only_the_exact_request(self):
        from vdentify.agents.candidate_pipeline import (
            _evidence_attempt_settled,
            _evidence_unobtainable,
        )

        payload = self._normalized_failure("not_found")

        assert not _evidence_unobtainable(payload)
        assert _evidence_attempt_settled(payload)

    def test_success_settles_the_attempt(self):
        from vdentify.agents.candidate_pipeline import (
            _evidence_attempt_settled,
            _evidence_unobtainable,
        )

        assert _evidence_attempt_settled({"status": "success"})
        assert not _evidence_unobtainable({"status": "success"})

    def test_unobtainable_request_is_not_reissued(self):
        candidate = _candidate()
        request = self._request()
        candidate.targeted_evidence = [
            TargetedEvidence(
                request=request,
                payload=self._normalized_failure("unavailable"),
            ),
        ]

        surviving = CandidatePipeline._dedupe_requests([request], candidate)

        assert surviving == []

    def test_retryable_failure_is_reissued(self):
        """A transient failure is a missed attempt, not a settled one."""
        candidate = _candidate()
        request = self._request()
        candidate.targeted_evidence = [
            TargetedEvidence(
                request=request,
                payload=self._normalized_failure("error"),
            ),
        ]

        surviving = CandidatePipeline._dedupe_requests([request], candidate)

        assert [item.kind for item in surviving] == ["value_flow"]

    def test_negative_review_sees_the_unavailable_key(self):
        candidate = _candidate()
        request = self._request()
        candidate.targeted_evidence = [
            TargetedEvidence(
                request=request,
                payload=self._normalized_failure("unavailable"),
            ),
        ]

        assert CandidatePipeline._unavailable_evidence_keys(candidate) == {
            ("value_flow", "before", "copy_field"),
        }


def test_supported_hypothesis_without_a_finding_retries_while_rounds_remain(tmp_path):
    """Classifying nothing from a supported hypothesis costs a round, not the candidate.

    The investigation supports a hypothesis and the taxonomy stage returns no finding.
    That is an agent-output shortfall, so it is retried like any other; failing at once
    abandoned candidates with rounds still unused, and the same hypothesis did classify
    on a later attempt.
    """
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()
    calls = 0

    def analyze(call):
        nonlocal calls
        calls += 1
        supported = _verified_with_flow_claim()
        if calls == 1:
            # A supported hypothesis, no finding, and nothing left to ask for.
            return (
                supported.model_copy(
                    update={"findings": [], "evidence_requests": []},
                ),
                CandidateRunMetrics(total_tokens=10),
            )
        return supported, CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    state.verified_direct_edges = [
        ("before", "main", "0x2000", "copy_field", "0x1000"),
        ("before", "copy_field", "0x1000", "memcpy", "0x3000"),
    ]
    state.value_flow_paths = [
        ("before", "copy_field", "0x1000", "0x1010", "0x1018"),
    ]

    pipeline.run(analyze)

    # The second attempt classified the same hypothesis, so the candidate carries a
    # finding instead of being abandoned. Which accepting state it earns depends on
    # whether provenance is complete, which is not what this test fixes.
    assert calls == 2
    assert state.state is not CandidateState.INSUFFICIENT
    assert state.state in {CandidateState.VERIFIED, CandidateState.SUPPORTED}
    assert pipeline.assessments[candidate.candidate_id].findings


def test_rounds_exhausted_keeps_an_assessment_that_passed_every_gate(tmp_path):
    """Running out of rounds means refinement stopped, not that findings are unsupported.

    A round that classified a finding and asked one further question used to lose the
    finding: the request kept the loop going, the rounds ran out, and the exhaustion
    branch failed the candidate unconditionally even though its assessment had already
    passed every gate.
    """
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()

    def analyze(call):
        # Every round classifies a finding and still asks for one more record, so
        # `pending` is never empty and the loop always reaches exhaustion.
        assessment = _verified_with_flow_claim()
        return (
            assessment.model_copy(
                update={
                    "evidence_requests": [
                        EvidenceRequest(
                            kind="value_flow",
                            role="before",
                            function_name_or_address="copy_field",
                            source_instruction_address="0x1010",
                            sink_instruction_address="0x1018",
                            reason="Trace the retained pointer to a later dereference.",
                        ),
                    ],
                },
            ),
            CandidateRunMetrics(total_tokens=10),
        )

    def execute(requests):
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
    state.value_flow_paths = [
        ("before", "copy_field", "0x1000", "0x1010", "0x1018"),
    ]

    pipeline.run(analyze)

    assert state.state is CandidateState.SUPPORTED
    assert state.failure_category == "pipeline_limitation"
    assert state.evidence_requests
    assert any(
        code == "evidence_budget_exhausted"
        for _category, code, _message in pipeline.diagnostics()
    )
    assert pipeline.assessments[candidate.candidate_id].findings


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
                    },
                },
                "assessments": {},
            },
        ),
        encoding="utf-8",
    )

    def analyze(call):
        candidate, requests = call.candidate, call.work_orders
        # The order is what the evidence answers, so both reach the analyst. This
        # asserted `requests == ()` and so agreed with the defect it was named for:
        # every prompt of every run stated that no work order had been placed.
        assert requests == (request,)
        assert candidate.targeted_evidence[0].request == request
        return _rejected(candidate.candidate_id), CandidateRunMetrics(total_tokens=10)

    def execute(requests):
        assert requests == (request,)
        return [
            TargetedEvidence(
                request=request,
                payload={"status": "success", "entries": []},
            ),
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


def test_resume_ignores_a_checkpoint_entry_the_current_schema_rejects(tmp_path):
    """A checkpoint the schema has outgrown costs its candidate, not the run.

    Every other unusable checkpoint is dropped and the candidate is analysed again.
    An entry that no longer validates is the same situation — it is a cache written
    before a field gained a constraint — but it escaped as a ValidationError and
    ended the run at startup, before any candidate had been looked at.
    """
    checkpoint = tmp_path / "state.json"
    CandidatePipeline([_candidate()], checkpoint)._checkpoint()
    payload = json.loads(checkpoint.read_text(encoding="utf-8"))
    payload["assessments"]["candidate-1"] = {"candidate_id": "candidate-1"}
    checkpoint.write_text(json.dumps(payload), encoding="utf-8")

    resumed = CandidatePipeline([_candidate()], checkpoint)

    assert resumed.states["candidate-1"].state is CandidateState.CONTEXT_READY
    assert resumed.assessments == {}


def test_resume_ignores_a_checkpoint_state_the_current_schema_rejects(tmp_path):
    """The saved work state is dropped on the same terms as the saved assessment."""
    checkpoint = tmp_path / "state.json"
    CandidatePipeline([_candidate()], checkpoint)._checkpoint()
    payload = json.loads(checkpoint.read_text(encoding="utf-8"))
    payload["states"]["candidate-1"]["metrics"] = "not-a-metrics-object"
    checkpoint.write_text(json.dumps(payload), encoding="utf-8")

    resumed = CandidatePipeline([_candidate()], checkpoint)

    assert resumed.states["candidate-1"].state is CandidateState.CONTEXT_READY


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

    assert len(assessments) == 1
    assert assessments[0].candidate_id == "second"
    assert assessments[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert pipeline.states["first"].state is CandidateState.AGENT_ERROR
    assert pipeline.states["second"].state is CandidateState.REJECTED
    assert pipeline.diagnostics()[0][:2] == (
        "agent_error",
        "candidate_output_error",
    )


def _supported_without_findings(
    candidate_id: str = "candidate-1",
    evidence_requests: tuple = (),
) -> CandidateAssessment:
    """A retained hypothesis that classification produced no finding for."""
    return CandidateAssessment(
        candidate_id=candidate_id,
        analyses=[],
        findings=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="supported",
                hypothesis_id="lifetime-hypothesis",
                invariant="A referenced object must stay valid across the parse.",
                causal_operation="The value is held across a call that can reclaim it.",
                demonstrated_effect="A later read can reach reclaimed storage.",
                candidate_cwe_ids=["CWE-416"],
                evidence_ids=["before-code-evidence"],
            ),
        ],
        conclusion="supported",
        conclusion_reason=(
            "The changed body establishes the retention and the intervening call."
        ),
        conclusion_evidence_ids=["before-code-evidence"],
        evidence_requests=list(evidence_requests),
    )


def test_outstanding_requests_make_an_unclassified_hypothesis_a_limitation(tmp_path):
    """A round that ended with the classifier still waiting is a capability gap.

    Whether any tool could have answered the request is a property of the pipeline,
    so this must not be filed against the agent.
    """
    from vdentify.schemas.models import EvidenceRequest

    candidate = _candidate("candidate-1")
    request = EvidenceRequest(
        kind="pseudocode",
        role="after",
        function_name_or_address="sub_1",
        reason="Determine whether the intervening call can reclaim the object.",
    )

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda call: (
            _supported_without_findings(call.candidate.candidate_id, (request,)),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    assert pipeline.states["candidate-1"].state is CandidateState.INSUFFICIENT
    codes = {code for _category, code, _message in pipeline.diagnostics()}
    assert "hypothesis_unclassified_pending_evidence" in codes
    categories = {
        category
        for category, code, _message in pipeline.diagnostics()
        if code == "hypothesis_unclassified_pending_evidence"
    }
    assert categories == {"pipeline_limitation"}


def test_declining_without_asking_is_an_agent_error(tmp_path):
    candidate = _candidate("candidate-1")

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda call: (
            _supported_without_findings(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    reported = {
        code: category for category, code, _message in pipeline.diagnostics()
    }
    assert reported.get("hypothesis_unclassified_without_reason") == "agent_error"


def _claim_naming(text: str) -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="supported",
                invariant="The accumulated count and the buffer offset must agree.",
                causal_operation="The before side truncates the count to 16 bits.",
                demonstrated_effect="The offset wraps while the allocation has grown.",
                candidate_cwe_ids=["CWE-681"],
                evidence_ids=["before-code-evidence"],
                uncertainty=text,
            ),
        ],
        conclusion="supported",
        conclusion_reason="The truncation and its numeric effect are established.",
    )


def test_a_claim_naming_an_unread_function_derives_a_body_request():
    """The analyst is told a claim needs body evidence; nothing enforced it.

    A measured candidate reached a supported conclusion whose uncertainty named two read
    callees, said their memory contract was unestablished, and requested neither.
    """
    candidate = _candidate("candidate-1")
    assessment = _claim_naming(
        "It does not establish that sub_AAB40 or sub_AAB30 writes exactly the "
        "requested number of bytes.",
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._unread_function_orders(candidate, assessment, state)

    assert [order.function_name_or_address for order in orders] == [
        "sub_AAB40",
        "sub_AAB30",
    ]
    assert all(order.kind == "pseudocode" for order in orders)


def test_a_function_already_read_is_not_requested_again():
    from vdentify.schemas.models import TargetedEvidence

    candidate = _candidate("candidate-1")
    assessment = _claim_naming("The write contract of sub_AAB40 is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="pseudocode",
                    role="before",
                    function_name_or_address="sub_AAB40",
                    reason="Read the write helper body to establish its contract.",
                ),
                payload={"status": "success"},
            ),
        ],
    )

    assert CandidatePipeline._unread_function_orders(candidate, assessment, state) == []


def test_a_body_request_that_failed_is_asked_again():
    """Nothing looked at what came back, only at what was asked for.

    A pseudocode order that produced no answer counted as a body that had been
    read, so the order was never reissued and a claim could rest on a body that
    never materialised.
    """
    from vdentify.schemas.models import TargetedEvidence

    candidate = _candidate("candidate-1")
    assessment = _claim_naming("The write contract of sub_AAB40 is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="pseudocode",
                    role="before",
                    function_name_or_address="sub_AAB40",
                    reason="Read the write helper body to establish its contract.",
                ),
                payload={"status": "failure", "reason": "query evaluation failed"},
            ),
        ],
    )

    orders = CandidatePipeline._unread_function_orders(candidate, assessment, state)

    assert [order.function_name_or_address for order in orders] == ["sub_AAB40"]


def test_a_body_the_decompiler_cannot_produce_is_not_asked_again():
    """An answer stays an answer even when it is "there is none".

    Reissuing it every round for the rest of the candidate spends the budget on
    a question already settled.
    """
    from vdentify.schemas.models import TargetedEvidence

    candidate = _candidate("candidate-1")
    assessment = _claim_naming("The write contract of sub_AAB40 is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="pseudocode",
                    role="before",
                    function_name_or_address="sub_AAB40",
                    reason="Read the write helper body to establish its contract.",
                ),
                payload={
                    "status": "failure",
                    "tool_status": "unavailable",
                    "reason": "decompilation failed",
                },
            ),
        ],
    )

    assert CandidatePipeline._unread_function_orders(candidate, assessment, state) == []


def test_the_candidate_own_identities_are_never_re_requested():
    """Both sides of the pair are already supplied, so naming them asks for nothing."""
    candidate = _candidate("candidate-1")
    named = candidate.before.function_name
    assessment = _claim_naming(f"The truncation inside {named} is established.")
    state = CandidateWorkState(candidate_id="candidate-1")

    assert CandidatePipeline._unread_function_orders(candidate, assessment, state) == []


def test_prose_that_names_no_generated_function_derives_nothing():
    """Only a decompiler-generated name is a selector a tool accepts."""
    candidate = _candidate("candidate-1")
    assessment = _claim_naming(
        "It does not establish that the read helper bounds its write.",
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    assert CandidatePipeline._unread_function_orders(candidate, assessment, state) == []


def _candidate_with_callees(
    before: tuple[str, ...] = (), after: tuple[str, ...] = (),
) -> FunctionEvidencePair:
    candidate = _candidate("candidate-1")
    assert candidate.before is not None
    candidate.after = candidate.before.model_copy(update={"role": "after"})
    candidate.before.callees = list(before)
    candidate.after.callees = list(after)
    candidate.removed_callees = [name for name in before if name not in after]
    candidate.added_callees = [name for name in after if name not in before]
    return candidate


def test_a_body_order_names_the_side_the_function_exists_on():
    """A patch that introduces a helper is described by naming that helper.

    Ordering every cited body against the before side spent half of one measured
    round on ``selector 'sub_X' names no function in the before binary``, and the
    analyst then recorded the function it never read as an evidence gap that kept
    its hypothesis unresolved.
    """
    candidate = _candidate_with_callees(
        before=("sub_AA1000", "sub_AA3000"), after=("sub_AA2000", "sub_AA3000"),
    )

    assert CandidatePipeline._selector_role(candidate, "sub_AA2000") == "after"
    assert CandidatePipeline._selector_role(candidate, "sub_AA1000") == "before"
    # Present on both sides: the weakness claim is about the before side.
    assert CandidatePipeline._selector_role(candidate, "sub_AA3000") == "before"
    # Unknown to either listing: nothing justifies preferring the patched side.
    assert CandidatePipeline._selector_role(candidate, "sub_AA9000") == "before"


def test_a_claim_leaning_on_a_distant_function_asks_whether_it_can_run():
    candidate = _candidate_with_callees(before=("sub_AA1000",), after=("sub_AA1000",))
    assessment = _claim_naming(
        "It is not established whether sub_BB2000 can run during this span.",
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._reachability_orders(
        candidate, assessment, state,
    )

    assert [
        (order.kind, order.function_name_or_address, tuple(order.related_functions))
        for order in orders
    ] == [("call_path", candidate.before.function_address, ("sub_BB2000",))]
    assert orders[0].max_depth == 2


def test_a_direct_callee_is_not_asked_about_because_adjacency_is_already_known():
    candidate = _candidate_with_callees(before=("sub_AA1000",), after=("sub_AA1000",))
    assessment = _claim_naming("The claim rests on what sub_AA1000 does.")
    state = CandidateWorkState(candidate_id="candidate-1")

    assert (
        CandidatePipeline._reachability_orders(candidate, assessment, state)
        == []
    )


def test_managed_reachability_orders_body_then_flow_then_callees():
    candidate = _managed_root_candidate("candidate-1")
    assessment = _verified_with_flow_claim()
    hypothesis = assessment.weakness_hypotheses[0]
    hypothesis.evidence_status = "unresolved"
    hypothesis.procedure_ids = ["managed-reachability-root"]
    state = CandidateWorkState(
        candidate_id="candidate-1",
        selected_analysis_skills=[
            AnalysisSkillProvenance(
                skill_id="managed-reachability-root",
                content_digest="0" * 64,
            ),
        ],
    )

    body_orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, state,
    )
    assert [order.kind for order in body_orders] == ["pseudocode", "pseudocode"]
    assert {order.role for order in body_orders} == {"before", "after"}

    state.targeted_evidence.extend(
        TargetedEvidence(request=order, payload={"status": "success", "code": "body"})
        for order in body_orders
    )
    flow_orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, state,
    )
    assert [order.kind for order in flow_orders] == [
        "def_use_summary",
        "def_use_summary",
    ]

    state.targeted_evidence.extend(
        TargetedEvidence(request=order, payload={"status": "success", "rows": []})
        for order in flow_orders
    )
    callee_orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, state,
    )
    assert [order.kind for order in callee_orders] == ["callees", "callees"]


def _managed_root_state(candidate_id: str = "candidate-1") -> CandidateWorkState:
    return CandidateWorkState(
        candidate_id=candidate_id,
        selected_analysis_skills=[
            AnalysisSkillProvenance(
                skill_id="managed-reachability-root",
                content_digest="0" * 64,
            ),
        ],
    )


def test_managed_reachability_orders_run_on_an_absence_of_evidence_refutation():
    """A refutation for missing representations must not kill the frontier.

    The observed false negative round emitted no hypothesis and refuted
    managed-reachability-root because "no available body establishes a
    runtime-scanned registry". That absence record is unresolved coverage, so the
    deterministic frontier still owes the candidate the body, flow, and callee
    evidence the scanner question is answered from.
    """
    candidate = _managed_root_candidate()
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        conclusion="unresolved",
        procedure_refutations=[
            AnalysisProcedureRefutation(
                procedure_id="managed-reachability-root",
                evidence_kind="absence_of_evidence",
                reason=(
                    "No available body establishes that the registry is "
                    "runtime-scanned."
                ),
                evidence_refs=[
                    HypothesisEvidenceRef(role="before", function_name="copy_field"),
                ],
            ),
        ],
    )
    state = _managed_root_state()

    orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, state,
    )

    assert [order.kind for order in orders] == ["pseudocode", "pseudocode"]
    assert {order.role for order in orders} == {"before", "after"}


def test_managed_reachability_orders_stop_after_a_named_contradiction():
    candidate = _managed_root_candidate()
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        conclusion="rejected",
        procedure_refutations=[
            AnalysisProcedureRefutation(
                procedure_id="managed-reachability-root",
                evidence_kind="contradictory_evidence",
                contradicts_fact=(
                    "The cited body shows the storage is a stack-local array "
                    "whose extent this function owns."
                ),
                reason=(
                    "The cited body shows the storage is a stack-local array whose "
                    "extent this function owns, not runtime-managed state."
                ),
                evidence_refs=[
                    HypothesisEvidenceRef(role="before", function_name="copy_field"),
                ],
            ),
        ],
    )

    orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, _managed_root_state(),
    )

    assert orders == []


def test_managed_reachability_orders_require_the_structural_signature():
    """Selection alone does not sustain the frontier: the hunks must still match.

    ``state.selected_analysis_skills`` is a union over every round, so a procedure
    selected once stays recorded forever. The frontier reads the candidate's own
    changed CTree operations so it stops following a signature the structure no
    longer carries.
    """
    candidate = _scoped_candidate()  # No structured diff hunks.
    hypothesis = _verified_with_flow_claim().weakness_hypotheses[0]
    hypothesis.evidence_status = "unresolved"
    hypothesis.procedure_ids = ["managed-reachability-root"]
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        weakness_hypotheses=[hypothesis],
    )

    orders = CandidatePipeline._managed_reachability_orders(
        candidate, assessment, _managed_root_state(),
    )

    assert orders == []


def test_round_must_cover_every_deterministically_selected_procedure(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    state.selected_analysis_skills = [
        AnalysisSkillProvenance(
            skill_id="managed-reachability-root",
            content_digest="0" * 64,
        ),
    ]
    assessment = _verified_with_flow_claim(candidate.candidate_id)

    error = CandidatePipeline._merge_round_artifacts(candidate, state, assessment)
    assert error == (
        "Round did not evaluate selected analysis procedures: managed-reachability-root"
    )

    assessment.weakness_hypotheses[0].procedure_ids = [
        "managed-reachability-root",
    ]
    # The semantic-change gate requires the hypothesis to name the change unit it
    # explains when the candidate carries one; the fixture candidate does.
    assessment.weakness_hypotheses[0].change_ids = ["change-1"]
    assert CandidatePipeline._merge_round_artifacts(candidate, state, assessment) == ""


def test_a_read_body_is_asked_about_even_when_the_claim_stopped_naming_it():
    """Spending a work order on a body is itself the signal the claim leans on it.

    One measured round read a runtime operation's body, then wrote that it could
    not establish whether that operation ran within the changed span.
    """
    candidate = _candidate_with_callees(before=("sub_AA1000",), after=("sub_AA1000",))
    assessment = _claim_naming("The reachability of the runtime path is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[_read_body("sub_BB2000", "void sub_BB2000() { }")],
    )

    orders = CandidatePipeline._reachability_orders(
        candidate, assessment, state,
    )

    assert [tuple(order.related_functions) for order in orders] == [("sub_BB2000",)]


def test_a_reachability_question_is_asked_only_once():
    candidate = _candidate_with_callees(before=("sub_AA1000",), after=("sub_AA1000",))
    assessment = _claim_naming("Whether sub_BB2000 runs here is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="call_path",
                    role="before",
                    function_name_or_address=candidate.before.function_address,
                    related_functions=["sub_BB2000"],
                    reason="Whether that operation can run within the span.",
                ),
                payload={"status": "success", "reachable": False},
            ),
        ],
    )

    assert (
        CandidatePipeline._reachability_orders(candidate, assessment, state)
        == []
    )


def test_reachability_requests_are_capped_per_round():
    candidate = _candidate_with_callees(before=("sub_AA1000",), after=("sub_AA1000",))
    assessment = _claim_naming(
        " ".join(f"sub_{index:05X}" for index in range(0x22222, 0x22232)),
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._reachability_orders(
        candidate, assessment, state,
    )

    assert len(orders) == UNREAD_FUNCTION_ORDER_LIMIT


def test_body_requests_are_capped_per_round():
    candidate = _candidate("candidate-1")
    assessment = _claim_naming(
        " ".join(f"sub_{index:05X}" for index in range(0x11111, 0x11121)),
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._unread_function_orders(candidate, assessment, state)

    assert len(orders) == UNREAD_FUNCTION_ORDER_LIMIT


def test_a_round_that_asks_for_something_still_owes_its_unread_bodies(tmp_path):
    """The body-evidence obligation is not waived by the round asking for anything.

    Deriving the body orders only when the round asked for nothing made the rule
    conditional on the investigator's own request list. A measured candidate named
    an unread function in its uncertainty and emitted one request of its own; the
    request survived, the obligation was dropped, and that function stayed unread
    for every remaining round.
    """
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()

    own_request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        reason="Determine whether the copy length reaches the destination write.",
    )

    def analyze(call):
        supported = _verified_with_flow_claim()
        hypothesis = supported.weakness_hypotheses[0].model_copy(
            update={
                "uncertainty": (
                    "It is not established that sub_AAB40 writes exactly the "
                    "requested number of bytes."
                ),
            },
        )
        return (
            supported.model_copy(
                update={
                    "weakness_hypotheses": [hypothesis],
                    "findings": [
                        supported.findings[0].model_copy(update={"verified": False}),
                    ],
                    "evidence_requests": [own_request],
                },
            ),
            CandidateRunMetrics(total_tokens=10),
        )

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(analyze)

    pending = pipeline.states[candidate.candidate_id].evidence_requests
    # Both survive: the investigator keeps the kind of evidence it asked for, and
    # the claim still owes a body for the function it assigned behaviour to.
    assert any(order.kind == own_request.kind for order in pending)
    assert any(
        order.kind == "pseudocode"
        and order.function_name_or_address == "sub_AAB40"
        for order in pending
    )


def test_a_gated_finding_retries_with_the_verdict_and_fresh_orders(tmp_path):
    """A retry after the gate drops everything is a correction, not another draw.

    The round used to be re-run on the inputs that produced the dropped answer and
    with no new work order at all: one measured candidate rebuilt a byte-identical
    classification prompt in rounds one and three and lost both to the same
    rejection.
    """
    from vdentify.agents.llm_hooks import reset_tool_call_counter

    reset_tool_call_counter()
    candidate = _candidate()
    calls: list[tuple[tuple[str, ...], tuple[str, ...]]] = []

    def analyze(call):
        # Orders are executed before the call is built, so what the retry actually
        # receives is the evidence they produced.
        calls.append((
            call.gate_rejections,
            tuple(
                evidence.request.function_name_or_address
                for evidence in call.candidate.targeted_evidence
            ),
        ))
        supported = _verified_with_flow_claim()
        hypothesis = supported.weakness_hypotheses[0].model_copy(
            update={
                "uncertainty": (
                    "It is not established that sub_AAB40 writes exactly the "
                    "requested number of bytes."
                ),
            },
        )
        # A Pillar is a property of the answer, so the gate drops every finding.
        return (
            supported.model_copy(
                update={
                    "weakness_hypotheses": [hypothesis],
                    "findings": [
                        supported.findings[0].model_copy(
                            update={"cwe_id": "CWE-664"},
                        ),
                    ],
                    "cwe_adjudications": [
                        supported.cwe_adjudications[0].model_copy(
                            update={
                                "selected_cwe_id": "CWE-664",
                                "rejected_cwe_ids": ["CWE-120"],
                            },
                        ),
                    ],
                    "evidence_requests": [],
                },
            ),
            CandidateRunMetrics(total_tokens=10),
        )

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        work_order_executor=lambda requests: [
            TargetedEvidence(request=request, payload={"status": "success"})
            for request in requests
        ],
    )
    pipeline.run(analyze)

    assert len(calls) > 1, "a dropped finding should still buy a retry"
    first_rejections, first_evidence = calls[0]
    retry_rejections, retry_evidence = calls[1]
    # The verdict is on an answer, so the first attempt is never told about one.
    assert first_rejections == ()
    assert any("Pillar" in reason for reason in retry_rejections)
    # The retry is not the same question again: it also carries the body the claim
    # owed, which the round that produced the rejected finding never read.
    assert retry_evidence != first_evidence
    assert "sub_AAB40" in retry_evidence


def _rejection(reason: str, conclusion: str = "rejected") -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        weakness_hypotheses=[],
        hypothesis_refutations=[
            HypothesisRefutation(
                hypothesis_label="H1",
                hypothesis_id="hypothesis-1",
                reason=reason,
            ),
        ],
        conclusion=conclusion,
        conclusion_reason="The before side upholds the invariant H1 claimed.",
    )


def _read_body(
    selector: str,
    code: str,
    role: Literal["before", "after"] = "before",
) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="pseudocode",
            role=role,
            function_name_or_address=selector,
            reason="Read the body before assigning it a behaviour.",
        ),
        payload={"status": "success", "function_name": selector, "code": code},
    )


def _callee_evidence(
    selector: str,
    callees: tuple[str, ...],
    role: Literal["before", "after"] = "before",
) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="callees",
            role=role,
            function_name_or_address=selector,
            reason="List the bounded resolved-callee frontier.",
        ),
        payload={
            "status": "success",
            "edges": [
                {"caller": selector, "callee": callee}
                for callee in callees
            ],
        },
    )


def test_a_rejection_naming_an_unread_function_derives_a_body_request():
    """The body-evidence rule bound asserting claims and left denying ones free."""
    candidate = _candidate("candidate-1")
    assessment = _rejection(
        "No collection can run in that span: sub_BB100 only forwards to the allocator.",
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert [order.function_name_or_address for order in orders] == ["sub_BB100"]
    assert all(order.kind == "pseudocode" for order in orders)


def test_an_unresolved_frontier_lists_callees_before_reading_children():
    candidate = _candidate("candidate-1")
    assessment = _rejection(
        "The span is clean because sub_BB100 allocates only through sub_BB200.",
    )
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _read_body("sub_BB100", "1\tvoid sub_BB100() { helper(); }"),
            _read_body("sub_BB200", "1\tvoid sub_BB200() { return; }"),
        ],
    )

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert {order.function_name_or_address for order in orders} == {
        "sub_BB100",
        "sub_BB200",
    }
    assert all(order.kind == "callees" for order in orders)


def test_an_unresolved_frontier_reads_resolved_children_after_listing():
    candidate = _candidate("candidate-1")
    assessment = _rejection("The span depends on sub_BB100.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _read_body("sub_BB100", "1\tvoid sub_BB100() { helper(); }"),
            _callee_evidence("sub_BB100", ("sub_BB200", "sub_BB300")),
        ],
    )

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert [order.function_name_or_address for order in orders] == [
        "sub_BB200",
        "sub_BB300",
    ]
    assert all(order.kind == "pseudocode" for order in orders)


def test_a_supported_conclusion_derives_no_rejection_closure():
    """The closure answers a negative existential; an asserting claim is not one."""
    candidate = _candidate("candidate-1")
    assessment = _rejection(
        "The span is clean because sub_BB100 allocates only through sub_BB200.",
        conclusion="supported",
    )
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _read_body("sub_BB100", "1\tvoid sub_BB100() { sub_BB300(); }"),
        ],
    )

    assert (
        CandidatePipeline._unresolved_callee_frontier_orders(
            candidate, assessment, state,
        )
        == []
    )


def test_a_rejection_that_cites_no_function_derives_nothing():
    candidate = _candidate("candidate-1")
    assessment = _rejection("The changed operation preserves the bound invariant.")
    state = CandidateWorkState(candidate_id="candidate-1")

    assert (
        CandidatePipeline._unresolved_callee_frontier_orders(
            candidate, assessment, state,
        )
        == []
    )


def test_rejection_closure_requests_are_capped_per_round():
    candidate = _candidate("candidate-1")
    assessment = _rejection("The span is clean because sub_BB100 does nothing else.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _read_body("sub_BB100", "1\tvoid sub_BB100() { helper(); }"),
            _callee_evidence(
                "sub_BB100",
                tuple(f"sub_{index:05X}" for index in range(0x22221, 0x22231)),
            ),
        ],
    )

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert len(orders) == UNREAD_FUNCTION_ORDER_LIMIT


def _claim_revision(primitive: str, steps: int) -> HypothesisRevision:
    return HypothesisRevision(
        hypothesis_id="same-claim",
        action="support",
        invariant="A value reachable only from a scanned root must stay recorded.",
        causal_operation="The before side omits the temporary record.",
        demonstrated_effect="A later consumer may read reclaimed storage.",
        exploitation_primitive=primitive,
        causal_chain=[f"step {index + 1}" for index in range(steps)],
        candidate_cwe_ids=["CWE-416"],
        evidence_ids=["before-code-evidence"],
    )


def test_a_terser_later_revision_does_not_erase_what_an_earlier_one_established():
    """An omitted field is an omission, not a retraction.

    The gate reads the standing revision. A round restating a claim more briefly would
    otherwise drop the primitive and chain, and the gate would discard a finding built
    from a claim the run did establish.
    """
    state = CandidateWorkState(
        candidate_id="candidate-1",
        hypothesis_ledger=[
            _claim_revision("Hold a value across an allocating call.", 2),
            _claim_revision("", 0),
        ],
    )

    standing = CandidatePipeline._latest_hypothesis_actions(state)["same-claim"]

    assert standing.exploitation_primitive == "Hold a value across an allocating call."
    assert len(standing.causal_chain) == 2


def test_a_later_revision_that_restates_a_field_wins_however_short():
    """A non-empty field is the round deliberately revising the claim."""
    state = CandidateWorkState(
        candidate_id="candidate-1",
        hypothesis_ledger=[
            _claim_revision("Hold a value across an allocating call.", 3),
            _claim_revision("Reach the span with a parsed request.", 2),
        ],
    )

    standing = CandidatePipeline._latest_hypothesis_actions(state)["same-claim"]

    assert standing.exploitation_primitive == "Reach the span with a parsed request."
    assert len(standing.causal_chain) == 2


def test_carrying_detail_forward_never_revives_a_refuted_claim():
    """The action is still last-wins, so a withdrawal stays a withdrawal."""
    refutation = _claim_revision("", 0).model_copy(update={"action": "refute"})
    state = CandidateWorkState(
        candidate_id="candidate-1",
        hypothesis_ledger=[
            _claim_revision("Hold a value across an allocating call.", 2),
            refutation,
        ],
    )

    standing = CandidatePipeline._latest_hypothesis_actions(state)["same-claim"]

    assert standing.action == "refute"


def test_a_reachability_finding_with_a_partial_chain_survives_the_gate():
    """The measured shape: a claim whose terminal step is unproven, reported with its gap.

    Two steps are establishable for a missing-root claim — the value is not recorded
    while an allocating call runs, and that call reaches the same runtime — while the
    reclamation itself is not. The finding carries the gap, and nothing in the gate
    may drop it for that.
    """
    from vdentify.schemas.models import SeverityLevel

    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="reachability-hypothesis",
        invariant="A value reachable only from a scanned root must stay recorded.",
        causal_operation=(
            "The before side omits the temporary record across token construction."
        ),
        exploitation_primitive=(
            "Hold a value across an allocating call with no record keeping it reachable."
        ),
        demonstrated_effect=(
            "A later consumer may read a value the runtime was free to reclaim."
        ),
        causal_chain=[
            "The before side does not record the returned value before the call span.",
            "A call inside that span allocates from the runtime owning the registry.",
        ],
        candidate_cwe_ids=["CWE-416"],
        evidence_ids=["before-code-evidence"],
        uncertainty="No evidence shows a collection actually running in that span.",
    )
    finding = VulnerabilityFinding(
        function_name="copy_field",
        function_address="0x1000",
        hypothesis_id=hypothesis.hypothesis_id,
        vulnerability_type="Potential use-after-free from missing retention",
        cwe_id="CWE-416",
        root_cause="The before side keeps no record of the value across the call span.",
        severity=SeverityLevel.MEDIUM,
        exploitability=(
            "Reaching the span needs an input that drives token construction."
        ),
        attack_vectors=["A request whose parsing allocates during token construction"],
        confidence=0.4,
    )
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        conclusion="supported",
        conclusion_reason="The record and the allocating call inside the span are shown.",
        conclusion_evidence_ids=["before-code-evidence"],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-416",
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The recorded invariant is reachability of a value across a span "
                    "that can reclaim it."
                ),
            ),
        ],
    )
    state = CandidateWorkState(
        candidate_id="candidate-1",
        hypothesis_ledger=[HypothesisRevision(**hypothesis.model_dump())],
    )

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert dropped == ()
    assert [f.cwe_id for f in kept] == ["CWE-416"]
    assert CandidatePipeline._supported_gate_satisfied(assessment, state)


def test_the_supported_gate_is_not_satisfied_by_having_no_findings(tmp_path):
    """Survivors equalling submissions is true of nothing submitted.

    That vacuous pass is what let a candidate reach a terminal supported state with its
    failure reason cleared, contributing neither a finding nor a diagnostic.
    """
    state = CandidateWorkState(candidate_id="candidate-1")

    assert not CandidatePipeline._supported_gate_satisfied(
        _supported_without_findings("candidate-1"), state,
    )


def test_a_classified_hypothesis_reports_no_unclassified_diagnostic(tmp_path):
    """The diagnostic must fire on the gap, not on every supported candidate."""
    candidate = _candidate("candidate-1")

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda call: (
            _verified_with_flow_claim(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    codes = {code for _category, code, _message in pipeline.diagnostics()}
    assert "hypothesis_unclassified_pending_evidence" not in codes
    assert "hypothesis_unclassified_without_reason" not in codes


def test_model_supplied_evidence_ids_are_replaced_by_internal_provenance(
    tmp_path,
):
    candidate = _semantic_candidate()
    invalid_assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        conclusion="rejected",
        conclusion_reason=(
            "The first response cites a semantic change identifier as evidence."
        ),
        conclusion_evidence_ids=["change-1"],
    )
    calls = 0

    def analyze(_call):
        nonlocal calls
        calls += 1
        return invalid_assessment, CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        max_evidence_rounds=2,
    )
    pipeline.run(analyze)

    state = pipeline.states[candidate.candidate_id]
    assert calls == 1
    assert state.state is CandidateState.INSUFFICIENT
    assert state.failure_category == "pipeline_limitation"
    assert pipeline.assessments[candidate.candidate_id].conclusion_evidence_ids == [
        "before-code-evidence",
    ]


def test_internal_binding_resolves_hypothesis_adjudication_and_ordered_step():
    from vdentify.agents.evidence_binding import bind_assessment_evidence

    candidate = _semantic_candidate()
    assessment = _verified_with_flow_claim()
    hypothesis = assessment.weakness_hypotheses[0]
    hypothesis.evidence_ids = ["fabricated"]
    assessment.cwe_adjudications[0].evidence_ids = ["fabricated"]
    assessment.findings[0].ordered_evidence = [
        StaticEvidenceStep(
            role="before",
            function_name="copy_field",
            function_address="0x1000",
            kind="memory_write",
            evidence_id="fabricated",
            description="The changed operation writes through the destination pointer.",
        ),
    ]

    bind_assessment_evidence(candidate, assessment)

    assert hypothesis.evidence_ids == ["before-code-evidence"]
    assert assessment.cwe_adjudications[0].evidence_ids == [
        "before-code-evidence",
    ]
    assert assessment.findings[0].ordered_evidence[0].evidence_id == (
        "before-code-evidence"
    )


def test_binding_carries_the_cwe_chain_onto_the_finding_it_classifies():
    """The chain has to reach the report without the report writer authoring it.

    The chain is decided by the classifier once, on the adjudication. Asking the
    report stage to restate it would let a narrative pass rewrite a taxonomy
    decision, so the pipeline copies it onto the finding instead.
    """
    from vdentify.agents.evidence_binding import bind_assessment_evidence

    candidate = _semantic_candidate()
    assessment = _verified_with_flow_claim()
    assessment.cwe_adjudications[0].selected_cwe_id = assessment.findings[0].cwe_id
    assessment.cwe_adjudications[0].cwe_chain = [
        CweChainLink(
            role="root_cause",
            cwe_id="CWE-1284",
            causal_step_indexes=[0],
            rationale="The repeated modifier quantity is never validated.",
        ),
        CweChainLink(
            role="impact",
            cwe_id=assessment.findings[0].cwe_id,
            causal_step_indexes=[1],
            rationale="The demonstrated write lands past the buffer extent.",
        ),
    ]

    bind_assessment_evidence(candidate, assessment)

    assert [link.cwe_id for link in assessment.findings[0].cwe_chain] == [
        "CWE-1284",
        assessment.findings[0].cwe_id,
    ]


def _candidate_with_tool_evidence(
    candidate_id: str = "candidate-1",
) -> FunctionEvidencePair:
    """A candidate whose successful tool evidence covers two distinct functions."""
    candidate = _semantic_candidate(candidate_id)
    candidate.targeted_evidence = [
        TargetedEvidence(
            request=EvidenceRequest(
                kind="microcode_slice",
                role="before",
                function_name_or_address="0x00001000",
                reason="Resolve the transformed memory operation.",
            ),
            payload={
                "status": "success",
                "function_name": "copy_field",
                "function_address": "0x00001000",
            },
        ),
        TargetedEvidence(
            request=EvidenceRequest(
                kind="callers",
                role="before",
                function_name_or_address="0x00002000",
                reason="Resolve the incoming semantic context.",
            ),
            payload={
                "status": "success",
                "function_name": "unrelated_helper",
                "function_address": "0x00002000",
            },
        ),
    ]
    return candidate


def _hypothesis(
    hypothesis_id: str,
    causal_operation: str,
    *,
    evidence_refs: list[HypothesisEvidenceRef] | None = None,
) -> WeaknessHypothesis:
    return WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id=hypothesis_id,
        action="support",
        invariant="The destination must remain within its allocated object.",
        causal_operation=causal_operation,
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent object state can be overwritten.",
        causal_chain=["The changed length reaches the memory operation."],
        candidate_cwe_ids=["CWE-120"],
        change_ids=["change-1"],
        evidence_refs=evidence_refs or [],
    )


def test_hypothesis_evidence_is_bound_from_its_own_citations():
    """Tool evidence counts only for the hypothesis that cites it.

    Binding every owned identifier to every hypothesis made one successful tool
    call look like support for every competing claim, and pushed records the
    adjudication never consulted into the final report's provenance.
    """
    from vdentify.agents.evidence_binding import bind_investigation_evidence

    candidate = _candidate_with_tool_evidence()
    microcode_id = candidate.targeted_evidence[0].evidence_id
    callers_id = candidate.targeted_evidence[1].evidence_id
    citing = _hypothesis(
        "hypothesis-cites-microcode",
        "The changed length bypasses the destination bound.",
        evidence_refs=[
            HypothesisEvidenceRef(
                role="before",
                function_name="copy_field",
                function_address="0x00001000",
            ),
        ],
    )
    silent = _hypothesis(
        "hypothesis-cites-nothing",
        "The changed length is accepted without validation.",
    )
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[citing, silent],
        conclusion="supported",
    )

    bind_investigation_evidence(candidate, investigation)

    # The changed body underpins any claim about this candidate, so both get it.
    assert "before-code-evidence" in citing.evidence_ids
    assert silent.evidence_ids == ["before-code-evidence"]
    # Only the citing hypothesis earns the microcode record...
    assert microcode_id in citing.evidence_ids
    # ...and neither earns evidence for a function no hypothesis named.
    assert callers_id not in citing.evidence_ids
    assert callers_id not in silent.evidence_ids


def test_binding_states_attributed_evidence_the_analyst_left_uncited():
    """A hypothesis citing nothing must still show the evidence it rests on.

    ``evidence_ids`` are stripped before any later stage sees the investigation, so
    ``evidence_refs`` is the only channel carrying provenance forward. That channel was
    model-generated: when the analyst emitted an empty list, the taxonomy stage saw a
    supported hypothesis citing nothing and declined to classify it, even though the
    changed function bodies were already attributed in code.
    """
    from vdentify.agents.evidence_binding import (
        bind_investigation_evidence,
        model_context_without_identifiers,
    )

    candidate = _candidate_with_tool_evidence()
    silent = _hypothesis(
        "hypothesis-cites-nothing",
        "The changed length is accepted without validation.",
    )
    assert silent.evidence_refs == []
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[silent],
        conclusion="supported",
    )

    bind_investigation_evidence(candidate, investigation)

    # The attributed body is now stated as a natural key, never as an opaque id.
    assert [
        (reference.role, reference.function_name) for reference in silent.evidence_refs
    ] == [("before", "copy_field")]
    context = model_context_without_identifiers(investigation)
    rendered = json.dumps(context)
    assert "before-code-evidence" not in rendered
    assert "copy_field" in rendered


def test_binding_keeps_analyst_citations_and_does_not_duplicate_them():
    from vdentify.agents.evidence_binding import bind_investigation_evidence

    candidate = _candidate_with_tool_evidence()
    citing = _hypothesis(
        "hypothesis-cites-microcode",
        "The changed length bypasses the destination bound.",
        evidence_refs=[
            HypothesisEvidenceRef(
                role="before",
                function_name="copy_field",
                function_address="0x00001000",
            ),
        ],
    )
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[citing],
        conclusion="supported",
    )

    bind_investigation_evidence(candidate, investigation)

    keys = [
        (reference.role, reference.function_name)
        for reference in citing.evidence_refs
    ]
    assert keys.count(("before", "copy_field")) == 1


def test_hypothesis_citation_to_uncollected_evidence_adds_nothing():
    """A citation cannot manufacture provenance the run never collected."""
    from vdentify.agents.evidence_binding import bind_investigation_evidence

    candidate = _candidate_with_tool_evidence()
    hypothesis = _hypothesis(
        "hypothesis-1",
        "The changed length bypasses the destination bound.",
        evidence_refs=[
            HypothesisEvidenceRef(
                role="after",
                function_name="never_analyzed",
                function_address="0x00009999",
            ),
        ],
    )
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[hypothesis],
        conclusion="supported",
    )

    bind_investigation_evidence(candidate, investigation)

    assert hypothesis.evidence_ids == ["before-code-evidence"]


def test_unsuccessful_tool_evidence_is_never_bound_to_a_citing_hypothesis():
    """An unavailable tool result is not negative — and not positive — evidence."""
    from vdentify.agents.evidence_binding import bind_investigation_evidence

    candidate = _candidate_with_tool_evidence()
    candidate.targeted_evidence[0].payload["status"] = "unavailable"
    microcode_id = candidate.targeted_evidence[0].evidence_id
    hypothesis = _hypothesis(
        "hypothesis-1",
        "The changed length bypasses the destination bound.",
        evidence_refs=[
            HypothesisEvidenceRef(
                role="before",
                function_name="copy_field",
                function_address="0x00001000",
            ),
        ],
    )
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[hypothesis],
        conclusion="supported",
    )

    bind_investigation_evidence(candidate, investigation)

    assert microcode_id not in hypothesis.evidence_ids
    assert hypothesis.evidence_ids == ["before-code-evidence"]


def test_refutation_appends_a_ledger_revision_that_drops_its_findings(tmp_path):
    """A withdrawn hypothesis stops propagating into later rounds.

    Before this channel existed the model had no way to signal a contradiction:
    ``action`` was hidden from its schema and every emitted hypothesis was forced
    to ``support``, so a wrong first-round conclusion survived to the report.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    hypothesis = _hypothesis(
        "hypothesis-1",
        "The changed length bypasses the destination bound.",
    )
    hypothesis.evidence_ids = ["before-code-evidence"]
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    first_round = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-120",
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The seeded abstraction matches the recorded causal operation."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate, state, first_round,
    ) == ""

    second_round = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        weakness_hypotheses=[],
        hypothesis_refutations=[
            HypothesisRefutation(
                hypothesis_label="H1",
                hypothesis_id="hypothesis-1",
                reason=(
                    "The microcode shows the destination is reallocated to the "
                    "requested length before the copy."
                ),
            ),
        ],
        conclusion="rejected",
        conclusion_reason=(
            "The changed operation preserves the destination bound invariant."
        ),
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate, state, second_round,
    ) == ""
    assert [
        (revision.hypothesis_id, revision.action)
        for revision in state.hypothesis_ledger
    ] == [("hypothesis-1", "support"), ("hypothesis-1", "refute")]

    merged = CandidatePipeline._merge_assessments(first_round, second_round, state)

    assert merged.findings == []


def test_refutation_of_an_unknown_hypothesis_is_rejected(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        hypothesis_refutations=[
            HypothesisRefutation(
                hypothesis_label="H1",
                hypothesis_id="never-proposed",
                reason="The evidence contradicts a claim that was never recorded.",
            ),
        ],
        conclusion="rejected",
        conclusion_reason=(
            "The changed operation preserves the destination bound invariant."
        ),
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == "Refutation targets unknown hypothesis never-proposed"


def test_refuted_hypothesis_cannot_be_reintroduced_with_the_same_identity(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    hypothesis = _hypothesis(
        "hypothesis-1",
        "The changed length bypasses the destination bound.",
    )
    hypothesis.evidence_ids = ["before-code-evidence"]

    first_round = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        weakness_hypotheses=[hypothesis],
    )
    assert CandidatePipeline._merge_round_artifacts(candidate, state, first_round) == ""

    withdrawal = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        hypothesis_refutations=[
            HypothesisRefutation(
                hypothesis_label="H1",
                hypothesis_id="hypothesis-1",
                reason=(
                    "The new evidence shows the destination is resized before the "
                    "operation and contradicts the original claim."
                ),
            ),
        ],
    )
    assert CandidatePipeline._merge_round_artifacts(candidate, state, withdrawal) == ""

    reintroduced = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[],
        weakness_hypotheses=[hypothesis],
    )
    assert CandidatePipeline._merge_round_artifacts(candidate, state, reintroduced) == (
        "Hypothesis hypothesis-1 was refuted and cannot be reintroduced with the same identity"
    )


def test_investigation_cannot_refute_and_retain_the_same_hypothesis():
    """The contradiction is caught in label space, the only shared space at parse time.

    ``hypothesis_id`` is derived from the claim's own text, so a round that refined
    one hypothesis while withdrawing it produced two different digests and slipped
    through. The label the analyst copied is the same on both sides.
    """
    hypothesis = _hypothesis(
        "hypothesis-1",
        "The changed length bypasses the destination bound.",
    ).model_copy(update={"refines": "H1"})

    with pytest.raises(
        ValueError, match="cannot be refuted and retained in one round",
    ):
        CandidateInvestigation(
            analyses=[],
            weakness_hypotheses=[hypothesis],
            hypothesis_refutations=[
                HypothesisRefutation(
                    hypothesis_label="H1",
                    reason=(
                        "The microcode contradicts the recorded causal operation."
                    ),
                ),
            ],
            conclusion="supported",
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
        ),
    )

    state = pipeline.states[candidate.candidate_id]
    assert state.state is CandidateState.AGENT_ERROR
    assert "out-of-scope function" in state.failure_reason
    assert candidate.candidate_id not in pipeline.assessments


def _renamed_pair_candidate(candidate_id: str = "candidate-1") -> FunctionEvidencePair:
    """A pair whose sides carry different names and addresses, as BinDiff reports."""
    candidate = _candidate(candidate_id)
    candidate.after = FunctionSideEvidence(
        role="after",
        function_name="copy_field_fixed",
        function_address="0x1020",
    )
    return candidate


def test_composite_pair_label_stays_in_scope():
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "copy_field / copy_field_fixed"
    assessment.findings[0].function_address = "0x1000 (before) / 0x1020 (after)"

    assert (
        CandidatePipeline._assessment_scope_error(
            _renamed_pair_candidate(), assessment,
        )
        == ""
    )


def test_one_sides_name_with_the_other_sides_address_is_rejected():
    """The two halves were checked against independent sets.

    ``copy_field`` is a real before-side name and ``0x1020`` a real after-side
    address, so each passed its own membership test while the pair together
    names a function that does not exist on either side.
    """
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "copy_field"
    assessment.findings[0].function_address = "0x1020"

    assert "out-of-scope function" in CandidatePipeline._assessment_scope_error(
        _renamed_pair_candidate(), assessment,
    )


def test_each_side_on_its_own_identity_stays_in_scope():
    for name, address in (("copy_field", "0x1000"), ("copy_field_fixed", "0x1020")):
        assessment = _verified_with_flow_claim()
        assessment.findings[0].function_name = name
        assessment.findings[0].function_address = address

        assert (
            CandidatePipeline._assessment_scope_error(
                _renamed_pair_candidate(), assessment,
            )
            == ""
        )


def test_partly_out_of_scope_composite_label_is_rejected():
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "copy_field / caller_of_copy_field"
    assessment.findings[0].function_address = "0x1000 (before) / 0x2000 (after)"

    assert "out-of-scope function" in CandidatePipeline._assessment_scope_error(
        _renamed_pair_candidate(), assessment,
    )


def test_scope_error_is_retried_while_evidence_rounds_remain(tmp_path):
    candidate = _renamed_pair_candidate()
    calls = 0

    def analyze(call):
        nonlocal calls
        calls += 1
        assessment = _verified_with_flow_claim()
        if calls == 1:
            assessment.findings[0].function_name = "caller_of_copy_field"
            assessment.findings[0].function_address = "0x2000"
        return assessment, CandidateRunMetrics(total_tokens=10)

    def execute(requests):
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
        max_evidence_rounds=3,
        work_order_executor=execute,
    )
    state = pipeline.states[candidate.candidate_id]
    state.verified_direct_edges = [
        ("before", "main", "0x2000", "copy_field", "0x1000"),
        ("before", "copy_field", "0x1000", "memcpy", "0x3000"),
    ]
    state.value_flow_paths = [
        ("before", "copy_field", "0x1000", "0x1010", "0x1018"),
    ]

    pipeline.run(analyze)

    # Round 1's mislabelled finding costs a round, not the candidate.
    assert calls == 2
    assert state.state is CandidateState.VERIFIED
    assert state.failure_category == ""
    assert candidate.candidate_id in pipeline.assessments


def _two_finding_assessment():
    """One strong and one weak finding, each consistent with its own adjudication.

    The weak finding is emitted first, so anything resolving a conflict by list
    order rather than by evidence would keep it.
    """
    assessment = _verified_with_flow_claim()
    strong = assessment.findings[0]
    strong.hypothesis_id = "strong-hypothesis"
    weak = strong.model_copy(
        update={
            "hypothesis_id": "weak-hypothesis",
            "cwe_id": "CWE-121",
            "verified": False,
            "confidence": 0.4,
            "edge_evidence": [],
            "ordered_evidence": [],
        },
    )
    assessment.findings = [weak, strong]
    base = assessment.weakness_hypotheses[0]
    assessment.weakness_hypotheses = [
        base.model_copy(update={"hypothesis_id": "strong-hypothesis"}),
        base.model_copy(
            update={
                "hypothesis_id": "weak-hypothesis",
                "candidate_cwe_ids": ["CWE-121"],
            },
        ),
    ]
    adjudication = assessment.cwe_adjudications[0]
    assessment.cwe_adjudications = [
        adjudication.model_copy(update={"hypothesis_id": "strong-hypothesis"}),
        adjudication.model_copy(
            update={
                "hypothesis_id": "weak-hypothesis",
                "selected_cwe_id": "CWE-121",
            },
        ),
    ]
    return assessment


def _ledger_state(*, shared_change: bool):
    state = CandidateWorkState(candidate_id="candidate-1")
    revision = HypothesisRevision(
        hypothesis_id="strong-hypothesis",
        action="support",
        evidence_status="supported",
        invariant="The destination must remain within its allocated object.",
        causal_operation="A caller-controlled length reaches a fixed-size copy.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent memory can be overwritten by the copy.",
        causal_chain=["The caller controls the length.", "The copy overflows."],
        candidate_cwe_ids=["CWE-120"],
        evidence_ids=["before-code-evidence"],
        change_ids=["change-1"],
    )
    state.hypothesis_ledger = [
        revision,
        revision.model_copy(
            update={
                "hypothesis_id": "weak-hypothesis",
                "candidate_cwe_ids": ["CWE-121"],
                "change_ids": ["change-1"] if shared_change else ["change-2"],
            },
        ),
    ]
    return state


def test_finding_contradicting_its_adjudication_does_not_sink_its_sibling():
    assessment = _two_finding_assessment()
    # Only the weak finding now disagrees with what its own adjudication selected.
    assessment.findings[0].cwe_id = "CWE-787"
    state = _ledger_state(shared_change=False)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-120"]
    assert any("adjudication selected CWE-121" in reason for reason in dropped)


def test_shared_semantic_change_keeps_the_stronger_finding_not_the_first():
    """Competing readings of one changed hunk are one finding, chosen by strength."""
    assessment = _two_finding_assessment()
    state = _ledger_state(shared_change=True)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    # The weak finding is emitted first with no evidence records.
    assert [finding.cwe_id for finding in kept] == ["CWE-120"]
    assert any("better-supported finding" in reason for reason in dropped)


def test_rival_unresolved_hypotheses_for_one_change_both_survive():
    assessment = _two_finding_assessment()
    state = _ledger_state(shared_change=True)
    state.hypothesis_ledger = [
        revision.model_copy(update={"evidence_status": "unresolved"})
        for revision in state.hypothesis_ledger
    ]

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert {finding.hypothesis_id for finding in kept} == {
        "strong-hypothesis",
        "weak-hypothesis",
    }
    assert dropped == ()


def test_supported_hypothesis_beats_an_unresolved_rival():
    assessment = _two_finding_assessment()
    state = _ledger_state(shared_change=True)
    state.hypothesis_ledger[1] = state.hypothesis_ledger[1].model_copy(
        update={"evidence_status": "unresolved"},
    )

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.hypothesis_id for finding in kept] == ["strong-hypothesis"]
    assert any("supported finding" in reason for reason in dropped)


def test_the_reading_that_names_the_chain_terminal_wins_a_tie_on_evidence():
    """A tie on every objective term is settled by evidence, not by confidence.

    An archived candidate produced an out-of-bounds write reading alongside two
    rivals for the same change. All of them had no evidence
    records and no instruction anchor, so the gate fell through to the model's
    own numbers — 0.70 against 0.68 — and dropped the reading that named the
    operation the hypothesis's chain ended at.
    """
    assessment = _two_finding_assessment()
    # Level every objective term, which is the state the archived candidate was in.
    for finding in assessment.findings:
        finding.edge_evidence = []
        finding.ordered_evidence = []
    # Neither record is an ancestor of the other, so specificity cannot separate
    # them and the tie is the whole question.
    readings = {"weak-hypothesis": "CWE-787", "strong-hypothesis": "CWE-416"}
    assessment.findings[0].confidence = 0.68
    assessment.findings[1].confidence = 0.70
    for finding in assessment.findings:
        finding.cwe_id = readings[finding.hypothesis_id]
    for adjudication in assessment.cwe_adjudications:
        adjudication.selected_cwe_id = readings[adjudication.hypothesis_id]
    state = _ledger_state(shared_change=True)
    state.hypothesis_ledger = [
        revision.model_copy(
            update={
                "candidate_cwe_ids": [*revision.candidate_cwe_ids, "CWE-787"],
                "chain_terminal_cwe_id": "CWE-787",
            },
        )
        for revision in state.hypothesis_ledger
    ]

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-787"]
    assert any("better-supported finding" in reason for reason in dropped)


def test_a_descendant_reading_of_one_change_outranks_its_own_ancestor():
    """Two readings in an ancestor relationship are not competing interpretations.

    The ancestor states less about the same weakness, so keeping it discards the
    distinction the run established. One measured candidate classified a change as
    CWE-825 in an early round and as its descendant CWE-416 in the last round, after
    acquiring six evidence records the early round never had. Every ranking term but
    self-reported confidence tied, the earlier round had declared a higher number,
    and the gate discarded the more specific reading.
    """
    assessment = _two_finding_assessment()
    ancestor, descendant = assessment.findings
    ancestor.cwe_id = "CWE-825"
    descendant.cwe_id = "CWE-416"
    # The ancestor is the higher-ranked finding on every other term.
    ancestor.confidence = 0.76
    descendant.confidence = 0.62
    assessment.cwe_adjudications[0].selected_cwe_id = "CWE-416"
    assessment.cwe_adjudications[1].selected_cwe_id = "CWE-825"
    state = _ledger_state(shared_change=True)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-416"]
    assert dropped


def test_two_readings_on_different_taxonomy_chains_still_compete_on_strength():
    """Abstraction orders a record against its ancestors and descendants only."""
    assessment = _two_finding_assessment()
    weak, strong = assessment.findings
    weak.cwe_id = "CWE-190"
    strong.cwe_id = "CWE-416"
    assessment.cwe_adjudications[0].selected_cwe_id = "CWE-416"
    assessment.cwe_adjudications[1].selected_cwe_id = "CWE-190"
    state = _ledger_state(shared_change=True)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-416"]
    assert any("better-supported finding" in reason for reason in dropped)


def test_shared_semantic_change_does_not_let_locality_override_verification():
    """Locality is not evidence, so it must not outrank the run's own verification.

    This reverses an earlier rule that ranked static locality first. Ranking it
    first was lexicographically decisive: a weak claim anchored to one function
    beat a better-evidenced claim whose effect is observable only after the call
    returns. That is a preference between kinds of weakness rather than between
    strengths of evidence, and it falls on one side — a use-after-free, a
    double-free observed by the caller, and every post-return consequence are
    cross-function by nature, while their rivals are local by nature. One measured
    candidate established both readings of one change and the local one took it.

    Locality still decides when the evidence terms tie; see the companion test.
    """
    assessment = _two_finding_assessment()
    remote, local = assessment.findings
    remote.source_function = None
    remote.sink_function = "validator"
    remote.source_instruction_address = None
    remote.sink_instruction_address = None
    remote.call_chain = ["copy_field", "validator"]
    remote.edge_evidence = [
        CallEdgeEvidence(
            caller="copy_field",
            callee="validator",
            kind="direct",
            evidence="The direct caller edge reaches the downstream validator.",
        ),
    ]
    local.source_function = None
    local.sink_function = "copy_field"
    local.source_instruction_address = None
    local.sink_instruction_address = "0x1018"
    local.call_chain = ["copy_field"]
    local.edge_evidence = []
    state = _ledger_state(shared_change=True)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    # CWE-120 is the local reading; CWE-121 is the cross-function one whose edges
    # the run actually observed.
    assert [finding.cwe_id for finding in kept] == ["CWE-121"]
    assert any("better-supported finding" in reason for reason in dropped)


def test_shared_semantic_change_still_breaks_an_evidence_tie_on_locality():
    """When the evidence terms tie, the locally anchored reading takes the change.

    Locality remains a real signal about a claim — it just cannot overrule whether
    the run verified the claim, named a primitive, or gathered more evidence.
    """
    assessment = _two_finding_assessment()
    remote, local = assessment.findings
    for finding in (remote, local):
        finding.edge_evidence = []
        finding.ordered_evidence = []
        finding.confidence = 0.7
    remote.call_chain = ["copy_field", "validator"]
    remote.source_instruction_address = None
    remote.sink_instruction_address = None
    local.call_chain = ["copy_field"]
    local.source_instruction_address = None
    local.sink_instruction_address = "0x1018"
    state = _ledger_state(shared_change=True)

    kept, _ = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-120"]


def test_distinct_semantic_changes_keep_both_findings():
    assessment = _two_finding_assessment()
    state = _ledger_state(shared_change=False)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert sorted(finding.cwe_id for finding in kept) == ["CWE-120", "CWE-121"]
    assert dropped == ()


class TestPillarAbstraction:
    """A Pillar groups the catalog; it does not name a weakness."""

    def test_pillar_finding_is_dropped(self):
        from vdentify.agents.candidate_pipeline import _names_taxonomy_pillar

        # CWE-664 is MITRE's Pillar for resource lifetime; CWE-416 is a Variant of it.
        assert _names_taxonomy_pillar("CWE-664")
        assert not _names_taxonomy_pillar("CWE-416")
        # A Class is left alone: evidence cannot always narrow past one.
        assert not _names_taxonomy_pillar("CWE-672")

        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[0].model_copy(update={"cwe_id": "CWE-664"}),
        ]
        assessment.cwe_adjudications = [
            assessment.cwe_adjudications[0].model_copy(
                update={"hypothesis_id": "strong-hypothesis", "selected_cwe_id": "CWE-664"},
            ),
        ]
        state = _ledger_state(shared_change=False)

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert kept == []
        assert any("Pillar abstraction" in reason for reason in dropped)


def _microcode_evidence(role: str, rows: list[dict[str, object]]) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="microcode_slice",
            role=role,
            function_name_or_address="0x0000000000001000",
            reason="Resolve the operand the changed call consumes.",
        ),
        payload={"status": "success", "role": role, "instructions": rows},
    )


class TestProseAddresses:
    """Address semantics cannot be recovered from unstructured finding prose."""

    def test_call_target_address_in_prose_is_not_reinterpreted_as_data(self):
        rows = [
            {
                "address": "0x00000000001d88ac",
                "opcode": "MOV",
                "text": "mov    #0x2174F0.8, t2.8",
            },
            {
                "address": "0x00000000001d88ac",
                "opcode": "CALL",
                "text": "call   $sdsnewlen_0",
            },
        ]
        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[1].model_copy(
                update={
                    "root_cause": (
                        "The before build passes executable address 0x2174F0 as the "
                        "character source to sdsnewlen_0."
                    ),
                },
            ),
        ]
        state = _ledger_state(shared_change=False)
        state.targeted_evidence = [
            _microcode_evidence("before", rows),
            _microcode_evidence("after", rows),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert len(kept) == 1
        assert dropped == ()

    def test_prose_saying_an_address_is_the_same_on_both_sides_is_not_refuted(self):
        """Mentioning an address is not claiming it distinguishes a side.

        The gate fired whenever an address the finding mentions also appeared in
        both sides' evidence — a fact about the evidence, not about what the
        finding said. This sentence asserts the opposite of a side-specific
        claim and was dropped for making one.
        """
        shared = [
            {
                "address": "0x0000000000001100",
                "opcode": "MOV",
                "text": "mov    #0x2F1000.8, t1.8",
            },
        ]
        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[1].model_copy(
                update={
                    "cwe_id": "CWE-120",
                    "hypothesis_id": "strong-hypothesis",
                    "root_cause": (
                        "The guarded write remains at 0x2F1000 on both sides of "
                        "the patch; only its bound changed."
                    ),
                },
            ),
        ]
        state = _ledger_state(shared_change=False)
        state.targeted_evidence = [
            _microcode_evidence("before", shared),
            _microcode_evidence("after", shared),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert not any("side-specific" in reason for reason in dropped)
        assert len(kept) == 1

    def test_address_present_on_one_side_only_is_kept(self):
        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[1].model_copy(
                update={
                    "cwe_id": "CWE-120",
                    "hypothesis_id": "strong-hypothesis",
                    "root_cause": "The before build reads the bound from 0x2F0FB0.",
                },
            ),
        ]
        state = _ledger_state(shared_change=False)
        state.targeted_evidence = [
            _microcode_evidence(
                "before",
                [
                    {
                        "address": "0x0000000000001100",
                        "opcode": "MOV",
                        "text": "mov    #0x2F0FB0.8, t1.8",
                    },
                ],
            ),
            _microcode_evidence(
                "after",
                [
                    {
                        "address": "0x0000000000001100",
                        "opcode": "MOV",
                        "text": "mov    #0x2F1000.8, t1.8",
                    },
                ],
            ),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert [finding.cwe_id for finding in kept] == ["CWE-120"]
        assert dropped == ()

    def test_finding_that_states_no_address_is_untouched(self):
        """A structural argument is outside what an address check can speak to."""
        assessment = _two_finding_assessment()
        state = _ledger_state(shared_change=False)
        for finding in assessment.findings:
            assert "0x" not in finding.root_cause
        state.targeted_evidence = [
            _microcode_evidence(
                "before",
                [
                    {
                        "address": "0x0000000000001100",
                        "opcode": "CALL",
                        "text": "call   #0x2174F0.8",
                    },
                ],
            ),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert sorted(finding.cwe_id for finding in kept) == ["CWE-120", "CWE-121"]
        assert dropped == ()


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

    results = pipeline.run(analyze)
    assert len(results) == 1
    assert results[0].conclusion == "rejected"
    assert results[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert calls == 2
    assert pipeline.states["candidate-1"].state is CandidateState.REJECTED


def test_agent_error_is_terminal_but_not_reportable(tmp_path):
    def analyze(call):
        raise ValueError("invalid structured output")

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.run(analyze)

    # An agent output error is a candidate outcome, not an unfinished run: it stays
    # out of the report through reportable_assessments and is published as a
    # diagnostic instead of aborting finalization.
    pipeline.require_complete()

    assert pipeline.reportable_assessments() == []
    assert pipeline.states["candidate-1"].state is CandidateState.AGENT_ERROR
    assert any(
        category == "agent_error" for category, _, _ in pipeline.diagnostics()
    )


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
            ),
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


def test_insufficient_assessment_is_not_reportable(tmp_path):
    assessment = _verified_with_flow_claim()

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.assessments["candidate-1"] = assessment
    pipeline.states["candidate-1"].state = CandidateState.INSUFFICIENT

    reportable = pipeline.reportable_assessments()

    assert reportable == []


def test_agent_error_assessment_is_not_reportable(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.assessments["candidate-1"] = _verified_with_flow_claim()
    pipeline.states["candidate-1"].state = CandidateState.AGENT_ERROR

    assert pipeline.reportable_assessments() == []
    pipeline.require_complete()


def test_unscheduled_candidate_still_blocks_finalization(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")
    pipeline.states["candidate-1"].state = CandidateState.INVESTIGATING

    with pytest.raises(RuntimeError, match="candidate-1=investigating"):
        pipeline.require_complete()


def test_last_valid_assessment_survives_later_agent_output_error(tmp_path):
    calls = 0
    assessment = _verified_with_flow_claim()
    assessment.evidence_requests = [
        EvidenceRequest(
            kind="pseudocode",
            role="before",
            function_name_or_address="copy_field",
            reason="Inspect the complete changed function.",
        ),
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
        work_order_executor=lambda requests: [
            TargetedEvidence(
                request=requests[0],
                payload={"status": "success", "lines": ["return value;"]},
            ),
        ],
    )

    assert pipeline.run(analyze) == [assessment]
    # The accepted round-1 assessment keeps the terminal state its own gates earn
    # instead of being erased by the later round's malformed output, and the failed
    # round is still published as an agent-output diagnostic.
    state = pipeline.states["candidate-1"]
    assert state.state is CandidateState.SUPPORTED
    assert state.failure_category == "agent_error"
    assert pipeline.reportable_assessments() == [assessment]
    pipeline.require_complete()


def test_last_valid_assessment_survives_a_later_round_whose_findings_are_all_dropped(
    tmp_path,
    monkeypatch,
):
    accepted = _verified_with_flow_claim()
    accepted.evidence_requests = [
        EvidenceRequest(
            kind="pseudocode",
            role="before",
            function_name_or_address="copy_field",
            reason="Inspect the complete changed function.",
        ),
    ]
    rejected_round = accepted.model_copy(deep=True)
    rejected_round.evidence_requests = []
    rejected_round.findings[0].confidence = 1.0
    rejected_round.findings[0].root_cause = "DROP_THIS otherwise well-formed finding"

    original_gate = CandidatePipeline._gate_findings

    def gate(assessment, state):
        if any("DROP_THIS" in finding.root_cause for finding in assessment.findings):
            return [], ("forced regression rejection",)
        return original_gate(assessment, state)

    monkeypatch.setattr(CandidatePipeline, "_gate_findings", staticmethod(gate))
    calls = 0

    def analyze(_call):
        nonlocal calls
        calls += 1
        return (
            accepted if calls == 1 else rejected_round,
            CandidateRunMetrics(total_tokens=10),
        )

    pipeline = CandidatePipeline(
        [_candidate()],
        tmp_path / "state.json",
        max_evidence_rounds=2,
        work_order_executor=lambda requests: [
            TargetedEvidence(
                request=request,
                payload={"status": "success", "code": "return value;"},
            )
            for request in requests
        ],
    )

    result = pipeline.run(analyze)

    assert result == [accepted]
    assert pipeline.assessments["candidate-1"] == accepted
    assert pipeline.states["candidate-1"].state is CandidateState.SUPPORTED
    assert pipeline.states["candidate-1"].failure_category == "agent_error"


def test_repeated_targeted_evidence_stops_without_another_llm_round(tmp_path):
    candidate = _candidate()
    request = EvidenceRequest(
        kind="pseudocode",
        role="before",
        function_name_or_address="copy_field",
        reason="Inspect the complete changed operation before adjudication.",
    )
    repeated = TargetedEvidence(
        request=request,
        payload={
            "status": "failure",
            "error_code": "function_selector_not_found",
        },
    )
    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        work_order_executor=lambda _requests: [repeated],
    )
    state = pipeline.states[candidate.candidate_id]
    state.evidence_requests = [request]
    state.targeted_evidence = [repeated]
    state.evidence_ids = [repeated.evidence_id]
    candidate.targeted_evidence = [repeated]
    analysis_calls = 0

    def analyze(_call):
        nonlocal analysis_calls
        analysis_calls += 1
        return _rejected(), CandidateRunMetrics()

    pipeline.run(analyze)

    assert analysis_calls == 0
    assert state.state is CandidateState.INSUFFICIENT
    assert state.failure_reason == "Targeted work orders returned no new evidence"


def test_missing_direct_value_flow_does_not_drop_a_supported_finding(tmp_path):
    """An exact local miss cannot erase a finding that does not claim the edge."""
    candidate = _candidate()
    assessment = _verified_with_flow_claim()
    assessment.findings[0].source_function = None
    assessment.findings[0].call_chain = []
    assessment.findings[0].edge_evidence = []
    calls = 0
    value_flow_requests: list[EvidenceRequest] = []

    def analyze(_call):
        nonlocal calls
        calls += 1
        return assessment, CandidateRunMetrics()

    def execute(requests):
        results: list[TargetedEvidence] = []
        for request in requests:
            if request.kind == "value_flow":
                value_flow_requests.append(request)
                payload = {
                    "status": "failure",
                    "tool_status": "not_found",
                    "edges": [],
                    "failure": {
                        "code": "value_flow_not_found",
                        "reason": "No direct same-block def-use edge connects the pair.",
                        "remediation": ["Inspect a different local relation if needed."],
                        "retryable": True,
                    },
                }
            else:
                payload = {"status": "success", "rows": []}
            results.append(TargetedEvidence(request=request, payload=payload))
        return results

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        max_evidence_rounds=3,
        work_order_executor=execute,
    )
    pipeline.run(analyze)

    # The direct flow miss settles its exact request. The candidate has no type-based
    # claim, so the fallback must not spend another round on unrelated type context.
    assert calls == 2
    assert len(value_flow_requests) == 1
    assert pipeline.states[candidate.candidate_id].state is CandidateState.SUPPORTED
    assert pipeline.reportable_assessments() == [assessment]


def test_later_empty_round_does_not_overwrite_prior_finding():
    previous = _verified_with_flow_claim()
    current = _rejected()
    state = CandidateWorkState(candidate_id="candidate-1")

    merged = CandidatePipeline._merge_assessments(previous, current, state)

    assert merged.findings == previous.findings


def test_later_taxonomy_redraw_cannot_reclassify_an_unrefuted_hypothesis():
    previous = _verified_with_flow_claim()
    current = _verified_with_flow_claim()
    current.findings[0].cwe_id = "CWE-787"
    current.findings[0].vulnerability_type = "Out-of-Bounds Write"
    current.cwe_adjudications[0] = CweAdjudication(
        hypothesis_label="H1",
        hypothesis_id=current.findings[0].hypothesis_id,
        selected_cwe_id="CWE-787",
        rejected_cwe_ids=["CWE-120"],
        evidence_ids=["before-code-evidence"],
        rationale="A later taxonomy-only redraw preferred a different CWE.",
    )

    merged = CandidatePipeline._merge_assessments(
        previous,
        current,
        CandidateWorkState(candidate_id="candidate-1"),
    )

    assert [finding.cwe_id for finding in merged.findings] == ["CWE-120"]
    assert [adjudication.selected_cwe_id for adjudication in merged.cwe_adjudications] == [
        "CWE-120",
    ]


def test_supported_classification_replaces_a_provisional_one_for_the_same_hypothesis():
    previous = _verified_with_flow_claim()
    previous.weakness_hypotheses[0].evidence_status = "unresolved"
    previous.findings[0].analysis_status = "unresolved"
    previous.findings[0].cwe_id = "CWE-131"
    previous.cwe_adjudications[0].selected_cwe_id = "CWE-131"

    current = _verified_with_flow_claim()
    current.findings[0].cwe_id = "CWE-787"
    current.cwe_adjudications[0].selected_cwe_id = "CWE-787"

    merged = CandidatePipeline._merge_assessments(
        previous,
        current,
        CandidateWorkState(candidate_id="candidate-1"),
    )

    assert [finding.cwe_id for finding in merged.findings] == ["CWE-787"]
    assert merged.findings[0].analysis_status == "supported"


def test_supported_specialization_requires_new_evidence():
    previous = _verified_with_flow_claim()
    previous.findings[0].cwe_id = "CWE-787"
    previous.cwe_adjudications[0].selected_cwe_id = "CWE-787"

    current = _verified_with_flow_claim()
    current.findings[0].cwe_id = "CWE-122"
    current.cwe_adjudications[0].selected_cwe_id = "CWE-122"
    current.weakness_hypotheses[0].evidence_ids.append("heap-backing-evidence")

    merged = CandidatePipeline._merge_assessments(
        previous,
        current,
        CandidateWorkState(candidate_id="candidate-1"),
    )

    assert [finding.cwe_id for finding in merged.findings] == ["CWE-122"]


def test_same_cwe_at_same_sink_is_one_reportable_finding():
    assessment = _verified_with_flow_claim()
    first = assessment.findings[0]
    first.sink_instruction_address = "0x0000000000401020"
    second = first.model_copy(deep=True)
    second.hypothesis_id = "alternative-wording"
    second.sink_instruction_address = "0x401020"
    assessment.findings.append(second)
    assessment.cwe_adjudications.append(
        assessment.cwe_adjudications[0].model_copy(
            update={"hypothesis_id": second.hypothesis_id},
        ),
    )

    merged = CandidatePipeline._merge_assessments(
        None,
        assessment,
        CandidateWorkState(candidate_id="candidate-1"),
    )

    assert len(merged.findings) == 1
    assert len(merged.cwe_adjudications) == 1


def test_supported_local_finding_does_not_force_type_context():
    assessment = _verified_with_flow_claim()
    finding = assessment.findings[0]
    finding.source_function = None
    finding.sink_function = None
    finding.source_instruction_address = None
    finding.sink_instruction_address = None
    finding.call_chain = []
    finding.edge_evidence = []

    assert CandidatePipeline._derive_work_orders(_candidate(), assessment) == []


def test_partial_endpoint_claim_requests_the_def_use_edges_that_name_the_pair():
    """One named endpoint has to lead to the tool that supplies the missing one.

    ``check_local_microcode_def_use`` is the only source of value-flow corroboration
    and it requires both instruction addresses, so a finding naming a sink without a
    source can never derive a ``value_flow`` request and its claim is downgraded
    unproven. Runs showed the consequence: ``list_local_def_use_edges`` was never
    requested while the claim was dropped on nearly every finding. Enumerating the
    edges is what the def-use tool itself directs a caller to do first.
    """
    assessment = _verified_with_flow_claim()
    finding = assessment.findings[0]
    finding.source_function = None
    finding.source_instruction_address = None
    finding.sink_function = "sink"
    finding.sink_instruction_address = "0x401020"
    finding.call_chain = []
    finding.edge_evidence = []

    requests = CandidatePipeline._derive_work_orders(_candidate(), assessment)

    kinds = [request.kind for request in requests]
    assert "def_use_edges" in kinds
    # The pair is still unknown, so nothing may claim confirmation yet.
    assert "value_flow" not in kinds


def test_complete_endpoint_pair_still_requests_value_flow_confirmation():
    """A finding carrying both addresses must go straight to the confirming tool."""
    assessment = _verified_with_flow_claim()
    finding = assessment.findings[0]
    finding.source_function = "source"
    finding.source_instruction_address = "0x401000"
    finding.sink_function = "sink"
    finding.sink_instruction_address = "0x401020"
    finding.call_chain = []
    finding.edge_evidence = []

    kinds = [
        request.kind
        for request in CandidatePipeline._derive_work_orders(_candidate(), assessment)
    ]

    assert "value_flow" in kinds
    assert "def_use_edges" not in kinds


def test_explicit_evidence_backed_refutation_removes_prior_finding():
    previous = _verified_with_flow_claim()
    previous.findings[0].hypothesis_id = "hypothesis-1"
    current = _rejected()
    state = CandidateWorkState(
        candidate_id="candidate-1",
        hypothesis_ledger=[
            HypothesisRevision(
                hypothesis_id="hypothesis-1",
                action="refute",
                invariant="The destination must remain within its allocated object.",
                causal_operation="Bounded copy operation",
                demonstrated_effect="No out-of-bounds access is reachable",
                candidate_cwe_ids=["CWE-120"],
                evidence_ids=["new-static-evidence"],
            ),
        ],
    )

    merged = CandidatePipeline._merge_assessments(previous, current, state)

    assert merged.findings == []


def test_supported_gate_requires_primitive_chain_and_cwe_adjudication(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The destination must remain within its allocated object.",
        causal_operation="The changed copy length bypasses the destination bound.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent object state can be overwritten.",
        causal_chain=[
            "Caller-controlled length reaches the changed copy.",
            "The copy writes beyond the destination object.",
        ],
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-787"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-787",
                rejected_cwe_ids=["CWE-120"],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The strongest demonstrated primitive is an out-of-bounds write, "
                    "rather than only an unsafe library-call description."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        state,
        assessment,
    ) == ""
    assert CandidatePipeline._supported_gate_satisfied(assessment, state)


def test_cwe_adjudication_must_compare_every_hypothesis_alternative(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The destination must remain within its allocated object.",
        causal_operation="The changed copy length bypasses the destination bound.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent object state can be overwritten.",
        causal_chain=[
            "Caller-controlled length reaches the changed copy.",
            "The copy writes beyond the destination object.",
        ],
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-787"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-787",
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The available evidence names the selected taxonomy record but "
                    "does not compare the alternative classification."
                ),
            ),
        ],
    )

    error = CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    )

    assert error == (
        "CWE adjudication for hypothesis-1 did not compare alternatives: CWE-120"
    )
    # A rejected round leaves no trace. The hypothesis validated before the
    # adjudication check failed, and appending as each item passed recorded it
    # anyway — so the retry the caller was told to make ran against a ledger
    # already holding part of the answer being retried.
    assert pipeline.states[candidate.candidate_id].hypothesis_ledger == []


def test_classified_cwe_may_be_a_taxonomy_relative_of_the_hypothesis_seeds(tmp_path):
    """Hypothesis CWEs are retrieval keys, not the permitted answer set.

    ``CweTaxonomy.classification_scope`` hands the classifier each seed's
    ancestors, children, and same-parent alternatives, and ``vdentify.cli``
    rejects anything outside that scope. Re-checking exact seed membership here
    contradicted that gate: it discarded a better-matching relative and, because
    a security-relevant candidate with no finding fails as a pipeline
    limitation, dropped the candidate from the report entirely.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The destination must remain within its allocated object.",
        causal_operation="The changed copy length bypasses the destination bound.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent stack state can be overwritten.",
        causal_chain=[
            "Caller-controlled length reaches the changed copy.",
            "The copy writes past the end of a stack buffer.",
        ],
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    # A relative of the seeds rather than one of the seeds themselves.
    finding.cwe_id = "CWE-121"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-121",
                rejected_cwe_ids=["CWE-787", "CWE-120"],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The evidence localizes the overwritten object to the stack "
                    "frame, which the seeded abstractions do not capture."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""


def test_supported_terminal_rejects_an_unrelated_selected_cwe(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        invariant="The destination write must stay within the destination object.",
        causal_operation="The changed base mismatch reaches the destination write.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="The write exceeds the destination object extent.",
        causal_chain=[
            "The check and copy derive their bases from different objects.",
            "The copy writes beyond the checked destination extent.",
        ],
        chain_terminal_cwe_id="CWE-787",
        candidate_cwe_ids=["CWE-787", "CWE-805"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-805"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-805",
                rejected_cwe_ids=["CWE-787"],
                evidence_ids=["before-code-evidence"],
                rationale="The classifier selected a sibling not reached by the terminal step.",
            ),
        ],
    )

    error = CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    )

    assert error == (
        "Supported hypothesis terminal is CWE-787, but classification selected CWE-805"
    )


def test_supported_terminal_allows_an_established_specialization(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        invariant="The destination write must stay within the destination object.",
        causal_operation="The changed length reaches a heap-backed destination write.",
        exploitation_primitive="Write beyond the heap object boundary.",
        demonstrated_effect="The write exceeds the heap allocation extent.",
        causal_chain=[
            "The copy length exceeds the checked destination span.",
            "The copy writes beyond the heap allocation extent.",
        ],
        chain_terminal_cwe_id="CWE-787",
        candidate_cwe_ids=["CWE-787", "CWE-122"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-122"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-122",
                rejected_cwe_ids=["CWE-787"],
                evidence_ids=["before-code-evidence"],
                rationale="The evidence establishes that the destination object is heap-backed.",
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""


def test_non_seed_cwe_still_must_compare_every_seed_alternative(tmp_path):
    """Widening the answer set does not relax the adjudication requirement."""
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The destination must remain within its allocated object.",
        causal_operation="The changed copy length bypasses the destination bound.",
        exploitation_primitive="Write beyond the destination object boundary.",
        demonstrated_effect="Adjacent stack state can be overwritten.",
        causal_chain=[
            "Caller-controlled length reaches the changed copy.",
            "The copy writes past the end of a stack buffer.",
        ],
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-121"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-121",
                rejected_cwe_ids=["CWE-787"],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The evidence localizes the overwritten object to the stack "
                    "frame but leaves one seeded alternative uncompared."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == (
        "CWE adjudication for hypothesis-1 did not compare alternatives: CWE-120"
    )


def test_a_chain_layer_is_not_an_uncompared_alternative(tmp_path):
    """A seed kept as an earlier causal layer was never a rival reading.

    Every seed but the selected record used to be owed a rejection, so a chain
    running from an unchecked quantity through an inconsistent size calculation
    to the write it enables could only be recorded by declaring the first two
    wrong. The adjudication that keeps them as root cause and intermediate says
    the opposite, and the round was refused for saying it.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The write cursor must stay within the allocated rule buffer.",
        causal_operation="Repeated modifiers are counted inconsistently for the offset.",
        exploitation_primitive="Write past the end of the allocated rule buffer.",
        demonstrated_effect="The constructed rule line is written beyond its buffer.",
        causal_chain=[
            "A repeated modifier is accepted without being rejected.",
            "Parser state and output position diverge.",
            "The buffer size and the write offset are calculated inconsistently.",
            "A write reaches an offset beyond the rule buffer.",
        ],
        candidate_cwe_ids=["CWE-1284", "CWE-131", "CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-787"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-787",
                cwe_chain=[
                    CweChainLink(
                        role="root_cause",
                        cwe_id="CWE-1284",
                        causal_step_indexes=[0],
                        rationale="The repeated modifier quantity is never validated.",
                    ),
                    CweChainLink(
                        role="intermediate",
                        cwe_id="CWE-131",
                        causal_step_indexes=[1, 2],
                        rationale="Size and offset account for the state differently.",
                    ),
                    CweChainLink(
                        role="impact",
                        cwe_id="CWE-787",
                        causal_step_indexes=[3],
                        rationale="The demonstrated write lands past the buffer extent.",
                    ),
                ],
                rejected_cwe_ids=["CWE-120"],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The chain runs from an unvalidated quantity to a write past the "
                    "rule buffer; only the unsafe-copy reading is an alternative."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""


def test_a_lifetime_reading_needs_no_root_cause_invented_for_it(tmp_path):
    """A single demonstrated layer stays a single layer.

    Reclamation findings usually establish one weakness: the object is released
    and the same reference is used again. Requiring a root_cause link to sit
    above the impact would have the classifier name a weakness the evidence never
    established, so a chain naming only the impact is a complete answer.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="A reference must not be used after its object is reclaimed.",
        causal_operation="The changed path reclaims the object before the later use.",
        exploitation_primitive="Operate through a reference to a reclaimed object.",
        demonstrated_effect="The reclaimed object is read through the stale reference.",
        causal_chain=[
            "The recorded reference reaches a reclamation-capable operation.",
            "The same reference is dereferenced after the reclamation.",
        ],
        candidate_cwe_ids=["CWE-416", "CWE-415"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-416"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-416",
                cwe_chain=[
                    CweChainLink(
                        role="impact",
                        cwe_id="CWE-416",
                        causal_step_indexes=[1],
                        rationale="The stale reference is dereferenced after reclamation.",
                    ),
                ],
                rejected_cwe_ids=["CWE-415"],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The recorded steps establish a use after reclamation rather than "
                    "a second release of the same object."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""
    assert CandidatePipeline._supported_gate_satisfied(assessment, pipeline.states[
        candidate.candidate_id
    ])


def test_a_seed_outside_the_chain_is_still_owed_a_rejection(tmp_path):
    """Keeping layers does not excuse the alternatives the chain never claims."""
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        action="support",
        invariant="The write cursor must stay within the allocated rule buffer.",
        causal_operation="Repeated modifiers are counted inconsistently for the offset.",
        exploitation_primitive="Write past the end of the allocated rule buffer.",
        demonstrated_effect="The constructed rule line is written beyond its buffer.",
        causal_chain=[
            "A repeated modifier is accepted without being rejected.",
            "A write reaches an offset beyond the rule buffer.",
        ],
        candidate_cwe_ids=["CWE-1284", "CWE-787", "CWE-120"],
        change_ids=["change-1"],
        evidence_ids=["before-code-evidence"],
    )
    finding = _verified_with_flow_claim().findings[0]
    finding.hypothesis_id = hypothesis.hypothesis_id
    finding.cwe_id = "CWE-787"
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=[finding],
        weakness_hypotheses=[hypothesis],
        cwe_adjudications=[
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id="CWE-787",
                cwe_chain=[
                    CweChainLink(
                        role="root_cause",
                        cwe_id="CWE-1284",
                        causal_step_indexes=[0],
                        rationale="The repeated modifier quantity is never validated.",
                    ),
                    CweChainLink(
                        role="impact",
                        cwe_id="CWE-787",
                        causal_step_indexes=[1],
                        rationale="The demonstrated write lands past the buffer extent.",
                    ),
                ],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The chain runs from an unvalidated quantity to a write past the "
                    "rule buffer, leaving the unsafe-copy reading uncompared."
                ),
            ),
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate,
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == (
        "CWE adjudication for hypothesis-1 did not compare alternatives: CWE-120"
    )


def test_overlapping_supported_hypotheses_cannot_emit_two_findings(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypotheses = [
        WeaknessHypothesis(
            evidence_status="supported",
            hypothesis_id=f"hypothesis-{index}",
            action="support",
            invariant="The destination must remain within its allocated object.",
            causal_operation=operation,
            exploitation_primitive=primitive,
            demonstrated_effect=effect,
            causal_chain=[
                "The changed length reaches the memory operation.",
                effect,
            ],
            candidate_cwe_ids=[cwe_id],
            change_ids=["change-1"],
            evidence_ids=["before-code-evidence"],
        )
        for index, operation, primitive, effect, cwe_id in (
            (
                1,
                "The changed length bypasses a destination bound.",
                "Write beyond the destination object boundary.",
                "Adjacent object state can be overwritten.",
                "CWE-787",
            ),
            (
                2,
                "The changed length is accepted without validation.",
                "Supply an input outside the accepted range.",
                "The memory operation receives an invalid size.",
                "CWE-20",
            ),
        )
    ]
    findings = []
    adjudications = []
    for hypothesis in hypotheses:
        finding = _verified_with_flow_claim().findings[0].model_copy(deep=True)
        finding.hypothesis_id = hypothesis.hypothesis_id
        finding.cwe_id = hypothesis.candidate_cwe_ids[0]
        finding.vulnerability_type = hypothesis.causal_operation
        findings.append(finding)
        adjudications.append(
            CweAdjudication(
                hypothesis_label="H1",
                hypothesis_id=hypothesis.hypothesis_id,
                selected_cwe_id=hypothesis.candidate_cwe_ids[0],
                evidence_ids=["before-code-evidence"],
                rationale=(
                    "The selected taxonomy record follows the proposed causal "
                    "operation and its demonstrated effect."
                ),
            ),
        )
    assessment = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        analyses=[],
        findings=findings,
        weakness_hypotheses=hypotheses,
        cwe_adjudications=adjudications,
    )
    state = pipeline.states[candidate.candidate_id]

    assert CandidatePipeline._merge_round_artifacts(candidate, state, assessment) == ""
    assert not CandidatePipeline._supported_gate_satisfied(assessment, state)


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
            },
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
            },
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


def test_evidence_builder_groups_repeated_inline_change_instances():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    def run(**kwargs):
        evidence = []
        # The two candidates render the same changed operation with different local
        # names. The server has already canonicalized that away, so both hunks carry
        # one semantic fingerprint and grouping must follow the fingerprint rather
        # than the rendered text.
        variable_pairs = (("length", "capacity"), ("size", "limit"))
        for request, (value_name, bound_name) in zip(
            kwargs["candidates"],
            variable_pairs,
            strict=True,
        ):
            evidence.append(
                {
                    "candidate_id": request["candidate_id"],
                    "similarity": request["similarity"],
                    "confidence": request["confidence"],
                    "changed_evidence": ["pseudocode"],
                    "structured_diff_hunks": [
                        {
                            "before_start": 10,
                            "before_end": 11,
                            "after_start": 10,
                            "after_end": 12,
                            "lines": [
                                f"before: @0x1000 [if/ugt] {value_name} > {bound_name}",
                                f"after: @0x1000 [if/uge] {value_name} >= {bound_name}",
                            ],
                            "semantic_fingerprint": "canonical-relaxed-bound",
                        },
                    ],
                },
            )
        return json.dumps({"status": "success", "candidates": evidence})

    tool = SimpleNamespace(name="compare_function_evidence_batch", run=run)
    candidates = [
        CandidateFunction(
            primary_name=f"before_{index}",
            primary_address=hex(0x1000 + index * 0x100),
            secondary_name=f"after_{index}",
            secondary_address=hex(0x2000 + index * 0x100),
            similarity=0.9,
            confidence=1.0,
        )
        for index in range(2)
    ]

    bundle = build_deterministic_evidence_bundle([tool], candidates)

    assert len(bundle.semantic_changes) == 1
    assert bundle.semantic_changes[0].occurrence_count == 2
    # Grouping has to come from the changed operation, not from the fallback that
    # fires when a candidate carries no structured hunk at all.
    assert bundle.semantic_changes[0].provenance == "normalized_ctree"
    assert {
        candidate.change_units[0].change_id for candidate in bundle.candidates
    } == {bundle.semantic_changes[0].change_id}


def test_semantic_change_fingerprint_preserves_called_operation():
    from vdentify.tools.codeql_builder import _hunk_fingerprint

    copy_change = CodeDiffHunk(
        before_start=4,
        before_end=4,
        after_start=4,
        after_end=4,
        lines=["-copy(source);", "+copy(destination);"],
    )
    release_change = CodeDiffHunk(
        before_start=4,
        before_end=4,
        after_start=4,
        after_end=4,
        lines=["-release(source);", "+release(destination);"],
    )

    assert _hunk_fingerprint(copy_change) != _hunk_fingerprint(release_change)


def test_semantic_change_fingerprint_prefers_canonical_ctree_identity():
    from vdentify.tools.codeql_builder import _hunk_fingerprint

    first = CodeDiffHunk(
        before_start=4,
        before_end=4,
        after_start=4,
        after_end=4,
        lines=["before: rendered one", "after: rendered two"],
        semantic_fingerprint="canonical-change",
    )
    second = first.model_copy(
        update={"lines": ["before: unstable text", "after: different spelling"]},
    )

    assert _hunk_fingerprint(first) == _hunk_fingerprint(second)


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
                },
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
                    },
                ],
            },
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
                },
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
            },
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


def _callers_evidence(selector: str, callers: tuple[tuple[str, str], ...]) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="callers",
            role="before",
            function_name_or_address=selector,
            reason="Establish the incoming context for the recorded state.",
        ),
        payload={
            "status": "success",
            "edges": [
                {"caller": name, "caller_address": address} for name, address in callers
            ],
        },
    )


def test_state_outliving_the_return_walks_one_caller_ring_per_round():
    """A claim about state left behind is only observable in what runs after.

    One measured candidate read its single direct caller, recorded that the caller
    does not reuse the released slot, and wrote that whether an outer caller does so
    remains unestablished — with no rule able to ask.
    """
    candidate = _candidate_with_callees()
    assessment = _claim_naming("Whether an outer caller reuses the slot is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _callers_evidence(
                candidate.before.function_address, (("sub_CC1000", "0xcc1000"),),
            ),
        ],
    )

    first = CandidatePipeline._unsettled_caller_orders(candidate, assessment, state)

    # Ring one: the caller is named but unread, so its body is what to read.
    assert [(o.kind, o.function_name_or_address) for o in first] == [
        ("pseudocode", "sub_CC1000"),
    ]

    # Once read and still unsettled, the frontier moves outward rather than stopping.
    state.targeted_evidence.append(_read_body("sub_CC1000", "void sub_CC1000() { }"))
    second = CandidatePipeline._unsettled_caller_orders(candidate, assessment, state)

    assert [(o.kind, o.function_name_or_address) for o in second] == [
        ("callers", "sub_CC1000"),
    ]


def test_an_open_question_seeds_the_caller_ring_when_none_was_ever_listed():
    """The outward walk needs a first ring, and nothing guaranteed one existed.

    Every order kind that lists callers is derived from a claim the model happened
    to make. One measured candidate closed after two rounds while its own hypothesis
    recorded that whether the caller still holds the released object was
    unestablished — the question its callers would have answered, and the order
    nothing placed.
    """
    candidate = _candidate_with_callees()
    assessment = _claim_naming("Whether the caller still holds the object is unestablished.")
    state = CandidateWorkState(candidate_id="candidate-1", targeted_evidence=[])

    orders = CandidatePipeline._unsettled_caller_orders(candidate, assessment, state)

    assert [(o.kind, o.function_name_or_address) for o in orders] == [
        ("callers", candidate.before.function_address),
    ]


def test_a_claim_with_no_open_question_does_not_seed_the_caller_ring():
    """Seeding is owed to an open question, not to every candidate."""
    candidate = _candidate_with_callees()
    state = CandidateWorkState(candidate_id="candidate-1", targeted_evidence=[])

    assert (
        CandidatePipeline._unsettled_caller_orders(candidate, _claim_naming(""), state)
        == []
    )


def test_a_claim_with_no_open_question_does_not_walk_callers():
    """A settled claim must not keep buying rounds."""
    candidate = _candidate_with_callees()
    assessment = _claim_naming("")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _callers_evidence(
                candidate.before.function_address, (("sub_CC1000", "0xcc1000"),),
            ),
        ],
    )

    assert CandidatePipeline._unsettled_caller_orders(candidate, assessment, state) == []


def test_an_open_question_orders_local_def_use_for_the_read_functions():
    """A stalled claim must be able to ask what a value reaches, not only who calls.

    Def-use evidence was ordered only as provenance for a finding that had already
    named a source or a sink, which is circular exactly when it matters: a claim
    stalls because it cannot name the sink. Four measured candidates spent every
    round on call-graph and body orders and each ended by recording that the
    consequence was not established.
    """
    candidate = _candidate_with_callees()
    assessment = _claim_naming(
        "It does not establish that a later operation uses the value to index a buffer.",
    )
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[_read_body("sub_CC1000", "void sub_CC1000() { }")],
    )

    orders = CandidatePipeline._unsettled_extent_orders(candidate, assessment, state)

    # Each read function owes both halves of the question: what its local values
    # reach, and what it passes across a call boundary.
    assert [(o.kind, o.function_name_or_address) for o in orders] == [
        ("call_arguments", candidate.before.function_address),
        ("def_use_summary", candidate.before.function_address),
        ("call_arguments", "sub_CC1000"),
        ("def_use_summary", "sub_CC1000"),
    ]

    # Once asked, the same function is not asked about again.
    state.targeted_evidence.extend(
        TargetedEvidence(request=order, payload={"status": "success", "edges": []})
        for order in orders
    )
    assert CandidatePipeline._unsettled_extent_orders(candidate, assessment, state) == []


def test_a_claim_with_no_open_question_orders_no_def_use():
    """A settled claim must not keep buying rounds."""
    candidate = _candidate_with_callees()
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[_read_body("sub_CC1000", "void sub_CC1000() { }")],
    )

    assert (
        CandidatePipeline._unsettled_extent_orders(candidate, _claim_naming(""), state)
        == []
    )


def test_a_published_chain_keeps_both_links_of_one_change():
    """MITRE states CWE-130 can precede CWE-805, so they are not rival readings."""
    assert CandidatePipeline._is_chain_linked_cwe("CWE-130", "CWE-805")
    assert CandidatePipeline._is_chain_linked_cwe("CWE-805", "CWE-130")


def test_records_with_no_stated_chain_edge_still_compete():
    """Siblings under one parent are alternatives, and a Class-level successor is not
    a chain edge to that successor's every specialization.
    """
    # CWE-415 and CWE-416 share the parent CWE-825 and MITRE states no edge between
    # them, so one change cannot support both.
    assert not CandidatePipeline._is_chain_linked_cwe("CWE-415", "CWE-416")
    # CWE-20 states CWE-119 as a successor, which must not make every record under
    # CWE-119 a chain partner of CWE-20.
    assert not CandidatePipeline._is_chain_linked_cwe("CWE-20", "CWE-787")


def test_a_rejection_naming_no_function_still_owes_the_changed_helpers():
    """The patch changed which helpers are called; a benign verdict rests on them.

    One measured candidate rejected a real weakness while writing that "the changed
    helper calls cannot be assigned semantics, ownership, extent, or downstream
    memory effects from call references alone" — it said exactly what it lacked,
    named none of them, and the run held a callee listing it never read a body from.
    """
    candidate = _candidate_with_callees(
        before=("sub_DD1000",), after=("sub_DD2000",),
    )
    assessment = _rejection("The changed helper calls cannot be assigned semantics.")
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert {(o.role, o.function_name_or_address) for o in orders} == {
        ("after", "sub_DD2000"),
        ("before", "sub_DD1000"),
    }


def test_a_changed_helper_already_read_is_not_re_requested():
    candidate = _candidate_with_callees(before=(), after=("sub_DD2000",))
    assessment = _rejection("The changed helper calls cannot be assigned semantics.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _read_body("sub_DD2000", "void sub_DD2000() { }", role="after"),
        ],
    )

    orders = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert [(order.kind, order.role, order.function_name_or_address) for order in orders] == [
        ("callees", "after", "sub_DD2000"),
    ]


def test_changed_helper_pairs_are_read_on_both_sides_with_a_bounded_round():
    candidate = _candidate_with_callees(
        before=("sub_A100", "sub_A200"),
        after=("sub_B100", "sub_B200"),
    )
    assessment = _rejection("The changed helper pairs remain semantically unresolved.")
    state = CandidateWorkState(candidate_id="candidate-1")

    first = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert len(first) == UNREAD_FUNCTION_ORDER_LIMIT
    assert {order.role for order in first} == {"before", "after"}

    state.targeted_evidence.extend(
        _read_body(
            order.function_name_or_address,
            "void helper() { }",
            role=order.role,
        )
        for order in first
    )
    second = CandidatePipeline._unresolved_callee_frontier_orders(
        candidate, assessment, state,
    )

    assert [(order.role, order.function_name_or_address) for order in second] == [
        ("after", "sub_B200"),
    ]


def _call_index_evidence(holder: str, calls: tuple[str, ...]) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="call_arguments",
            role="before",
            function_name_or_address=holder,
            reason="Index the calls this function makes.",
        ),
        payload={
            "status": "success",
            "call_sites": [{"call_address": f"0x{i:x}", "call": text}
                           for i, text in enumerate(calls)],
        },
    )


def test_an_open_question_walks_the_calls_the_index_named():
    """The index says which calls exist; nothing walked it.

    One measured candidate held three calls that write memory and two that compute a
    length, asked about the length, never asked about the writes, and closed with the
    memory question untouched.
    """
    candidate = _candidate_with_callees()
    assessment = _claim_naming("Whether the value reaches the write is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _call_index_evidence(
                candidate.before.function_address,
                ('call   $".memcpy"', 'call   $".helper"', "icall  seg.2, roff.8"),
            ),
        ],
    )

    # Every named target is asked about in one round, up to the per-round bound: one
    # per round ran the rounds out before reaching the call the claim depended on.
    # An indirect call names no target, so it is never ordered.
    first = CandidatePipeline._unexamined_call_orders(candidate, assessment, state)
    assert [(o.kind, o.related_functions) for o in first] == [
        ("call_arguments", ["memcpy"]),
        ("call_arguments", ["helper"]),
    ]

    for order in first:
        state.targeted_evidence.append(
            TargetedEvidence(
                request=order, payload={"status": "success", "call_sites": []},
            ),
        )

    # Arguments say what a call receives, not what the callee does with it. Once every
    # call's arguments are covered and the claim is still open, the walk reads a body —
    # one per round, and by the real symbol the index carries rather than a
    # decompiler-generated name the prose matcher would have required.
    second = CandidatePipeline._unexamined_call_orders(candidate, assessment, state)
    assert [(o.kind, o.function_name_or_address) for o in second] == [
        ("pseudocode", "memcpy"),
    ]

    state.targeted_evidence.append(
        TargetedEvidence(request=second[0], payload={"status": "success", "code": "x"}),
    )
    third = CandidatePipeline._unexamined_call_orders(candidate, assessment, state)
    assert [o.function_name_or_address for o in third] == ["helper"]


def test_a_settled_claim_does_not_walk_the_call_index():
    """A claim with no open question buys no rounds."""
    candidate = _candidate_with_callees()
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _call_index_evidence(candidate.before.function_address, ('call   $".memcpy"',)),
        ],
    )

    assert CandidatePipeline._unexamined_call_orders(
        candidate, _claim_naming(""), state,
    ) == []


def _failed_evidence(kind: str, role: str, selector: str) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind=kind, role=role, function_name_or_address=selector,
            reason="Read the body this claim names.",
        ),
        payload={
            "status": "failure",
            # The code the server states this with. Without it the payload is
            # just "something went wrong", which does not establish that the
            # side has no such function.
            "error_code": "function_selector_not_found",
            "reason": f"selector '{selector}' names no function in the {role} binary",
        },
    )


def _unreadable_evidence(kind: str, role: str, selector: str) -> TargetedEvidence:
    """A failure that says nothing about whether the function exists."""
    return TargetedEvidence(
        request=EvidenceRequest(
            kind=kind, role=role, function_name_or_address=selector,
            reason="Read the body this claim names.",
        ),
        payload={"status": "failure", "reason": "query evaluation failed"},
    )


def test_a_selector_that_failed_on_one_side_is_retried_on_the_other():
    """A name the patch introduced exists only after, and the reverse for a removal."""
    from vdentify.agents.candidate_pipeline import _prune_dead_selectors

    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[_failed_evidence("pseudocode", "before", "sub_NEW")],
    )
    requests = [
        EvidenceRequest(
            kind="pseudocode", role="before", function_name_or_address="sub_NEW",
            reason="The claim assigns behaviour to this function.",
        ),
    ]

    assert [(r.role, r.function_name_or_address)
            for r in _prune_dead_selectors(requests, state)] == [("after", "sub_NEW")]


def test_a_selector_that_failed_on_both_sides_is_dropped():
    """Reordering a name nothing can read spends every remaining round on it.

    One measured candidate ordered a body, a call path, a call index and a def-use
    map for one selector against the side it does not exist on, all four failed
    identically, and the claim recorded the unread function as its blocking gap.
    """
    from vdentify.agents.candidate_pipeline import _prune_dead_selectors

    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _failed_evidence("pseudocode", "before", "sub_GONE"),
            _failed_evidence("pseudocode", "after", "sub_GONE"),
        ],
    )
    requests = [
        EvidenceRequest(
            kind="def_use_summary", role="before", function_name_or_address="sub_GONE",
            reason="The claim leaves an open question about this function.",
        ),
        EvidenceRequest(
            kind="pseudocode", role="before", function_name_or_address="sub_LIVE",
            reason="The claim assigns behaviour to this function.",
        ),
    ]

    assert [r.function_name_or_address
            for r in _prune_dead_selectors(requests, state)] == ["sub_LIVE"]


def _assembly_diff_evidence(selector: str, lines: tuple[str, ...]) -> TargetedEvidence:
    return TargetedEvidence(
        request=EvidenceRequest(
            kind="assembly_diff", role="before", function_name_or_address=selector,
            reason="Instruction-level evidence for the changed span.",
        ),
        payload={"status": "success", "hunks": [{"lines": list(lines)}]},
    )


def test_the_call_walk_reaches_the_changed_region_first():
    """Address order spends rounds on the prologue before the patch.

    One measured candidate walked __readfsqword, free and log_assert_failed before
    the write its claim depended on, which arrived in the last record of the run. The
    diff's own changed instructions rank these without naming any callee.
    """
    candidate = _candidate_with_callees()
    assessment = _claim_naming("Whether the value reaches the write is unestablished.")
    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[
            _call_index_evidence(
                candidate.before.function_address,
                ('call   $".canary"', 'call   $".memcpy"'),
            ),
            _assembly_diff_evidence(
                candidate.before.function_address,
                ("both: 0x0: push rbx", "before: 0x1: mov rdi, rax"),
            ),
        ],
    )
    # The index reports canary at 0x0 and memcpy at 0x1; only 0x1 is changed.
    sites = state.targeted_evidence[0].payload["call_sites"]
    sites[0]["call_address"] = "0x0"
    sites[1]["call_address"] = "0x1"

    orders = CandidatePipeline._unexamined_call_orders(candidate, assessment, state)

    assert orders[0].related_functions == ["memcpy"]


def test_two_findings_at_distinct_access_sites_both_survive(tmp_path):
    """Rival readings explain one operation; two accesses are two weaknesses.

    Reading past an extent and writing past the same extent carry different records,
    and one change introduces both. Collapsing them reported whichever the causal
    chain reached first and left the other unclassified — three measured candidates
    lost the operation their patch guarded that way.
    """
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    assessment = _two_finding_assessment()
    read, write = assessment.findings
    for finding, address in ((read, "0x1010"), (write, "0x2020")):
        finding.source_function = None
        finding.sink_function = "copy_field"
        finding.source_instruction_address = None
        finding.sink_instruction_address = address
        finding.call_chain = ["copy_field"]
        finding.edge_evidence = []
    state = _ledger_state(shared_change=True)

    kept, _ = CandidatePipeline._gate_findings(assessment, state)

    assert sorted(finding.cwe_id for finding in kept) == ["CWE-120", "CWE-121"]
    assert pipeline is not None


def test_a_failure_that_is_not_about_existence_does_not_kill_the_selector():
    """Only "this side has no such function" settles a name.

    Every non-success status used to count. A value_flow query answering that
    one instruction pair has no direct same-block edge says nothing about
    whether the function exists, and a transient failure says less — yet either
    marked the name dead, and every other order for it was then redirected to
    the opposite side or dropped entirely.
    """
    from vdentify.agents.candidate_pipeline import _prune_dead_selectors

    state = CandidateWorkState(
        candidate_id="candidate-1",
        targeted_evidence=[_unreadable_evidence("value_flow", "before", "0x1000")],
    )
    requests = [
        EvidenceRequest(
            kind="pseudocode",
            role="before",
            function_name_or_address="0x1000",
            reason="Read the body the claim names.",
        ),
    ]

    kept = _prune_dead_selectors(requests, state)

    assert [(request.kind, request.role) for request in kept] == [
        ("pseudocode", "before"),
    ]


def test_an_order_with_no_result_is_reissued_rather_than_dropped(tmp_path):
    """A batch that loses one order used to clear every pending request.

    Nothing reconciled results against requests, so the analyst was told all of
    them had run and the missing evidence was never asked for again — letting an
    assessment rest on evidence that was never delivered.
    """
    candidate = _candidate()
    answered = EvidenceRequest(
        kind="pseudocode",
        role="before",
        function_name_or_address="0x1000",
        reason="Read the body the claim names.",
    )
    dropped = EvidenceRequest(
        kind="type_context",
        role="before",
        function_name_or_address="0x1000",
        reason="The parameter type is required to verify controllability.",
    )
    batches: list[list[str]] = []
    reported: list[list[str]] = []

    def execute(requests):
        batches.append([request.kind for request in requests])
        # The type_context order never comes back.
        return [
            TargetedEvidence(
                request=answered,
                payload={"status": "success", "code": f"round {len(batches)}"},
            ),
        ]

    def analyze(call):
        reported.append([order.kind for order in call.work_orders])
        assessment = _rejected(call.candidate.candidate_id)
        # Keep the candidate going so the next round is observable.
        assessment.evidence_requests = [dropped] if len(reported) == 1 else []
        return assessment, CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        work_order_executor=execute,
        max_evidence_rounds=3,
    )
    state = pipeline.states[candidate.candidate_id]
    state.evidence_requests = [answered, dropped]
    state.state = CandidateState.INVESTIGATING
    pipeline.run(analyze)

    # Only the delivered order is reported as executed.
    assert reported[0] == ["pseudocode"]
    # And the lost one is asked for again rather than silently abandoned.
    assert len(batches) >= 2
    assert "type_context" in batches[1]


def test_a_concluded_state_without_an_assessment_is_not_restored(tmp_path):
    """State and assessment were written in order with a skip between them.

    A checkpoint holding REJECTED with no assessment restored the state anyway,
    so the candidate came back already concluded with nothing to report: the
    scheduler skipped it, it produced no result, and the run still passed its
    completeness check.
    """
    checkpoint = tmp_path / "state.json"
    candidate = _candidate()
    initial = CandidatePipeline([candidate], checkpoint)
    checkpoint.write_text(
        json.dumps(
            {
                "contract_digest": initial.contract_digest,
                "evidence_digest": initial.evidence_digest,
                "states": {
                    "candidate-1": {
                        "candidate_id": "candidate-1",
                        "state": "rejected",
                        "evidence_requests": [],
                        "completed_work_orders": [],
                        "failure_reason": "",
                    },
                },
                "assessments": {},
            },
        ),
        encoding="utf-8",
    )

    pipeline = CandidatePipeline([candidate], checkpoint)

    assert pipeline.states["candidate-1"].state is not CandidateState.REJECTED
    assert "candidate-1" not in pipeline.assessments


def test_an_assessment_filed_under_another_candidate_is_not_restored(tmp_path):
    """The key and the record's own identity were never compared."""
    checkpoint = tmp_path / "state.json"
    candidate = _candidate()
    initial = CandidatePipeline([candidate], checkpoint)
    assessment = _rejected("a-different-candidate")
    checkpoint.write_text(
        json.dumps(
            {
                "contract_digest": initial.contract_digest,
                "evidence_digest": initial.evidence_digest,
                "states": {
                    "candidate-1": {
                        "candidate_id": "candidate-1",
                        "state": "rejected",
                        "evidence_requests": [],
                        "completed_work_orders": [],
                        "failure_reason": "",
                    },
                },
                "assessments": {"candidate-1": assessment.model_dump(mode="json")},
            },
        ),
        encoding="utf-8",
    )

    pipeline = CandidatePipeline([candidate], checkpoint)

    assert "candidate-1" not in pipeline.assessments
    assert pipeline.states["candidate-1"].state is not CandidateState.REJECTED


def test_a_patched_only_candidate_asks_the_side_it_actually_has():
    """The orders hardcoded the before role and its selector.

    A patched-only candidate has no before side, so every one of them asked the
    before binary about an empty name — three unanswerable orders per round —
    and the after-side obligation they were meant to carry was never asked.
    """
    candidate = _candidate()
    candidate.before = None
    candidate.after = FunctionSideEvidence(
        role="after",
        function_name="new_check",
        function_address="0x9000",
    )
    assessment = _verified_with_flow_claim()
    assessment.candidate_id = candidate.candidate_id

    requests = CandidatePipeline._derive_work_orders(candidate, assessment)

    assert requests
    assert {request.role for request in requests} == {"after"}
    assert all(request.function_name_or_address for request in requests)


def test_a_candidate_with_neither_side_orders_nothing():
    candidate = _candidate()
    candidate.before = None
    candidate.after = None
    assessment = _verified_with_flow_claim()
    assessment.candidate_id = candidate.candidate_id

    assert CandidatePipeline._derive_work_orders(candidate, assessment) == []


@pytest.mark.parametrize("concurrency", [1, 2])
def test_a_pipeline_bug_is_reported_the_same_way_at_any_concurrency(
    tmp_path, concurrency,
):
    """The two scheduling paths used to disagree about the same defect.

    Serially an escaped exception ended the whole run; concurrently it was
    caught and became that candidate's agent_error — so the same bug produced a
    traceback or a quietly downgraded candidate depending only on a setting.
    It is the pipeline failing, and neither reading was that.
    """
    candidate = _candidate()

    from vdentify.agents.candidate_pipeline import NullCandidatePipelineObserver

    class BrokenObserver(NullCandidatePipelineObserver):
        """Stands in for a defect in the pipeline's own collaborators.

        An analyzer that raises is an agent boundary error and is classified as
        one; this raises outside every such boundary, which is the case the two
        paths disagreed about.
        """

        def candidate_started(self, candidate, state, round_number):
            raise RuntimeError("not an agent output problem")

    pipeline = CandidatePipeline(
        [candidate],
        tmp_path / "state.json",
        concurrency=concurrency,
        observer=BrokenObserver(),
    )

    pipeline.run(
        lambda call: (
            _rejected(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    state = pipeline.states[candidate.candidate_id]
    assert state.state is CandidateState.INSUFFICIENT
    assert state.failure_category == "pipeline_limitation"
    assert "RuntimeError" in state.failure_reason


class TestCallEdgeIdentity:
    """Provenance records both endpoints' addresses; the check discarded them."""

    @staticmethod
    def _finding_with_edge(**edge_fields):
        from vdentify.schemas.models import CallEdgeEvidence

        finding = _verified_with_flow_claim().findings[0]
        finding.edge_evidence = [
            CallEdgeEvidence(
                caller="main",
                callee="dup",
                kind="direct",
                evidence="The call site is recorded in the assembly listing.",
                **edge_fields,
            ),
        ]
        return finding

    def test_provenance_for_a_different_address_does_not_satisfy_the_claim(self):
        """Two functions can share a name at different addresses.

        A claim about dup@0x2000 was satisfied by provenance recorded for
        dup@0x3000, and the finding passed as verified on an edge nobody had
        verified.
        """
        finding = self._finding_with_edge(
            caller_address="0x1000", callee_address="0x2000",
        )
        state = CandidateWorkState(candidate_id="candidate-1")
        state.verified_direct_edges = [
            ("before", "main", "0x1000", "dup", "0x3000"),
        ]

        assert CandidatePipeline._unmatched_direct_edges(finding, state) == {
            ("main", "dup"),
        }

    def test_provenance_for_the_named_address_satisfies_the_claim(self):
        finding = self._finding_with_edge(
            caller_address="0x1000", callee_address="0x2000",
        )
        state = CandidateWorkState(candidate_id="candidate-1")
        state.verified_direct_edges = [
            ("before", "main", "0x1000", "dup", "0x2000"),
        ]

        assert CandidatePipeline._unmatched_direct_edges(finding, state) == set()

    def test_a_claim_without_addresses_needs_the_names_to_be_unambiguous(self):
        """Where several recorded edges match, the claim does not say which."""
        finding = self._finding_with_edge()
        state = CandidateWorkState(candidate_id="candidate-1")
        state.verified_direct_edges = [
            ("before", "main", "0x1000", "dup", "0x2000"),
            ("before", "main", "0x1000", "dup", "0x3000"),
        ]

        assert CandidatePipeline._unmatched_direct_edges(finding, state) == {
            ("main", "dup"),
        }

        state.verified_direct_edges = [("before", "main", "0x1000", "dup", "0x2000")]
        assert CandidatePipeline._unmatched_direct_edges(finding, state) == set()


def test_a_callback_transition_is_not_something_this_pipeline_can_verify():
    """Only direct transitions produced an obligation, and only they can.

    verify_call_chain resolves recorded call edges; a callback is by definition
    not one, so a chain reaching its sink through one was reported verified
    while the step that got it there rested on the model's reading alone.
    """
    from vdentify.schemas.models import CallEdgeEvidence

    assessment = _verified_with_flow_claim()
    assessment.findings[0].edge_evidence = [
        CallEdgeEvidence(
            caller="copy_field",
            callee="memcpy",
            kind="callback",
            evidence="The handler pointer is installed by the registration table.",
        ),
    ]

    assert CandidatePipeline._unprovable_transitions(assessment) == [
        "copy_field -> memcpy (callback)",
    ]


class TestProseFunctionSelectors:
    """A stripped binary yields sub_1234; an imported function is named."""

    def test_a_generated_name_is_a_selector_without_any_grounding(self):
        from vdentify.agents.candidate_pipeline import _prose_function_selectors

        assert _prose_function_selectors(
            "The write contract of sub_AAB40 is unestablished.",
        ) == ["sub_AAB40"]

    def test_a_symbol_the_evidence_names_is_recognised(self):
        """Matching only the generated shape skipped every named function.

        A claim resting on ``memcpy`` named a function the planner could not
        see, so its body was never requested.
        """
        from vdentify.agents.candidate_pipeline import _prose_function_selectors

        assert _prose_function_selectors(
            "The copy reaches memcpy without bounding the length.",
            {"memcpy", "sdsnewlen"},
        ) == ["memcpy"]

    def test_an_ordinary_word_never_becomes_a_selector(self):
        """``write`` is a verb here; nothing in the sentence separates the two.

        The evidence decides, not the prose: a token is a selector only when the
        candidate's own evidence already names it.
        """
        from vdentify.agents.candidate_pipeline import _prose_function_selectors

        assert _prose_function_selectors(
            "The guarded write does not bound the length.",
            {"memcpy"},
        ) == []
        assert _prose_function_selectors(
            "The guarded write does not bound the length.",
        ) == []
