"""Tests for isolated candidate scheduling, scoring, and resume behavior."""

import json
import threading
import time
from types import SimpleNamespace

import pytest

from vdentify.agents.candidate_pipeline import (
    UNREAD_FUNCTION_ORDER_LIMIT,
    CandidateInvestigationCache,
    CandidatePipeline,
)
from vdentify.cvss import calculate_cvss31, severity_for_score
from vdentify.schemas.models import (
    CallEdgeEvidence,
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    CodeDiffHunk,
    CVSS31Metrics,
    CweAdjudication,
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
                )
            ],
            occurrence_count=1,
            provenance="normalized_pseudocode",
        )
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
                verified=True,
                verification_evidence=(
                    "Static code and ordered direct edges establish the vulnerable copy."
                ),
            )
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
        )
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
                    )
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
        )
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
    provenance: str = "normalized_pseudocode",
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
            )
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
        _change_unit(["analysis_status"], provenance="representation_delta")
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
        )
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
        )
    ]

    assert "type_context" in _requirement_kinds(candidate)
    assert CandidatePipeline._negative_review_is_blocked(candidate)


def test_candidate_without_semantic_changes_is_never_blocked():
    candidate = _scoped_candidate()

    assert CandidatePipeline._negative_review_requirements(candidate) == []
    assert not CandidatePipeline._negative_review_is_blocked(candidate)


class TestPriorsForRound:
    """Rounds bought to explore a candidate must not all confirm one draw.

    Across three measured runs of one candidate, every ledger revision was
    ``support`` on a single hypothesis id carrying a byte-identical
    demonstrated effect: six investigations, one reading, never an alternative.
    """

    @staticmethod
    def _revision(hypothesis_id: str, action: str = "support") -> HypothesisRevision:
        return HypothesisRevision(
            hypothesis_id=hypothesis_id,
            action=action,
            invariant="The cursor must constrain every destination offset.",
            causal_operation="The cursor is narrowed before it is reused.",
            exploitation_primitive="Direct a later write to a wrapped offset.",
            demonstrated_effect="A later write lands at the wrapped offset.",
            candidate_cwe_ids=["CWE-197"],
            evidence_ids=["before-code-evidence"],
        )

    def test_a_round_that_only_agreed_with_itself_buys_a_fresh_draw(self):
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[self._revision("H-1"), self._revision("H-1")],
        )

        assert CandidatePipeline._priors_for_round(state, 0, 5) == ()

    def test_two_maintained_readings_are_not_a_barren_round(self):
        """A repeated id is not evidence of stagnation on its own.

        Counting repeats across the whole ledger read a candidate that kept two
        readings alive as barren every round and withheld its priors, which
        turned a case that classified the exact expected record on every run
        into one that classified a neighbour instead. The boundary of the last
        round is what the question is actually about.
        """
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[
                self._revision("H-1"),
                self._revision("H-2"),
                self._revision("H-1"),
                self._revision("H-2"),
            ],
        )

        assert CandidatePipeline._priors_for_round(state, 0, 5) == tuple(
            state.hypothesis_ledger
        )

    def test_a_round_that_added_a_reading_keeps_the_ledger(self):
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[
                self._revision("H-1"),
                self._revision("H-1"),
                self._revision("H-2"),
            ],
        )

        assert CandidatePipeline._priors_for_round(state, 0, 5) == tuple(
            state.hypothesis_ledger
        )

    def test_the_last_round_draws_again_rather_than_restate_one_reading(self):
        """At the default budget of two rounds this is the only chance to fire.

        Drawing on every round instead cost two to three times the tokens and
        dislodged a candidate that had classified the exact expected record on
        every run, so the trigger stays narrow.
        """
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[self._revision("H-1")],
        )

        assert CandidatePipeline._priors_for_round(state, 1, 2) == ()

    def test_two_readings_are_reconciled_rather_than_redrawn(self):
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[self._revision("H-1"), self._revision("H-2")],
        )

        assert CandidatePipeline._priors_for_round(state, 0, 5) == tuple(
            state.hypothesis_ledger
        )

    def test_a_refutation_is_progress_and_keeps_the_ledger(self):
        """Overturning a reading is the ledger doing its job, not a barren round."""
        state = CandidateWorkState(
            candidate_id="candidate-1",
            hypothesis_ledger=[
                self._revision("H-1"),
                self._revision("H-1", action="refute"),
            ],
        )

        assert CandidatePipeline._priors_for_round(state, 0, 5) == tuple(
            state.hypothesis_ledger
        )

    def test_a_refuted_reading_is_not_reconciled_into_classification(self):
        from vdentify.cli import _reconciled_hypotheses

        drawn = self._revision("H-2")
        refuted = self._revision("H-1", action="refute")

        merged = _reconciled_hypotheses([drawn], (refuted,))

        assert [hypothesis.hypothesis_id for hypothesis in merged] == ["H-2"]

    def test_an_empty_ledger_has_nothing_to_withhold(self):
        state = CandidateWorkState(candidate_id="candidate-1")

        assert CandidatePipeline._priors_for_round(state, 0, 5) == ()

    def test_an_independent_draw_does_not_lose_the_established_reading(self):
        """The two halves only work together.

        Withholding priors is what produces a second reading; reconciling is
        what stops the second from overwriting the first. Shipping the first
        alone replaced a proposal naming the correct record's direct ancestor
        with one sharing no ancestor at all.
        """
        from vdentify.cli import _reconciled_hypotheses

        established = self._revision("H-1")
        drawn = self._revision("H-2")

        merged = _reconciled_hypotheses([drawn], (established,))

        assert [h.hypothesis_id for h in merged] == ["H-2", "H-1"]

    def test_a_reading_the_round_kept_is_not_duplicated(self):
        from vdentify.cli import _reconciled_hypotheses

        kept = self._revision("H-1")

        assert [
            h.hypothesis_id for h in _reconciled_hypotheses([kept], (kept,))
        ] == ["H-1"]

    def test_an_uncited_retained_reading_is_not_revived(self):
        """Neither round could classify it, so carrying it forward adds noise."""
        from vdentify.cli import _reconciled_hypotheses

        uncited = self._revision("H-1")
        uncited.evidence_ids = []

        assert _reconciled_hypotheses([], (uncited,)) == []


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

        import vdentify.cli  # noqa: F401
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

    def test_edited_analysis_skill_invalidates_the_cache(self, monkeypatch):
        # A skill's proof obligations are part of what the analyst was asked, so
        # rewording one has to discard cached investigations exactly as rewording
        # the task template does — even though CrewAI discloses skills lazily.
        from vdentify.agents import candidate_analyst
        from vdentify.agents.candidate_pipeline import (
            candidate_analysis_contract_digest,
        )

        baseline = candidate_analysis_contract_digest()
        monkeypatch.setattr(
            candidate_analyst,
            "analysis_skill_contract",
            lambda: {"bounds-capacity-guard": "A reworded proof obligation."},
        )

        assert candidate_analysis_contract_digest() != baseline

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
            )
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
        TargetedEvidence(request=request, payload={"status": "success", "edges": []})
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
        update={"function_name_or_address": "0x00001000"}
    )

    assert CandidatePipeline._dedupe_requests([by_name, by_address], candidate) == [
        by_address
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


def test_truncated_hunk_requests_complete_pseudocode():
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
        ("before", "copy_field", "0x1000", "0x1010", "0x1018")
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
        ("before", "copy_field", "0x1000", "0x1010", "0x1018")
    ]
    # An earlier round already concluded the change was not security relevant and
    # spent a round proving it.
    state.negative_review_rounds = 1

    pipeline.run(analyze)

    assert state.state is CandidateState.SUPPORTED
    assessment = pipeline.assessments[candidate.candidate_id]
    assert assessment.findings
    assert not any(finding.verified for finding in assessment.findings)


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
            )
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
            )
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
            )
        ]

        assert CandidatePipeline._unavailable_evidence_keys(candidate) == {
            ("value_flow", "before", "copy_field")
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
                    update={"findings": [], "evidence_requests": []}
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
        ("before", "copy_field", "0x1000", "0x1010", "0x1018")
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
                        )
                    ]
                }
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
        ("before", "copy_field", "0x1000", "0x1010", "0x1018")
    ]

    pipeline.run(analyze)

    assert state.state is CandidateState.SUPPORTED
    assert state.failure_category == ""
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
                hypothesis_id="lifetime-hypothesis",
                invariant="A referenced object must stay valid across the parse.",
                causal_operation="The value is held across a call that can reclaim it.",
                demonstrated_effect="A later read can reach reclaimed storage.",
                candidate_cwe_ids=["CWE-416"],
                evidence_ids=["before-code-evidence"],
            )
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
        )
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
        )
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
                invariant="The accumulated count and the buffer offset must agree.",
                causal_operation="The before side truncates the count to 16 bits.",
                demonstrated_effect="The offset wraps while the allocation has grown.",
                candidate_cwe_ids=["CWE-681"],
                evidence_ids=["before-code-evidence"],
                uncertainty=text,
            )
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
        "requested number of bytes."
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
            )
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
        "It does not establish that the read helper bounds its write."
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    assert CandidatePipeline._unread_function_orders(candidate, assessment, state) == []


def test_body_requests_are_capped_per_round():
    candidate = _candidate("candidate-1")
    assessment = _claim_naming(
        " ".join(f"sub_{index:05X}" for index in range(0x11111, 0x11121))
    )
    state = CandidateWorkState(candidate_id="candidate-1")

    orders = CandidatePipeline._unread_function_orders(candidate, assessment, state)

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
    reclamation itself is not. The finding carries verified=False and the gap, and
    nothing in the gate may drop it for that.
    """
    from vdentify.schemas.models import CVSS31Metrics, SeverityLevel

    hypothesis = WeaknessHypothesis(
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
        cvss_estimate=5.0,
        cvss_metrics=CVSS31Metrics(
            attack_vector="network",
            attack_complexity="high",
            privileges_required="none",
            user_interaction="none",
            scope="unchanged",
            confidentiality="none",
            integrity="low",
            availability="low",
        ),
        exploitability=(
            "Reaching the span needs an input that drives token construction."
        ),
        attack_vectors=["A request whose parsing allocates during token construction"],
        confidence=0.4,
        verified=False,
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
            )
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
        _supported_without_findings("candidate-1"), state
    )


def test_a_classified_hypothesis_reports_no_unclassified_diagnostic(tmp_path):
    """The diagnostic must fire on the gap, not on every supported candidate."""
    candidate = _candidate("candidate-1")

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda call: (
            _verified_with_flow_claim(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        )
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
        "before-code-evidence"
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
        )
    ]

    bind_assessment_evidence(candidate, assessment)

    assert hypothesis.evidence_ids == ["before-code-evidence"]
    assert assessment.cwe_adjudications[0].evidence_ids == [
        "before-code-evidence"
    ]
    assert assessment.findings[0].ordered_evidence[0].evidence_id == (
        "before-code-evidence"
    )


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
            )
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
            )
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
            )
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
            )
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
    finding.verified = False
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
            )
        ],
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate, state, first_round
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
            )
        ],
        conclusion="rejected",
        conclusion_reason=(
            "The changed operation preserves the destination bound invariant."
        ),
    )

    assert CandidatePipeline._merge_round_artifacts(
        candidate, state, second_round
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
            )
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
            )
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
        ValueError, match="cannot be refuted and retained in one round"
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
                )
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
        )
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
            _renamed_pair_candidate(), assessment
        )
        == ""
    )


def test_partly_out_of_scope_composite_label_is_rejected():
    assessment = _verified_with_flow_claim()
    assessment.findings[0].function_name = "copy_field / caller_of_copy_field"
    assessment.findings[0].function_address = "0x1000 (before) / 0x2000 (after)"

    assert "out-of-scope function" in CandidatePipeline._assessment_scope_error(
        _renamed_pair_candidate(), assessment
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
        ("before", "copy_field", "0x1000", "0x1010", "0x1018")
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
        }
    )
    assessment.findings = [weak, strong]
    base = assessment.weakness_hypotheses[0]
    assessment.weakness_hypotheses = [
        base.model_copy(update={"hypothesis_id": "strong-hypothesis"}),
        base.model_copy(
            update={
                "hypothesis_id": "weak-hypothesis",
                "candidate_cwe_ids": ["CWE-121"],
            }
        ),
    ]
    adjudication = assessment.cwe_adjudications[0]
    assessment.cwe_adjudications = [
        adjudication.model_copy(update={"hypothesis_id": "strong-hypothesis"}),
        adjudication.model_copy(
            update={
                "hypothesis_id": "weak-hypothesis",
                "selected_cwe_id": "CWE-121",
            }
        ),
    ]
    return assessment


def _ledger_state(*, shared_change: bool):
    state = CandidateWorkState(candidate_id="candidate-1")
    revision = HypothesisRevision(
        hypothesis_id="strong-hypothesis",
        action="support",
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
            }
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

    # The weak finding is emitted first but is unverified with no evidence records.
    assert [finding.cwe_id for finding in kept] == ["CWE-120"]
    assert any("better-supported finding" in reason for reason in dropped)


def test_shared_semantic_change_prefers_local_instruction_over_downstream_effect():
    """A direct changed operation is stronger than a verified downstream call effect."""
    assessment = _two_finding_assessment()
    remote, local = assessment.findings
    remote.verified = True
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
        )
    ]
    local.verified = False
    local.source_function = None
    local.sink_function = "copy_field"
    local.source_instruction_address = None
    local.sink_instruction_address = "0x1018"
    local.call_chain = ["copy_field"]
    local.edge_evidence = []
    state = _ledger_state(shared_change=True)

    kept, dropped = CandidatePipeline._gate_findings(assessment, state)

    assert [finding.cwe_id for finding in kept] == ["CWE-120"]
    assert any("better-supported finding" in reason for reason in dropped)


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
            assessment.findings[0].model_copy(update={"cwe_id": "CWE-664"})
        ]
        assessment.cwe_adjudications = [
            assessment.cwe_adjudications[0].model_copy(
                update={"hypothesis_id": "strong-hypothesis", "selected_cwe_id": "CWE-664"}
            )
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


class TestRetainedAddressClaims:
    """A finding's stated addresses are checked against the evidence the run kept."""

    def test_call_target_cited_as_a_data_operand_is_dropped(self):
        # One call instruction lowers into a constant materialization plus the
        # transfer, and both rows carry the same instruction address. The constant is
        # therefore the callee, not an argument the code passes.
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
                    )
                }
            )
        ]
        state = _ledger_state(shared_change=False)
        state.targeted_evidence = [
            _microcode_evidence("before", rows),
            _microcode_evidence("after", rows),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert kept == []
        assert any("control-transfer destination" in reason for reason in dropped)

    def test_address_unchanged_on_both_sides_cannot_be_side_specific(self):
        shared = [
            {
                "address": "0x0000000000001100",
                "opcode": "MOV",
                "text": "mov    #0x2F1000.8, t1.8",
            }
        ]
        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[1].model_copy(
                update={
                    "root_cause": (
                        "Only the before build reaches the table at 0x2F1000, so the "
                        "bound is skipped."
                    )
                }
            )
        ]
        state = _ledger_state(shared_change=False)
        state.targeted_evidence = [
            _microcode_evidence("before", shared),
            _microcode_evidence("after", shared),
        ]

        kept, dropped = CandidatePipeline._gate_findings(assessment, state)

        assert kept == []
        assert any("unchanged on both sides" in reason for reason in dropped)

    def test_address_present_on_one_side_only_is_kept(self):
        assessment = _two_finding_assessment()
        assessment.findings = [
            assessment.findings[1].model_copy(
                update={
                    "cwe_id": "CWE-120",
                    "hypothesis_id": "strong-hypothesis",
                    "root_cause": "The before build reads the bound from 0x2F0FB0.",
                }
            )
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
                    }
                ],
            ),
            _microcode_evidence(
                "after",
                [
                    {
                        "address": "0x0000000000001100",
                        "opcode": "MOV",
                        "text": "mov    #0x2F1000.8, t1.8",
                    }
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
                    }
                ],
            )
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


def test_insufficient_assessment_is_not_reportable(tmp_path):
    assessment = _verified_with_flow_claim()
    assessment.findings[0].verified = False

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
    assessment.findings[0].verified = False
    assessment.evidence_requests = [
        EvidenceRequest(
            kind="pseudocode",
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
        work_order_executor=lambda requests: [
            TargetedEvidence(
                request=requests[0],
                payload={"status": "success", "lines": ["return value;"]},
            )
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


def test_missing_direct_value_flow_does_not_drop_an_unverified_finding(tmp_path):
    """An exact local miss cannot erase a finding that does not claim the edge."""
    candidate = _candidate()
    assessment = _verified_with_flow_claim()
    assessment.findings[0].verified = False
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
    previous.findings[0].verified = False
    current = _rejected()
    state = CandidateWorkState(candidate_id="candidate-1")

    merged = CandidatePipeline._merge_assessments(previous, current, state)

    assert merged.findings == previous.findings


def test_later_taxonomy_redraw_cannot_reclassify_an_unrefuted_hypothesis():
    previous = _verified_with_flow_claim()
    previous.findings[0].verified = False
    current = _verified_with_flow_claim()
    current.findings[0].verified = False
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
        "CWE-120"
    ]


def test_supported_local_finding_does_not_force_type_context():
    assessment = _verified_with_flow_claim()
    finding = assessment.findings[0]
    finding.verified = False
    finding.source_function = None
    finding.sink_function = None
    finding.source_instruction_address = None
    finding.sink_instruction_address = None
    finding.call_chain = []
    finding.edge_evidence = []

    assert CandidatePipeline._derive_work_orders(_candidate(), assessment) == []


def test_explicit_evidence_backed_refutation_removes_prior_finding():
    previous = _verified_with_flow_claim()
    previous.findings[0].verified = False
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
            )
        ],
    )

    merged = CandidatePipeline._merge_assessments(previous, current, state)

    assert merged.findings == []


def test_supported_gate_requires_primitive_chain_and_cwe_adjudication(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    hypothesis = WeaknessHypothesis(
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
    finding.verified = False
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
            )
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
    finding.verified = False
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
            )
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
    finding.verified = False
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
            )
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
    finding.verified = False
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
            )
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
        finding.verified = False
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
            )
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


def test_evidence_builder_groups_repeated_inline_change_instances():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import build_deterministic_evidence_bundle

    def run(**kwargs):
        evidence = []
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
                    "diff_hunks": [
                        {
                            "before_start": 10,
                            "before_end": 11,
                            "after_start": 10,
                            "after_end": 12,
                            "lines": [
                                f"-if ({value_name} > {bound_name})",
                                f"+if ({value_name} >= {bound_name})",
                            ],
                        }
                    ],
                }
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
