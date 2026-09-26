"""Tests for isolated candidate scheduling, scoring, and resume behavior."""

import json
import re
import threading
import time
from types import SimpleNamespace
from typing import Literal

import pytest
from pydantic import ValidationError

from vdentify.agents.candidate_pipeline import (
    CandidateInvestigationCache,
    CandidatePipeline,
)
from vdentify.schemas.models import (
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
    FunctionEvidencePair,
    FunctionSideEvidence,
    HypothesisRevision,
    StaticEvidenceStep,
    ToolEvidence,
    VulnerabilityFinding,
    WeaknessHypothesis,
)


@pytest.fixture(autouse=True)
def _loaded_config(tmp_path_factory):
    """Give every test in this module a loaded configuration.

    The deterministic evidence builder reads its hunk line limit from configuration,
    and ``get_config_value`` raises rather than returning the supplied default when no
    configuration has been loaded, so a builder test that never touched config failed
    inside the production call instead of exercising it.
    """
    from vdentify.config.llm_config import load_llm_config

    env_path = tmp_path_factory.mktemp("config") / ".env"
    env_path.write_text(
        "VDENTIFY_LLM_MODEL=test-model\n"
        "VDENTIFY_LLM_BASE_URL=https://example.invalid/v1\n"
        "VDENTIFY_LLM_API_KEY=test-key\n",
        encoding="utf-8",
    )
    load_llm_config(env_path)


def _record_tool_call(tool_name: str, payload: dict, **arguments) -> None:
    """Record a tool call the way the CrewAI event hook records a real one.

    The analyst calls tools inside its own crew kickoff, so a test analyzer stands in
    for that by writing to the same trace the pipeline opened around it. This goes
    through the production recorder rather than appending to the trace directly, so a
    change to how a payload is parsed or an absence is settled is exercised here too.
    """
    from vdentify.agents.llm_hooks import _record_tool_evidence

    _record_tool_evidence(tool_name, arguments, json.dumps(payload))


def _named_function(obligation: str) -> str:
    """Return the function an unread-body obligation names."""
    match = re.search(r"behaviour to (\S+) without", obligation)
    assert match, obligation
    return match.group(1)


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


class TestStaticEvidenceCitations:
    """The gate has to say which of two different failures happened.

    ``StaticEvidenceStep.evidence_id`` is ``SkipJsonSchema``: the analyst never sees
    the field. An empty one means the pipeline found no owned record for the step, and
    charging that to agent output both misnames the cause and, because
    ``benchmark/scoring.py`` reads the category, moves a benchmark number.
    """

    @staticmethod
    def _finding(steps: list[StaticEvidenceStep]) -> VulnerabilityFinding:
        return VulnerabilityFinding(
            function_name="copy_field",
            function_address="0x1000",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="A caller-controlled length reaches a fixed-size copy.",
            exploitability="A long argument terminates the process.",
            confidence=0.9,
            call_chain=[],
            ordered_evidence=steps,
        )

    @staticmethod
    def _step(evidence_id: str) -> StaticEvidenceStep:
        return StaticEvidenceStep(
            role="before",
            function_name="helper_fn",
            function_address="0x2000",
            kind="dereference",
            evidence_id=evidence_id,
            description="The copy reads past the destination extent.",
        )

    def test_a_citation_the_run_could_not_bind_is_not_charged_to_the_analyst(self):
        candidate = _candidate("candidate-1")
        assessment = CandidateAssessment(
            candidate_id="candidate-1",
            findings=[self._finding([self._step("")])],
            cwe_adjudications=[],
            weakness_hypotheses=[],
        )

        message, cause = CandidatePipeline._invalid_static_evidence_reference(
            candidate, assessment,
        )

        assert cause == "pipeline_limitation"
        # The role and function are the only actionable part; the old message ended at
        # a colon with nothing after it.
        assert "before helper_fn" in message
        assert not message.rstrip().endswith(":")

    def test_an_invented_evidence_id_is_still_an_agent_error(self):
        candidate = _candidate("candidate-1")
        assessment = CandidateAssessment(
            candidate_id="candidate-1",
            findings=[self._finding([self._step("invented-evidence-id")])],
            cwe_adjudications=[],
            weakness_hypotheses=[],
        )

        message, cause = CandidatePipeline._invalid_static_evidence_reference(
            candidate, assessment,
        )

        assert cause == "agent_error"
        assert "invented-evidence-id" in message

    def test_a_bound_citation_passes(self):
        candidate = _candidate("candidate-1")
        assessment = CandidateAssessment(
            candidate_id="candidate-1",
            findings=[self._finding([self._step("before-code-evidence")])],
            cwe_adjudications=[],
            weakness_hypotheses=[],
        )

        assert CandidatePipeline._invalid_static_evidence_reference(
            candidate, assessment,
        ) == ("", "")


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
    candidate.pseudocode_diff_hunks = [
        CodeDiffHunk(
            before_start=1,
            before_end=2,
            after_start=1,
            after_end=2,
            lines=["before: registry write", "after: registry write"],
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
    # A candidate whose body changed, which is what _semantics_changed reads. It used
    # to be expressed as a semantic change unit; that representation was removed and
    # the predicate now reads changed_evidence directly.
    candidate.changed_evidence = ["pseudocode"]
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
        candidate_cwe_ids=["CWE-120"],
        claim=(
            "A caller-controlled length reaches a fixed-size copy. Adjacent memory "
            "can be overwritten by the copy."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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
                exploitability="A long argument terminates the process.",
                attack_vectors=["Oversized command-line argument"],
                confidence=0.9,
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
        calls += 1
        return (
            _rejected(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        )

    first = CandidatePipeline([_candidate()], checkpoint)
    first_results = first.run(analyze)
    assert len(first_results) == 1
    assert first_results[0].conclusion == "rejected"
    assert first_results[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert first.states["candidate-1"].state is CandidateState.REJECTED
    assert first.states["candidate-1"].metrics.total_tokens == 10
    assert first.states["candidate-1"].metrics.sessions == 1

    resumed = CandidatePipeline([_candidate()], checkpoint)
    resumed_results = resumed.run(analyze)
    assert len(resumed_results) == 1
    assert resumed_results[0].conclusion == "rejected"
    assert resumed_results[0].conclusion_evidence_ids == ["before-code-evidence"]
    assert calls == 1


def test_negative_assessment_does_not_trigger_blanket_microcode_review(tmp_path):
    """A rejection only needs machine evidence when its own reasoning depends on it."""
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    sessions = []

    def analyze(call):
        sessions.append(call.candidate.candidate_id)
        return (
            _non_security_assessment(candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        )

    pipeline.run(analyze)

    assert sessions == [candidate.candidate_id]
    assert pipeline.states[candidate.candidate_id].state is CandidateState.REJECTED
    reportable = pipeline.reportable_assessments()
    assert len(reportable) == 1
    assert reportable[0].conclusion == "rejected"
    assert "before-code-evidence" in reportable[0].conclusion_evidence_ids


def test_unresolved_hypothesis_is_retained_without_a_second_session(tmp_path):
    candidate = _candidate("candidate-1")
    assessment = _claim_naming("The write contract of sub_AAB40 is unestablished.")
    assessment.conclusion = "unresolved"
    calls = 0

    def analyze(_call):
        nonlocal calls
        calls += 1
        return assessment, CandidateRunMetrics(total_tokens=10)

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(analyze)

    assert calls == 1
    assert pipeline.states[candidate.candidate_id].state is CandidateState.INSUFFICIENT
    assert pipeline.assessments[candidate.candidate_id] == assessment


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

    def test_edited_analysis_skill_invalidates_the_cache(self, monkeypatch):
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

        assert (
            candidate_analysis_contract_digest() != baseline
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
        baseline = candidate_analysis_contract_digest()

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
            candidate_analysis_contract_digest() != baseline
        )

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
        conclusion="unresolved",
        conclusion_reason=(
            "The declared width of the changed object is not established, so "
            "whether the bound holds is undecided."
        ),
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

    candidate.targeted_evidence.append(
        ToolEvidence(
            tool_name="get_pseudocode",
            arguments={"role": "before", "function_name_or_address": "0x1000"},
            payload={"status": "success"},
        ),
    )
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




def test_metrics_summary_aggregates_candidate_execution(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    def analyze(call):
        return _rejected(call.candidate.candidate_id), CandidateRunMetrics(
            prompt_tokens=120,
            completion_tokens=30,
            total_tokens=150,
        )

    pipeline.run(analyze)
    summary = pipeline.metrics_summary()

    aggregate = summary["aggregate"]
    assert aggregate["candidates"] == 1
    assert aggregate["sessions"] == 1
    assert aggregate["prompt_tokens"] == 120
    assert aggregate["completion_tokens"] == 30
    assert aggregate["total_tokens"] == 150
    assert aggregate["elapsed_seconds"] >= 0
    assert summary["candidates"]["candidate-1"]["state"] == "rejected"


class TestUnobtainableEvidence:
    """A tool that cannot produce a record must not be asked again every round.

    Permanent unavailability is not a missed attempt. It settles the question, and a
    rejection may rest on it where it may not rest on a transient failure.
    """

    def test_raw_unavailable_status_is_unobtainable(self):
        from vdentify.agents.candidate_pipeline import _evidence_unobtainable

        assert _evidence_unobtainable({"status": "unavailable"})
        assert _evidence_unobtainable({"status": "unsupported"})






    def test_negative_review_sees_the_unavailable_key(self):
        candidate = _candidate()
        candidate.targeted_evidence = [
            ToolEvidence(
                tool_name="check_local_microcode_def_use",
                arguments={
                    "role": "before",
                    "function_name_or_address": "copy_field",
                    "source_instruction_address": "0x1010",
                    "sink_instruction_address": "0x1018",
                },
                payload={"status": "unavailable"},
            ),
        ]

        assert CandidatePipeline._unavailable_evidence_keys(candidate) == {
            ("check_local_microcode_def_use", "before", "copy_field"),
        }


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


def test_resume_migrates_checkpoint_matching_unfiltered_candidate_set(tmp_path):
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
                candidate_cwe_ids=["CWE-416"],
                claim=(
                    "The value is held across a call that can reclaim it. A later "
                    "read can reach reclaimed storage."
                ),
                evidence=["before-code-evidence"],
                identity_established=True,
            ),
        ],
        conclusion="supported",
        conclusion_reason=(
            "The changed body establishes the retention and the intervening call."
        ),
        conclusion_evidence_ids=["before-code-evidence"],
    )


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


def test_a_gate_that_overrides_the_analyst_says_so(tmp_path):
    """The override rewrites the verdict in place, so the run has to report it.

    Without this the stored state shows an unresolved claim and no reason for it, and
    a reader cannot tell an analyst that declined to claim the weakness from one that
    was overruled for naming an obligation it had not closed.
    """
    candidate = _candidate("candidate-1")
    assessment = _supported_without_findings(candidate.candidate_id)
    overruled = assessment.weakness_hypotheses[0].model_copy(
        update={"evidence_status": "supported", "missing": ["sub_1234 was never read"]},
    )
    assessment.weakness_hypotheses = [
        WeaknessHypothesis.model_validate(overruled.model_dump()),
    ]

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(lambda call: (assessment, CandidateRunMetrics(total_tokens=10)))

    reported = {
        code: message for _category, code, message in pipeline.diagnostics()
    }
    assert "hypothesis_status_downgraded" in reported
    # The obligation, not just the fact of the override: it is the half the stored
    # state cannot show.
    assert "sub_1234 was never read" in reported["hypothesis_status_downgraded"]


def test_an_untouched_verdict_reports_no_downgrade(tmp_path):
    candidate = _candidate("candidate-1")

    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    pipeline.run(
        lambda call: (
            _supported_without_findings(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        ),
    )

    codes = {code for _category, code, _message in pipeline.diagnostics()}
    assert "hypothesis_status_downgraded" not in codes


def _claim_naming(text: str) -> CandidateAssessment:
    """A claim whose own open edges name the functions in ``text``.

    The text used to live in an ``uncertainty`` field. That field is gone, and what it
    held — the semantic edges a claim has not closed — is now ``missing``, which is the
    other half of what ``_unread_function_obligations`` reads.
    """
    return CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="unresolved",
                candidate_cwe_ids=["CWE-681"],
                claim=(
                    "The before side truncates the count to 16 bits, so the offset "
                    "wraps while the allocation has grown."
                ),
                missing=[text],
                evidence=["before-code-evidence"],
                identity_established=True,
            ),
        ],
        conclusion="supported",
        conclusion_reason="The truncation and its numeric effect are established.",
    )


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


def _rejection(reason: str, conclusion: str = "rejected") -> CandidateAssessment:
    """A rejection whose stated reasoning is the only place a helper is named.

    There is no authored-refutation field to carry it: a claim is withdrawn by being
    omitted from the round, so the reasoning a rejection rests on is its
    ``conclusion_reason``.
    """
    return CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        weakness_hypotheses=[],
        conclusion=conclusion,
        conclusion_reason=reason,
    )


def _read_body(
    selector: str,
    code: str,
    role: Literal["before", "after"] = "before",
) -> ToolEvidence:
    return ToolEvidence(
               tool_name="get_pseudocode",
               arguments={"role": role, "function_name_or_address": selector},
               payload={"status": "success", "function_name": selector, "code": code},
           )


def _claim_revision(primitive: str, steps: int) -> HypothesisRevision:
    return HypothesisRevision(
        hypothesis_id="same-claim",
        candidate_cwe_ids=["CWE-416"],
        claim=(
            "The before side omits the temporary record. A later consumer may read "
            "reclaimed storage."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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
    )
    pipeline.run(analyze)

    # The model cited a semantic-change identifier, which is not an evidence id.
    # Binding replaces it with the provenance this candidate actually owns.
    assert pipeline.assessments[candidate.candidate_id].conclusion_evidence_ids == [
        "before-code-evidence",
    ]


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
        ToolEvidence(
            tool_name="get_microcode_slice",
            arguments={"role": "before", "function_name_or_address": "0x00001000"},
            payload={
                "status": "success",
                "function_name": "copy_field",
                "function_address": "0x00001000",
            },
        ),
        ToolEvidence(
            tool_name="get_callers",
            arguments={"role": "before", "function_name_or_address": "0x00002000"},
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
    claim: str,
) -> WeaknessHypothesis:
    """A finding-shaped hypothesis under the current schema.

    The invariant, causal operation, primitive, effect, causal chain, change IDs, and
    per-hypothesis evidence refs this used to carry were collapsed into a single
    ``claim`` field, so the old shape no longer validates. ``evidence`` and
    ``identity_established`` are set because ``finding_shape_ready`` requires them:
    taxonomy needs something to compare, and claim length alone was letting a
    speculative hypothesis consume a classification call.
    """
    return WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id=hypothesis_id,
        claim=claim,
        candidate_cwe_ids=["CWE-120"],
        evidence=["before-code-evidence"],
        identity_established=True,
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


class TestPillarAbstraction:
    """A Pillar groups the catalog; it does not name a weakness."""

def _microcode_evidence(role: str, rows: list[dict[str, object]]) -> ToolEvidence:
    return ToolEvidence(
               tool_name="get_microcode_slice",
               arguments={"role": role, "function_name_or_address": "0x0000000000001000"},
               payload={"status": "success", "role": role, "instructions": rows},
           )


class TestProseAddresses:
    """Address semantics cannot be recovered from unstructured finding prose."""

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
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return (
            _rejected(call.candidate.candidate_id),
            CandidateRunMetrics(total_tokens=10),
        )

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

    calls: list[tuple[str, str]] = []

    class RecordingObserver(NullCandidatePipelineObserver):
        def checkpoint_ready(self, candidate, assessment_path):
            calls.append((candidate.candidate_id, assessment_path))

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
        ("candidate-1", "state.json"),
        ("candidate-2", "state.json"),
    ]


def test_checkpoint_ready_uses_the_pipeline_own_checkpoint_filename(tmp_path):
    # A pipeline given its own checkpoint path must report that filename in the
    # notification rather than a hardcoded "analysis-state.json".
    from vdentify.agents.candidate_pipeline import NullCandidatePipelineObserver

    calls: list[str] = []

    class RecordingObserver(NullCandidatePipelineObserver):
        def checkpoint_ready(self, candidate, assessment_path):
            calls.append(assessment_path)

    checkpoint = tmp_path / "analysis-state-expand-1.json"

    def analyze(call):
        return _rejected(call.candidate.candidate_id), CandidateRunMetrics(total_tokens=5)

    pipeline = CandidatePipeline(
        [_candidate()], checkpoint, observer=RecordingObserver(),
    )
    pipeline.run(analyze)

    assert calls == ["analysis-state-expand-1.json"]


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








def test_an_endpoint_failure_fails_the_run_instead_of_the_candidate(tmp_path):
    import httpx
    import openai

    from vdentify.agents.candidate_pipeline import LLMEndpointError

    request = httpx.Request("POST", "https://example.invalid/v1/chat/completions")

    def analyze(call):
        raise openai.InternalServerError(
            "Error code: 502",
            response=httpx.Response(502, request=request),
            body=None,
        )

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    with pytest.raises(LLMEndpointError):
        pipeline.run(analyze)

    # Never answered, so it is left for the next run rather than closed as an
    # agent_error that scoring would count as the model missing the bug.
    assert pipeline.states["candidate-1"].state is not CandidateState.AGENT_ERROR
    assert pipeline.states["candidate-1"].failure_category == ""


def test_an_anthropic_endpoint_failure_also_fails_the_run(tmp_path):
    import anthropic
    import httpx

    from vdentify.agents.candidate_pipeline import LLMEndpointError

    request = httpx.Request("POST", "https://example.invalid/v1/messages")

    def analyze(call):
        raise anthropic.InternalServerError(
            "504 Gateway Time-out",
            response=httpx.Response(504, request=request),
            body=None,
        )

    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    with pytest.raises(LLMEndpointError):
        pipeline.run(analyze)

    assert pipeline.states["candidate-1"].state is not CandidateState.AGENT_ERROR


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
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        claim=(
            "The changed copy length bypasses the destination bound. Adjacent stack "
            "state can be overwritten."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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

    assert CandidatePipeline._validate_assessment_artifacts(
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""


def test_supported_terminal_allows_an_established_specialization(tmp_path):
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        chain_terminal_cwe_id="CWE-787",
        candidate_cwe_ids=["CWE-787", "CWE-122"],
        claim=(
            "The changed length reaches a heap-backed destination write. The write "
            "exceeds the heap allocation extent."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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

    assert CandidatePipeline._validate_assessment_artifacts(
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
        candidate_cwe_ids=["CWE-787", "CWE-120"],
        claim=(
            "The changed copy length bypasses the destination bound. Adjacent stack "
            "state can be overwritten."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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

    assert CandidatePipeline._validate_assessment_artifacts(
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
        candidate_cwe_ids=["CWE-1284", "CWE-131", "CWE-787", "CWE-120"],
        claim=(
            "Repeated modifiers are counted inconsistently for the offset. The "
            "constructed rule line is written beyond its buffer."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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

    assert CandidatePipeline._validate_assessment_artifacts(
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == ""


def test_a_seed_outside_the_chain_is_still_owed_a_rejection(tmp_path):
    """Keeping layers does not excuse the alternatives the chain never claims."""
    candidate = _semantic_candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        hypothesis_id="hypothesis-1",
        candidate_cwe_ids=["CWE-1284", "CWE-787", "CWE-120"],
        claim=(
            "Repeated modifiers are counted inconsistently for the offset. The "
            "constructed rule line is written beyond its buffer."
        ),
        evidence=["before-code-evidence"],
        identity_established=True,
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

    assert CandidatePipeline._validate_assessment_artifacts(
        pipeline.states[candidate.candidate_id],
        assessment,
    ) == (
        "CWE adjudication for hypothesis-1 did not compare alternatives: CWE-120"
    )


def test_evidence_builder_sends_explicit_batch_limits():
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.codeql_builder import (
        _diff_hunk_line_limit,
        build_deterministic_evidence_bundle,
    )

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
    # The line limit is configuration now, not a constant in the builder, so what
    # matters is that the call states it rather than leaving the tool to default.
    assert received["hunk_line_limit"] == _diff_hunk_line_limit()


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


def _callers_evidence(selector: str, callers: tuple[tuple[str, str], ...]) -> ToolEvidence:
    return ToolEvidence(
        tool_name="get_callers",
        arguments={"role": "before", "function_name_or_address": selector},
        payload={
            "status": "success",
            "edges": [
                {"caller": name, "caller_address": address}
                for name, address in callers
            ],
        },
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


def _call_index_evidence(holder: str, calls: tuple[str, ...]) -> ToolEvidence:
    return ToolEvidence(
        tool_name="list_call_arguments",
        arguments={"role": "before", "function_name_or_address": holder},
        payload={
            "status": "success",
            "call_sites": [
                {"call_address": f"0x{index:x}", "call": text}
                for index, text in enumerate(calls)
            ],
        },
    )










def _assembly_diff_evidence(selector: str, lines: tuple[str, ...]) -> ToolEvidence:
    return ToolEvidence(
               tool_name="get_assembly_diff",
               arguments={"before_function": selector},
               payload={"status": "success", "hunks": [{"lines": list(lines)}]},
           )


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

        def candidate_started(self, candidate, state):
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

    def test_composite_call_chain_labels_match_typed_edge_addresses(self):
        from vdentify.schemas.models import CallEdgeEvidence

        candidate = _candidate()
        assessment = _verified_with_flow_claim()
        assessment.findings[0].call_chain = [
            "copy_field (0x1000)",
            "memcpy (0x2000)",
        ]
        assessment.findings[0].edge_evidence = [
            CallEdgeEvidence(
                caller="copy_field",
                callee="memcpy",
                caller_address="0x1000",
                callee_address="0x2000",
                kind="direct",
                evidence="The direct call edge is retained for this transition.",
            ),
        ]

        assert CandidatePipeline._invalid_static_evidence_reference(
            candidate, assessment,
        ) == ("", "")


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


class TestToolTranscript:
    """The transcript of tool calls is the pipeline's only record of the evidence.

    The analyst reaches the BinQL tools itself, so nothing between rounds observes
    what it read. What it obtained has to be captured from the round's own trace, or
    a later round is shown nothing, provenance has nothing to attribute to, and a
    resumed candidate buys its evidence twice.
    """

    @staticmethod
    def _trace(*records) -> SimpleNamespace:
        return SimpleNamespace(records=list(records))

    @staticmethod
    def _record(tool_name: str, payload: dict, **arguments) -> ToolEvidence:
        return ToolEvidence(
            tool_name=tool_name,
            arguments=arguments,
            payload=payload,
        )

    def test_an_identical_repeat_call_lands_on_a_held_record(self):
        """Records are content-addressed, so the same answer is not stored twice."""
        candidate = _candidate()
        state = CandidateWorkState(candidate_id=candidate.candidate_id)
        first = self._record(
            "get_callers",
            {"status": "success", "edges": []},
            role="before",
            function_name_or_address="copy_field",
        )
        second = self._record(
            "get_callers",
            {"status": "success", "edges": []},
            role="before",
            function_name_or_address="copy_field",
        )

        CandidatePipeline._capture_tool_evidence(
            candidate, state, self._trace(first, second),
        )

        assert len(state.targeted_evidence) == 1


# ── Gate reachability ────────────────────────────────────────────────────
#
# Across 50 measured runs not one of these branches fired: the analyst never
# produced output that violated them. That is not the same as a gate that cannot
# fire, and until now nothing in the suite told the two apart. Each test below
# constructs the violation and calls the gate directly, so a branch that stops
# working fails here instead of silently passing everything through.


def _gate_hypothesis(
    hypothesis_id="h1",
    candidate_cwe_ids=("CWE-120",),
    evidence_status="supported",
    missing=(),
    weakness_side="before",
):
    hypothesis = WeaknessHypothesis(
        evidence_status=evidence_status,
        weakness_side=weakness_side,
        claim="A caller-controlled length reaches a fixed-size copy.",
        candidate_cwe_ids=list(candidate_cwe_ids),
        evidence=["before-code-evidence"],
        missing=list(missing),
        identity_established=True,
    )
    hypothesis.hypothesis_id = hypothesis_id
    return hypothesis


def _gate_finding(
    function_name="copy_field", function_address="0x1000",
    cwe_id="CWE-120", hypothesis_id="h1",
):
    finding = VulnerabilityFinding(
        function_name=function_name,
        function_address=function_address,
        vulnerability_type="Buffer Overflow",
        cwe_id=cwe_id,
        root_cause="A caller-controlled length reaches a fixed-size copy.",
        exploitability="A long argument terminates the process.",
        confidence=0.9,
    )
    finding.hypothesis_id = hypothesis_id
    return finding


def _gate_adjudication(hypothesis_id="h1", selected_cwe_id="CWE-120", rejected=()):
    adjudication = CweAdjudication(
        hypothesis_label="",
        decision="selected",
        selected_cwe_id=selected_cwe_id,
        rejected_cwe_ids=list(rejected),
        rationale="The evidence supports this record over the alternatives considered.",
    )
    adjudication.hypothesis_id = hypothesis_id
    return adjudication


def _gate_assessment(findings=(), hypotheses=(), adjudications=(), conclusion_evidence=()):
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        findings=list(findings),
        weakness_hypotheses=list(hypotheses),
        cwe_adjudications=list(adjudications),
        conclusion="supported",
        conclusion_reason="The changed body establishes the copy.",
    )
    assessment.conclusion_evidence_ids = list(conclusion_evidence)
    return assessment


def _gate_state():
    state = CandidateWorkState(candidate_id="candidate-1")
    state.evidence_ids = ["before-code-evidence"]
    return state


class TestScopeGateFires:
    """Output naming a function outside the scheduled pair is refused."""

    def test_a_finding_about_another_function_is_out_of_scope(self):
        assessment = _gate_assessment(
            findings=[_gate_finding(function_name="other_fn", function_address="0x9000")],
        )

        assert "out-of-scope function" in CandidatePipeline._assessment_scope_error(
            _candidate("candidate-1"), assessment,
        )

    def test_a_composite_label_may_not_smuggle_in_an_outside_function(self):
        """A renamed pair legitimately carries a two-sided label, so the gate reads
        the names and addresses a label mentions rather than demanding one tuple.
        A label that mixes in a third function still has to be refused.
        """
        assessment = _gate_assessment(
            findings=[_gate_finding(
                function_name="copy_field / other_fn",
                function_address="0x1000 (before) / 0x9000 (after)",
            )],
        )

        assert "out-of-scope function" in CandidatePipeline._assessment_scope_error(
            _candidate("candidate-1"), assessment,
        )


class TestAssessmentArtifactGateFires:
    """Every structural inconsistency this gate names is reachable."""

    @staticmethod
    def _check(assessment):
        return CandidatePipeline._validate_assessment_artifacts(_gate_state(), assessment)

    def test_a_conclusion_citing_evidence_the_candidate_does_not_own(self):
        assert "conclusion references unknown evidence IDs" in self._check(
            _gate_assessment(conclusion_evidence=["not-owned"]),
        )

    def test_a_procedure_the_repository_does_not_define(self):
        hypothesis = _gate_hypothesis()
        hypothesis.procedure_ids = ["no-such-procedure"]
        assert "not repository-owned" in self._check(
            _gate_assessment(hypotheses=[hypothesis]),
        )

    def test_the_same_hypothesis_recorded_twice(self):
        assert "repeats hypothesis" in self._check(
            _gate_assessment(hypotheses=[_gate_hypothesis(), _gate_hypothesis()]),
        )

    def test_two_adjudications_for_one_hypothesis(self):
        assert "multiple CWE adjudications" in self._check(
            _gate_assessment(
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication(), _gate_adjudication()],
            ),
        )

    def test_a_finding_that_names_no_hypothesis(self):
        assert "does not identify its causal hypothesis" in self._check(
            _gate_assessment(
                findings=[_gate_finding(hypothesis_id="")],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication()],
            ),
        )

    def test_a_finding_naming_a_hypothesis_the_round_never_recorded(self):
        assert "references unknown hypothesis" in self._check(
            _gate_assessment(
                findings=[_gate_finding(hypothesis_id="ghost")],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication()],
            ),
        )

    def test_a_finding_whose_hypothesis_was_never_adjudicated(self):
        assert "has no CWE adjudication" in self._check(
            _gate_assessment(
                findings=[_gate_finding()], hypotheses=[_gate_hypothesis()],
            ),
        )

    def test_a_finding_whose_cwe_contradicts_its_own_adjudication(self):
        assert "disagrees with adjudication" in self._check(
            _gate_assessment(
                findings=[_gate_finding(cwe_id="CWE-787")],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication(selected_cwe_id="CWE-120")],
            ),
        )

    def test_an_adjudication_that_compared_no_rival_it_was_offered(self):
        assert "did not compare alternatives" in self._check(
            _gate_assessment(
                findings=[_gate_finding()],
                hypotheses=[_gate_hypothesis(candidate_cwe_ids=("CWE-120", "CWE-787"))],
                adjudications=[_gate_adjudication()],
            ),
        )

    def test_an_adjudication_citing_evidence_the_candidate_does_not_own(self):
        adjudication = _gate_adjudication()
        adjudication.evidence_ids = ["not-owned"]
        assert "adjudication references unknown evidence IDs" in self._check(
            _gate_assessment(
                findings=[_gate_finding()],
                hypotheses=[_gate_hypothesis()],
                adjudications=[adjudication],
            ),
        )


class TestFindingAdmissibilityGate:
    """What this gate still decides, and what it stopped re-deciding."""

    @staticmethod
    def _dropped(assessment):
        _kept, dropped = CandidatePipeline._gate_findings(assessment)
        return "; ".join(dropped)

    def test_a_pillar_record_is_not_a_weakness(self):
        assert "Pillar abstraction" in self._dropped(
            _gate_assessment(
                findings=[_gate_finding(cwe_id="CWE-664")],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication(selected_cwe_id="CWE-664")],
            ),
        )

    def test_a_record_mitre_discourages_mapping_to_is_refused(self):
        assert "not to be used" in self._dropped(
            _gate_assessment(
                findings=[_gate_finding(cwe_id="CWE-119")],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication(selected_cwe_id="CWE-119")],
            ),
        )

    def test_a_finding_its_own_investigation_left_open_stays_reviewable(self):
        """Taxonomy remains useful even when the final witness is unresolved."""
        kept, dropped = CandidatePipeline._gate_findings(
            _gate_assessment(
                findings=[_gate_finding()],
                hypotheses=[
                    _gate_hypothesis(
                        evidence_status="unresolved",
                        missing=("whether the write leaves the object extent",),
                    ),
                ],
                adjudications=[_gate_adjudication()],
            ),
        )

        assert [finding.cwe_id for finding in kept] == ["CWE-120"]
        assert dropped == ()

    def test_a_finding_its_investigation_established_is_kept(self):
        kept, dropped = CandidatePipeline._gate_findings(
            _gate_assessment(
                findings=[_gate_finding()],
                hypotheses=[_gate_hypothesis()],
                adjudications=[_gate_adjudication()],
            ),
        )

        assert [finding.cwe_id for finding in kept] == ["CWE-120"]
        assert dropped == ()

    def test_a_finding_no_hypothesis_supports_is_dropped_when_the_round_kept_none(self):
        """The one path the earlier gate leaves open.

        :meth:`_validate_assessment_artifacts` guards its finding loop on the round
        having hypotheses at all, so an assessment that classified a finding while
        retaining none reaches this gate untouched.
        """
        assert "no investigation hypothesis supports it" in self._dropped(
            _gate_assessment(findings=[_gate_finding(hypothesis_id="ghost")]),
        )

    @pytest.mark.parametrize(
        ("label", "assessment_factory"),
        [
            (
                "hypothesis carries no adjudication",
                lambda: _gate_assessment(
                    findings=[_gate_finding()], hypotheses=[_gate_hypothesis()],
                ),
            ),
            (
                "finding contradicts its adjudication",
                lambda: _gate_assessment(
                    findings=[_gate_finding(cwe_id="CWE-787")],
                    hypotheses=[_gate_hypothesis()],
                    adjudications=[_gate_adjudication(selected_cwe_id="CWE-120")],
                ),
            ),
        ],
    )
    def test_the_earlier_gate_settles_adjudication_agreement_first(
        self, label, assessment_factory,
    ):
        """Why this gate no longer carries its own copy of these two checks.

        Both ran here as well, and neither could ever decide anything: the artifact
        gate runs first on the same assessment and fails the candidate outright. If
        that ordering is ever changed, this test fails and the copies have to come
        back.
        """
        assessment = assessment_factory()

        assert CandidatePipeline._validate_assessment_artifacts(
            _gate_state(), assessment,
        ), label

    def test_a_hypothesis_cannot_reach_this_gate_without_a_claim(self):
        """The third removed branch: the schema already forbids the state."""
        with pytest.raises(ValidationError):
            WeaknessHypothesis(evidence_status="supported", claim="")


def test_investigation_cache_is_scoped_to_the_reviewer_direction(tmp_path):
    """An investigation produced under a direction is not a hit for a plain run."""
    candidate = _candidate()
    cache = CandidateInvestigationCache(tmp_path / "investigations.json")
    directed = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        conclusion="rejected",
        conclusion_reason=(
            "The fixture establishes equivalent behavior on both binary sides."
        ),
    )
    cache.put(candidate, directed, "Establish the free site.")

    assert cache.get(candidate, "Establish the free site.") == directed
    assert cache.get(candidate) is None
    assert cache.get(candidate, "A different question entirely.") is None


def test_reopening_a_candidate_puts_it_back_in_the_queue(tmp_path):
    """A reviewer asking for more evidence is asking for the candidate to run again."""
    candidate = _candidate()
    pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
    state = pipeline.states[candidate.candidate_id]
    state.state = CandidateState.INSUFFICIENT
    state.failure_category = "pipeline_limitation"
    state.failure_reason = "Changed-region proof obligations remain unresolved"
    pipeline.assessments[candidate.candidate_id] = CandidateAssessment(
        candidate_id=candidate.candidate_id,
        findings=[],
        conclusion="unresolved",
        conclusion_reason="The execution witness is not established.",
    )

    assert pipeline.reopen(candidate.candidate_id) is True
    assert state.state is CandidateState.CONTEXT_READY
    assert state.failure_category == ""
    assert state.failure_reason == ""
    # The old conclusion goes with the old state: a run must not report a
    # conclusion the rerun has replaced.
    assert candidate.candidate_id not in pipeline.assessments


def test_reopening_an_unknown_candidate_reports_that_it_did_nothing(tmp_path):
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    assert pipeline.reopen("not-a-candidate-in-this-run") is False


class TestDroppedFindingDisposition:
    """Which kind of failure a dropped finding is, and what survives it."""

    @staticmethod
    def _run(tmp_path, hypothesis):
        candidate = _candidate("candidate-1")
        pipeline = CandidatePipeline([candidate], tmp_path / "state.json")
        state = pipeline.states[candidate.candidate_id]
        state.evidence_ids = ["before-code-evidence"]
        pipeline._finalize_single_assessment(
            candidate,
            state,
            _gate_assessment(
                findings=[_gate_finding()],
                hypotheses=[hypothesis],
                adjudications=[_gate_adjudication()],
            ),
        )
        return pipeline, candidate

    def test_an_unresolved_hypothesis_leaves_the_claim_reviewable(self, tmp_path):
        """The classifier named a record it was asked for; the claim was not proven.

        Reporting that as an agent error discarded the assessment, and with it the
        open claim a reader or a reviewer would act on.
        """
        pipeline, candidate = self._run(
            tmp_path,
            _gate_hypothesis(evidence_status="unresolved", missing=("the object extent",)),
        )
        state = pipeline.states[candidate.candidate_id]

        assert state.state == CandidateState.SUPPORTED
        assert state.failure_category == ""
        assert (
            pipeline.assessments[candidate.candidate_id].findings[0].analysis_status
            == "unresolved"
        )
        assert pipeline.assessments[candidate.candidate_id].weakness_hypotheses

    def test_a_finding_no_hypothesis_supports_stays_an_agent_error(self, tmp_path):
        pipeline, candidate = self._run(tmp_path, _gate_hypothesis(hypothesis_id="other"))
        state = pipeline.states[candidate.candidate_id]

        assert state.state == CandidateState.AGENT_ERROR
        assert state.failure_category == "agent_error"
        assert candidate.candidate_id not in pipeline.assessments


class TestWeaknessSideGate:
    """Which side a hypothesis places the weakness on decides whether it answers."""

    @staticmethod
    def _dropped(side):
        assessment = _gate_assessment(
            findings=[_gate_finding()],
            hypotheses=[_gate_hypothesis(weakness_side=side)],
            adjudications=[_gate_adjudication()],
        )
        kept, dropped = CandidatePipeline._gate_findings(assessment)
        return kept, "; ".join(dropped)

    def test_a_weakness_the_other_side_introduces_answers_a_different_question(self):
        """The run asks what the change removed, not what it added.

        Every control case in the benchmark drew findings, and the claims behind
        them located the weakness on the side the change produced: an after-side
        access, or a property both sides shared. Neither is a weakness the change
        took away.
        """
        kept, dropped = self._dropped("after")

        assert kept == []
        assert "places the weakness on the after side" in dropped

    def test_a_weakness_both_sides_share_is_not_one_the_change_removed(self):
        kept, dropped = self._dropped("both")

        assert kept == []
        assert "places the weakness on the both side" in dropped

    def test_a_weakness_on_the_replaced_side_is_kept(self):
        kept, dropped = self._dropped("before")

        assert [f.cwe_id for f in kept] == ["CWE-120"]
        assert dropped == ""
