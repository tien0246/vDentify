"""Small regressions for the candidate flow's evidence and cache boundaries."""

from pathlib import Path

from tests.test_candidate_pipeline import _candidate, _verified_with_flow_claim
from vdentify.agents import crew
from vdentify.agents.candidate_pipeline import (
    CandidatePipeline,
    candidate_analysis_contract_digest,
)
from vdentify.config import llm_config
from vdentify.schemas.models import CandidateRunMetrics, CweAdjudication


def test_call_chain_without_matching_edges_is_rejected(tmp_path: Path) -> None:
    assessment = _verified_with_flow_claim()
    assessment.findings[0].edge_evidence = []
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    pipeline.run(lambda _call: (assessment, CandidateRunMetrics()))

    state = pipeline.states["candidate-1"]
    assert state.state.value == "agent_error"
    assert "edge_evidence" in state.failure_reason


def test_taxonomy_gap_is_a_pipeline_limitation_not_an_agent_error(tmp_path: Path) -> None:
    assessment = _verified_with_flow_claim()
    hypothesis = assessment.weakness_hypotheses[0]
    assessment.findings = []
    assessment.cwe_adjudications = [
        CweAdjudication(
            hypothesis_label="H1",
            hypothesis_id=hypothesis.hypothesis_id,
            decision="taxonomy_gap",
            rationale="No reportable record in the supplied taxonomy matches the mechanism.",
        ),
    ]
    pipeline = CandidatePipeline([_candidate()], tmp_path / "state.json")

    pipeline.run(lambda _call: (assessment, CandidateRunMetrics()))

    state = pipeline.states["candidate-1"]
    assert state.state.value == "insufficient"
    assert state.failure_category == "pipeline_limitation"
    assert pipeline.assessments["candidate-1"].cwe_adjudications


def test_checkpoint_contract_includes_classifier_prompt(monkeypatch) -> None:
    before = candidate_analysis_contract_digest()
    monkeypatch.setattr(
        crew,
        "CLASSIFICATION_TASK_TEMPLATE",
        crew.CLASSIFICATION_TASK_TEMPLATE + "\nChanged classification rule.",
    )
    assert candidate_analysis_contract_digest() != before


def test_checkpoint_contract_includes_selected_model(monkeypatch) -> None:
    config = llm_config.AppConfig(
        llm=llm_config.LLMConfig(
            model="model-a",
            api_key="test-key",
            base_url="https://example.invalid/v1",
        ),
    )
    monkeypatch.setattr(llm_config, "_config", config)
    before = candidate_analysis_contract_digest()
    llm_config.override_model("model-b")
    assert candidate_analysis_contract_digest() != before
