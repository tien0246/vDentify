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


def test_an_indirect_call_target_matches_its_own_edge_endpoint() -> None:
    """An indirect target has a synthetic label and no address to match against.

    One benchmark finding named ``sub_29120 -> sub_C990 -> indirect_fn_at_chunk+0x28``
    and supplied an edge for each adjacent pair, spelled exactly that way. The offset
    inside the label was read as an address, the callee had none, and a consistent
    finding was reported as an agent error.
    """
    from vdentify.agents.candidate_pipeline import _edge_endpoint_matches

    assert _edge_endpoint_matches(
        "indirect_fn_at_chunk+0x28", "indirect_fn_at_chunk+0x28", "",
    )
    assert _edge_endpoint_matches("sub_C990 (0xc990)", "sub_C990", "0xc990")
    assert not _edge_endpoint_matches("flock", "sub_A02A0", "")
