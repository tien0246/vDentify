from pathlib import Path

import pytest

from vdentify.agents.candidate_pipeline import CandidatePipeline
from vdentify.schemas.models import (
    CandidateAssessment,
    FunctionEvidencePair,
    FunctionSideEvidence,
)


def test_pipeline_rejects_more_than_two_reasoning_rounds(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="between 1 and 2"):
        CandidatePipeline([], tmp_path / "checkpoint.json", max_evidence_rounds=3)


def test_incomplete_compact_diff_requests_full_pseudocode_for_both_sides() -> None:
    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="sub_1000",
            function_address="0x1000",
        ),
        after=FunctionSideEvidence(
            role="after",
            function_name="sub_1010",
            function_address="0x1010",
        ),
        has_more_pseudocode_diff_hunks=True,
    )
    assessment = CandidateAssessment(
        candidate_id="candidate-1",
        analyses=[],
        findings=[],
        conclusion="unresolved",
        conclusion_reason="The compact diff is incomplete.",
    )

    requests = CandidatePipeline._derive_work_orders(candidate, assessment)

    assert {
        (request.kind, request.role, request.function_name_or_address)
        for request in requests
    } >= {
        ("pseudocode", "before", "0x1000"),
        ("pseudocode", "after", "0x1010"),
    }
