"""Citations resolve to owned evidence by natural key, never by opaque id."""

from __future__ import annotations

from vdentify.agents.evidence_binding import _matching_evidence_ids
from vdentify.schemas.models import (
    EvidenceReference,
    EvidenceRequest,
    FunctionEvidencePair,
    FunctionSideEvidence,
    TargetedEvidence,
)


def _candidate() -> FunctionEvidencePair:
    """One function owning a body record plus two tool records."""
    return FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="parse",
            function_address="0x1000",
            code_reference=EvidenceReference(
                evidence_id="body-1",
                role="before",
                function_name="parse",
                function_address="0x1000",
                kind="decompiled_code",
            ),
        ),
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="type_context",
                    role="before",
                    function_name_or_address="0x1000",
                    reason="The declared width decides whether the bound holds.",
                ),
                payload={
                    "status": "success",
                    "function_name": "parse",
                    "function_address": "0x1000",
                },
            ),
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="call_chain",
                    role="before",
                    function_name_or_address="0x1000",
                    related_functions=["parse", "memcpy"],
                    reason="The proposed direct transition must be verified.",
                ),
                payload={
                    "status": "success",
                    "function_name": "parse",
                    "function_address": "0x1000",
                },
            ),
        ],
    )


def _owned(candidate: FunctionEvidencePair) -> set[str]:
    ids = {candidate.before.code_reference.evidence_id}
    ids.update(
        evidence.evidence_id
        for evidence in candidate.targeted_evidence
        if evidence.evidence_id
    )
    return ids


def test_a_citation_without_a_kind_still_names_every_record():
    """Unchanged for a claim that genuinely rests on the whole function."""
    candidate = _candidate()

    matches = _matching_evidence_ids(
        candidate, "before", "parse", "0x1000", _owned(candidate),
    )

    assert len(matches) == 3


def test_a_citation_naming_a_kind_binds_only_that_kind():
    """A function usually owns several records at once.

    A citation naming only the function matched the body, the declared types,
    and the call chain alike, so evidence unrelated to the claim could stand
    behind it.
    """
    candidate = _candidate()
    owned = _owned(candidate)

    for kind in ("type_context", "call_chain", "decompiled_code"):
        matches = _matching_evidence_ids(
            candidate, "before", "parse", "0x1000", owned, kind,
        )
        assert len(matches) == 1, kind


def test_a_kind_the_function_does_not_own_matches_nothing():
    candidate = _candidate()

    assert (
        _matching_evidence_ids(
            candidate, "before", "parse", "0x1000", _owned(candidate), "value_flow",
        )
        == []
    )
