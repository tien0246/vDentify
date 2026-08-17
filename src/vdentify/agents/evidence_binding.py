"""Deterministic binding of internal evidence provenance.

Opaque evidence identifiers belong to the pipeline ledger, not to the model
contract. This module attaches them after structured model output has been
parsed, using the evidence records actually owned by the current candidate.
"""

from __future__ import annotations

from typing import Any, cast

from vdentify.schemas.models import (
    CandidateAssessment,
    CandidateInvestigation,
    FunctionEvidencePair,
    HypothesisEvidenceRef,
)
from vdentify.tools.codeql_builder import _canonical_address


def available_evidence_ids(candidate: FunctionEvidencePair) -> list[str]:
    """Return the candidate's currently materialized evidence identifiers."""
    identifiers = {
        side.code_reference.evidence_id
        for side in (candidate.before, candidate.after)
        if side is not None and side.code_reference is not None
    }
    identifiers.update(
        evidence.evidence_id
        for evidence in candidate.targeted_evidence
        if evidence.evidence_id
    )
    return sorted(identifiers)


def body_evidence_ids(candidate: FunctionEvidencePair) -> list[str]:
    """Return the changed function bodies both sides of the comparison provide.

    Every hypothesis about a candidate is derived from these bodies, so they are
    attributed to each one automatically. Tool evidence is not: it counts only
    for the hypothesis that cites it.
    """
    return sorted({
        side.code_reference.evidence_id
        for side in (candidate.before, candidate.after)
        if side is not None and side.code_reference is not None
    })


def supporting_evidence_ids(candidate: FunctionEvidencePair) -> list[str]:
    """Return evidence records that contain successfully materialized analysis data."""
    identifiers = {
        side.code_reference.evidence_id
        for side in (candidate.before, candidate.after)
        if side is not None and side.code_reference is not None
    }
    identifiers.update(
        evidence.evidence_id
        for evidence in candidate.targeted_evidence
        if evidence.evidence_id and evidence.payload.get("status") == "success"
    )
    return sorted(identifiers)


def bind_assessment_evidence(
    candidate: FunctionEvidencePair,
    assessment: CandidateAssessment,
    evidence_ids: set[str] | frozenset[str] | None = None,
) -> CandidateAssessment:
    """Attach provenance to an assessment without trusting model-supplied IDs."""
    supporting_ids = set(supporting_evidence_ids(candidate))
    owned_ids = sorted(
        supporting_ids
        if evidence_ids is None
        else supporting_ids.intersection(evidence_ids),
    )
    _bind_investigation_fields(candidate, assessment, owned_ids)

    hypotheses = {
        hypothesis.hypothesis_id: hypothesis
        for hypothesis in assessment.weakness_hypotheses
        if hypothesis.hypothesis_id
    }
    chains_by_hypothesis: dict[str, list] = {}
    for adjudication in assessment.cwe_adjudications:
        hypothesis = hypotheses.get(adjudication.hypothesis_id)
        adjudication.evidence_ids = (
            list(hypothesis.evidence_ids) if hypothesis is not None else []
        )
        if adjudication.hypothesis_id:
            chains_by_hypothesis[adjudication.hypothesis_id] = adjudication.cwe_chain

    for finding in assessment.findings:
        chain = chains_by_hypothesis.get(finding.hypothesis_id)
        if chain is not None:
            finding.cwe_chain = [link.model_copy(deep=True) for link in chain]

    for finding in assessment.findings:
        for step in finding.ordered_evidence:
            step.evidence_id = _resolve_step_evidence_id(
                candidate,
                step.role,
                step.function_name,
                step.function_address,
                set(owned_ids),
            )
    return assessment


def bind_investigation_evidence(
    candidate: FunctionEvidencePair,
    investigation: CandidateInvestigation,
    evidence_ids: set[str] | frozenset[str] | None = None,
) -> CandidateInvestigation:
    """Attach candidate-owned provenance immediately after investigation parsing."""
    supporting_ids = set(supporting_evidence_ids(candidate))
    owned_ids = sorted(
        supporting_ids
        if evidence_ids is None
        else supporting_ids.intersection(evidence_ids),
    )
    _bind_investigation_fields(candidate, investigation, owned_ids)
    return investigation


def _bind_investigation_fields(
    candidate: FunctionEvidencePair,
    investigation: CandidateInvestigation | CandidateAssessment,
    owned_ids: list[str],
) -> None:
    """Attribute each hypothesis the evidence it actually rests on.

    Assigning every owned identifier to every hypothesis made provenance
    meaningless: one successful tool call appeared to support every competing
    claim, and the ``CweAdjudication.evidence_ids`` that reach the final report
    named records the adjudication never consulted. A hypothesis now gets the
    changed function bodies — which by construction underpin any claim about
    this candidate — plus whatever it cites through ``evidence_refs``.

    A citation is resolved against ``owned_ids`` only, so naming a record that
    was never collected adds nothing instead of manufacturing support.
    """
    owned = set(owned_ids)
    body_ids = [
        evidence_id
        for evidence_id in body_evidence_ids(candidate)
        if evidence_id in owned
    ]
    for hypothesis in investigation.weakness_hypotheses:
        cited = {
            evidence_id
            for reference in hypothesis.evidence_refs
            for evidence_id in _matching_evidence_ids(
                candidate,
                reference.role,
                reference.function_name,
                reference.function_address,
                owned,
                reference.kind,
            )
        }
        hypothesis.evidence_ids = sorted(cited.union(body_ids))
        _backfill_evidence_refs(candidate, hypothesis)

    for refutation in investigation.procedure_refutations:
        refutation.evidence_ids = sorted({
            evidence_id
            for reference in refutation.evidence_refs
            for evidence_id in _matching_evidence_ids(
                candidate,
                reference.role,
                reference.function_name,
                reference.function_address,
                owned,
                reference.kind,
            )
        })

    if investigation.conclusion == "rejected":
        investigation.conclusion_evidence_ids = list(owned_ids)
    elif investigation.conclusion == "supported":
        investigation.conclusion_evidence_ids = sorted({
            evidence_id
            for hypothesis in investigation.weakness_hypotheses
            for evidence_id in hypothesis.evidence_ids
        })
    else:
        investigation.conclusion_evidence_ids = list(owned_ids)


def _matching_evidence_ids(
    candidate: FunctionEvidencePair,
    role: str,
    function_name: str,
    function_address: str,
    owned_ids: set[str],
    kind: str = "",
) -> list[str]:
    """Resolve a natural key to the owned evidence records it names.

    ``kind`` narrows the key to one sort of record. Without it the key is only
    (role, function), and a function usually owns several kinds at once, so one
    citation bound the body, the declared types, and the caller listing
    together — letting evidence that has nothing to do with the claim stand
    behind it.
    """
    requested_name = function_name.strip()
    requested_address = _normalize_address(function_address)
    if not requested_name and not requested_address:
        return []
    records = _evidence_records(candidate)
    requested_kind = kind.strip()
    return sorted({
        evidence_id
        for evidence_id, record_role, record_name, record_address, record_kind in records
        if evidence_id in owned_ids
        and record_role == role
        and (not requested_kind or record_kind == requested_kind)
        and (
            (
                requested_name
                and record_name
                and requested_name == record_name
            )
            or (
                requested_address
                and record_address
                and requested_address == record_address
            )
        )
    })


def _resolve_step_evidence_id(
    candidate: FunctionEvidencePair,
    role: str,
    function_name: str,
    function_address: str,
    owned_ids: set[str],
) -> str:
    """Resolve an ordered step to matching body/tool evidence deterministically."""
    matches = _matching_evidence_ids(
        candidate,
        role,
        function_name,
        function_address,
        owned_ids,
    )
    return matches[0] if matches else ""


def _backfill_evidence_refs(
    candidate: FunctionEvidencePair,
    hypothesis: Any,
) -> None:
    """State the evidence the pipeline attributed, not only what the model cited.

    ``evidence_ids`` are opaque and are stripped before any later stage sees the
    investigation, so ``evidence_refs`` is the only channel that carries provenance
    forward. That channel was model-generated, and when the analyst left it empty the
    taxonomy stage saw a supported hypothesis citing nothing at all and declined to
    classify it — even though the changed function bodies underpin every hypothesis
    about the candidate by construction and were already attributed in code.

    Refs are natural keys, so backfilling them exposes no identifier: each added ref
    names a side and a function the candidate owns. Citations the analyst made are kept
    as emitted and are never duplicated.
    """
    def key(role: str, name: str, address: str) -> tuple[str, str]:
        # One side plus one function is one citation. Names are compared when present
        # because the analyst writes an address in whatever width it read, while the
        # records carry the canonical form.
        return (role, name.strip() or _normalize_address(address))

    cited = {
        key(
            reference.role,
            reference.function_name,
            reference.function_address,
        )
        for reference in hypothesis.evidence_refs
    }
    attributed = set(hypothesis.evidence_ids)
    for evidence_id, role, name, address, _kind in _evidence_records(candidate):
        if evidence_id not in attributed:
            continue
        if key(role, name, address) in cited:
            continue
        cited.add(key(role, name, address))
        hypothesis.evidence_refs.append(
            HypothesisEvidenceRef(
                role=cast("Any", role),
                function_name=name,
                function_address=address,
            ),
        )


def _evidence_records(
    candidate: FunctionEvidencePair,
) -> list[tuple[str, str, str, str, str]]:
    """Every owned record as (id, role, name, address, kind).

    The kind travels with the record because a function has many of them. A
    citation that named only the function matched the body, the declared types,
    and the caller listing alike, so unrelated evidence could stand behind a
    claim about any one of them.
    """
    records: list[tuple[str, str, str, str, str]] = []
    for side in (candidate.before, candidate.after):
        if side is None or side.code_reference is None:
            continue
        reference = side.code_reference
        records.append((
            reference.evidence_id,
            reference.role,
            reference.function_name,
            _normalize_address(reference.function_address),
            reference.kind,
        ))
    for evidence in candidate.targeted_evidence:
        if not evidence.evidence_id or evidence.payload.get("status") != "success":
            continue
        request = evidence.request
        payload = evidence.payload
        records.append((
            evidence.evidence_id,
            request.role,
            str(payload.get("function_name", "")),
            _normalize_address(str(payload.get("function_address", ""))),
            request.kind,
        ))
    return records


def _normalize_address(value: str) -> str:
    return _canonical_address(value)


INTERNAL_IDENTIFIER_KEYS = frozenset({
    "evidence_id",
    "evidence_ids",
    "conclusion_evidence_ids",
    "hypothesis_id",
    "change_ids",
    "candidate_id",
})
"""Pipeline-owned identifier keys that never appear in a prompt.

``SkipJsonSchema`` keeps a field out of the schema an agent must satisfy, but
``model_dump`` still emits it, so an agent asked for none of these would still read
all of them. Every one is an opaque digest with no natural-key equivalent an agent
could restate, and reading one is the first step to quoting it back. What an agent
must name instead is a ``(role, function)`` citation or a short label — see
:mod:`vdentify.schemas.labels`.
"""


def strip_internal_identifiers(value: Any) -> Any:
    """Remove opaque pipeline identifiers before serializing context for an LLM."""
    if type(value) is dict:
        return {
            key: strip_internal_identifiers(item)
            for key, item in value.items()
            if key not in INTERNAL_IDENTIFIER_KEYS
        }
    if type(value) is list:
        return [strip_internal_identifiers(item) for item in value]
    return value


def model_context_without_identifiers(model: Any) -> dict[str, Any]:
    """Serialize a Pydantic artifact without exposing its internal identifiers."""
    return cast(
        "dict[str, Any]",
        strip_internal_identifiers(model.model_dump(mode="json")),
    )
