"""Tests for the model-facing label layer.

No agent is asked to author or copy a pipeline identifier. These pin the two halves
of that rule: the enumeration an agent is shown, and the resolution back to the
identifiers the ledger keys on.
"""

from __future__ import annotations

import pytest

from vdentify.schemas.labels import (
    awaits_classification,
    finding_shape_ready,
    format_label_set,
    hypothesis_labels,
    label_of,
    resolve_labels,
    unknown_labels,
)
from vdentify.schemas.models import (
    CandidateClassification,
    CandidateInvestigation,
    CweAdjudication,
    HypothesisRevision,
    WeaknessHypothesis,
)

_DEFAULT_CLAIM = "Writes past the destination object boundary via a caller-supplied length."


def _revision(
    hypothesis_id: str,
    action: str = "support",
    claim: str = _DEFAULT_CLAIM,
) -> HypothesisRevision:
    return HypothesisRevision(
        hypothesis_id=hypothesis_id,
        action=action,
        claim=claim,
        candidate_cwe_ids=["CWE-787"],
        evidence=["E1"],
        identity_established=True,
    )


def _hypothesis(**overrides) -> WeaknessHypothesis:
    fields = {
        "evidence_status": "supported",
        "claim": _DEFAULT_CLAIM,
        "candidate_cwe_ids": ["CWE-787"],
    }
    fields.update(overrides)
    return WeaknessHypothesis(**fields)


class TestEnumeration:
    def test_revisions_of_one_claim_share_a_label(self):
        """The label names the claim; the revisions are that claim's history.

        The ledger is append-only, so one hypothesis owns a ``propose`` then a
        ``support`` entry. Labelling by position would present them as two claims and
        invite the analyst to continue the wrong one.
        """
        labels = hypothesis_labels([
            _revision("digest-a", "propose"),
            _revision("digest-a", "support"),
            _revision("digest-b", "propose"),
        ])

        assert labels == {"H1": "digest-a", "H2": "digest-b"}

    def test_labels_are_assigned_in_first_appearance_order(self):
        labels = hypothesis_labels([_revision("digest-b"), _revision("digest-a")])

        assert list(labels) == ["H1", "H2"]
        assert labels["H1"] == "digest-b"

    def test_empty_input_yields_an_empty_enumeration(self):
        assert hypothesis_labels([]) == {}
        assert format_label_set({}) == "(none)"


class TestResolution:
    def test_known_labels_resolve_and_deduplicate(self):
        labels = {"H1": "digest-a", "H2": "digest-b"}

        assert resolve_labels(labels, ["H2", "H1", "H2"]) == ["digest-b", "digest-a"]

    def test_unknown_labels_resolve_to_nothing_rather_than_to_a_guess(self):
        labels = {"H1": "digest-a"}

        assert resolve_labels(labels, ["H9"]) == []
        assert unknown_labels(labels, ["H9", "H1", "H9"]) == ["H9"]

    def test_label_of_reports_an_identifier_with_no_label(self):
        assert label_of({"H1": "digest-a"}, "digest-a") == "H1"
        assert label_of({"H1": "digest-a"}, "digest-z") == ""


class TestModelContract:
    """Every stage an LLM produces must expose no pipeline identifier at all.

    This is the regression guard for the whole design: a digest reintroduced into any
    of these schemas is an identifier an agent will be asked to transcribe, and one
    wrong character is either a fabricated identity or a silently dropped finding.
    """

    @pytest.mark.parametrize(
        "model",
        [
            CandidateInvestigation,
            CandidateClassification,
            WeaknessHypothesis,
                    CweAdjudication,
        ],
    )
    def test_no_pipeline_identifier_reaches_the_agent_schema(self, model):
        properties = set(model.model_json_schema()["properties"])

        assert not properties & {
            "candidate_id",
            "change_id",
            "change_ids",
            "evidence_id",
            "evidence_ids",
            "hypothesis_id",
            "conclusion_evidence_ids",
        }

    def test_a_hypothesis_identity_is_always_derived_from_its_own_claim(self):
        """Without this the content digest was bypassable by supplying the field.

        ``assign_hypothesis_id`` only computes when ``hypothesis_id`` is empty, and
        the field used to be in the agent's schema. An agent that wrote ``"H-1"``
        kept it, so one claim could hold two identities across rounds while the
        ledger treated them as unrelated.
        """
        first = _hypothesis()
        second = _hypothesis()
        different = _hypothesis(
            claim="Leaks adjacent object state through an unchecked over-read.",
        )

        assert first.hypothesis_id == second.hypothesis_id
        assert len(first.hypothesis_id) == 24
        assert different.hypothesis_id != first.hypothesis_id

    def test_a_supplied_hypothesis_id_is_ignored_by_the_agent_schema(self):
        assert "hypothesis_id" not in WeaknessHypothesis.model_json_schema()[
            "properties"
        ]

def test_finding_shape_ready_requires_a_substantive_claim():
    """The finding gate needs a claim of real length; a stub cannot be classified."""
    assert finding_shape_ready(_revision("complete-id"))
    assert not finding_shape_ready(
        _revision("stub-id").model_copy(update={"claim": "short"}),
    )


def test_finding_shape_ready_requires_something_for_taxonomy_to_compare():
    """A long claim alone is not a classifiable shape.

    Claim length was the whole gate, so a speculative hypothesis with no cited
    evidence and no established identity still consumed a classification call
    whose only available answer was ``insufficient_evidence``.
    """
    complete = _revision("complete-id")

    assert not finding_shape_ready(complete.model_copy(update={"candidate_cwe_ids": []}))
    assert not finding_shape_ready(complete.model_copy(update={"evidence": []}))
    assert not finding_shape_ready(
        complete.model_copy(update={"identity_established": False}),
    )


def test_finding_shape_ready_does_not_require_a_supported_status():
    """An established mechanism with open runtime questions still has a CWE identity.

    Requiring ``supported`` here would report the weakness with no family at all,
    which is exactly what the unresolved-entry path exists to avoid.
    """
    unresolved = _revision("unresolved-id").model_copy(
        update={"evidence_status": "unresolved", "missing": ["caller-supplied extent"]},
    )

    assert finding_shape_ready(unresolved)


def test_filtering_renumbers_labels_so_both_sides_must_use_one_list():
    """Labels are positional, so the offered set and the resolved set must match.

    Enumerating the prompt over finding-shaped claims while resolving over every
    claim would silently attach a finding to a different hypothesis than the one
    named.
    """
    incomplete = _revision("incomplete-id").model_copy(update={"claim": "short"})
    complete = _revision("complete-id")
    every = [incomplete, complete]

    assert hypothesis_labels(every)["H1"] == "incomplete-id"
    offered = [revision for revision in every if finding_shape_ready(revision)]
    assert hypothesis_labels(offered)["H1"] == "complete-id"


def test_a_refuted_hypothesis_is_shape_ready_but_not_classifiable():
    """Refutation is settled, so taxonomy has nothing left to answer about it.

    Shape and standing are different questions. A refuted rival keeps every part a
    finding is built from -- that is why it was worth investigating -- so the shape
    gate passes it, and only the status says the round already answered it. Offering
    it to the classifier asks which CWE a disproved claim is, whose truthful answers
    are to invent one or to decline; declining on evidence it holds is what the
    classification task forbids, so one refuted rival costs the whole candidate.
    """
    refuted = _revision("refuted-id").model_copy(
        update={"evidence_status": "refuted"},
    )

    assert finding_shape_ready(refuted)
    assert not awaits_classification(refuted)


def test_awaits_classification_keeps_supported_and_unresolved_hypotheses():
    """Only refutation withdraws a hypothesis; an open edge does not."""
    supported = _revision("supported-id").model_copy(
        update={"evidence_status": "supported"},
    )
    unresolved = _revision("unresolved-id").model_copy(
        update={"evidence_status": "unresolved", "missing": ["caller extent"]},
    )

    assert awaits_classification(supported)
    assert awaits_classification(unresolved)


def test_a_refuted_rival_does_not_renumber_its_surviving_sibling():
    """Both label sets must be built from the same predicate.

    This is the measured xz shape: two rival readings of one change, one of which the
    round refuted. Enumerating the prompt over survivors while resolving findings over
    every hypothesis would attach the classifier's answer about H1 to the claim that
    was ruled out.
    """
    survivor = _revision("survivor-id")
    refuted = _revision("refuted-id").model_copy(
        update={"evidence_status": "refuted", "claim": _DEFAULT_CLAIM + " Rival reading."},
    )
    every = [survivor, refuted]

    offered = [revision for revision in every if awaits_classification(revision)]

    assert hypothesis_labels(offered) == {"H1": "survivor-id"}
