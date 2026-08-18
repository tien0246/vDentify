"""Tests for the model-facing label layer.

No agent is asked to author or copy a pipeline identifier. These pin the two halves
of that rule: the enumeration an agent is shown, and the resolution back to the
identifiers the ledger keys on.
"""

from __future__ import annotations

import pytest

from vdentify.schemas.labels import (
    change_labels,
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
    EvidenceRequest,
    HypothesisRefutation,
    HypothesisRevision,
    SemanticChangeInstance,
    SemanticChangeUnit,
    WeaknessHypothesis,
)


def _revision(
    hypothesis_id: str,
    action: str = "support",
    primitive: str = "Write beyond the destination object boundary.",
    steps: int = 2,
) -> HypothesisRevision:
    return HypothesisRevision(
        hypothesis_id=hypothesis_id,
        action=action,
        invariant="The destination must stay inside its allocated object.",
        causal_operation="copies a caller-supplied length",
        demonstrated_effect="writes past the destination object",
        exploitation_primitive=primitive,
        causal_chain=[f"step {index + 1}" for index in range(steps)],
        candidate_cwe_ids=["CWE-787"],
        evidence_ids=["before-code-evidence"],
    )


def _change_unit(change_id: str) -> SemanticChangeUnit:
    return SemanticChangeUnit(
        change_id=change_id,
        fingerprint=f"fingerprint-{change_id}",
        instances=[SemanticChangeInstance(candidate_id="candidate-1")],
        occurrence_count=1,
        provenance="normalized_ctree",
    )


def _hypothesis(**overrides) -> WeaknessHypothesis:
    fields = {
        "evidence_status": "supported",
        "invariant": "The destination must stay inside its allocated object.",
        "causal_operation": "copies a caller-supplied length",
        "demonstrated_effect": "writes past the destination object",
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

    def test_change_units_are_enumerated_without_repeats(self):
        labels = change_labels([
            _change_unit("change-a"),
            _change_unit("change-b"),
            _change_unit("change-a"),
        ])

        assert labels == {"C1": "change-a", "C2": "change-b"}

    def test_empty_input_yields_an_empty_enumeration(self):
        assert hypothesis_labels([]) == {}
        assert change_labels([]) == {}
        assert format_label_set({}) == "(none)"


class TestResolution:
    def test_known_labels_resolve_and_deduplicate(self):
        labels = {"C1": "change-a", "C2": "change-b"}

        assert resolve_labels(labels, ["C2", "C1", "C2"]) == ["change-b", "change-a"]

    def test_unknown_labels_resolve_to_nothing_rather_than_to_a_guess(self):
        labels = {"C1": "change-a"}

        assert resolve_labels(labels, ["C9"]) == []
        assert unknown_labels(labels, ["C9", "C1", "C9"]) == ["C9"]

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
            HypothesisRefutation,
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
        different = _hypothesis(demonstrated_effect="leaks adjacent object state")

        assert first.hypothesis_id == second.hypothesis_id
        assert len(first.hypothesis_id) == 24
        assert different.hypothesis_id != first.hypothesis_id

    def test_a_supplied_hypothesis_id_is_ignored_by_the_agent_schema(self):
        assert "hypothesis_id" not in WeaknessHypothesis.model_json_schema()[
            "properties"
        ]

    def test_change_labels_must_use_the_enumerated_form(self):
        with pytest.raises(ValueError, match="Invalid semantic change label"):
            _hypothesis(change_labels=["change-a"])

    def test_change_labels_are_deduplicated(self):
        assert _hypothesis(change_labels=["C1", "C1", "C2"]).change_labels == [
            "C1",
            "C2",
        ]

    def test_refines_must_name_a_label_or_stay_empty(self):
        assert _hypothesis(refines="").refines == ""
        assert _hypothesis(refines="H2").refines == "H2"
        with pytest.raises(ValueError):
            _hypothesis(refines="digest-a")

    def test_a_refutation_names_its_target_by_label(self):
        with pytest.raises(ValueError):
            HypothesisRefutation(
                hypothesis_label="digest-a",
                reason="The microcode contradicts the recorded causal operation.",
            )


def test_classifiable_needs_evidence_a_primitive_and_ordered_steps():
    """Each is a criterion the finding gate applies, so each must gate the label."""
    from vdentify.schemas.labels import finding_shape_ready

    assert finding_shape_ready(_revision("complete-id"))
    assert not finding_shape_ready(_revision("no-primitive-id", primitive=""))
    assert not finding_shape_ready(_revision("one-step-id", steps=1))
    assert not finding_shape_ready(
        _revision("no-evidence-id").model_copy(update={"evidence_ids": []}),
    )


def test_filtering_renumbers_labels_so_both_sides_must_use_one_list():
    """Labels are positional, so the offered set and the resolved set must match.

    Enumerating the prompt over completed claims while resolving over every claim
    would silently attach a finding to a different hypothesis than the one named.
    """
    from vdentify.schemas.labels import finding_shape_ready, hypothesis_labels

    incomplete = _revision("incomplete-id", primitive="", steps=0)
    complete = _revision("complete-id")
    every = [incomplete, complete]

    assert hypothesis_labels(every)["H1"] == "incomplete-id"
    offered = [revision for revision in every if finding_shape_ready(revision)]
    assert hypothesis_labels(offered)["H1"] == "complete-id"


def test_finding_shape_ready_does_not_mean_taxonomy_ready():
    """An actionable unresolved frontier must run before taxonomy despite its shape."""
    from vdentify.schemas.labels import finding_shape_ready

    revision = _revision("unresolved-id").model_copy(
        update={
            "evidence_status": "unresolved",
            "frontier_requests": [
                EvidenceRequest(
                    kind="pseudocode",
                    role="after",
                    function_name_or_address="sub_helper",
                    reason="Need the helper body to close the reachability edge.",
                ),
            ],
        },
    )

    assert finding_shape_ready(revision)
