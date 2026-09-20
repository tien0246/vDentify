"""Tests for just-in-time knowledge retrieval."""

import re

from vdentify.knowledge_loader import (
    get_cwe_classification_reference,
    get_cwe_classification_scope,
    is_discouraged_taxonomy_mapping,
    is_taxonomy_pillar,
)


def test_cwe_reference_is_scoped_to_requested_taxonomy_neighborhood():
    reference = get_cwe_classification_reference(["cwe-020", "CWE-476"])

    assert "Candidate: CWE-20" in reference
    assert "Candidate: CWE-476" in reference
    assert "Ancestor chain" in reference
    assert "COMPARISON QUESTIONS" in reference
    assert "pattern-to-CWE decision rule" in reference


def test_cwe_reference_deduplicates_and_ignores_invalid_ids():
    reference = get_cwe_classification_reference(["CWE-20", "CWE-020", "invalid"])

    assert reference.count("Candidate: CWE-20") == 1
    # Not a bare substring search: the reference now carries MITRE definitions, and
    # several of them use the word "invalid" in ordinary prose. What must be absent
    # is the unparsable token as a record.
    assert "Candidate: invalid" not in reference
    assert "- invalid" not in reference


def test_empty_cwe_reference_does_not_invent_candidates():
    assert get_cwe_classification_reference([]) == (
        "No CWE hypotheses were supplied; do not invent a classification."
    )


def test_comparison_questions_do_not_treat_an_operation_record_as_an_impact():
    """A weakness named after the erroneous operation must stay selectable.

    Every record the reference lists is a CWE weakness, so asking whether one is
    "only a manifestation" invited discarding valid Base and Variant records: runs
    rejected CWE-125 as "the resulting read manifestation" and classified the same
    evidence under a Class-level record instead. The question now separates an
    impact, which is not a weakness, from a weakness that names the operation.
    """
    reference = get_cwe_classification_reference(["CWE-125", "CWE-20"])

    assert "name an impact rather than a weakness" in reference
    assert "not an impact" in reference
    assert "manifestation" not in reference


def test_abstraction_tiebreak_is_scoped_to_one_ancestor_chain():
    """Abstraction orders a record against its own ancestors, nothing else.

    Stating the ordering without that scope let it be applied across branches: runs
    picked CWE-130 over CWE-125 and CWE-197 over CWE-681 while calling each "the
    narrowest supplied taxonomy match", though both pairs are Base records on
    unrelated chains, so abstraction ranks neither. The question now says so, and
    sends a cross-branch choice back to the evidence.
    """
    reference = get_cwe_classification_reference(["CWE-125", "CWE-130"])

    assert "is one an ancestor of another" in reference
    assert "ancestors and descendants only" in reference
    assert "different ancestor chains are not ordered by abstraction" in reference
    # The tiebreak applies only to records the evidence already carries.
    assert "records the evidence already supports" in reference


def test_cwe_scope_contains_candidate_and_related_taxonomy_records():
    scope = get_cwe_classification_scope(["CWE-787"])

    assert "CWE-787" in scope
    assert "CWE-119" in scope
    assert "CWE-125" in scope
    assert "CWE-20" not in scope


def test_reference_offers_the_consequences_a_chain_record_can_lead_to():
    """A mechanism record's consequence has to be among the records offered.

    The classification stage is told that a record naming a mechanism is not the
    finding when a supplied record names the violated invariant itself. The
    reference listed only ancestors and same-parent alternatives, so the
    consequence it was told to prefer was never among the records it could see:
    three measured candidates proposed CWE-20 and were classified into its
    validation-side refinements while the memory weakness it can precede was
    absent from the reference and outside the accepted scope.
    """
    from vdentify.knowledge_loader import (
        get_cwe_classification_reference,
        get_cwe_classification_scope,
    )

    reference = get_cwe_classification_reference(["CWE-20"])
    scope = get_cwe_classification_scope(["CWE-20"])

    assert "can lead to" in reference
    # MITRE records CWE-20 CanPrecede CWE-119; its specializations are the
    # reportable forms and must be both visible and selectable.
    for cwe_id in ("CWE-119", "CWE-787", "CWE-125"):
        assert cwe_id in reference
        assert cwe_id in scope


def test_a_record_with_no_chain_relation_gains_no_consequence_section():
    from vdentify.knowledge_loader import get_cwe_classification_reference

    assert "can lead to" not in get_cwe_classification_reference(["CWE-787"])


def test_a_pillar_covering_another_proposal_is_pruned_by_specificity_alone():
    """The stage never sees a Pillar its own co-proposal descends from.

    Removing it is the specificity rule's job, and that rule keeps the branch:
    CWE-416 is what CWE-664 was covering, so nothing the classifier could have
    reached through the Pillar becomes unreachable.
    """
    from vdentify.knowledge_loader import mappable_cwe_ids, most_specific_cwe_ids

    assert most_specific_cwe_ids(mappable_cwe_ids(["CWE-664", "CWE-416"])) == ["CWE-416"]


def test_a_pillar_on_a_branch_no_other_proposal_reaches_is_kept():
    """It is the only thing carrying that branch into the retrieved scope.

    CWE-693 is not an ancestor of CWE-787, so specificity keeps both. Dropping
    the Pillar for being unreportable would take the 66 records beneath it out
    of scope as well, and the family gate would then refuse every one of them —
    the same "never offered the answer" failure this module exists to prevent.
    """
    from vdentify.knowledge_loader import (
        get_cwe_classification_scope,
        mappable_cwe_ids,
        most_specific_cwe_ids,
    )

    offered = most_specific_cwe_ids(mappable_cwe_ids(["CWE-693", "CWE-787"]))
    assert offered == ["CWE-693", "CWE-787"]
    assert "CWE-345" in get_cwe_classification_scope(offered)


def test_a_selectable_record_the_hypothesis_did_not_propose_carries_its_definition():
    """The classifier selects on definition and abstraction, so every choice needs one.

    Only the proposed records used to be described; the rest were a bare title. A
    measured run whose own claim named the realloc that allocated the object still
    classified it as the generic out-of-bounds write the investigation had proposed,
    and the heap-specific record was absent from rejected_cwe_ids because it was
    never in the comparison to reject.
    """
    reference = get_cwe_classification_reference(["CWE-787"])

    assert "Candidate: CWE-787" in reference
    heap = reference.index("- CWE-122 — Heap-based Buffer Overflow\n  Definition:")
    assert "Abstraction:" in reference[heap:heap + 600]
    assert "MITRE mapping usage:" in reference[heap:heap + 600]


def test_a_described_record_stays_inside_the_retrieval_scope():
    """Describing more records must not widen what the classifier may select."""
    proposed = ["CWE-787"]
    reference = get_cwe_classification_reference(proposed)
    scope = get_cwe_classification_scope(proposed)

    described = re.findall(r"^- (CWE-\d+) .*\n  Definition:", reference, re.MULTILINE)
    assert described
    assert set(described) <= set(scope)


def test_a_record_the_classifier_may_not_select_is_left_undescribed():
    """A Pillar and a discouraged record are refused downstream.

    Describing them would offer the classifier a choice its own guardrail rejects,
    spending an evidence round to produce an adjudication that cannot stand.
    """
    reference = get_cwe_classification_reference(["CWE-787"])
    described = set(re.findall(r"^- (CWE-\d+) .*\n  Definition:", reference, re.MULTILINE))

    assert not any(is_taxonomy_pillar(cwe_id) for cwe_id in described)
    assert not any(is_discouraged_taxonomy_mapping(cwe_id) for cwe_id in described)
