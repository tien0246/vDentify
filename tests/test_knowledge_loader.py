"""Tests for just-in-time knowledge retrieval."""

import re

from vdentify.knowledge_loader import (
    get_cwe_classification_reference,
    get_cwe_classification_scope,
)


def test_empty_cwe_reference_does_not_invent_candidates():
    assert get_cwe_classification_reference([]) == (
        "No CWE hypotheses were supplied; do not invent a classification."
    )






def test_cwe_scope_contains_candidate_and_related_taxonomy_records():
    scope = get_cwe_classification_scope(["CWE-787"])

    assert "CWE-787" in scope
    assert "CWE-119" in scope
    assert "CWE-125" in scope
    assert "CWE-20" not in scope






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




def test_a_described_record_stays_inside_the_retrieval_scope():
    """Describing more records must not widen what the classifier may select."""
    proposed = ["CWE-787"]
    reference = get_cwe_classification_reference(proposed)
    scope = get_cwe_classification_scope(proposed)

    described = re.findall(r"^- (CWE-\d+) .*\n  Definition:", reference, re.MULTILINE)
    assert described
    assert set(described) <= set(scope)


