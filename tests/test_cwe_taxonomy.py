"""Tests for the shared vendored CWE taxonomy."""

from pathlib import Path

import pytest

from vdentify.cwe_taxonomy import (
    CweCatalogError,
    CweTaxonomy,
    canonical_cwe_id,
    cwe_catalog_path,
    get_cwe_taxonomy,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CWE-125", "CWE-125"),
        ("cwe-00125", "CWE-125"),
        (" CWE-000 ", "CWE-0"),
        ("125", ""),
        ("invalid", ""),
    ],
)
def test_canonical_cwe_id_normalizes_syntax_only(
    value: str, expected: str,
) -> None:
    assert canonical_cwe_id(value) == expected


def test_default_catalog_is_vendored_mitre_comprehensive_view() -> None:
    taxonomy = get_cwe_taxonomy()

    assert cwe_catalog_path().name == "cwe-catalog.json"
    assert "cwe.mitre.org" in taxonomy.source
    assert taxonomy.view == "CWE Comprehensive View"
    assert taxonomy.record("CWE-787").name == "Out-of-bounds Write"


def test_catalog_preserves_multiple_official_parents() -> None:
    taxonomy = get_cwe_taxonomy()

    assert taxonomy.parents("CWE-122") == frozenset({"CWE-787", "CWE-788"})
    assert "CWE-122" in taxonomy.children("CWE-787")
    assert "CWE-122" in taxonomy.children("CWE-788")


def test_ancestors_traverse_the_complete_parent_graph() -> None:
    taxonomy = get_cwe_taxonomy()

    assert taxonomy.ancestors("CWE-122") == frozenset({
        "CWE-118",
        "CWE-119",
        "CWE-664",
        "CWE-787",
        "CWE-788",
    })
    assert taxonomy.ancestors("CWE-99999") == frozenset()


def test_related_returns_children_and_same_parent_alternatives() -> None:
    taxonomy = get_cwe_taxonomy()
    related = taxonomy.related("CWE-787")

    assert "CWE-122" in related
    assert "CWE-125" in related
    assert "CWE-787" not in related


def test_classification_scope_excludes_invalid_and_unrelated_ids() -> None:
    taxonomy = get_cwe_taxonomy()
    scope = taxonomy.classification_scope({"CWE-787", "invalid"})

    assert "CWE-787" in scope
    assert "CWE-119" in scope
    assert "CWE-125" in scope
    assert "CWE-20" not in scope


def test_classification_scope_excludes_taxonomy_pillars() -> None:
    taxonomy = get_cwe_taxonomy()

    scope = taxonomy.classification_scope({"CWE-416"})

    assert "CWE-416" in scope
    assert "CWE-664" not in scope


def test_classification_scope_admits_relatives_the_seeds_do_not_name() -> None:
    """The scope gate is deliberately wider than the hypothesis seed list.

    ``vdentify.cli`` gates the classifier's answer on this scope, so a relative
    of a seed is a legitimate classification. ``CandidatePipeline`` must not
    re-narrow the answer to the seeds themselves — see
    ``test_classified_cwe_may_be_a_taxonomy_relative_of_the_hypothesis_seeds``.
    """
    taxonomy = get_cwe_taxonomy()
    seeds = {"CWE-787", "CWE-120"}
    scope = taxonomy.classification_scope(seeds)

    assert seeds < scope
    assert "CWE-121" in scope


def test_classification_scope_reaches_below_a_named_alternative() -> None:
    """A sibling's specialization must be selectable, not merely named.

    The investigating stage's characteristic error is the abstraction level rather
    than the branch, and the taxonomy stage exists to correct it. Closing only over a
    proposed record's own children left the stage meant to catch the error bounded by
    the error: a bounds hypothesis reached the sibling that describes an expired
    pointer but never the use-after-free one node below it.
    """
    taxonomy = get_cwe_taxonomy()
    scope = taxonomy.classification_scope({"CWE-119", "CWE-787"})

    # CWE-825 is a same-parent alternative of the seeds, and CWE-416 is its child.
    assert "CWE-825" in scope
    assert "CWE-416" in taxonomy.children("CWE-825")
    assert "CWE-416" in scope


def test_shares_family_admits_a_better_abstraction_outside_the_neighbourhood() -> None:
    """The task invites choosing an unproposed record; the gate must allow it."""
    taxonomy = get_cwe_taxonomy()

    # Every reading of a resource-lifetime change lands under the same root family,
    # so moving between them is a change of abstraction rather than of claim.
    assert taxonomy.shares_family("CWE-416", ["CWE-665"])
    assert taxonomy.shares_family("CWE-416", ["CWE-119", "CWE-787"])
    # A genuinely unrelated claim is still refused.
    assert not taxonomy.shares_family("CWE-78", ["CWE-119"])
    assert not taxonomy.shares_family("invalid", ["CWE-119"])


def test_reference_names_the_specializations_it_makes_selectable() -> None:
    """What the gate permits must be visible, or the permission cannot be used."""
    from vdentify.knowledge_loader import get_cwe_classification_reference

    reference = get_cwe_classification_reference(["CWE-119", "CWE-787"])

    assert "CWE-825" in reference
    assert "CWE-416" in reference
    assert "Use After Free" in reference


class TestMostSpecificProposals:
    """An ancestor of another proposal is a false choice, not an alternative.

    The taxonomy stage is told to return no finding when evidence cannot separate its
    candidates. Evidence can never separate a record from its own ancestor, because
    they are two abstraction levels of one claim — so every observed proposal that
    named such a pair classified nothing, while every proposal naming unrelated
    records classified successfully.
    """

    def test_ancestor_of_another_proposal_is_dropped(self) -> None:
        taxonomy = get_cwe_taxonomy()

        assert "CWE-672" in taxonomy.ancestors("CWE-416")
        assert taxonomy.most_specific(["CWE-416", "CWE-672"]) == ["CWE-416"]
        assert taxonomy.most_specific(["CWE-119", "CWE-787"]) == ["CWE-787"]

    def test_genuine_alternatives_are_both_retained(self) -> None:
        """Sibling records are distinguishable claims and must both stay."""
        taxonomy = get_cwe_taxonomy()

        assert taxonomy.most_specific(["CWE-125", "CWE-787"]) == ["CWE-125", "CWE-787"]

    def test_pruning_removes_the_choice_but_not_the_option(self) -> None:
        taxonomy = get_cwe_taxonomy()
        pruned = taxonomy.most_specific(["CWE-416", "CWE-672"])

        # The dropped ancestor stays selectable and stays visible in the reference.
        scope = taxonomy.classification_scope(set(pruned))
        assert "CWE-672" in scope
        assert taxonomy.shares_family("CWE-672", pruned)

    def test_order_and_duplicates_are_normalized(self) -> None:
        taxonomy = get_cwe_taxonomy()

        assert taxonomy.most_specific(["CWE-787", "cwe-787", "787"]) == ["CWE-787"]
        assert taxonomy.most_specific(["invalid", "CWE-416"]) == ["CWE-416"]
        assert taxonomy.most_specific([]) == []


def test_families_use_roots_from_the_official_graph() -> None:
    taxonomy = get_cwe_taxonomy()

    assert taxonomy.families("CWE-122") == frozenset({"CWE-664"})
    assert taxonomy.families("CWE-78") == frozenset({"CWE-707"})
    assert taxonomy.families("CWE-99999") == frozenset({"CWE-99999"})
    assert taxonomy.families("invalid") == frozenset()


def test_missing_catalog_fails_explicitly(tmp_path: Path) -> None:
    with pytest.raises(CweCatalogError, match="Unable to load CWE catalog"):
        CweTaxonomy(tmp_path / "missing.json")
