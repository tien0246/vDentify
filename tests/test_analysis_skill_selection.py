"""Repository-owned analysis-skill catalog contracts.

The primary pipeline no longer pre-selects procedures from structural diff signals;
procedures are discovered on demand. What remains under test is the catalog itself:
that every authored skill is well-formed and states a falsifiable contract.
"""

import re

from vdentify.agents.analysis_skill_selection import analysis_skill_catalog


def test_skill_catalog_identifies_every_skill_by_its_own_frontmatter():
    for skill_id, skill in analysis_skill_catalog().items():
        assert skill.identifier == skill_id
        assert skill.source_text
        assert len(skill.content_digest) == 64


def test_every_skill_states_a_falsifiable_investigation_contract():
    """Hold each authored skill to the shape the analyst is asked to apply.

    A procedure the analyst cannot fail is not a procedure. Each one therefore has
    to enumerate its proof obligations and name the inference it forbids. This is
    checked here rather than while loading the catalog, because the loader runs on
    the analysis path and an editorial rewording is not a reason to abort a run.
    """
    catalog = analysis_skill_catalog()
    assert catalog

    for skill_id, skill in catalog.items():
        body = skill.source_text.split("\n---\n", 1)[1]
        sentences = re.split(r"(?<=[.!?])\s+", " ".join(body.split()))

        assert re.search(r"(?m)^\d+\.\s+\S", body), (
            f"{skill_id} states no numbered proof obligation"
        )
        assert any(
            sentence.startswith("Do not") for sentence in sentences
        ), f"{skill_id} states no prohibited inference"


def test_managed_root_activation_outweighs_incidental_capacity_management():
    skill = analysis_skill_catalog()["managed-reachability-root"]
    description = " ".join(skill.description.split())

    for signal in ("tagged entry", "advances that cursor", "restores or decrements"):
        assert signal in description
    assert "not by itself a bounds-fix signal" in description
    assert "before settling on bounds-capacity-guard" in description

    body = " ".join(skill.body.split())
    assert "Separate weakness identity from its execution witness" in body
    assert "it establishes the missing-reachability mechanism" in body
    assert "do not use them to erase the established family identity" in body
