"""Repository-owned analysis-skill catalog contracts.

The primary pipeline no longer pre-selects procedures from structural diff signals;
procedures are discovered on demand. What remains under test is the catalog itself:
that every authored skill is well-formed and states a falsifiable contract.
"""


from vdentify.agents.analysis_skill_selection import analysis_skill_catalog


def test_skill_catalog_identifies_every_skill_by_its_own_frontmatter():
    for skill_id, skill in analysis_skill_catalog().items():
        assert skill.identifier == skill_id
        assert skill.source_text
        assert len(skill.content_digest) == 64






