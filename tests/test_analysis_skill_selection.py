"""Deterministic selection and repository-owned analysis skill contracts."""

import re

from vdentify.agents.analysis_skill_selection import (
    analysis_skill_catalog,
    managed_root_signature_present,
    select_analysis_skill_ids,
    selected_skill_provenance,
)
from vdentify.schemas.models import (
    CodeDiffHunk,
    FunctionEvidencePair,
    StructuredSignalProfile,
)


def _candidate(*signals: str) -> FunctionEvidencePair:
    return FunctionEvidencePair(
        candidate_id="opaque-candidate",
        similarity=0.7,
        confidence=0.9,
        structured_diff_hunks=[
            CodeDiffHunk(
                before_start=1,
                before_end=2,
                after_start=1,
                after_end=2,
                lines=["before: changed", "after: changed"],
                selection_signals=[
                    StructuredSignalProfile(
                        side="before",
                        signals=list(signals),
                        operation_count=2,
                    ),
                ],
            ),
        ],
    )


def _directional_candidate(
    *, before: tuple[str, ...], after: tuple[str, ...],
) -> FunctionEvidencePair:
    candidate = _candidate()
    candidate.structured_diff_hunks[0].selection_signals = [
        StructuredSignalProfile(
            side="before",
            signals=list(before),
            operation_count=1,
        ),
        StructuredSignalProfile(
            side="after",
            signals=list(after),
            operation_count=1,
        ),
    ]
    return candidate


def test_skill_catalog_identifies_every_skill_by_its_own_frontmatter():
    for skill_id, skill in analysis_skill_catalog().items():
        assert skill.identifier == skill_id
        assert skill.source_text
        assert len(skill.content_digest) == 64


def test_every_skill_states_a_falsifiable_investigation_contract():
    """Hold each authored skill to the shape the analyst is asked to apply.

    A procedure the analyst cannot fail is not a procedure. Each one therefore has
    to enumerate its proof obligations, say when an obligation stays unresolved,
    and name the inference it forbids. This is checked here rather than while
    loading the catalog, because the loader runs on the analysis path and an
    editorial rewording is not a reason to abort a run.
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
            sentence.startswith("Mark an obligation unresolved")
            for sentence in sentences
        ), f"{skill_id} states no unresolved-obligation condition"
        assert any(
            sentence.startswith("Do not") for sentence in sentences
        ), f"{skill_id} states no prohibited inference"


def test_one_weak_structural_signal_selects_no_specialized_skill():
    assert select_analysis_skill_ids(_candidate("memory_write")) == ()


def test_structural_bounds_combination_selects_the_bounds_procedure():
    selected = select_analysis_skill_ids(
        _candidate("arithmetic", "control", "memory_access", "memory_write"),
    )

    assert "bounds-capacity-guard" in selected


def test_state_registration_combination_selects_reachability_procedure():
    selected = select_analysis_skill_ids(
        _candidate("call", "control", "memory_access", "memory_write"),
    )

    assert selected == ("managed-reachability-root",)


def test_managed_root_signature_is_read_off_the_changed_hunks():
    matching = _candidate("call", "control", "memory_write", "arithmetic")
    assert managed_root_signature_present(matching)

    missing_write = _candidate("call", "control", "memory_access", "arithmetic")
    assert not managed_root_signature_present(missing_write)


def test_managed_root_signature_requires_a_changed_hunk():
    bare = FunctionEvidencePair(
        candidate_id="opaque-candidate",
        similarity=0.7,
        confidence=0.9,
    )

    assert not managed_root_signature_present(bare)


def test_after_only_memory_update_around_call_selects_release_accounting():
    selected = select_analysis_skill_ids(
        _directional_candidate(
            before=("call", "memory_access"),
            after=("call", "memory_access", "memory_write"),
        ),
    )

    assert selected == ("resource-release-accounting",)


def test_shared_call_and_memory_write_do_not_select_release_accounting():
    selected = select_analysis_skill_ids(
        _directional_candidate(
            before=("call", "memory_access", "memory_write"),
            after=("call", "memory_access", "memory_write"),
        ),
    )

    assert "resource-release-accounting" not in selected


def test_ambiguous_structural_evidence_keeps_multiple_plausible_procedures():
    selected = select_analysis_skill_ids(
        _candidate(
            "arithmetic",
            "control",
            "loop",
            "memory_access",
            "memory_write",
            "update",
        ),
    )

    assert selected == (
        "arithmetic-domain-consumer",
        "bounds-capacity-guard",
        "parser-structural-consistency",
    )


def test_selection_is_independent_of_candidate_identity():
    first = _candidate("control", "memory_access", "memory_write", "update")
    second = first.model_copy(update={"candidate_id": "another-opaque-identity"})

    assert select_analysis_skill_ids(first) == select_analysis_skill_ids(second)


def test_selected_skill_provenance_contains_only_requested_skills():
    provenance = selected_skill_provenance(["bounds-capacity-guard"])

    assert [entry.skill_id for entry in provenance] == ["bounds-capacity-guard"]
    assert len(provenance[0].content_digest) == 64
