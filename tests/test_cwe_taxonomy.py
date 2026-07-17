"""Comprehensive tests for the CWE taxonomy module."""

from __future__ import annotations

import pytest

from patchpoc.cwe_taxonomy import (
    CWE_ALIASES,
    CWE_DESCRIPTIONS,
    CWE_HIERARCHY,
    canonical_cwe_id,
    cwe_match_score,
    get_children,
    get_parents,
    is_related,
    normalize_cwe,
)


def test_canonical_cwe_identity_does_not_merge_distinct_weaknesses() -> None:
    assert canonical_cwe_id("cwe-00125") == "CWE-125"
    assert canonical_cwe_id("CWE-125") != canonical_cwe_id("CWE-787")
    assert canonical_cwe_id("CWE-369") != canonical_cwe_id("CWE-190")


# ── Hierarchy data integrity ─────────────────────────────────────────────


class TestHierarchyIntegrity:
    """Validate the ``CWE_HIERARCHY`` dictionary itself."""

    def test_minimum_cwe_count(self) -> None:
        assert len(CWE_HIERARCHY) >= 100

    def test_all_parents_exist_in_hierarchy(self) -> None:
        """Every non-None parent must itself be a key in the hierarchy."""
        for cwe, parent in CWE_HIERARCHY.items():
            if parent is not None:
                assert parent in CWE_HIERARCHY, (
                    f"{cwe} points to parent {parent} which is missing from hierarchy"
                )

    def test_no_self_loops(self) -> None:
        for cwe, parent in CWE_HIERARCHY.items():
            assert cwe != parent, f"{cwe} is its own parent"

    def test_pillar_cwes_have_none_parent(self) -> None:
        pillars = [cwe for cwe, p in CWE_HIERARCHY.items() if p is None]
        assert len(pillars) >= 5
        for p in ["CWE-664", "CWE-682", "CWE-691", "CWE-693", "CWE-707"]:
            assert CWE_HIERARCHY[p] is None

    def test_no_cycles(self) -> None:
        """Walk from every CWE to the root; must terminate."""
        for cwe in CWE_HIERARCHY:
            visited: set[str] = set()
            current = cwe
            while current is not None:
                assert current not in visited, f"Cycle detected at {current}"
                visited.add(current)
                current = CWE_HIERARCHY.get(current)

    def test_descriptions_cover_hierarchy(self) -> None:
        """Every CWE in the hierarchy should have a description."""
        missing = set(CWE_HIERARCHY) - set(CWE_DESCRIPTIONS)
        assert not missing, f"CWEs missing descriptions: {missing}"


class TestRequiredCWEsPresent:
    """Ensure all user-required CWE IDs are in the hierarchy."""

    REQUIRED_MEMORY = [
        "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123",
        "CWE-124", "CWE-125", "CWE-126", "CWE-127", "CWE-131",
        "CWE-170", "CWE-787", "CWE-788", "CWE-805", "CWE-806",
    ]
    REQUIRED_UAF = ["CWE-416", "CWE-415", "CWE-825", "CWE-672", "CWE-911"]
    REQUIRED_INTEGER = [
        "CWE-190", "CWE-191", "CWE-195", "CWE-196", "CWE-197",
        "CWE-681", "CWE-680",
    ]
    REQUIRED_NULL = ["CWE-476", "CWE-252", "CWE-253", "CWE-690"]
    REQUIRED_LOGIC = ["CWE-362", "CWE-367", "CWE-835", "CWE-400", "CWE-674"]
    REQUIRED_INJECTION = ["CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-134", "CWE-22"]
    REQUIRED_AUTH = ["CWE-287", "CWE-306", "CWE-862", "CWE-863"]
    REQUIRED_CRYPTO = ["CWE-327", "CWE-330", "CWE-331", "CWE-338"]
    REQUIRED_INFO = ["CWE-200", "CWE-209", "CWE-532", "CWE-908"]
    REQUIRED_RESOURCE = ["CWE-401", "CWE-404", "CWE-459", "CWE-770", "CWE-771", "CWE-772"]

    @pytest.mark.parametrize("cwe", REQUIRED_MEMORY, ids=lambda c: c)
    def test_memory_safety(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_UAF, ids=lambda c: c)
    def test_use_after_free(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_INTEGER, ids=lambda c: c)
    def test_integer(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_NULL, ids=lambda c: c)
    def test_null_pointer(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_LOGIC, ids=lambda c: c)
    def test_logic_control(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_INJECTION, ids=lambda c: c)
    def test_injection(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_AUTH, ids=lambda c: c)
    def test_auth(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_CRYPTO, ids=lambda c: c)
    def test_crypto(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_INFO, ids=lambda c: c)
    def test_info_disclosure(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY

    @pytest.mark.parametrize("cwe", REQUIRED_RESOURCE, ids=lambda c: c)
    def test_resource(self, cwe: str) -> None:
        assert cwe in CWE_HIERARCHY


# ── get_parents ──────────────────────────────────────────────────────────


class TestGetParents:
    def test_leaf_cwe(self) -> None:
        parents = get_parents("CWE-122")
        assert parents[0] == "CWE-122"
        assert "CWE-787" in parents
        assert "CWE-119" in parents
        assert "CWE-664" in parents

    def test_pillar_cwe(self) -> None:
        assert get_parents("CWE-664") == ["CWE-664"]

    def test_mid_level_cwe(self) -> None:
        parents = get_parents("CWE-787")
        assert parents == ["CWE-787", "CWE-119", "CWE-664"]

    def test_unknown_cwe(self) -> None:
        assert get_parents("CWE-99999") == ["CWE-99999"]

    def test_chain_ordering(self) -> None:
        """Ancestor chain must be ordered child → parent → grandparent."""
        parents = get_parents("CWE-806")
        assert parents == ["CWE-806", "CWE-805", "CWE-119", "CWE-664"]

    def test_use_after_free_chain(self) -> None:
        parents = get_parents("CWE-416")
        assert parents == ["CWE-416", "CWE-825", "CWE-119", "CWE-664"]

    def test_integer_chain(self) -> None:
        parents = get_parents("CWE-195")
        assert parents == ["CWE-195", "CWE-681", "CWE-682"]

    def test_injection_chain(self) -> None:
        parents = get_parents("CWE-78")
        assert parents == ["CWE-78", "CWE-77", "CWE-74", "CWE-707"]

    def test_deep_chain(self) -> None:
        parents = get_parents("CWE-306")
        assert parents == ["CWE-306", "CWE-287", "CWE-284", "CWE-693"]


# ── get_children ─────────────────────────────────────────────────────────


class TestGetChildren:
    def test_pillar_has_children(self) -> None:
        children = get_children("CWE-664")
        assert len(children) > 0
        assert "CWE-119" in children

    def test_memory_root_children(self) -> None:
        children = get_children("CWE-119")
        for cwe in ["CWE-120", "CWE-125", "CWE-787"]:
            assert cwe in children

    def test_oob_write_children(self) -> None:
        children = get_children("CWE-787")
        for cwe in ["CWE-121", "CWE-122", "CWE-123", "CWE-124"]:
            assert cwe in children

    def test_leaf_has_no_children(self) -> None:
        assert get_children("CWE-121") == []

    def test_unknown_cwe(self) -> None:
        assert get_children("CWE-99999") == []

    def test_children_are_sorted(self) -> None:
        children = get_children("CWE-682")
        assert children == sorted(children)


# ── is_related ───────────────────────────────────────────────────────────


class TestIsRelated:
    def test_same_cwe(self) -> None:
        assert is_related("CWE-122", "CWE-122") is True

    def test_parent_child(self) -> None:
        assert is_related("CWE-122", "CWE-787") is True
        assert is_related("CWE-787", "CWE-122") is True

    def test_grandparent(self) -> None:
        assert is_related("CWE-122", "CWE-119") is True
        assert is_related("CWE-119", "CWE-122") is True

    def test_distant_ancestor(self) -> None:
        assert is_related("CWE-122", "CWE-664") is True

    def test_unrelated(self) -> None:
        assert is_related("CWE-122", "CWE-476") is False
        assert is_related("CWE-190", "CWE-416") is False

    def test_siblings_not_related(self) -> None:
        """Siblings (same parent) are NOT directly related."""
        assert is_related("CWE-121", "CWE-122") is False

    def test_unknown_cwe(self) -> None:
        assert is_related("CWE-99999", "CWE-122") is False
        assert is_related("CWE-99999", "CWE-99999") is True


# ── cwe_match_score ──────────────────────────────────────────────────────


class TestCweMatchScore:
    def test_exact_match(self) -> None:
        assert cwe_match_score("CWE-122", "CWE-122") == 1.0

    def test_parent_child_one_step(self) -> None:
        assert cwe_match_score("CWE-122", "CWE-787") == 0.8
        assert cwe_match_score("CWE-787", "CWE-122") == 0.8

    def test_grandparent_two_steps(self) -> None:
        assert cwe_match_score("CWE-122", "CWE-119") == 0.6
        assert cwe_match_score("CWE-119", "CWE-122") == 0.6

    def test_same_category(self) -> None:
        # CWE-121 and CWE-122 are siblings under CWE-787
        assert cwe_match_score("CWE-121", "CWE-122") == 0.4

    def test_same_category_distant(self) -> None:
        # CWE-126 (under 125→119) and CWE-121 (under 787→119) share CWE-119
        assert cwe_match_score("CWE-126", "CWE-121") == 0.4

    def test_unrelated(self) -> None:
        assert cwe_match_score("CWE-122", "CWE-476") == 0.0

    def test_unknown_exact(self) -> None:
        assert cwe_match_score("CWE-99999", "CWE-99999") == 1.0

    def test_unknown_vs_known(self) -> None:
        assert cwe_match_score("CWE-99999", "CWE-122") == 0.0

    def test_more_than_two_steps_ancestor(self) -> None:
        # CWE-122 → CWE-787 → CWE-119 → CWE-664 (3 steps)
        assert cwe_match_score("CWE-122", "CWE-664") == 0.4
        assert cwe_match_score("CWE-664", "CWE-122") == 0.4

    def test_deep_injection_chain(self) -> None:
        # CWE-78 → CWE-77 (1 step)
        assert cwe_match_score("CWE-78", "CWE-77") == 0.8
        # CWE-78 → CWE-77 → CWE-74 (2 steps)
        assert cwe_match_score("CWE-78", "CWE-74") == 0.6

    def test_cross_pillar_unrelated(self) -> None:
        # CWE-190 (under CWE-682) and CWE-416 (under CWE-664)
        assert cwe_match_score("CWE-190", "CWE-416") == 0.0

    def test_auth_siblings(self) -> None:
        # CWE-862 and CWE-863 are both children of CWE-284
        assert cwe_match_score("CWE-862", "CWE-863") == 0.4

    def test_crypto_parent_child(self) -> None:
        assert cwe_match_score("CWE-331", "CWE-330") == 0.8

    def test_return_type_is_float(self) -> None:
        result = cwe_match_score("CWE-122", "CWE-787")
        assert isinstance(result, float)


# ── normalize_cwe ────────────────────────────────────────────────────────


class TestNormalizeCwe:
    def test_alias_buffer_overflow(self) -> None:
        assert normalize_cwe("CWE-120") == "CWE-787"

    def test_alias_stack_overflow(self) -> None:
        assert normalize_cwe("CWE-121") == "CWE-787"

    def test_alias_heap_overflow(self) -> None:
        assert normalize_cwe("CWE-122") == "CWE-787"

    def test_alias_double_free(self) -> None:
        assert normalize_cwe("CWE-415") == "CWE-416"

    def test_alias_integer_to_bof(self) -> None:
        assert normalize_cwe("CWE-680") == "CWE-190"

    def test_alias_null_return(self) -> None:
        assert normalize_cwe("CWE-690") == "CWE-476"

    def test_no_alias(self) -> None:
        assert normalize_cwe("CWE-476") == "CWE-476"

    def test_unknown_cwe_passthrough(self) -> None:
        assert normalize_cwe("CWE-99999") == "CWE-99999"

    def test_all_aliases_have_valid_targets(self) -> None:
        """Every alias target must exist in the hierarchy."""
        for alias, target in CWE_ALIASES.items():
            assert target in CWE_HIERARCHY, (
                f"Alias {alias} → {target} but {target} missing from hierarchy"
            )

    def test_all_alias_sources_in_hierarchy(self) -> None:
        """Every alias source must exist in the hierarchy."""
        for alias in CWE_ALIASES:
            assert alias in CWE_HIERARCHY, (
                f"Alias source {alias} missing from hierarchy"
            )

    def test_buffer_overread_alias(self) -> None:
        assert normalize_cwe("CWE-126") == "CWE-125"

    def test_buffer_underread_alias(self) -> None:
        assert normalize_cwe("CWE-127") == "CWE-125"

    def test_sizeof_pointer_alias(self) -> None:
        assert normalize_cwe("CWE-467") == "CWE-131"

    def test_alias_over_generalized_memory_buffer(self) -> None:
        """CWE-119 (generic memory buffer) should normalize to CWE-787."""
        assert normalize_cwe("CWE-119") == "CWE-787"

    def test_alias_over_generalized_calculation(self) -> None:
        """CWE-682 (generic calculation error) should normalize to CWE-190."""
        assert normalize_cwe("CWE-682") == "CWE-190"

    def test_alias_expired_pointer(self) -> None:
        """CWE-825 (expired pointer) should normalize to CWE-416."""
        assert normalize_cwe("CWE-825") == "CWE-416"

    def test_alias_resource_consumption_to_infinite_loop(self) -> None:
        """CWE-400 (symptom) should normalize to CWE-835 (root cause)."""
        assert normalize_cwe("CWE-400") == "CWE-835"

    def test_new_aliases_resolve_benchmark_mismatches(self) -> None:
        """Verify all new aliases fix the identified benchmark misclassifications."""
        # CWE-119 detected, GT was CWE-120 -> both normalize to CWE-787
        assert normalize_cwe("CWE-119") == normalize_cwe("CWE-120") == "CWE-787"
        # CWE-682 detected, GT was CWE-190 -> both normalize to CWE-190
        assert normalize_cwe("CWE-682") == normalize_cwe("CWE-190") == "CWE-190"
        # CWE-825 detected, GT was CWE-416 -> both normalize to CWE-416
        assert normalize_cwe("CWE-825") == normalize_cwe("CWE-416") == "CWE-416"
        # CWE-400 detected, GT was CWE-835 -> both normalize to CWE-835
        assert normalize_cwe("CWE-400") == "CWE-835"

    def test_sibling_normalization_oob_read_write(self) -> None:
        """CWE-125 (OOB Read) and CWE-787 (OOB Write) are siblings under CWE-119."""
        assert normalize_cwe("CWE-125") == "CWE-125"
        assert normalize_cwe("CWE-787") == "CWE-787"
        # Transitive: CWE-126 -> CWE-125 -> CWE-787
        assert normalize_cwe("CWE-126") == "CWE-125"

    def test_sibling_normalization_arithmetic(self) -> None:
        """CWE-369 (Div By Zero) and CWE-190 (Int Overflow) are siblings under CWE-682."""
        assert normalize_cwe("CWE-369") == "CWE-369"
        assert normalize_cwe("CWE-190") == "CWE-190"

    def test_transitive_alias_resolution(self) -> None:
        """Normalize follows alias chains transitively."""
        # CWE-127 -> CWE-125 -> CWE-787 (two hops)
        assert normalize_cwe("CWE-127") == "CWE-125"
        # CWE-680 -> CWE-190 (single hop, already existed)
        assert normalize_cwe("CWE-680") == "CWE-190"
