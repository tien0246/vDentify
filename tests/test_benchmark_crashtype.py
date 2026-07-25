"""Tests for which crash families the benchmark covers."""

from __future__ import annotations

import pytest

from patchpoc.benchmark.crashtype import (
    MINIMUM_FAMILY_CASES,
    QUALIFIED_CRASH_FAMILIES,
    crash_family,
    excluded_families,
    families_of,
    is_qualified,
    primary_family,
)


# --- Family normalization ---


@pytest.mark.parametrize(
    "label, expected",
    [
        ("Heap-buffer-overflow READ 4", "Heap-buffer-overflow"),
        ("Heap-buffer-overflow WRITE 8", "Heap-buffer-overflow"),
        ("Heap-buffer-overflow READ {*}", "Heap-buffer-overflow"),
        ("UNKNOWN READ", "UNKNOWN"),
        ("Use-of-uninitialized-value", "Use-of-uninitialized-value"),
        ("Segv on unknown address", "Segv on unknown address"),
        ("  Index-out-of-bounds  ", "Index-out-of-bounds"),
    ],
)
def test_crash_family_strips_access_direction_and_width(label: str, expected: str) -> None:
    assert crash_family(label) == expected


def test_read_and_write_variants_are_one_family() -> None:
    assert crash_family("Heap-buffer-overflow READ 1") == crash_family(
        "Heap-buffer-overflow WRITE 4"
    )


def test_a_word_ending_in_read_is_not_stripped() -> None:
    assert crash_family("Bad-thread-READY") == "Bad-thread-READY"


# --- Scope ---


def test_the_covered_set_excludes_labels_that_name_no_weakness() -> None:
    for label in ("UNKNOWN", "Segv on unknown address"):
        assert label not in QUALIFIED_CRASH_FAMILIES


def test_every_covered_family_meets_the_sample_threshold() -> None:
    for family, count in QUALIFIED_CRASH_FAMILIES.items():
        assert count >= MINIMUM_FAMILY_CASES, family


def test_temporal_families_are_covered() -> None:
    for family in (
        "Heap-use-after-free",
        "Heap-double-free",
        "Invalid-free",
        "Bad-free",
        "Stack-use-after-return",
        "Use-after-poison",
    ):
        assert family in QUALIFIED_CRASH_FAMILIES


def test_spatial_families_are_covered() -> None:
    for family in (
        "Heap-buffer-overflow",
        "Stack-buffer-overflow",
        "Global-buffer-overflow",
        "Index-out-of-bounds",
        "Dynamic-stack-buffer-overflow",
    ):
        assert family in QUALIFIED_CRASH_FAMILIES


@pytest.mark.parametrize(
    "family",
    [
        "Object-size",
        "Container-overflow",
        "Stack-use-after-scope",
        "Stack-buffer-underflow",
        "Strcpy-param-overlap",
        "Non-positive-vla-bound-value",
        "Incorrect-function-pointer-type",
    ],
)
def test_families_below_the_threshold_are_excluded(family: str) -> None:
    assert family not in QUALIFIED_CRASH_FAMILIES


# --- Case-level qualification ---


def test_a_covered_label_qualifies_a_case() -> None:
    assert is_qualified(["Heap-buffer-overflow READ 4"])
    assert primary_family(["Heap-buffer-overflow READ 4"]) == "Heap-buffer-overflow"


def test_an_uncovered_label_alone_does_not_qualify() -> None:
    assert not is_qualified(["UNKNOWN READ"])
    assert primary_family(["UNKNOWN READ"]) == ""


def test_one_covered_label_is_enough_for_a_merged_case() -> None:
    """Deduplication merges reports; UNKNOWN on one must not discard the case."""
    labels = ["UNKNOWN READ", "Heap-buffer-overflow WRITE 4"]
    assert is_qualified(labels)
    assert primary_family(labels) == "Heap-buffer-overflow"
    assert excluded_families(labels) == ("UNKNOWN",)


def test_the_first_covered_label_decides_the_family() -> None:
    labels = ["Heap-use-after-free READ 8", "Heap-buffer-overflow READ 1"]
    assert primary_family(labels) == "Heap-use-after-free"


def test_a_case_with_no_labels_does_not_qualify() -> None:
    assert not is_qualified([])
    assert not is_qualified(["", "   "])


def test_families_of_deduplicates_preserving_order() -> None:
    labels = [
        "Heap-buffer-overflow READ 4",
        "Heap-buffer-overflow WRITE 8",
        "UNKNOWN READ",
    ]
    assert families_of(labels) == ("Heap-buffer-overflow", "UNKNOWN")
