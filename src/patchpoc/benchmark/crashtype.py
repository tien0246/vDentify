"""Which crash families the benchmark covers.

ARVO's crash label is the sanitizer's report of an observed symptom, not a root
cause and not a CWE. It is used here only to scope and stratify the dataset; the
weakness classification of a gold case is a separate, adjudicated judgement made
from the patch itself.

Two groups are excluded:

* **Labels that identify no weakness.** ``UNKNOWN`` and ``Segv on unknown
  address`` say only that the process died, and one ARVO row carries a
  sanitizer usage error rather than a crash class at all. None of them describe
  a weakness, so they cannot scope or stratify anything.
* **Families with fewer than ``MINIMUM_FAMILY_CASES`` cases.** A family with a
  handful of cases yields a per-family F1 that is nearly all noise, and the
  benchmark reports macro F1 by weakness family.

The retained set is a fixed literal rather than a threshold applied at runtime,
so the dataset is auditable and reproducible. It was derived from the 2616
qualified C cases of ARVO v3.0.0; the count that justified each entry is
recorded beside it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Minimum C cases a family needed in ARVO v3.0.0 to be retained. Families at or
# below four cases were dropped.
MINIMUM_FAMILY_CASES = 5

# Family -> case count observed in the 2616 qualified C cases of ARVO v3.0.0.
QUALIFIED_CRASH_FAMILIES: dict[str, int] = {
    "Heap-buffer-overflow": 1078,
    "Use-of-uninitialized-value": 442,
    "Heap-use-after-free": 222,
    "Stack-buffer-overflow": 162,
    "Index-out-of-bounds": 139,
    "Global-buffer-overflow": 103,
    "Heap-double-free": 37,
    "Negative-size-param": 22,
    "Invalid-free": 16,
    "Bad-cast": 14,
    "Null-dereference": 12,
    "Stack-use-after-return": 12,
    "Dynamic-stack-buffer-overflow": 9,
    "Memcpy-param-overlap": 9,
    "Use-after-poison": 6,
    "Bad-free": 5,
}

# Strips the access direction and width ASAN appends, so that
# "Heap-buffer-overflow READ 4", "... WRITE 8" and "... READ {*}" are one family.
_ACCESS_SUFFIX = re.compile(r"\s+(READ|WRITE)(\s+(\{\*\}|\d+))?$")


def crash_family(label: str) -> str:
    """Normalize a sanitizer crash label to its family."""
    return _ACCESS_SUFFIX.sub("", label.strip()).strip()


def families_of(labels: Iterable[str]) -> tuple[str, ...]:
    """The distinct families a case's labels belong to, in first-seen order."""
    seen: list[str] = []
    for label in labels:
        family = crash_family(label)
        if family and family not in seen:
            seen.append(family)
    return tuple(seen)


def primary_family(labels: Iterable[str]) -> str:
    """The covered family a case is stratified by, or ``""`` if it has none.

    Deduplication merges every ARVO record sharing a patch and target, so one
    case can carry several labels. The first covered one is used, which is
    deterministic because records are merged in ``localId`` order.
    """
    for family in families_of(labels):
        if family in QUALIFIED_CRASH_FAMILIES:
            return family
    return ""


def is_qualified(labels: Iterable[str]) -> bool:
    """Whether a case carries at least one covered family.

    Only one covered label is required, not all of them. An uncovered label
    alongside a covered one adds no weakness the benchmark scores -- most often
    it is ``UNKNOWN`` on one of several merged reports -- so demanding that
    every label be in scope would discard usable cases for no gain.
    """
    return bool(primary_family(labels))


def excluded_families(labels: Iterable[str]) -> tuple[str, ...]:
    """The out-of-scope families present on a case, for the rejection record."""
    return tuple(
        family
        for family in families_of(labels)
        if family not in QUALIFIED_CRASH_FAMILIES
    )
