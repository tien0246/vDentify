"""Deterministic, project-diverse candidate selection.

Results are reported as a macro average over projects before a micro average,
so a selection dominated by a handful of large projects would distort every
headline number. Ranking therefore interleaves projects round-robin instead of
taking a flat random sample.

The ranking is a pure function of the case set and a salt: the same manifest
always produces the same ranking, the same splits, and the same case IDs.
Previously published splits can be pinned so that growing the candidate pool
never moves a case that has already been annotated.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Mapping
from typing import Literal

from patchpoc.benchmark.models import BenchmarkCase, RankedCase, SelectionResult

RankedSplit = Literal["gold", "silver", "unselected"]

logger = logging.getLogger(__name__)

DEFAULT_SALT = "patchpoc-benchmark-v1"
DEFAULT_GOLD_SIZE = 100
DEFAULT_SILVER_SIZE = 500


def selection_digest(salt: str, case_id: str) -> str:
    """Stable per-case ordering digest."""
    return hashlib.sha256(f"{salt}\x1f{case_id}".encode("utf-8")).hexdigest()


def _round_robin(
    cases: Iterable[BenchmarkCase], salt: str
) -> list[tuple[BenchmarkCase, str, int]]:
    """Interleave cases across projects; return ``(case, digest, round)`` in rank order.

    Within a project, cases are ordered by their digest. Projects are visited
    in the order of their own best digest, so both levels are deterministic and
    independent of dictionary iteration order.
    """
    by_project: dict[str, list[tuple[str, BenchmarkCase]]] = {}
    for case in cases:
        digest = selection_digest(salt, case.case_id)
        by_project.setdefault(case.project, []).append((digest, case))

    for entries in by_project.values():
        entries.sort(key=lambda item: (item[0], item[1].case_id))

    project_order = sorted(
        by_project, key=lambda project: (by_project[project][0][0], project)
    )

    ranked: list[tuple[BenchmarkCase, str, int]] = []
    depth = max((len(entries) for entries in by_project.values()), default=0)
    for round_index in range(depth):
        for project in project_order:
            entries = by_project[project]
            if round_index < len(entries):
                digest, case = entries[round_index]
                ranked.append((case, digest, round_index))
    return ranked


def select_cases(
    cases: Iterable[BenchmarkCase],
    *,
    salt: str = DEFAULT_SALT,
    gold_size: int = DEFAULT_GOLD_SIZE,
    silver_size: int = DEFAULT_SILVER_SIZE,
    pinned_splits: Mapping[str, str] | None = None,
) -> SelectionResult:
    """Rank every case and assign gold, silver, and unselected splits.

    ``pinned_splits`` maps ``case_id`` to ``"gold"`` or ``"silver"``. Pinned
    cases keep their split and consume a slot; the remaining slots are filled
    from the ranking in order. A pinned case that is no longer in the candidate
    set is ignored rather than resurrected.
    """
    if gold_size < 0 or silver_size < 0:
        raise ValueError("Split sizes must be non-negative")

    ranked = _round_robin(cases, salt)
    pinned = dict(pinned_splits or {})
    known = {case.case_id for case, _, _ in ranked}
    for case_id in set(pinned) - known:
        logger.warning("Ignoring pinned case absent from the candidate set: %s", case_id)
        pinned.pop(case_id)

    invalid = {value for value in pinned.values()} - {"gold", "silver"}
    if invalid:
        raise ValueError(f"Pinned splits must be gold or silver, got: {sorted(invalid)}")

    remaining = {
        "gold": gold_size - sum(1 for value in pinned.values() if value == "gold"),
        "silver": silver_size - sum(1 for value in pinned.values() if value == "silver"),
    }
    for pinned_name, slots in remaining.items():
        if slots < 0:
            raise ValueError(
                f"More cases pinned to {pinned_name} than {pinned_name}_size allows"
            )

    split: RankedSplit
    entries: list[RankedCase] = []
    for rank, (case, digest, round_index) in enumerate(ranked):
        pinned_split = pinned.get(case.case_id)
        if pinned_split is not None:
            split = "gold" if pinned_split == "gold" else "silver"
        elif remaining["gold"] > 0:
            split = "gold"
            remaining["gold"] -= 1
        elif remaining["silver"] > 0:
            split = "silver"
            remaining["silver"] -= 1
        else:
            split = "unselected"

        entries.append(
            RankedCase(
                rank=rank,
                case_id=case.case_id,
                project=case.project,
                selection_digest=digest,
                project_round=round_index,
                split=split,
                pinned=pinned_split is not None,
            )
        )

    return SelectionResult(
        salt=salt,
        gold_size=gold_size,
        silver_size=silver_size,
        ranking=tuple(entries),
    )
