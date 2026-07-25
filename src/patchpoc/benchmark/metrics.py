"""Metric primitives for benchmark scoring.

Every function here is pure and operates on already-resolved identities: the
evaluator turns addresses into oracle function names first, so a metric never
has to know how a binary was analysed. Keeping the two apart means a scoring
change cannot silently alter what counts as a hit.

Ranked inputs are deduplicated by target before scoring, so a run gains nothing
by reporting the same function repeatedly.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, Field

from patchpoc.benchmark.matching import maximum_matching
from patchpoc.cwe_taxonomy import canonical_cwe_id, cwe_match_score

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

NDCG_CUTOFF = 10
RECALL_CUTOFFS = (1, 5, 10)


def dedupe(ranked: Iterable[str]) -> tuple[str, ...]:
    """Keep the first occurrence of each non-empty identity, preserving rank."""
    seen: set[str] = set()
    ordered: list[str] = []
    for item in ranked:
        if not item or item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    return tuple(ordered)


def recall_at_k(ranked: Sequence[str], relevant: Iterable[str], k: int) -> float:
    """Fraction of relevant items appearing in the top ``k`` ranked positions."""
    if k <= 0:
        raise ValueError(f"k must be positive, got {k}")
    targets = set(relevant)
    if not targets:
        return 0.0
    top = set(dedupe(ranked)[:k])
    return len(top & targets) / len(targets)


def reciprocal_rank(ranked: Sequence[str], relevant: Iterable[str]) -> float:
    """Reciprocal of the first relevant rank, or ``0.0`` when none is retrieved."""
    targets = set(relevant)
    if not targets:
        return 0.0
    for position, item in enumerate(dedupe(ranked), start=1):
        if item in targets:
            return 1.0 / position
    return 0.0


def ndcg_at_k(ranked: Sequence[str], relevant: Iterable[str], k: int = NDCG_CUTOFF) -> float:
    """Normalized discounted cumulative gain with binary relevance."""
    if k <= 0:
        raise ValueError(f"k must be positive, got {k}")
    targets = set(relevant)
    if not targets:
        return 0.0

    top = dedupe(ranked)[:k]
    gain = sum(
        1.0 / math.log2(position + 1)
        for position, item in enumerate(top, start=1)
        if item in targets
    )
    ideal = sum(
        1.0 / math.log2(position + 1)
        for position in range(1, min(len(targets), k) + 1)
    )
    return gain / ideal if ideal > 0 else 0.0


class LocalizationScore(BaseModel):
    """How well a run ranked the functions the patch actually changed."""

    model_config = _STRICT

    relevant_functions: int = Field(ge=0)
    ranked_candidates: int = Field(ge=0)
    recall_at_1: float = Field(ge=0.0, le=1.0)
    recall_at_5: float = Field(ge=0.0, le=1.0)
    recall_at_10: float = Field(ge=0.0, le=1.0)
    reciprocal_rank: float = Field(ge=0.0, le=1.0)
    ndcg_at_10: float = Field(ge=0.0, le=1.0)
    unmatched_hit_rate: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Of the affected functions no ranked candidate covered, the fraction "
            "recovered by the run's unmatched-function list. None when the "
            "ranking missed nothing, because there was then no gap to close"
        ),
    )


def score_localization(
    ranked: Sequence[str],
    relevant: Iterable[str],
    unmatched: Iterable[str] = (),
) -> LocalizationScore:
    """Score one case's candidate ranking against its affected functions.

    ``unmatched`` holds the functions the run reported as present in only one
    binary. Its hit rate is measured only over affected functions the ranked
    candidates missed, because that is the gap an unmatched list exists to
    close. A run that missed nothing has no such gap, so the rate is undefined
    rather than zero -- reporting zero would make perfect localization look like
    a failure of the unmatched list, and would drag the aggregate down exactly
    when the run did best.
    """
    targets = set(relevant)
    ordered = dedupe(ranked)
    missed = targets - set(ordered)
    recovered = missed & set(dedupe(unmatched))

    return LocalizationScore(
        relevant_functions=len(targets),
        ranked_candidates=len(ordered),
        recall_at_1=recall_at_k(ordered, targets, 1),
        recall_at_5=recall_at_k(ordered, targets, 5),
        recall_at_10=recall_at_k(ordered, targets, 10),
        reciprocal_rank=reciprocal_rank(ordered, targets),
        ndcg_at_10=ndcg_at_k(ordered, targets, NDCG_CUTOFF),
        unmatched_hit_rate=len(recovered) / len(missed) if missed else None,
    )


class FunctionAttributionScore(BaseModel):
    """Function-level precision, recall, and F1 under maximum bipartite matching."""

    model_config = _STRICT

    reported: int = Field(ge=0)
    affected: int = Field(ge=0)
    matched: int = Field(ge=0)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1: float = Field(ge=0.0, le=1.0)


def score_function_attribution(
    reported: Sequence[str], affected: Iterable[str]
) -> FunctionAttributionScore:
    """Match reported finding functions against affected functions, then score.

    Reported entries are indexed rather than deduplicated: two findings naming
    the same function are two reports, and only one can be credited, which is
    exactly what the matching enforces.
    """
    targets = sorted(set(affected))
    adjacency = {
        f"{index}:{name}": [name] if name in targets else []
        for index, name in enumerate(reported)
    }
    matched = len(maximum_matching(adjacency))

    precision = matched / len(reported) if reported else 0.0
    recall = matched / len(targets) if targets else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0
        else 0.0
    )
    return FunctionAttributionScore(
        reported=len(reported),
        affected=len(targets),
        matched=matched,
        precision=precision,
        recall=recall,
        f1=f1,
    )


class ClassificationScore(BaseModel):
    """CWE agreement between a run's findings and the annotated weakness."""

    model_config = _STRICT

    reported_cwes: tuple[str, ...] = Field(default=())
    expected_cwe: str = Field(default="")
    accepted_cwes: tuple[str, ...] = Field(
        default=(), description="Annotated ancestors that count as acceptable"
    )
    exact: bool = False
    accepted: bool = False
    hierarchy_score: float = Field(default=0.0, ge=0.0, le=1.0)


def score_classification(
    reported: Iterable[str],
    expected: str,
    accepted: Iterable[str] = (),
) -> ClassificationScore:
    """Score CWE classification, crediting the run's best reported identifier.

    A run may report several findings for one case. Crediting the best match
    reflects the question being asked -- did the run identify the weakness --
    rather than penalising it for also describing neighbouring changes.
    """
    reported_ids = tuple(
        dedupe(canonical_cwe_id(value) for value in reported)
    )
    expected_id = canonical_cwe_id(expected)
    accepted_ids = tuple(dedupe(canonical_cwe_id(value) for value in accepted))

    if not expected_id or not reported_ids:
        return ClassificationScore(
            reported_cwes=reported_ids,
            expected_cwe=expected_id,
            accepted_cwes=accepted_ids,
        )

    return ClassificationScore(
        reported_cwes=reported_ids,
        expected_cwe=expected_id,
        accepted_cwes=accepted_ids,
        exact=expected_id in reported_ids,
        accepted=bool(set(reported_ids) & ({expected_id, *accepted_ids})),
        hierarchy_score=max(
            cwe_match_score(reported_id, expected_id) for reported_id in reported_ids
        ),
    )


def jaccard(left: Iterable[str], right: Iterable[str]) -> float:
    """Jaccard similarity of two sets; two empty sets are identical."""
    first = set(left)
    second = set(right)
    if not first and not second:
        return 1.0
    union = first | second
    return len(first & second) / len(union) if union else 1.0


def macro_f1(
    per_class: dict[str, tuple[int, int, int]],
) -> float:
    """Unweighted mean F1 over classes, each given as ``(tp, fp, fn)``.

    Classes with no true positives, false positives, or false negatives are
    omitted: they carry no evidence and would otherwise pull the mean toward an
    arbitrary value.
    """
    scores: list[float] = []
    for true_positive, false_positive, false_negative in per_class.values():
        if true_positive == false_positive == false_negative == 0:
            continue
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        scores.append(
            2 * precision * recall / (precision + recall)
            if precision + recall > 0
            else 0.0
        )
    return sum(scores) / len(scores) if scores else 0.0
