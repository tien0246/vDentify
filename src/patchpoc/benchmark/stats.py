"""Aggregation and uncertainty for benchmark results.

Headline numbers are reported as a macro average over projects before a micro
average over cases. A handful of projects contribute many more cases than the
rest, so a micro average alone measures those projects more than it measures the
system.

Confidence intervals come from a bootstrap over the aggregation unit rather than
from a normal approximation, because the per-case scores are bounded, skewed,
and often clustered at 0 or 1. Resampling is seeded so an interval is
reproducible.
"""

from __future__ import annotations

import random
from collections.abc import Iterable, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from patchpoc.benchmark.metrics import jaccard

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

DEFAULT_BOOTSTRAP_SAMPLES = 2000
DEFAULT_CONFIDENCE = 0.95
DEFAULT_SEED = 20260725


class ConfidenceInterval(BaseModel):
    """A bootstrap percentile interval for one statistic."""

    model_config = _STRICT

    point: float
    lower: float
    upper: float
    confidence: float = Field(gt=0.0, lt=1.0)
    samples: int = Field(ge=0)
    resamples: int = Field(ge=0)


class Aggregate(BaseModel):
    """One metric reported as a macro average over groups and a micro average."""

    model_config = _STRICT

    name: str = Field(min_length=1)
    macro: ConfidenceInterval
    micro: ConfidenceInterval
    groups: int = Field(ge=0)
    observations: int = Field(ge=0)


def mean(values: Sequence[float]) -> float:
    """Arithmetic mean; an empty sequence has mean ``0.0``."""
    return sum(values) / len(values) if values else 0.0


def bootstrap_interval(
    values: Sequence[float],
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = DEFAULT_BOOTSTRAP_SAMPLES,
    seed: int = DEFAULT_SEED,
) -> ConfidenceInterval:
    """Percentile bootstrap interval for the mean of ``values``.

    A single observation has no spread to resample, so its interval collapses
    onto the point estimate rather than being reported as if it were tight.
    """
    if not 0.0 < confidence < 1.0:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    if resamples < 0:
        raise ValueError(f"resamples must be non-negative, got {resamples}")

    point = mean(values)
    if len(values) <= 1 or resamples == 0:
        return ConfidenceInterval(
            point=point,
            lower=point,
            upper=point,
            confidence=confidence,
            samples=len(values),
            resamples=0,
        )

    generator = random.Random(seed)
    size = len(values)
    means: list[float] = []
    for _ in range(resamples):
        sample = [values[generator.randrange(size)] for _ in range(size)]
        means.append(sum(sample) / size)
    means.sort()

    tail = (1.0 - confidence) / 2.0
    lower = means[_percentile_index(len(means), tail)]
    upper = means[_percentile_index(len(means), 1.0 - tail)]
    return ConfidenceInterval(
        point=point,
        lower=lower,
        upper=upper,
        confidence=confidence,
        samples=size,
        resamples=resamples,
    )


def _percentile_index(count: int, quantile: float) -> int:
    """Index of a percentile within a sorted list of ``count`` items."""
    position = int(round(quantile * (count - 1)))
    return max(0, min(count - 1, position))


def group_means(observations: Mapping[str, Sequence[float]]) -> dict[str, float]:
    """Mean of each group's observations, in sorted group order."""
    return {group: mean(values) for group, values in sorted(observations.items())}


def aggregate_metric(
    name: str,
    observations: Mapping[str, Sequence[float]],
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = DEFAULT_BOOTSTRAP_SAMPLES,
    seed: int = DEFAULT_SEED,
) -> Aggregate:
    """Aggregate per-group observations into a macro and a micro average.

    The macro interval resamples group means, so its uncertainty reflects how
    much the answer depends on which projects were sampled. The micro interval
    resamples individual observations.
    """
    per_group = group_means(observations)
    flattened = [value for values in observations.values() for value in values]

    return Aggregate(
        name=name,
        macro=bootstrap_interval(
            list(per_group.values()),
            confidence=confidence,
            resamples=resamples,
            seed=seed,
        ),
        micro=bootstrap_interval(
            flattened, confidence=confidence, resamples=resamples, seed=seed + 1
        ),
        groups=len(per_group),
        observations=len(flattened),
    )


def rate(numerator: int, denominator: int) -> float:
    """Ratio guarded against a zero denominator."""
    return numerator / denominator if denominator else 0.0


def jaccard_mean_of_pairs(sets: Sequence[Iterable[str]]) -> float:
    """Mean pairwise Jaccard similarity across every distinct pair.

    A single observation has nothing to disagree with, so it scores ``1.0``: one
    trial is trivially consistent with itself, and reporting ``0.0`` would read
    as instability that was never measured.
    """
    materialized = [set(entry) for entry in sets]
    if len(materialized) < 2:
        return 1.0 if materialized else 0.0

    scores = [
        jaccard(materialized[left], materialized[right])
        for left in range(len(materialized))
        for right in range(left + 1, len(materialized))
    ]
    return mean(scores)


def variation(values: Iterable[float]) -> float:
    """Sample standard deviation; fewer than two values have no variation."""
    ordered = list(values)
    if len(ordered) < 2:
        return 0.0
    average = mean(ordered)
    variance = sum((value - average) ** 2 for value in ordered) / (len(ordered) - 1)
    return float(variance**0.5)
