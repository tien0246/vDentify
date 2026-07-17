"""Deterministic CVSS 3.1 base-score calculation."""

from __future__ import annotations

import math

from patchpoc.schemas.models import CVSS31Metrics, SeverityLevel


def _round_up(value: float) -> float:
    return math.ceil(value * 10.0) / 10.0


def calculate_cvss31(metrics: CVSS31Metrics) -> float:
    """Calculate a CVSS 3.1 base score from validated metrics."""
    attack_vector = {
        "network": 0.85,
        "adjacent": 0.62,
        "local": 0.55,
        "physical": 0.20,
    }[metrics.attack_vector]
    attack_complexity = {"low": 0.77, "high": 0.44}[metrics.attack_complexity]
    privileges_required = {
        "unchanged": {"none": 0.85, "low": 0.62, "high": 0.27},
        "changed": {"none": 0.85, "low": 0.68, "high": 0.50},
    }[metrics.scope][metrics.privileges_required]
    user_interaction = {"none": 0.85, "required": 0.62}[metrics.user_interaction]
    impact_weight = {"none": 0.0, "low": 0.22, "high": 0.56}
    impact_subscore = 1.0 - (
        (1.0 - impact_weight[metrics.confidentiality])
        * (1.0 - impact_weight[metrics.integrity])
        * (1.0 - impact_weight[metrics.availability])
    )
    if metrics.scope == "unchanged":
        impact = 6.42 * impact_subscore
    else:
        impact = (
            7.52 * (impact_subscore - 0.029)
            - 3.25 * (impact_subscore - 0.02) ** 15
        )
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22
        * attack_vector
        * attack_complexity
        * privileges_required
        * user_interaction
    )
    if metrics.scope == "unchanged":
        return _round_up(min(impact + exploitability, 10.0))
    return _round_up(min(1.08 * (impact + exploitability), 10.0))


def severity_for_score(score: float) -> SeverityLevel:
    """Map a CVSS base score to its standard qualitative severity."""
    if score == 0.0:
        return SeverityLevel.INFO
    if score <= 3.9:
        return SeverityLevel.LOW
    if score <= 6.9:
        return SeverityLevel.MEDIUM
    if score <= 8.9:
        return SeverityLevel.HIGH
    return SeverityLevel.CRITICAL
