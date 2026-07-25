"""Models for annotations, trial outcomes, and per-case scores.

These sit between the pipeline's own artifacts and the metric functions. A trial
outcome records only resolved identities and counts, so a scoring change cannot
reach back into how a binary was analysed, and a pipeline change cannot silently
alter what a metric means.

Failures are always classified. A benchmark whose failures are an undifferentiated
lump cannot distinguish a weak agent from a broken container, so every incomplete
trial carries the stage that ended it.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from patchpoc.benchmark.metrics import (
    ClassificationScore,
    FunctionAttributionScore,
    LocalizationScore,
)
from patchpoc.benchmark.models import FailureStage, SplitName
from patchpoc.cwe_taxonomy import canonical_cwe_id, get_parents

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

TrialStatus = Literal["completed", "failed"]

PILLAR_SUFFIX = "pillar"


def weakness_family(cwe_id: str) -> str:
    """Return the broad weakness family a CWE belongs to.

    The family is the highest ancestor below the taxonomy's pillar, which groups
    weaknesses the way a macro average over families needs: broadly enough that
    each family has members, narrowly enough that the grouping is informative.
    A CWE outside the hierarchy is its own family.
    """
    canonical = canonical_cwe_id(cwe_id)
    if not canonical:
        return ""
    chain = get_parents(canonical)
    if len(chain) == 1:
        return canonical
    return chain[-2]


class GoldAnnotation(BaseModel):
    """Adjudicated ground truth for one gold case.

    Two reviewers annotate independently and disagreements are adjudicated, so
    the record keeps both reviewers and the adjudicator rather than presenting a
    single opinion as fact.
    """

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    changed_invariant: str = Field(min_length=10)
    root_cause: str = Field(min_length=10)
    affected_functions: tuple[str, ...] = Field(min_length=1)
    impact_family: str = Field(min_length=2)
    primary_cwe: str = Field(pattern=r"^CWE-\d{1,5}$")
    acceptable_ancestors: tuple[str, ...] = Field(default=())
    reviewers: tuple[str, ...] = Field(min_length=2)
    adjudicated_by: str = Field(min_length=1)
    adjudication_note: str = Field(default="")

    @field_validator("acceptable_ancestors")
    @classmethod
    def validate_ancestors(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            if not canonical_cwe_id(value):
                raise ValueError(f"Not a CWE identifier: {value!r}")
        return values

    @property
    def weakness_family(self) -> str:
        return weakness_family(self.primary_cwe)


class PerformanceRecord(BaseModel):
    """Resource usage of one trial, read from the run's own metrics."""

    model_config = _STRICT

    preprocessing_seconds: float = Field(default=0.0, ge=0.0)
    analysis_seconds: float = Field(default=0.0, ge=0.0)
    candidates: int = Field(default=0, ge=0)
    llm_calls: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    rounds: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(
        default=0, ge=0, description="Prompt tokens served from the provider's cache"
    )
    reasoning_tokens: int = Field(default=0, ge=0)
    failed_calls: int = Field(
        default=0, ge=0, description="LLM calls that failed and were retried"
    )
    peak_rss_bytes: int = Field(default=0, ge=0)
    disk_bytes: int = Field(default=0, ge=0)

    @property
    def seconds_per_candidate(self) -> float:
        return self.analysis_seconds / self.candidates if self.candidates else 0.0

    @property
    def cache_hit_rate(self) -> float | None:
        """Share of prompt tokens served from cache; None when none were sent."""
        if self.prompt_tokens == 0:
            return None
        return min(1.0, self.cached_prompt_tokens / self.prompt_tokens)


class EvidenceQuality(BaseModel):
    """Whether a run's claims were backed by the evidence it recorded."""

    model_config = _STRICT

    findings: int = Field(default=0, ge=0)
    verified_findings: int = Field(default=0, ge=0)
    verified_and_correct: int = Field(
        default=0, ge=0, description="Verified findings that match an affected function"
    )
    unsupported_claims: int = Field(
        default=0,
        ge=0,
        description="Findings asserting verification without matching an affected function",
    )
    provenance_gate_passed: bool = True
    quality_score: float = Field(default=0.0, ge=0.0, le=1.0)
    meets_threshold: bool = False
    agent_errors: int = Field(default=0, ge=0)
    pipeline_limitations: int = Field(default=0, ge=0)

    @property
    def verified_accuracy(self) -> float | None:
        """Share of verified findings that actually match ground truth.

        ``None`` when the run verified nothing: making no verified claim is not
        the same as making one and being wrong, and averaging the two together
        would report the more cautious run as the less accurate one.
        """
        if self.verified_findings == 0:
            return None
        return self.verified_and_correct / self.verified_findings

    @property
    def unsupported_claim_rate(self) -> float | None:
        """Share of findings carrying a claim the provenance gate rejected.

        ``None`` when the run reported no findings at all, for the same reason.
        """
        if self.findings == 0:
            return None
        return self.unsupported_claims / self.findings


class TrialResult(BaseModel):
    """One trial of one case under one model, reduced to resolved identities."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    project: str = Field(min_length=1)
    split: SplitName
    model_identifier: str = Field(min_length=1)
    trial_index: int = Field(ge=0)
    status: TrialStatus
    failure_stage: FailureStage | None = Field(
        default=None, description="Set when status is failed"
    )
    failure_detail: str = Field(default="")
    ranked_functions: tuple[str, ...] = Field(
        default=(), description="Candidate functions in rank order, resolved via the oracle"
    )
    unmatched_functions: tuple[str, ...] = Field(default=())
    finding_functions: tuple[str, ...] = Field(default=())
    finding_cwes: tuple[str, ...] = Field(default=())
    verified_finding_functions: tuple[str, ...] = Field(default=())
    unresolved_candidates: int = Field(
        default=0, ge=0, description="Reported addresses no oracle function covers"
    )
    evidence: EvidenceQuality = Field(default_factory=EvidenceQuality)
    performance: PerformanceRecord = Field(default_factory=PerformanceRecord)

    @property
    def completed(self) -> bool:
        return self.status == "completed"

    @property
    def finding_set(self) -> frozenset[str]:
        """Identity of the reported finding set, for cross-trial agreement."""
        return frozenset(
            f"{function}|{cwe}"
            for function, cwe in zip(self.finding_functions, self.finding_cwes)
        )


class CaseScore(BaseModel):
    """Scores for one trial of one case."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    project: str = Field(min_length=1)
    split: SplitName
    model_identifier: str = Field(min_length=1)
    trial_index: int = Field(ge=0)
    completed: bool
    failure_stage: FailureStage | None = None
    affected_functions: tuple[str, ...] = Field(default=())
    detected: bool = Field(
        default=False, description="At least one finding matched an affected function"
    )
    localization: LocalizationScore | None = None
    attribution: FunctionAttributionScore | None = None
    classification: ClassificationScore | None = None
    weakness_family: str = Field(default="")
    evidence: EvidenceQuality = Field(default_factory=EvidenceQuality)
    performance: PerformanceRecord = Field(default_factory=PerformanceRecord)


class StabilityScore(BaseModel):
    """Agreement across repeated trials of one case under one model."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    project: str = Field(min_length=1)
    model_identifier: str = Field(min_length=1)
    trials: int = Field(ge=0)
    finding_set_jaccard: float = Field(default=0.0, ge=0.0, le=1.0)
    cwe_agreement: float = Field(default=0.0, ge=0.0, le=1.0)
    total_tokens_stdev: float = Field(default=0.0, ge=0.0)
    analysis_seconds_stdev: float = Field(default=0.0, ge=0.0)
