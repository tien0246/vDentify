"""Aggregation and rendering of benchmark results.

Every headline metric is reported as a macro average over projects first and a
micro average over cases second, each with a bootstrap 95% interval. Two
measures are deliberately absent and say so in the output:

* CVSS is not scored. An OSS-Fuzz crash label carries no threat model, so there
  is nothing to score a severity vector against.
* Case-level precision and false-positive rate are not reported. This dataset
  contains only positive security patches, so a precision figure computed over
  it would describe the dataset, not the system.

Failures are always attributed to a stage. An aggregate that hides whether a
run failed in the dataset, the build, the pipeline, the agent, or the
infrastructure cannot be acted on.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, Field

from patchpoc.benchmark.metrics import macro_f1
from patchpoc.benchmark.provenance import Provenance
from patchpoc.benchmark.results import CaseScore, StabilityScore, weakness_family
from patchpoc.benchmark.stats import (
    Aggregate,
    DEFAULT_BOOTSTRAP_SAMPLES,
    DEFAULT_CONFIDENCE,
    DEFAULT_SEED,
    aggregate_metric,
    rate,
)

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

# A class with fewer observations than this cannot yield a meaningful F1 -- at
# one observation the value can only be 0.0 or 1.0 -- so it is excluded from the
# macro average and reported separately rather than silently averaged in.
MINIMUM_CLASS_SUPPORT = 10

NOT_SCORED = (
    "cvss: an OSS-Fuzz crash label provides no threat model to score a severity "
    "vector against",
    "case-level precision and false-positive rate: this dataset contains only "
    "positive security patches",
)


class DatasetSummary(BaseModel):
    """Dataset and build yield, independent of any model's behaviour."""

    model_config = _STRICT

    arvo_release: str = Field(default="")
    arvo_db_sha256: str = Field(default="")
    input_records: int = Field(default=0, ge=0)
    qualified_cases: int = Field(default=0, ge=0)
    qualification_yield: float = Field(default=0.0, ge=0.0, le=1.0)
    build_attempted: int = Field(default=0, ge=0)
    build_succeeded: int = Field(default=0, ge=0)
    patch_in_binary: int = Field(default=0, ge=0)
    preprocessing_succeeded: int = Field(default=0, ge=0)
    rejections_by_reason: dict[str, int] = Field(default_factory=dict)

    @property
    def build_success_rate(self) -> float:
        return rate(self.build_succeeded, self.build_attempted)

    @property
    def patch_in_binary_rate(self) -> float:
        return rate(self.patch_in_binary, self.build_succeeded)

    @property
    def preprocessing_success_rate(self) -> float:
        return rate(self.preprocessing_succeeded, self.build_succeeded)


class BenchmarkReport(BaseModel):
    """One model's results on one split, aggregated and bounded."""

    model_config = _STRICT

    split: str = Field(min_length=1)
    model_identifier: str = Field(min_length=1)
    cases: int = Field(ge=0)
    trials: int = Field(ge=0)
    completed_trials: int = Field(ge=0)
    projects: int = Field(ge=0)
    dataset: DatasetSummary = Field(default_factory=DatasetSummary)
    localization: tuple[Aggregate, ...] = Field(default=())
    findings: tuple[Aggregate, ...] = Field(default=())
    classification: tuple[Aggregate, ...] = Field(default=())
    classification_by_family: MacroF1Result | None = None
    classification_by_project: MacroF1Result | None = None
    evidence: tuple[Aggregate, ...] = Field(default=())
    performance: tuple[Aggregate, ...] = Field(default=())
    stability: tuple[Aggregate, ...] = Field(default=())
    failures_by_stage: dict[str, int] = Field(default_factory=dict)
    not_scored: tuple[str, ...] = Field(default=NOT_SCORED)
    provenance: Provenance | None = None


def _collect(
    scores: Sequence[CaseScore], extract
) -> dict[str, list[float]]:
    """Group ``extract(score)`` by project, skipping trials with no value."""
    grouped: dict[str, list[float]] = {}
    for score in scores:
        value = extract(score)
        if value is None:
            continue
        grouped.setdefault(score.project, []).append(float(value))
    return grouped


def _aggregate(
    name: str,
    scores: Sequence[CaseScore],
    extract,
    *,
    confidence: float,
    resamples: int,
    seed: int,
) -> Aggregate:
    return aggregate_metric(
        name,
        _collect(scores, extract),
        confidence=confidence,
        resamples=resamples,
        seed=seed,
    )


class ClassGroup(BaseModel):
    """Per-class classification result and the support behind it."""

    model_config = _STRICT

    name: str = Field(min_length=1)
    support: int = Field(ge=0, description="Trials whose expected class is this one")
    true_positives: int = Field(ge=0)
    false_positives: int = Field(ge=0)
    false_negatives: int = Field(ge=0)
    f1: float = Field(ge=0.0, le=1.0)
    reported: bool = Field(description="Whether the class met the support floor")


class MacroF1Result(BaseModel):
    """Macro F1 restricted to classes with enough support to measure.

    A class with one observation cannot yield a meaningful F1: the value can only
    be 0.0 or 1.0, and averaging such classes in reports the sampling of the
    dataset rather than the behaviour of the system. Classes below the floor are
    therefore excluded from the macro average and reported separately, pooled,
    with their names and support, so the scope of the headline number is visible
    instead of implied.
    """

    model_config = _STRICT

    grouped_by: str = Field(pattern=r"^(family|project)$")
    minimum_support: int = Field(ge=1)
    macro_f1: float = Field(ge=0.0, le=1.0)
    reported_classes: int = Field(ge=0)
    excluded_classes: tuple[str, ...] = Field(default=())
    excluded_support: int = Field(ge=0)
    pooled_f1_below_floor: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="One F1 over every below-floor class combined",
    )
    groups: tuple[ClassGroup, ...] = Field(default=())

    @property
    def measurable(self) -> bool:
        """Whether any class had enough support for the macro average to mean anything."""
        return self.reported_classes > 0


def _f1(true_positive: int, false_positive: int, false_negative: int) -> float:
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
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


def classification_macro_f1(
    scores: Iterable[CaseScore],
    by: str,
    *,
    minimum_support: int = MINIMUM_CLASS_SUPPORT,
) -> MacroF1Result:
    """Macro F1 of CWE classification, grouped by weakness family or by project.

    Each group is one class. A trial contributes a true positive when its best
    reported CWE lands in the group's expected family, and otherwise a false
    negative for the expected group and a false positive for the group it
    predicted instead.

    Only classes with at least ``minimum_support`` expected observations enter
    the macro average; the rest are pooled and reported separately.
    """
    if by not in ("family", "project"):
        raise ValueError(f"by must be family or project, got {by!r}")
    if minimum_support < 1:
        raise ValueError(f"minimum_support must be at least 1, got {minimum_support}")

    counts: dict[str, list[int]] = {}

    def bucket(key: str) -> list[int]:
        return counts.setdefault(key, [0, 0, 0])

    for score in scores:
        classification = score.classification
        if classification is None or not classification.expected_cwe:
            continue

        expected_family = weakness_family(classification.expected_cwe)
        expected_group = expected_family if by == "family" else score.project
        predicted_families = {
            weakness_family(cwe) for cwe in classification.reported_cwes
        }

        if expected_family in predicted_families:
            bucket(expected_group)[0] += 1
            continue

        bucket(expected_group)[2] += 1
        if by == "family":
            for predicted in sorted(predicted_families):
                if predicted:
                    bucket(predicted)[1] += 1
        else:
            bucket(expected_group)[1] += 1

    groups: list[ClassGroup] = []
    qualifying: dict[str, tuple[int, int, int]] = {}
    below: list[tuple[int, int, int]] = []

    for name, (true_positive, false_positive, false_negative) in sorted(counts.items()):
        support = true_positive + false_negative
        if support == 0:
            # A class that was only ever predicted, never expected, is not a
            # class of this dataset. The mistake is already counted as a false
            # negative against the class that should have been predicted, so
            # listing a phantom class here would only obscure the real ones.
            continue
        reported = support >= minimum_support
        groups.append(
            ClassGroup(
                name=name,
                support=support,
                true_positives=true_positive,
                false_positives=false_positive,
                false_negatives=false_negative,
                f1=_f1(true_positive, false_positive, false_negative),
                reported=reported,
            )
        )
        if reported:
            qualifying[name] = (true_positive, false_positive, false_negative)
        else:
            below.append((true_positive, false_positive, false_negative))

    pooled = (
        _f1(
            sum(entry[0] for entry in below),
            sum(entry[1] for entry in below),
            sum(entry[2] for entry in below),
        )
        if below
        else 0.0
    )

    return MacroF1Result(
        grouped_by=by,
        minimum_support=minimum_support,
        macro_f1=macro_f1(qualifying),
        reported_classes=len(qualifying),
        excluded_classes=tuple(
            group.name for group in groups if not group.reported
        ),
        excluded_support=sum(group.support for group in groups if not group.reported),
        pooled_f1_below_floor=pooled,
        groups=tuple(groups),
    )


def build_report(
    *,
    split: str,
    model_identifier: str,
    scores: Sequence[CaseScore],
    stability: Sequence[StabilityScore] = (),
    dataset: DatasetSummary | None = None,
    provenance: Provenance | None = None,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = DEFAULT_BOOTSTRAP_SAMPLES,
    seed: int = DEFAULT_SEED,
    minimum_class_support: int = MINIMUM_CLASS_SUPPORT,
) -> BenchmarkReport:
    """Aggregate per-trial scores into one reportable result."""
    completed = [score for score in scores if score.completed]
    failures: dict[str, int] = {}
    for score in scores:
        if score.completed:
            continue
        stage = score.failure_stage or "unclassified"
        failures[stage] = failures.get(stage, 0) + 1

    def aggregate(name: str, extract, source: Sequence[CaseScore] = ()) -> Aggregate:
        return _aggregate(
            name,
            source or completed,
            extract,
            confidence=confidence,
            resamples=resamples,
            seed=seed,
        )

    localization = tuple(
        aggregate(name, extract)
        for name, extract in (
            ("recall@1", lambda s: s.localization.recall_at_1 if s.localization else None),
            ("recall@5", lambda s: s.localization.recall_at_5 if s.localization else None),
            ("recall@10", lambda s: s.localization.recall_at_10 if s.localization else None),
            ("mrr", lambda s: s.localization.reciprocal_rank if s.localization else None),
            ("ndcg@10", lambda s: s.localization.ndcg_at_10 if s.localization else None),
            # Undefined for a run that missed nothing, so those trials are
            # absent from this aggregate rather than counted as zero.
            (
                "unmatched-hit-rate",
                lambda s: s.localization.unmatched_hit_rate if s.localization else None,
            ),
        )
    )

    findings = tuple(
        aggregate(name, extract)
        for name, extract in (
            ("detection-recall", lambda s: 1.0 if s.detected else 0.0),
            ("function-precision", lambda s: s.attribution.precision if s.attribution else None),
            ("function-recall", lambda s: s.attribution.recall if s.attribution else None),
            ("function-f1", lambda s: s.attribution.f1 if s.attribution else None),
        )
    )

    classification = tuple(
        aggregate(name, extract)
        for name, extract in (
            (
                "cwe-exact",
                lambda s: (1.0 if s.classification.exact else 0.0)
                if s.classification
                else None,
            ),
            (
                "cwe-accepted",
                lambda s: (1.0 if s.classification.accepted else 0.0)
                if s.classification
                else None,
            ),
            (
                "cwe-hierarchy-score",
                lambda s: s.classification.hierarchy_score if s.classification else None,
            ),
        )
    )

    evidence = tuple(
        aggregate(name, extract)
        for name, extract in (
            ("verified-finding-accuracy", lambda s: s.evidence.verified_accuracy),
            (
                "provenance-gate-pass-rate",
                lambda s: 1.0 if s.evidence.provenance_gate_passed else 0.0,
            ),
            ("unsupported-claim-rate", lambda s: s.evidence.unsupported_claim_rate),
            ("agent-error-rate", lambda s: 1.0 if s.evidence.agent_errors else 0.0),
            (
                "pipeline-limitation-rate",
                lambda s: 1.0 if s.evidence.pipeline_limitations else 0.0,
            ),
            ("quality-score", lambda s: s.evidence.quality_score),
        )
    )

    performance = tuple(
        aggregate(name, extract)
        for name, extract in (
            ("preprocessing-seconds", lambda s: s.performance.preprocessing_seconds),
            ("analysis-seconds", lambda s: s.performance.analysis_seconds),
            ("seconds-per-candidate", lambda s: s.performance.seconds_per_candidate),
            ("llm-calls", lambda s: float(s.performance.llm_calls)),
            ("tool-calls", lambda s: float(s.performance.tool_calls)),
            ("prompt-tokens", lambda s: float(s.performance.prompt_tokens)),
            ("completion-tokens", lambda s: float(s.performance.completion_tokens)),
            ("total-tokens", lambda s: float(s.performance.total_tokens)),
            ("cached-prompt-tokens", lambda s: float(s.performance.cached_prompt_tokens)),
            ("reasoning-tokens", lambda s: float(s.performance.reasoning_tokens)),
            ("cache-hit-rate", lambda s: s.performance.cache_hit_rate),
            ("failed-llm-calls", lambda s: float(s.performance.failed_calls)),
            ("host-peak-rss-bytes", lambda s: float(s.performance.peak_rss_bytes)),
            ("disk-bytes", lambda s: float(s.performance.disk_bytes)),
        )
    )

    stability_groups: dict[str, dict[str, list[float]]] = {
        "finding-set-jaccard": {},
        "cwe-agreement": {},
        "total-tokens-stdev": {},
        "analysis-seconds-stdev": {},
    }
    for entry in stability:
        stability_groups["finding-set-jaccard"].setdefault(entry.project, []).append(
            entry.finding_set_jaccard
        )
        stability_groups["cwe-agreement"].setdefault(entry.project, []).append(
            entry.cwe_agreement
        )
        stability_groups["total-tokens-stdev"].setdefault(entry.project, []).append(
            entry.total_tokens_stdev
        )
        stability_groups["analysis-seconds-stdev"].setdefault(entry.project, []).append(
            entry.analysis_seconds_stdev
        )
    stability_aggregates = tuple(
        aggregate_metric(
            name, groups, confidence=confidence, resamples=resamples, seed=seed
        )
        for name, groups in stability_groups.items()
    )

    return BenchmarkReport(
        split=split,
        model_identifier=model_identifier,
        cases=len({score.case_id for score in scores}),
        trials=len(scores),
        completed_trials=len(completed),
        projects=len({score.project for score in scores}),
        dataset=dataset or DatasetSummary(),
        localization=localization,
        findings=findings,
        classification=classification,
        classification_by_family=classification_macro_f1(
            completed, "family", minimum_support=minimum_class_support
        ),
        classification_by_project=classification_macro_f1(
            completed, "project", minimum_support=minimum_class_support
        ),
        evidence=evidence,
        performance=performance,
        stability=stability_aggregates,
        failures_by_stage=dict(sorted(failures.items())),
        provenance=provenance,
    )


# --- Rendering ---


def _format_interval(aggregate: Aggregate) -> str:
    macro = aggregate.macro
    micro = aggregate.micro
    return (
        f"{macro.point:>10.4f} [{macro.lower:.4f}, {macro.upper:.4f}]"
        f"   {micro.point:>10.4f} [{micro.lower:.4f}, {micro.upper:.4f}]"
    )


def _section(title: str, aggregates: Sequence[Aggregate]) -> list[str]:
    if not aggregates:
        return []
    lines = [
        "",
        title,
        "-" * len(title),
        f"{'metric':<28}{'macro (by project)':<32}{'micro (by case)'}",
    ]
    lines.extend(
        f"{aggregate.name:<28}{_format_interval(aggregate)}" for aggregate in aggregates
    )
    return lines


def _macro_f1_section(result: MacroF1Result | None) -> list[str]:
    """Render a macro F1 result, always stating what it does and does not cover."""
    if result is None:
        return []

    label = "weakness family" if result.grouped_by == "family" else "project"
    title = f"CWE macro-F1 by {label}"
    lines = ["", title, "-" * len(title)]

    if not result.measurable:
        lines.append(
            f"not measurable: no {label} reached {result.minimum_support} cases"
        )
    else:
        lines.append(
            f"macro-F1 {result.macro_f1:.4f} over {result.reported_classes} "
            f"{label}(s) with >= {result.minimum_support} cases"
        )

    reported = [group for group in result.groups if group.reported]
    if reported:
        lines.append("")
        lines.append(f"  {'class':<34}{'n':>6}{'F1':>10}")
        lines.extend(
            f"  {group.name:<34}{group.support:>6}{group.f1:>10.4f}"
            for group in sorted(reported, key=lambda entry: -entry.support)
        )

    if result.excluded_classes:
        # Named rather than summarised: a reader must be able to see which parts
        # of the taxonomy the headline number does not cover.
        lines.append("")
        lines.append(
            f"  excluded from the macro average ({len(result.excluded_classes)} "
            f"{label}(s), {result.excluded_support} cases, below "
            f"{result.minimum_support}):"
        )
        lines.extend(
            f"    {group.name:<32}{group.support:>6}"
            for group in sorted(
                (entry for entry in result.groups if not entry.reported),
                key=lambda entry: -entry.support,
            )
        )
        lines.append(
            f"  pooled F1 over those {label}(s): "
            f"{result.pooled_f1_below_floor:.4f}"
        )

    return lines


def render_report(report: BenchmarkReport) -> str:
    """Render a benchmark report as plain text, macro average first."""
    dataset = report.dataset
    lines = [
        f"PatchPOC benchmark - split={report.split} model={report.model_identifier}",
        "=" * 72,
        f"cases {report.cases}  trials {report.trials}  "
        f"completed {report.completed_trials}  projects {report.projects}",
        "",
        "Dataset and build",
        "-----------------",
        f"ARVO release            {dataset.arvo_release or 'n/a'}",
        f"input records           {dataset.input_records}",
        f"qualified cases         {dataset.qualified_cases}",
        f"qualification yield     {dataset.qualification_yield:.4f}",
        f"build success rate      {dataset.build_success_rate:.4f} "
        f"({dataset.build_succeeded}/{dataset.build_attempted})",
        f"patch-in-binary rate    {dataset.patch_in_binary_rate:.4f} "
        f"({dataset.patch_in_binary}/{dataset.build_succeeded})",
        f"preprocessing success   {dataset.preprocessing_success_rate:.4f} "
        f"({dataset.preprocessing_succeeded}/{dataset.build_succeeded})",
    ]

    lines.extend(_section("Localization", report.localization))
    lines.extend(_section("Findings", report.findings))
    lines.extend(_section("Classification", report.classification))
    lines.extend(_macro_f1_section(report.classification_by_family))
    lines.extend(_macro_f1_section(report.classification_by_project))
    lines.extend(_section("Evidence quality", report.evidence))
    lines.extend(_section("Performance", report.performance))
    lines.extend(_section("Stability across trials", report.stability))

    if report.failures_by_stage:
        lines.extend(["", "Failures by stage", "-----------------"])
        lines.extend(
            f"{stage:<20}{count}" for stage, count in report.failures_by_stage.items()
        )

    lines.extend(["", "Not scored", "----------"])
    lines.extend(f"- {reason}" for reason in report.not_scored)

    if report.provenance is not None:
        lines.extend(
            [
                "",
                "Provenance",
                "----------",
                f"patchpoc commit   {report.provenance.patchpoc_commit}"
                f"{' (dirty)' if report.provenance.patchpoc_dirty else ''}",
                f"config finger     {report.provenance.config_fingerprint or 'n/a'}",
                f"created at        {report.provenance.created_at}",
            ]
        )

    return "\n".join(lines) + "\n"
