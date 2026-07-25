"""Turn pipeline artifacts into resolved trial outcomes and per-case scores.

The pipeline analyses stripped binaries, so it reports addresses rather than
names. Every reported address is resolved through the oracle's function ranges
before any metric sees it, which is what makes a score comparable across cases:
two runs are judged on the functions they actually pointed at, not on whatever
placeholder names a disassembler happened to invent.

A function the patch adds exists only in the after binary, and one it removes
only in the before binary, so resolution consults both sides. That is two
distinct binaries, not a guess between two interpretations of one.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from patchpoc.benchmark.metrics import (
    dedupe,
    jaccard,
    score_classification,
    score_function_attribution,
    score_localization,
)
from patchpoc.benchmark.models import FailureStage, SplitName
from patchpoc.benchmark.oracle import BinaryOracle
from patchpoc.benchmark.results import (
    CaseScore,
    EvidenceQuality,
    GoldAnnotation,
    PerformanceRecord,
    StabilityScore,
    TrialResult,
    weakness_family,
)
from patchpoc.benchmark.stats import jaccard_mean_of_pairs, variation
from patchpoc.schemas.models import DiffCheckResult, VulnerabilityReport

logger = logging.getLogger(__name__)

DIFF_CANDIDATES_FILENAME = "diff-candidates.json"
METRICS_FILENAME = "analysis-metrics.json"
REPORT_FILENAME = "report.json"

_PREFIXED_HEX = re.compile(r"0[xX]([0-9a-fA-F]+)$")
_BARE_HEX = re.compile(r"^[0-9a-fA-F]{4,}$")
_MINIMUM_BARE_HEX_DIGITS = 4


class EvaluationError(RuntimeError):
    """Raised when a trial's artifacts cannot be evaluated."""


def parse_address(value: str) -> int | None:
    """Parse a reported address, tolerating disassembler name prefixes.

    Addresses are documented as hex throughout the pipeline, and a stripped
    binary yields placeholder names such as ``sub_401A20``, so the run after the
    last underscore is read as hex.

    A symbolic name whose tail merely looks hexadecimal is not an address:
    reading ``encode`` as ``0xde`` would attribute a finding to whatever
    function happens to cover that address, which is worse than not resolving
    it. Only an explicit ``0x`` form, or a run of at least four hex digits
    occupying a whole name component, counts.
    """
    text = value.strip()
    if not text:
        return None

    explicit = _PREFIXED_HEX.search(text)
    if explicit is not None:
        return int(explicit.group(1), 16)
    if "0x" in text or "0X" in text:
        return None

    candidate = text.rsplit("_", 1)[-1]
    if _BARE_HEX.match(candidate):
        return int(candidate, 16)
    return None


def resolve_function(
    address_text: str, before: BinaryOracle, after: BinaryOracle
) -> str:
    """Resolve a reported address to an oracle function name.

    The before binary is consulted first because it is the side the pipeline
    analyses; the after binary covers functions the patch introduced.
    """
    address = parse_address(address_text)
    if address is None:
        return ""
    return before.function_at(address) or after.function_at(address)


def affected_functions(
    before: BinaryOracle, after: BinaryOracle, annotation: GoldAnnotation | None = None
) -> tuple[str, ...]:
    """Ground-truth affected functions for one case.

    An adjudicated gold annotation wins, because two reviewers can attribute a
    change that the line table alone misplaces, for example when a patched body
    was inlined. Silver cases fall back to the oracle's own attribution.
    """
    if annotation is not None:
        return tuple(sorted(set(annotation.affected_functions)))
    return tuple(sorted(set(before.changed_functions) | set(after.changed_functions)))


def annotation_agreement(
    annotation: GoldAnnotation, before: BinaryOracle, after: BinaryOracle
) -> float:
    """Jaccard agreement between adjudicated and oracle-derived functions.

    Reported as a dataset-quality signal: sustained disagreement means the line
    map, the annotation guidance, or both need review.
    """
    derived = set(before.changed_functions) | set(after.changed_functions)
    return jaccard(annotation.affected_functions, derived)


# --- Artifact loading ---


def load_diff_candidates(path: Path) -> DiffCheckResult:
    """Load the run's deterministic candidate ranking."""
    if not path.is_file():
        raise EvaluationError(f"Candidate ranking not found: {path}")
    try:
        return DiffCheckResult.model_validate_json(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise EvaluationError(f"{path} is not a valid DiffCheckResult: {error}") from error


def load_report(path: Path) -> VulnerabilityReport:
    """Load the run's final report."""
    if not path.is_file():
        raise EvaluationError(f"Report not found: {path}")
    try:
        return VulnerabilityReport.model_validate_json(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise EvaluationError(
            f"{path} is not a valid VulnerabilityReport: {error}"
        ) from error


def load_performance(
    metrics_path: Path,
    *,
    preprocessing_seconds: float = 0.0,
    peak_rss_bytes: int = 0,
    disk_bytes: int = 0,
) -> PerformanceRecord:
    """Read the pipeline's own execution metrics into a performance record."""
    if not metrics_path.is_file():
        return PerformanceRecord(
            preprocessing_seconds=preprocessing_seconds,
            peak_rss_bytes=peak_rss_bytes,
            disk_bytes=disk_bytes,
        )

    try:
        payload = json.loads(metrics_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise EvaluationError(f"{metrics_path} is not readable JSON: {error}") from error

    aggregate = payload.get("aggregate") or {}
    # The pipeline counts LLM calls, cache hits, reasoning tokens, and failed
    # calls process-wide; the per-candidate aggregate does not carry them.
    usage = payload.get("llm_usage") or {}
    return PerformanceRecord(
        preprocessing_seconds=preprocessing_seconds,
        analysis_seconds=float(aggregate.get("wall_elapsed_seconds", 0.0) or 0.0),
        candidates=int(aggregate.get("candidates", 0) or 0),
        rounds=int(aggregate.get("rounds", 0) or 0),
        tool_calls=int(aggregate.get("tool_calls", 0) or 0),
        llm_calls=int(usage.get("calls", 0) or aggregate.get("rounds", 0) or 0),
        prompt_tokens=int(
            usage.get("prompt_tokens", 0) or aggregate.get("prompt_tokens", 0) or 0
        ),
        completion_tokens=int(
            usage.get("completion_tokens", 0)
            or aggregate.get("completion_tokens", 0)
            or 0
        ),
        total_tokens=int(
            usage.get("total_tokens", 0) or aggregate.get("total_tokens", 0) or 0
        ),
        cached_prompt_tokens=int(usage.get("cached_prompt_tokens", 0) or 0),
        reasoning_tokens=int(usage.get("reasoning_tokens", 0) or 0),
        failed_calls=int(usage.get("failed_calls", 0) or 0),
        peak_rss_bytes=peak_rss_bytes,
        disk_bytes=disk_bytes,
    )


# --- Trial reduction ---


def ranked_functions(
    candidates: DiffCheckResult, before: BinaryOracle, after: BinaryOracle
) -> tuple[tuple[str, ...], int]:
    """Resolve the candidate ranking to function names; also count unresolved ones."""
    resolved: list[str] = []
    unresolved = 0
    for candidate in candidates.candidate_functions:
        name = resolve_function(candidate.primary_address, before, after) or (
            resolve_function(candidate.secondary_address, before, after)
        )
        if name:
            resolved.append(name)
        else:
            unresolved += 1
    return tuple(resolved), unresolved


def unmatched_function_names(
    candidates: DiffCheckResult, before: BinaryOracle, after: BinaryOracle
) -> tuple[str, ...]:
    """Resolve the run's unmatched-function list to oracle function names."""
    resolved = [
        resolve_function(entry.address, before, after)
        for entry in candidates.unmatched_functions
    ]
    return dedupe(resolved)


def evidence_quality(
    report: VulnerabilityReport,
    finding_functions: Sequence[str],
    affected: Iterable[str],
) -> EvidenceQuality:
    """Summarize how well a report's assertions were backed by its evidence.

    A downgraded claim is visible in the artifact itself: the provenance gate
    clears ``verified`` but leaves the verification prose behind, so a finding
    carrying that prose while unverified is a claim the gate rejected.
    """
    targets = set(affected)
    verified_flags = [finding.verified for finding in report.findings]
    verified_and_correct = sum(
        1
        for finding, name in zip(report.findings, finding_functions)
        if finding.verified and name in targets
    )
    unsupported = sum(
        1
        for finding in report.findings
        if not finding.verified and finding.verification_evidence.strip()
    )
    agent_errors = sum(
        1
        for diagnostic in report.analysis_diagnostics
        if diagnostic.category.value == "agent_error"
    )
    pipeline_limitations = sum(
        1
        for diagnostic in report.analysis_diagnostics
        if diagnostic.category.value == "pipeline_limitation"
    )
    quality = report.analysis_quality

    return EvidenceQuality(
        findings=len(report.findings),
        verified_findings=sum(verified_flags),
        verified_and_correct=verified_and_correct,
        unsupported_claims=unsupported,
        provenance_gate_passed=agent_errors == 0,
        quality_score=quality.score if quality is not None else 0.0,
        meets_threshold=quality.meets_threshold if quality is not None else False,
        agent_errors=agent_errors,
        pipeline_limitations=pipeline_limitations,
    )


def build_trial_result(
    *,
    case_id: str,
    project: str,
    split: SplitName,
    model_identifier: str,
    trial_index: int,
    before: BinaryOracle,
    after: BinaryOracle,
    candidates: DiffCheckResult,
    report: VulnerabilityReport,
    performance: PerformanceRecord,
    annotation: GoldAnnotation | None = None,
) -> TrialResult:
    """Reduce one completed trial's artifacts to resolved identities."""
    ranked, unresolved = ranked_functions(candidates, before, after)
    finding_names = [
        resolve_function(finding.function_address, before, after)
        for finding in report.findings
    ]
    targets = affected_functions(before, after, annotation)

    return TrialResult(
        case_id=case_id,
        project=project,
        split=split,
        model_identifier=model_identifier,
        trial_index=trial_index,
        status="completed",
        ranked_functions=ranked,
        unmatched_functions=unmatched_function_names(candidates, before, after),
        finding_functions=tuple(finding_names),
        finding_cwes=tuple(finding.cwe_id for finding in report.findings),
        verified_finding_functions=tuple(
            name
            for finding, name in zip(report.findings, finding_names)
            if finding.verified
        ),
        unresolved_candidates=unresolved,
        evidence=evidence_quality(report, finding_names, targets),
        performance=performance,
    )


def failed_trial(
    *,
    case_id: str,
    project: str,
    split: SplitName,
    model_identifier: str,
    trial_index: int,
    stage: FailureStage,
    detail: str,
    performance: PerformanceRecord | None = None,
) -> TrialResult:
    """Record a trial that did not produce a scorable report.

    Failures are never silently dropped: an unclassified failure would make a
    weak agent and a broken container indistinguishable in the aggregate.
    """
    return TrialResult(
        case_id=case_id,
        project=project,
        split=split,
        model_identifier=model_identifier,
        trial_index=trial_index,
        status="failed",
        failure_stage=stage,
        failure_detail=detail,
        performance=performance or PerformanceRecord(),
    )


# --- Scoring ---


def score_trial(
    trial: TrialResult,
    affected: Sequence[str],
    annotation: GoldAnnotation | None = None,
) -> CaseScore:
    """Score one trial against its case's ground truth."""
    if not trial.completed:
        return CaseScore(
            case_id=trial.case_id,
            project=trial.project,
            split=trial.split,
            model_identifier=trial.model_identifier,
            trial_index=trial.trial_index,
            completed=False,
            failure_stage=trial.failure_stage,
            affected_functions=tuple(affected),
            evidence=trial.evidence,
            performance=trial.performance,
        )

    targets = set(affected)
    localization = score_localization(
        trial.ranked_functions, targets, trial.unmatched_functions
    )
    attribution = score_function_attribution(trial.finding_functions, targets)
    classification = (
        score_classification(
            trial.finding_cwes,
            annotation.primary_cwe,
            annotation.acceptable_ancestors,
        )
        if annotation is not None
        else None
    )

    return CaseScore(
        case_id=trial.case_id,
        project=trial.project,
        split=trial.split,
        model_identifier=trial.model_identifier,
        trial_index=trial.trial_index,
        completed=True,
        affected_functions=tuple(affected),
        detected=attribution.matched > 0,
        localization=localization,
        attribution=attribution,
        classification=classification,
        weakness_family=(
            weakness_family(annotation.primary_cwe) if annotation is not None else ""
        ),
        evidence=trial.evidence,
        performance=trial.performance,
    )


def score_stability(trials: Sequence[TrialResult]) -> StabilityScore:
    """Measure agreement across repeated trials of one case under one model."""
    if not trials:
        raise EvaluationError("Stability needs at least one trial")

    case_ids = {trial.case_id for trial in trials}
    models = {trial.model_identifier for trial in trials}
    if len(case_ids) != 1 or len(models) != 1:
        raise EvaluationError(
            "Stability compares repeated trials of one case under one model"
        )

    completed = [trial for trial in trials if trial.completed]
    finding_sets = [trial.finding_set for trial in completed]
    cwe_sets = [frozenset(trial.finding_cwes) for trial in completed]

    return StabilityScore(
        case_id=trials[0].case_id,
        project=trials[0].project,
        model_identifier=trials[0].model_identifier,
        trials=len(trials),
        finding_set_jaccard=jaccard_mean_of_pairs(finding_sets),
        cwe_agreement=jaccard_mean_of_pairs(cwe_sets),
        total_tokens_stdev=variation(
            float(trial.performance.total_tokens) for trial in completed
        ),
        analysis_seconds_stdev=variation(
            trial.performance.analysis_seconds for trial in completed
        ),
    )
