"""Deterministic report finalization and quality scoring.

After the per-candidate :class:`~vdentify.agents.candidate_pipeline.CandidatePipeline`
produces its assessments and the evidence-report crew writes a
``VulnerabilityReport``, :mod:`vdentify.cli` applies the final evidence gate by
calling this module's entry points in order:

1. :func:`finalize_tool_provenance` — remove any source/sink claim not corroborated
   by tool evidence collected during this run
   (:func:`_enforce_tool_provenance`) and attach deduplicated diagnostics.
2. :func:`finalize_quality` — record a completeness :class:`QualityScore`
   (:func:`score_report`). The score is reported, not used to drive any re-run loop.
3. :func:`synchronize_result` — write the typed report back into every CrewAI result
   representation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vdentify.schemas.models import (
    AnalysisDiagnostic,
    AnalysisQuality,
    DiagnosticCategory,
    VulnerabilityReport,
)

# ── Quality scoring ─────────────────────────────────────────────────

@dataclass
class QualityScore:
    """Quantitative assessment of a VulnerabilityReport's completeness.

    Scoring reflects capabilities available in the static pipeline.
    """

    findings_count: int = 0
    avg_confidence: float = 0.0
    has_call_chains: float = 0.0     # fraction with non-empty call_chain
    has_root_cause: float = 0.0      # fraction with root_cause > 20 chars
    has_static_evidence: float = 0.0 # fraction with structured supporting evidence
    score: float = 0.0               # composite 0.0-1.0


def score_report(
    report: VulnerabilityReport,
) -> QualityScore:
    """Score a VulnerabilityReport on completeness and evidence quality.

    What matters is whether the agent:
      1. Carried structured static evidence for the finding
      2. Traced a supported call chain where one is claimed
      3. Provided a substantive root cause explanation
    """
    qs = QualityScore()
    findings = report.findings or []
    qs.findings_count = len(findings)

    if not findings:
        return qs

    confidences = [f.confidence for f in findings if f.confidence is not None]
    qs.avg_confidence = sum(confidences) / len(confidences) if confidences else 0.0

    qs.has_call_chains = sum(
        1 for f in findings if _has_supported_call_chain(f)
    ) / len(findings)
    qs.has_root_cause = sum(
        1 for f in findings if len(f.root_cause or "") > 20
    ) / len(findings)
    qs.has_static_evidence = sum(
        1 for f in findings if _has_structured_static_evidence(f)
    ) / len(findings)

    w_evidence = 0.40   # structured static evidence
    w_chains = 0.20     # supported call-chain structure
    w_root = 0.20       # detailed root cause explanation
    w_conf = 0.10       # agent self-assessed confidence
    w_count = 0.10      # having findings at all

    count_score = min(qs.findings_count / 3.0, 1.0)

    qs.score = (
        w_evidence * qs.has_static_evidence
        + w_chains * qs.has_call_chains
        + w_root * qs.has_root_cause
        + w_conf * qs.avg_confidence
        + w_count * count_score
    )
    return qs


def _has_structured_static_evidence(finding: Any) -> bool:
    return bool(
        _has_supported_call_chain(finding)
        or len(finding.ordered_evidence) >= 2
        or (
            finding.source_instruction_address
            and finding.sink_instruction_address
        )
    )


def _enforce_tool_provenance(
    report: VulnerabilityReport,
    value_flow_paths: frozenset[tuple[str, str, str, str, str]] = frozenset(),
) -> int:
    """Remove source/sink claims absent from this run's value-flow evidence."""
    data_flow_downgraded = 0
    for finding in report.findings:
        if not (finding.source_function or finding.sink_function):
            continue
        source = finding.source_instruction_address or ""
        sink = finding.sink_instruction_address or ""
        required_path = (
            "before",
            finding.function_name,
            finding.function_address,
            source,
            sink,
        )
        if source and sink and required_path in value_flow_paths:
            continue
        data_flow_downgraded += 1
        finding.source_function = None
        finding.sink_function = None
        finding.source_instruction_address = None
        finding.sink_instruction_address = None

    if data_flow_downgraded:
        diagnostic_codes = {
            diagnostic.code for diagnostic in report.analysis_diagnostics
        }
        if "unsupported_data_flow_claim" not in diagnostic_codes:
            report.analysis_diagnostics.append(AnalysisDiagnostic(
                category=DiagnosticCategory.AGENT_ERROR,
                code="unsupported_data_flow_claim",
                message=(
                    "The agent labeled call-graph nodes as source or sink without "
                    "a matching direct local static value-flow result."
                ),
            ))
    return data_flow_downgraded


def _has_supported_call_chain(finding: Any) -> bool:
    """Return whether every reported hop has a matching evidence record."""
    if len(finding.call_chain) < 2:
        return False
    if len(finding.edge_evidence) != len(finding.call_chain) - 1:
        return False

    expected_pairs = list(zip(finding.call_chain, finding.call_chain[1:], strict=False))
    actual_pairs = [(edge.caller, edge.callee) for edge in finding.edge_evidence]
    return actual_pairs == expected_pairs


def finalize_tool_provenance(
    report: VulnerabilityReport,
    *,
    value_flow_paths: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
) -> int:
    """Enforce static provenance and attach deduplicated tool diagnostics."""
    downgraded = _enforce_tool_provenance(
        report,
        value_flow_paths,
    )
    diagnostic_codes = {diagnostic.code for diagnostic in report.analysis_diagnostics}
    for category, code, message in tool_diagnostics:
        if code in diagnostic_codes:
            continue
        report.analysis_diagnostics.append(AnalysisDiagnostic(
            category=DiagnosticCategory(category),
            code=code,
            message=message,
        ))
        diagnostic_codes.add(code)
    if report.analysis_diagnostics:
        report.analysis_incomplete = True
    return downgraded


def finalize_quality(
    report: VulnerabilityReport,
    *,
    acceptance_threshold: float = 0.7,
) -> None:
    """Score a finalized report against its static evidence."""
    quality = score_report(report)
    report.analysis_quality = AnalysisQuality(
        score=quality.score,
        acceptance_threshold=acceptance_threshold,
        meets_threshold=quality.score >= acceptance_threshold,
    )


def synchronize_result(result: Any, report: VulnerabilityReport) -> None:
    """Update every CrewAI result representation from the typed report."""
    result.pydantic = report
    result.json_dict = report.model_dump(mode="json")
    result.raw = report.model_dump_json()
