"""Deterministic report finalization and quality scoring.

After the per-candidate :class:`~patchpoc.agents.candidate_pipeline.CandidatePipeline`
produces its assessments and the evidence-report crew writes a
``VulnerabilityReport``, :func:`finalize_result` applies the final evidence gate:
it recomputes CVSS deterministically, downgrades any ``verified``/source-sink claim
not corroborated by tool evidence collected during this run
(:func:`_enforce_tool_provenance`), attaches diagnostics, and records a
completeness :class:`QualityScore` (:func:`score_report`). The score is reported,
not used to drive any re-run loop.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from patchpoc.schemas.models import (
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
    has_source_sink: float = 0.0     # fraction with source_function AND sink_function
    has_root_cause: float = 0.0      # fraction with root_cause > 20 chars
    has_cve_match: bool = False      # at least one finding has cve_id set
    has_verification: float = 0.0    # fraction with verified=True
    has_exploit_prim: float = 0.0    # fraction with non-empty exploitation_primitive
    score: float = 0.0               # composite 0.0–1.0

    def __str__(self) -> str:
        return (
            f"quality={self.score:.2f} "
            f"(findings={self.findings_count}, "
            f"verified={self.has_verification:.0%}, "
            f"exploit_prim={self.has_exploit_prim:.0%}, "
            f"avg_conf={self.avg_confidence:.2f}, "
            f"chains={self.has_call_chains:.0%}, "
            f"src_sink={self.has_source_sink:.0%}, "
            f"root_cause={self.has_root_cause:.0%}, "
            f"cve_match={'✓' if self.has_cve_match else '✗'})"
        )


def score_report(
    report: VulnerabilityReport,
    has_cve: bool = False,
    expected_cve_id: str = "",
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] | None = None,
    static_evidence_ids: frozenset[str] | None = None,
) -> QualityScore:
    """Score a VulnerabilityReport on completeness and evidence quality.

    Weights are designed for both blind and CVE-enriched static analysis. What
    matters is whether the agent:
      1. Actually *verified* the vulnerability (not just labelled the diff)
      2. Traced a CodeQL-supported direct call chain
      3. Provided a substantive root cause explanation

    CVE ID matching is a trivial sanity check (the agent was *told* the CVE)
    so it receives near-zero weight.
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
    qs.has_source_sink = sum(
        1 for f in findings
        if (
            f.source_function
            and f.sink_function
            and _has_supported_call_chain(f)
        )
    ) / len(findings)
    qs.has_root_cause = sum(
        1 for f in findings if len(f.root_cause or "") > 20
    ) / len(findings)
    if expected_cve_id:
        qs.has_cve_match = any(f.cve_id == expected_cve_id for f in findings)
    elif has_cve:
        qs.has_cve_match = any(f.cve_id for f in findings)
    else:
        qs.has_cve_match = False
    qs.has_verification = sum(
        1 for f in findings
        if _has_corroborated_verification(
            f,
            verified_direct_edges,
            static_evidence_ids,
        )
    ) / len(findings)
    qs.has_exploit_prim = sum(
        1 for f in findings
        if f.verified and len(f.exploitation_primitive) > 10
    ) / len(findings)

    w_verify = 0.40     # code + direct-edge corroboration
    w_chains = 0.20     # supported call-chain structure
    w_root = 0.20       # detailed root cause explanation
    w_conf = 0.10       # agent self-assessed confidence
    w_count = 0.10      # having findings at all
    w_cve = 0.00        # CVE correlation never changes static evidence quality

    count_score = min(qs.findings_count / 3.0, 1.0)
    cve_score = 1.0 if qs.has_cve_match else (0.0 if has_cve else 1.0)

    qs.score = (
        w_verify * qs.has_verification
        + w_chains * qs.has_call_chains
        + w_root * qs.has_root_cause
        + w_conf * qs.avg_confidence
        + w_count * count_score
        + w_cve * cve_score
    )
    return qs


def _has_corroborated_verification(
    finding: Any,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] | None = None,
    static_evidence_ids: frozenset[str] | None = None,
) -> bool:
    if not finding.verified or len(finding.verification_evidence) < 40:
        return False
    if not finding.call_chain:
        if len(finding.ordered_evidence) < 2:
            return False
        referenced_ids = {
            step.evidence_id for step in finding.ordered_evidence
        }
        if static_evidence_ids is None:
            return True
        return bool(referenced_ids) and referenced_ids.issubset(static_evidence_ids)
    if len(finding.call_chain) < 2:
        return False
    if len(finding.edge_evidence) != len(finding.call_chain) - 1:
        return False

    expected_pairs = list(zip(finding.call_chain, finding.call_chain[1:]))
    actual_pairs = [(edge.caller, edge.callee) for edge in finding.edge_evidence]
    if actual_pairs != expected_pairs:
        return False
    if any(edge.kind == "inferred" for edge in finding.edge_evidence):
        return False
    if verified_direct_edges is None:
        return True

    direct_pairs = {
        (edge.caller, edge.callee)
        for edge in finding.edge_evidence
        if edge.kind == "direct"
    }
    observed_pairs = {
        (caller, callee)
        for role, caller, _, callee, _ in verified_direct_edges
        if role == "before"
    }
    if not direct_pairs or not direct_pairs.issubset(observed_pairs):
        return False
    try:
        finding_address = int(finding.function_address, 16)
    except ValueError:
        return False
    return any(
        (
            caller == finding.function_name
            and int(caller_address, 16) == finding_address
        )
        or (
            callee == finding.function_name
            and int(callee_address, 16) == finding_address
        )
        for role, caller, caller_address, callee, callee_address
        in verified_direct_edges
        if role == "before"
    )


def _enforce_tool_provenance(
    report: VulnerabilityReport,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]],
    value_flow_functions: frozenset[tuple[str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] | None = None,
) -> tuple[int, int]:
    """Downgrade static claims beyond evidence collected by this pipeline run."""
    path_downgraded = 0
    data_flow_downgraded = 0
    for finding in report.findings:
        if finding.verified and not _has_corroborated_verification(
            finding,
            verified_direct_edges,
            static_evidence_ids,
        ):
            finding.verified = False
            finding.verification_evidence = ""
            path_downgraded += 1

        if finding.source_function or finding.sink_function:
            flow_names = {
                name for role, name, _ in value_flow_functions if role == "before"
            }
            required_flow_names = {finding.function_name}
            if finding.source_function:
                required_flow_names.add(finding.source_function)
            if finding.sink_function:
                required_flow_names.add(finding.sink_function)
            if not required_flow_names.issubset(flow_names):
                data_flow_downgraded += 1
                finding.source_function = None
                finding.sink_function = None

    diagnostics = list(report.analysis_diagnostics)
    diagnostic_codes = {diagnostic.code for diagnostic in diagnostics}

    def add_diagnostic(diagnostic: AnalysisDiagnostic) -> None:
        if diagnostic.code not in diagnostic_codes:
            diagnostics.append(diagnostic)
            diagnostic_codes.add(diagnostic.code)

    if path_downgraded:
        add_diagnostic(AnalysisDiagnostic(
            category=DiagnosticCategory.AGENT_ERROR,
            code="unsupported_static_verification",
            message=(
                "The agent marked findings verified without direct-edge results "
                "supporting every reported static transition."
            ),
        ))
    if data_flow_downgraded:
        add_diagnostic(AnalysisDiagnostic(
            category=DiagnosticCategory.AGENT_ERROR,
            code="unsupported_data_flow_claim",
            message=(
                "The agent labeled call-graph nodes as source or sink without "
                "static value-flow evidence."
            ),
        ))
    report.analysis_diagnostics = diagnostics

    return path_downgraded, data_flow_downgraded


def _has_supported_call_chain(finding: Any) -> bool:
    """Return whether every reported hop has a matching evidence record."""
    if len(finding.call_chain) < 2:
        return False
    if len(finding.edge_evidence) != len(finding.call_chain) - 1:
        return False

    expected_pairs = list(zip(finding.call_chain, finding.call_chain[1:]))
    actual_pairs = [(edge.caller, edge.callee) for edge in finding.edge_evidence]
    return actual_pairs == expected_pairs


def _synchronize_report_cve(report: VulnerabilityReport, cve_id: str) -> None:
    if not cve_id:
        report.cve_id = None
        report.cve_correlation = None
        for finding in report.findings:
            finding.cve_id = None
        return
    report.cve_id = cve_id


def finalize_cvss(report: VulnerabilityReport, *, expected_cve_id: str = "") -> None:
    """Synchronize CVE metadata and deterministically recompute finding scores."""
    from patchpoc.cvss import calculate_cvss31, severity_for_score

    _synchronize_report_cve(report, expected_cve_id)
    for finding in report.findings:
        finding.cvss_estimate = calculate_cvss31(finding.cvss_metrics)
        finding.severity = severity_for_score(finding.cvss_estimate)


def finalize_tool_provenance(
    report: VulnerabilityReport,
    *,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    value_flow_functions: frozenset[tuple[str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] = frozenset(),
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
) -> tuple[int, int]:
    """Enforce static provenance and attach deduplicated tool diagnostics."""
    downgraded = _enforce_tool_provenance(
        report,
        verified_direct_edges,
        value_flow_functions,
        static_evidence_ids,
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
    return downgraded


def finalize_quality(
    report: VulnerabilityReport,
    *,
    expected_cve_id: str = "",
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] = frozenset(),
    acceptance_threshold: float = 0.7,
) -> None:
    """Score a finalized report against its static evidence."""
    quality = score_report(
        report,
        has_cve=bool(expected_cve_id),
        expected_cve_id=expected_cve_id,
        verified_direct_edges=verified_direct_edges,
        static_evidence_ids=static_evidence_ids,
    )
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


def finalize_result(
    result: Any,
    report: VulnerabilityReport,
    *,
    expected_cve_id: str = "",
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    value_flow_functions: frozenset[tuple[str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] = frozenset(),
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
    acceptance_threshold: float = 0.7,
) -> tuple[int, int]:
    """Apply the final evidence gate and synchronize all result representations."""
    finalize_cvss(report, expected_cve_id=expected_cve_id)
    path_downgraded, data_flow_downgraded = finalize_tool_provenance(
        report,
        verified_direct_edges=verified_direct_edges,
        value_flow_functions=value_flow_functions,
        static_evidence_ids=static_evidence_ids,
        tool_diagnostics=tool_diagnostics,
    )
    finalize_quality(
        report,
        expected_cve_id=expected_cve_id,
        verified_direct_edges=verified_direct_edges,
        static_evidence_ids=static_evidence_ids,
        acceptance_threshold=acceptance_threshold,
    )
    synchronize_result(result, report)
    return path_downgraded, data_flow_downgraded
