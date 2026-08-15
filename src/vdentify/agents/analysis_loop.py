"""Deterministic report finalization and quality scoring.

After the per-candidate :class:`~vdentify.agents.candidate_pipeline.CandidatePipeline`
produces its assessments and the evidence-report crew writes a
``VulnerabilityReport``, :mod:`vdentify.cli` applies the final evidence gate by
calling this module's entry points in order:

1. :func:`finalize_cvss` — recompute every finding's score from its agent-selected
   :class:`~vdentify.schemas.models.CVSS31Metrics`.
2. :func:`finalize_tool_provenance` — downgrade any ``verified`` or source/sink claim
   not corroborated by tool evidence collected during this run
   (:func:`_enforce_tool_provenance`) and attach deduplicated diagnostics.
3. :func:`finalize_quality` — record a completeness :class:`QualityScore`
   (:func:`score_report`). The score is reported, not used to drive any re-run loop.
4. :func:`synchronize_result` — write the typed report back into every CrewAI result
   representation.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from vdentify.schemas.models import (
    MIN_VERIFICATION_EVIDENCE_CHARS,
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
    has_verification: float = 0.0    # fraction with verified=True
    score: float = 0.0               # composite 0.0-1.0


def score_report(
    report: VulnerabilityReport,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] | None = None,
    static_evidence_ids: frozenset[str] | None = None,
) -> QualityScore:
    """Score a VulnerabilityReport on completeness and evidence quality.

    What matters is whether the agent:
      1. Actually *verified* the vulnerability (not just labelled the diff)
      2. Traced a CodeQL-supported direct call chain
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
    qs.has_verification = sum(
        1 for f in findings
        if _has_corroborated_verification(
            f,
            verified_direct_edges,
            static_evidence_ids,
        )
    ) / len(findings)

    w_verify = 0.40     # code + direct-edge corroboration
    w_chains = 0.20     # supported call-chain structure
    w_root = 0.20       # detailed root cause explanation
    w_conf = 0.10       # agent self-assessed confidence
    w_count = 0.10      # having findings at all

    count_score = min(qs.findings_count / 3.0, 1.0)

    qs.score = (
        w_verify * qs.has_verification
        + w_chains * qs.has_call_chains
        + w_root * qs.has_root_cause
        + w_conf * qs.avg_confidence
        + w_count * count_score
    )
    return qs


def _has_corroborated_verification(
    finding: Any,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] | None = None,
    static_evidence_ids: frozenset[str] | None = None,
) -> bool:
    if (
        not finding.verified
        or len(finding.verification_evidence) < MIN_VERIFICATION_EVIDENCE_CHARS
    ):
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
    if not _has_supported_call_chain(finding):
        return False
    # Only a direct transition can be corroborated here: the provenance this
    # compares against is recorded call edges. `inferred` was rejected and the
    # other indirect kinds were not, so a chain of A -> B direct (verified) and
    # B -> C callback (unverified) passed as corroborated while the step that
    # completed it rested on the model's reading alone.
    if any(edge.kind != "direct" for edge in finding.edge_evidence):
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
    value_flow_paths: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] | None = None,
) -> tuple[int, int]:
    """Downgrade static claims beyond evidence collected by this pipeline run."""
    path_downgraded = 0
    data_flow_downgraded = 0
    for finding in report.findings:
        # The flow claim is settled first. Judging `verified` before stripping it
        # left the two disagreeing: the finding kept verified=True and a
        # verification_evidence sentence describing a value reaching a write,
        # while the source and sink that sentence refers to had just been removed
        # for having no recorded flow.
        flow_withdrawn = False
        if finding.source_function or finding.sink_function:
            source = finding.source_instruction_address or ""
            sink = finding.sink_instruction_address or ""
            required_path = (
                "before",
                finding.function_name,
                finding.function_address,
                source,
                sink,
            )
            if not source or not sink or required_path not in value_flow_paths:
                data_flow_downgraded += 1
                flow_withdrawn = True
                finding.source_function = None
                finding.sink_function = None
                finding.source_instruction_address = None
                finding.sink_instruction_address = None

        if finding.verified and (
            flow_withdrawn
            or not _has_corroborated_verification(
                finding,
                verified_direct_edges,
                static_evidence_ids,
            )
        ):
            finding.verified = False
            finding.verification_evidence = ""
            path_downgraded += 1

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
                "a matching direct local static value-flow result."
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

    expected_pairs = list(zip(finding.call_chain, finding.call_chain[1:], strict=False))
    actual_pairs = [(edge.caller, edge.callee) for edge in finding.edge_evidence]
    return actual_pairs == expected_pairs


def recompute_finding_scores(findings: Iterable[Any]) -> None:
    """Deterministically recompute CVSS score and severity for each finding.

    Shared by report finalization (:func:`finalize_cvss`) and the per-candidate
    pipeline, so a single implementation defines the CVSS contract.
    """
    from vdentify.cvss import calculate_cvss31, severity_for_score

    for finding in findings:
        finding.cvss_estimate = calculate_cvss31(finding.cvss_metrics)
        finding.severity = severity_for_score(finding.cvss_estimate)


def finalize_cvss(report: VulnerabilityReport) -> None:
    """Deterministically recompute finding scores."""
    recompute_finding_scores(report.findings)


def finalize_tool_provenance(
    report: VulnerabilityReport,
    *,
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    value_flow_paths: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] = frozenset(),
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
) -> tuple[int, int]:
    """Enforce static provenance and attach deduplicated tool diagnostics."""
    downgraded = _enforce_tool_provenance(
        report,
        verified_direct_edges,
        value_flow_paths,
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
    verified_direct_edges: frozenset[tuple[str, str, str, str, str]] = frozenset(),
    static_evidence_ids: frozenset[str] = frozenset(),
    acceptance_threshold: float = 0.7,
) -> None:
    """Score a finalized report against its static evidence."""
    quality = score_report(
        report,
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
