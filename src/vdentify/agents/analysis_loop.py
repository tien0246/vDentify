"""Deterministic report provenance finalization.

After the per-candidate pipeline produces its assessments, :mod:`vdentify.cli`
assembles the report deterministically and applies the final provenance gate here.
Evaluation-only report scoring lives in :mod:`vdentify.benchmark.scoring`.
"""

from __future__ import annotations

from typing import Any

from vdentify.schemas.models import (
    AnalysisDiagnostic,
    DiagnosticCategory,
    VulnerabilityReport,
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


def synchronize_result(result: Any, report: VulnerabilityReport) -> None:
    """Update every CrewAI result representation from the typed report."""
    result.pydantic = report
    result.json_dict = report.model_dump(mode="json")
    result.raw = report.model_dump_json()
