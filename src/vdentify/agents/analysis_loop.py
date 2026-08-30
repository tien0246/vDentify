"""Deterministic report finalization.

After the per-candidate pipeline produces its assessments, :mod:`vdentify.cli`
assembles the report deterministically and attaches its tool diagnostics here.
Evaluation-only report scoring lives in :mod:`vdentify.benchmark.scoring`.
"""

from __future__ import annotations

from typing import Any

from vdentify.schemas.models import (
    AnalysisDiagnostic,
    DiagnosticCategory,
    VulnerabilityReport,
)


def attach_tool_diagnostics(
    report: VulnerabilityReport,
    *,
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
) -> None:
    """Attach deduplicated tool diagnostics and mark the report incomplete."""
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


def synchronize_result(result: Any, report: VulnerabilityReport) -> None:
    """Update every CrewAI result representation from the typed report."""
    result.pydantic = report
    result.json_dict = report.model_dump(mode="json")
    result.raw = report.model_dump_json()
