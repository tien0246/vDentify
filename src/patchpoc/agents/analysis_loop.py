"""Autonomous analysis loop — Sisyphus-style persistence until convergence.

Inspired by:
- ralph/ralphy: Outer loop → spawn agent → check completion → retry
- oh-my-opencode (Sisyphus): Persistence loop with quality gates
- oh-my-claudecode: Staged pipeline with verify→fix loops
- cursor-sisyphus: Stop-hooks (verifier, boulder-check), accumulated intelligence

Architecture:
    AnalysisLoop orchestrates multiple crew runs, evaluating output quality
    after each iteration.  It accumulates intelligence (findings, context
    gaps, learnings) across iterations and injects them as pre-built context
    into subsequent runs so each iteration builds on previous discoveries.

    Loop terminates when:
    1. Quality score meets the acceptance threshold, OR
    2. Findings have converged (no new findings in last N iterations), OR
    3. Maximum iterations reached (safety valve).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from patchpoc.agents.console import console
from patchpoc.schemas.models import VulnerabilityReport, VulnerabilityReportEntry

logger = logging.getLogger(__name__)


# ── Quality scoring ─────────────────────────────────────────────────

@dataclass
class QualityScore:
    """Quantitative assessment of a VulnerabilityReport's completeness."""

    findings_count: int = 0
    avg_confidence: float = 0.0
    has_call_chains: float = 0.0  # fraction of findings with non-empty call_chain
    has_source_sink: float = 0.0  # fraction with source_function AND sink_function
    has_root_cause: float = 0.0   # fraction with root_cause > 20 chars
    has_cve_match: bool = False   # at least one finding has cve_id set
    score: float = 0.0            # composite 0.0–1.0

    def __str__(self) -> str:
        return (
            f"quality={self.score:.2f} "
            f"(findings={self.findings_count}, "
            f"avg_conf={self.avg_confidence:.2f}, "
            f"chains={self.has_call_chains:.0%}, "
            f"src_sink={self.has_source_sink:.0%}, "
            f"root_cause={self.has_root_cause:.0%}, "
            f"cve_match={'✓' if self.has_cve_match else '✗'})"
        )


def score_report(report: VulnerabilityReport, has_cve: bool = False) -> QualityScore:
    """Score a VulnerabilityReport on completeness and evidence quality."""
    qs = QualityScore()
    findings = report.findings or []
    qs.findings_count = len(findings)

    if not findings:
        return qs

    confidences = [f.confidence for f in findings if f.confidence is not None]
    qs.avg_confidence = sum(confidences) / len(confidences) if confidences else 0.0

    qs.has_call_chains = sum(1 for f in findings if f.call_chain) / len(findings)
    qs.has_source_sink = sum(
        1 for f in findings if f.source_function and f.sink_function
    ) / len(findings)
    qs.has_root_cause = sum(
        1 for f in findings if len(f.root_cause or "") > 20
    ) / len(findings)
    qs.has_cve_match = any(f.cve_id for f in findings)

    # Composite score: weighted sum of dimensions
    w_conf = 0.30      # confidence is primary
    w_chains = 0.20    # call chains show real analysis
    w_src_sink = 0.15  # source→sink proves exploitability
    w_root = 0.15      # detailed root cause shows understanding
    w_count = 0.10     # having findings at all
    w_cve = 0.10       # CVE correlation when expected

    count_score = min(qs.findings_count / 3.0, 1.0)  # cap at 3 findings
    cve_score = 1.0 if qs.has_cve_match else (0.0 if has_cve else 1.0)

    qs.score = (
        w_conf * qs.avg_confidence
        + w_chains * qs.has_call_chains
        + w_src_sink * qs.has_source_sink
        + w_root * qs.has_root_cause
        + w_count * count_score
        + w_cve * cve_score
    )
    return qs


# ── Iteration memory ────────────────────────────────────────────────

@dataclass
class IterationMemory:
    """Accumulated intelligence across loop iterations."""

    iteration: int = 0
    all_findings: list[dict] = field(default_factory=list)
    queried_functions: set[str] = field(default_factory=set)
    finding_keys: set[tuple[str, str]] = field(default_factory=set)
    quality_history: list[QualityScore] = field(default_factory=list)
    learnings: list[str] = field(default_factory=list)

    def record_findings(self, report: VulnerabilityReport) -> int:
        """Record findings from an iteration.  Returns count of NEW findings."""
        new_count = 0
        for f in report.findings or []:
            key = (f.function_name, f.vulnerability_type)
            if key not in self.finding_keys:
                self.finding_keys.add(key)
                self.all_findings.append(f.model_dump())
                new_count += 1
        return new_count

    def has_converged(self, window: int = 2) -> bool:
        """Check if findings have stabilized over the last N iterations."""
        if len(self.quality_history) < window + 1:
            return False
        recent = self.quality_history[-window:]
        # Converged if score hasn't improved by >5% in the window
        best_before = max(
            q.score for q in self.quality_history[:-window]
        ) if len(self.quality_history) > window else 0.0
        best_recent = max(q.score for q in recent)
        return (best_recent - best_before) < 0.05

    @property
    def best_score(self) -> float:
        return max((q.score for q in self.quality_history), default=0.0)


# ── Autonomous loop ─────────────────────────────────────────────────

@dataclass
class LoopConfig:
    """Configuration for the autonomous analysis loop."""

    max_iterations: int = 3
    accept_threshold: float = 0.7
    convergence_window: int = 2
    enable_deterministic_fallback: bool = True


class AnalysisLoop:
    """Sisyphus-style autonomous loop that drives crew analysis to convergence.

    The loop:
    1. Runs the crew
    2. Scores the output
    3. If score >= threshold → accept
    4. If converged (no improvement) → accept best
    5. Otherwise → accumulate learnings, inject context, re-run
    """

    def __init__(
        self,
        config: LoopConfig,
        *,
        mcp: Any,
        workspace_tools: list,
        inputs: dict,
        prebuilt_diff_result: Any,
        can_call_tools: bool,
        has_cve: bool = False,
        initial_codeql: Any = None,
        initial_code_analysis: Any = None,
        initial_vuln_analysis: Any = None,
    ):
        self.config = config
        self.mcp = mcp
        self.ws_tools = workspace_tools
        self.inputs = inputs
        self.prebuilt_diff = prebuilt_diff_result
        self.can_call_tools = can_call_tools
        self.has_cve = has_cve
        self.memory = IterationMemory()

        # Pre-built context from the caller (e.g. when model can't call tools)
        self._initial_codeql = initial_codeql
        self._initial_code_analysis = initial_code_analysis
        self._initial_vuln_analysis = initial_vuln_analysis

        self._best_result: Any = None
        self._best_score: float = -1.0

    def run(self) -> Any:
        """Execute the autonomous analysis loop.  Returns the best crew result."""
        from patchpoc.agents.crew import create_crew
        from patchpoc.agents.llm_hooks import reset_tool_call_counter, get_tool_call_count

        prebuilt_codeql = self._initial_codeql
        prebuilt_code_analysis = self._initial_code_analysis
        prebuilt_vuln_analysis = self._initial_vuln_analysis

        for iteration in range(1, self.config.max_iterations + 1):
            self.memory.iteration = iteration

            if iteration > 1:
                console.rule(
                    f"[bold bright_yellow]🔄 Autonomous Loop — Iteration {iteration}/{self.config.max_iterations}[/]",
                    style="bright_yellow",
                )
                logger.info(
                    "Loop iteration %d/%d — best score so far: %.2f, "
                    "accumulated %d findings",
                    iteration, self.config.max_iterations,
                    self._best_score, len(self.memory.all_findings),
                )

            # Build crew with accumulated context from previous iterations
            crew = create_crew(
                binql_mcp_tools=self.mcp.binql_tools,
                cve_tools=self.mcp.cve_tools,
                workspace_tools=self.ws_tools,
                prebuilt_diff_result=self.prebuilt_diff,
                prebuilt_codeql_result=prebuilt_codeql,
                prebuilt_code_analysis=prebuilt_code_analysis,
                prebuilt_vuln_analysis=prebuilt_vuln_analysis,
            )

            reset_tool_call_counter()
            result = None
            crew_error = None

            try:
                result = crew.kickoff(inputs=self.inputs)
            except Exception as e:
                crew_error = e
                logger.warning(
                    "Loop iteration %d: crew failed: %s", iteration, e,
                )
                logger.debug("Crew exception:", exc_info=True)

            tool_calls = get_tool_call_count()

            # ── Evaluate result quality ─────────────────────────────
            report = self._extract_report(result)

            if report is None and self.config.enable_deterministic_fallback:
                # Crew failed to produce structured output — try deterministic fallback
                if iteration == 1 and self.mcp.binql_tools:
                    logger.info(
                        "Loop iteration %d: no structured output — "
                        "building deterministic context for next iteration",
                        iteration,
                    )
                    prebuilt_codeql, prebuilt_code_analysis, prebuilt_vuln_analysis = (
                        self._build_deterministic_context()
                    )
                    continue
                elif self._best_result is not None:
                    logger.info(
                        "Loop iteration %d failed but have previous result "
                        "(score=%.2f) — using it",
                        iteration, self._best_score,
                    )
                    break
                continue

            if report is None:
                continue

            qs = score_report(report, has_cve=self.has_cve)
            self.memory.quality_history.append(qs)
            new_findings = self.memory.record_findings(report)

            logger.info(
                "Loop iteration %d: %s, new_findings=%d, tool_calls=%d",
                iteration, qs, new_findings, tool_calls,
            )

            # Track best result
            if qs.score > self._best_score:
                self._best_score = qs.score
                self._best_result = result
                logger.info(
                    "Loop iteration %d: new best score %.2f",
                    iteration, qs.score,
                )

            # ── Decision: accept / iterate / stop ───────────────────
            if qs.score >= self.config.accept_threshold:
                logger.info(
                    "✅ Loop iteration %d: quality %.2f ≥ threshold %.2f — accepting",
                    iteration, qs.score, self.config.accept_threshold,
                )
                console.print(
                    f"  [green]✅ Quality gate passed[/green] "
                    f"({qs.score:.2f} ≥ {self.config.accept_threshold:.2f}) "
                    f"after {iteration} iteration(s)",
                )
                break

            if self.memory.has_converged(self.config.convergence_window):
                logger.info(
                    "⏹ Loop iteration %d: findings converged — "
                    "accepting best (score=%.2f)",
                    iteration, self._best_score,
                )
                console.print(
                    f"  [yellow]⏹ Converged[/yellow] — no improvement "
                    f"in last {self.config.convergence_window} iterations. "
                    f"Best score: {self._best_score:.2f}",
                )
                break

            if iteration < self.config.max_iterations:
                # Prepare accumulated context for next iteration
                self._prepare_next_iteration(
                    report, qs,
                    prebuilt_codeql_ref=prebuilt_codeql,
                    prebuilt_code_analysis_ref=prebuilt_code_analysis,
                    prebuilt_vuln_analysis_ref=prebuilt_vuln_analysis,
                )

                # If tool calls were 0 and we have MCP, build deterministic context
                if (self.can_call_tools and tool_calls == 0
                        and prebuilt_codeql is None
                        and self.mcp.binql_tools):
                    logger.info(
                        "Loop iteration %d: 0 tool calls — building "
                        "deterministic context for next iteration",
                        iteration,
                    )
                    (prebuilt_codeql, prebuilt_code_analysis,
                     prebuilt_vuln_analysis) = self._build_deterministic_context()
        else:
            # Max iterations reached without acceptance
            logger.warning(
                "⚠ Loop reached max iterations (%d) — "
                "using best result (score=%.2f)",
                self.config.max_iterations, self._best_score,
            )
            console.print(
                f"  [yellow]⚠ Max iterations ({self.config.max_iterations})[/yellow] — "
                f"best score: {self._best_score:.2f}",
            )

        if self._best_result is None:
            raise RuntimeError(
                "Autonomous loop produced no usable result after "
                f"{self.config.max_iterations} iterations"
            )

        return self._best_result

    def _extract_report(self, result: Any) -> VulnerabilityReport | None:
        """Try to extract a VulnerabilityReport from a crew result."""
        if result is None:
            return None

        pydantic_out = getattr(result, "pydantic", None)
        if isinstance(pydantic_out, VulnerabilityReport):
            return pydantic_out

        # Try json_dict
        json_out = getattr(result, "json_dict", None)
        if isinstance(json_out, dict):
            try:
                return VulnerabilityReport.model_validate(json_out)
            except Exception:
                pass

        # Try raw JSON
        try:
            import json
            raw = getattr(result, "raw", "") or ""
            if raw.strip().startswith("{"):
                return VulnerabilityReport.model_validate(json.loads(raw))
        except Exception:
            pass

        return None

    def _build_deterministic_context(self) -> tuple:
        """Build deterministic CodeQL context via MCP calls.

        Returns (prebuilt_codeql, prebuilt_code_analysis, prebuilt_vuln_analysis).
        """
        # Import the deterministic builders from cli.py
        from patchpoc.cli import (
            _build_deterministic_codeql_context,
            _build_deterministic_code_analysis,
            _build_deterministic_vuln_analysis,
        )

        prebuilt_codeql = None
        prebuilt_code_analysis = None
        prebuilt_vuln_analysis = None

        try:
            prebuilt_codeql = _build_deterministic_codeql_context(
                binql_tools=self.mcp.binql_tools,
                vuln_db=self.inputs["vuln_db"],
                patched_db=self.inputs["patched_db"],
                candidate_functions=self.prebuilt_diff.candidate_functions,
                cve_tools=self.mcp.cve_tools,
                cve_id=self.inputs.get("cve_id"),
            )
        except Exception as e:
            logger.warning("Deterministic CodeQL pre-fetch failed: %s", e)

        if prebuilt_codeql:
            try:
                prebuilt_code_analysis = _build_deterministic_code_analysis(
                    prebuilt_codeql,
                )
            except Exception as e:
                logger.warning("Deterministic code analysis failed: %s", e)

        if prebuilt_code_analysis and prebuilt_codeql:
            try:
                prebuilt_vuln_analysis = _build_deterministic_vuln_analysis(
                    prebuilt_code_analysis,
                    prebuilt_codeql,
                    cve_id=self.inputs.get("cve_id"),
                )
            except Exception as e:
                logger.warning("Deterministic vuln analysis failed: %s", e)

        return prebuilt_codeql, prebuilt_code_analysis, prebuilt_vuln_analysis

    def _prepare_next_iteration(
        self,
        report: VulnerabilityReport,
        quality: QualityScore,
        *,
        prebuilt_codeql_ref: Any,
        prebuilt_code_analysis_ref: Any,
        prebuilt_vuln_analysis_ref: Any,
    ) -> None:
        """Accumulate learnings for the next iteration."""
        # Record what we learned
        weak_findings = [
            f for f in (report.findings or [])
            if (f.confidence or 0) < 0.7
        ]
        if weak_findings:
            names = [f.function_name for f in weak_findings]
            self.memory.learnings.append(
                f"Iteration {self.memory.iteration}: low-confidence findings "
                f"for {', '.join(names)} — need deeper analysis"
            )

        missing_chains = [
            f for f in (report.findings or [])
            if not f.call_chain
        ]
        if missing_chains:
            names = [f.function_name for f in missing_chains]
            self.memory.learnings.append(
                f"Iteration {self.memory.iteration}: missing call chains "
                f"for {', '.join(names)} — trace callers/callees"
            )

        if self.has_cve and not quality.has_cve_match:
            self.memory.learnings.append(
                f"Iteration {self.memory.iteration}: no finding matched "
                f"the CVE — verify CVE correlation"
            )

        logger.info(
            "Accumulated %d learnings for next iteration",
            len(self.memory.learnings),
        )
