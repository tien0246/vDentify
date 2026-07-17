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

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from patchpoc.agents.console import console, format_quality_bar
from patchpoc.schemas.models import (
    AnalysisDiagnostic,
    AnalysisQuality,
    DiagnosticCategory,
    VulnerabilityReport,
)

logger = logging.getLogger(__name__)


# ── Quality scoring ─────────────────────────────────────────────────

@dataclass
class QualityScore:
    """Quantitative assessment of a VulnerabilityReport's completeness.

    Scoring reflects capabilities available in the static pipeline. Runtime
    exploit impact and taint claims are tracked for diagnostics but cannot be
    required by the acceptance gate until a verifier exists.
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
    verified_direct_edges: frozenset[tuple[str, str]] | None = None,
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
            and f.call_chain
            and f.call_chain[0] == f.source_function
            and f.call_chain[-1] == f.sink_function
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
        if _has_corroborated_verification(f, verified_direct_edges)
    ) / len(findings)
    qs.has_exploit_prim = sum(
        1 for f in findings
        if (
            f.impact_verified
            and len(f.exploitation_primitive) > 10
            and len(f.impact_verification_evidence) >= 40
        )
    ) / len(findings)

    # Runtime impact and taint flow are deliberately excluded: the provenance
    # gate removes those claims because this pipeline currently verifies static
    # code and direct graph edges only.
    w_verify = 0.40     # code + direct-edge corroboration
    w_chains = 0.20     # supported call-chain structure
    w_root = 0.20       # detailed root cause explanation
    w_conf = 0.10       # agent self-assessed confidence
    w_count = 0.08      # having findings at all
    w_cve = 0.02        # CVE match — trivial for 1-day (already known)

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
    verified_direct_edges: frozenset[tuple[str, str]] | None = None,
) -> bool:
    if not finding.verified or len(finding.verification_evidence) < 40:
        return False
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
    return bool(direct_pairs) and direct_pairs.issubset(verified_direct_edges)


def _enforce_tool_provenance(
    report: VulnerabilityReport,
    verified_direct_edges: frozenset[tuple[str, str]],
) -> tuple[int, int]:
    """Downgrade claims beyond evidence collected by this pipeline run."""
    path_downgraded = 0
    impact_downgraded = 0
    unsupported_data_flows = 0
    for finding in report.findings:
        if finding.verified and not _has_corroborated_verification(
            finding, verified_direct_edges
        ):
            finding.verified = False
            finding.verification_evidence = ""
            path_downgraded += 1

        # The current toolset verifies static code and direct call edges only.
        # It has no runtime exploit verifier, so it cannot demonstrate an
        # arbitrary-read/write or code-execution primitive.
        if finding.impact_verified or finding.exploitation_primitive:
            finding.impact_verified = False
            finding.impact_verification_evidence = ""
            finding.exploitation_primitive = ""
            impact_downgraded += 1

        if not finding.impact_verified:
            finding.exploitability = (
                "No exploitation primitive was demonstrated. Static analysis "
                "establishes only the code-level root cause and supported call path."
            )
            finding.attack_vectors = [
                "External trigger conditions and practical impact require runtime validation"
            ]
            finding.trigger_analysis = ""
            finding.feature_context = ""

        # Direct call edges establish graph structure, not attacker-controlled
        # data flow. The current pipeline has no taint verifier.
        if finding.source_function or finding.sink_function:
            unsupported_data_flows += 1
            finding.source_function = None
            finding.sink_function = None

    if report.findings and not any(f.impact_verified for f in report.findings):
        verified_count = sum(1 for finding in report.findings if finding.verified)
        report.executive_summary = (
            f"Static analysis identified {len(report.findings)} finding(s); "
            f"{verified_count} have a CodeQL-supported root cause and call path. "
            "No practical security impact was demonstrated."
        )
        report.overall_risk_assessment = (
            "The code-level weakness should be patched, but practical impact and "
            "the reported severity remain provisional until runtime validation."
        )
        if report.cve_id:
            has_matching_finding = any(
                finding.cve_id == report.cve_id for finding in report.findings
            )
            if has_matching_finding:
                report.cve_correlation = (
                    "A code-supported finding matches the supplied CVE context; "
                    "exploitability claims were not independently reproduced."
                )
            else:
                report.cve_correlation = (
                    "No code-supported finding was established as matching the supplied CVE."
                )
        report.recommendations = [
            "Apply the vendor-provided patch or upgrade containing the fix.",
            "Restrict access to the affected feature until patched.",
            "Use runtime reproduction to establish trigger reliability and impact.",
        ]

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
    if impact_downgraded:
        add_diagnostic(AnalysisDiagnostic(
            category=DiagnosticCategory.AGENT_ERROR,
            code="unsupported_impact_claim",
            message=(
                "The agent claimed an exploitation primitive without runtime "
                "evidence demonstrating that primitive."
            ),
        ))
    if unsupported_data_flows:
        add_diagnostic(AnalysisDiagnostic(
            category=DiagnosticCategory.AGENT_ERROR,
            code="unsupported_data_flow_claim",
            message=(
                "The agent labeled call-graph nodes as source or sink without "
                "taint or data-flow evidence."
            ),
        ))
    if report.findings:
        add_diagnostic(AnalysisDiagnostic(
                category=DiagnosticCategory.PIPELINE_LIMITATION,
                code="runtime_impact_verifier_unavailable",
                message=(
                    "This pipeline run had no runtime verifier capable of "
                    "demonstrating a practical exploitation primitive."
                ),
            ))
        add_diagnostic(AnalysisDiagnostic(
                category=DiagnosticCategory.PIPELINE_LIMITATION,
                code="binary_taint_verifier_unavailable",
                message=(
                    "This pipeline run had no binary taint verifier capable of "
                    "establishing attacker-controlled source-to-sink flow."
                ),
            ))
    report.analysis_diagnostics = diagnostics

    return path_downgraded, impact_downgraded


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


def finalize_result(
    result: Any,
    report: VulnerabilityReport,
    *,
    expected_cve_id: str = "",
    verified_direct_edges: frozenset[tuple[str, str]] = frozenset(),
    tool_diagnostics: tuple[tuple[str, str, str], ...] = (),
    acceptance_threshold: float = 0.7,
) -> tuple[int, int]:
    """Apply the final evidence gate and synchronize all result representations."""
    _synchronize_report_cve(report, expected_cve_id)
    path_downgraded, impact_downgraded = _enforce_tool_provenance(
        report, verified_direct_edges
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

    quality = score_report(
        report,
        has_cve=bool(expected_cve_id),
        expected_cve_id=expected_cve_id,
        verified_direct_edges=verified_direct_edges,
    )
    report.analysis_quality = AnalysisQuality(
        score=quality.score,
        acceptance_threshold=acceptance_threshold,
        meets_threshold=quality.score >= acceptance_threshold,
    )

    result.pydantic = report
    result.json_dict = report.model_dump(mode="json")
    result.raw = report.model_dump_json()
    return path_downgraded, impact_downgraded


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
        inputs: dict,
        prebuilt_diff_result: Any,
        can_call_tools: bool,
        has_cve: bool = False,
        github_token: str | None = None,
        initial_codeql: Any = None,
        initial_deep_analysis: Any = None,
        initial_vuln_analysis: Any = None,
    ):
        self.config = config
        self.mcp = mcp
        self.inputs = inputs
        self.prebuilt_diff = prebuilt_diff_result
        self.can_call_tools = can_call_tools
        self.has_cve = has_cve
        self.github_token = github_token
        self.memory = IterationMemory()

        # Pre-built context from the caller (e.g. when model can't call tools)
        self._initial_codeql = initial_codeql
        self._initial_deep_analysis = initial_deep_analysis
        self._initial_vuln_analysis = initial_vuln_analysis

        self._best_result: Any = None
        self._best_score: float = -1.0

    def _feedback_input(self, quality: QualityScore | None = None) -> str:
        """Serialize the versioned next-iteration input contract as JSON."""
        target_iteration = (
            self.memory.iteration + 1
            if quality is not None
            else max(self.memory.iteration, 1)
        )
        payload = {
            "contract_version": 1,
            "iteration": target_iteration,
            "prior_quality_score": quality.score if quality is not None else None,
            "directives": list(self.memory.learnings),
            "previous_findings": [
                {
                    "function_name": finding.get("function_name", ""),
                    "vulnerability_type": finding.get("vulnerability_type", ""),
                    "verified": bool(finding.get("verified", False)),
                }
                for finding in self.memory.all_findings
            ],
        }
        return json.dumps(payload, sort_keys=True)

    # ── CVE pre-fetch ──────────────────────────────────────────────

    def _fetch_cve_context(self) -> str:
        """Deterministically fetch CVE details before crew runs.

        Calls ``patchpoc.tools.cve.get_cve_detail()`` directly (no MCP).
        Returns a formatted string injected into task descriptions via
        the ``{cve_context}`` template variable.
        """
        cve_id = self.inputs.get("cve_id", "")
        if not cve_id:
            return "(No CVE ID provided — classify from code-level evidence only.)"

        try:
            from patchpoc.tools.cve import get_cve_detail

            logger.info("Pre-fetching CVE intelligence for %s", cve_id)
            payload = get_cve_detail(
                cve_id,
                github_token=self.github_token,
            )

            if payload.get("status") != "success":
                logger.warning("CVE pre-fetch returned non-success: %s", payload.get("status"))
                return f"(CVE {cve_id} was provided but detail fetch returned: {payload.get('status', 'unknown')})"

            detail = payload.get("detail", payload)

            # Format CVE intelligence for injection
            parts = [f"PRE-FETCHED CVE INTELLIGENCE FOR {cve_id}:"]
            parts.append("=" * 60)

            desc = detail.get("description", "")
            if desc:
                parts.append(f"Description: {desc}")

            cwes = detail.get("cwes", [])
            if cwes:
                parts.append(f"Official CWE(s): {', '.join(cwes) if isinstance(cwes, list) else cwes}")
            cvss = detail.get("cvss_score")
            if cvss:
                parts.append(f"Official CVSS Score: {cvss}")
            cvss_vector = detail.get("cvss_vector")
            if cvss_vector:
                parts.append(f"CVSS Vector: {cvss_vector}")
            severity = detail.get("cvss_severity")
            if severity:
                parts.append(f"Severity: {severity}")

            epss = detail.get("epss_score")
            if epss:
                parts.append(f"EPSS Score: {epss}")

            kev = detail.get("cisa_kev")
            if kev and kev.get("in_kev"):
                parts.append(f"CISA KEV: ACTIVELY EXPLOITED — {kev.get('vulnerability_name', '')}")
            elif kev:
                parts.append("CISA KEV: Not in KEV catalog")

            if detail.get("has_public_exploits"):
                parts.append(f"Public Exploits: {detail.get('total_exploit_count', 0)} found")
                poc_intel = detail.get("poc_intelligence", "")
                if poc_intel:
                    parts.append(f"PoC Intelligence:\n{poc_intel[:10000]}")
            else:
                parts.append("Public Exploits: None found")

            priority = detail.get("priority_rating")
            if priority:
                parts.append(f"Priority Rating: {priority}")

            refs = detail.get("references", [])
            if refs:
                ref_strs = [r if isinstance(r, str) else r.get("url", str(r)) for r in refs[:5]]
                parts.append(f"Key References: {'; '.join(ref_strs)}")

            parts.append("=" * 60)
            context = "\n".join(parts)

            logger.info(
                "CVE pre-fetch complete for %s: %d chars of intelligence",
                cve_id, len(context),
            )
            console.print(
                f"  [green]✓[/green] Pre-fetched CVE intelligence for "
                f"[bold]{cve_id}[/bold] ({len(context)} chars)",
            )
            return context

        except Exception as e:
            logger.warning("CVE pre-fetch failed for %s: %s", cve_id, e)
            return f"(CVE {cve_id} was provided but detail fetch failed: {e})"

    # ── Main loop ───────────────────────────────────────────────────

    def run(self) -> Any:
        """Execute the autonomous analysis loop.  Returns the best crew result."""
        from patchpoc.agents.crew import create_crew
        from patchpoc.agents.llm_hooks import (
            get_tool_call_count,
            get_tool_diagnostics,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        # Pre-fetch CVE intelligence and inject into inputs for template substitution
        cve_context = self._fetch_cve_context()
        self.inputs["cve_context"] = cve_context
        self.inputs["iteration_feedback"] = self._feedback_input()

        prebuilt_codeql = self._initial_codeql
        prebuilt_deep_analysis = self._initial_deep_analysis
        prebuilt_vuln_analysis = self._initial_vuln_analysis

        for iteration in range(1, self.config.max_iterations + 1):
            self.memory.iteration = iteration

            if iteration > 1:
                console.print()
                console.print(
                    f"  [bold bright_yellow]🔄 Iteration {iteration}/{self.config.max_iterations}[/bold bright_yellow]"
                    f"  [dim]best score: {self._best_score:.2f} · "
                    f"{len(self.memory.all_findings)} findings accumulated[/dim]",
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
                prebuilt_diff_result=self.prebuilt_diff,
                prebuilt_codeql_result=prebuilt_codeql,
                prebuilt_deep_analysis=prebuilt_deep_analysis,
                prebuilt_vuln_analysis=prebuilt_vuln_analysis,
                can_call_tools=self.can_call_tools,
            )

            reset_tool_call_counter()
            result = None

            try:
                result = crew.kickoff(inputs=dict(self.inputs))
            except Exception as e:
                logger.warning(
                    "Loop iteration %d: crew failed: %s", iteration, e,
                )
                logger.debug("Crew exception:", exc_info=True)

            tool_calls = get_tool_call_count()
            tool_diagnostics = get_tool_diagnostics()
            verified_direct_edges = get_verified_direct_edges()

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
                    prebuilt_codeql, prebuilt_deep_analysis, prebuilt_vuln_analysis = (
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

            expected_cve_id = self.inputs.get("cve_id", "")
            path_downgraded, impact_downgraded = finalize_result(
                result,
                report,
                expected_cve_id=expected_cve_id,
                verified_direct_edges=verified_direct_edges,
                tool_diagnostics=tuple(tool_diagnostics),
                acceptance_threshold=self.config.accept_threshold,
            )
            if path_downgraded:
                logger.warning(
                    "Loop iteration %d: downgraded %d verified finding(s) "
                    "without get_call_edges provenance",
                    iteration,
                    path_downgraded,
                )
            if impact_downgraded:
                logger.warning(
                    "Loop iteration %d: removed %d impact claim(s) because "
                    "the pipeline collected no runtime exploit evidence",
                    iteration,
                    impact_downgraded,
                )
            qs = score_report(
                report,
                has_cve=self.has_cve,
                expected_cve_id=expected_cve_id,
                verified_direct_edges=verified_direct_edges,
            )
            self.memory.quality_history.append(qs)
            new_findings = self.memory.record_findings(report)

            logger.info(
                "Loop iteration %d: %s, new_findings=%d, tool_calls=%d",
                iteration, qs, new_findings, tool_calls,
            )

            # Visual quality display
            quality_bar = format_quality_bar(
                qs.score, self.config.accept_threshold,
            )
            verified_n = int(qs.has_verification * max(qs.findings_count, 1))
            exploit_n = int(qs.has_exploit_prim * max(qs.findings_count, 1))
            chains_n = int(qs.has_call_chains * max(qs.findings_count, 1))
            console.print()
            console.print(
                f"  📈 Iteration {iteration}/{self.config.max_iterations} · "
                f"Quality: {quality_bar}"
            )
            console.print(
                f"     [dim]Findings: {qs.findings_count} · "
                f"Verified: {verified_n}/{qs.findings_count} · "
                f"Exploit primitive: {exploit_n}/{qs.findings_count} · "
                f"Call chains: {chains_n}/{qs.findings_count}[/dim]"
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

            # Once all upstream artifacts are prebuilt, this iteration contains
            # only report synthesis. Model-level tool support cannot create new
            # evidence because no evidence-gathering task remains in the crew.
            report_only = all((
                prebuilt_codeql is not None,
                prebuilt_deep_analysis is not None,
                prebuilt_vuln_analysis is not None,
            ))
            if tool_calls == 0 and (report_only or not self.can_call_tools):
                logger.info(
                    "Loop iteration %d: report-only mode has no new evidence "
                    "source — accepting best result",
                    iteration,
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
                    prebuilt_deep_analysis_ref=prebuilt_deep_analysis,
                    prebuilt_vuln_analysis_ref=prebuilt_vuln_analysis,
                )
                self.inputs["iteration_feedback"] = self._feedback_input(qs)

                # If tool calls were 0 and we have MCP, build deterministic context
                if (self.can_call_tools and tool_calls == 0
                        and prebuilt_codeql is None
                        and self.mcp.binql_tools):
                    logger.info(
                        "Loop iteration %d: 0 tool calls — building "
                        "deterministic context for next iteration",
                        iteration,
                    )
                    (prebuilt_codeql, prebuilt_deep_analysis,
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

        Returns (prebuilt_codeql, prebuilt_deep_analysis, prebuilt_vuln_analysis).
        """
        # Import the deterministic builders from tools package
        from patchpoc.tools.codeql_builder import (
            build_deterministic_codeql_context,
            build_deterministic_deep_analysis,
            build_deterministic_vuln_analysis,
        )

        prebuilt_codeql = None
        prebuilt_deep_analysis = None
        prebuilt_vuln_analysis = None

        try:
            prebuilt_codeql = build_deterministic_codeql_context(
                binql_tools=self.mcp.binql_tools,
                candidate_functions=self.prebuilt_diff.candidate_functions,
                unmatched_functions=(
                    self.prebuilt_diff.unmatched_functions
                    if self.inputs.get("audit_all", False)
                    else []
                ),
                cve_id=self.inputs.get("cve_id"),
            )
        except Exception as e:
            logger.warning("Deterministic CodeQL pre-fetch failed: %s", e)

        if prebuilt_codeql:
            try:
                prebuilt_deep_analysis = build_deterministic_deep_analysis(
                    prebuilt_codeql,
                )
            except Exception as e:
                logger.warning("Deterministic deep analysis failed: %s", e)

        if prebuilt_deep_analysis and prebuilt_codeql:
            try:
                prebuilt_vuln_analysis = build_deterministic_vuln_analysis(
                    prebuilt_deep_analysis,
                    prebuilt_codeql,
                    cve_id=self.inputs.get("cve_id"),
                )
            except Exception as e:
                logger.warning("Deterministic vuln analysis failed: %s", e)

        return prebuilt_codeql, prebuilt_deep_analysis, prebuilt_vuln_analysis

    def _prepare_next_iteration(
        self,
        report: VulnerabilityReport,
        quality: QualityScore,
        *,
        prebuilt_codeql_ref: Any,
        prebuilt_deep_analysis_ref: Any,
        prebuilt_vuln_analysis_ref: Any,
    ) -> None:
        """Accumulate learnings and verification directives for the next iteration."""
        # --- Unverified findings: generate specific verification tasks ---
        unverified = [
            f for f in (report.findings or [])
            if not getattr(f, "verified", False)
        ]
        if unverified:
            for f in unverified:
                directive = (
                    f"VERIFY '{f.function_name}' ({f.vulnerability_type}, "
                    f"{f.cwe_id}): "
                )
                # Generate CWE-specific verification instructions
                cwe = f.cwe_id or ""
                if cwe in ("CWE-121", "CWE-122", "CWE-120", "CWE-787", "CWE-125"):
                    directive += (
                        f"Query the vulnerable version of {f.function_name} and "
                        f"confirm: (1) identify the buffer and its allocated size, "
                        f"(2) find the write/read operation and its length argument, "
                        f"(3) verify NO bounds check exists before the operation, "
                        f"(4) confirm the patched version ADDS a bounds check. "
                        f"Quote the specific code lines."
                    )
                elif cwe in ("CWE-416", "CWE-415"):
                    directive += (
                        f"Query callers and callees of {f.function_name} to confirm: "
                        f"(1) where the pointer is freed (which function, which line), "
                        f"(2) where the freed pointer is dereferenced/reused, "
                        f"(3) that free and use can occur in sequence without "
                        f"re-initialization. Check BOTH vuln and patched versions."
                    )
                elif cwe in ("CWE-476",):
                    directive += (
                        f"Query {f.function_name} to confirm: "
                        f"(1) which pointer can be NULL (return value? parameter?), "
                        f"(2) that it is dereferenced without a NULL check in vuln, "
                        f"(3) that the patch adds a NULL guard before dereference."
                    )
                elif cwe in ("CWE-190", "CWE-191", "CWE-681"):
                    directive += (
                        f"Query {f.function_name} to confirm: "
                        f"(1) the arithmetic operation that overflows/wraps, "
                        f"(2) how the result is used (as allocation size? index?), "
                        f"(3) that the patch adds overflow/truncation checks."
                    )
                elif cwe in ("CWE-78", "CWE-89", "CWE-22", "CWE-134"):
                    directive += (
                        f"Trace from source to {f.function_name} to confirm: "
                        f"(1) attacker-controlled input reaches the injection point, "
                        f"(2) no sanitization/escaping exists in the vuln version, "
                        f"(3) the patch adds sanitization or uses a safe API."
                    )
                else:
                    directive += (
                        f"Query BOTH vuln and patched versions of {f.function_name}. "
                        f"Identify the SPECIFIC code construct that is vulnerable "
                        f"in the old version and fixed in the new version. "
                        f"Quote the relevant code lines as evidence."
                    )

                if f.source_function and f.sink_function:
                    directive += (
                        f" Also verify the call chain from {f.source_function} → "
                        f"{f.sink_function} is reachable with attacker-controlled data."
                    )

                self.memory.learnings.append(directive)

            self.memory.learnings.append(
                f"Iteration {self.memory.iteration}: {len(unverified)} unverified "
                f"finding(s) — set verified=true and provide verification_evidence "
                f"and exploitation_primitive for each finding after confirming with "
                f"CodeQL queries."
            )

        # --- Low-confidence findings ---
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

        # --- Missing call chains ---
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

        # --- Missing CVE match ---
        if self.has_cve and not quality.has_cve_match:
            self.memory.learnings.append(
                f"Iteration {self.memory.iteration}: no finding matched "
                f"the CVE — verify CVE correlation"
            )

        logger.info(
            "Accumulated %d learnings for next iteration",
            len(self.memory.learnings),
        )
