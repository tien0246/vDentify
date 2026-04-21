"""Tests for the autonomous analysis loop."""

import pytest
from unittest.mock import MagicMock, patch

from patchpoc.agents.analysis_loop import (
    AnalysisLoop,
    IterationMemory,
    LoopConfig,
    QualityScore,
    score_report,
)
from patchpoc.schemas.models import (
    PatchDescription,
    SeverityLevel,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)


def _make_entry(
    func_name: str = "test_func",
    vuln_type: str = "Buffer Overflow",
    confidence: float = 0.9,
    call_chain: list | None = None,
    source: str | None = "recv",
    sink: str | None = "memcpy",
    root_cause: str = "Missing bounds check on user-supplied buffer length",
) -> VulnerabilityReportEntry:
    return VulnerabilityReportEntry(
        function_name=func_name,
        function_address="0x1234",
        vulnerability_type=vuln_type,
        cwe_id="CWE-121",
        root_cause=root_cause,
        patch_description=PatchDescription(
            what_changed="Added length check",
            how_it_fixes="Prevents overflow",
        ),
        severity=SeverityLevel.HIGH,
        cvss_estimate=7.5,
        exploitability="Remote code execution via crafted input",
        attack_vectors=["network"],
        source_function=source,
        sink_function=sink,
        call_chain=call_chain or ["recv", "parse", "test_func", "memcpy"],
        confidence=confidence,
    )


def _make_report(
    findings: list[VulnerabilityReportEntry] | None = None,
    cve_id: str | None = None,
) -> VulnerabilityReport:
    if findings is None:
        findings = [_make_entry()]
    return VulnerabilityReport(
        cve_id=cve_id,
        executive_summary="Test summary",
        binary_info="Test binary",
        total_findings=len(findings),
        findings=findings,
        overall_risk_assessment="High",
        recommendations=["Apply patch"],
    )


class TestQualityScoring:
    """Test the quality scoring function."""

    def test_empty_report_scores_zero(self):
        report = _make_report(findings=[])
        qs = score_report(report)
        assert qs.score == 0.0
        assert qs.findings_count == 0

    def test_good_report_scores_high(self):
        report = _make_report(findings=[
            _make_entry(confidence=0.9),
            _make_entry(func_name="func2", vuln_type="UAF", confidence=0.85),
        ])
        qs = score_report(report)
        assert qs.score > 0.7
        assert qs.findings_count == 2
        assert qs.avg_confidence > 0.85

    def test_low_confidence_scores_lower(self):
        report = _make_report(findings=[
            _make_entry(confidence=0.3, call_chain=[], source=None, sink=None,
                       root_cause="unclear — needs more analysis and investigation"),
        ])
        qs = score_report(report)
        # Even with some completeness, low confidence drags score down
        good_report = _make_report(findings=[_make_entry(confidence=0.9)])
        qs_good = score_report(good_report)
        assert qs.score < qs_good.score

    def test_cve_match_bonus(self):
        entry = _make_entry()
        entry.cve_id = "CVE-2025-1234"
        report = _make_report(findings=[entry], cve_id="CVE-2025-1234")

        with_cve = score_report(report, has_cve=True)
        without_cve = score_report(report, has_cve=False)
        # Both should get CVE credit since the finding has a cve_id
        assert with_cve.has_cve_match
        assert without_cve.has_cve_match

    def test_missing_cve_penalizes_when_expected(self):
        report = _make_report()  # no cve_id on findings
        with_cve = score_report(report, has_cve=True)
        without_cve = score_report(report, has_cve=False)
        assert with_cve.score < without_cve.score

    def test_score_str_format(self):
        qs = QualityScore(
            findings_count=2,
            avg_confidence=0.85,
            has_call_chains=1.0,
            has_source_sink=0.5,
            has_root_cause=1.0,
            has_cve_match=True,
            score=0.82,
        )
        s = str(qs)
        assert "quality=0.82" in s
        assert "findings=2" in s
        assert "cve_match=✓" in s


class TestIterationMemory:
    """Test accumulated intelligence tracking."""

    def test_records_new_findings(self):
        mem = IterationMemory()
        report = _make_report(findings=[
            _make_entry(func_name="f1", vuln_type="Overflow"),
            _make_entry(func_name="f2", vuln_type="UAF"),
        ])
        new = mem.record_findings(report)
        assert new == 2
        assert len(mem.all_findings) == 2

    def test_deduplicates_findings(self):
        mem = IterationMemory()
        report = _make_report(findings=[_make_entry(func_name="f1")])
        mem.record_findings(report)
        # Same finding again
        new = mem.record_findings(report)
        assert new == 0
        assert len(mem.all_findings) == 1

    def test_convergence_detection(self):
        mem = IterationMemory()
        # Add 4 quality scores with no improvement in last 2
        for score in [0.3, 0.5, 0.5, 0.5]:
            mem.quality_history.append(QualityScore(score=score))
        assert mem.has_converged(window=2)

    def test_no_convergence_when_improving(self):
        mem = IterationMemory()
        for score in [0.3, 0.5, 0.7]:
            mem.quality_history.append(QualityScore(score=score))
        assert not mem.has_converged(window=2)

    def test_no_convergence_when_too_few_iterations(self):
        mem = IterationMemory()
        mem.quality_history.append(QualityScore(score=0.5))
        assert not mem.has_converged(window=2)


class TestAnalysisLoop:
    """Integration tests for the autonomous loop."""

    def _make_loop(self, mock_mcp, mock_result, **kwargs):
        config = LoopConfig(
            max_iterations=kwargs.pop("max_iterations", 1),
            accept_threshold=kwargs.pop("accept_threshold", 0.0),
        )
        return AnalysisLoop(
            config=config,
            mcp=mock_mcp,
            workspace_tools=[],
            inputs={"vuln_db": "/db/vuln", "patched_db": "/db/patched", "cve_id": ""},
            prebuilt_diff_result=MagicMock(),
            can_call_tools=True,
            **kwargs,
        )

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=5)
    def test_accepts_good_result_on_first_iteration(
        self, mock_tc, mock_reset, mock_crew
    ):
        """Loop should accept a high-quality result immediately."""
        report = _make_report()
        mock_result = MagicMock()
        mock_result.pydantic = report

        mock_crew_instance = MagicMock()
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        mock_mcp = MagicMock()
        loop = self._make_loop(
            mock_mcp, mock_result,
            max_iterations=3,
            accept_threshold=0.5,
        )
        result = loop.run()
        assert result is mock_result
        mock_crew_instance.kickoff.assert_called_once()

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_raises_when_all_iterations_fail(
        self, mock_tc, mock_reset, mock_crew
    ):
        """Loop should raise when no iteration produces a result."""
        mock_crew_instance = MagicMock()
        mock_crew_instance.kickoff.return_value = None
        mock_crew.return_value = mock_crew_instance

        mock_mcp = MagicMock()
        mock_mcp.binql_tools = []  # no tools for fallback
        loop = self._make_loop(
            mock_mcp, None,
            max_iterations=1,
            accept_threshold=0.5,
        )

        with pytest.raises(RuntimeError, match="no usable result"):
            loop.run()

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=3)
    def test_converges_when_no_improvement(
        self, mock_tc, mock_reset, mock_crew
    ):
        """Loop should stop when findings converge."""
        report = _make_report(findings=[])  # empty = score 0
        mock_result = MagicMock()
        mock_result.pydantic = report

        mock_crew_instance = MagicMock()
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        mock_mcp = MagicMock()
        loop = self._make_loop(
            mock_mcp, mock_result,
            max_iterations=5,
            accept_threshold=0.9,  # impossible to reach with empty
        )
        result = loop.run()
        assert result is mock_result
        # Should converge after 3 iterations (window=2, need 3 data points)
        assert mock_crew_instance.kickoff.call_count == 3
