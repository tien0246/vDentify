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
    verified: bool = False,
    verification_evidence: str = "",
    exploitation_primitive: str = "",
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
        verified=verified,
        verification_evidence=verification_evidence,
        exploitation_primitive=exploitation_primitive,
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
            _make_entry(confidence=0.9, verified=True,
                       verification_evidence="memcpy(buf, src, len) with buf=256 and unchecked len",
                       exploitation_primitive="Stack buffer overflow via unchecked memcpy length"),
            _make_entry(func_name="func2", vuln_type="UAF", confidence=0.85, verified=True,
                       verification_evidence="free(ptr) at line 15, ptr->fd at line 42",
                       exploitation_primitive="Use-after-free on heap object via dangling pointer"),
        ])
        qs = score_report(report)
        assert qs.score > 0.7
        assert qs.findings_count == 2
        assert qs.avg_confidence > 0.85
        assert qs.has_verification == 1.0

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
            has_verification=0.5,
            has_exploit_prim=0.5,
            score=0.82,
        )
        s = str(qs)
        assert "quality=0.82" in s
        assert "findings=2" in s
        assert "cve_match=✓" in s
        assert "verified=50%" in s
        assert "exploit_prim=50%" in s

    def test_verified_findings_score_higher(self):
        """Verified findings should score significantly higher than unverified."""
        unverified_report = _make_report(findings=[
            _make_entry(confidence=0.9),
        ])
        verified_report = _make_report(findings=[
            _make_entry(
                confidence=0.9,
                verified=True,
                verification_evidence="memcpy(buf, src, len) where buf is 256 bytes and len is unchecked",
            ),
        ])
        qs_unverified = score_report(unverified_report)
        qs_verified = score_report(verified_report)
        assert qs_verified.score > qs_unverified.score
        assert qs_verified.has_verification == 1.0
        assert qs_unverified.has_verification == 0.0

    def test_partial_verification(self):
        """Reports with some verified and some unverified findings."""
        report = _make_report(findings=[
            _make_entry(func_name="f1", verified=True,
                       verification_evidence="confirmed bounds check missing"),
            _make_entry(func_name="f2", vuln_type="UAF", verified=False),
        ])
        qs = score_report(report)
        assert qs.has_verification == 0.5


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
        report = _make_report(findings=[
            _make_entry(
                confidence=0.9,
                verified=True,
                verification_evidence="memcpy(buf, src, len) with buf=256 and unchecked len",
                exploitation_primitive="Write beyond stack buffer via unchecked memcpy length",
            ),
        ])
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


class TestCVEPreFetch:
    """Tests for deterministic CVE intelligence pre-fetching."""

    def _make_loop_with_cve(self, cve_id):
        mock_mcp = MagicMock()
        mock_mcp.binql_tools = []
        return AnalysisLoop(
            config=LoopConfig(max_iterations=1),
            mcp=mock_mcp,
            workspace_tools=[],
            inputs={"vuln_db": "/db/v", "patched_db": "/db/p", "cve_id": cve_id},
            prebuilt_diff_result=MagicMock(),
            can_call_tools=True,
            has_cve=bool(cve_id),
        )

    def test_no_cve_returns_placeholder(self):
        loop = self._make_loop_with_cve("")
        result = loop._fetch_cve_context()
        assert "No CVE ID provided" in result

    @patch("patchpoc.cve_client.get_cve_detail")
    def test_successful_fetch_formats_context(self, mock_get_detail):
        mock_get_detail.return_value = {
            "status": "success",
            "detail": {
                "description": "A heap buffer overflow in libfoo",
                "cwes": ["CWE-122"],
                "cvss_score": 8.8,
                "cvss_severity": "HIGH",
                "epss_score": 0.42,
                "cisa_kev": {"in_kev": False},
                "has_public_exploits": False,
            },
        }
        loop = self._make_loop_with_cve("CVE-2025-9999")
        result = loop._fetch_cve_context()

        assert "CVE-2025-9999" in result
        assert "heap buffer overflow" in result
        assert "CWE-122" in result
        assert "8.8" in result
        assert "0.42" in result
        mock_get_detail.assert_called_once_with("CVE-2025-9999")

    @patch("patchpoc.cve_client.get_cve_detail")
    def test_fetch_failure_returns_error_context(self, mock_get_detail):
        mock_get_detail.side_effect = RuntimeError("connection refused")
        loop = self._make_loop_with_cve("CVE-2025-0001")
        result = loop._fetch_cve_context()

        assert "CVE-2025-0001" in result
        assert "failed" in result.lower()

    @patch("patchpoc.cve_client.get_cve_detail")
    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=5)
    def test_cve_context_injected_into_inputs(
        self, mock_tc, mock_reset, mock_crew, mock_get_detail
    ):
        """The loop's run() should inject cve_context into inputs."""
        mock_get_detail.return_value = {
            "status": "success",
            "detail": {
                "description": "Test vuln",
                "cisa_kev": {"in_kev": False},
                "has_public_exploits": False,
            },
        }

        report = _make_report()
        mock_result = MagicMock()
        mock_result.pydantic = report

        mock_crew_instance = MagicMock()
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        loop = self._make_loop_with_cve("CVE-2025-5555")
        loop.run()

        # Verify cve_context was set in inputs
        assert "cve_context" in loop.inputs
        assert "CVE-2025-5555" in loop.inputs["cve_context"]
        assert "Test vuln" in loop.inputs["cve_context"]


class TestVerificationDirectives:
    """Test that refinement feedback generates CWE-specific verification directives."""

    def _make_loop(self) -> AnalysisLoop:
        """Create a minimal AnalysisLoop for testing _prepare_next_iteration."""
        mock_mcp = MagicMock()
        mock_mcp.binql_tools = []
        loop = AnalysisLoop.__new__(AnalysisLoop)
        loop.mcp = mock_mcp
        loop.ws_tools = []
        loop.inputs = {"cve_id": "CVE-2025-1234"}
        loop.prebuilt_diff = MagicMock()
        loop.memory = IterationMemory()
        loop.memory.iteration = 1
        loop.has_cve = True
        loop._best_score = 0.0
        loop._best_result = None
        loop._initial_codeql = None
        loop._initial_deep_analysis = None
        loop._initial_vuln_analysis = None
        loop.config = MagicMock()
        return loop

    def test_unverified_buffer_overflow_generates_bounds_check_directive(self):
        loop = self._make_loop()
        entry = _make_entry(verified=False)
        entry.cwe_id = "CWE-121"
        report = _make_report(findings=[entry])
        qs = score_report(report)

        loop._prepare_next_iteration(
            report, qs,
            prebuilt_codeql_ref=None,
            prebuilt_deep_analysis_ref=None,
            prebuilt_vuln_analysis_ref=None,
        )

        # Should have a verification directive mentioning bounds check
        verify_learnings = [l for l in loop.memory.learnings if "VERIFY" in l]
        assert len(verify_learnings) >= 1
        assert "bounds check" in verify_learnings[0].lower() or "buffer" in verify_learnings[0].lower()

    def test_unverified_uaf_generates_lifetime_directive(self):
        loop = self._make_loop()
        entry = _make_entry(verified=False, vuln_type="Use After Free")
        entry.cwe_id = "CWE-416"
        report = _make_report(findings=[entry])
        qs = score_report(report)

        loop._prepare_next_iteration(
            report, qs,
            prebuilt_codeql_ref=None,
            prebuilt_deep_analysis_ref=None,
            prebuilt_vuln_analysis_ref=None,
        )

        verify_learnings = [l for l in loop.memory.learnings if "VERIFY" in l]
        assert len(verify_learnings) >= 1
        assert "free" in verify_learnings[0].lower()

    def test_verified_findings_skip_verification_directives(self):
        loop = self._make_loop()
        entry = _make_entry(
            verified=True,
            verification_evidence="confirmed buffer overflow via memcpy",
        )
        report = _make_report(findings=[entry])
        qs = score_report(report)

        loop._prepare_next_iteration(
            report, qs,
            prebuilt_codeql_ref=None,
            prebuilt_deep_analysis_ref=None,
            prebuilt_vuln_analysis_ref=None,
        )

        verify_learnings = [l for l in loop.memory.learnings if "VERIFY" in l]
        assert len(verify_learnings) == 0

    def test_unverified_count_in_learnings(self):
        loop = self._make_loop()
        report = _make_report(findings=[
            _make_entry(func_name="f1", verified=False),
            _make_entry(func_name="f2", vuln_type="UAF", verified=False),
        ])
        qs = score_report(report)

        loop._prepare_next_iteration(
            report, qs,
            prebuilt_codeql_ref=None,
            prebuilt_deep_analysis_ref=None,
            prebuilt_vuln_analysis_ref=None,
        )

        count_learnings = [l for l in loop.memory.learnings if "unverified" in l]
        assert len(count_learnings) >= 1
        assert "2 unverified" in count_learnings[0]
