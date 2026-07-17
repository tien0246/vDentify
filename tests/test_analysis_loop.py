"""Tests for the autonomous analysis loop."""

import json
import pytest
from unittest.mock import MagicMock, patch

from patchpoc.agents.analysis_loop import (
    AnalysisLoop,
    IterationMemory,
    LoopConfig,
    QualityScore,
    _enforce_tool_provenance,
    _synchronize_report_cve,
    finalize_result,
    score_report,
)
from patchpoc.schemas.models import (
    CallEdgeEvidence,
    CVSS31Metrics,
    PatchDescription,
    SeverityLevel,
    StaticEvidenceStep,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)

TEST_CVSS = CVSS31Metrics(
    attack_vector="network",
    attack_complexity="low",
    privileges_required="none",
    user_interaction="none",
    scope="unchanged",
    confidentiality="high",
    integrity="high",
    availability="high",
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
    resolved_chain = (
        call_chain
        if call_chain is not None
        else ["recv", "parse", "test_func", "memcpy"]
    )
    edge_evidence = []
    if verified:
        edge_evidence = [
            CallEdgeEvidence(
                caller=caller,
                callee=callee,
                kind="direct",
                evidence=f"CodeQL direct edge confirmed: {caller} calls {callee}",
            )
            for caller, callee in zip(resolved_chain, resolved_chain[1:])
        ]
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
        cvss_metrics=TEST_CVSS,
        exploitability="Remote code execution via crafted input",
        attack_vectors=["network"],
        source_function=source,
        sink_function=sink,
        call_chain=resolved_chain,
        edge_evidence=edge_evidence,
        confidence=confidence,
        verified=verified,
        verification_evidence=verification_evidence,
        exploitation_primitive=exploitation_primitive,
    )


def _observed_edges(entry: VulnerabilityReportEntry):
    return frozenset(
        (
            "before",
            edge.caller,
            entry.function_address if edge.caller == entry.function_name else "0x1000",
            edge.callee,
            entry.function_address if edge.callee == entry.function_name else "0x2000",
        )
        for edge in entry.edge_evidence
    )


def _observed_flow(entry: VulnerabilityReportEntry):
    return frozenset({
        ("before", entry.function_name, entry.function_address),
        ("before", entry.source_function, "0x1000"),
        ("before", entry.sink_function, "0x2000"),
    })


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

    def test_static_provenance_gate_can_reach_default_threshold(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="CodeQL confirmed the changed construct and every direct edge",
            exploitation_primitive="Statically inferred controlled write primitive",
        )
        report = _make_report(findings=[entry])
        verified_edges = _observed_edges(entry)

        _enforce_tool_provenance(report, verified_edges, _observed_flow(entry))
        score = score_report(report, verified_direct_edges=verified_edges)

        assert score.score >= 0.7
        assert score.has_exploit_prim == 1.0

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

    def test_call_chain_without_edge_evidence_gets_no_path_credit(self):
        report = _make_report(findings=[_make_entry(verified=False)])

        qs = score_report(report)

        assert qs.has_call_chains == 0.0
        assert qs.has_source_sink == 0.0

    def test_supported_call_chain_gets_path_credit(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Concrete direct edge evidence " * 2,
        )
        report = _make_report(findings=[entry])

        qs = score_report(report)

        assert qs.has_call_chains == 1.0
        assert qs.has_source_sink == 1.0

    def test_verified_claim_requires_observed_direct_edges(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Concrete direct edge evidence " * 2,
            exploitation_primitive="Controlled memory corruption primitive",
        )
        report = _make_report(findings=[entry])

        score = score_report(
            report,
            verified_direct_edges=frozenset(),
        )

        assert score.has_verification == 0.0

    def test_ordered_static_evidence_uses_reference_provenance(self):
        entry = _make_entry(
            verified=False,
            call_chain=[],
            source=None,
            sink=None,
        )
        entry.verified = True
        entry.verification_evidence = (
            "Paired pseudocode confirms the missing lifetime guard and its fix."
        )
        entry.ordered_evidence = [
            StaticEvidenceStep(
                role="before",
                function_name=entry.function_name,
                function_address=entry.function_address,
                kind="lifetime",
                evidence_id="before-reference",
                description="The vulnerable version leaves the object unrooted.",
            ),
            StaticEvidenceStep(
                role="after",
                function_name=entry.function_name,
                function_address=entry.function_address,
                kind="lifetime",
                evidence_id="after-reference",
                description="The patched version roots it across the operation.",
            ),
        ]
        report = _make_report(findings=[entry])

        accepted = score_report(
            report,
            verified_direct_edges=frozenset(),
            static_evidence_ids=frozenset({"before-reference", "after-reference"}),
        )
        rejected = score_report(
            report,
            verified_direct_edges=frozenset(),
            static_evidence_ids=frozenset({"before-reference"}),
        )

        assert accepted.has_verification == 1.0
        assert rejected.has_verification == 0.0

    def test_unproven_verified_claim_is_downgraded(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Concrete direct edge evidence " * 2,
            exploitation_primitive="Controlled memory corruption primitive",
        )
        report = _make_report(findings=[entry])

        path_downgraded, data_flow_downgraded = _enforce_tool_provenance(
            report, frozenset()
        )

        assert path_downgraded == 1
        assert data_flow_downgraded == 1
        assert not entry.verified
        assert entry.verification_evidence == ""
        assert entry.exploitation_primitive == "Controlled memory corruption primitive"
        assert entry.source_function is None
        assert entry.sink_function is None
        diagnostics = {item.code: item.category for item in report.analysis_diagnostics}
        assert diagnostics["unsupported_static_verification"] == "agent_error"
        assert diagnostics["unsupported_data_flow_claim"] == "agent_error"

    def test_observed_direct_edges_preserve_verified_claim(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Concrete direct edge evidence " * 2,
        )
        report = _make_report(findings=[entry])
        observed = _observed_edges(entry)

        path_downgraded, data_flow_downgraded = _enforce_tool_provenance(
            report, observed, _observed_flow(entry)
        )
        assert path_downgraded == 0
        assert data_flow_downgraded == 0
        assert entry.verified


class TestToolEvidenceRegistry:
    def test_records_successful_get_call_edges_output(self):
        from patchpoc.agents.llm_hooks import (
            _record_verified_direct_edges,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_verified_direct_edges(
            "get_call_edges",
            '{"status":"success","role":"before","edges":['
            '{"caller":"parse","caller_address":"0x1000",'
            '"callee":"consume","callee_address":"0x1100"}]}'
        )

        assert get_verified_direct_edges() == frozenset({
            ("before", "parse", "0x1000", "consume", "0x1100")
        })

    def test_records_only_verified_edges_from_ordered_chain(self):
        from patchpoc.agents.llm_hooks import (
            _record_verified_direct_edges,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_verified_direct_edges(
            "verify_call_chain",
            {
                "status": "success",
                "role": "before",
                "edges": [
                    {
                        "caller": "entry",
                        "caller_address": "0x1000",
                        "callee": "parse",
                        "callee_address": "0x1100",
                        "verified": True,
                    },
                    {
                        "caller": "parse",
                        "caller_address": "0x1100",
                        "callee": "copy",
                        "callee_address": "0x1200",
                        "verified": False,
                    },
                ],
            },
        )

        assert get_verified_direct_edges() == frozenset({
            ("before", "entry", "0x1000", "parse", "0x1100")
        })

    def test_ignores_edges_from_other_tools(self):
        from patchpoc.agents.llm_hooks import (
            _record_verified_direct_edges,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_verified_direct_edges(
            "get_function_context",
            {"status": "success", "edges": [{"caller": "a", "callee": "b"}]},
        )

        assert get_verified_direct_edges() == frozenset()

    def test_records_invalid_input_role_as_agent_error(self):
        from patchpoc.agents.llm_hooks import (
            _record_invalid_input_role,
            get_tool_diagnostics,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_invalid_input_role(
            "get_function_context",
            {"role": "unknown", "function_name_or_address": "parse"},
        )

        assert get_tool_diagnostics() == ((
            "agent_error",
            "invalid_input_role",
            "The agent called get_function_context with role='unknown'; "
            "the allowed values are 'before' and 'after'.",
        ),)

    def test_cve_match_is_not_applicable_to_blind_diff(self):
        entry = _make_entry()
        entry.cve_id = "CVE-2025-1234"
        report = _make_report(findings=[entry], cve_id="CVE-2025-1234")

        with_cve = score_report(report, has_cve=True)
        without_cve = score_report(report, has_cve=False)
        assert with_cve.has_cve_match
        assert not without_cve.has_cve_match

    def test_missing_cve_does_not_change_static_analysis_score(self):
        report = _make_report()  # no cve_id on findings
        with_cve = score_report(report, has_cve=True)
        without_cve = score_report(report, has_cve=False)
        assert with_cve.score == without_cve.score

    def test_wrong_cve_does_not_count_as_match(self):
        entry = _make_entry()
        entry.cve_id = "CVE-2025-9999"
        report = _make_report(findings=[entry])

        qs = score_report(
            report,
            has_cve=True,
            expected_cve_id="CVE-2025-1234",
        )

        assert not qs.has_cve_match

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
            _make_entry(
                func_name="f1",
                verified=True,
                verification_evidence=(
                    "Confirmed the missing bounds check in vulnerable code and "
                    "the corresponding check in patched code"
                ),
            ),
            _make_entry(func_name="f2", vuln_type="UAF", verified=False),
        ])
        qs = score_report(report)
        assert qs.has_verification == 0.5

    def test_verified_flag_without_edge_evidence_is_not_corroborated(self):
        entry = _make_entry(
            verified=True,
            verification_evidence=(
                "Confirmed vulnerable and patched constructs with concrete code"
            ),
        )
        entry.edge_evidence = []

        with pytest.raises(Exception, match="edge_evidence"):
            _make_report(findings=[entry])

    def test_inferred_edge_cannot_support_verification(self):
        entry = _make_entry(
            verified=True,
            verification_evidence=(
                "Confirmed vulnerable and patched constructs with concrete code"
            ),
        )
        entry.edge_evidence[1].kind = "inferred"

        with pytest.raises(Exception, match="edge_evidence"):
            _make_report(findings=[entry])


class TestCveSynchronization:
    def test_blind_diff_clears_agent_invented_cve_context(self):
        entry = _make_entry()
        entry.cve_id = "CVE-2025-9999"
        report = _make_report(findings=[entry], cve_id="CVE-2025-9999")
        report.cve_correlation = "Agent-invented correlation"

        _synchronize_report_cve(report, "")

        assert report.cve_id is None
        assert report.cve_correlation is None
        assert report.findings[0].cve_id is None

    def test_input_cve_is_not_assigned_to_unmatched_finding(self):
        report = _make_report(findings=[_make_entry()])

        _synchronize_report_cve(report, "CVE-2025-1234")

        assert report.cve_id == "CVE-2025-1234"
        assert report.findings[0].cve_id is None

    def test_multiple_findings_are_not_all_assigned_to_input_cve(self):
        report = _make_report(findings=[_make_entry(), _make_entry(func_name="other")])

        _synchronize_report_cve(report, "CVE-2025-1234")

        assert report.cve_id == "CVE-2025-1234"
        assert all(finding.cve_id is None for finding in report.findings)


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
            inputs={"vuln_db": "/db/vuln", "patched_db": "/db/patched", "cve_id": ""},
            prebuilt_diff_result=MagicMock(),
            can_call_tools=kwargs.pop("can_call_tools", True),
            **kwargs,
        )

    @patch(
        "patchpoc.tools.codeql_builder.build_deterministic_codeql_context",
        return_value=None,
    )
    def test_audit_all_prefetches_unmatched_functions(self, mock_build):
        unmatched = [MagicMock(name="removed")]
        loop = AnalysisLoop.__new__(AnalysisLoop)
        loop.mcp = MagicMock(binql_tools=[MagicMock()])
        loop.inputs = {
            "vuln_db": "/db/vuln",
            "patched_db": "/db/patched",
            "cve_id": "",
            "audit_all": True,
        }
        loop.prebuilt_diff = MagicMock(
            candidate_functions=[], unmatched_functions=unmatched
        )

        loop._build_deterministic_context()

        assert mock_build.call_args.kwargs["unmatched_functions"] == unmatched

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_preserves_specific_cwe_in_final_report(
        self, mock_tc, mock_reset, mock_crew
    ):
        entry = _make_entry(vuln_type="Double Free")
        entry.cwe_id = "CWE-415"
        report = _make_report(findings=[entry])
        mock_result = MagicMock(pydantic=report)
        mock_crew.return_value.kickoff.return_value = mock_result
        loop = self._make_loop(
            MagicMock(),
            mock_result,
            can_call_tools=False,
        )

        result = loop.run()

        assert result.pydantic.findings[0].cwe_id == "CWE-415"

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
        with patch(
            "patchpoc.agents.llm_hooks.get_verified_direct_edges",
            return_value=frozenset({
                ("before", "recv", "0x1000", "parse", "0x2000"),
                ("before", "parse", "0x2000", "test_func", "0x1234"),
                ("before", "test_func", "0x1234", "memcpy", "0x3000"),
            }),
        ):
            result = loop.run()
        assert result is mock_result
        mock_crew_instance.kickoff.assert_called_once()
        assert mock_crew.call_args.kwargs["can_call_tools"] is True

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_replaces_unsanitized_json_dict_in_crew_output(
        self, mock_tc, mock_reset, mock_crew
    ):
        report = _make_report(findings=[
            _make_entry(
                verified=True,
                verification_evidence="Concrete code and edge evidence " * 2,
                exploitation_primitive="Statically derived controlled write primitive",
            ),
        ])
        mock_result = MagicMock(
            pydantic=None,
            json_dict=report.model_dump(mode="json"),
            raw=report.model_dump_json(),
        )
        mock_crew.return_value.kickoff.return_value = mock_result
        loop = self._make_loop(
            MagicMock(),
            mock_result,
            can_call_tools=False,
        )

        result = loop.run()

        assert result is mock_result
        finding = result.pydantic.findings[0]
        assert finding.exploitation_primitive == (
            "Statically derived controlled write primitive"
        )
        assert "unsupported_static_verification" in {
            item["code"] for item in result.json_dict["analysis_diagnostics"]
        }

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_propagates_disabled_tool_calling(
        self, mock_tc, mock_reset, mock_crew
    ):
        report = _make_report()
        mock_result = MagicMock()
        mock_result.pydantic = report
        mock_crew.return_value.kickoff.return_value = mock_result

        loop = self._make_loop(
            MagicMock(),
            mock_result,
            can_call_tools=False,
        )
        loop.run()

        assert mock_crew.call_args.kwargs["can_call_tools"] is False

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_report_only_mode_runs_once_without_new_evidence(
        self, mock_tc, mock_reset, mock_crew
    ):
        report = _make_report(findings=[])
        mock_result = MagicMock(pydantic=report)
        mock_crew.return_value.kickoff.return_value = mock_result

        loop = self._make_loop(
            MagicMock(),
            mock_result,
            can_call_tools=False,
            max_iterations=3,
            accept_threshold=0.9,
        )

        assert loop.run() is mock_result
        mock_crew.return_value.kickoff.assert_called_once()

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=0)
    def test_prebuilt_report_only_mode_runs_once_with_tool_capable_model(
        self, mock_tc, mock_reset, mock_crew
    ):
        report = _make_report(findings=[])
        mock_result = MagicMock(pydantic=report)
        mock_crew.return_value.kickoff.return_value = mock_result

        loop = self._make_loop(
            MagicMock(),
            mock_result,
            can_call_tools=True,
            max_iterations=3,
            accept_threshold=0.9,
        )
        loop._initial_codeql = MagicMock()
        loop._initial_deep_analysis = MagicMock()
        loop._initial_vuln_analysis = MagicMock()

        assert loop.run() is mock_result
        mock_crew.return_value.kickoff.assert_called_once()

    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.agents.llm_hooks.reset_tool_call_counter")
    @patch("patchpoc.agents.llm_hooks.get_tool_call_count", return_value=4)
    def test_iteration_feedback_changes_next_crew_input(
        self, mock_tc, mock_reset, mock_crew
    ):
        report = _make_report(findings=[_make_entry(verified=False)])
        mock_result = MagicMock(pydantic=report)
        mock_crew.return_value.kickoff.return_value = mock_result

        loop = self._make_loop(
            MagicMock(),
            mock_result,
            max_iterations=3,
            accept_threshold=0.99,
        )

        assert loop.run() is mock_result
        kickoff_calls = mock_crew.return_value.kickoff.call_args_list
        assert len(kickoff_calls) == 3
        first = json.loads(kickoff_calls[0].kwargs["inputs"]["iteration_feedback"])
        second = json.loads(kickoff_calls[1].kwargs["inputs"]["iteration_feedback"])
        assert first == {
            "contract_version": 1,
            "directives": [],
            "iteration": 1,
            "previous_findings": [],
            "prior_quality_score": None,
        }
        assert second["iteration"] == 2
        assert second["prior_quality_score"] > 0
        assert any("VERIFY 'test_func'" in item for item in second["directives"])
        assert second["previous_findings"] == [{
            "function_name": "test_func",
            "verified": False,
            "vulnerability_type": "Buffer Overflow",
        }]

    def test_refinement_merge_is_regated_and_representations_stay_synchronized(self):
        from patchpoc.cli import _merge_findings

        result = MagicMock(pydantic=_make_report(findings=[]))
        refinement_finding = _make_entry(
            func_name="refined_func",
            verified=True,
            verification_evidence="Static code and claimed edge evidence from refinement " * 2,
            exploitation_primitive="Claimed arbitrary write from refinement",
        ).model_dump(mode="json")

        _merge_findings(result, [refinement_finding])
        finalize_result(
            result,
            result.pydantic,
            verified_direct_edges=frozenset(),
            acceptance_threshold=0.7,
        )

        finding = result.pydantic.findings[0]
        assert finding.verified is False
        assert finding.exploitation_primitive == "Claimed arbitrary write from refinement"
        assert result.pydantic.analysis_quality is not None
        assert result.pydantic.analysis_quality.acceptance_threshold == 0.7
        assert result.pydantic.analysis_quality.meets_threshold is False
        assert result.json_dict == result.pydantic.model_dump(mode="json")
        assert json.loads(result.raw) == result.json_dict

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
            inputs={"vuln_db": "/db/v", "patched_db": "/db/p", "cve_id": cve_id},
            prebuilt_diff_result=MagicMock(),
            can_call_tools=True,
            has_cve=bool(cve_id),
        )

    @patch("patchpoc.tools.cve.get_cve_detail")
    def test_no_cve_returns_placeholder_without_enrichment(self, mock_get_detail):
        loop = self._make_loop_with_cve("")
        result = loop._fetch_cve_context()
        assert "No CVE ID provided" in result
        mock_get_detail.assert_not_called()

    @patch("patchpoc.tools.cve.get_cve_detail")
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
        mock_get_detail.assert_called_once_with(
            "CVE-2025-9999",
            github_token=None,
        )

    @patch("patchpoc.tools.cve.get_cve_detail")
    def test_fetch_failure_returns_error_context(self, mock_get_detail):
        mock_get_detail.side_effect = RuntimeError("connection refused")
        loop = self._make_loop_with_cve("CVE-2025-0001")
        result = loop._fetch_cve_context()

        assert "CVE-2025-0001" in result
        assert "failed" in result.lower()

    @patch("patchpoc.tools.cve.get_cve_detail")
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
            verification_evidence=(
                "confirmed buffer overflow via unchecked memcpy length"
            ),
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
