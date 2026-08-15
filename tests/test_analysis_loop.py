"""Tests for report finalization: quality scoring and tool-evidence gating."""

import itertools
from types import SimpleNamespace

from vdentify.agents.analysis_loop import (
    _enforce_tool_provenance,
    finalize_cvss,
    finalize_quality,
    finalize_tool_provenance,
    score_report,
    synchronize_result,
)
from vdentify.schemas.models import (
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
        call_chain if call_chain is not None else ["recv", "parse", "test_func", "memcpy"]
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
            for caller, callee in itertools.pairwise(resolved_chain)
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
        source_instruction_address="0x1234",
        sink_instruction_address="0x1240",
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
    return frozenset(
        {
            (
                "before",
                entry.function_name,
                entry.function_address,
                entry.source_instruction_address,
                entry.sink_instruction_address,
            ),
        },
    )


def _make_report(
    findings: list[VulnerabilityReportEntry] | None = None,
) -> VulnerabilityReport:
    if findings is None:
        findings = [_make_entry()]
    return VulnerabilityReport(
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
        report = _make_report(
            findings=[
                _make_entry(
                    confidence=0.9,
                    verified=True,
                    verification_evidence="memcpy(buf, src, len) with buf=256 and unchecked len",
                    exploitation_primitive="Stack buffer overflow via unchecked memcpy length",
                ),
                _make_entry(
                    func_name="func2",
                    vuln_type="UAF",
                    confidence=0.85,
                    verified=True,
                    verification_evidence="free(ptr) at line 15, ptr->fd at line 42",
                    exploitation_primitive="Use-after-free on heap object via dangling pointer",
                ),
            ],
        )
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
        assert score.has_verification == 1.0

    def test_low_confidence_scores_lower(self):
        report = _make_report(
            findings=[
                _make_entry(
                    confidence=0.3,
                    call_chain=[],
                    source=None,
                    sink=None,
                    root_cause="unclear — needs more analysis and investigation",
                ),
            ],
        )
        qs = score_report(report)
        # Even with some completeness, low confidence drags score down
        good_report = _make_report(findings=[_make_entry(confidence=0.9)])
        qs_good = score_report(good_report)
        assert qs.score < qs_good.score

    def test_call_chain_without_edge_evidence_gets_no_path_credit(self):
        report = _make_report(findings=[_make_entry(verified=False)])

        qs = score_report(report)

        assert qs.has_call_chains == 0.0

    def test_supported_call_chain_gets_path_credit(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Concrete direct edge evidence " * 2,
        )
        report = _make_report(findings=[entry])

        qs = score_report(report)

        assert qs.has_call_chains == 1.0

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

        path_downgraded, data_flow_downgraded = _enforce_tool_provenance(report, frozenset())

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
            report,
            observed,
            _observed_flow(entry),
        )
        assert path_downgraded == 0
        assert data_flow_downgraded == 0
        assert entry.verified


class TestToolEvidenceRegistry:
    def test_records_verified_edges_from_encoded_verify_call_chain_output(self):
        from vdentify.agents.llm_hooks import (
            _record_verified_direct_edges,
            get_verified_direct_edges,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_verified_direct_edges(
            "verify_call_chain",
            '{"status":"success","role":"before","edges":['
            '{"caller":"parse","caller_address":"0x1000",'
            '"callee":"consume","callee_address":"0x1100","verified":true}]}',
        )

        assert get_verified_direct_edges() == frozenset(
            {("before", "parse", "0x1000", "consume", "0x1100")},
        )

    def test_records_only_verified_edges_from_ordered_chain(self):
        from vdentify.agents.llm_hooks import (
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

        assert get_verified_direct_edges() == frozenset(
            {("before", "entry", "0x1000", "parse", "0x1100")},
        )

    def test_ignores_edges_from_other_tools(self):
        from vdentify.agents.llm_hooks import (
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
        from vdentify.agents.llm_hooks import (
            _record_invalid_input_role,
            get_tool_diagnostics,
            reset_tool_call_counter,
        )

        reset_tool_call_counter()
        _record_invalid_input_role(
            "get_pseudocode",
            {"role": "unknown", "function_name_or_address": "parse"},
        )

        assert get_tool_diagnostics() == (
            (
                "agent_error",
                "invalid_input_role",
                (
                    "The agent called get_pseudocode with role='unknown'; "
                    "the allowed values are 'before' and 'after'."
                ),
            ),
        )

    def test_verified_findings_score_higher(self):
        """Verified findings should score significantly higher than unverified."""
        unverified_report = _make_report(
            findings=[
                _make_entry(confidence=0.9),
            ],
        )
        verified_report = _make_report(
            findings=[
                _make_entry(
                    confidence=0.9,
                    verified=True,
                    verification_evidence=(
                        "memcpy(buf, src, len) where buf is 256 bytes "
                        "and len is unchecked"
                    ),
                ),
            ],
        )
        qs_unverified = score_report(unverified_report)
        qs_verified = score_report(verified_report)
        assert qs_verified.score > qs_unverified.score
        assert qs_verified.has_verification == 1.0
        assert qs_unverified.has_verification == 0.0

    def test_partial_verification(self):
        """Reports with some verified and some unverified findings."""
        report = _make_report(
            findings=[
                _make_entry(
                    func_name="f1",
                    verified=True,
                    verification_evidence=(
                        "Confirmed the missing bounds check in vulnerable code and "
                        "the corresponding check in patched code"
                    ),
                ),
                _make_entry(func_name="f2", vuln_type="UAF", verified=False),
            ],
        )
        qs = score_report(report)
        assert qs.has_verification == 0.5

    def test_verified_flag_without_edge_evidence_is_not_corroborated(self):
        """A call chain with no edge evidence downgrades instead of aborting.

        Raising here would discard the whole report — and with it every
        candidate's work — because the report writer's output is parsed before
        ``_reconcile_standalone_findings`` restores the pipeline's own
        verification state. Downgrading keeps the same guarantee.
        """
        entry = _make_entry(
            verified=True,
            verification_evidence=(
                "Confirmed vulnerable and patched constructs with concrete code"
            ),
        )
        entry.edge_evidence = []

        parsed = VulnerabilityReportEntry.model_validate(entry.model_dump())

        assert parsed.verified is False
        assert score_report(_make_report(findings=[parsed])).has_verification == 0.0

    def test_inferred_edge_cannot_support_verification(self):
        entry = _make_entry(
            verified=True,
            verification_evidence=(
                "Confirmed vulnerable and patched constructs with concrete code"
            ),
        )
        entry.edge_evidence[1].kind = "inferred"

        parsed = VulnerabilityReportEntry.model_validate(entry.model_dump())

        assert parsed.verified is False
        assert score_report(_make_report(findings=[parsed])).has_verification == 0.0

    def test_short_verification_evidence_downgrades_report_entry(self):
        """The shared threshold applies identically to findings and report entries."""
        entry = _make_entry(verified=True, verification_evidence="too short")

        parsed = VulnerabilityReportEntry.model_validate(entry.model_dump())

        assert parsed.verified is False


class TestFinalizeResult:
    """The finalization steps apply the evidence gate and sync representations.

    The order mirrors the production sequence in ``cli.py``: CVSS, tool
    provenance, quality, then result synchronization.
    """

    def test_downgrades_uncorroborated_claims_and_syncs_representations(self):
        entry = _make_entry(
            verified=True,
            verification_evidence="Confirmed overflow via unchecked memcpy length copy",
        )
        report = _make_report(findings=[entry])
        result = SimpleNamespace(pydantic=None, json_dict=None, raw=None)

        # No tool-collected provenance is supplied, so the verified claim and the
        # source/sink labels cannot be corroborated and must be downgraded.
        finalize_cvss(report)
        path_downgraded, data_flow_downgraded = finalize_tool_provenance(report)
        finalize_quality(report)
        synchronize_result(result, report)

        assert path_downgraded == 1
        assert data_flow_downgraded == 1
        assert report.findings[0].verified is False
        assert report.findings[0].source_function is None
        assert report.findings[0].sink_function is None
        assert report.analysis_quality is not None
        assert result.pydantic is report
        assert result.json_dict == report.model_dump(mode="json")
        assert result.raw == report.model_dump_json()


class TestIndirectTransitionProvenance:
    """Only a direct transition can be corroborated by recorded call edges."""

    def test_a_callback_step_prevents_corroborated_verification(self):
        """`inferred` was rejected and the other indirect kinds were not.

        A chain of A -> B direct (verified) and B -> C callback (unverified)
        passed as corroborated, while the step that completed it rested on the
        model's reading alone.
        """
        entry = _make_entry(
            verified=True,
            verification_evidence=("CodeQL confirmed the changed construct and every direct edge"),
            exploitation_primitive="Statically inferred controlled write primitive",
        )
        entry.edge_evidence[-1] = CallEdgeEvidence(
            caller=entry.edge_evidence[-1].caller,
            callee=entry.edge_evidence[-1].callee,
            kind="callback",
            evidence="The handler pointer is installed by the registration table.",
        )
        report = _make_report(findings=[entry])

        path_downgraded, _ = _enforce_tool_provenance(
            report,
            _observed_edges(entry),
            _observed_flow(entry),
        )

        assert path_downgraded == 1
        assert entry.verified is False

    def test_a_withdrawn_flow_claim_also_withdraws_the_verification(self):
        """The two used to disagree.

        `verified` was judged before the flow claim was stripped, so a finding
        kept verified=True and a verification_evidence sentence describing a
        value reaching a write, while the source and sink that sentence refers
        to had just been removed for having no recorded flow.
        """
        entry = _make_entry(
            verified=True,
            verification_evidence=("The value from 0x10 reaches the unsafe write at 0x20 directly"),
            exploitation_primitive="Statically inferred controlled write primitive",
        )
        report = _make_report(findings=[entry])

        path_downgraded, data_flow_downgraded = _enforce_tool_provenance(
            report,
            _observed_edges(entry),
            frozenset(),  # no recorded value flow at all
        )

        assert data_flow_downgraded == 1
        assert entry.source_function is None
        assert path_downgraded == 1
        assert entry.verified is False
        assert entry.verification_evidence == ""
