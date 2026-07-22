"""Tests for Pydantic output models."""

import pytest

from patchpoc.schemas.models import (
    CVEContext,
    CVSS31Metrics,
    CallEdgeEvidence,
    CandidateInvestigation,
    CandidateFunction,
    CodeQLQueryResult,
    DeepAnalysisEntry,
    DeepAnalysisResult,
    DiffCheckResult,
    FunctionAnalysisStatus,
    FunctionContext,
    PatchDescription,
    SeverityLevel,
    StaticEvidenceStep,
    ToolError,
    VulnAnalysisResult,
    VulnerabilityFinding,
    VulnerabilityReport,
    VulnerabilityReportEntry,
    WeaknessHypothesis,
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


def test_candidate_investigation_normalizes_cwe_hypotheses():
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                invariant="The state must remain within the accepted domain.",
                causal_operation="The changed operation consumes an unchecked state.",
                demonstrated_effect="An unsupported state reaches the operation.",
                candidate_cwe_ids=["cwe-020", "CWE-20", "CWE-703"],
            )
        ],
    )

    assert investigation.weakness_hypotheses[0].candidate_cwe_ids == [
        "CWE-20",
        "CWE-703",
    ]


def test_candidate_assessment_schema_has_no_bug_class_examples():
    import json

    from patchpoc.schemas.models import CandidateAssessment

    schema = json.dumps(CandidateAssessment.model_json_schema())
    assert "CWE-120" not in schema
    assert "memcpy" not in schema
    assert "Use-After-Free" not in schema


class TestCVEContext:
    def test_minimal(self):
        ctx = CVEContext(cve_id="CVE-2024-1234")
        assert ctx.cve_id == "CVE-2024-1234"
        assert ctx.description == ""
        assert ctx.cvss_score is None
        assert ctx.cwes == []
        assert ctx.references == []
        assert ctx.epss_score is None
        assert ctx.in_cisa_kev is False
        assert ctx.has_public_exploits is False
        assert ctx.exploit_count == 0
        assert ctx.priority_rating is None

    def test_full(self):
        ctx = CVEContext(
            cve_id="CVE-2024-1234",
            description="A buffer overflow in parse_header()",
            cvss_score=9.8,
            cvss_severity="CRITICAL",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cwes=["CWE-122", "CWE-787"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"],
            epss_score=0.95,
            epss_percentile=0.99,
            in_cisa_kev=True,
            has_public_exploits=True,
            exploit_count=5,
            priority_rating="A+",
        )
        assert ctx.cvss_score == 9.8
        assert len(ctx.cwes) == 2
        assert "CWE-122" in ctx.cwes
        assert ctx.epss_score == 0.95
        assert ctx.in_cisa_kev is True
        assert ctx.priority_rating == "A+"


class TestCandidateFunction:
    def test_valid(self):
        cf = CandidateFunction(
            primary_name="vulnerable_func",
            primary_address="0x401000",
            secondary_name="patched_func",
            secondary_address="0x401000",
            similarity=0.85,
            confidence=0.95,
        )
        assert cf.primary_name == "vulnerable_func"
        assert cf.similarity == 0.85

    def test_serialization(self):
        cf = CandidateFunction(
            primary_name="f",
            primary_address="0x0",
            secondary_name="f",
            secondary_address="0x0",
            similarity=0.0,
            confidence=1.0,
        )
        data = cf.model_dump()
        assert data["primary_name"] == "f"
        assert isinstance(data["similarity"], float)


class TestDiffCheckResult:
    def test_empty_candidates(self):
        result = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="No changes found",
        )
        assert result.total_functions == 100
        assert len(result.candidate_functions) == 0

    def test_with_candidates(self):
        result = DiffCheckResult(
            total_functions=50,
            candidate_functions=[
                CandidateFunction(
                    primary_name="parse_input",
                    primary_address="0x4010a0",
                    secondary_name="parse_input",
                    secondary_address="0x4010b0",
                    similarity=0.72,
                    confidence=0.98,
                )
            ],
            summary="1 candidate function identified",
        )
        assert len(result.candidate_functions) == 1
        assert result.candidate_functions[0].similarity == 0.72

    def test_unmatched_defaults_empty(self):
        result = DiffCheckResult(
            total_functions=10,
            candidate_functions=[],
            summary="test",
        )
        assert result.unmatched_functions == []

    def test_with_unmatched_functions(self):
        from patchpoc.schemas.models import UnmatchedFunction
        result = DiffCheckResult(
            total_functions=10,
            candidate_functions=[],
            unmatched_functions=[
                UnmatchedFunction(name="new_security_check", address="0x405000", binary="patched"),
                UnmatchedFunction(name="old_unsafe_fn", address="0x404000", binary="vulnerable"),
            ],
            summary="2 unmatched functions found",
        )
        assert len(result.unmatched_functions) == 2
        assert result.unmatched_functions[0].binary == "patched"
        assert result.unmatched_functions[1].binary == "vulnerable"


class TestFunctionContext:
    def test_defaults(self):
        ctx = FunctionContext(
            function_name="test_func",
            address="0x401000",
            vuln_decompiled_code="int x = buf[i];",
            patched_decompiled_code="if (i < len) { int x = buf[i]; }",
        )
        assert ctx.callers == []
        assert ctx.callees == []
        assert ctx.string_references == []
        assert ctx.vulnerable_analysis_status == []
        assert ctx.patched_analysis_status == []

    def test_preserves_extractor_failure_provenance(self):
        ctx = FunctionContext(
            function_name="test_func",
            address="0x401000",
            vuln_decompiled_code="(not available)",
            patched_decompiled_code="int test_func(void) { return 0; }",
            vulnerable_analysis_status=[
                FunctionAnalysisStatus(
                    stage="decompile",
                    status="failure",
                    error_kind="DecompilerError",
                    message="decompiler unavailable",
                )
            ],
        )

        assert ctx.vulnerable_analysis_status[0].status == "failure"

    def test_with_context(self):
        ctx = FunctionContext(
            function_name="process",
            address="0x402000",
            vuln_decompiled_code="void process(char *buf) { ... }",
            patched_decompiled_code="void process(char *buf, int len) { ... }",
            callers=["main", "handler"],
            callees=["memcpy", "strlen"],
            string_references=["error: buffer overflow"],
        )
        assert len(ctx.callers) == 2
        assert "memcpy" in ctx.callees


class TestSeverityLevel:
    def test_values(self):
        assert SeverityLevel.CRITICAL == "critical"
        assert SeverityLevel.HIGH == "high"
        assert SeverityLevel.MEDIUM == "medium"
        assert SeverityLevel.LOW == "low"
        assert SeverityLevel.INFO == "info"


class TestVulnerabilityFinding:
    def test_valid_finding(self):
        finding = VulnerabilityFinding(
            function_name="parse_packet",
            function_address="0x401500",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            cve_id="CVE-2024-1234",
            root_cause="Missing length validation on user input",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="Remote code execution via crafted network packet",
            attack_vectors=["Network", "Adjacent Network"],
            confidence=0.92,
        )
        assert finding.severity == SeverityLevel.HIGH
        assert finding.cvss_estimate == 8.1
        assert finding.cve_id == "CVE-2024-1234"
        assert len(finding.attack_vectors) == 2

    def test_finding_without_cve(self):
        finding = VulnerabilityFinding(
            function_name="parse_packet",
            function_address="0x401500",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="Missing length validation on user-supplied input",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="Remote code execution via crafted packet",
            attack_vectors=["Network"],
            confidence=0.9,
        )
        assert finding.cve_id is None

    def test_static_primitive_does_not_require_verified_call_chain(self):
        finding = VulnerabilityFinding(
            function_name="parse_packet",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="Object lifetime is not preserved during parsing",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="Potential code execution remains unverified",
            attack_vectors=["Network"],
            confidence=0.7,
            verified=False,
            exploitation_primitive="Arbitrary write",
        )
        assert finding.exploitation_primitive == "Arbitrary write"

    def test_unsupported_verified_chain_is_downgraded(self):
        finding = VulnerabilityFinding(
            function_name="parse_object",
            function_address="0x401500",
            vulnerability_type="State Confusion",
            cwe_id="CWE-20",
            root_cause="An unvalidated state value selects an invalid object operation.",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="The invalid state can terminate the privileged process.",
            attack_vectors=["Crafted input state"],
            confidence=0.8,
            call_chain=["entry", "parse_object"],
            edge_evidence=[
                CallEdgeEvidence(
                    caller="entry",
                    callee="parse_object",
                    kind="inferred",
                    evidence="The transition is inferred from shared state only.",
                )
            ],
            verified=True,
            verification_evidence=(
                "The changed state check is visible, but the transition is not direct."
            ),
        )

        assert not finding.verified

    def test_verified_local_temporal_finding_uses_ordered_evidence(self):
        finding = VulnerabilityFinding(
            function_name="parse_object",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="The object is not rooted while allocation can trigger collection.",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="A collected object can be dereferenced by the parser.",
            attack_vectors=["Crafted parser input"],
            confidence=0.9,
            verified=True,
            verification_evidence=(
                "The before and after pseudocode establish the missing root and "
                "the patched lifetime boundary."
            ),
            ordered_evidence=[
                StaticEvidenceStep(
                    role="before",
                    function_name="parse_object",
                    function_address="0x401500",
                    kind="allocation",
                    evidence_id="before-reference",
                    description="The parser allocates and retains the managed object.",
                ),
                StaticEvidenceStep(
                    role="after",
                    function_name="parse_object",
                    function_address="0x401520",
                    kind="lifetime",
                    evidence_id="after-reference",
                    description="The patch roots the object across the parser lifetime.",
                ),
            ],
        )

        assert finding.call_chain == []
        assert finding.verified

    def test_source_and_sink_are_not_forced_to_call_chain_endpoints(self):
        finding = VulnerabilityFinding(
            function_name="parse_object",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="A managed object can be collected while parsing continues.",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            cvss_metrics=TEST_CVSS,
            exploitability="A later parser dereference can access released storage.",
            attack_vectors=["Crafted parser input"],
            confidence=0.7,
            source_function="load_buffer",
            sink_function="collector",
            call_chain=["protected_parse", "parse_object"],
        )

        assert finding.source_function == "load_buffer"
        assert finding.sink_function == "collector"

    def test_cvss_bounds(self):
        with pytest.raises(Exception):
            VulnerabilityFinding(
                function_name="f",
                function_address="0x0",
                vulnerability_type="t",
                cwe_id="CWE-0",
                root_cause="r",
                severity=SeverityLevel.LOW,
                cvss_estimate=11.0,  # out of range
                cvss_metrics=TEST_CVSS,
                exploitability="e",
                attack_vectors=[],
                confidence=0.5,
            )

    def test_confidence_bounds(self):
        with pytest.raises(Exception):
            VulnerabilityFinding(
                function_name="f",
                function_address="0x0",
                vulnerability_type="t",
                cwe_id="CWE-0",
                root_cause="r",
                severity=SeverityLevel.LOW,
                cvss_estimate=5.0,
                cvss_metrics=TEST_CVSS,
                exploitability="e",
                attack_vectors=[],
                confidence=1.5,  # out of range
            )


class TestVulnerabilityReport:
    def test_model_facing_schema_excludes_deterministic_fields(self):
        properties = VulnerabilityReport.model_json_schema()["properties"]

        assert "analysis_diagnostics" not in properties
        assert "analysis_quality" not in properties

    def test_full_report(self):
        report = VulnerabilityReport(
            cve_id="CVE-2024-1234",
            executive_summary="1 high-severity vulnerability found in parse_packet",
            binary_info="ELF x86_64, dynamically linked",
            total_findings=1,
            findings=[
                VulnerabilityReportEntry(
                    function_name="parse_packet",
                    function_address="0x401500",
                    vulnerability_type="Buffer Overflow",
                    cwe_id="CWE-120",
                    cve_id="CVE-2024-1234",
                    root_cause="Missing bounds check on input buffer length",
                    patch_description=PatchDescription(
                        what_changed="Added length validation before memcpy",
                        how_it_fixes="Ensures copy size never exceeds buffer capacity",
                    ),
                    severity=SeverityLevel.HIGH,
                    cvss_estimate=8.1,
                    cvss_metrics=TEST_CVSS,
                    exploitability="Remote code execution via crafted packet",
                    attack_vectors=["Network"],
                )
            ],
            overall_risk_assessment="High risk - remote code execution possible",
            cve_correlation="Findings match CVE-2024-1234 advisory description",
            recommendations=["Update to patched version immediately"],
        )
        assert report.total_findings == 1
        assert report.cve_id == "CVE-2024-1234"
        assert report.findings[0].cwe_id == "CWE-120"
        assert report.findings[0].cve_id == "CVE-2024-1234"
        assert report.cve_correlation != ""
        assert len(report.recommendations) == 1

    def test_empty_report(self):
        report = VulnerabilityReport(
            executive_summary="No vulnerabilities found",
            binary_info="ELF x86_64",
            total_findings=0,
            findings=[],
            overall_risk_assessment="Low risk",
        )
        assert report.total_findings == 0
        assert report.recommendations == []

    def test_json_roundtrip(self):
        report = VulnerabilityReport(
            executive_summary="Test",
            binary_info="Test binary",
            total_findings=0,
            findings=[],
            overall_risk_assessment="None",
        )
        json_str = report.model_dump_json()
        restored = VulnerabilityReport.model_validate_json(json_str)
        assert restored.executive_summary == "Test"


class TestCodeQLQueryResult:
    def test_empty_contexts(self):
        result = CodeQLQueryResult(function_contexts=[])
        assert result.function_contexts == []

    def test_with_contexts(self):
        result = CodeQLQueryResult(
            function_contexts=[
                FunctionContext(
                    function_name="foo",
                    address="0x1000",
                    vuln_decompiled_code="int foo() { return 0; }",
                    patched_decompiled_code="int foo() { return 1; }",
                ),
            ]
        )
        assert len(result.function_contexts) == 1
        assert result.function_contexts[0].function_name == "foo"

    def test_json_roundtrip(self):
        result = CodeQLQueryResult(
            function_contexts=[
                FunctionContext(
                    function_name="bar",
                    address="0x2000",
                    vuln_decompiled_code="void bar() {}",
                    patched_decompiled_code="void bar(int n) {}",
                    callers=["main"],
                    callees=["malloc"],
                    string_references=["error"],
                ),
            ]
        )
        restored = CodeQLQueryResult.model_validate_json(result.model_dump_json())
        assert restored.function_contexts[0].callers == ["main"]


class TestVulnAnalysisResult:
    def test_empty_findings(self):
        result = VulnAnalysisResult(findings=[])
        assert result.findings == []

    def test_with_findings(self):
        result = VulnAnalysisResult(
            findings=[
                VulnerabilityFinding(
                    function_name="process",
                    function_address="0x3000",
                    vulnerability_type="Use-After-Free",
                    cwe_id="CWE-416",
                    root_cause="Object freed then accessed via dangling pointer",
                    severity=SeverityLevel.CRITICAL,
                    cvss_estimate=9.8,
                    cvss_metrics=TEST_CVSS,
                    exploitability="Remote code execution",
                    attack_vectors=["Network"],
                    confidence=0.95,
                ),
            ]
        )
        assert len(result.findings) == 1
        assert result.findings[0].severity == SeverityLevel.CRITICAL


class TestDeepAnalysisEntry:
    def test_minimal(self):
        entry = DeepAnalysisEntry(
            function_name="process_cmd",
            change_description="Added bounds check before memcpy",
            is_security_relevant=True,
            reasoning="Prevents buffer overflow by validating input length",
        )
        assert entry.function_name == "process_cmd"
        assert entry.is_security_relevant is True
        assert entry.data_flow_paths == []
        assert entry.callers_explored == []
        assert entry.summary == ""
        assert entry.needs_more_context is False

    def test_full(self):
        from patchpoc.schemas.models import DataFlowPath
        entry = DeepAnalysisEntry(
            function_name="parse_header",
            function_address="0x401234",
            change_description="Added length validation",
            is_security_relevant=True,
            reasoning="Prevents heap overflow",
            data_flow_paths=[
                DataFlowPath(
                    source_function="recv",
                    sink_function="memcpy",
                    call_chain=["recv", "parse_header", "memcpy"],
                    taint_description="recv reads into buf, parse_header passes length to memcpy",
                    confidence=0.9,
                ),
            ],
            callers_explored=["main", "handle_conn"],
            callees_explored=["memcpy", "strlen"],
            max_caller_depth=2,
            max_callee_depth=1,
            interesting_patterns=["unchecked size from network input"],
            summary="Network-reachable buffer overflow",
        )
        assert len(entry.data_flow_paths) == 1
        assert entry.max_caller_depth == 2
        assert "unchecked size" in entry.interesting_patterns[0]

    def test_needs_more_context(self):
        entry = DeepAnalysisEntry(
            function_name="wrapper",
            change_description="Changed call to inner_func",
            is_security_relevant=False,
            reasoning="Need to examine inner_func",
            needs_more_context=True,
            additional_functions_needed=["inner_func"],
        )
        assert entry.needs_more_context is True
        assert "inner_func" in entry.additional_functions_needed


class TestDeepAnalysisResult:
    def test_empty(self):
        result = DeepAnalysisResult(analyses=[])
        assert result.analyses == []
        assert result.total_functions_explored == 0

    def test_with_entries(self):
        result = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="func_a",
                    change_description="Added check",
                    is_security_relevant=True,
                    reasoning="Security fix",
                ),
                DeepAnalysisEntry(
                    function_name="func_b",
                    change_description="Refactored code",
                    is_security_relevant=False,
                    reasoning="Cosmetic change",
                ),
            ],
            total_functions_explored=8,
        )
        assert len(result.analyses) == 2
        assert result.total_functions_explored == 8

    def test_json_roundtrip(self):
        result = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="test",
                    change_description="test change",
                    is_security_relevant=False,
                    reasoning="test reason",
                ),
            ],
            total_functions_explored=1,
        )
        json_str = result.model_dump_json()
        restored = DeepAnalysisResult.model_validate_json(json_str)
        assert restored.analyses[0].function_name == "test"
        assert restored.total_functions_explored == 1


class TestPatchDescription:
    def test_basic(self):
        pd = PatchDescription(
            what_changed="Added null check before dereference",
            how_it_fixes="Prevents null pointer dereference crash",
        )
        assert "null check" in pd.what_changed

    def test_json_roundtrip(self):
        pd = PatchDescription(what_changed="a", how_it_fixes="b")
        restored = PatchDescription.model_validate_json(pd.model_dump_json())
        assert restored.what_changed == "a"


class TestVulnerabilityReportEntry:
    def test_entry_without_cve(self):
        entry = VulnerabilityReportEntry(
            function_name="fn",
            function_address="0x0",
            vulnerability_type="Integer Overflow",
            cwe_id="CWE-190",
            root_cause="Unchecked multiplication",
            patch_description=PatchDescription(
                what_changed="Added overflow check",
                how_it_fixes="Returns error on overflow",
            ),
            severity=SeverityLevel.MEDIUM,
            cvss_estimate=5.5,
            cvss_metrics=TEST_CVSS,
            exploitability="DoS via crafted input",
            attack_vectors=["Local"],
        )
        assert entry.cve_id is None
        assert entry.severity == SeverityLevel.MEDIUM


class TestFieldValidation:
    """Tests for field validators added to schemas."""

    def test_invalid_cwe_format_finding(self):
        """CWE ID must match CWE-NNN pattern."""
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="120",  # missing CWE- prefix
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_invalid_cwe_text(self):
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-abc",  # non-numeric
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_valid_cwe_formats(self):
        """Various valid CWE formats should be accepted."""
        for cwe in ("CWE-1", "CWE-120", "CWE-1234", "CWE-99999"):
            f = VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id=cwe,
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.LOW,
                cvss_estimate=3.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Denial of service via crash",
                attack_vectors=["Local"],
                confidence=0.5,
            )
            assert f.cwe_id == cwe

    def test_invalid_cve_format(self):
        with pytest.raises(Exception, match="CVE"):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                cve_id="cve-2024-1234",  # lowercase
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_empty_cve_becomes_none(self):
        f = VulnerabilityFinding(
            function_name="fn",
            function_address="0x0",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            cve_id="",  # empty string → None
            root_cause="Missing bounds check on buffer input",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.0,
            cvss_metrics=TEST_CVSS,
            exploitability="Remote code execution possible",
            attack_vectors=["Network"],
            confidence=0.9,
        )
        assert f.cve_id is None

    def test_root_cause_too_short(self):
        with pytest.raises(Exception):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                root_cause="short",  # < 10 chars
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_empty_attack_vectors_rejected(self):
        with pytest.raises(Exception):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=[],  # empty
                confidence=0.9,
            )

    def test_similarity_bounds(self):
        with pytest.raises(Exception):
            CandidateFunction(
                primary_name="f",
                primary_address="0x0",
                secondary_name="f",
                secondary_address="0x0",
                similarity=1.5,  # > 1.0
                confidence=0.8,
            )

    def test_report_entry_cwe_validated(self):
        """VulnerabilityReportEntry also validates CWE."""
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityReportEntry(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="INVALID",
                root_cause="Missing bounds check on buffer input",
                patch_description=PatchDescription(
                    what_changed="Added check",
                    how_it_fixes="Prevents overflow",
                ),
                severity=SeverityLevel.HIGH,
                cvss_estimate=8.0,
                cvss_metrics=TEST_CVSS,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
            )


# --- ToolError Tests ---


class TestToolError:
    def test_minimal(self):
        e = ToolError(
            tool_name="bindiff",
            error_type="timeout",
            message="Timed out after 60s",
        )
        assert e.retryable is True
        assert e.suggestion == ""

    def test_non_retryable(self):
        e = ToolError(
            tool_name="ida",
            error_type="not_found",
            message="Binary not found at path",
            retryable=False,
            suggestion="Check the binary path in config",
        )
        assert e.retryable is False
        assert "path" in e.suggestion
