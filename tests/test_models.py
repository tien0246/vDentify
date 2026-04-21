"""Tests for Pydantic output models."""

import pytest

from patchpoc.schemas.models import (
    AnalysisContext,
    CVEContext,
    CVEMatch,
    CandidateFunction,
    CodeQLQueryResult,
    DeepAnalysisEntry,
    DeepAnalysisResult,
    DiffCheckResult,
    ExploitArtifact,
    FunctionContext,
    PatchDescription,
    PipelineMetadata,
    SeverityLevel,
    ToolError,
    TRAPReport,
    TriggerStep,
    VulnAnalysisResult,
    VulnerabilityFinding,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)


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
            exploitability="Remote code execution via crafted packet",
            attack_vectors=["Network"],
            confidence=0.9,
        )
        assert finding.cve_id is None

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
                exploitability="e",
                attack_vectors=[],
                confidence=1.5,  # out of range
            )


class TestVulnerabilityReport:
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
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
            )


# --- CVEMatch Tests ---


class TestCVEMatch:
    def test_valid_match(self):
        m = CVEMatch(
            cve_id="CVE-2024-12345",
            matched=True,
            confidence=0.95,
            matched_finding="parse_request",
            reasoning="Root cause matches advisory description",
        )
        assert m.matched is True
        assert m.confidence == 0.95
        assert m.cwe_match is False
        assert m.cvss_delta is None

    def test_invalid_cve_format(self):
        with pytest.raises(Exception, match="Invalid CVE format"):
            CVEMatch(
                cve_id="not-a-cve",
                matched=False,
                confidence=0.0,
                reasoning="Bad ID",
            )

    def test_confidence_bounds(self):
        with pytest.raises(Exception):
            CVEMatch(
                cve_id="CVE-2024-0001",
                matched=False,
                confidence=1.5,
                reasoning="Out of range",
            )

    def test_full_fields(self):
        m = CVEMatch(
            cve_id="CVE-2023-44487",
            matched=True,
            confidence=0.85,
            matched_finding="handle_headers",
            reasoning="HTTP/2 rapid reset pattern confirmed",
            cwe_match=True,
            cvss_delta=-0.5,
        )
        assert m.cwe_match is True
        assert m.cvss_delta == -0.5


# --- ExploitArtifact Tests ---


class TestTriggerStep:
    def test_minimal(self):
        s = TriggerStep(step_number=1, action="connect", purpose="establish session")
        assert s.input_data == ""
        assert s.expected_state == ""

    def test_step_number_must_be_positive(self):
        with pytest.raises(Exception):
            TriggerStep(step_number=0, action="x", purpose="y")


class TestExploitArtifact:
    def _step(self, n: int = 1) -> TriggerStep:
        return TriggerStep(step_number=n, action="send payload", purpose="trigger bug")

    def test_minimal(self):
        ea = ExploitArtifact(
            target_finding="vuln_func",
            vulnerability_type="Buffer Overflow",
            trigger_steps=[self._step()],
            exploitation_strategy="Overwrite return address",
            confidence=0.7,
        )
        assert ea.prerequisites == []
        assert ea.mitigations == []
        assert ea.poc_code == ""

    def test_trigger_steps_required(self):
        with pytest.raises(Exception):
            ExploitArtifact(
                target_finding="f",
                vulnerability_type="UAF",
                trigger_steps=[],
                exploitation_strategy="reuse freed chunk",
                confidence=0.5,
            )

    def test_full_artifact(self):
        ea = ExploitArtifact(
            target_finding="process_cmd",
            vulnerability_type="Use-After-Free",
            trigger_steps=[
                TriggerStep(
                    step_number=1,
                    action="send ALLOC command",
                    purpose="allocate chunk",
                    input_data="ALLOC 64",
                    expected_state="chunk allocated at heap",
                ),
                TriggerStep(
                    step_number=2,
                    action="send FREE command",
                    purpose="free the chunk",
                ),
                TriggerStep(
                    step_number=3,
                    action="send REUSE command",
                    purpose="trigger UAF via dangling pointer",
                ),
            ],
            input_bytes="414c4c4f43203634",
            crash_signature="SIGSEGV at 0x41414141",
            exploitation_strategy="Heap spray + vtable overwrite",
            prerequisites=["authenticated session"],
            mitigations=["ASLR", "heap canary"],
            poc_code="import socket; ...",
            confidence=0.6,
        )
        assert len(ea.trigger_steps) == 3
        assert ea.trigger_steps[0].step_number == 1
        assert ea.mitigations == ["ASLR", "heap canary"]

    def test_confidence_bounds(self):
        with pytest.raises(Exception):
            ExploitArtifact(
                target_finding="f",
                vulnerability_type="BOF",
                trigger_steps=[self._step()],
                exploitation_strategy="s",
                confidence=2.0,
            )


# --- TRAPReport Tests ---


class TestPipelineMetadata:
    def test_defaults(self):
        m = PipelineMetadata()
        assert m.vuln_binary_hash == ""
        assert m.tool_versions == {}
        assert m.total_duration_seconds == 0.0
        assert m.iterations == 1
        assert m.quality_score == 0.0

    def test_quality_score_bounds(self):
        with pytest.raises(Exception):
            PipelineMetadata(quality_score=1.5)


class TestTRAPReport:
    def test_empty_report(self):
        r = TRAPReport()
        assert r.diff_result is None
        assert r.vulnerability_report is None
        assert r.cve_match is None
        assert r.exploit_artifacts == []
        assert isinstance(r.metadata, PipelineMetadata)

    def test_composed_report(self):
        diff = DiffCheckResult(
            total_functions=5,
            candidate_functions=[],
            summary="Minor patch",
        )
        cve_match = CVEMatch(
            cve_id="CVE-2024-0001",
            matched=True,
            confidence=0.9,
            reasoning="Confirmed match",
        )
        r = TRAPReport(
            metadata=PipelineMetadata(
                vuln_binary_name="target.bin",
                total_duration_seconds=42.5,
            ),
            diff_result=diff,
            cve_match=cve_match,
        )
        assert r.diff_result.total_functions == 5
        assert r.cve_match.cve_id == "CVE-2024-0001"
        assert r.metadata.vuln_binary_name == "target.bin"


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


# --- AnalysisContext Tests ---


class TestAnalysisContext:
    def test_default_creation(self):
        ctx = AnalysisContext()
        assert ctx.vuln_binary == ""
        assert ctx.cve_id == ""
        assert ctx.cve_context is None
        assert ctx.diff_result is None
        assert ctx.exploit_artifacts == []
        assert ctx.iteration == 0
        assert ctx.quality_score == 0.0

    def test_creation_with_inputs(self):
        ctx = AnalysisContext(
            vuln_binary="/tmp/vuln.bin",
            patched_binary="/tmp/patched.bin",
            cve_id="CVE-2024-9999",
            output_dir="/tmp/out",
        )
        assert ctx.vuln_binary == "/tmp/vuln.bin"
        assert ctx.cve_id == "CVE-2024-9999"

    def test_mutation(self):
        ctx = AnalysisContext()
        diff = DiffCheckResult(
            total_functions=3,
            candidate_functions=[],
            summary="test",
        )
        ctx.diff_result = diff
        ctx.iteration = 1
        ctx.quality_score = 0.75
        assert ctx.diff_result.total_functions == 3
        assert ctx.iteration == 1
        assert ctx.quality_score == 0.75

    def test_exploit_artifacts_list(self):
        ctx = AnalysisContext()
        step = TriggerStep(step_number=1, action="send", purpose="trigger")
        artifact = ExploitArtifact(
            target_finding="fn",
            vulnerability_type="BOF",
            trigger_steps=[step],
            exploitation_strategy="overwrite ret",
            confidence=0.5,
        )
        ctx.exploit_artifacts.append(artifact)
        assert len(ctx.exploit_artifacts) == 1
        assert ctx.exploit_artifacts[0].target_finding == "fn"

    def test_independent_instances(self):
        """Verify default_factory creates independent lists."""
        ctx1 = AnalysisContext()
        ctx2 = AnalysisContext()
        ctx1.exploit_artifacts.append("x")
        assert ctx2.exploit_artifacts == []
