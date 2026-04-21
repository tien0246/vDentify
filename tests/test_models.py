"""Tests for Pydantic output models."""

import pytest

from patchpoc.schemas.models import (
    CVEContext,
    CandidateFunction,
    CodeAnalysisResult,
    CodeChange,
    CodeQLQueryResult,
    DiffCheckResult,
    FunctionContext,
    PatchDescription,
    SeverityLevel,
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


class TestCodeChange:
    def test_security_relevant(self):
        change = CodeChange(
            function_name="parse_header",
            change_description="Added bounds check before memcpy",
            is_security_relevant=True,
            reasoning="Prevents buffer overflow by validating input length",
        )
        assert change.is_security_relevant is True
        assert change.needs_more_context is False

    def test_needs_more_context(self):
        change = CodeChange(
            function_name="wrapper",
            change_description="Changed call to inner_func",
            is_security_relevant=False,
            reasoning="Need to examine inner_func implementation",
            needs_more_context=True,
            additional_functions_needed=["inner_func"],
        )
        assert change.needs_more_context is True
        assert "inner_func" in change.additional_functions_needed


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
            root_cause="Missing length validation",
            severity=SeverityLevel.HIGH,
            cvss_estimate=8.1,
            exploitability="RCE",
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
                    root_cause="Missing bounds check",
                    patch_description=PatchDescription(
                        what_changed="Added length validation before memcpy",
                        how_it_fixes="Ensures copy size never exceeds buffer capacity",
                    ),
                    severity=SeverityLevel.HIGH,
                    cvss_estimate=8.1,
                    exploitability="RCE",
                    attack_vectors=["Network"],
                )
            ],
            overall_risk_assessment="High risk — remote code execution possible",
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
