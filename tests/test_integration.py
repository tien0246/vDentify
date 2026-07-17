"""Integration tests for the PatchPOC analysis flow.

These tests verify the full pipeline with mock data — no real LLM, Docker,
or MCP servers required. They validate:
- Model chain: DiffCheckResult → DeepAnalysisResult → VulnAnalysisResult → VulnerabilityReport
- Preprocessing cache
"""

from __future__ import annotations

from patchpoc.schemas.models import (
    CandidateFunction,
    CallEdgeEvidence,
    DataFlowPath,
    DeepAnalysisEntry,
    DeepAnalysisResult,
    DiffCheckResult,
    PatchDescription,
    SeverityLevel,
    VulnAnalysisResult,
    VulnerabilityFinding,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)


# ===========================================================================
# TestModelChain
# ===========================================================================


class TestModelChain:
    """Verify the full model chain produces valid data at each stage."""

    def _make_diff_result(self) -> DiffCheckResult:
        """Create a realistic DiffCheckResult."""
        return DiffCheckResult(
            total_functions=100,
            candidate_functions=[
                CandidateFunction(
                    primary_name="luaY_parser",
                    primary_address="0x22ef30",
                    secondary_name="luaY_parser",
                    secondary_address="0x22f040",
                    similarity=0.85,
                    confidence=0.95,
                ),
                CandidateFunction(
                    primary_name="str_byte",
                    primary_address="0x2a1000",
                    secondary_name="str_byte",
                    secondary_address="0x2a1100",
                    similarity=0.92,
                    confidence=0.90,
                ),
            ],
            summary="2 functions with significant changes in Lua parser subsystem",
        )

    def _make_deep_analysis(self) -> DeepAnalysisResult:
        """Create a realistic DeepAnalysisResult from diff candidates."""
        return DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="luaY_parser",
                    function_address="0x22ef30",
                    change_description="Added stack depth limit check before recursive descent",
                    is_security_relevant=True,
                    reasoning="Patch adds bounds check preventing stack overflow via deeply nested input",
                    data_flow_paths=[
                        DataFlowPath(
                            source_function="luaL_loadbuffer",
                            sink_function="luaY_parser",
                            call_chain=["luaL_loadbuffer", "lua_load", "luaY_parser"],
                            taint_description="User-provided Lua script buffer flows through load API to parser",
                            confidence=0.9,
                        )
                    ],
                    callers_explored=["lua_load", "luaL_loadbuffer"],
                    callees_explored=["luaX_next", "expr", "statement"],
                    max_caller_depth=2,
                    max_callee_depth=3,
                    interesting_patterns=["Unbounded recursion in grammar rules"],
                    summary="Parser accepts arbitrary nesting depth, patch adds limit",
                ),
            ],
            total_functions_explored=8,
        )

    def _make_vuln_analysis(self) -> VulnAnalysisResult:
        """Create VulnAnalysisResult from deep analysis."""
        return VulnAnalysisResult(
            findings=[
                VulnerabilityFinding(
                    function_name="luaY_parser",
                    function_address="0x22ef30",
                    vulnerability_type="Stack Overflow",
                    cwe_id="CWE-121",
                    root_cause="Parser allows unbounded recursion depth when processing nested expressions",
                    severity=SeverityLevel.HIGH,
                    cvss_estimate=7.5,
                    exploitability="Remote DoS via crafted Lua script with deep nesting",
                    attack_vectors=["Lua EVAL command", "Script file upload"],
                    confidence=0.85,
                    source_function="luaL_loadbuffer",
                    sink_function="luaY_parser",
                    call_chain=["luaL_loadbuffer", "lua_load", "luaY_parser"],
                    edge_evidence=[
                        CallEdgeEvidence(
                            caller="luaL_loadbuffer",
                            callee="lua_load",
                            kind="direct",
                            evidence="CodeQL direct call edge",
                        ),
                        CallEdgeEvidence(
                            caller="lua_load",
                            callee="luaY_parser",
                            kind="callback",
                            evidence="Parser callback passed to protected parser",
                        ),
                    ],
                    verified=True,
                    verification_evidence="Vuln version has no depth check; patched adds `if (depth > 200) luaD_throw()`",
                    exploitation_primitive="Stack exhaustion via ~200 levels of nested parentheses",
                    impact_verified=True,
                    impact_verification_evidence=(
                        "Runtime harness reproduced deterministic stack exhaustion "
                        "with a nested-parentheses input"
                    ),
                    trigger_analysis="Send EVAL command with Lua script: '(((((...)))))'",
                ),
            ]
        )

    def _make_report(self, vuln: VulnAnalysisResult) -> VulnerabilityReport:
        """Create final report from vuln analysis."""
        finding = vuln.findings[0]
        return VulnerabilityReport(
            executive_summary="1 high-severity stack overflow in Lua parser",
            binary_info="redis-server 7.0.0",
            total_findings=1,
            findings=[
                VulnerabilityReportEntry(
                    function_name=finding.function_name,
                    function_address=finding.function_address,
                    vulnerability_type=finding.vulnerability_type,
                    cwe_id=finding.cwe_id,
                    root_cause=finding.root_cause,
                    patch_description=PatchDescription(
                        what_changed="Added depth limit check in parser loop",
                        how_it_fixes="Prevents stack overflow by limiting recursion to 200 levels",
                    ),
                    severity=finding.severity,
                    cvss_estimate=finding.cvss_estimate,
                    exploitability=finding.exploitability,
                    attack_vectors=finding.attack_vectors,
                    source_function=finding.source_function,
                    sink_function=finding.sink_function,
                    call_chain=finding.call_chain,
                    edge_evidence=finding.edge_evidence,
                    confidence=finding.confidence,
                    verified=finding.verified,
                    verification_evidence=finding.verification_evidence,
                    exploitation_primitive=finding.exploitation_primitive,
                    impact_verified=finding.impact_verified,
                    impact_verification_evidence=finding.impact_verification_evidence,
                    trigger_analysis=finding.trigger_analysis,
                ),
            ],
            overall_risk_assessment="High risk — remotely exploitable DoS in scripting engine",
            recommendations=["Apply patch immediately", "Disable EVAL in production"],
        )

    def test_full_chain_no_cve(self):
        """Verify the full model chain without CVE."""
        diff = self._make_diff_result()
        analysis = self._make_deep_analysis()
        vuln = self._make_vuln_analysis()
        report = self._make_report(vuln)

        # All models should be valid
        assert len(diff.candidate_functions) == 2
        assert len(analysis.analyses) == 1
        assert analysis.analyses[0].is_security_relevant
        assert len(vuln.findings) == 1
        assert vuln.findings[0].verified
        assert report.total_findings == 1
        assert report.findings[0].verified

    def test_model_serialization_round_trip(self):
        """Verify models survive JSON serialization and deserialization."""
        diff = self._make_diff_result()
        restored = DiffCheckResult.model_validate_json(diff.model_dump_json())
        assert restored.total_functions == diff.total_functions
        assert len(restored.candidate_functions) == len(diff.candidate_functions)
        assert restored.candidate_functions[0].primary_name == "luaY_parser"

        vuln = self._make_vuln_analysis()
        restored_vuln = VulnAnalysisResult.model_validate_json(vuln.model_dump_json())
        assert restored_vuln.findings[0].cwe_id == "CWE-121"

    def test_data_flows_from_diff_to_report(self):
        """Verify data flows correctly through the entire chain."""
        diff = self._make_diff_result()
        analysis = self._make_deep_analysis()
        vuln = self._make_vuln_analysis()
        report = self._make_report(vuln)

        # Function names should propagate through the chain
        diff_name = diff.candidate_functions[0].primary_name
        analysis_name = analysis.analyses[0].function_name
        finding_name = vuln.findings[0].function_name
        report_name = report.findings[0].function_name

        assert diff_name == analysis_name == finding_name == report_name == "luaY_parser"

        # Call chain should propagate from analysis → vuln → report
        analysis_chain = analysis.analyses[0].data_flow_paths[0].call_chain
        vuln_chain = vuln.findings[0].call_chain
        report_chain = report.findings[0].call_chain
        assert analysis_chain == vuln_chain == report_chain


# ===========================================================================
# TestPreprocessingCache
# ===========================================================================


class TestPreprocessingCache:
    """Verify hash-based preprocessing cache round-trip."""

    def test_cache_round_trip(self, tmp_path):
        from patchpoc.preprocessing.cache import is_cached, write_cache_manifest

        # Create fake binaries
        vuln = tmp_path / "vuln.bin"
        patched = tmp_path / "patched.bin"
        vuln.write_bytes(b"vulnerable binary content")
        patched.write_bytes(b"patched binary content")

        output = tmp_path / "output"
        output.mkdir()

        # Not cached initially
        assert not is_cached(output, vuln, patched)

        # Write cache manifest
        write_cache_manifest(output, vuln, patched)

        # Now should be cached
        assert is_cached(output, vuln, patched)

        # Modify binary → cache miss
        vuln.write_bytes(b"different content")
        assert not is_cached(output, vuln, patched)

    def test_cache_with_tool_versions(self, tmp_path):
        """Manifest should accept tool version metadata."""
        from patchpoc.preprocessing.cache import write_cache_manifest

        vuln = tmp_path / "vuln.bin"
        patched = tmp_path / "patched.bin"
        vuln.write_bytes(b"a")
        patched.write_bytes(b"b")

        output = tmp_path / "output"
        output.mkdir()
        write_cache_manifest(
            output, vuln, patched, tool_versions={"codeql": "2.20"}
        )

        import json

        manifest = json.loads((output / ".cache_manifest.json").read_text())
        assert manifest["tool_versions"]["codeql"] == "2.20"

    def test_hash_determinism(self, tmp_path):
        """Same content should produce the same hash."""
        from patchpoc.preprocessing.cache import compute_binary_hash

        a = tmp_path / "a.bin"
        b = tmp_path / "b.bin"
        a.write_bytes(b"identical content")
        b.write_bytes(b"identical content")
        assert compute_binary_hash(a) == compute_binary_hash(b)

    def test_hash_prefix(self, tmp_path):
        from patchpoc.preprocessing.cache import compute_binary_hash

        f = tmp_path / "f.bin"
        f.write_bytes(b"test")
        assert compute_binary_hash(f).startswith("sha256:")
