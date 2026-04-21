"""Integration tests for the refactored PatchPOC pipeline.

These tests verify the full pipeline with mock data — no real LLM, Docker,
or MCP servers required. They validate:
- Model chain: DiffCheckResult → DeepAnalysisResult → VulnAnalysisResult → VulnerabilityReport
- Pipeline context flow
- CVE-mode branching
- TRAP report output contract
- Preprocessing cache
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from patchpoc.schemas.models import (
    AnalysisContext,
    CandidateFunction,
    CVEMatch,
    DataFlowPath,
    DeepAnalysisEntry,
    DeepAnalysisResult,
    DiffCheckResult,
    ExploitArtifact,
    PatchDescription,
    PipelineMetadata,
    SeverityLevel,
    TRAPReport,
    TriggerStep,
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
                    verified=True,
                    verification_evidence="Vuln version has no depth check; patched adds `if (depth > 200) luaD_throw()`",
                    exploitation_primitive="Stack exhaustion via ~200 levels of nested parentheses",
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
                    confidence=finding.confidence,
                    verified=finding.verified,
                    verification_evidence=finding.verification_evidence,
                    exploitation_primitive=finding.exploitation_primitive,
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

    def test_full_chain_with_cve(self):
        """Verify the model chain with CVE correlation."""
        self._make_vuln_analysis()

        cve_match = CVEMatch(
            cve_id="CVE-2024-31449",
            matched=True,
            confidence=0.9,
            matched_finding="luaY_parser",
            reasoning="Finding matches CVE description of stack overflow in Lua parser",
            cwe_match=True,
            cvss_delta=0.0,
        )

        assert cve_match.matched
        assert cve_match.confidence == 0.9
        assert cve_match.cwe_match

    def test_trap_report_output_contract(self):
        """Verify TRAPReport contains all required fields."""
        diff = self._make_diff_result()
        vuln = self._make_vuln_analysis()
        report = self._make_report(vuln)

        trap = TRAPReport(
            metadata=PipelineMetadata(
                vuln_binary_hash="sha256:abc123",
                patched_binary_hash="sha256:def456",
                vuln_binary_name="redis-server-vuln",
                patched_binary_name="redis-server-patched",
                tool_versions={"codeql": "2.20", "bindiff": "8.0"},
                total_duration_seconds=120.5,
                iterations=2,
                quality_score=0.85,
            ),
            diff_result=diff,
            vulnerability_report=report,
            exploit_artifacts=[
                ExploitArtifact(
                    target_finding="luaY_parser",
                    vulnerability_type="Stack Overflow",
                    trigger_steps=[
                        TriggerStep(
                            step_number=1,
                            action="Connect to Redis on port 6379",
                            purpose="Establish client connection",
                        ),
                        TriggerStep(
                            step_number=2,
                            action="Send EVAL with nested script",
                            purpose="Trigger parser stack overflow",
                            input_data="EVAL '(((((((((...))))))))'",
                        ),
                    ],
                    crash_signature="SIGSEGV in luaY_parser at stack boundary",
                    exploitation_strategy="Stack exhaustion DoS",
                    confidence=0.8,
                ),
            ],
        )

        # Validate output contract
        assert trap.metadata.vuln_binary_hash != ""
        assert trap.metadata.patched_binary_hash != ""
        assert trap.metadata.quality_score > 0
        assert trap.diff_result is not None
        assert trap.vulnerability_report is not None
        assert len(trap.vulnerability_report.findings) > 0
        assert len(trap.exploit_artifacts) > 0
        assert trap.exploit_artifacts[0].trigger_steps[0].step_number == 1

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
# TestPipelineContext
# ===========================================================================


class TestPipelineContext:
    """Verify context creation and mutation."""

    def test_context_creation(self, tmp_path):
        from patchpoc.pipeline.context import create_context

        ctx = create_context("/vuln.bin", "/patched.bin", tmp_path, cve_id="CVE-2024-1234")
        assert ctx.cve_id == "CVE-2024-1234"
        assert "vuln/codeql-db" in ctx.vuln_db

    def test_context_without_cve(self, tmp_path):
        from patchpoc.pipeline.context import create_context

        ctx = create_context("/vuln.bin", "/patched.bin", tmp_path)
        assert ctx.cve_id == ""

    def test_context_mutation(self):
        ctx = AnalysisContext()
        ctx.iteration = 1
        ctx.quality_score = 0.85
        assert ctx.iteration == 1
        assert ctx.quality_score == 0.85

    def test_context_accepts_pipeline_results(self):
        """Context should accept all pipeline result types."""
        ctx = AnalysisContext()
        ctx.diff_result = DiffCheckResult(
            total_functions=1,
            candidate_functions=[],
            summary="empty",
        )
        ctx.vuln_analysis = VulnAnalysisResult(findings=[])
        assert ctx.diff_result is not None
        assert ctx.vuln_analysis is not None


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


# ===========================================================================
# TestCrewAssembly (mocked — no real LLM)
# ===========================================================================


class _FakeAgent:
    """Minimal fake Agent that accepts any kwargs."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)
        self.backstory = kwargs.get("backstory", "")
        self.tools = kwargs.get("tools", [])


class _FakeTask:
    """Minimal fake Task that records its constructor args."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)
        self.output = None


class _FakeCrew:
    """Minimal fake Crew that records agents/tasks."""

    def __init__(self, **kwargs):
        self.agents = kwargs.get("agents", [])
        self.tasks = kwargs.get("tasks", [])
        self.process = kwargs.get("process")
        self.verbose = kwargs.get("verbose", False)
        self.task_callback = kwargs.get("task_callback")


class _FakeTaskOutput:
    """Minimal fake TaskOutput."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


def _agent_factory_patches():
    return [
        patch(
            "patchpoc.pipeline.crew.create_diff_triage_agent",
            side_effect=lambda **kw: _FakeAgent(role="DiffTriage", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_function_analyst_agent",
            side_effect=lambda **kw: _FakeAgent(role="FunctionAnalyst", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_vuln_classifier_agent",
            side_effect=lambda **kw: _FakeAgent(role="VulnClassifier", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_exploit_synthesis_agent",
            side_effect=lambda **kw: _FakeAgent(role="ExploitSynthesis", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_cve_correlation_agent",
            side_effect=lambda **kw: _FakeAgent(role="CVECorrelation", **kw),
        ),
    ]


def _task_factory_patches():
    return [
        patch(
            "patchpoc.pipeline.crew.create_diff_triage_task",
            side_effect=lambda agent: _FakeTask(name="diff_triage"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_function_analysis_task",
            side_effect=lambda agent, ctx: _FakeTask(name="function_analysis"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_vuln_classification_task",
            side_effect=lambda agent, ctx: _FakeTask(name="vuln_classification"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_cve_correlation_task",
            side_effect=lambda agent, ctx: _FakeTask(name="cve_correlation"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_exploit_synthesis_task",
            side_effect=lambda agent, vt, ft, **kw: _FakeTask(
                name="exploit_synthesis"
            ),
        ),
    ]


@pytest.fixture()
def _mock_crew():
    """Apply all crewai mocks needed for crew assembly integration tests."""
    patches = (
        _agent_factory_patches()
        + _task_factory_patches()
        + [
            patch("crewai.Crew", _FakeCrew),
            patch("crewai.Task", _FakeTask),
            patch("crewai.tasks.task_output.TaskOutput", _FakeTaskOutput),
            patch(
                "patchpoc.pipeline.crew.get_config_value",
                side_effect=lambda key, default=None: default,
            ),
        ]
    )
    [p.start() for p in patches]
    yield
    for p in patches:
        p.stop()


@pytest.mark.usefixtures("_mock_crew")
class TestCrewAssembly:
    """Verify crew creation in both CVE and discovery modes."""

    def test_discovery_mode_crew(self):
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=False)
        assert len(crew.agents) == 4
        assert len(crew.tasks) == 4

    def test_cve_mode_crew(self):
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=True)
        assert len(crew.agents) == 5
        assert len(crew.tasks) == 5

    def test_prebuilt_reduces_tasks(self):
        from patchpoc.pipeline.crew import create_analysis_crew

        diff = DiffCheckResult(
            total_functions=1,
            candidate_functions=[
                CandidateFunction(
                    primary_name="f",
                    primary_address="0x1000",
                    secondary_name="f",
                    secondary_address="0x2000",
                    similarity=0.9,
                    confidence=0.9,
                )
            ],
            summary="test",
        )
        analysis = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="f",
                    change_description="test change",
                    is_security_relevant=True,
                    reasoning="test reasoning",
                    summary="test summary",
                )
            ],
        )

        crew = create_analysis_crew(
            prebuilt_diff_result=diff,
            prebuilt_deep_analysis=analysis,
        )
        # With diff + analysis prebuilt, only vuln + exploit tasks remain
        assert len(crew.tasks) == 2

    def test_prebuilt_diff_only(self):
        from patchpoc.pipeline.crew import create_analysis_crew

        diff = DiffCheckResult(
            total_functions=1,
            candidate_functions=[],
            summary="test",
        )
        crew = create_analysis_crew(prebuilt_diff_result=diff)
        # Diff prebuilt → 3 active tasks (analysis, vuln, exploit)
        assert len(crew.tasks) == 3
