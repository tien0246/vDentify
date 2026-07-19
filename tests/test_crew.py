"""Tests for crew task completion callback and formatting."""

from types import SimpleNamespace


def test_select_tools_uses_stage_allowlist():
    from patchpoc.agents.crew import _select_tools

    tools = [
        SimpleNamespace(name="get_call_edges"),
        SimpleNamespace(name="compare_function_context"),
        SimpleNamespace(name="unrelated_tool"),
    ]

    selected = _select_tools(tools, {"get_call_edges"})

    assert [tool.name for tool in selected] == ["get_call_edges"]


def test_stage_tool_sets_prevent_unbounded_query_expansion():
    from patchpoc.agents.crew import (
        _CODEQL_AGENT_TOOLS,
        _DEEP_ANALYSIS_TOOLS,
        _VULNERABILITY_TOOLS,
    )

    focused_tools = {
        "get_address_references",
        "get_assembly_diff",
        "get_callers",
        "get_callees",
        "get_code_slice",
        "get_function_types",
        "get_microcode_slice",
        "read_memory",
        "trace_value_flow",
        "verify_call_chain",
    }
    assert _CODEQL_AGENT_TOOLS == {"get_code_slice", "get_callers", "get_callees"}
    assert _DEEP_ANALYSIS_TOOLS == focused_tools
    assert _VULNERABILITY_TOOLS == focused_tools

    unbounded_tools = {"trace_callers", "trace_callees", "run_query", "validate_query"}
    assert not unbounded_tools & _CODEQL_AGENT_TOOLS
    assert not unbounded_tools & _DEEP_ANALYSIS_TOOLS
    assert not unbounded_tools & _VULNERABILITY_TOOLS


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from patchpoc.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda name, default: 0)

    assert crew._agent_max_iterations() == sys.maxsize


class TestFormatPydanticSummary:
    """Tests for _format_pydantic_summary()."""

    def _format(self, model):
        from patchpoc.agents.crew import _format_pydantic_summary

        return _format_pydantic_summary(model)

    def _make_model(self, name, data):
        """Create a mock Pydantic model with given class name and data."""
        cls = type(name, (), {"model_dump": lambda self: data})
        instance = cls()
        for k, v in data.items():
            setattr(instance, k, v)
        return instance

    def test_diff_check_result(self):
        model = self._make_model(
            "DiffCheckResult",
            {
                "total_functions": 42,
                "candidate_functions": [
                    {"primary_name": "processCommand", "similarity": 0.85},
                    {"primary_name": "readQuery", "similarity": 0.90},
                ],
            },
        )
        out = self._format(model)
        assert "42" in out
        assert "processCommand" in out
        assert "readQuery" in out

    def test_diff_check_result_with_unmatched(self):
        model = self._make_model(
            "DiffCheckResult",
            {
                "total_functions": 42,
                "candidate_functions": [
                    {"primary_name": "processCommand", "similarity": 0.85},
                ],
                "unmatched_functions": [
                    {"name": "new_check", "binary": "patched"},
                    {"name": "old_fn", "binary": "vulnerable"},
                ],
            },
        )
        out = self._format(model)
        assert "Unmatched" in out
        assert "new_check" in out
        assert "patched" in out

    def test_codeql_query_result(self):
        model = self._make_model(
            "CodeQLQueryResult",
            {
                "function_contexts": [
                    {"function_name": "main"},
                    {"function_name": "parse"},
                ],
            },
        )
        out = self._format(model)
        assert "2" in out
        assert "main" in out

    def test_deep_analysis_result_simple(self):
        model = self._make_model(
            "DeepAnalysisResult",
            {
                "analyses": [
                    {
                        "function_name": "foo",
                        "is_security_relevant": True,
                        "change_description": "test",
                        "reasoning": "test",
                    },
                    {
                        "function_name": "bar",
                        "is_security_relevant": False,
                        "change_description": "test",
                        "reasoning": "test",
                    },
                ],
            },
        )
        out = self._format(model)
        assert "foo" in out
        assert "security-relevant" in out

    def test_vuln_analysis_result(self):
        model = self._make_model(
            "VulnAnalysisResult",
            {
                "findings": [
                    {
                        "function_name": "vuln_fn",
                        "vulnerability_type": "UAF",
                        "severity": "critical",
                    },
                ],
            },
        )
        out = self._format(model)
        assert "vuln_fn" in out
        assert "UAF" in out
        assert "CRITICAL" in out

    def test_vuln_analysis_severity_enum_stripped(self):
        model = self._make_model(
            "VulnAnalysisResult",
            {
                "findings": [
                    {
                        "function_name": "fn",
                        "vulnerability_type": "BOF",
                        "severity": "SeverityLevel.critical",
                    },
                ],
            },
        )
        out = self._format(model)
        assert "SeverityLevel." not in out
        assert "CRITICAL" in out

    def test_deep_analysis_result(self):
        model = self._make_model(
            "DeepAnalysisResult",
            {
                "analyses": [
                    {
                        "function_name": "process_cmd",
                        "function_address": "0x1234",
                        "change_description": "Added bounds check before memcpy",
                        "is_security_relevant": True,
                        "reasoning": "Prevents buffer overflow",
                        "data_flow_paths": [
                            {
                                "source_function": "recv",
                                "sink_function": "memcpy",
                                "call_chain": ["recv", "parse_request", "process_cmd", "memcpy"],
                                "taint_description": "recv reads user data → parse extracts length → memcpy uses unchecked length",
                                "reaches_vuln_function": True,
                                "confidence": 0.9,
                            },
                        ],
                        "callers_explored": ["main", "handle_conn", "parse_request"],
                        "callees_explored": ["memcpy", "strlen", "free"],
                        "max_caller_depth": 3,
                        "max_callee_depth": 2,
                        "interesting_patterns": ["unchecked size from network input"],
                        "summary": "Network-reachable buffer overflow via unchecked memcpy length",
                    },
                ],
                "total_functions_explored": 8,
            },
        )
        out = self._format(model)
        assert "process_cmd" in out
        assert "8 functions explored" in out
        assert "recv" in out
        assert "memcpy" in out
        assert "security-relevant" in out

    def test_vulnerability_report(self):
        model = self._make_model(
            "VulnerabilityReport",
            {
                "total_findings": 3,
                "executive_summary": "Found critical vulnerabilities in the binary.",
            },
        )
        out = self._format(model)
        assert "3" in out
        assert "critical" in out.lower()

    def test_generic_model(self):
        model = self._make_model(
            "SomeOtherModel",
            {
                "field_a": "hello",
                "field_b": [1, 2, 3],
                "field_c": 42,
            },
        )
        out = self._format(model)
        assert "field_a" in out
        assert "hello" in out
        assert "3 items" in out

    def test_large_candidates_list_is_fully_rendered(self):
        candidates = [{"primary_name": f"func_{i}", "similarity": 0.8} for i in range(10)]
        model = self._make_model(
            "DiffCheckResult",
            {
                "total_functions": 100,
                "candidate_functions": candidates,
            },
        )
        out = self._format(model)
        assert "func_0" in out
        assert "func_9" in out
        assert "... and" not in out

    def test_empty_findings(self):
        model = self._make_model("VulnAnalysisResult", {"findings": []})
        out = self._format(model)
        assert "0" in out


class TestTaskCompletionCallback:
    """Tests for _task_completion_callback()."""

    def test_callback_with_pydantic_output(self):
        from patchpoc.agents.crew import _task_completion_callback

        VulnReport = type(
            "VulnerabilityReport",
            (),
            {
                "model_dump": lambda self: {
                    "total_findings": 2,
                    "executive_summary": "Test summary",
                }
            },
        )
        model = VulnReport()
        model.total_findings = 2
        model.executive_summary = "Test summary"

        output = SimpleNamespace(
            name="Report Writing",
            agent="Report Writer",
            summary="Done",
            pydantic=model,
            raw="",
        )

        # Should not raise
        _task_completion_callback(output)

    def test_callback_with_raw_output(self):
        from patchpoc.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name="Test Task",
            agent="Test Agent",
            summary="Completed",
            pydantic=None,
            raw="Some raw output text here",
        )

        _task_completion_callback(output)

    def test_callback_with_no_output(self):
        from patchpoc.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name=None,
            agent="Agent",
            summary=None,
            pydantic=None,
            raw="",
        )

        _task_completion_callback(output)
