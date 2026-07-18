"""Tests for agent creation functions — validates backstory injection, tool wiring, and config."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch


def test_persistent_audit_redacts_credentials(tmp_path):
    import json

    from patchpoc.agents import llm_hooks

    llm_hooks.configure_audit(tmp_path)
    with llm_hooks.audit_scope(stage="candidate", candidate_id="candidate-1"):
        llm_hooks._write_audit(
            "llm-calls.jsonl",
            "llm_request",
            headers={"Authorization": "Bearer secret-token"},
            api_key="sk-abcdefghijklmnopqrstuvwxyz123456",
            prompt_tokens=42,
        )

    record = json.loads((tmp_path / "audit" / "llm-calls.jsonl").read_text())
    assert record["stage"] == "candidate"
    assert record["candidate_id"] == "candidate-1"
    assert record["headers"]["Authorization"] == "[REDACTED]"
    assert record["api_key"] == "[REDACTED]"
    assert record["prompt_tokens"] == 42


def test_llm_hook_registration_is_idempotent(monkeypatch):
    from patchpoc.agents import llm_hooks

    patch_json = MagicMock()
    patch_emit = MagicMock()
    event_logger = MagicMock()
    monkeypatch.setattr(llm_hooks, "_patch_crewai_json_parser", patch_json)
    monkeypatch.setattr(llm_hooks, "_patch_crewai_llm_emit", patch_emit)
    monkeypatch.setattr(llm_hooks, "_EventLogger", event_logger)
    monkeypatch.setattr(llm_hooks, "_framework_patched", False)
    monkeypatch.setattr(llm_hooks, "_logging_filter_installed", False)
    monkeypatch.setattr(llm_hooks, "_event_logger", None)

    llm_hooks.register_llm_logging_hooks()
    llm_hooks.register_llm_logging_hooks()

    patch_json.assert_called_once_with()
    patch_emit.assert_called_once_with()
    event_logger.assert_called_once_with()


def test_tool_provenance_is_isolated_per_concurrent_candidate():
    from patchpoc.agents import llm_hooks

    llm_hooks.reset_tool_call_counter()

    def collect(name):
        with llm_hooks.capture_tool_trace() as trace:
            llm_hooks._record_verified_direct_edges(
                "verify_call_chain",
                {
                    "status": "success",
                    "role": "before",
                    "edges": [{
                        "caller": name,
                        "caller_address": "0x1000",
                        "callee": f"{name}_callee",
                        "callee_address": "0x2000",
                        "verified": True,
                    }],
                },
            )
        return trace

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.map(collect, ("first", "second"))

    assert {edge[1] for edge in first.verified_direct_edges} == {"first"}
    assert {edge[1] for edge in second.verified_direct_edges} == {"second"}
    assert {edge[1] for edge in llm_hooks.get_verified_direct_edges()} == {
        "first",
        "second",
    }


def test_llm_usage_includes_every_completed_call():
    from patchpoc.agents import llm_hooks

    llm_hooks.reset_llm_usage_summary()
    llm_hooks._record_llm_usage({
        "prompt_tokens": 100,
        "completion_tokens": 20,
        "total_tokens": 120,
        "cached_prompt_tokens": 60,
        "reasoning_tokens": 5,
    })
    llm_hooks._record_llm_usage({
        "prompt_tokens": 80,
        "completion_tokens": 10,
        "total_tokens": 90,
        "cached_prompt_tokens": 40,
        "reasoning_tokens": 2,
    })

    assert llm_hooks.get_llm_usage_summary() == {
        "calls": 2,
        "prompt_tokens": 180,
        "completion_tokens": 30,
        "total_tokens": 210,
        "cached_prompt_tokens": 100,
        "reasoning_tokens": 7,
    }


class _FakeAgent:
    """Fake Agent that accepts any kwargs without Pydantic validation."""
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


class TestVulnAnalysisAgent:
    """Tests for create_vuln_analysis_agent() — validates KB injection."""

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.vuln_analysis.get_classification_reference", return_value="CLASSIFICATIONS")
    @patch("patchpoc.agents.vuln_analysis.get_llm", return_value="fake-llm")
    def test_injects_classification_reference(self, mock_llm, mock_ref):
        from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent

        agent = create_vuln_analysis_agent()
        assert "KNOWLEDGE BASE" in agent.backstory
        assert "CLASSIFICATIONS" in agent.backstory

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.vuln_analysis.get_classification_reference", return_value="")
    @patch("patchpoc.agents.vuln_analysis.get_llm", return_value="fake-llm")
    def test_no_cve_tools_parameter(self, mock_llm, mock_ref):
        from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent

        # CVE tools are no longer injected — CVE intelligence is pre-fetched
        # by the analysis loop via patchpoc.tools.cve (no MCP).
        agent = create_vuln_analysis_agent()
        assert agent.tools == []

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.vuln_analysis.get_classification_reference", return_value="")
    @patch("patchpoc.agents.vuln_analysis.get_llm", return_value="fake-llm")
    def test_backstory_contains_cve_intelligence(self, mock_llm, mock_ref):
        from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent

        agent = create_vuln_analysis_agent()
        assert "CVE INTELLIGENCE" in agent.backstory

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.vuln_analysis.get_classification_reference", return_value="")
    @patch("patchpoc.agents.vuln_analysis.get_llm", return_value="fake-llm")
    def test_backstory_contains_cvss_methodology(self, mock_llm, mock_ref):
        from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent

        agent = create_vuln_analysis_agent()
        assert "CVSS 3.1" in agent.backstory


class TestCodeqlQueryAgent:
    """Tests for create_codeql_query_agent()."""

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.codeql_query.get_llm", return_value="fake-llm")
    def test_creates_agent(self, mock_llm):
        from patchpoc.agents.codeql_query import create_codeql_query_agent, ROLE

        agent = create_codeql_query_agent()
        assert agent.role == ROLE

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.codeql_query.get_llm", return_value="fake-llm")
    def test_binql_tools_injected(self, mock_llm):
        from patchpoc.agents.codeql_query import create_codeql_query_agent

        tools = [MagicMock()]
        agent = create_codeql_query_agent(binql_mcp_tools=tools)
        assert len(agent.tools) == 1


class TestReportWriterAgent:
    """Tests for create_report_writer_agent()."""

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.report_writer.get_llm", return_value="fake-llm")
    def test_creates_agent(self, mock_llm):
        from patchpoc.agents.report_writer import create_report_writer_agent, ROLE

        agent = create_report_writer_agent()
        assert agent.role == ROLE

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.report_writer.get_llm", return_value="fake-llm")
    def test_no_tools(self, mock_llm):
        from patchpoc.agents.report_writer import create_report_writer_agent

        agent = create_report_writer_agent()
        assert agent.tools == []


class TestDeepCodeAnalystAgent:
    """Tests for create_deep_code_analyst_agent() — validates KB injection and config."""

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="PATCH PATTERNS")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="INDICATORS")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_injects_knowledge_base(self, mock_llm, mock_indicators, mock_patches):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent

        agent = create_deep_code_analyst_agent()
        assert "KNOWLEDGE BASE" in agent.backstory
        assert "INDICATORS" in agent.backstory
        assert "PATCH PATTERNS" in agent.backstory

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_creates_agent_with_correct_role(self, mock_llm, mock_i, mock_p):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent, ROLE

        agent = create_deep_code_analyst_agent()
        assert agent.role == ROLE
        assert agent.role == "Deep Binary Security Analyst"

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_binql_tools_injected(self, mock_llm, mock_i, mock_p):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent

        tools = [MagicMock(), MagicMock(), MagicMock()]
        agent = create_deep_code_analyst_agent(binql_mcp_tools=tools)
        assert len(agent.tools) == 3

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_backstory_contains_memory_lifetime(self, mock_llm, mock_i, mock_p):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent

        agent = create_deep_code_analyst_agent()
        assert "MEMORY LIFETIME" in agent.backstory

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_disables_delegation(self, mock_llm, mock_i, mock_p):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent

        agent = create_deep_code_analyst_agent()
        assert agent.allow_delegation is False

    @patch("crewai.Agent", _FakeAgent)
    @patch("patchpoc.agents.deep_code_analyst.get_patch_pattern_reference", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_indicator_summary", return_value="")
    @patch("patchpoc.agents.deep_code_analyst.get_llm", return_value="fake-llm")
    def test_backstory_uses_focused_research(self, mock_llm, mock_i, mock_p):
        from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent

        agent = create_deep_code_analyst_agent()
        assert "FOCUSED EVIDENCE RESEARCH" in agent.backstory
        assert "UPWARD TRACING" not in agent.backstory
        assert "DOWNWARD TRACING" not in agent.backstory
