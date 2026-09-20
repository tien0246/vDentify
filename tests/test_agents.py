"""Tests for agent creation functions — validates backstory injection, tool wiring, and config."""

from __future__ import annotations

import re
from unittest.mock import MagicMock, patch


def test_persistent_audit_redacts_credentials(tmp_path):
    import json

    from vdentify.agents import llm_hooks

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
    from vdentify.agents import llm_hooks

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


def test_unknown_finalization_tool_is_diagnostic_not_evidence():
    from vdentify.agents import llm_hooks

    llm_hooks.reset_tool_call_counter()
    with llm_hooks.capture_tool_trace() as trace:
        llm_hooks._record_tool_evidence(
            "invoke_tool",
            {"candidate_id": "candidate-1", "conclusion": "rejected"},
            "Tool not found",
        )

    assert trace.records == []
    assert any(
        code == "unknown_tool_call" and "invoke_tool" in message
        for _kind, code, message in trace.diagnostics
    )


def test_llm_usage_includes_every_completed_call():
    from vdentify.agents import llm_hooks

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
        "failed_calls": 0,
    }


class _FakeAgent:
    """Fake Agent that accepts any kwargs without Pydantic validation."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


def test_active_security_prompts_do_not_embed_cwe_decision_tables():
    from vdentify.agents.candidate_analyst import (
        FUNCTION_BODY_EVIDENCE_RULE,
        create_candidate_analyst,
        create_candidate_classifier,
    )
    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
    )
    from vdentify.agents.tasks.report_writing_task import DESCRIPTION as REPORT_TASK

    with (
        patch("crewai.Agent", _FakeAgent),
        patch("vdentify.agents.candidate_analyst.get_llm", return_value="fake-llm"),
    ):
        analyst = create_candidate_analyst(max_iter=10, verbose=False)
        classifier = create_candidate_classifier(max_iter=10, verbose=False)

    assert analyst.respect_context_window is False
    assert classifier.respect_context_window is False

    prompts = (
        f"{analyst.backstory}\n{classifier.backstory}\n"
        f"{INVESTIGATION_TASK_TEMPLATE}\n{CLASSIFICATION_TASK_TEMPLATE}\n{REPORT_TASK}"
    )
    assert re.search(r"CWE-\d+", prompts) is None
    assert "KNOWLEDGE BASE" not in prompts
    assert FUNCTION_BODY_EVIDENCE_RULE in analyst.backstory
    assert "caller body" in FUNCTION_BODY_EVIDENCE_RULE
    assert "leave the claim unresolved" in FUNCTION_BODY_EVIDENCE_RULE


class TestReportWriterAgent:
    """Tests for create_report_writer_agent()."""

    @patch("crewai.Agent", _FakeAgent)
    @patch("vdentify.agents.report_writer.get_llm", return_value="fake-llm")
    def test_creates_agent(self, mock_llm):
        from vdentify.agents.report_writer import ROLE, create_report_writer_agent

        agent = create_report_writer_agent()
        assert agent.role == ROLE

    @patch("crewai.Agent", _FakeAgent)
    @patch("vdentify.agents.report_writer.get_llm", return_value="fake-llm")
    def test_no_tools(self, mock_llm):
        from vdentify.agents.report_writer import create_report_writer_agent

        agent = create_report_writer_agent()
        assert agent.tools == []


class TestCandidateClassifierAgent:
    @patch("crewai.Agent", _FakeAgent)
    @patch("vdentify.agents.candidate_analyst.get_llm", return_value="fake-llm")
    def test_classifier_has_no_tools_or_pattern_mapping(self, mock_llm):
        from vdentify.agents.candidate_analyst import create_candidate_classifier

        agent = create_candidate_classifier(max_iter=10, verbose=False)

        assert agent.tools == []
        assert "pattern" not in agent.backstory.lower()
        assert "taxonomy reference is contextual metadata" in agent.backstory


class TestAnalystToolSurface:
    """What the candidate analyst may call, and what it may not."""

    @staticmethod
    def _tools(*names: str) -> list:
        from types import SimpleNamespace

        return [SimpleNamespace(name=name) for name in names]

    def test_the_candidate_seed_builder_is_withheld(self):
        """``compare_function_evidence_batch`` builds the analyst's own input.

        It produces the paired pseudocode diff this stage is handed, over any
        candidate set it is asked for. Exposing it would let the analyst rebuild its
        own input, or reach a candidate other than the one it was scoped to.
        """
        from vdentify.agents.candidate_analyst import analyst_tools

        surface = analyst_tools(
            self._tools(
                "compare_function_evidence_batch",
                "get_pseudocode",
                "get_callers",
            ),
        )

        assert [tool.name for tool in surface] == [
            "get_callers",
            "get_pseudocode",
        ]

    def test_analysis_procedure_loads_in_the_same_agent_session(self):
        from vdentify.agents.candidate_analyst import _analysis_procedure_tool

        tool = _analysis_procedure_tool()
        result = tool.run(procedure_id="bounds-capacity-guard")

        assert result.startswith("Proof obligations for bounds-capacity-guard:")

    def test_a_second_load_points_at_the_first_instead_of_repeating_it(self):
        """The body is already in the transcript, which is resent every turn.

        Measured over 84 candidates: 50 of 125 loads asked for a procedure the
        session had been given, and each repeat then rode along in every later
        prompt of that loop.
        """
        from vdentify.agents.candidate_analyst import _analysis_procedure_tool

        tool = _analysis_procedure_tool()
        first = tool.run(procedure_id="bounds-capacity-guard")
        repeat = tool.run(procedure_id="bounds-capacity-guard")
        other = tool.run(procedure_id="arithmetic-domain-consumer")

        assert "already loaded in this session" in repeat
        assert len(repeat) < len(first)
        # A different procedure is unaffected, and so is a new session.
        assert other.startswith("Proof obligations for arithmetic-domain-consumer:")
        assert _analysis_procedure_tool().run(
            procedure_id="bounds-capacity-guard",
        ) == first

    def test_an_unknown_procedure_is_never_recorded_as_delivered(self):
        """Naming a real procedure after a typo must still return the obligations."""
        from vdentify.agents.candidate_analyst import _analysis_procedure_tool

        tool = _analysis_procedure_tool()
        assert "Unknown procedure" in tool.run(procedure_id="bounds-capacity-guardd")

        assert tool.run(procedure_id="bounds-capacity-guard").startswith(
            "Proof obligations for bounds-capacity-guard:",
        )

    def test_a_tool_no_stage_calls_is_not_put_in_the_prompt(self):
        """Its schema is resent on every agent turn, read past every time.

        Measured over 84 candidates and 559 turns: find_call_path and
        verify_call_chain were never called once. The finding gate does not ask
        for what they would record either -- 35 of 63 reported findings carry no
        call edge at all, and the 31 edges recorded as ``direct`` were asserted by
        the model rather than resolved by a query.
        """
        from vdentify.agents.candidate_analyst import analyst_tools

        surface = {
            tool.name
            for tool in analyst_tools(
                self._tools(
                    "verify_call_chain",
                    "find_call_path",
                    "check_local_microcode_def_use",
                    "list_local_def_use_edges",
                ),
            )
        }

        assert surface == {"check_local_microcode_def_use", "list_local_def_use_edges"}

    def test_the_order_is_stable(self):
        """The tool list reaches the prompt, so the same set must render the same."""
        from vdentify.agents.candidate_analyst import analyst_tools

        forward = analyst_tools(self._tools("get_callers", "get_callees", "read_memory"))
        reverse = analyst_tools(self._tools("read_memory", "get_callees", "get_callers"))

        assert [tool.name for tool in forward] == [tool.name for tool in reverse]
