"""Tests for the Rich report formatter."""

from __future__ import annotations

import json
from io import StringIO
from types import SimpleNamespace

from rich.console import Console

from vdentify.report_formatter import _badge, format_report

# ── Helpers ──────────────────────────────────────────────────────────

def _make_finding(**overrides) -> dict:
    """Create a minimal valid finding dict."""
    base = {
        "function_name": "processCommand",
        "function_address": "0x402a1b0",
        "vulnerability_type": "Stack-based Buffer Overflow",
        "cwe_id": "CWE-121",
        "root_cause": "memcpy without bounds check",
        "severity": "critical",
        "exploitability": "Remote Code Execution",
        "attack_vectors": ["Crafted input exceeding buffer size"],
        "source_function": "readInput",
        "sink_function": "memcpy",
        "call_chain": ["readInput", "processCommand", "memcpy"],
        "patch_description": {
            "what_changed": "Added length check",
            "how_it_fixes": "Prevents overflow",
        },
    }
    base.update(overrides)
    return base


def _make_report_data(**overrides) -> dict:
    base = {
        "executive_summary": "Found critical buffer overflow.",
        "binary_info": "ELF x86_64 executable",
        "total_findings": 1,
        "findings": [_make_finding()],
        "overall_risk_assessment": "Critical risk due to RCE.",
        "recommendations": ["Apply patch immediately."],
    }
    base.update(overrides)
    return base


def _capture_report(result, **kwargs) -> str:
    """Capture format_report output as a string."""
    buf = StringIO()
    console = Console(file=buf, force_terminal=True, width=120)
    # Monkey-patch Console in report_formatter temporarily
    import vdentify.report_formatter as rf
    orig = rf.Console
    rf.Console = lambda: console
    try:
        format_report(result, **kwargs)
    finally:
        rf.Console = orig
    return buf.getvalue()


# ── Tests ────────────────────────────────────────────────────────────

class TestSeverityBadge:
    """Tests for _badge()."""

    def test_critical(self):
        badge = _badge("critical")
        assert "CRITICAL" in badge.plain

    def test_high(self):
        badge = _badge("high")
        assert "HIGH" in badge.plain

    def test_medium(self):
        badge = _badge("medium")
        assert "MEDIUM" in badge.plain

    def test_low(self):
        badge = _badge("low")
        assert "LOW" in badge.plain

    def test_info(self):
        badge = _badge("info")
        assert "INFO" in badge.plain

    def test_unknown_severity(self):
        badge = _badge("unknown")
        assert "UNKNOWN" in badge.plain


class TestFormatReportWithPydantic:
    """Tests for format_report with pydantic output."""

    def test_renders_with_pydantic(self):
        data = _make_report_data()

        class FakeModel:
            def model_dump(self):
                return data

        result = SimpleNamespace(pydantic=FakeModel(), json_dict=None, raw="")
        output = _capture_report(result)
        assert "vDentify Analysis Report" in output
        assert "vDentify Analysis Report" in output

    def test_renders_executive_summary(self):
        data = _make_report_data()

        class FakeModel:
            def model_dump(self):
                return data

        result = SimpleNamespace(pydantic=FakeModel(), json_dict=None, raw="")
        output = _capture_report(result)
        assert "Executive Summary" in output
        assert "buffer overflow" in output

    def test_renders_findings_table(self):
        data = _make_report_data()

        class FakeModel:
            def model_dump(self):
                return data

        result = SimpleNamespace(pydantic=FakeModel(), json_dict=None, raw="")
        output = _capture_report(result)
        assert "processCommand" in output
        assert "CWE-121" in output
        assert "CRITICAL" in output

    def test_renders_call_chain(self):
        data = _make_report_data()

        class FakeModel:
            def model_dump(self):
                return data

        result = SimpleNamespace(pydantic=FakeModel(), json_dict=None, raw="")
        output = _capture_report(result)
        assert "readInput" in output
        assert "memcpy" in output

    def test_renders_recommendations(self):
        data = _make_report_data()

        class FakeModel:
            def model_dump(self):
                return data

        result = SimpleNamespace(pydantic=FakeModel(), json_dict=None, raw="")
        output = _capture_report(result)
        assert "Apply patch immediately" in output


class TestFormatReportWithRawJSON:
    """Tests for format_report with raw JSON string."""

    def test_renders_from_raw_json(self):
        data = _make_report_data()
        result = SimpleNamespace(pydantic=None, json_dict=None, raw=json.dumps(data))
        output = _capture_report(result)
        assert "vDentify Analysis Report" in output
        assert "processCommand" in output

    def test_renders_from_json_dict(self):
        data = _make_report_data()
        result = SimpleNamespace(pydantic=None, json_dict=data, raw="")
        output = _capture_report(result)
        assert "processCommand" in output


class TestFormatReportWithDict:
    """Tests for format_report with plain dict input."""

    def test_renders_from_dict(self):
        data = _make_report_data()
        output = _capture_report(data)
        assert "processCommand" in output


class TestFormatReportEdgeCases:
    """Edge case tests for format_report."""

    def test_no_findings(self):
        data = _make_report_data(findings=[], total_findings=0)
        output = _capture_report(data)
        assert "No vulnerabilities found" in output

    def test_unresolved_hypotheses_are_not_presented_as_a_clean_result(self):
        data = _make_report_data(
            findings=[],
            total_findings=0,
            unresolved_hypotheses=2,
            unresolved_hypothesis_summaries=["Managed reachability remains unresolved."],
            analysis_incomplete=True,
        )

        output = _capture_report(data)

        assert "No reportable vulnerabilities" in output
        assert "2 unresolved security hypothesis" in output
        assert "Managed reachability remains unresolved." in output
        assert "No vulnerabilities found" not in output

    def test_incomplete_analysis_without_hypotheses_is_not_presented_as_clean(self):
        data = _make_report_data(
            findings=[],
            total_findings=0,
            analysis_incomplete=True,
        )

        output = _capture_report(data)

        assert "Analysis gaps remain" in output
        assert "No vulnerabilities found" not in output

    def test_severity_as_dict(self):
        finding = _make_finding(severity={"value": "high"})
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "HIGH" in output

    def test_missing_optional_fields(self):
        finding = _make_finding(
            source_function=None,
            sink_function=None,
            call_chain=[],
            patch_description={},
        )
        data = _make_report_data(
            findings=[finding],
            recommendations=[],
        )
        # Should not raise
        output = _capture_report(data)
        assert "processCommand" in output

    def test_elapsed_time_shown(self):
        data = _make_report_data()
        output = _capture_report(data, elapsed=42.5)
        assert "42.5s" in output

    def test_no_elapsed_time(self):
        data = _make_report_data()
        output = _capture_report(data, elapsed=None)
        # Should not crash
        assert "vDentify Analysis Report" in output

    def test_llm_usage_summary_is_rendered_at_end(self):
        data = _make_report_data()
        metrics = {
            "llm_usage": {
                "calls": 67,
                "prompt_tokens": 1_230_126,
                "cached_prompt_tokens": 994_688,
                "completion_tokens": 180_139,
                "reasoning_tokens": 12_345,
                "total_tokens": 1_410_265,
            },
        }

        output = _capture_report(data, elapsed=42.5, execution_metrics=metrics)

        assert "LLM Usage" in output
        assert "1,410,265" in output
        assert "994,688 (80.9%)" in output
        assert output.index("LLM Usage") < output.index("completed in")

    def test_llm_usage_summary_is_hidden_without_completed_calls(self):
        data = _make_report_data()

        output = _capture_report(data, execution_metrics={"llm_usage": {"calls": 0}})

        assert "LLM Usage" not in output

    def test_empty_result_fallback(self):
        result = SimpleNamespace(pydantic=None, json_dict=None, raw="not json")
        output = _capture_report(result)
        assert "Analysis Result" in output

    def test_multiple_findings(self):
        findings = [
            _make_finding(function_name="func_a", severity="critical"),
            _make_finding(function_name="func_b", severity="medium"),
            _make_finding(function_name="func_c", severity="low"),
        ]
        data = _make_report_data(findings=findings, total_findings=3)
        output = _capture_report(data)
        assert "func_a" in output
        assert "func_b" in output
        assert "func_c" in output

    def test_data_flow_without_call_chain(self):
        """When call_chain is empty but source/sink exist, show Data Flow."""
        finding = _make_finding(
            call_chain=[],
            source_function="recvInput",
            sink_function="strcpy",
        )
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "recvInput" in output
        assert "strcpy" in output

    def test_confidence_displayed_as_percentage(self):
        """Confidence float should render as a percentage with label."""
        finding = _make_finding(confidence=0.85)
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "85%" in output
        assert "High" in output

    def test_confidence_low_label(self):
        """Low confidence should show informational label."""
        finding = _make_finding(confidence=0.3)
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "30%" in output
        assert "Low" in output

    def test_confidence_none_not_shown(self):
        """When confidence is None, the detail panel should not show a confidence line."""
        finding = _make_finding(confidence=None)
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        # Table header always shows "Confidence" — but detail panel should show "—"
        # and NOT show a "85% (High)" style line
        assert "85%" not in output

    def test_confidence_string_not_shown(self):
        """When confidence is a non-numeric string, it should be ignored."""
        finding = _make_finding(confidence="high")
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        # Should not show a percentage line in detail panel
        assert "85%" not in output

    def test_feature_context_displayed(self):
        """Feature context string should appear in the output."""
        finding = _make_finding(feature_context="Lua script parser subsystem")
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "Lua script parser subsystem" in output
        assert "Feature" in output

    def test_feature_context_empty_not_shown(self):
        """Empty feature_context should not produce a Feature line."""
        finding = _make_finding(feature_context="")
        data = _make_report_data(findings=[finding])
        output = _capture_report(data)
        assert "Feature" not in output

    def test_patch_description_as_string(self):
        """Non-dict patch_description should not crash."""
        finding = _make_finding(patch_description="just a string")
        data = _make_report_data(findings=[finding])
        # Should not raise
        output = _capture_report(data)
        assert "processCommand" in output


class TestMalformedFindings:
    """Two extraction branches parse whatever the model emitted."""

    def test_a_finding_that_is_not_an_object_does_not_break_the_display(self):
        """Every renderer calls ``finding.get(...)``.

        A list where an object was expected raised AttributeError and took down
        the display of an analysis that had already finished its work.
        """
        data = _make_report_data(
            findings=[_make_finding(), ["not", "an", "object"]],
            total_findings=2,
        )

        output = _capture_report(data)

        assert "processCommand" in output
        assert "not displayable" in output

    def test_a_raw_json_payload_with_a_malformed_finding_still_renders(self):
        data = _make_report_data(findings=[_make_finding(), "a bare string"])
        result = SimpleNamespace(pydantic=None, json_dict=None, raw=json.dumps(data))

        output = _capture_report(result)

        assert "processCommand" in output


class TestCweChainDisplay:
    """The classified causal layers reach the reader, not just the headline record."""

    def test_the_chain_is_rendered_from_root_cause_to_impact(self):
        """A report naming only the impact hides which weakness introduced it.

        The classification records an unvalidated quantity, an inconsistent size
        calculation, and the heap write they lead to. Showing only the last of
        the three describes the symptom and drops the cause the patch addressed.
        """
        data = _make_report_data(
            findings=[
                _make_finding(
                    cwe_id="CWE-122",
                    cwe_chain=[
                        {
                            "role": "root_cause",
                            "cwe_id": "CWE-1284",
                            "causal_step_indexes": [0],
                            "rationale": "The repeated modifier quantity is unvalidated.",
                        },
                        {
                            "role": "intermediate",
                            "cwe_id": "CWE-131",
                            "causal_step_indexes": [1, 2],
                            "rationale": "Size and offset account for the state differently.",
                        },
                        {
                            "role": "impact",
                            "cwe_id": "CWE-122",
                            "causal_step_indexes": [3],
                            "rationale": "The write lands past the heap buffer extent.",
                        },
                    ],
                ),
            ],
        )

        output = _capture_report(data)

        assert "CWE Chain" in output
        assert "CWE-1284" in output
        assert "CWE-131" in output
        assert "root cause" in output
        assert "impact" in output

    def test_a_finding_with_a_single_layer_shows_no_chain_row(self):
        """One demonstrated layer needs no root cause invented to fill a row."""
        output = _capture_report(_make_report_data())

        assert "CWE Chain" not in output
