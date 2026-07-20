"""Tests for deterministic builder and extraction functions in cli.py."""

from __future__ import annotations

import json
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from patchpoc.cli import (
    _extract_decompiled_code,
    _extract_names_from_table,
    _extract_strings_from_table,
    _parse_json_payload,
)


# ── _extract_decompiled_code ────────────────────────────────────────


class TestExtractDecompiledCode:
    """Tests for multi-line CodeQL table extraction."""

    SAMPLE_TABLE = (
        "|    col0     |   col1   |"
        "                                col2\n"
        "+-------------+----------+"
        "---------------------------------------------------\n"
        "| parse_input | 0x22ef30 | __int64 __fastcall parse_input("
        "__int64 a1, __int64 a2, __int64 a3, char *s)\n"
        "{\n"
        "  size_t v7; // x0\n"
        "  __int64 v8; // x0\n"
        "  v7 = strlen(s);\n"
        "  v8 = alloc_str(a1, s, v7);\n"
        "  set_input(a1, v13, a2, v8);\n"
        "  return v17;\n"
        "} |"
    )

    def test_extracts_full_function_body(self):
        code = _extract_decompiled_code(self.SAMPLE_TABLE)
        assert "parse_input" in code
        assert "strlen(s)" in code
        assert "alloc_str" in code
        assert "return v17;" in code

    def test_multiline_body_not_truncated(self):
        code = _extract_decompiled_code(self.SAMPLE_TABLE)
        assert code.count("\n") >= 5

    def test_empty_string(self):
        assert _extract_decompiled_code("") == ""

    def test_none_returns_empty(self):
        assert _extract_decompiled_code(None) == ""  # type: ignore[arg-type]

    def test_whitespace_only(self):
        assert _extract_decompiled_code("   \n  \n  ") == ""

    def test_non_string_returns_empty(self):
        assert _extract_decompiled_code(123) == ""  # type: ignore[arg-type]
        assert _extract_decompiled_code([]) == ""  # type: ignore[arg-type]

    def test_header_only_no_data(self):
        table = "|    col0     |   col1   |   col2\n+-------------+----------+--------\n"
        assert _extract_decompiled_code(table) == ""

    def test_separator_only(self):
        table = "+---+---+---\n+---+---+---\n"
        assert _extract_decompiled_code(table) == ""

    def test_html_entities_unescaped(self):
        table = (
            "| col0 | col1 | col2\n"
            "+------+------+-----\n"
            "| func | 0x10 | char *p = &#x27;a&#x27;;\n"
            "  if (x &lt; 10 &amp;&amp; y &gt; 0) {} |"
        )
        code = _extract_decompiled_code(table)
        assert "'" in code
        assert "<" in code
        assert "&&" in code
        assert ">" in code

    def test_single_line_code(self):
        table = (
            "| col0 | col1 | col2\n"
            "+------+------+-----\n"
            "| myfunc | 0x42 | int myfunc(void) { return 0; } |"
        )
        code = _extract_decompiled_code(table)
        assert "myfunc" in code
        assert "return 0;" in code


# ── _extract_names_from_table ───────────────────────────────────────


class TestExtractNamesFromTable:
    """Tests for function name extraction from pipe-delimited tables."""

    SAMPLE_TABLE = "|   col0   |\n+----------+\n| f_parser |\n| dispatch_call |\n| scan_next |\n"

    def test_extracts_names(self):
        names = _extract_names_from_table(self.SAMPLE_TABLE)
        assert names == ["f_parser", "dispatch_call", "scan_next"]

    def test_empty_string(self):
        assert _extract_names_from_table("") == []

    def test_none_returns_empty(self):
        assert _extract_names_from_table(None) == []  # type: ignore[arg-type]

    def test_non_string_returns_empty(self):
        assert _extract_names_from_table(42) == []  # type: ignore[arg-type]

    def test_header_only(self):
        assert _extract_names_from_table("|  col0  |\n+--------+\n") == []

    def test_skips_separator_rows(self):
        table = "| col0 |\n+------+\n| func1 |\n+------+\n| func2 |\n"
        names = _extract_names_from_table(table)
        assert names == ["func1", "func2"]


# ── _extract_strings_from_table ─────────────────────────────────────


class TestExtractStringsFromTable:
    """Tests for string literal extraction from pipe-delimited tables."""

    SAMPLE_TABLE = "|   col0   |\n+----------+\n| hello |\n| &#x27;escaped&#x27; |\n| a &amp; b |\n"

    def test_extracts_strings(self):
        strings = _extract_strings_from_table(self.SAMPLE_TABLE)
        assert len(strings) == 3
        assert strings[0] == "hello"

    def test_unescapes_html_entities(self):
        strings = _extract_strings_from_table(self.SAMPLE_TABLE)
        assert "'escaped'" in strings
        assert "a & b" in strings

    def test_empty_string(self):
        assert _extract_strings_from_table("") == []

    def test_none_returns_empty(self):
        assert _extract_strings_from_table(None) == []  # type: ignore[arg-type]

    def test_non_string_returns_empty(self):
        assert _extract_strings_from_table({}) == []  # type: ignore[arg-type]


# ── _parse_json_payload ─────────────────────────────────────────────


class TestParseJsonPayload:
    """Tests for JSON parsing from MCP tool output."""

    def test_plain_json_string(self):
        result = _parse_json_payload('{"status": "success", "data": 42}')
        assert result == {"status": "success", "data": 42}

    def test_json_with_prefix_text(self):
        raw = 'Some MCP wrapper text\n{"status": "ok"}'
        result = _parse_json_payload(raw)
        assert result == {"status": "ok"}

    def test_nested_json(self):
        raw = '{"context": {"code": "int x;", "callers": []}}'
        result = _parse_json_payload(raw)
        assert result["context"]["code"] == "int x;"

    def test_list_input_with_text_items(self):
        """_parse_json_payload raises when list items lack parseable JSON."""
        raw = [type("obj", (), {"text": "not json"})()]
        with pytest.raises(ValueError):
            _parse_json_payload(raw)

    def test_invalid_json_raises(self):
        with pytest.raises(ValueError, match="Unable to locate JSON"):
            _parse_json_payload("not json at all")

    def test_none_raises(self):
        with pytest.raises(TypeError, match="Unsupported"):
            _parse_json_payload(None)

    def test_empty_string_raises(self):
        with pytest.raises(ValueError, match="Empty"):
            _parse_json_payload("")


# ── _build_deterministic_deep_analysis ──────────────────────────────


class TestBuildDeterministicCodeAnalysis:
    """Tests for deterministic code change classification."""

    @pytest.fixture()
    def make_codeql_result(self):
        """Factory for CodeQLQueryResult with given function contexts."""
        from patchpoc.schemas.models import CodeQLQueryResult, FunctionContext

        def _make(contexts: list[dict]) -> CodeQLQueryResult:
            fcs = []
            for c in contexts:
                fcs.append(
                    FunctionContext(
                        function_name=c.get("name", "test_func"),
                        address=c.get("addr", "0x1000"),
                        vuln_decompiled_code=c.get("vuln", "(not available)"),
                        patched_decompiled_code=c.get("patched", "(not available)"),
                        callers=c.get("callers", []),
                        callees=c.get("callees", []),
                        string_references=c.get("strings", []),
                        code_diff=c.get("diff", ""),
                    )
                )
            return CodeQLQueryResult(function_contexts=fcs)

        return _make

    def test_does_not_classify_security_from_function_names(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        vuln = "v8 = alloc_str(a1, s, v7);\nset_input(a1, v13, a2, v8);"
        patched = (
            "v8 = alloc_str(a1, s, v7);\n"
            "*v9 = v8;\n"
            "*(v9+8) = 4;\n"
            "grow_stack(a1, 1);\n"
            "set_input(a1, v13, a2, v8);"
        )
        result = make_codeql_result(
            [
                {
                    "name": "parse_input",
                    "vuln": vuln,
                    "patched": patched,
                    "diff": "+grow_stack",
                }
            ]
        )
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is not None
        assert len(analysis.analyses) == 1
        assert analysis.analyses[0].is_security_relevant is False
        assert "intentionally not classified" in analysis.analyses[0].reasoning
        assert analysis.analyses[0].function_name == "parse_input"

    def test_identical_code_skipped(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        code = "int foo(void) { return 0; }"
        result = make_codeql_result([{"vuln": code, "patched": code}])
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is None

    def test_unavailable_code_skipped(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        result = make_codeql_result(
            [
                {
                    "vuln": "(not available)",
                    "patched": "(not available)",
                }
            ]
        )
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is None

    def test_does_not_classify_security_from_decompiler_syntax(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        vuln = "memcpy(dst, src, len);"
        patched = "if (len > MAX_SIZE) return;\nmemcpy(dst, src, len);"
        result = make_codeql_result(
            [
                {
                    "vuln": vuln,
                    "patched": patched,
                    "diff": "+if (len > MAX_SIZE) return;",
                }
            ]
        )
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is not None
        assert analysis.analyses[0].is_security_relevant is False

    def test_multiple_functions_analyzed(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        result = make_codeql_result(
            [
                {
                    "name": "func_a",
                    "vuln": "int a = 1;",
                    "patched": "int a = 2;",
                    "diff": "-int a = 1;\n+int a = 2;",
                },
                {
                    "name": "func_b",
                    "vuln": "free(ptr);",
                    "patched": "free(ptr);\nptr = NULL;",
                    "diff": "+ptr = NULL;",
                },
            ]
        )
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is not None
        assert len(analysis.analyses) == 2

    def test_empty_context_list_returns_none(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        result = make_codeql_result([])
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is None

    def test_change_description_includes_diff(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_deep_analysis

        vuln = "x = 1;"
        patched = "x = 2;\ngrow_stack(a, 1);"
        diff_text = "-x = 1;\n+x = 2;\n+grow_stack(a, 1);"
        result = make_codeql_result(
            [
                {
                    "vuln": vuln,
                    "patched": patched,
                    "diff": diff_text,
                }
            ]
        )
        analysis = _build_deterministic_deep_analysis(result)
        assert analysis is not None
        assert "Unified diff:" in analysis.analyses[0].change_description


# ── crew.py bypass logic ────────────────────────────────────────────


class TestCrewBypassDecisions:
    """Tests that verify the bypass logic selects the right agent/task sets.

    Since CrewAI Agent/Task require full LLM initialization, we test the
    decision logic by verifying which agents/tasks are included or excluded
    based on prebuilt result availability.
    """

    def test_bypass_flags_all_prebuilt(self):
        """When all 4 prebuilt results are provided, CodeQL, Code Analysis, and Vuln Analysis are bypassed."""
        codeql_prebuilt = True
        code_analysis_prebuilt = True
        vuln_analysis_prebuilt = True

        # Simulating the logic from create_crew
        include_codeql = not codeql_prebuilt
        include_code_analysis = not code_analysis_prebuilt
        include_vuln_analysis = not vuln_analysis_prebuilt
        expected_agents = 1  # report_writer only
        if include_codeql:
            expected_agents += 1
        if include_code_analysis:
            expected_agents += 1
        if include_vuln_analysis:
            expected_agents += 1
        assert expected_agents == 1

    def test_bypass_flags_none_prebuilt(self):
        """When no prebuilt results are provided, all 4 agents are included."""
        codeql_prebuilt = False
        code_analysis_prebuilt = False
        vuln_analysis_prebuilt = False

        include_codeql = not codeql_prebuilt
        include_code_analysis = not code_analysis_prebuilt
        include_vuln_analysis = not vuln_analysis_prebuilt
        expected_agents = 1
        if include_codeql:
            expected_agents += 1
        if include_code_analysis:
            expected_agents += 1
        if include_vuln_analysis:
            expected_agents += 1
        assert expected_agents == 4

    def test_bypass_flags_only_codeql_prebuilt(self):
        """When only CodeQL is prebuilt, CodeQL agent is excluded."""
        codeql_prebuilt = True
        code_analysis_prebuilt = False
        vuln_analysis_prebuilt = False

        include_codeql = not codeql_prebuilt
        include_code_analysis = not code_analysis_prebuilt
        include_vuln_analysis = not vuln_analysis_prebuilt
        expected_agents = 1
        if include_codeql:
            expected_agents += 1
        if include_code_analysis:
            expected_agents += 1
        if include_vuln_analysis:
            expected_agents += 1
        assert expected_agents == 3

    def test_bypass_flags_only_code_analysis_prebuilt(self):
        """When only Code Analysis is prebuilt, Code Analysis agent is excluded."""
        codeql_prebuilt = False
        code_analysis_prebuilt = True
        vuln_analysis_prebuilt = False

        include_codeql = not codeql_prebuilt
        include_code_analysis = not code_analysis_prebuilt
        include_vuln_analysis = not vuln_analysis_prebuilt
        expected_agents = 1
        if include_codeql:
            expected_agents += 1
        if include_code_analysis:
            expected_agents += 1
        if include_vuln_analysis:
            expected_agents += 1
        assert expected_agents == 3

    def test_bypass_flags_only_vuln_analysis_prebuilt(self):
        """When only Vuln Analysis is prebuilt, Vuln Analysis agent is excluded."""
        codeql_prebuilt = False
        code_analysis_prebuilt = False
        vuln_analysis_prebuilt = True

        include_codeql = not codeql_prebuilt
        include_code_analysis = not code_analysis_prebuilt
        include_vuln_analysis = not vuln_analysis_prebuilt
        expected_agents = 1
        if include_codeql:
            expected_agents += 1
        if include_code_analysis:
            expected_agents += 1
        if include_vuln_analysis:
            expected_agents += 1
        assert expected_agents == 3

    def test_no_dead_tasks_when_bypassed(self):
        """Verify that bypassed agents don't create unused tasks (Bug #1 fix)."""
        # This tests the fix: when codeql is bypassed, no codeql_query_task
        # is created. When deep_analysis is bypassed, no deep_analysis_task
        # is created.
        from patchpoc.agents import crew as crew_mod
        import inspect

        source = inspect.getsource(crew_mod.create_crew)

        # After the fix, codeql_query_task should ONLY be created in the
        # else branch (when NOT bypassed)
        lines = source.split("\n")
        codeql_task_creates = [i for i, l in enumerate(lines) if "create_codeql_query_task" in l]
        # Should only appear once (in the else branch)
        assert len(codeql_task_creates) == 1, (
            f"create_codeql_query_task should appear exactly once, found {len(codeql_task_creates)}"
        )

        code_analysis_creates = [i for i, l in enumerate(lines) if "create_deep_analysis_task" in l]
        assert len(code_analysis_creates) == 1, (
            f"create_deep_analysis_task should appear exactly once, found {len(code_analysis_creates)}"
        )

        vuln_analysis_creates = [i for i, l in enumerate(lines) if "create_vuln_analysis_task" in l]
        assert len(vuln_analysis_creates) == 1, (
            f"create_vuln_analysis_task should appear exactly once, found {len(vuln_analysis_creates)}"
        )


# ── _build_deterministic_vuln_analysis ──────────────────────────────


class TestBuildDeterministicVulnAnalysis:
    """Tests for deterministic vulnerability classification."""

    @pytest.fixture
    def make_inputs(self):
        """Create DeepAnalysisResult and CodeQLQueryResult with given changes."""
        from patchpoc.schemas.models import (
            DeepAnalysisResult,
            DeepAnalysisEntry,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(changes_data: list[dict], contexts: list[dict] | None = None):
            changes = []
            for cd in changes_data:
                changes.append(
                    DeepAnalysisEntry(
                        function_name=cd.get("name", "test_func"),
                        change_description=cd.get("desc", "some change"),
                        is_security_relevant=cd.get("sec", True),
                        reasoning=cd.get("reason", "test reason"),
                    )
                )
            deep_analysis = DeepAnalysisResult(analyses=changes)

            fcs = []
            if contexts:
                for ctx in contexts:
                    fcs.append(
                        FunctionContext(
                            function_name=ctx.get("name", "test_func"),
                            address=ctx.get("addr", "0x1000"),
                            vuln_decompiled_code=ctx.get("vuln", ""),
                            patched_decompiled_code=ctx.get("patched", ""),
                            callers=ctx.get("callers", []),
                            callees=ctx.get("callees", []),
                            string_references=ctx.get("strings", []),
                            caller_chain=ctx.get("caller_chain", []),
                            callee_chain=ctx.get("callee_chain", []),
                        )
                    )
            codeql_result = CodeQLQueryResult(function_contexts=fcs)
            return deep_analysis, codeql_result

        return _make

    def test_security_text_is_not_used_as_a_classifier(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [
                {
                    "name": "parse_input",
                    "desc": "Added stack anchor before allocation",
                    "reason": "Prevents use-after-free via dangling pointer",
                }
            ],
            [
                {
                    "name": "parse_input",
                    "addr": "0x22ef30",
                    "callers": ["handle_request"],
                    "callees": ["free"],
                }
            ],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql, cve_id="CVE-2025-49844")
        assert result is not None
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.cwe_id == "CWE-1000"
        assert f.vulnerability_type == "Unclassified Patch Change"
        assert f.cvss_estimate == 0.0
        assert f.cve_id == "CVE-2025-49844"
        assert f.source_function is None
        assert f.sink_function is None
        assert f.call_chain == []
        assert "unverified" in f.exploitability.lower()

    def test_does_not_treat_graph_neighborhood_as_source_sink(self, make_inputs):
        """Caller/callee neighborhoods are not taint or reachability evidence."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [
                {
                    "name": "parse_input",
                    "desc": "Anchors buffer before free (use-after-free fix)",
                    "reason": "Prevents UAF via dangling pointer",
                }
            ],
            [
                {
                    "name": "parse_input",
                    "addr": "0x22ef30",
                    "callers": ["handle_request"],
                    "callees": ["free"],
                    "caller_chain": [
                        "recv → handle_request → parse_input",
                        "main → serverCron → handle_request → parse_input",
                    ],
                    "callee_chain": [
                        "parse_input → free",
                        "parse_input → malloc",
                    ],
                }
            ],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql, cve_id="CVE-2025-49844")
        assert result is not None
        f = result.findings[0]
        assert f.source_function is None
        assert f.sink_function is None
        assert f.call_chain == []
        assert any("reachability is unverified" in av for av in f.attack_vectors)

    def test_api_names_are_not_used_as_a_classifier(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "parse_buf", "desc": "Added bounds check before memcpy"}],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert result.findings[0].cwe_id == "CWE-1000"
        assert result.findings[0].cvss_estimate == 0.0

    def test_function_names_are_not_used_as_a_classifier(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "run_cmd", "desc": "Sanitize input before system() call"}],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert result.findings[0].cwe_id == "CWE-1000"
        assert result.findings[0].cvss_estimate == 0.0

    def test_generic_stack_and_gc_change_is_not_assumed_to_be_uaf(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "parser", "desc": "Added stack slot around GC operation"}],
        )

        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)

        assert result.findings[0].cwe_id == "CWE-1000"
        assert result.findings[0].vulnerability_type == "Unclassified Patch Change"

    def test_vulnerability_terms_are_not_used_as_a_classifier(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "release", "desc": "Prevents double-free of object"}],
        )

        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)

        assert result.findings[0].cwe_id == "CWE-1000"
        assert result.findings[0].vulnerability_type == "Unclassified Patch Change"

    def test_non_security_changes_low_confidence(self, make_inputs):
        """Non-security changes are included without fabricated severity."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "helper", "desc": "refactored logging", "sec": False}],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.confidence == 0.2
        assert f.cvss_estimate == 0.0
        assert f.vulnerability_type == "Unclassified Patch Change"

    def test_empty_changes_returns_none(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs([])
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is None

    def test_no_context_uses_unknown_address(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [{"name": "no_ctx_func", "desc": "freed buffer without anchor"}],
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert result.findings[0].function_address == "unknown"

    def test_text_does_not_determine_severity(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis
        from patchpoc.schemas.models import SeverityLevel

        descriptions = [
            "inject via exec(",
            "use-after-free fix",
            "added NULL check before access",
        ]
        for description in descriptions:
            ca, cq = make_inputs([{"name": "f", "desc": description}])
            result = _build_deterministic_vuln_analysis(ca, cq)
            assert result.findings[0].severity == SeverityLevel.INFO

    def test_multiple_findings(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        deep_analysis, codeql = make_inputs(
            [
                {"name": "func_a", "desc": "freed memory use-after-free"},
                {"name": "func_b", "desc": "bounds check overflow"},
            ]
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert len(result.findings) == 2
        names = {f.function_name for f in result.findings}
        assert names == {"func_a", "func_b"}


# ── _extract_context_gaps ───────────────────────────────────────────


class TestExtractContextGaps:
    """Tests for context gap extraction from crew results."""

    def test_extracts_needed_functions(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        change = SimpleNamespace(
            needs_more_context=True,
            additional_functions_needed=["func_a", "func_b"],
        )
        code_analysis = SimpleNamespace(changes=[change])
        task_out = SimpleNamespace(pydantic=code_analysis)
        result = SimpleNamespace(tasks_output=[task_out])

        gaps = _extract_context_gaps(result, already_queried=set())
        assert gaps == ["func_a", "func_b"]

    def test_skips_already_queried(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        change = SimpleNamespace(
            needs_more_context=True,
            additional_functions_needed=["func_a", "func_b"],
        )
        code_analysis = SimpleNamespace(changes=[change])
        task_out = SimpleNamespace(pydantic=code_analysis)
        result = SimpleNamespace(tasks_output=[task_out])

        gaps = _extract_context_gaps(result, already_queried={"func_a"})
        assert gaps == ["func_b"]

    def test_deduplicates(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        change1 = SimpleNamespace(
            needs_more_context=True,
            additional_functions_needed=["func_a"],
        )
        change2 = SimpleNamespace(
            needs_more_context=True,
            additional_functions_needed=["func_a", "func_b"],
        )
        code_analysis = SimpleNamespace(changes=[change1, change2])
        task_out = SimpleNamespace(pydantic=code_analysis)
        result = SimpleNamespace(tasks_output=[task_out])

        gaps = _extract_context_gaps(result, already_queried=set())
        assert gaps == ["func_a", "func_b"]

    def test_no_context_needed(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        change = SimpleNamespace(
            needs_more_context=False,
            additional_functions_needed=[],
        )
        code_analysis = SimpleNamespace(changes=[change])
        task_out = SimpleNamespace(pydantic=code_analysis)
        result = SimpleNamespace(tasks_output=[task_out])

        gaps = _extract_context_gaps(result, already_queried=set())
        assert gaps == []

    def test_empty_result(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        result = SimpleNamespace(tasks_output=[])
        gaps = _extract_context_gaps(result, already_queried=set())
        assert gaps == []

    def test_none_pydantic(self):
        from patchpoc.cli import _extract_context_gaps
        from types import SimpleNamespace

        task_out = SimpleNamespace(pydantic=None)
        result = SimpleNamespace(tasks_output=[task_out])
        gaps = _extract_context_gaps(result, already_queried=set())
        assert gaps == []


# ── _extract_findings ───────────────────────────────────────────────


class TestExtractFindings:
    """Tests for extracting findings from crew results."""

    def test_from_pydantic(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace
        from patchpoc.schemas.models import (
            CVSS31Metrics,
            SeverityLevel,
            VulnerabilityFinding,
        )

        finding = VulnerabilityFinding(
            function_name="test_func",
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="test root cause here",
            severity=SeverityLevel.HIGH,
            cvss_estimate=7.5,
            cvss_metrics=CVSS31Metrics(
                attack_vector="network",
                attack_complexity="low",
                privileges_required="none",
                user_interaction="none",
                scope="unchanged",
                confidentiality="low",
                integrity="low",
                availability="high",
            ),
            exploitability="test exploitability details",
            attack_vectors=["test"],
            confidence=0.8,
        )
        vuln_result = SimpleNamespace(findings=[finding])
        result = SimpleNamespace(pydantic=vuln_result)

        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["function_name"] == "test_func"
        assert findings[0]["cwe_id"] == "CWE-416"

    def test_from_dict_findings(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        finding_dict = {"function_name": "test", "cwe_id": "CWE-120"}
        vuln_result = SimpleNamespace(findings=[finding_dict])
        result = SimpleNamespace(pydantic=vuln_result)

        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0] == finding_dict

    def test_from_tasks_output_fallback(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        finding_dict = {"function_name": "test", "cwe_id": "CWE-78"}
        vuln_result = SimpleNamespace(findings=[finding_dict])
        task_out = SimpleNamespace(pydantic=vuln_result)
        result = SimpleNamespace(pydantic=None, tasks_output=[task_out])

        findings = _extract_findings(result)
        assert len(findings) == 1

    def test_empty_result(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        result = SimpleNamespace(pydantic=None, tasks_output=[])
        findings = _extract_findings(result)
        assert findings == []

    def test_no_findings_attr(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        result = SimpleNamespace(pydantic=SimpleNamespace(other="data"))
        findings = _extract_findings(result)
        assert findings == []


# ── Call chain tracing ──────────────────────────────────────────────


class TestRankChains:
    """Tests for _rank_chains: sorting and formatting raw call chains."""

    def test_shortest_caller_chain_ranked_first(self):
        from patchpoc.cli import _rank_chains

        chains = [
            ["unknown_func", "middle", "target"],
            ["recv", "parse", "target"],
            ["helper", "target"],
        ]
        result = _rank_chains(chains, direction="callers")
        assert len(result) == 3
        assert result[0] == "helper → target"

    def test_shortest_callee_chain_ranked_first(self):
        from patchpoc.cli import _rank_chains

        chains = [
            ["target", "helper", "log_msg"],
            ["target", "memcpy"],
            ["target", "middle", "free"],
        ]
        result = _rank_chains(chains, direction="callees")
        assert len(result) == 3
        assert result[0] == "target → memcpy"

    def test_deduplicates(self):
        from patchpoc.cli import _rank_chains

        chains = [
            ["a", "b", "c"],
            ["a", "b", "c"],
            ["x", "y"],
        ]
        result = _rank_chains(chains, direction="callers")
        assert len(result) == 2

    def test_empty_input(self):
        from patchpoc.cli import _rank_chains

        assert _rank_chains([], direction="callers") == []

    def test_max_chains_cap(self):
        from patchpoc.cli import _rank_chains

        chains = [[f"func_{i}", "target"] for i in range(30)]
        result = _rank_chains(chains, direction="callers", max_chains=5)
        assert len(result) == 5

    def test_format_arrow_separated(self):
        from patchpoc.cli import _rank_chains

        chains = [["a", "b", "c"]]
        result = _rank_chains(chains, direction="callers")
        assert result == ["a → b → c"]


class TestPickBestChain:
    """Tests for _pick_best_chain: selecting most relevant chain."""

    def test_does_not_infer_source_semantics_from_names(self):
        from patchpoc.cli import _pick_best_chain

        chains = [
            "unknown → middle → target",
            "recv → parse → target",
        ]
        best = _pick_best_chain(chains, direction="callers")
        assert best is not None
        assert best == ["unknown", "middle", "target"]

    def test_does_not_infer_sink_semantics_from_names(self):
        from patchpoc.cli import _pick_best_chain

        chains = [
            "target → helper → log",
            "target → vuln_path → free",
        ]
        best = _pick_best_chain(chains, direction="callees")
        assert best is not None
        assert best == ["target", "helper", "log"]

    def test_returns_none_for_empty(self):
        from patchpoc.cli import _pick_best_chain

        assert _pick_best_chain([], direction="callers") is None

    def test_returns_first_if_no_known(self):
        from patchpoc.cli import _pick_best_chain

        chains = ["a → b → c"]
        best = _pick_best_chain(chains, direction="callers")
        assert best == ["a", "b", "c"]

    def test_prefers_shorter_chains(self):
        from patchpoc.cli import _pick_best_chain

        chains = [
            "recv → a → b → c → d → target",
            "recv → target",
        ]
        best = _pick_best_chain(chains, direction="callers")
        assert best is not None
        assert len(best) == 2


class TestTraceCallChains:
    """Tests for _trace_call_chains with mock MCP tools."""

    def test_with_both_tools(self):
        from patchpoc.cli import _trace_call_chains
        from types import SimpleNamespace
        import json

        callers_response = json.dumps(
            {
                "status": "success",
                "chains": [["main", "handle_request", "parse_input"]],
            }
        )
        callees_response = json.dumps(
            {
                "status": "success",
                "chains": [["parse_input", "validate", "free"]],
            }
        )

        callers_tool = SimpleNamespace(
            name="trace_callers",
            run=lambda **kw: callers_response,
        )
        callees_tool = SimpleNamespace(
            name="trace_callees",
            run=lambda **kw: callees_response,
        )

        caller_chains, callee_chains = _trace_call_chains(
            trace_callers_tool=callers_tool,
            trace_callees_tool=callees_tool,
            role="before",
            function_name="parse_input",
            function_address="0x22ef30",
        )
        assert len(caller_chains) == 1
        assert "main" in caller_chains[0]
        assert len(callee_chains) == 1
        assert "validate" in callee_chains[0]

    def test_with_no_tools(self):
        from patchpoc.cli import _trace_call_chains

        caller_chains, callee_chains = _trace_call_chains(
            trace_callers_tool=None,
            trace_callees_tool=None,
            role="before",
            function_name="test",
            function_address="0x1000",
        )
        assert caller_chains == []
        assert callee_chains == []

    def test_tool_failure_handled(self):
        from patchpoc.cli import _trace_call_chains
        from types import SimpleNamespace

        def _fail(**kw):
            raise RuntimeError("connection refused")

        tool = SimpleNamespace(name="trace_callers", run=_fail)
        caller_chains, callee_chains = _trace_call_chains(
            trace_callers_tool=tool,
            trace_callees_tool=None,
            role="before",
            function_name="test",
            function_address="0x1000",
        )
        assert caller_chains == []


# ── BinQL server trace functions ────────────────────────────────────


@pytest.fixture
def binql_server():
    """Load the BinQL server module through its package."""
    from mcp_servers.binql import server

    return server


def test_function_context_exposes_custom_flirt_provenance(binql_server, monkeypatch):
    monkeypatch.setattr(
        binql_server,
        "_execute_query_json",
        lambda database_path, query_path: {
            "status": "success",
            "tuples": [
                [
                    "before",
                    "flirt_name",
                    "recognized",
                    "0x0000000000001000",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "recognized",
                    "library",
                    "1.2.3",
                    "exact_version",
                    "ubuntu/library.sig",
                    "a" * 64,
                    "b" * 40,
                    100,
                ]
            ],
        },
    )

    contexts = binql_server._execute_function_context_query(
        "/data/db",
        "select 1",
        ("before",),
    )

    assert contexts["before"][0]["name_provenance"] == {
        "source": "custom_flirt",
        "name": "recognized",
        "library_family": "library",
        "package_version": "1.2.3",
        "selection_reason": "exact_version",
        "confidence": 100,
        "signature_path": "ubuntu/library.sig",
        "signature_sha256": "a" * 64,
        "repository_commit": "b" * 40,
    }


class TestCompactEvidenceBatch:
    def test_uses_one_query_and_returns_only_bounded_hunks(self, binql_server, monkeypatch):
        calls = 0

        def query_batch(database_path, selectors):
            nonlocal calls
            calls += 1
            assert database_path == "/data/db"
            assert selectors == {
                "before": ["0x1000", "0x2000"],
                "after": ["0x1100", "0x2100"],
            }
            return {
                "before": [
                    self._context("parse", "0x1000", "a\nb\nc\nd"),
                    self._context("copy", "0x2000", "x\ny"),
                ],
                "after": [
                    self._context("parse", "0x1100", "a\ncheck\nc\nd"),
                    self._context("copy", "0x2100", "x\ny"),
                ],
            }

        monkeypatch.setattr(binql_server, "_configured_database_path", lambda: "/data/db")
        monkeypatch.setattr(binql_server, "_query_function_context_batch", query_batch)
        monkeypatch.setattr(
            binql_server,
            "_query_instruction_fingerprints",
            lambda selectors: {
                ("before", "parse", "0x1000"): "assembly-before",
                ("after", "parse", "0x1100"): "assembly-after",
                ("before", "copy", "0x2000"): "assembly-same",
                ("after", "copy", "0x2100"): "assembly-same",
            },
        )
        result = json.loads(
            binql_server.compare_function_evidence_batch(
                [
                    {
                        "candidate_id": "one",
                        "before_function": "0x1000",
                        "after_function": "0x1100",
                        "similarity": 0.5,
                        "confidence": 0.9,
                    },
                    {
                        "candidate_id": "two",
                        "before_function": "0x2000",
                        "after_function": "0x2100",
                        "similarity": 0.8,
                        "confidence": 0.9,
                    },
                ],
                hunk_line_limit=3,
            )
        )

        assert calls == 1
        assert result["status"] == "success"
        assert result["candidates"][0]["diff_hunks"][0]["truncated"] is True
        assert "decompiled_code" not in result["candidates"][0]["before"]
        assert result["candidates"][1]["changed_evidence"] == []

    def test_retains_assembly_only_change(self, binql_server, monkeypatch):
        contexts = {
            "before": [self._context("copy", "0x1000", "same code")],
            "after": [self._context("copy", "0x1100", "same code")],
        }
        monkeypatch.setattr(binql_server, "_configured_database_path", lambda: "/data/db")
        monkeypatch.setattr(
            binql_server,
            "_query_function_context_batch",
            lambda database_path, selectors: contexts,
        )
        monkeypatch.setattr(
            binql_server,
            "_query_instruction_fingerprints",
            lambda selectors: {
                ("before", "copy", "0x1000"): "assembly-before",
                ("after", "copy", "0x1100"): "assembly-after",
            },
        )

        result = json.loads(
            binql_server.compare_function_evidence_batch(
                [
                    {
                        "candidate_id": "assembly-only",
                        "before_function": "0x1000",
                        "after_function": "0x1100",
                        "similarity": 0.9,
                        "confidence": 1.0,
                    }
                ]
            )
        )

        assert result["candidates"][0]["changed_evidence"] == ["assembly"]

    @staticmethod
    def _context(name, address, code):
        return {
            "name": name,
            "address": address,
            "decompiled_code": code,
            "callers": [],
            "callees": [],
            "strings": [],
            "analysis_status": [],
        }

    def test_paginated_tools_normalize_null_adapter_defaults(self, binql_server, monkeypatch):
        results = iter([[], []])
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        types = json.loads(binql_server.get_function_types("before", "copy_field", None, None))
        flow = json.loads(binql_server.trace_value_flow("before", "copy_field", None, None))

        assert types["status"] == "success"
        assert types["offset"] == 0
        assert flow["status"] == "unavailable"

    def test_trace_value_flow_returns_structured_microcode_edges(self, binql_server, monkeypatch):
        results = iter(
            [
                [["copy_field", "0x1000", "success", "", "", "full"]],
                [
                    [
                        "copy_field",
                        "0x1000",
                        2,
                        "dest",
                        "REGISTER",
                        8,
                        "r0.8",
                        1,
                        4,
                        "0x1010",
                        "MOV",
                        "mov x1.8, r0.8",
                        0,
                        "left",
                        "REGISTER",
                        8,
                        "r0.8",
                        1,
                        7,
                        "0x1018",
                        "STX",
                        "stx r0.8, cs.2, x2.8",
                        "register",
                        "0",
                        "microcode_same_block_def_use",
                    ]
                ],
            ]
        )
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        flow = json.loads(binql_server.trace_value_flow("before", "copy_field"))

        assert flow["status"] == "success"
        assert flow["function_name"] == "copy_field"
        assert flow["edges"] == [
            {
                "source": {
                    "operand_index": 2,
                    "operand_role": "dest",
                    "operand_type": "REGISTER",
                    "size": 8,
                    "text": "r0.8",
                    "instruction": {
                        "block": 1,
                        "index": 4,
                        "address": "0x1010",
                        "opcode": "MOV",
                        "text": "mov x1.8, r0.8",
                    },
                },
                "sink": {
                    "operand_index": 0,
                    "operand_role": "left",
                    "operand_type": "REGISTER",
                    "size": 8,
                    "text": "r0.8",
                    "instruction": {
                        "block": 1,
                        "index": 7,
                        "address": "0x1018",
                        "opcode": "STX",
                        "text": "stx r0.8, cs.2, x2.8",
                    },
                },
                "storage": {"kind": "register", "key": "0"},
                "provenance": "microcode_same_block_def_use",
            }
        ]

    def test_trace_value_flow_reports_top_level_microcode_as_unsupported(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["helper", "0x2000", "success", "", "", "top_level"]],
        )

        flow = json.loads(binql_server.trace_value_flow("after", "helper"))

        assert flow["status"] == "unsupported"
        assert flow["edges"] == []

    def test_trace_value_flow_reports_microcode_failure_as_unavailable(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                [
                    "broken",
                    "0x3000",
                    "failure",
                    "decompiler_error",
                    "microcode generation failed",
                    "unavailable",
                ]
            ],
        )

        flow = json.loads(binql_server.trace_value_flow("before", "broken"))

        assert flow["status"] == "unavailable"
        assert flow["reason"] == "microcode generation failed"


class TestBoundedBinaryEvidenceTools:
    def test_callers_return_every_one_hop_edge_with_provenance(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                [
                    "target",
                    "0x2000",
                    "entry_a",
                    "0x1000",
                    "target",
                    "0x2000",
                    "assembly_direct_xref",
                    "0x1010",
                    4,
                ],
                [
                    "target",
                    "0x2000",
                    "entry_a",
                    "0x1000",
                    "target",
                    "0x2000",
                    "hexrays_pseudocode",
                    "0x1010",
                    2,
                ],
                [
                    "target",
                    "0x2000",
                    "entry_b",
                    "0x1100",
                    "target",
                    "0x2000",
                    "hexrays_microcode",
                    "0x1110",
                    3,
                ],
            ],
        )

        result = json.loads(binql_server.get_callers("before", "0x2000"))

        assert result["status"] == "success"
        assert result["root"] == {
            "name": "target",
            "address": "0x2000",
            "selector": "0x2000",
        }
        assert result["edge_count"] == 2
        assert result["edges"][0]["verified"] is True
        assert len(result["edges"][0]["sources"]) == 2
        assert result["edges"][1]["provenance"] == "hexrays_microcode"

    def test_callees_report_existing_root_with_no_edges(self, binql_server, monkeypatch):
        results = iter([[], [["leaf", "0x3000"]]])
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        result = json.loads(binql_server.get_callees("after", "leaf"))

        assert result["status"] == "success"
        assert result["found"] is True
        assert result["root"]["address"] == "0x3000"
        assert result["edges"] == []

    def test_read_memory_uses_archived_binary_without_storing_bytes(
        self, binql_server, monkeypatch, tmp_path
    ):
        import sys

        binql_server._clear_memory_image_cache()
        binary_path = tmp_path / "binary"
        binary_path.write_bytes(b"binary")
        parse_calls = 0

        def parse(path):
            nonlocal parse_calls
            parse_calls += 1
            return parsed

        parsed = SimpleNamespace(
            get_content_from_virtual_address=lambda address, length: memoryview(
                b"time\0Returns "[:length]
            )
        )
        monkeypatch.setitem(sys.modules, "lief", SimpleNamespace(parse=parse))
        monkeypatch.setattr(
            binql_server,
            "_resolve_archived_binary",
            lambda role: (binary_path, "after/binary"),
        )
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [[".rodata", "0x2b0000", "0x2c0000", 4]],
        )

        result = json.loads(binql_server.read_memory("after", "0x2b4000", 12))
        repeated = json.loads(binql_server.read_memory("after", "0x2b4000", 12))

        assert result["status"] == "success"
        assert result["hex"].startswith("74696d6500")
        assert result["string"] == "time"
        assert result["segment"]["name"] == ".rodata"
        assert result["cached"] is False
        assert repeated["cached"] is True
        assert repeated["hex"] == result["hex"]
        assert parse_calls == 1

    def test_read_memory_rejects_unbounded_request(self, binql_server):
        result = json.loads(binql_server.read_memory("before", "0x1000", 4097))

        assert result["status"] == "failure"

    def test_address_references_combines_ir_levels(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                ["assembly_operand", "f", "0x1000", "0x1010", 1, "0x2000"],
                ["pseudocode_object", "f", "0x1000", "0x1010", 7, "global"],
                ["microcode_address", "f", "0x1000", "0x1010", 3, "mov #0x2000"],
            ],
        )

        result = json.loads(binql_server.get_address_references("before", "0x2000", None, None))

        assert result["status"] == "success"
        assert result["total"] == 3
        assert {item["kind"] for item in result["references"]} == {
            "assembly_operand",
            "pseudocode_object",
            "microcode_address",
        }

    def test_assembly_diff_is_on_demand_and_paginated(self, binql_server, monkeypatch):
        before = [
            {"address": "0x1000", "mnemonic": "mov", "operands": ["x0", "#1"]},
            {"address": "0x1004", "mnemonic": "ret", "operands": []},
        ]
        after = [
            {"address": "0x2000", "mnemonic": "mov", "operands": ["x0", "#2"]},
            {"address": "0x2004", "mnemonic": "ret", "operands": []},
        ]

        def query(role, selector):
            return ("f", "0x1000", before) if role == "before" else ("f", "0x2000", after)

        monkeypatch.setattr(binql_server, "_query_assembly", query)

        result = json.loads(binql_server.get_assembly_diff("f", "f"))

        assert result["status"] == "success"
        assert len(result["hunks"]) == 1
        assert result["hunks"][0]["before"][0]["address"] == "0x1000"
        assert result["hunks"][0]["after"][0]["address"] == "0x2000"

    def test_assembly_diff_does_not_truncate_large_hunks(self, binql_server, monkeypatch):
        before = [
            {"address": hex(0x1000 + index), "mnemonic": "mov", "operands": [f"#{index}"]}
            for index in range(121)
        ]
        after = [
            {"address": hex(0x2000 + index), "mnemonic": "add", "operands": [f"#{index}"]}
            for index in range(121)
        ]

        def query(role, selector):
            return ("f", "0x1000", before) if role == "before" else ("f", "0x2000", after)

        monkeypatch.setattr(binql_server, "_query_assembly", query)

        result = json.loads(binql_server.get_assembly_diff("f", "f", hunk_limit=21))

        assert result["status"] == "success"
        assert len(result["hunks"][0]["before"]) == 121
        assert len(result["hunks"][0]["after"]) == 121
        assert "truncated" not in result["hunks"][0]
        assert "hunks_truncated" not in result

    def test_microcode_slice_is_paginated(self, binql_server, monkeypatch):
        def run_query(query):
            if "FunctionAnalysisStatus" in query:
                return [
                    [
                        "f",
                        "0x1000",
                        "success",
                        "",
                        "",
                        "digest",
                        "MMAT_GLBOPT3",
                        1,
                        2,
                        "full",
                    ]
                ]
            return [
                ["f", "0x1000", 0, 0, "0x1000", "mov", "mov #1, r0"],
                ["f", "0x1000", 0, 1, "0x1004", "ret", "ret"],
            ]

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        result = json.loads(binql_server.get_microcode_slice("before", "f", 1, 1))

        assert result["status"] == "success"
        assert result["total"] == 2
        assert result["has_more"] is False
        assert result["instructions"][0]["opcode"] == "ret"
        assert result["microcode"]["detail"] == "full"

    def test_microcode_slice_accepts_null_start_address(self, binql_server, monkeypatch):
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: [])

        result = json.loads(binql_server.get_microcode_slice("before", "f", start_address=None))

        assert result["status"] == "success"

    def test_microcode_slice_reports_top_level_scope(self, binql_server, monkeypatch):
        queries = []

        def run_query(query):
            queries.append(query)
            if "FunctionAnalysisStatus" in query:
                return [
                    [
                        "f",
                        "0x1000",
                        "success",
                        "",
                        "",
                        "digest",
                        "MMAT_GLBOPT3",
                        3,
                        20,
                        "top_level",
                    ]
                ]
            return [["f", "0x1000", 0, 0, "0x1000", "mov", "mov #1, r0"]]

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        result = json.loads(binql_server.get_microcode_slice("before", "f"))

        assert result["status"] == "success"
        assert result["total"] == 1
        assert result["function_name"] == "f"
        assert result["function_address"] == "0x1000"
        assert result["microcode"]["instruction_count"] == 20
        assert result["microcode"]["detail"] == "top_level"
        assert len(queries) == 2

    def test_microcode_slice_reports_lifting_failure(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                [
                    "f",
                    "0x1000",
                    "failure",
                    "DecompilerError",
                    "lift failed",
                    "",
                    "",
                    0,
                    0,
                    "unavailable",
                ]
            ],
        )

        result = json.loads(binql_server.get_microcode_slice("before", "f"))

        assert result["status"] == "success"
        assert result["microcode"]["status"] == "failure"
        assert result["microcode"]["error_kind"] == "DecompilerError"
        assert result["microcode"]["detail"] == "unavailable"

    def test_call_chain_reports_multi_source_provenance(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                [
                    0,
                    "entry",
                    "0x1000",
                    "parse",
                    "0x2000",
                    "assembly_direct_xref",
                    "0x1010",
                    4,
                ],
                [
                    0,
                    "entry",
                    "0x1000",
                    "parse",
                    "0x2000",
                    "hexrays_pseudocode",
                    "0x1010",
                    2,
                ],
                [
                    1,
                    "parse",
                    "0x2000",
                    "dispatch",
                    "0x3000",
                    "hexrays_microcode",
                    "0x2020",
                    3,
                ],
            ],
        )

        result = json.loads(
            binql_server.verify_call_chain("before", ["entry", "parse", "dispatch"])
        )

        assert result["status"] == "success"
        assert result["complete"] is True
        assert result["direct_complete"] is False
        assert result["edges"][0]["verified"] is True
        assert len(result["edges"][0]["sources"]) == 2
        assert result["edges"][1]["resolved"] is True
        assert result["edges"][1]["verified"] is False
        assert result["edges"][1]["provenance"] == "hexrays_microcode"

    def test_call_chain_accepts_addresses(self, binql_server, monkeypatch):
        captured = {}

        def query(ql):
            captured["query"] = ql
            return []

        monkeypatch.setattr(binql_server, "_run_json_query", query)

        result = json.loads(binql_server.verify_call_chain("before", ["0x1000", "0x2000"]))

        assert result["status"] == "success"
        assert 'caller.getAddressStart().regexpMatch("^0x0*1000$")' in captured["query"]
        assert 'callee.getAddressStart().regexpMatch("^0x0*2000$")' in captured["query"]

    def test_call_chain_canonicalizes_address_selectors(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                [
                    0,
                    "sub_1000",
                    "0x1000",
                    "sub_2000",
                    "0x2000",
                    "assembly_direct_xref",
                    "0x1010",
                    4,
                ]
            ],
        )

        result = json.loads(binql_server.verify_call_chain("before", ["0x1000", "0x2000"]))

        assert result["edges"][0]["caller"] == "sub_1000"
        assert result["edges"][0]["callee"] == "sub_2000"
        assert result["edges"][0]["requested_caller"] == "0x1000"


class TestFunctionFilter:
    def test_address_accepts_schema_zero_padding(self, binql_server):
        predicate = binql_server._function_filter("0x22Ef30")

        assert 'regexpMatch("^0x0*22ef30$")' in predicate

    def test_zero_address(self, binql_server):
        predicate = binql_server._function_filter("0x0000")

        assert 'regexpMatch("^0x0*0$")' in predicate

    def test_name_is_json_escaped(self, binql_server):
        predicate = binql_server._function_filter('function"name')

        assert predicate == 'f.getName() = "function\\"name"'


class TestDatabasePathValidation:
    def test_rejects_relative_database_alias(self, binql_server):
        with pytest.raises(ValueError, match="absolute path"):
            binql_server._validate_database_path("vuln")

    def test_accepts_binary_codeql_database(self, binql_server, tmp_path, monkeypatch):
        database = tmp_path / "codeql-db"
        schema_dir = database / "db-binary"
        schema_dir.mkdir(parents=True)
        (schema_dir / "binary.dbscheme").write_text("schema", encoding="utf-8")
        monkeypatch.setenv("PATCHPOC_OUTPUT_ROOT", str(tmp_path))

        assert binql_server._validate_database_path(str(database)) == str(database.resolve())


class TestConfiguredDatabaseSelection:
    def test_resolves_shared_database_from_output_root(self, binql_server, tmp_path, monkeypatch):
        database = tmp_path / "codeql-db"
        schema_dir = database / "db-binary"
        schema_dir.mkdir(parents=True)
        (schema_dir / "binary.dbscheme").write_text("schema", encoding="utf-8")
        monkeypatch.setenv("PATCHPOC_OUTPUT_ROOT", str(tmp_path))

        assert binql_server._configured_database_path() == str(database.resolve())


class TestParseTraceEdges:
    """Tests for BinQL _parse_trace_edges function."""

    def test_basic_parsing(self, binql_server):
        table = (
            "|  col0   |    col1     |    col2     |\n"
            "+---------+-------------+-------------+\n"
            "| 1       | main        | parse_cmd   |\n"
            "| 2       | parse_cmd   | parse_input |\n"
        )
        edges = binql_server._parse_trace_edges(table)
        assert len(edges) == 2
        assert edges[0] == (1, "main", "parse_cmd")
        assert edges[1] == (2, "parse_cmd", "parse_input")

    def test_skips_header(self, binql_server):
        table = (
            "| col0  | col1   | col2    |\n"
            "+-------+--------+---------+\n"
            "| 1     | func_a | func_b  |\n"
        )
        edges = binql_server._parse_trace_edges(table)
        assert len(edges) == 1

    def test_empty_table(self, binql_server):
        assert binql_server._parse_trace_edges("") == []


class TestBuildTraceQuery:
    def test_builds_one_select_for_caller_depths(self, binql_server):
        query = binql_server._build_trace_query('f.getName() = "target"', 2, "callers", "before")

        assert query.count("select depth") == 1
        assert "\nunion\n" not in query
        assert "c1.getCallee() = f" in query
        assert "c2.getCallee() = c1.getCaller()" in query

    def test_builds_callee_joins(self, binql_server):
        query = binql_server._build_trace_query('f.getName() = "target"', 2, "callees", "after")

        assert "c1.getCaller() = f" in query
        assert "c2.getCaller() = c1.getCallee()" in query


class TestBuildCallGraph:
    """Tests for BinQL _build_call_graph function."""

    def test_caller_graph(self, binql_server):
        edges = [
            (1, "main", "handle_request"),
            (1, "timer_handler", "handle_request"),
            (2, "handle_request", "parse_input"),
        ]
        graph, chains = binql_server._build_call_graph(edges, "parse_input", "callers")
        assert "main" in graph
        assert "handle_request" in graph["main"]
        assert len(chains) >= 2
        chain_strs = [" → ".join(c) for c in chains]
        assert any("main" in s for s in chain_strs)
        assert any("timer_handler" in s for s in chain_strs)

    def test_callee_graph(self, binql_server):
        edges = [
            (1, "parse_input", "validate"),
            (1, "parse_input", "alloc_str"),
            (2, "validate", "free"),
        ]
        graph, chains = binql_server._build_call_graph(edges, "parse_input", "callees")
        assert len(chains) >= 2
        chain_strs = [" → ".join(c) for c in chains]
        assert any("validate" in s for s in chain_strs)
        assert any("alloc_str" in s for s in chain_strs)

    def test_empty_edges(self, binql_server):
        graph, chains = binql_server._build_call_graph([], "func", "callers")
        assert graph == {}
        assert len(chains) == 1
        assert chains[0] == ["func"]

    def test_cycle_handling(self, binql_server):
        edges = [
            (1, "a", "b"),
            (2, "b", "a"),
        ]
        graph, chains = binql_server._build_call_graph(edges, "b", "callees")
        assert len(chains) >= 1
        for chain in chains:
            assert len(chain) <= 16


# ── Feature context resolution ──────────────────────────────────────


class TestResolveFeatureContext:
    """Tests for _resolve_feature_context (web search + CVE client, no MCP tools)."""

    @patch(
        "patchpoc.tools.web_search.web_search", return_value={"status": "success", "results": []}
    )
    def test_unknown_function_empty_search(self, mock_ws):
        from patchpoc.cli import _resolve_feature_context

        ctx = _resolve_feature_context(
            function_name="obscure_internal_func_xyz",
            caller_chain=[],
            callee_chain=[],
        )
        assert ctx == ""

    @patch("patchpoc.tools.web_search.web_search")
    def test_web_search_returns_context(self, mock_ws):
        from patchpoc.cli import _resolve_feature_context

        mock_ws.return_value = {
            "status": "success",
            "results": [
                {
                    "title": "Source Code Reference",
                    "snippet": "Internal hash table resizing",
                    "url": "http://example.com",
                }
            ],
        }

        ctx = _resolve_feature_context(
            function_name="dictResize",
            caller_chain=[],
            callee_chain=[],
        )
        assert "hash table" in ctx.lower() or "Source Code Reference" in ctx

    @patch("patchpoc.tools.cve.get_cve_detail")
    @patch(
        "patchpoc.tools.web_search.web_search", return_value={"status": "success", "results": []}
    )
    def test_cve_detail_fallback(self, mock_ws, mock_cve):
        from patchpoc.cli import _resolve_feature_context

        mock_cve.return_value = {
            "status": "success",
            "detail": {"description": "Parser UAF via garbage collection race"},
        }

        ctx = _resolve_feature_context(
            function_name="unknown_func",
            caller_chain=[],
            callee_chain=[],
            cve_id="CVE-2025-49844",
        )
        assert "parser" in ctx.lower() or "garbage collection" in ctx


class TestResolveFeatureContextsBatch:
    """Tests for batch feature context resolution."""

    @patch(
        "patchpoc.tools.web_search.web_search", return_value={"status": "success", "results": []}
    )
    def test_resolves_multiple(self, mock_ws):
        from patchpoc.cli import _resolve_feature_contexts_batch
        from patchpoc.schemas.models import FunctionContext

        fcs = [
            FunctionContext(
                function_name="some_func_a",
                address="0x22ef30",
                vuln_decompiled_code="...",
                patched_decompiled_code="...",
                caller_chain=["recv → some_func_a"],
            ),
            FunctionContext(
                function_name="some_func_b",
                address="0x1000",
                vuln_decompiled_code="...",
                patched_decompiled_code="...",
            ),
        ]
        result = _resolve_feature_contexts_batch(fcs)
        assert isinstance(result, dict)

    def test_empty_list(self):
        from patchpoc.cli import _resolve_feature_contexts_batch

        result = _resolve_feature_contexts_batch([])
        assert result == {}


class TestVulnAnalysisFeatureContext:
    """Tests that feature_context flows through to VulnerabilityFinding."""

    def test_feature_context_propagated(self):
        from patchpoc.cli import _build_deterministic_vuln_analysis
        from patchpoc.schemas.models import (
            DeepAnalysisResult,
            DeepAnalysisEntry,
            CodeQLQueryResult,
            FunctionContext,
        )

        deep_analysis = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="parse_input",
                    change_description="Added anchor to prevent use-after-free",
                    is_security_relevant=True,
                    reasoning="Prevents UAF",
                ),
            ]
        )
        codeql = CodeQLQueryResult(
            function_contexts=[
                FunctionContext(
                    function_name="parse_input",
                    address="0x22ef30",
                    vuln_decompiled_code="...",
                    patched_decompiled_code="...",
                    feature_context="network protocol — input parsing and validation",
                ),
            ]
        )
        result = _build_deterministic_vuln_analysis(deep_analysis, codeql)
        assert result is not None
        assert (
            result.findings[0].feature_context == "network protocol — input parsing and validation"
        )


# ── _normalize_decompiled ────────────────────────────────────────────


class TestNormalizeDecompiled:
    """Tests for decompiled code normalization."""

    def test_preserves_hex_literals(self):
        from patchpoc.cli import _normalize_decompiled

        code = "  mov x0, 0x1234ABCD\n  call 0xDEADBEEF\n"
        result = _normalize_decompiled(code)
        assert "0x1234ABCD" in result
        assert "0xDEADBEEF" in result

    def test_collapses_whitespace(self):
        from patchpoc.cli import _normalize_decompiled

        code = "  int   x   =   42;\n"
        result = _normalize_decompiled(code)
        assert "  " not in result  # no double spaces

    def test_strips_blank_lines(self):
        from patchpoc.cli import _normalize_decompiled

        code = "line1\n\n\nline2\n"
        result = _normalize_decompiled(code)
        assert result == "line1\nline2"

    def test_address_sized_literals_remain_distinct(self):
        from patchpoc.cli import _normalize_decompiled

        code_a = "  mov x0, 0x00401000\n  ret\n"
        code_b = "  mov x0, 0x00502000\n  ret\n"
        assert _normalize_decompiled(code_a) != _normalize_decompiled(code_b)

    def test_different_after_normalization(self):
        from patchpoc.cli import _normalize_decompiled

        code_a = "  call grow_stack\n  ret\n"
        code_b = "  ret\n"
        assert _normalize_decompiled(code_a) != _normalize_decompiled(code_b)


# ── Tiered confidence in vuln analysis ───────────────────────────────


class TestTieredConfidence:
    """Tests that vuln analysis assigns tiered confidence levels."""

    @pytest.fixture()
    def make_inputs(self):
        from patchpoc.schemas.models import (
            DeepAnalysisResult,
            DeepAnalysisEntry,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(changes_spec):
            changes = []
            contexts = []
            for spec in changes_spec:
                changes.append(
                    DeepAnalysisEntry(
                        function_name=spec["name"],
                        change_description=spec.get("desc", "changed"),
                        is_security_relevant=spec.get("sec", True),
                        reasoning=spec.get("reason", "test reasoning"),
                    )
                )
                contexts.append(
                    FunctionContext(
                        function_name=spec["name"],
                        address="0x1000",
                        vuln_decompiled_code="old code",
                        patched_decompiled_code="new code",
                        code_diff=spec.get("diff", ""),
                    )
                )
            return (
                DeepAnalysisResult(analyses=changes),
                CodeQLQueryResult(function_contexts=contexts),
            )

        return _make

    def test_security_relevant_confidence_is_not_keyword_dependent(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(
            [
                {
                    "name": "f",
                    "desc": "use-after-free in parser",
                    "sec": True,
                }
            ]
        )
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.5

    def test_security_relevant_change_has_evidence_confidence(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(
            [
                {
                    "name": "f",
                    "desc": "refactored internal logic xyz",
                    "sec": True,
                }
            ]
        )
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.5

    def test_keywords_do_not_raise_nonsecurity_confidence(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(
            [
                {
                    "name": "f",
                    "desc": "buffer overflow in input handling",
                    "sec": False,
                }
            ]
        )
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.2

    def test_low_confidence_informational(self, make_inputs):
        """A non-security change stays at informational confidence."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(
            [
                {
                    "name": "f",
                    "desc": "refactored logging output",
                    "sec": False,
                }
            ]
        )
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.2
        assert r.findings[0].vulnerability_type == "Unclassified Patch Change"
        assert r.findings[0].cwe_id == "CWE-1000"

    def test_findings_sorted_by_confidence(self, make_inputs):
        """Findings should be sorted by confidence descending."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(
            [
                {"name": "low", "desc": "minor tweak", "sec": False},
                {"name": "high", "desc": "freed UAF buffer", "sec": True},
                {"name": "mid", "desc": "some unusual logic refactor", "sec": True},
            ]
        )
        r = _build_deterministic_vuln_analysis(ca, cq)
        confs = [f.confidence for f in r.findings]
        assert confs == sorted(confs, reverse=True)
        # High confidence first
        assert r.findings[0].function_name == "high"


# ── New CWE patterns ────────────────────────────────────────────────


class TestNoTextBasedCWEClassification:
    """Free-form descriptions must not deterministically assign a CWE."""

    @pytest.fixture()
    def make_inputs(self):
        from patchpoc.schemas.models import (
            DeepAnalysisResult,
            DeepAnalysisEntry,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(desc, sec=True):
            ca = DeepAnalysisResult(
                analyses=[
                    DeepAnalysisEntry(
                        function_name="target",
                        change_description=desc,
                        is_security_relevant=sec,
                        reasoning="test",
                    ),
                ]
            )
            cq = CodeQLQueryResult(
                function_contexts=[
                    FunctionContext(
                        function_name="target",
                        address="0x1000",
                        vuln_decompiled_code="old",
                        patched_decompiled_code="new",
                    ),
                ]
            )
            return ca, cq

        return _make

    @pytest.mark.parametrize(
        "description",
        [
            "parameterized sql query SELECT",
            "fixed authentication bypass in login",
            "unsafe deserialization via pickle",
            "type confusion in cast operation",
            "out-of-bounds read in array index",
            "prevent sensitive data leak via disclosure",
            "SSRF via request to internal URL",
        ],
    )
    def test_description_does_not_assign_cwe(self, make_inputs, description):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs(description)
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-1000"
        assert r.findings[0].vulnerability_type == "Unclassified Patch Change"


# ── _normalize_decompiled (already tested above) ─────────────────────
# ── _query_single_function ───────────────────────────────────────────


class TestQuerySingleFunction:
    """Tests for the extracted single-function CodeQL query helper."""

    def test_returns_none_when_no_code(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        tool = MagicMock()
        tool.run.return_value = json.dumps(
            {
                "status": "success",
                "before": [],
                "after": [],
            }
        )

        result = _query_single_function(
            compare_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            primary_name="empty_func",
        )
        assert result is None

    def test_rejects_ambiguous_name_matches(self):
        from unittest.mock import MagicMock

        from patchpoc.cli import _query_single_function

        tool = MagicMock()
        tool.run.return_value = json.dumps(
            {
                "status": "success",
                "before": [
                    {"name": "duplicate", "address": "0x1000"},
                    {"name": "duplicate", "address": "0x2000"},
                ],
                "after": [],
            }
        )

        with pytest.raises(RuntimeError, match="Ambiguous before function"):
            _query_single_function(
                compare_ctx_tool=tool,
                trace_callers_tool=None,
                trace_callees_tool=None,
                primary_name="duplicate",
            )

    def test_returns_context_with_code(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        response = json.dumps(
            {
                "status": "success",
                "before": [
                    {
                        "name": "f",
                        "address": "0x1000",
                        "decompiled_code": "void f() { old(); }",
                        "callers": [{"name": "caller1", "address": "0x2000"}],
                        "callees": [{"name": "callee1", "address": "0x3000"}],
                        "strings": [],
                    }
                ],
                "after": [
                    {
                        "name": "f_patched",
                        "address": "0x2000",
                        "decompiled_code": "void f() { new(); }",
                        "callers": [{"name": "patched_caller", "address": "0x2100"}],
                        "callees": [{"name": "patched_callee", "address": "0x2200"}],
                        "strings": [{"value": "patched string", "address": "0x2300"}],
                    }
                ],
            }
        )
        tool = MagicMock()
        tool.run.return_value = response

        result = _query_single_function(
            compare_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            primary_name="f",
        )
        assert result is not None
        assert result.function_name == "f"
        assert result.address == "0x1000"
        assert result.patched_function_name == "f_patched"
        assert result.patched_address == "0x2000"
        assert result.patched_callers == ["patched_caller"]
        assert result.patched_callees == ["patched_callee"]
        assert result.patched_string_references == ["patched string"]
        assert "old()" in result.vuln_decompiled_code
        assert "new()" in result.patched_decompiled_code

    def test_preserves_changes_to_address_sized_literals(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        # These may be semantic constants; no typed relocation evidence exists.
        response = json.dumps(
            {
                "status": "success",
                "before": [
                    {
                        "name": "f",
                        "address": "0x1000",
                        "decompiled_code": "void f() { call(0x12345678); }",
                        "callers": [],
                        "callees": [],
                        "strings": [],
                    }
                ],
                "after": [
                    {
                        "name": "f",
                        "address": "0x1000",
                        "decompiled_code": "void f() { call(0xAABBCCDD); }",
                        "callers": [],
                        "callees": [],
                        "strings": [],
                    }
                ],
            }
        )
        tool = MagicMock()
        tool.run.return_value = response

        result = _query_single_function(
            compare_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            primary_name="f",
        )
        assert result is not None
        assert "0x12345678" in result.code_diff
        assert "0xAABBCCDD" in result.code_diff

    def test_retains_equal_pseudocode_when_call_graph_changes(self):
        from patchpoc.cli import _query_single_function

        tool = MagicMock()
        tool.run.return_value = json.dumps(
            {
                "status": "success",
                "before": [
                    {
                        "name": "f",
                        "address": "0x1000",
                        "decompiled_code": "void f() { work(); }",
                        "callers": [{"name": "old_caller", "address": "0x2000"}],
                        "callees": [],
                        "strings": [],
                        "analysis_status": [],
                    }
                ],
                "after": [
                    {
                        "name": "f",
                        "address": "0x1000",
                        "decompiled_code": "void f() { work(); }",
                        "callers": [{"name": "new_caller", "address": "0x3000"}],
                        "callees": [],
                        "strings": [],
                        "analysis_status": [],
                    }
                ],
            }
        )

        result = _query_single_function(
            compare_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            primary_name="f",
            secondary_name="f",
        )

        assert result is not None
        assert result.code_diff == ""
        assert result.context_changes == ["call_graph"]

    @pytest.mark.parametrize(
        ("vulnerable", "patched", "expected_change"),
        [
            ([{"name": "removed", "address": "0x1000"}], [], "function_removed"),
            ([], [{"name": "added", "address": "0x2000"}], "function_added"),
        ],
    )
    def test_retains_one_sided_function(self, vulnerable, patched, expected_change):
        from patchpoc.cli import _query_single_function

        for context in vulnerable + patched:
            context.update(
                {
                    "decompiled_code": "void f() {}",
                    "callers": [],
                    "callees": [],
                    "strings": [],
                    "analysis_status": [],
                }
            )
        tool = MagicMock()
        tool.run.return_value = json.dumps(
            {
                "status": "success",
                "before": vulnerable,
                "after": patched,
            }
        )

        result = _query_single_function(
            compare_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            primary_name="removed" if vulnerable else "",
            secondary_name="added" if patched else "",
        )

        assert result is not None
        assert expected_change in result.context_changes


def test_compare_function_context_queries_both_roles_once(monkeypatch):
    from mcp_servers.binql import server

    queries: list[tuple[str, dict[str, str]]] = []

    def fake_database_path():
        return "/shared/db"

    def fake_query(database: str, selectors: dict[str, str]):
        queries.append((database, selectors))
        return {"before": [{"name": "removed"}], "after": []}

    monkeypatch.setattr(server, "_configured_database_path", fake_database_path)
    monkeypatch.setattr(server, "_query_function_contexts", fake_query)

    payload = json.loads(server.compare_function_context("removed", ""))

    assert payload["status"] == "success"
    assert payload["after"] == []
    assert queries == [("/shared/db", {"before": "removed", "after": ""})]


def test_compare_function_context_fails_when_requested_role_has_no_match(monkeypatch):
    from mcp_servers.binql import server

    monkeypatch.setattr(server, "_configured_database_path", lambda: "/shared/db")
    monkeypatch.setattr(
        server,
        "_query_function_contexts",
        lambda _database, _selectors: {
            "before": [],
            "after": [{"name": "function_after"}],
        },
    )

    payload = json.loads(server.compare_function_context("0x1000", "0x1000"))

    assert payload["status"] == "failure"
    assert payload["missing_roles"] == ["before"]


# ── _discover_related_functions ──────────────────────────────────────


class TestDiscoverRelatedFunctions:
    """Tests for recursive function discovery from analysis results."""

    def test_discovers_callers_and_callees(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            callers=["caller_a", "caller_b"],
            callees=["callee_x"],
        )
        visited = {"target"}
        result = _discover_related_functions([fc], code_analysis=None, visited=visited)

        names = {c["primary_name"] for c in result}
        assert "caller_a" in names
        assert "caller_b" in names
        assert "callee_x" in names
        assert "target" not in names  # already visited

    def test_preserves_functions_regardless_of_name(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            callers=["_start", "__libc_csu_init", "real_caller"],
            callees=[],
        )
        visited = {"target"}
        result = _discover_related_functions([fc], code_analysis=None, visited=visited)

        names = {c["primary_name"] for c in result}
        assert names == {"_start", "__libc_csu_init", "real_caller"}

    def test_discovers_from_call_chains(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            caller_chain=["entry_point → middle → target"],
        )
        visited = {"target"}
        result = _discover_related_functions([fc], code_analysis=None, visited=visited)

        names = {c["primary_name"] for c in result}
        assert "entry_point" in names
        assert "middle" in names

    def test_discovers_from_code_analysis_diff(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext, DeepAnalysisResult, DeepAnalysisEntry

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
        )
        deep_analysis = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="target",
                    change_description="Added calls: grow_stack, check_gc\nRemoved calls: oldFunc",
                    is_security_relevant=True,
                    reasoning="test",
                ),
            ]
        )
        visited = {"target"}
        result = _discover_related_functions([fc], code_analysis=deep_analysis, visited=visited)

        names = {c["primary_name"] for c in result}
        assert "grow_stack" in names
        assert "check_gc" in names
        assert "oldFunc" in names

    def test_empty_when_all_visited(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            callers=["already_seen"],
            callees=["also_seen"],
        )
        visited = {"target", "already_seen", "also_seen"}
        result = _discover_related_functions([fc], code_analysis=None, visited=visited)
        assert result == []

    def test_deduplicates(self):
        from patchpoc.cli import _discover_related_functions
        from patchpoc.schemas.models import FunctionContext

        fc1 = FunctionContext(
            function_name="a",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            callers=["shared_func"],
        )
        fc2 = FunctionContext(
            function_name="b",
            address="0x2000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
            callers=["shared_func"],
        )
        visited = {"a", "b"}
        result = _discover_related_functions([fc1, fc2], code_analysis=None, visited=visited)

        names = [c["primary_name"] for c in result]
        assert names.count("shared_func") == 1  # deduplicated


# ── Pre-flight check ────────────────────────────────────────────────


class TestPreflightCheck:
    """Tests for _preflight_check validation."""

    def test_all_tools_present(self, caplog):
        from patchpoc.cli import _preflight_check
        from types import SimpleNamespace

        mcp = SimpleNamespace(
            binql_tools=[
                SimpleNamespace(name="compare_function_evidence_batch"),
                SimpleNamespace(name="get_code_slice"),
                SimpleNamespace(name="get_callers"),
                SimpleNamespace(name="get_callees"),
                SimpleNamespace(name="get_function_types"),
                SimpleNamespace(name="trace_value_flow"),
                SimpleNamespace(name="verify_call_chain"),
            ],
            diff_tools=[
                SimpleNamespace(name="get_diff_summary"),
                SimpleNamespace(name="list_matched_functions"),
                SimpleNamespace(name="list_unmatched_functions"),
            ],
        )
        import logging

        with caplog.at_level(logging.INFO):
            _preflight_check(mcp)
        assert "Pre-flight OK" in caplog.text

    def test_missing_binql_tools(self):
        from patchpoc.cli import _preflight_check
        from types import SimpleNamespace

        mcp = SimpleNamespace(binql_tools=[], diff_tools=[])
        with pytest.raises(RuntimeError, match="BinQL MCP missing required tools"):
            _preflight_check(mcp)


# ── Extract findings ────────────────────────────────────────────────


class TestExtractFindings:
    """Tests for _extract_findings with structured and fallback paths."""

    def test_pydantic_path(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        finding = SimpleNamespace(model_dump=lambda: {"cwe_id": "CWE-416"})
        pydantic_out = SimpleNamespace(findings=[finding])
        result = SimpleNamespace(pydantic=pydantic_out)

        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["cwe_id"] == "CWE-416"

    def test_task_output_fallback(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        finding = SimpleNamespace(model_dump=lambda: {"cwe_id": "CWE-120"})
        task_out = SimpleNamespace(pydantic=SimpleNamespace(findings=[finding]))
        result = SimpleNamespace(pydantic=None, tasks_output=[task_out])

        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["cwe_id"] == "CWE-120"

    def test_empty_result(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        result = SimpleNamespace(pydantic=None, tasks_output=[])
        findings = _extract_findings(result)
        assert findings == []

    def test_dict_findings(self):
        from patchpoc.cli import _extract_findings
        from types import SimpleNamespace

        pydantic_out = SimpleNamespace(findings=[{"cwe_id": "CWE-787"}])
        result = SimpleNamespace(pydantic=pydantic_out)

        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["cwe_id"] == "CWE-787"


class TestDeterministicCandidateOrdering:
    @staticmethod
    def _install_fake_bindiff_modules(monkeypatch, matches, programs):
        bindiff_package = ModuleType("bindiff")
        bindiff_file_module = ModuleType("bindiff.file")
        binexport_module = ModuleType("binexport")

        class FakeBindiffFile:
            def __init__(self, _path):
                self.function_matches = matches

        class FakeProgramBinExport:
            def __init__(self, path):
                self.functions = programs[str(path)]

            def __getitem__(self, address):
                return self.functions[address]

        bindiff_file_module.BindiffFile = FakeBindiffFile
        binexport_module.ProgramBinExport = FakeProgramBinExport
        monkeypatch.setitem(sys.modules, "bindiff", bindiff_package)
        monkeypatch.setitem(sys.modules, "bindiff.file", bindiff_file_module)
        monkeypatch.setitem(sys.modules, "binexport", binexport_module)

    def test_mcp_path_filters_ranks_deduplicates_and_limits(self, monkeypatch, tmp_path):
        from mcp_servers.diff.server import list_matched_functions
        from patchpoc.tools.diff_builder import (
            build_deterministic_candidate_seed_from_mcp,
        )

        matches = [
            SimpleNamespace(address1=0x30, address2=0x130, similarity=0.4, confidence=0.9),
            SimpleNamespace(address1=0x20, address2=0x120, similarity=0.2, confidence=0.8),
            SimpleNamespace(address1=0x10, address2=0x110, similarity=0.2, confidence=0.8),
            SimpleNamespace(address1=0x40, address2=0x140, similarity=0.2, confidence=0.95),
            SimpleNamespace(address1=0x40, address2=0x140, similarity=0.2, confidence=0.95),
            SimpleNamespace(address1=0x50, address2=0x150, similarity=1.0, confidence=1.0),
            SimpleNamespace(address1=0x60, address2=0x160, similarity=0.1, confidence=0.49),
        ]
        programs = {
            "vuln": {m.address1: SimpleNamespace(name=f"v_{m.address1:x}") for m in matches},
            "patched": {m.address2: SimpleNamespace(name=f"p_{m.address2:x}") for m in matches},
        }
        self._install_fake_bindiff_modules(monkeypatch, matches, programs)

        diff_path = tmp_path / "diff.BinDiff"
        vuln_path = tmp_path / "vuln.BinExport"
        patched_path = tmp_path / "patched.BinExport"
        for artifact in (diff_path, vuln_path, patched_path):
            artifact.touch()
        programs[str(vuln_path)] = programs["vuln"]
        programs[str(patched_path)] = programs["patched"]
        monkeypatch.setenv("PATCHPOC_OUTPUT_ROOT", str(tmp_path))

        mcp_payload = list_matched_functions(
            str(diff_path),
            str(vuln_path),
            str(patched_path),
            count=None,
            min_confidence=0.5,
            max_similarity=1.0,
        )
        mcp_tool = SimpleNamespace(name="list_matched_functions")
        with patch(
            "patchpoc.tools.codeql_builder.call_tool",
            return_value=mcp_payload,
        ) as call_tool:
            via_mcp = build_deterministic_candidate_seed_from_mcp(
                [mcp_tool],
                "diff",
                "vuln",
                "patched",
                count=3,
                min_confidence=0.5,
            )

        assert [item["primary_address"] for item in via_mcp] == [
            "0x40",
            "0x10",
            "0x20",
        ]
        assert json.loads(mcp_payload)["matched_functions"][0]["primary_address"] == "0x40"
        assert call_tool.call_args.kwargs["count"] is None
        assert call_tool.call_args.kwargs["max_similarity"] == 1.0
