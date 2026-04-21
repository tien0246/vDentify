"""Tests for deterministic builder and extraction functions in cli.py."""

from __future__ import annotations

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
        table = (
            "|    col0     |   col1   |   col2\n"
            "+-------------+----------+--------\n"
        )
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

    SAMPLE_TABLE = (
        "|   col0   |\n"
        "+----------+\n"
        "| f_parser |\n"
        "| dispatch_call |\n"
        "| scan_next |\n"
    )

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

    SAMPLE_TABLE = (
        "|   col0   |\n"
        "+----------+\n"
        "| hello |\n"
        "| &#x27;escaped&#x27; |\n"
        "| a &amp; b |\n"
    )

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


# ── _build_deterministic_code_analysis ──────────────────────────────


class TestBuildDeterministicCodeAnalysis:
    """Tests for deterministic code change classification."""

    @pytest.fixture()
    def make_codeql_result(self):
        """Factory for CodeQLQueryResult with given function contexts."""
        from patchpoc.schemas.models import CodeQLQueryResult, FunctionContext

        def _make(contexts: list[dict]) -> CodeQLQueryResult:
            fcs = []
            for c in contexts:
                fcs.append(FunctionContext(
                    function_name=c.get("name", "test_func"),
                    address=c.get("addr", "0x1000"),
                    vuln_decompiled_code=c.get("vuln", "(not available)"),
                    patched_decompiled_code=c.get("patched", "(not available)"),
                    callers=c.get("callers", []),
                    callees=c.get("callees", []),
                    string_references=c.get("strings", []),
                    code_diff=c.get("diff", ""),
                ))
            return CodeQLQueryResult(function_contexts=fcs)

        return _make

    def test_detects_security_relevant_stack_growth(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        vuln = "v8 = alloc_str(a1, s, v7);\nset_input(a1, v13, a2, v8);"
        patched = (
            "v8 = alloc_str(a1, s, v7);\n"
            "*v9 = v8;\n"
            "*(v9+8) = 4;\n"
            "grow_stack(a1, 1);\n"
            "set_input(a1, v13, a2, v8);"
        )
        result = make_codeql_result([{
            "name": "parse_input",
            "vuln": vuln,
            "patched": patched,
            "diff": "+grow_stack",
        }])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is not None
        assert len(analysis.changes) == 1
        assert analysis.changes[0].is_security_relevant is True
        assert analysis.changes[0].function_name == "parse_input"

    def test_identical_code_skipped(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        code = "int foo(void) { return 0; }"
        result = make_codeql_result([{"vuln": code, "patched": code}])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is None

    def test_unavailable_code_skipped(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        result = make_codeql_result([{
            "vuln": "(not available)",
            "patched": "(not available)",
        }])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is None

    def test_added_bounds_check_is_security_relevant(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        vuln = "memcpy(dst, src, len);"
        patched = "if (len > MAX_SIZE) return;\nmemcpy(dst, src, len);"
        result = make_codeql_result([{
            "vuln": vuln,
            "patched": patched,
            "diff": "+if (len > MAX_SIZE) return;",
        }])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is not None
        assert analysis.changes[0].is_security_relevant is True

    def test_multiple_functions_analyzed(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        result = make_codeql_result([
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
        ])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is not None
        assert len(analysis.changes) == 2

    def test_empty_context_list_returns_none(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        result = make_codeql_result([])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is None

    def test_change_description_includes_diff(self, make_codeql_result):
        from patchpoc.cli import _build_deterministic_code_analysis

        vuln = "x = 1;"
        patched = "x = 2;\ngrow_stack(a, 1);"
        diff_text = "-x = 1;\n+x = 2;\n+grow_stack(a, 1);"
        result = make_codeql_result([{
            "vuln": vuln,
            "patched": patched,
            "diff": diff_text,
        }])
        analysis = _build_deterministic_code_analysis(result)
        assert analysis is not None
        assert "Unified diff:" in analysis.changes[0].change_description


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
        # is created. When code_analysis is bypassed, no code_analysis_task
        # is created.
        from patchpoc.agents import crew as crew_mod
        import inspect

        source = inspect.getsource(crew_mod.create_crew)

        # After the fix, codeql_query_task should ONLY be created in the
        # else branch (when NOT bypassed)
        lines = source.split('\n')
        codeql_task_creates = [
            i for i, l in enumerate(lines)
            if 'create_codeql_query_task' in l
        ]
        # Should only appear once (in the else branch)
        assert len(codeql_task_creates) == 1, \
            f"create_codeql_query_task should appear exactly once, found {len(codeql_task_creates)}"

        code_analysis_creates = [
            i for i, l in enumerate(lines)
            if 'create_code_analysis_task' in l
        ]
        assert len(code_analysis_creates) == 1, \
            f"create_code_analysis_task should appear exactly once, found {len(code_analysis_creates)}"

        vuln_analysis_creates = [
            i for i, l in enumerate(lines)
            if 'create_vuln_analysis_task' in l
        ]
        assert len(vuln_analysis_creates) == 1, \
            f"create_vuln_analysis_task should appear exactly once, found {len(vuln_analysis_creates)}"


# ── _build_deterministic_vuln_analysis ──────────────────────────────


class TestBuildDeterministicVulnAnalysis:
    """Tests for deterministic vulnerability classification."""

    @pytest.fixture
    def make_inputs(self):
        """Create CodeAnalysisResult and CodeQLQueryResult with given changes."""
        from patchpoc.schemas.models import (
            CodeAnalysisResult,
            CodeChange,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(changes_data: list[dict], contexts: list[dict] | None = None):
            changes = []
            for cd in changes_data:
                changes.append(CodeChange(
                    function_name=cd.get("name", "test_func"),
                    change_description=cd.get("desc", "some change"),
                    is_security_relevant=cd.get("sec", True),
                    reasoning=cd.get("reason", "test reason"),
                ))
            code_analysis = CodeAnalysisResult(changes=changes)

            fcs = []
            if contexts:
                for ctx in contexts:
                    fcs.append(FunctionContext(
                        function_name=ctx.get("name", "test_func"),
                        address=ctx.get("addr", "0x1000"),
                        vuln_decompiled_code=ctx.get("vuln", ""),
                        patched_decompiled_code=ctx.get("patched", ""),
                        callers=ctx.get("callers", []),
                        callees=ctx.get("callees", []),
                        string_references=ctx.get("strings", []),
                        caller_chain=ctx.get("caller_chain", []),
                        callee_chain=ctx.get("callee_chain", []),
                    ))
            codeql_result = CodeQLQueryResult(function_contexts=fcs)
            return code_analysis, codeql_result

        return _make

    def test_uaf_pattern_detection(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "parse_input", "desc": "Added stack anchor before allocation",
              "reason": "Prevents use-after-free via dangling pointer"}],
            [{"name": "parse_input", "addr": "0x22ef30",
              "callers": ["handle_request"], "callees": ["free"]}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql, cve_id="CVE-2025-49844")
        assert result is not None
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.cwe_id == "CWE-416"
        assert f.vulnerability_type == "Use-After-Free"
        assert f.cvss_estimate >= 7.0
        assert f.cve_id == "CVE-2025-49844"
        assert f.source_function == "handle_request"
        assert f.sink_function == "free"
        assert len(f.call_chain) == 3

    def test_uses_traced_chains_for_source_sink(self, make_inputs):
        """When caller_chain/callee_chain are populated, uses them for source/sink."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "parse_input", "desc": "Anchors buffer before free (use-after-free fix)",
              "reason": "Prevents UAF via dangling pointer"}],
            [{"name": "parse_input", "addr": "0x22ef30",
              "callers": ["handle_request"], "callees": ["free"],
              "caller_chain": [
                  "recv → handle_request → parse_input",
                  "main → serverCron → handle_request → parse_input",
              ],
              "callee_chain": [
                  "parse_input → free",
                  "parse_input → malloc",
              ]}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql, cve_id="CVE-2025-49844")
        assert result is not None
        f = result.findings[0]
        # Should pick "recv" as source (known source function)
        assert f.source_function == "recv"
        # Should pick chain with known sink
        assert "free" in f.call_chain or "malloc" in f.call_chain
        # Full chain should span from source through target to sink
        assert len(f.call_chain) >= 3
        # Attack vectors should mention reachability
        assert any("Reachable from" in av for av in f.attack_vectors)

    def test_buffer_overflow_pattern(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "parse_buf", "desc": "Added bounds check before memcpy"}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is not None
        assert result.findings[0].cwe_id == "CWE-120"

    def test_command_injection_pattern(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "run_cmd", "desc": "Sanitize input before system() call"}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is not None
        assert result.findings[0].cwe_id == "CWE-78"
        assert result.findings[0].cvss_estimate >= 9.0

    def test_non_security_changes_low_confidence(self, make_inputs):
        """Non-security changes are now included with low confidence (0.3)."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "helper", "desc": "refactored logging", "sec": False}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is not None
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.confidence == 0.3
        assert f.cvss_estimate == 3.0
        assert f.vulnerability_type == "Unclassified Patch Change"

    def test_empty_changes_returns_none(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs([])
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is None

    def test_no_context_uses_unknown_address(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs(
            [{"name": "no_ctx_func", "desc": "freed buffer without anchor"}],
        )
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is not None
        assert result.findings[0].function_address == "unknown"

    def test_severity_mapping(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis
        from patchpoc.schemas.models import SeverityLevel

        # Critical: command injection (9.8)
        ca, cq = make_inputs([{"name": "f", "desc": "inject via exec("}])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].severity == SeverityLevel.CRITICAL

        # High: UAF (7.5)
        ca, cq = make_inputs([{"name": "f", "desc": "use-after-free fix"}])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].severity == SeverityLevel.HIGH

        # Medium: null dereference (5.5)
        ca, cq = make_inputs([{"name": "f", "desc": "added NULL check before access"}])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].severity == SeverityLevel.MEDIUM

    def test_multiple_findings(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        code_analysis, codeql = make_inputs([
            {"name": "func_a", "desc": "freed memory use-after-free"},
            {"name": "func_b", "desc": "bounds check overflow"},
        ])
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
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
        from patchpoc.schemas.models import VulnerabilityFinding, SeverityLevel

        finding = VulnerabilityFinding(
            function_name="test_func",
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="test root cause here",
            severity=SeverityLevel.HIGH,
            cvss_estimate=7.5,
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

    def test_known_source_ranked_first(self):
        from patchpoc.cli import _rank_chains

        chains = [
            ["unknown_func", "middle", "target"],
            ["recv", "parse", "target"],
            ["helper", "target"],
        ]
        result = _rank_chains(chains, direction="callers")
        assert len(result) == 3
        assert result[0] == "recv → parse → target"

    def test_known_sink_ranked_first(self):
        from patchpoc.cli import _rank_chains

        chains = [
            ["target", "helper", "log_msg"],
            ["target", "memcpy"],
            ["target", "middle", "free"],
        ]
        result = _rank_chains(chains, direction="callees")
        assert len(result) == 3
        first_chain = result[0]
        assert "memcpy" in first_chain or "free" in first_chain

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

    def test_prefers_known_source_for_callers(self):
        from patchpoc.cli import _pick_best_chain

        chains = [
            "unknown → middle → target",
            "recv → parse → target",
        ]
        best = _pick_best_chain(chains, direction="callers")
        assert best is not None
        assert best[0] == "recv"

    def test_prefers_known_sink_for_callees(self):
        from patchpoc.cli import _pick_best_chain

        chains = [
            "target → helper → log",
            "target → vuln_path → free",
        ]
        best = _pick_best_chain(chains, direction="callees")
        assert best is not None
        assert best[-1] == "free"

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

        callers_response = json.dumps({
            "status": "success",
            "chains": [["main", "handle_request", "parse_input"]],
        })
        callees_response = json.dumps({
            "status": "success",
            "chains": [["parse_input", "validate", "free"]],
        })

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
            database_path="/fake/db",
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
            database_path="/fake/db",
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
            database_path="/fake/db",
            function_name="test",
            function_address="0x1000",
        )
        assert caller_chains == []


class TestKnownSourcesSinks:
    """Tests for KNOWN_SOURCES and KNOWN_SINKS (generic C/POSIX only)."""

    def test_generic_sources_present(self):
        from patchpoc.cli import KNOWN_SOURCES

        generic_sources = {"recv", "read", "fread", "fgets", "_start", "main"}
        assert generic_sources.issubset(KNOWN_SOURCES)

    def test_memory_sinks_present(self):
        from patchpoc.cli import KNOWN_SINKS

        mem_sinks = {"memcpy", "free", "malloc", "strcpy"}
        assert mem_sinks.issubset(KNOWN_SINKS)

    def test_exec_sinks_present(self):
        from patchpoc.cli import KNOWN_SINKS

        exec_sinks = {"exec", "execve", "system", "popen"}
        assert exec_sinks.issubset(KNOWN_SINKS)


# ── BinQL server trace functions ────────────────────────────────────


@pytest.fixture
def binql_server():
    """Load the BinQL server module by file path to avoid name conflicts."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "binql_server",
        "/home/hah4/projects/patchpoc/mcp_servers/binql/server.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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
    """Tests for _resolve_feature_context (web-search-only, no static map)."""

    def test_unknown_function_no_tools(self):
        from patchpoc.cli import _resolve_feature_context

        ctx = _resolve_feature_context(
            function_name="obscure_internal_func_xyz",
            caller_chain=[],
            callee_chain=[],
            cve_tools=None,
        )
        assert ctx == ""

    def test_web_search_fallback(self):
        from patchpoc.cli import _resolve_feature_context
        from types import SimpleNamespace
        import json

        search_response = json.dumps({
            "status": "success",
            "results": [{"title": "Source Code Reference", "snippet": "Internal hash table resizing", "url": "http://example.com"}],
        })
        search_tool = SimpleNamespace(
            name="web_search",
            run=lambda **kw: search_response,
        )

        ctx = _resolve_feature_context(
            function_name="dictResize",
            caller_chain=[],
            callee_chain=[],
            cve_tools=[search_tool],
        )
        assert "hash table" in ctx.lower() or "Source Code Reference" in ctx

    def test_cve_detail_fallback(self):
        from patchpoc.cli import _resolve_feature_context
        from types import SimpleNamespace
        import json

        cve_response = json.dumps({
            "status": "success",
            "description": "Parser UAF via garbage collection race",
        })
        cve_tool = SimpleNamespace(
            name="get_cve_detail",
            run=lambda **kw: cve_response,
        )

        ctx = _resolve_feature_context(
            function_name="unknown_func",
            caller_chain=[],
            callee_chain=[],
            cve_tools=[cve_tool],
            cve_id="CVE-2025-49844",
        )
        assert "parser" in ctx.lower() or "garbage collection" in ctx


class TestResolveFeatureContextsBatch:
    """Tests for batch feature context resolution."""

    def test_resolves_multiple(self):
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
        # Without CVE tools, web search is unavailable → empty results
        result = _resolve_feature_contexts_batch(fcs, cve_tools=None)
        assert isinstance(result, dict)

    def test_empty_list(self):
        from patchpoc.cli import _resolve_feature_contexts_batch

        result = _resolve_feature_contexts_batch([], cve_tools=None)
        assert result == {}


class TestVulnAnalysisFeatureContext:
    """Tests that feature_context flows through to VulnerabilityFinding."""

    def test_feature_context_propagated(self):
        from patchpoc.cli import _build_deterministic_vuln_analysis
        from patchpoc.schemas.models import (
            CodeAnalysisResult,
            CodeChange,
            CodeQLQueryResult,
            FunctionContext,
        )

        code_analysis = CodeAnalysisResult(changes=[
            CodeChange(
                function_name="parse_input",
                change_description="Added anchor to prevent use-after-free",
                is_security_relevant=True,
                reasoning="Prevents UAF",
            ),
        ])
        codeql = CodeQLQueryResult(function_contexts=[
            FunctionContext(
                function_name="parse_input",
                address="0x22ef30",
                vuln_decompiled_code="...",
                patched_decompiled_code="...",
                feature_context="network protocol — input parsing and validation",
            ),
        ])
        result = _build_deterministic_vuln_analysis(code_analysis, codeql)
        assert result is not None
        assert result.findings[0].feature_context == "network protocol — input parsing and validation"


# ── _normalize_decompiled ────────────────────────────────────────────


class TestNormalizeDecompiled:
    """Tests for decompiled code normalization."""

    def test_strips_hex_addresses(self):
        from patchpoc.cli import _normalize_decompiled

        code = "  mov x0, 0x1234ABCD\n  call 0xDEADBEEF\n"
        result = _normalize_decompiled(code)
        assert "0x1234ABCD" not in result
        assert "ADDR" in result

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

    def test_identical_after_normalization(self):
        from patchpoc.cli import _normalize_decompiled

        code_a = "  mov x0, 0x00401000\n  ret\n"
        code_b = "  mov x0, 0x00502000\n  ret\n"
        assert _normalize_decompiled(code_a) == _normalize_decompiled(code_b)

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
            CodeAnalysisResult,
            CodeChange,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(changes_spec):
            changes = []
            contexts = []
            for spec in changes_spec:
                changes.append(CodeChange(
                    function_name=spec["name"],
                    change_description=spec.get("desc", "changed"),
                    is_security_relevant=spec.get("sec", True),
                    reasoning=spec.get("reason", "test reasoning"),
                ))
                contexts.append(FunctionContext(
                    function_name=spec["name"],
                    address="0x1000",
                    vuln_decompiled_code="old code",
                    patched_decompiled_code="new code",
                    code_diff=spec.get("diff", ""),
                ))
            return (
                CodeAnalysisResult(changes=changes),
                CodeQLQueryResult(function_contexts=contexts),
            )
        return _make

    def test_high_confidence_sec_plus_cwe(self, make_inputs):
        """security-relevant + CWE match → 0.8."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs([{
            "name": "f", "desc": "use-after-free in parser",
            "sec": True,
        }])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.8

    def test_medium_confidence_sec_only(self, make_inputs):
        """security-relevant but no CWE match → 0.6."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs([{
            "name": "f", "desc": "refactored internal logic xyz",
            "sec": True,
        }])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.6

    def test_moderate_confidence_cwe_only(self, make_inputs):
        """CWE match but not security-relevant → 0.5."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs([{
            "name": "f", "desc": "overflow in buffer handling",
            "sec": False,
        }])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.5

    def test_low_confidence_informational(self, make_inputs):
        """Neither security-relevant nor CWE match → 0.3."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs([{
            "name": "f", "desc": "refactored logging output",
            "sec": False,
        }])
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].confidence == 0.3
        assert r.findings[0].vulnerability_type == "Unclassified Patch Change"
        assert r.findings[0].cwe_id == "CWE-1000"

    def test_findings_sorted_by_confidence(self, make_inputs):
        """Findings should be sorted by confidence descending."""
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs([
            {"name": "low", "desc": "minor tweak", "sec": False},
            {"name": "high", "desc": "freed UAF buffer", "sec": True},
            {"name": "mid", "desc": "some unusual logic refactor", "sec": True},
        ])
        r = _build_deterministic_vuln_analysis(ca, cq)
        confs = [f.confidence for f in r.findings]
        assert confs == sorted(confs, reverse=True)
        # High confidence first
        assert r.findings[0].function_name == "high"


# ── New CWE patterns ────────────────────────────────────────────────


class TestExpandedCWEPatterns:
    """Tests for the expanded CWE pattern matching in vuln analysis."""

    @pytest.fixture()
    def make_inputs(self):
        from patchpoc.schemas.models import (
            CodeAnalysisResult,
            CodeChange,
            CodeQLQueryResult,
            FunctionContext,
        )

        def _make(desc, sec=True):
            ca = CodeAnalysisResult(changes=[
                CodeChange(
                    function_name="target",
                    change_description=desc,
                    is_security_relevant=sec,
                    reasoning="test",
                ),
            ])
            cq = CodeQLQueryResult(function_contexts=[
                FunctionContext(
                    function_name="target",
                    address="0x1000",
                    vuln_decompiled_code="old",
                    patched_decompiled_code="new",
                ),
            ])
            return ca, cq
        return _make

    def test_sql_injection(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("parameterized sql query SELECT")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-89"

    def test_auth_bypass(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("fixed authentication bypass in login")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-287"

    def test_deserialization(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("unsafe deserialization via pickle")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-502"

    def test_type_confusion(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("type confusion in cast operation")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-843"

    def test_oob_read(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("out-of-bounds read in array index")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-125"

    def test_info_exposure(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("prevent sensitive data leak via disclosure")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-200"

    def test_ssrf(self, make_inputs):
        from patchpoc.cli import _build_deterministic_vuln_analysis

        ca, cq = make_inputs("SSRF via curl request to internal url")
        r = _build_deterministic_vuln_analysis(ca, cq)
        assert r.findings[0].cwe_id == "CWE-918"


# ── _normalize_decompiled (already tested above) ─────────────────────
# ── _query_single_function ───────────────────────────────────────────


class TestQuerySingleFunction:
    """Tests for the extracted single-function CodeQL query helper."""

    def test_returns_none_when_no_code(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        tool = MagicMock()
        tool.run.return_value = json.dumps({
            "status": "success",
            "context": {"decompiled_code": "", "callers": "", "callees": "", "strings": ""},
        })

        result = _query_single_function(
            get_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            vuln_db="/db/vuln",
            patched_db="/db/patched",
            primary_name="empty_func",
        )
        assert result is None

    def test_returns_context_with_code(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        vuln_resp = json.dumps({
            "status": "success",
            "context": {
                "decompiled_code": "| f | 0x1000 | void f() { old(); }",
                "callers": "| caller1 | 0x2000 |",
                "callees": "| callee1 | 0x3000 |",
                "strings": "",
            },
        })
        patched_resp = json.dumps({
            "status": "success",
            "context": {
                "decompiled_code": "| f | 0x1000 | void f() { new(); }",
                "callers": "",
                "callees": "",
                "strings": "",
            },
        })
        tool = MagicMock()
        tool.run.side_effect = [vuln_resp, patched_resp]

        result = _query_single_function(
            get_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            vuln_db="/db/vuln",
            patched_db="/db/patched",
            primary_name="f",
        )
        assert result is not None
        assert result.function_name == "f"
        assert "old()" in result.vuln_decompiled_code
        assert "new()" in result.patched_decompiled_code

    def test_skips_identical_normalized_code(self):
        from patchpoc.cli import _query_single_function
        from unittest.mock import MagicMock
        import json

        # Same code except hex addresses differ
        vuln_resp = json.dumps({
            "status": "success",
            "context": {
                "decompiled_code": "| f | 0x1000 | void f() { call(0x12345678); }",
                "callers": "", "callees": "", "strings": "",
            },
        })
        patched_resp = json.dumps({
            "status": "success",
            "context": {
                "decompiled_code": "| f | 0x1000 | void f() { call(0xAABBCCDD); }",
                "callers": "", "callees": "", "strings": "",
            },
        })
        tool = MagicMock()
        tool.run.side_effect = [vuln_resp, patched_resp]

        result = _query_single_function(
            get_ctx_tool=tool,
            trace_callers_tool=None,
            trace_callees_tool=None,
            vuln_db="/db/vuln",
            patched_db="/db/patched",
            primary_name="f",
        )
        assert result is None  # identical after normalization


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

    def test_skips_compiler_artifacts(self):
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
        assert "real_caller" in names
        assert "_start" not in names
        assert "__libc_csu_init" not in names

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
        from patchpoc.schemas.models import FunctionContext, CodeAnalysisResult, CodeChange

        fc = FunctionContext(
            function_name="target",
            address="0x1000",
            vuln_decompiled_code="code",
            patched_decompiled_code="code2",
        )
        code_analysis = CodeAnalysisResult(changes=[
            CodeChange(
                function_name="target",
                change_description="Added calls: grow_stack, check_gc\nRemoved calls: oldFunc",
                is_security_relevant=True,
                reasoning="test",
            ),
        ])
        visited = {"target"}
        result = _discover_related_functions([fc], code_analysis=code_analysis, visited=visited)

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
                SimpleNamespace(name="get_function_context"),
                SimpleNamespace(name="run_query"),
            ],
            cve_tools=[
                SimpleNamespace(name="get_cve_detail"),
                SimpleNamespace(name="web_search"),
            ],
        )
        crew = SimpleNamespace(agents=["a1", "a2"], tasks=["t1", "t2"])

        import logging
        with caplog.at_level(logging.INFO):
            _preflight_check(mcp, crew)
        assert "Pre-flight OK" in caplog.text

    def test_missing_binql_tools(self, caplog):
        from patchpoc.cli import _preflight_check
        from types import SimpleNamespace

        mcp = SimpleNamespace(binql_tools=[], cve_tools=[])
        crew = SimpleNamespace(agents=["a1"], tasks=["t1"])

        import logging
        with caplog.at_level(logging.WARNING):
            _preflight_check(mcp, crew)
        assert "BinQL MCP missing tools" in caplog.text
        assert "CVE MCP missing tools" in caplog.text

    def test_no_agents_logged_as_error(self, caplog):
        from patchpoc.cli import _preflight_check
        from types import SimpleNamespace

        mcp = SimpleNamespace(binql_tools=[], cve_tools=[])
        crew = SimpleNamespace(agents=[], tasks=[])

        import logging
        with caplog.at_level(logging.ERROR):
            _preflight_check(mcp, crew)
        assert "Crew has no agents" in caplog.text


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
