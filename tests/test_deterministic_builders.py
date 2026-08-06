"""Tests for deterministic evidence/JSON helpers and BinQL server tools."""

from __future__ import annotations

import asyncio
import inspect
import json
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest

from vdentify.tools.codeql_builder import parse_json_payload as _parse_json_payload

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


# ── BinQL server trace functions ────────────────────────────────────


@pytest.fixture
def binql_server():
    """Load the BinQL server module through its package."""
    from mcp_servers.binql import server

    return server


def test_agent_tool_schemas_require_concrete_arguments(binql_server):
    """Bounded-range arguments that shape the answer stay required and non-nullable.

    These bound how much of a diff is returned, so a caller must state them. The
    per-function paging arguments are handled separately — see
    ``test_paginated_tools_resolve_omitted_and_null_pages``.
    """
    from crewai_tools.adapters.mcp_adapter import CrewAIToolAdapter
    from mcp.types import Tool

    expected_types = {
        "compare_function_evidence_batch": {
            "hunk_offset": "integer",
            "hunk_limit": "integer",
            "context_lines": "integer",
            "hunk_line_limit": "integer",
        },
        "get_assembly_diff": {
            "context_lines": "integer",
            "hunk_limit": "integer",
            "hunk_offset": "integer",
        },
    }

    async def load_schemas():
        return {name: (await binql_server.mcp.get_tool(name)).parameters for name in expected_types}

    schemas = asyncio.run(load_schemas())
    for tool_name, parameter_types in expected_types.items():
        schema = schemas[tool_name]
        properties = schemas[tool_name]["properties"]
        for parameter, parameter_type in parameter_types.items():
            assert properties[parameter] == {"type": parameter_type}
            assert parameter in schema["required"]

        adapted = CrewAIToolAdapter().adapt(
            lambda arguments: SimpleNamespace(content=[]),
            Tool(name=tool_name, inputSchema=schema),
        )
        adapted_schema = adapted.args_schema.model_json_schema()
        for parameter, parameter_type in parameter_types.items():
            assert adapted_schema["properties"][parameter]["type"] == parameter_type
            assert parameter in adapted_schema["required"]


_PAGINATED_TOOLS = {
    "get_address_references": "address",
    "get_microcode_slice": "function_name_or_address",
    "get_function_types": "function_name_or_address",
    "list_local_def_use_edges": "function_name_or_address",
}


def test_paginated_tools_resolve_omitted_and_null_pages(binql_server):
    """Leaving paging out must reach the query, however the caller expresses it.

    Paging is a transport detail. Making ``offset``/``limit`` required turned an
    omission into an argument error, so the fix is to default them — but a plain
    default is not enough: CrewAI's MCP adapter rewrites every optional parameter
    as ``Optional[int] = None`` and forwards an explicit ``offset=None``. A
    non-nullable parameter with a default would then fail schema validation before
    the tool body ran, which is why these accept null and resolve it.

    Reaching the query is the assertion. It fails here on the absent CodeQL
    database, which proves argument validation was passed rather than short-circuited.
    """

    async def run(tool_name: str, arguments: dict) -> str:
        tool = await binql_server.mcp.get_tool(tool_name)
        result = await tool.run(arguments)
        return result.content[0].text if result.content else ""

    for tool_name, selector in _PAGINATED_TOOLS.items():
        base = {"role": "before", selector: "0x1000"}
        for label, arguments in (
            ("omitted", base),
            ("explicit null", {**base, "offset": None, "limit": None}),
            ("explicit values", {**base, "offset": 0, "limit": 50}),
        ):
            payload = json.loads(asyncio.run(run(tool_name, arguments)))
            assert payload["error"] != "invalid pagination", (
                f"{tool_name} rejected a valid page request ({label})"
            )

    # A null bounded-range argument on the same tool resolves to "no filter".
    payload = json.loads(
        asyncio.run(
            run(
                "get_microcode_slice",
                {
                    "role": "before",
                    "function_name_or_address": "0x1000",
                    "start_address": None,
                },
            )
        )
    )
    assert payload["error"] != "invalid pagination"


def test_paginated_tools_clamp_oversized_pages(binql_server):
    """A model-selected page size cannot turn a bounded read into a tool error."""

    async def run(tool_name: str, arguments: dict) -> str:
        tool = await binql_server.mcp.get_tool(tool_name)
        result = await tool.run(arguments)
        return result.content[0].text if result.content else ""

    for tool_name, selector in _PAGINATED_TOOLS.items():
        base = {"role": "before", selector: "0x1000"}
        for offset, limit in ((-1, 10), (0, 0)):
            payload = json.loads(
                asyncio.run(run(tool_name, {**base, "offset": offset, "limit": limit}))
            )
            assert payload == {"status": "failure", "error": "invalid pagination"}, (
                f"{tool_name} accepted offset={offset} limit={limit}"
            )

        payload = json.loads(
            asyncio.run(
                run(
                    tool_name,
                    {
                        **base,
                        "offset": 0,
                        "limit": binql_server.MAX_PAGE_SIZE + 1,
                    },
                )
            )
        )
        assert payload["error"] != "invalid pagination"


def test_resolve_pagination_defaults_to_a_full_page(binql_server):
    resolve = binql_server._resolve_pagination

    assert resolve(None, None) == (
        binql_server.DEFAULT_PAGE_OFFSET,
        binql_server.DEFAULT_PAGE_SIZE,
    )
    assert resolve(10, None) == (10, binql_server.DEFAULT_PAGE_SIZE)
    assert resolve(None, 25) == (binql_server.DEFAULT_PAGE_OFFSET, 25)
    assert resolve(5, 25) == (5, 25)
    assert resolve(-1, 25) is None
    assert resolve(0, 0) is None
    assert resolve(0, binql_server.MAX_PAGE_SIZE + 1) == (
        0,
        binql_server.MAX_PAGE_SIZE,
    )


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
    @pytest.fixture(autouse=True)
    def _stub_structured_operations(self, binql_server, monkeypatch):
        original = binql_server._query_structured_operations
        monkeypatch.setattr(
            binql_server,
            "_query_structured_operations",
            lambda selectors: {},
        )
        return original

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
                hunk_offset=0,
                hunk_limit=20,
                context_lines=3,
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
                ],
                hunk_offset=0,
                hunk_limit=20,
                context_lines=3,
                hunk_line_limit=120,
            )
        )

        assert result["candidates"][0]["changed_evidence"] == ["assembly"]

    def test_returns_ctree_root_operation_diff(self, binql_server, monkeypatch):
        contexts = {
            "before": [self._context("parse", "0x1000", "v1 = read(buf);")],
            "after": [self._context("parse", "0x1100", "if (size) v1 = read(buf);")],
        }
        monkeypatch.setattr(binql_server, "_configured_database_path", lambda: "/data/db")
        monkeypatch.setattr(
            binql_server,
            "_query_function_context_batch",
            lambda database_path, selectors: contexts,
        )
        monkeypatch.setattr(binql_server, "_query_instruction_fingerprints", lambda selectors: {})
        monkeypatch.setattr(
            binql_server,
            "_query_structured_operations",
            lambda selectors: {
                ("before", "parse", "0x1000"): [
                    {
                        "instruction_index": "0",
                        "instruction_address": "0x1010",
                        "instruction_op": "expr",
                        "expression_index": "1",
                        "expression_address": "0x1010",
                        "expression_op": "assign",
                        "text": "v1 = read(buf)",
                        "canonical": (
                            '{"children":[{"role":"target","value":{"local":"0","op":"VAR"}},'
                            '{"role":"value","value":{"children":[{"role":"callee",'
                            '"value":{"object":"read","op":"OBJ"}},{"role":"argument",'
                            '"value":{"local":"1","op":"VAR"}}],"op":"CALL"}}],"op":"ASG"}'
                        ),
                    }
                ],
                ("after", "parse", "0x1100"): [
                    {
                        "instruction_index": "0",
                        "instruction_address": "0x1110",
                        "instruction_op": "if",
                        "expression_index": "1",
                        "expression_address": "0x1110",
                        "expression_op": "ne",
                        "text": "size != 0",
                        "canonical": (
                            '{"children":[{"role":"left","value":{"local":"0","op":"VAR"}},'
                            '{"role":"right","value":{"number":"0:0","op":"NUM"}}],"op":"NE"}'
                        ),
                    },
                    {
                        "instruction_index": "2",
                        "instruction_address": "0x1120",
                        "instruction_op": "expr",
                        "expression_index": "3",
                        "expression_address": "0x1120",
                        "expression_op": "assign",
                        "text": "v1 = read(buf)",
                        "canonical": (
                            '{"children":[{"role":"target","value":{"local":"0","op":"VAR"}},'
                            '{"role":"value","value":{"children":[{"role":"callee",'
                            '"value":{"object":"read","op":"OBJ"}},{"role":"argument",'
                            '"value":{"local":"1","op":"VAR"}}],"op":"CALL"}}],"op":"ASG"}'
                        ),
                    },
                ],
            },
        )

        result = json.loads(
            binql_server.compare_function_evidence_batch(
                [{
                    "candidate_id": "structural",
                    "before_function": "0x1000",
                    "after_function": "0x1100",
                }],
                hunk_offset=0,
                hunk_limit=20,
                context_lines=0,
                hunk_line_limit=120,
            )
        )

        candidate = result["candidates"][0]
        assert candidate["has_more_structured_diff_hunks"] is False
        assert candidate["structured_diff_hunks"][0]["lines"] == [
            "after: @0x1110 [if/ne] size != 0",
        ]

    def test_structured_operations_use_ctree_metadata_not_rendered_text(
        self, binql_server, monkeypatch, _stub_structured_operations
    ):
        results = iter(
            [
                [
                    [
                        "before",
                        "parse",
                        "0x1000",
                        3,
                        "0x1010",
                        "EXPR",
                        10,
                        "0x1010",
                        "ASG",
                        "result = parse(4)",
                    ]
                ],
                [
                    ["before", "parse", "0x1000", 10, 3, 0, "expression", "ASG", "", "", ""],
                    ["before", "parse", "0x1000", 11, 10, 0, "target", "VAR", "0", "", ""],
                    ["before", "parse", "0x1000", 12, 10, 1, "value", "CALL", "", "", ""],
                    ["before", "parse", "0x1000", 13, 12, 0, "callee", "OBJ", "", "object", "parse"],
                    ["before", "parse", "0x1000", 14, 12, 1, "argument", "NUM", "", "number", "4:4"],
                ],
            ]
        )
        queries: list[str] = []

        def run_query(query: str):
            queries.append(query)
            return next(results)

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        operations = _stub_structured_operations({"before": ["parse"], "after": []})

        operation = operations[("before", "parse", "0x1000")][0]
        assert json.loads(operation["canonical"]) == {
            "op": "ASG",
            "children": [
                {"role": "target", "value": {"op": "VAR", "local": "0"}},
                {
                    "role": "value",
                    "value": {
                        "op": "CALL",
                        "children": [
                            {
                                "role": "callee",
                                "value": {"op": "OBJ", "object": "parse"},
                            },
                            {
                                "role": "argument",
                                "value": {"op": "NUM", "number": "4:4"},
                            },
                        ],
                    },
                },
            ],
        }
        assert "root.getText()" in queries[0]
        assert "expression.getText()" not in queries[1]
        assert "getParent+()" not in queries[0]
        assert "getVariable().getIndex()" in queries[1]

    def test_missing_internal_function_returns_typed_selector_error(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(binql_server, "_configured_database_path", lambda: "/data/db")
        monkeypatch.setattr(
            binql_server,
            "_query_function_context_batch",
            lambda database_path, selectors: {"before": [], "after": []},
        )
        monkeypatch.setattr(
            binql_server,
            "_query_instruction_fingerprints",
            lambda selectors: {},
        )

        result = json.loads(
            binql_server.compare_function_evidence_batch(
                [
                    {
                        "candidate_id": "external",
                        "before_function": "0x9000",
                        "after_function": "",
                        "similarity": 0.0,
                        "confidence": 1.0,
                    }
                ],
                hunk_offset=0,
                hunk_limit=20,
                context_lines=3,
                hunk_line_limit=120,
            )
        )

        assert result == {
            "status": "failure",
            "error_code": "function_selector_not_found",
            "role": "before",
            "selector": "0x9000",
            "error": "before selector not found: 0x9000",
        }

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

    def test_paginated_tools_use_concrete_defaults(self, binql_server, monkeypatch):
        results = iter([[], []])
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        types = json.loads(binql_server.get_function_types("before", "copy_field", 0, 100))

        assert types["status"] == "success"
        assert types["offset"] == 0

    def test_check_local_microcode_def_use_requires_exact_instruction_endpoints(self, binql_server):
        flow = json.loads(binql_server.check_local_microcode_def_use("before", "copy_field"))

        assert flow["status"] == "needs_endpoints"
        assert flow["edges"] == []

    def test_check_local_microcode_def_use_returns_exact_local_def_use_edges(
        self, binql_server, monkeypatch
    ):
        queries = []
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
                        "MOV",
                        "mov x1.8, r0.8",
                        0,
                        "left",
                        "REGISTER",
                        8,
                        "r0.8",
                        1,
                        7,
                        "STX",
                        "stx r0.8, cs.2, x2.8",
                        "register",
                        "0",
                        "microcode_same_block_def_use",
                        3,
                    ]
                ],
            ]
        )

        def run_query(query):
            queries.append(query)
            return next(results)

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        flow = json.loads(
            binql_server.check_local_microcode_def_use(
                "before", "copy_field", "0x1010", "0x1018"
            )
        )

        assert flow["status"] == "success"
        assert flow["function_name"] == "copy_field"
        assert flow["scope"] == "same_block_direct_def_use"
        assert flow["edge_count"] == 1
        assert "Binary::MicrocodeDefUseEdge edge" in queries[1]
        assert "edgeIndex = edge.getIndex()" in queries[1]
        assert 'source.getInstruction().getAddress().regexpMatch("^0x0*1010$")' in queries[1]
        assert 'sink.getInstruction().getAddress().regexpMatch("^0x0*1018$")' in queries[1]
        assert "order by edgeIndex" in queries[1]
        assert "order by edge.getIndex()" not in queries[1]
        assert "Binary::LocalFlow" not in queries[1]
        assert flow["edges"] == [
            {
                "edge_index": 3,
                "storage_kind": "register",
                "storage_key": "0",
                "provenance": "microcode_same_block_def_use",
                "source": {
                    "instruction_address": "0x1010",
                    "block": 1,
                    "instruction_index": 4,
                    "opcode": "MOV",
                    "instruction": "mov x1.8, r0.8",
                    "operand_index": 2,
                    "operand_role": "dest",
                    "operand_type": "REGISTER",
                    "operand_size": 8,
                    "operand": "r0.8",
                },
                "sink": {
                    "instruction_address": "0x1018",
                    "block": 1,
                    "instruction_index": 7,
                    "opcode": "STX",
                    "instruction": "stx r0.8, cs.2, x2.8",
                    "operand_index": 0,
                    "operand_role": "left",
                    "operand_type": "REGISTER",
                    "operand_size": 8,
                    "operand": "r0.8",
                },
            }
        ]

    def test_check_local_microcode_def_use_does_not_treat_an_empty_local_result_as_no_flow(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["copy_field", "0x1000", "success", "", "", "full"]]
            if "FunctionAnalysisStatus" in query
            else [],
        )

        flow = json.loads(
            binql_server.check_local_microcode_def_use(
                "before", "copy_field", "0x1010", "0x1020"
            )
        )

        assert flow["status"] == "not_found"
        assert "does not rule out longer or cross-block flow" in flow["reason"]
        assert flow["edges"] == []

    def test_check_local_microcode_def_use_reports_top_level_microcode_as_unsupported(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["helper", "0x2000", "success", "", "", "top_level"]],
        )

        flow = json.loads(
            binql_server.check_local_microcode_def_use("after", "helper", "0x2010", "0x2018")
        )

        assert flow["status"] == "unsupported"
        assert flow["edges"] == []

    def test_check_local_microcode_def_use_reports_microcode_failure_as_unavailable(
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

        flow = json.loads(
            binql_server.check_local_microcode_def_use("before", "broken", "0x3010", "0x3018")
        )

        assert flow["status"] == "unavailable"
        assert flow["reason"] == "microcode generation failed"

    def test_function_types_separate_signature_position_from_variable_number(
        self, binql_server, monkeypatch
    ):
        """The argument position and the local-variable number are different columns.

        ``index`` counts arguments and locals together, so it skips values on an
        argument and a caller reading it as a position would name the wrong one.
        """
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                ["copy_field", "0x1000", "variable", 0, "s", "char *", 8,
                 "argument", "register", 0],
                ["copy_field", "0x1000", "variable", 4, "n", "__int64", 8,
                 "argument", "register", 1],
                ["copy_field", "0x1000", "variable", 7, "v7", "size_t", 8,
                 "local", "register", -1],
            ],
        )

        types = json.loads(binql_server.get_function_types("before", "copy_field"))

        assert types["status"] == "success"
        assert [
            (entry["name"], entry["index"], entry["argument_position"])
            for entry in types["entries"]
        ] == [("s", 0, 0), ("n", 4, 1), ("v7", 7, None)]
        assert "not a parameter position" in types["index_meaning"]

    def test_listed_def_use_edges_carry_both_endpoint_addresses(
        self, binql_server, monkeypatch
    ):
        """Every listed edge is a pair the check tool can be given directly."""
        results = iter([
            [["copy_field", "0x1000", "success", "", "", "full"]],
            [[3, "register", "0", "microcode_same_block_def_use",
              "0x1010", 1, "MOV", "mov x1.8, r0.8", "r0.8", "dest",
              "0x1018", 1, "STX", "stx r0.8, cs.2, x2.8", "r0.8", "left"]],
        ])
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        listing = json.loads(
            binql_server.list_local_def_use_edges("before", "copy_field")
        )

        assert listing["status"] == "success"
        assert listing["scope"] == "same_block_direct_def_use"
        assert listing["total"] == 1
        edge = listing["edges"][0]
        assert edge["source"]["instruction_address"] == "0x1010"
        assert edge["sink"]["instruction_address"] == "0x1018"
        assert edge["storage_key"] == "0"

    def test_listed_def_use_edges_filter_to_one_storage_location(
        self, binql_server, monkeypatch
    ):
        queries = []

        def run_query(query):
            queries.append(query)
            return (
                [["copy_field", "0x1000", "success", "", "", "full"]]
                if len(queries) == 1
                else []
            )

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        listing = json.loads(
            binql_server.list_local_def_use_edges("before", "copy_field", "r0")
        )

        assert listing["status"] == "success"
        assert listing["storage_key"] == "r0"
        assert 'storageKey = "r0"' in queries[1]

    def test_listed_def_use_edges_without_a_storage_filter_constrain_no_key(
        self, binql_server, monkeypatch
    ):
        queries = []

        def run_query(query):
            queries.append(query)
            return (
                [["copy_field", "0x1000", "success", "", "", "full"]]
                if len(queries) == 1
                else []
            )

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        json.loads(binql_server.list_local_def_use_edges("before", "copy_field"))

        assert "storageKey = edge.getStorageKey()" in queries[1]
        assert "and storageKey = \"" not in queries[1]

    def test_listed_def_use_edges_report_top_level_microcode_as_unsupported(
        self, binql_server, monkeypatch
    ):
        """Def-use edges exist only where operand details were extracted."""
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["helper", "0x2000", "success", "", "", "top_level"]],
        )

        listing = json.loads(
            binql_server.list_local_def_use_edges("after", "helper")
        )

        assert listing["status"] == "unsupported"
        assert listing["edges"] == []

    def test_listed_def_use_edges_report_microcode_failure_as_unavailable(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [
                ["broken", "0x3000", "failure", "decompiler_error",
                 "microcode generation failed", "unavailable"]
            ],
        )

        listing = json.loads(
            binql_server.list_local_def_use_edges("before", "broken")
        )

        assert listing["status"] == "unavailable"
        assert listing["reason"] == "microcode generation failed"


class TestSelectorFailures:
    """A selector naming nothing and one naming several need different answers."""

    def test_an_unknown_selector_says_the_role_may_not_hold_it(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: [])

        payload = json.loads(binql_server.get_pseudocode("before", "sub_missing"))

        assert payload["status"] == "failure"
        assert "names no function" in payload["error"]
        assert payload["role"] == "before"
        assert any("role" in step for step in payload["remediation"])

    def test_an_ambiguous_selector_lists_the_identities_to_choose_from(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["copy_field", "0x1000", "a"], ["copy_field", "0x2000", "b"]],
        )

        payload = json.loads(binql_server.get_pseudocode("after", "copy_field"))

        assert payload["status"] == "failure"
        assert "names 2 functions" in payload["error"]
        assert payload["candidates"] == [
            {"function_name": "copy_field", "function_address": "0x1000"},
            {"function_name": "copy_field", "function_address": "0x2000"},
        ]

    def test_every_selector_failure_carries_a_next_step(self, binql_server):
        """The analyst is told failures carry remediation, so each one must."""
        for rows in ([], [["f", "0x1", "a"], ["f", "0x2", "b"]]):
            payload = binql_server._selector_failure("before", "sel", rows)
            assert payload["remediation"]


class TestQueryCache:
    """The database is immutable during analysis, so one query text has one answer."""

    def _reset(self, binql_server):
        binql_server._QUERY_CACHE.clear()
        binql_server._QUERY_CACHE_IDENTITY = None

    def test_a_repeated_query_is_answered_without_a_second_evaluation(
        self, binql_server, monkeypatch
    ):
        self._reset(binql_server)
        executed = []
        monkeypatch.setattr(
            binql_server, "_database_identity", lambda: ("root", 1, 2)
        )
        monkeypatch.setattr(
            binql_server, "_configured_database_path", lambda: "/db"
        )
        monkeypatch.setattr(
            binql_server,
            "_execute_query_json",
            lambda database, path: executed.append(path)
            or {"status": "success", "tuples": [["a", 1]]},
        )

        first = binql_server._run_json_query("select 1")
        second = binql_server._run_json_query("select 1")

        assert first == second == [["a", 1]]
        assert len(executed) == 1

    def test_a_rebuilt_database_discards_the_retained_answers(
        self, binql_server, monkeypatch
    ):
        """Reusing an answer from a replaced database would report the old binary."""
        self._reset(binql_server)
        identity = ["root", 1, 2]
        executed = []
        monkeypatch.setattr(binql_server, "_database_identity", lambda: tuple(identity))
        monkeypatch.setattr(binql_server, "_configured_database_path", lambda: "/db")
        monkeypatch.setattr(
            binql_server,
            "_execute_query_json",
            lambda database, path: executed.append(path)
            or {"status": "success", "tuples": [[len(executed)]]},
        )

        assert binql_server._run_json_query("select 1") == [[1]]
        identity[1] = 99
        assert binql_server._run_json_query("select 1") == [[2]]
        assert len(executed) == 2

    def test_a_caller_mutating_its_rows_cannot_corrupt_the_retained_answer(
        self, binql_server, monkeypatch
    ):
        self._reset(binql_server)
        monkeypatch.setattr(
            binql_server, "_database_identity", lambda: ("root", 1, 2)
        )
        monkeypatch.setattr(
            binql_server, "_configured_database_path", lambda: "/db"
        )
        monkeypatch.setattr(
            binql_server,
            "_execute_query_json",
            lambda database, path: {"status": "success", "tuples": [["keep"]]},
        )

        first = binql_server._run_json_query("select 1")
        first[0][0] = "clobbered"

        assert binql_server._run_json_query("select 1") == [["keep"]]

    def test_a_failed_query_is_not_retained(self, binql_server, monkeypatch):
        """Replaying a failure would make a transient error permanent."""
        self._reset(binql_server)
        monkeypatch.setattr(
            binql_server, "_database_identity", lambda: ("root", 1, 2)
        )
        monkeypatch.setattr(
            binql_server, "_configured_database_path", lambda: "/db"
        )
        outcomes = iter([
            {"status": "failure", "error": "evaluator busy"},
            {"status": "success", "tuples": [["ok"]]},
        ])
        monkeypatch.setattr(
            binql_server, "_execute_query_json", lambda database, path: next(outcomes)
        )

        with pytest.raises(RuntimeError):
            binql_server._run_json_query("select 1")

        assert binql_server._run_json_query("select 1") == [["ok"]]

    def test_the_retained_set_is_bounded(self, binql_server, monkeypatch):
        self._reset(binql_server)
        monkeypatch.setattr(
            binql_server, "_database_identity", lambda: ("root", 1, 2)
        )
        monkeypatch.setattr(
            binql_server, "_configured_database_path", lambda: "/db"
        )
        monkeypatch.setattr(
            binql_server,
            "_execute_query_json",
            lambda database, path: {"status": "success", "tuples": [["x"]]},
        )

        for index in range(binql_server.QUERY_CACHE_LIMIT + 10):
            binql_server._run_json_query(f"select {index}")

        assert len(binql_server._QUERY_CACHE) == binql_server.QUERY_CACHE_LIMIT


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

    def test_address_selector_resolves_extracted_symbol(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["0x2aa000"]],
        )

        resolved = binql_server._resolve_address_selector("after", "qword_2AA000")

        assert resolved == 0x2AA000

    def test_address_selector_rejects_ambiguous_symbol(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["0x1000"], ["0x2000"]],
        )

        with pytest.raises(RuntimeError, match="resolved to 2 addresses"):
            binql_server._resolve_address_selector("after", "duplicate_name")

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

        result = json.loads(binql_server.get_address_references("before", "0x2000", 0, 100))

        assert result["status"] == "success"
        assert result["total"] == 3
        assert {item["kind"] for item in result["references"]} == {
            "assembly_operand",
            "pseudocode_object",
            "microcode_address",
        }

    def test_address_references_resolves_symbol_before_querying(self, binql_server, monkeypatch):
        results = iter(
            [
                [["0x2aa000"]],
                [["pseudocode_object", "f", "0x1000", "0x1010", 7, "global"]],
            ]
        )
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: next(results))

        result = json.loads(binql_server.get_address_references("after", "qword_2AA000", 0, 100))

        assert result["status"] == "success"
        assert result["selector"] == "qword_2AA000"
        assert result["address"] == "0x00000000002aa000"
        assert result["total"] == 1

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

        result = json.loads(binql_server.get_assembly_diff("f", "f", 3, 10, 0))

        assert result["status"] == "success"
        assert len(result["hunks"]) == 1
        # One labelled text line per instruction, interleaved in diff order, so a
        # changed pair stays adjacent and the side is named rather than implied.
        lines = result["hunks"][0]["lines"]
        assert "before: 0x1000: mov x0, #1" in lines
        assert "after: 0x2000: mov x0, #2" in lines
        assert all(
            line.startswith(("before: ", "after: ", "both: ")) for line in lines
        )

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

        result = json.loads(binql_server.get_assembly_diff("f", "f", 3, 20, 0))

        assert result["status"] == "success"
        # A machine-level diff missing the instruction that changed reads as
        # evidence of no change, so a selected hunk is never trimmed.
        lines = result["hunks"][0]["lines"]
        assert sum(line.startswith("before: ") for line in lines) == 121
        assert sum(line.startswith("after: ") for line in lines) == 121
        assert "truncated" not in result["hunks"][0]
        assert "hunks_truncated" not in result

    def test_code_slice_resolves_owned_instruction_address(self, binql_server, monkeypatch):
        captured_query = ""

        def run_query(query):
            nonlocal captured_query
            captured_query = query
            return [["containing_function", "0x1000", "line one\nline two"]]

        monkeypatch.setattr(binql_server, "_run_json_query", run_query)

        result = json.loads(binql_server.get_pseudocode("before", "0x1010"))

        assert result["status"] == "success"
        assert result["resolved_by"] == "instruction_address"
        assert result["function_name"] == "containing_function"
        assert result["code"] == "1\tline one\n2\tline two"
        assert result["line_count"] == 2
        assert "has_more" not in result
        assert "lines" not in result
        assert "selectedInstruction.getFunction() = f" in captured_query

    def test_code_slice_contract_has_only_function_identity(self, binql_server):
        assert list(inspect.signature(binql_server.get_pseudocode).parameters) == [
            "role",
            "function_name_or_address",
        ]

    def test_code_slice_reports_function_entry_resolution(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["function", "0x1000", "return 0;"]],
        )

        result = json.loads(binql_server.get_pseudocode("after", "0x1000"))

        assert result["status"] == "success"
        assert result["resolved_by"] == "function_entry"

    def test_code_slice_returns_complete_function(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_run_json_query",
            lambda query: [["function", "0x1000", "line one\nline two"]],
        )

        result = json.loads(binql_server.get_pseudocode("before", "function"))

        assert result["status"] == "success"
        assert result["line_count"] == 2
        assert result["code"] == "1\tline one\n2\tline two"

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

        result = json.loads(binql_server.get_microcode_slice("before", "f", 1, 1, ""))

        assert result["status"] == "success"
        assert result["total"] == 2
        assert result["has_more"] is False
        assert result["instructions"][0]["opcode"] == "ret"
        assert result["microcode"]["detail"] == "full"

    def test_microcode_slice_accepts_empty_start_address(self, binql_server, monkeypatch):
        monkeypatch.setattr(binql_server, "_run_json_query", lambda query: [])

        result = json.loads(binql_server.get_microcode_slice("before", "f", 0, 100, ""))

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

        result = json.loads(binql_server.get_microcode_slice("before", "f", 0, 100, ""))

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

        result = json.loads(binql_server.get_microcode_slice("before", "f", 0, 100, ""))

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
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))

        assert binql_server._validate_database_path(str(database)) == str(database.resolve())


class TestConfiguredDatabaseSelection:
    def test_resolves_shared_database_from_output_root(self, binql_server, tmp_path, monkeypatch):
        database = tmp_path / "codeql-db"
        schema_dir = database / "db-binary"
        schema_dir.mkdir(parents=True)
        (schema_dir / "binary.dbscheme").write_text("schema", encoding="utf-8")
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))

        assert binql_server._configured_database_path() == str(database.resolve())


# ── Pre-flight check ────────────────────────────────────────────────


class TestPreflightCheck:
    """Tests for _preflight_check validation."""

    def test_all_tools_present(self, caplog):
        from types import SimpleNamespace

        from vdentify.cli import _preflight_check

        mcp = SimpleNamespace(
            binql_tools=[
                SimpleNamespace(name="compare_function_evidence_batch"),
                SimpleNamespace(name="get_pseudocode"),
                SimpleNamespace(name="get_callers"),
                SimpleNamespace(name="get_callees"),
                SimpleNamespace(name="get_function_types"),
                SimpleNamespace(name="list_local_def_use_edges"),
                SimpleNamespace(name="check_local_microcode_def_use"),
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
        from types import SimpleNamespace

        from vdentify.cli import _preflight_check

        mcp = SimpleNamespace(binql_tools=[], diff_tools=[])
        with pytest.raises(RuntimeError, match="BinQL MCP missing required tools"):
            _preflight_check(mcp)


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
        from vdentify.tools.diff_builder import (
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
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))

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
            "vdentify.tools.codeql_builder.call_tool",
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
            "0x30",
            "0x40",
            "0x10",
        ]
        assert json.loads(mcp_payload)["matched_functions"][0]["primary_address"] == "0x40"
        assert call_tool.call_args.kwargs["count"] is None
        assert call_tool.call_args.kwargs["max_similarity"] == 1.0

    def test_stable_pair_identity_precedes_inferred_correspondence(self):
        from vdentify.tools.diff_builder import candidate_order_key

        candidates = [
            {
                "primary_name": "sub_1000",
                "secondary_name": "sub_9000",
                "primary_address": "0x1000",
                "secondary_address": "0x9000",
                "similarity": 0.99,
                "confidence": 0.99,
            },
            {
                "primary_name": "parse",
                "secondary_name": "parse",
                "primary_address": "0x2000",
                "secondary_address": "0x3000",
                "similarity": 0.55,
                "confidence": 0.9,
            },
            {
                "primary_name": "sub_4000",
                "secondary_name": "sub_4000",
                "primary_address": "0x4000",
                "secondary_address": "0x4000",
                "similarity": 0.6,
                "confidence": 0.8,
            },
        ]

        ordered = sorted(candidates, key=candidate_order_key)

        assert [candidate["primary_address"] for candidate in ordered] == [
            "0x2000",
            "0x4000",
            "0x1000",
        ]


class TestHunkSideLabels:
    """Hunk lines name their side instead of encoding it in a diff sign.

    A ``-``/``+`` sign has to be decoded correctly on every line. One measured
    run did not: the analyst read a bare integer argument that appears on the
    ``+`` side as belonging to the before build, inverted the patch direction,
    and published the resulting false positive as a verified finding.
    """

    def test_signs_become_side_labels(self):
        from vdentify.tools.codeql_builder import _label_hunk_line

        assert _label_hunk_line('-  v2 = f("Redis ver. ", 11);') == (
            'before:   v2 = f("Redis ver. ", 11);'
        )
        assert _label_hunk_line("+  v2 = f(3084288, 11);") == (
            "after:   v2 = f(3084288, 11);"
        )
        assert _label_hunk_line("   unchanged();") == "both:   unchanged();"

    def test_relocated_callee_names_remain_changed_evidence(self):
        from vdentify.tools.codeql_builder import _label_hunk_line

        assert [
            _label_hunk_line("-  value = sub_1000();"),
            _label_hunk_line("+  value = sub_1100();"),
        ] == [
            "before:   value = sub_1000();",
            "after:   value = sub_1100();",
        ]

    def test_file_headers_are_left_alone(self):
        from vdentify.tools.codeql_builder import _label_hunk_line

        assert _label_hunk_line("--- before") == "--- before"
        assert _label_hunk_line("+++ after") == "+++ after"

    def test_fingerprint_still_separates_changed_from_context(self):
        """Relabelling must not silently make every hunk fingerprint alike.

        The fingerprint filters for changed lines; had it kept matching on
        ``+``/``-`` after relabelling it would have selected nothing and grouped
        unrelated edits into one semantic change.
        """
        from vdentify.schemas.models import CodeDiffHunk
        from vdentify.tools.codeql_builder import _hunk_fingerprint, _label_hunk_line

        def fingerprint(before: str, after: str) -> str:
            lines = [_label_hunk_line(line) for line in (before, after, "   same();")]
            return _hunk_fingerprint(
                CodeDiffHunk(
                    before_start=1, before_end=2, after_start=1, after_end=2, lines=lines
                )
            )

        anchored = fingerprint("-  x = 1;", "+  x = 2;")
        different = fingerprint("-  y = alloc();", "+  free(y);")
        context_only = _hunk_fingerprint(
            CodeDiffHunk(
                before_start=1,
                before_end=2,
                after_start=1,
                after_end=2,
                lines=[_label_hunk_line("   same();")],
            )
        )

        assert anchored != different
        assert context_only != anchored


class TestAssemblyDiffRequestBound:
    """`hunk_limit` had no upper bound, only a `< 1` check.

    This bounds the *request*, not the response: a selected hunk is still
    returned whole, and `hunk_offset` still reaches every hunk. It is
    defence-in-depth against an absurd ask, not the fix for a large payload —
    one measured call asked for a legal number of hunks and still returned 6156
    instructions, because the hunks themselves were enormous.
    """

    def test_absurd_hunk_limit_is_refused_with_guidance(
        self, binql_server, monkeypatch
    ):
        monkeypatch.setattr(
            binql_server,
            "_query_assembly",
            lambda role, selector: ("f", "0x1000", []),
        )

        result = json.loads(
            binql_server.get_assembly_diff("f", "f", 3, 10_000, 0)
        )

        assert result["status"] == "failure"
        assert "hunk_offset" in result["error"]

    def test_limit_at_the_bound_is_accepted(self, binql_server, monkeypatch):
        monkeypatch.setattr(
            binql_server,
            "_query_assembly",
            lambda role, selector: ("f", "0x1000", []),
        )

        result = json.loads(
            binql_server.get_assembly_diff(
                "f", "f", 3, binql_server._ASSEMBLY_DIFF_HUNK_LIMIT, 0
            )
        )

        assert result["status"] == "success"
