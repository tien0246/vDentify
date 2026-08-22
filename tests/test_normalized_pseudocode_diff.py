from mcp_servers.binql.server import _diff_pseudocode, _normalize_pseudocode


def _diff(before: str, after: str, name_map: dict[str, str] | None = None):
    return _diff_pseudocode(
        before,
        after,
        after_function_name_map=name_map or {},
        context_lines=1,
        hunk_offset=0,
        hunk_limit=20,
        hunk_line_limit=100,
    )


def test_callee_rename_formatting_and_address_comments_are_noise() -> None:
    before = """int sub_1000(int a)\n{\n  // 0x401000\n  return sub_2000(a);\n}\n"""
    after = """int sub_1000( int a )\n{\n    // 0x501000\n    return sub_3000 ( a ) ;\n}\n"""

    hunks, has_more, changed = _diff(
        before,
        after,
        {"sub_3000": "sub_2000"},
    )

    assert changed is False
    assert hunks == []
    assert has_more is False


def test_semantic_operator_change_survives_normalization() -> None:
    hunks, has_more, changed = _diff(
        "if (len > size) return 0;",
        "if (len >= size) return 0;",
    )

    assert changed is True
    assert has_more is False
    assert hunks[0]["label"] == "D1"
    assert any(">=" in line for line in hunks[0]["lines"])


def test_function_names_inside_literals_are_not_rewritten() -> None:
    lines, _keys = _normalize_pseudocode(
        'puts("sub_3000");',
        function_name_map={"sub_3000": "sub_2000"},
    )

    assert lines == ['puts("sub_3000");']


def test_hex_looking_human_comment_is_not_treated_as_address_noise() -> None:
    lines, _keys = _normalize_pseudocode("// deadbeef\nreturn 1;")

    assert lines[0] == "// deadbeef"


def test_batch_canonicalizes_call_graph_deltas_with_bindiff_map(monkeypatch) -> None:
    import json

    from mcp_servers.binql import server

    def context(name: str, address: str, code: str, caller: str, callee: str) -> dict:
        return {
            "name": name,
            "address": address,
            "decompiled_code": code,
            "callers": [{"name": caller, "address": "0x9000"}],
            "callees": [{"name": callee, "address": "0x9100"}],
            "strings": [],
            "analysis_status": [],
            "name_provenance": {"source": "ida"},
        }

    monkeypatch.setattr(server, "_configured_database_path", lambda: "unused")
    monkeypatch.setattr(
        server,
        "_query_function_context_batch",
        lambda _database_path, _selectors: {
            "before": [
                context(
                    "sub_1000",
                    "0x1000",
                    "return sub_2000(a);",
                    "sub_4000",
                    "sub_2000",
                ),
            ],
            "after": [
                context(
                    "sub_1010",
                    "0x1010",
                    "return sub_3000(a);",
                    "sub_5000",
                    "sub_3000",
                ),
            ],
        },
    )
    monkeypatch.setattr(
        server,
        "_query_instruction_fingerprints",
        lambda _selectors, _function_name_map=None: {},
    )

    payload = json.loads(
        server.compare_function_evidence_batch(
            candidates=[
                {
                    "candidate_id": "candidate-1",
                    "before_function": "0x1000",
                    "after_function": "0x1010",
                    "similarity": 0.5,
                    "confidence": 0.9,
                },
            ],
            hunk_offset=0,
            hunk_limit=20,
            context_lines=1,
            hunk_line_limit=100,
            function_name_map={
                "sub_1010": "sub_1000",
                "sub_3000": "sub_2000",
                "sub_5000": "sub_4000",
            },
        ),
    )

    candidate = payload["candidates"][0]
    assert candidate["changed_evidence"] == []
    assert candidate["pseudocode_diff_hunks"] == []
    # Role-local metadata preserves valid after-side tool selectors; only deltas use
    # the canonical map.
    assert candidate["after"]["callers"] == ["sub_5000"]
    assert candidate["after"]["callees"] == ["sub_3000"]
    assert candidate["after_function_aliases"] == {
        "sub_1000": "sub_1010",
        "sub_2000": "sub_3000",
        "sub_4000": "sub_5000",
    }


def test_assembly_fingerprint_canonicalizes_matched_function_operands(monkeypatch) -> None:
    from mcp_servers.binql import server

    monkeypatch.setattr(
        server,
        "_run_json_query",
        lambda _query: [
            ("before", "sub_1000", "0x1000", "0x1010", "call", "0", "function:sub_2000"),
            ("after", "sub_1010", "0x1010", "0x1020", "call", "0", "function:sub_3000"),
        ],
    )

    digests = server._query_instruction_fingerprints(
        {"before": ["0x1000"], "after": ["0x1010"]},
        {"sub_3000": "sub_2000"},
    )

    assert digests[("before", "sub_1000", "0x1000")] == digests[
        ("after", "sub_1010", "0x1010")
    ]
