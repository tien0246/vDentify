"""Tests for deterministic frontier-expansion candidate discovery."""

from __future__ import annotations

import json

import pytest

from vdentify.schemas.models import UnmatchedFunction
from vdentify.tools.codeql_builder import (
    discover_frontier_functions,
    resolve_unmatched_candidates,
)


class _FakeTool:
    """Minimal MCP tool stub: ``.name`` plus a ``.run(**kwargs)`` JSON responder."""

    def __init__(self, name: str, responder):
        self.name = name
        self._responder = responder

    def run(self, **kwargs) -> str:
        payload = self._responder(kwargs) if callable(self._responder) else self._responder
        return json.dumps(payload)


def _matched_list_tool(functions: list[dict]) -> _FakeTool:
    return _FakeTool(
        "list_matched_functions",
        {"status": "success", "matched_functions": functions},
    )


def _callees_tool(edges: list[dict]) -> _FakeTool:
    return _FakeTool("get_callees", {"status": "success", "edges": edges})


def _callers_tool(edges: list[dict]) -> _FakeTool:
    return _FakeTool("get_callers", {"status": "success", "edges": edges})


def _matched(primary_address: str, name: str) -> dict:
    return {
        "primary_name": name,
        "primary_address": primary_address,
        "secondary_name": name,
        "secondary_address": primary_address.replace("0x1", "0x5"),
        "similarity": 0.7,
        "confidence": 0.9,
    }


def _kwargs() -> dict:
    return {
        "diff_path": "/data/output/diff.BinDiff",
        "vuln_export": "/data/output/inputs/before",
        "patched_export": "/data/output/inputs/after",
        "min_confidence": 0.2,
    }


def test_selects_changed_neighbor_and_patched_only_function():
    # parse@0x1000 (already analyzed) calls helper@0x2000 (a changed function not
    # yet analyzed). unrelated@0x3000 is changed but not a neighbour.
    diff_tools = [
        _matched_list_tool(
            [
                _matched("0x1000", "parse"),
                _matched("0x2000", "helper"),
                _matched("0x3000", "unrelated"),
            ],
        ),
    ]
    binql_tools = [
        _callees_tool(
            [
                {
                    "caller": "parse",
                    "caller_address": "0x1000",
                    "callee": "helper",
                    "callee_address": "0x2000",
                },
            ],
        ),
        _callers_tool([]),
    ]
    unmatched = [
        UnmatchedFunction(name="new_check", address="0x9000", binary="patched"),
        UnmatchedFunction(name="removed", address="0x8000", binary="vulnerable"),
    ]

    candidate_functions, new_unmatched = discover_frontier_functions(
        diff_tools=diff_tools,
        binql_tools=binql_tools,
        seed_addresses=["0x1000"],
        unmatched_functions=unmatched,
        visited_addresses={("before", "0x1000")},
        **_kwargs(),
    )

    assert [c.primary_name for c in candidate_functions] == ["helper"]
    assert [u.name for u in new_unmatched] == ["new_check"]


def test_skips_visited_and_non_neighbor_functions():
    diff_tools = [
        _matched_list_tool([_matched("0x1000", "parse"), _matched("0x2000", "helper")]),
    ]
    binql_tools = [
        _callees_tool(
            [
                {
                    "caller": "parse",
                    "caller_address": "0x1000",
                    "callee": "helper",
                    "callee_address": "0x2000",
                },
            ],
        ),
        _callers_tool([]),
    ]

    # helper@0x2000 is already visited → nothing new to analyze.
    candidate_functions, new_unmatched = discover_frontier_functions(
        diff_tools=diff_tools,
        binql_tools=binql_tools,
        seed_addresses=["0x1000"],
        unmatched_functions=[],
        visited_addresses={("before", "0x1000"), ("before", "0x2000")},
        **_kwargs(),
    )

    assert candidate_functions == []
    assert new_unmatched == []


def test_a_before_side_address_does_not_suppress_the_after_side_one():
    """The two binaries address independently, and they overlap heavily.

    A patched-only function is an after-binary address; the analysed candidates
    that fill this set contribute before-binary addresses too. Keyed by address
    alone, a before-side function at 0x9000 silently removed an unrelated
    newly added function at after-side 0x9000 from the frontier — exactly the
    kind of added check the expansion exists to find.
    """
    candidate_functions, new_unmatched = discover_frontier_functions(
        diff_tools=[_matched_list_tool([_matched("0x1000", "parse")])],
        binql_tools=[_callees_tool([]), _callers_tool([])],
        seed_addresses=["0x1000"],
        unmatched_functions=[
            UnmatchedFunction(name="new_check", address="0x9000", binary="patched"),
        ],
        visited_addresses={("before", "0x1000"), ("before", "0x9000")},
        **_kwargs(),
    )

    assert candidate_functions == []
    assert [u.name for u in new_unmatched] == ["new_check"]

    # The same address on the side it actually belongs to still suppresses it.
    _, already_seen = discover_frontier_functions(
        diff_tools=[_matched_list_tool([_matched("0x1000", "parse")])],
        binql_tools=[_callees_tool([]), _callers_tool([])],
        seed_addresses=["0x1000"],
        unmatched_functions=[
            UnmatchedFunction(name="new_check", address="0x9000", binary="patched"),
        ],
        visited_addresses={("after", "0x9000")},
        **_kwargs(),
    )

    assert already_seen == []


def test_max_new_zero_returns_empty():
    candidate_functions, new_unmatched = discover_frontier_functions(
        diff_tools=[_matched_list_tool([_matched("0x2000", "helper")])],
        binql_tools=[_callees_tool([]), _callers_tool([])],
        seed_addresses=["0x1000"],
        unmatched_functions=[
            UnmatchedFunction(name="new_check", address="0x9000", binary="patched"),
        ],
        visited_addresses=set(),
        max_new=0,
        **_kwargs(),
    )

    assert candidate_functions == []
    assert new_unmatched == []


def _batch_responder(kwargs):
    after = kwargs["candidates"][0]["after_function"]
    if after == "0xbad":  # not a CodeQL function (e.g. a PLT stub)
        return {
            "status": "failure",
            "error_code": "function_selector_not_found",
            "role": "after",
            "selector": after,
            "error": f"after selector not found: {after}",
        }
    if after == "0xoffline":
        return {"status": "failure", "error": "CodeQL database is offline"}
    return {
        "status": "success",
        "candidates": [
            {
                "candidate_id": kwargs["candidates"][0]["candidate_id"],
                "similarity": 0.0,
                "confidence": 1.0,
                "changed_evidence": ["function"],
            },
        ],
    }


def test_resolve_unmatched_candidates_drops_only_absent_selectors():
    batch_tool = _FakeTool("compare_function_evidence_batch", _batch_responder)
    good = UnmatchedFunction(name="new_check", address="0x9000", binary="patched")
    bad = UnmatchedFunction(name="stub", address="0xbad", binary="patched")

    resolved = resolve_unmatched_candidates([batch_tool], [good, bad])

    # The unresolvable stub is skipped; the resolvable function's evidence is returned.
    assert len(resolved) == 1
    assert resolved[0].changed_evidence == ["function"]


def test_resolve_unmatched_candidates_reraises_non_selector_errors():
    batch_tool = _FakeTool("compare_function_evidence_batch", _batch_responder)
    offline = UnmatchedFunction(name="fn", address="0xoffline", binary="patched")

    # A real CodeQL/MCP failure must surface, not be mistaken for an absent function.
    with pytest.raises(RuntimeError, match="offline"):
        resolve_unmatched_candidates([batch_tool], [offline])


def test_missing_call_neighbor_tool_raises():
    with pytest.raises(RuntimeError, match="get_callers"):
        discover_frontier_functions(
            diff_tools=[_matched_list_tool([_matched("0x2000", "helper")])],
            binql_tools=[_callees_tool([])],  # get_callers absent
            seed_addresses=["0x1000"],
            unmatched_functions=[],
            visited_addresses={("before", "0x1000")},
            **_kwargs(),
        )


def test_failed_neighbor_query_raises_instead_of_empty_frontier():
    failing = _FakeTool("get_callees", {"status": "failure", "error": "db offline"})
    with pytest.raises(RuntimeError, match="failed during frontier expansion"):
        discover_frontier_functions(
            diff_tools=[_matched_list_tool([_matched("0x2000", "helper")])],
            binql_tools=[_callers_tool([]), failing],
            seed_addresses=["0x1000"],
            unmatched_functions=[],
            visited_addresses={("before", "0x1000")},
            **_kwargs(),
        )


def test_neighbors_selected_in_numeric_address_order():
    # 0xf (15) must be picked before 0x10 (16); a lexicographic sort would invert this.
    matched = [
        {
            "primary_name": "fn_f",
            "primary_address": "0xf",
            "secondary_name": "fn_f",
            "secondary_address": "0x5f",
            "similarity": 0.7,
            "confidence": 0.9,
        },
        {
            "primary_name": "fn_10",
            "primary_address": "0x10",
            "secondary_name": "fn_10",
            "secondary_address": "0x50",
            "similarity": 0.7,
            "confidence": 0.9,
        },
    ]
    edges = [
        {"caller": "root", "caller_address": "0x1000", "callee": "fn_f", "callee_address": "0xf"},
        {"caller": "root", "caller_address": "0x1000", "callee": "fn_10", "callee_address": "0x10"},
    ]
    candidate_functions, _ = discover_frontier_functions(
        diff_tools=[_matched_list_tool(matched)],
        binql_tools=[_callees_tool(edges), _callers_tool([])],
        seed_addresses=["0x1000"],
        unmatched_functions=[],
        visited_addresses={("before", "0x1000")},
        max_new=1,
        **_kwargs(),
    )

    assert [c.primary_address for c in candidate_functions] == ["0xf"]


def test_neighbor_required_by_more_seed_edges_has_priority():
    matched = [
        _matched("0x2000", "single_edge"),
        _matched("0x3000", "shared_dependency"),
    ]
    edges = [
        {
            "caller": "first_seed",
            "caller_address": "0x1000",
            "callee": "single_edge",
            "callee_address": "0x2000",
        },
        {
            "caller": "first_seed",
            "caller_address": "0x1000",
            "callee": "shared_dependency",
            "callee_address": "0x3000",
        },
        {
            "caller": "second_seed",
            "caller_address": "0x1100",
            "callee": "shared_dependency",
            "callee_address": "0x3000",
        },
    ]
    candidate_functions, _ = discover_frontier_functions(
        diff_tools=[_matched_list_tool(matched)],
        binql_tools=[_callees_tool(edges), _callers_tool([])],
        seed_addresses=["0x1000", "0x1100"],
        unmatched_functions=[],
        visited_addresses={("before", "0x1000"), ("before", "0x1100")},
        max_new=1,
        **_kwargs(),
    )

    assert [candidate.primary_name for candidate in candidate_functions] == [
        "shared_dependency",
    ]


def test_max_new_caps_total_selection():
    matched = [_matched(f"0x{0x2000 + i:x}", f"fn{i}") for i in range(5)]
    edges = [
        {
            "caller": "parse",
            "caller_address": "0x1000",
            "callee": f"fn{i}",
            "callee_address": f"0x{0x2000 + i:x}",
        }
        for i in range(5)
    ]
    candidate_functions, new_unmatched = discover_frontier_functions(
        diff_tools=[_matched_list_tool(matched)],
        binql_tools=[_callees_tool(edges), _callers_tool([])],
        seed_addresses=["0x1000"],
        unmatched_functions=[],
        visited_addresses={("before", "0x1000")},
        max_new=2,
        **_kwargs(),
    )

    assert len(candidate_functions) == 2
    assert new_unmatched == []
