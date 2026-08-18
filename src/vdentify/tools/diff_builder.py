"""Deterministic BinDiff candidate seeding and diff result construction.

Extracted from ``vdentify.cli`` to keep the CLI module focused on
orchestration.  All public functions are pure helpers with no side-effects
beyond logging.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from vdentify.schemas.models import DiffCheckResult, UnmatchedFunction

logger = logging.getLogger("vdentify")


CANDIDATE_ORDERING_CONTRACT = (
    "eligible candidates have confidence >= min_confidence and similarity < 1.0; "
    "rank similarity ascending, confidence descending, and addresses ascending; "
    "deduplicate by the address pair before limiting"
)


def _address_value(value: object) -> int:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return 2**64 - 1


def candidate_order_key(candidate: dict) -> tuple[float, float, int, int]:
    """Return the canonical deterministic candidate ordering key."""
    similarity = float(candidate.get("similarity", 1.0))
    confidence = float(candidate.get("confidence", 0.0))
    return (
        similarity,
        -confidence,
        _address_value(candidate.get("primary_address")),
        _address_value(candidate.get("secondary_address")),
    )


def _load_all_matched_functions_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
) -> list[dict]:
    """Fetch every BinDiff match once, including similarity-1.0 name pairs."""
    from vdentify.tools.codeql_builder import call_tool, parse_json_payload

    tools_by_name = {tool.name: tool for tool in diff_tools}
    list_tool = tools_by_name.get("list_matched_functions")
    if list_tool is None:
        msg = "list_matched_functions tool is not available"
        raise RuntimeError(msg)

    raw = call_tool(
        list_tool,
        diff_path=diff_path,
        primary_export_path=vuln_export,
        secondary_export_path=patched_export,
        count=None,
        min_confidence=0.0,
        # The MCP contract uses an exclusive upper bound. A value just above one
        # includes exact matches so their renamed callees can be canonicalized, while
        # candidate selection below still excludes similarity == 1.0 locally.
        max_similarity=1.000001,
    )
    payload = parse_json_payload(raw)
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "unknown diff MCP error"))
    return list(payload.get("matched_functions", []))


def build_function_name_map(matched_functions: list[dict]) -> dict[str, str]:
    """Map unambiguous after-side BinDiff function names to before-side names."""
    candidates: dict[str, set[str]] = {}
    for match in matched_functions:
        before_name = str(match.get("primary_name", "")).strip()
        after_name = str(match.get("secondary_name", "")).strip()
        if not before_name or not after_name:
            continue
        candidates.setdefault(after_name, set()).add(before_name)
    return {
        after_name: next(iter(before_names))
        for after_name, before_names in candidates.items()
        if len(before_names) == 1
    }


def _select_candidate_matches(
    matched_functions: list[dict],
    *,
    count: int | None,
    min_confidence: float,
) -> list[dict]:
    matched = sorted(matched_functions, key=candidate_order_key)
    cleaned: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for cand in matched:
        if (
            float(cand.get("confidence", 0.0)) < min_confidence
            or float(cand.get("similarity", 1.0)) >= 1.0
        ):
            continue
        key = (
            _address_value(cand.get("primary_address")),
            _address_value(cand.get("secondary_address")),
        )
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(cand)
    return cleaned if count is None else cleaned[:count]


def build_deterministic_candidate_seed_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
) -> list[dict]:
    """Build MCP candidates according to :data:`CANDIDATE_ORDERING_CONTRACT`."""
    matched = _load_all_matched_functions_from_mcp(
        diff_tools,
        diff_path,
        vuln_export,
        patched_export,
    )
    return _select_candidate_matches(
        matched,
        count=count,
        min_confidence=min_confidence,
    )


def _build_deterministic_diff_result_from_matches(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
    matched_functions: list[dict],
) -> DiffCheckResult | None:
    """Build a complete DiffCheckResult deterministically from MCP tools.

    Bypasses the LLM-based Diff Check Agent entirely by constructing the result
    programmatically from MCP tool output. This guarantees that BinDiff candidates
    are passed through exactly as reported — no hallucination, no reordering.

    Returns None if the MCP tools fail or produce no candidates.
    """
    from vdentify.schemas.models import (
        CandidateFunction,
        DiffCheckResult,
    )
    from vdentify.tools.codeql_builder import call_tool, parse_json_payload

    # Build candidate list from the same complete match set used for name mapping.
    candidates_raw = _select_candidate_matches(
        matched_functions,
        count=count,
        min_confidence=min_confidence,
    )

    # Get diff summary for total_functions
    summary_tool = next(
        (tool for tool in diff_tools if tool.name == "get_diff_summary"), None,
    )
    if summary_tool is None:
        msg = "get_diff_summary tool is required"
        raise RuntimeError(msg)
    summary_payload = parse_json_payload(call_tool(summary_tool, diff_path=diff_path))
    if summary_payload.get("status") != "success":
        raise RuntimeError(
            summary_payload.get("error", "Diff MCP summary query failed"),
        )
    total_functions = summary_payload["summary"]["matched_functions"]

    # Get unmatched functions
    unmatched_funcs = build_unmatched_functions_from_mcp(
        diff_tools=diff_tools,
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
    )

    # Build candidate models
    candidate_functions = [
        CandidateFunction(
            primary_name=c.get("primary_name", "unknown"),
            primary_address=c.get("primary_address", "0x0"),
            secondary_name=c.get("secondary_name", "unknown"),
            secondary_address=c.get("secondary_address", "0x0"),
            similarity=float(c.get("similarity", 0.0)),
            confidence=float(c.get("confidence", 0.0)),
        )
        for c in candidates_raw
    ]
    if not candidate_functions and not unmatched_funcs:
        return None

    # Build summary
    names = [c.primary_name for c in candidate_functions[:5]]
    summary_text = (
        f"Deterministic BinDiff triage: {len(candidate_functions)} candidate "
        f"functions out of {total_functions} total matched. Top candidates: "
        f"{', '.join(names)}."
    )

    return DiffCheckResult(
        total_functions=total_functions,
        candidate_functions=candidate_functions,
        unmatched_functions=unmatched_funcs,
        summary=summary_text,
    )


def build_deterministic_diff_result_with_name_map_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
) -> tuple[DiffCheckResult | None, dict[str, str]]:
    """Build deterministic candidates and the global BinDiff after→before name map."""
    matched = _load_all_matched_functions_from_mcp(
        diff_tools,
        diff_path,
        vuln_export,
        patched_export,
    )
    result = _build_deterministic_diff_result_from_matches(
        diff_tools=diff_tools,
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
        min_confidence=min_confidence,
        matched_functions=matched,
    )
    return result, build_function_name_map(matched)


def build_deterministic_diff_result_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
) -> DiffCheckResult | None:
    """Backward-compatible result-only wrapper."""
    result, _ = build_deterministic_diff_result_with_name_map_from_mcp(
        diff_tools=diff_tools,
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
        min_confidence=min_confidence,
    )
    return result


def build_unmatched_functions_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
) -> list[UnmatchedFunction]:
    """Return functions present in only one binary, via the Diff MCP.

    ``count`` bounds the result per side; pass ``None`` to retrieve the complete
    set (used by frontier expansion, which must not be limited by ``--count``).
    """
    from vdentify.schemas.models import UnmatchedFunction
    from vdentify.tools.codeql_builder import call_tool, parse_json_payload

    unmatched_tool = next(
        (tool for tool in diff_tools if tool.name == "list_unmatched_functions"),
        None,
    )
    if unmatched_tool is None:
        msg = "list_unmatched_functions tool is required"
        raise RuntimeError(msg)
    payload = parse_json_payload(call_tool(
        unmatched_tool,
        diff_path=diff_path,
        primary_export_path=vuln_export,
        secondary_export_path=patched_export,
        count=count,
    ))
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "Diff MCP unmatched query failed"))
    unmatched_funcs: list[UnmatchedFunction] = [
        UnmatchedFunction(
            name=f.get("name", ""),
            address=f.get("address", "0x0"),
            binary="vulnerable",
        )
        for f in payload.get("primary_unmatched", [])
    ]
    unmatched_funcs.extend(
        UnmatchedFunction(
            name=f.get("name", ""),
            address=f.get("address", "0x0"),
            binary="patched",
        )
        for f in payload.get("secondary_unmatched", [])
    )
    return unmatched_funcs
