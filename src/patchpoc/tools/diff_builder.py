"""Deterministic BinDiff candidate seeding and diff result construction.

Extracted from ``patchpoc.cli`` to keep the CLI module focused on
orchestration.  All public functions are pure helpers with no side-effects
beyond logging.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from patchpoc.schemas.models import DiffCheckResult

logger = logging.getLogger("patchpoc")


CANDIDATE_ORDERING_CONTRACT = (
    "eligible candidates have confidence >= min_confidence and similarity < 1.0; "
    "rank by similarity ascending, confidence descending, primary address ascending, "
    "then secondary address ascending; deduplicate by the address pair before limiting"
)


def _address_value(value: object) -> int:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return 2**64 - 1


def candidate_order_key(candidate: dict) -> tuple[float, float, int, int]:
    """Return the canonical deterministic candidate ordering key."""
    return (
        float(candidate.get("similarity", 1.0)),
        -float(candidate.get("confidence", 0.0)),
        _address_value(candidate.get("primary_address")),
        _address_value(candidate.get("secondary_address")),
    )


def build_deterministic_candidate_seed(
    diff_path: Path,
    vuln_export: Path,
    patched_export: Path,
    count: int | None,
    min_confidence: float,
) -> list[dict]:
    """Build candidates according to :data:`CANDIDATE_ORDERING_CONTRACT`."""
    try:
        from binexport import ProgramBinExport  # type: ignore[import-not-found]
        from bindiff.file import BindiffFile  # type: ignore[import-not-found]
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Local deterministic seed fallback requires optional packages "
            "python-binexport and python-bindiff"
        ) from exc

    diff = BindiffFile(str(diff_path))
    vuln_prog = ProgramBinExport(str(vuln_export))
    patched_prog = ProgramBinExport(str(patched_export))

    sorted_matches = sorted(
        diff.function_matches,
        key=lambda m: (m.similarity, -m.confidence, m.address1, m.address2),
    )

    seeded: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for match in sorted_matches:
        if match.confidence < min_confidence or match.similarity >= 1.0:
            continue
        key = (match.address1, match.address2)
        if key in seen:
            continue
        try:
            primary_func = vuln_prog[match.address1]
            secondary_func = patched_prog[match.address2]
        except KeyError:
            continue
        seeded.append({
            "primary_name": primary_func.name,
            "primary_address": hex(match.address1),
            "secondary_name": secondary_func.name,
            "secondary_address": hex(match.address2),
            "similarity": match.similarity,
            "confidence": match.confidence,
        })
        seen.add(key)
        if count is not None and len(seeded) >= count:
            break
    return seeded


def build_deterministic_candidate_seed_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
) -> list[dict]:
    """Build MCP candidates according to :data:`CANDIDATE_ORDERING_CONTRACT`."""
    from patchpoc.tools.codeql_builder import call_tool, parse_json_payload

    tools_by_name = {tool.name: tool for tool in diff_tools}
    list_tool = tools_by_name.get("list_matched_functions")
    if list_tool is None:
        raise RuntimeError("list_matched_functions tool is not available")

    raw = call_tool(
        list_tool,
        diff_path=diff_path,
        primary_export_path=vuln_export,
        secondary_export_path=patched_export,
        # Normalize and limit locally so old and new MCP servers cannot change
        # selection by truncating under a different ordering contract.
        count=None,
        min_confidence=min_confidence,
        max_similarity=1.0,
    )

    payload = parse_json_payload(raw)
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "unknown diff MCP error"))

    matched = sorted(payload.get("matched_functions", []), key=candidate_order_key)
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


def build_deterministic_diff_result_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int | None,
    min_confidence: float,
) -> "DiffCheckResult | None":
    """Build a complete DiffCheckResult deterministically from MCP tools.

    Bypasses the LLM-based Diff Check Agent entirely by constructing the result
    programmatically from MCP tool output. This guarantees that BinDiff candidates
    are passed through exactly as reported — no hallucination, no reordering.

    Returns None if the MCP tools fail or produce no candidates.
    """
    from patchpoc.tools.codeql_builder import call_tool, parse_json_payload
    from patchpoc.schemas.models import (
        CandidateFunction,
        DiffCheckResult,
        UnmatchedFunction,
    )

    # Build candidate list
    candidates_raw = build_deterministic_candidate_seed_from_mcp(
        diff_tools=diff_tools,
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
        min_confidence=min_confidence,
    )

    # Get diff summary for total_functions
    summary_tool = next(
        (t for t in diff_tools if getattr(t, "name", "") == "get_diff_summary"), None
    )
    total_functions = 0
    if summary_tool:
        try:
            raw = call_tool(summary_tool, diff_path=diff_path)
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                total_functions = payload.get("summary", {}).get("matched_functions", 0)
        except Exception as e:
            logger.debug("get_diff_summary failed: %s", e)

    # Get unmatched functions
    unmatched_tool = next(
        (t for t in diff_tools if getattr(t, "name", "") == "list_unmatched_functions"), None
    )
    unmatched_funcs: list[UnmatchedFunction] = []
    if unmatched_tool:
        try:
            raw = call_tool(
                unmatched_tool,
                diff_path=diff_path,
                primary_export_path=vuln_export,
                secondary_export_path=patched_export,
                count=count,
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                for f in payload.get("primary_unmatched", []):
                    name = f.get("name", "")
                    unmatched_funcs.append(UnmatchedFunction(
                        name=name,
                        address=f.get("address", "0x0"),
                        binary="vulnerable",
                    ))
                for f in payload.get("secondary_unmatched", []):
                    name = f.get("name", "")
                    unmatched_funcs.append(UnmatchedFunction(
                        name=name,
                        address=f.get("address", "0x0"),
                        binary="patched",
                    ))
        except Exception as e:
            logger.debug("list_unmatched_functions failed: %s", e)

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


def build_deterministic_diff_result_local(
    diff_path: Path,
    vuln_export: Path,
    patched_export: Path,
    count: int | None,
    min_confidence: float,
) -> "DiffCheckResult | None":
    """Build a DiffCheckResult by reading BinDiff files directly (no MCP).

    Fallback for when the MCP diff server is unavailable. Uses the same
    deterministic logic as the MCP path but reads files locally.
    """
    from patchpoc.schemas.models import (
        CandidateFunction,
        DiffCheckResult,
        UnmatchedFunction,
    )

    candidates_raw = build_deterministic_candidate_seed(
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
        min_confidence=min_confidence,
    )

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

    try:
        from binexport import ProgramBinExport  # type: ignore[import-not-found]
        from bindiff.file import BindiffFile  # type: ignore[import-not-found]
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Local unmatched-function discovery requires python-binexport "
            "and python-bindiff"
        ) from exc

    diff = BindiffFile(str(diff_path))
    vulnerable_program = ProgramBinExport(str(vuln_export))
    patched_program = ProgramBinExport(str(patched_export))
    vulnerable_addresses = sorted(
        set(vulnerable_program.keys()) - set(diff.primary_functions_match.keys())
    )
    patched_addresses = sorted(
        set(patched_program.keys()) - set(diff.secondary_functions_match.keys())
    )
    if count is not None:
        vulnerable_addresses = vulnerable_addresses[:count]
        patched_addresses = patched_addresses[:count]
    unmatched_functions = [
        UnmatchedFunction(
            name=vulnerable_program[address].name,
            address=hex(address),
            binary="vulnerable",
        )
        for address in vulnerable_addresses
    ] + [
        UnmatchedFunction(
            name=patched_program[address].name,
            address=hex(address),
            binary="patched",
        )
        for address in patched_addresses
    ]
    if not candidate_functions and not unmatched_functions:
        return None

    names = [c.primary_name for c in candidate_functions[:5]]
    summary_text = (
        f"Deterministic BinDiff triage (local): {len(candidate_functions)} "
        f"candidates. Top: {', '.join(names)}."
    )

    return DiffCheckResult(
        total_functions=0,
        candidate_functions=candidate_functions,
        unmatched_functions=unmatched_functions,
        summary=summary_text,
    )
