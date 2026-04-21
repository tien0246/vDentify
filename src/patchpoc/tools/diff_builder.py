"""Deterministic BinDiff candidate seeding and diff result construction.

Extracted from ``patchpoc.cli`` to keep the CLI module focused on
orchestration.  All public functions are pure helpers with no side-effects
beyond logging.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

logger = logging.getLogger("patchpoc")

COMPILER_ARTIFACT_PATTERNS = (
    r"^\..*$",
    r"^_start$",
    r"^_init$",
    r"^_fini$",
    r"^__libc_csu_.*$",
    r"^__do_global_dtors_aux$",
    r"^register_tm_clones$",
    r"^deregister_tm_clones$",
    r"^frame_dummy$",
    r"^\.plt.*$",
    r"^__x86\.get_pc_thunk.*$",
    r"^__gmon_start__$",
)


def is_compiler_artifact(function_name: str) -> bool:
    """Return True when a function name appears to be compiler/runtime scaffolding."""
    name = (function_name or "").strip().lower()
    if not name:
        return True
    return any(re.match(pattern, name) for pattern in COMPILER_ARTIFACT_PATTERNS)


def build_deterministic_candidate_seed(
    diff_path: Path,
    vuln_export: Path,
    patched_export: Path,
    count: int,
    min_confidence: float,
) -> list[dict]:
    """Build a high-recall candidate list directly from BinDiff before LLM triage."""
    try:
        from binexport import ProgramBinExport
        from bindiff.file import BindiffFile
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
        key=lambda m: (-m.confidence, m.similarity),
    )

    min_required = max(10, count // 2)

    def _extract(include_artifacts: bool) -> list[dict]:
        extracted: list[dict] = []
        seen: set[tuple[int, int]] = set()

        for match in sorted_matches:
            if match.confidence < min_confidence:
                continue
            if match.similarity >= 1.0:
                continue

            key = (match.address1, match.address2)
            if key in seen:
                continue

            try:
                primary_func = vuln_prog[match.address1]
                secondary_func = patched_prog[match.address2]
            except KeyError:
                continue

            primary_name = primary_func.name
            secondary_name = secondary_func.name

            if not include_artifacts and (
                is_compiler_artifact(primary_name)
                or is_compiler_artifact(secondary_name)
            ):
                continue

            extracted.append({
                "primary_name": primary_name,
                "primary_address": hex(match.address1),
                "secondary_name": secondary_name,
                "secondary_address": hex(match.address2),
                "similarity": match.similarity,
                "confidence": match.confidence,
            })
            seen.add(key)

            if len(extracted) >= count:
                break

        return extracted

    seeded = _extract(include_artifacts=False)

    # If strict artifact filtering is too aggressive, backfill to preserve recall.
    if len(seeded) < min_required:
        with_artifacts = _extract(include_artifacts=True)
        existing_pairs = {
            (c.get("primary_address"), c.get("secondary_address"))
            for c in seeded
        }
        for cand in with_artifacts:
            pair = (cand.get("primary_address"), cand.get("secondary_address"))
            if pair in existing_pairs:
                continue
            seeded.append(cand)
            existing_pairs.add(pair)
            if len(seeded) >= min_required:
                break

    return seeded[:count]


def build_deterministic_candidate_seed_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int,
    min_confidence: float,
) -> list[dict]:
    """Build deterministic candidates by calling the Diff MCP tool directly."""
    from patchpoc.tools.codeql_builder import call_tool, parse_json_payload

    list_tool = next((t for t in diff_tools if getattr(t, "name", "") == "list_matched_functions"), None)
    if list_tool is None:
        raise RuntimeError("list_matched_functions tool is not available")

    fetch_count = min(max(count * 20, count), 5000)

    raw = call_tool(
        list_tool,
        diff_path=diff_path,
        primary_export_path=vuln_export,
        secondary_export_path=patched_export,
        count=fetch_count,
        min_confidence=min_confidence,
    )

    payload = parse_json_payload(raw)
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "unknown diff MCP error"))

    matched = payload.get("matched_functions", [])
    matched = sorted(
        matched,
        key=lambda c: (float(c.get("similarity", 1.0)), -float(c.get("confidence", 0.0))),
    )
    cleaned: list[dict] = []
    for cand in matched:
        primary_name = cand.get("primary_name", "")
        secondary_name = cand.get("secondary_name", "")
        if is_compiler_artifact(primary_name) or is_compiler_artifact(secondary_name):
            continue
        if float(cand.get("similarity", 1.0)) >= 1.0:
            continue
        cleaned.append(cand)

    min_required = max(10, count // 2)
    if len(cleaned) < min_required:
        # Keep coverage broad when filtering is too strict.
        seen_pairs = {
            (c.get("primary_address"), c.get("secondary_address"))
            for c in cleaned
        }
        for cand in matched:
            primary_name = cand.get("primary_name", "")
            secondary_name = cand.get("secondary_name", "")
            if is_compiler_artifact(primary_name) or is_compiler_artifact(secondary_name):
                continue
            if float(cand.get("similarity", 1.0)) >= 1.0:
                continue
            pair = (cand.get("primary_address"), cand.get("secondary_address"))
            if pair in seen_pairs:
                continue
            cleaned.append(cand)
            seen_pairs.add(pair)
            if len(cleaned) >= count:
                break

    return cleaned[:count]


def build_deterministic_diff_result_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int,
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

    if not candidates_raw:
        return None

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
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                for f in payload.get("primary_unmatched", []):
                    name = f.get("name", "")
                    if not is_compiler_artifact(name):
                        unmatched_funcs.append(UnmatchedFunction(
                            name=name,
                            address=f.get("address", "0x0"),
                            binary="vulnerable",
                        ))
                for f in payload.get("secondary_unmatched", []):
                    name = f.get("name", "")
                    if not is_compiler_artifact(name):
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
    count: int,
    min_confidence: float,
) -> "DiffCheckResult | None":
    """Build a DiffCheckResult by reading BinDiff files directly (no MCP).

    Fallback for when the MCP diff server is unavailable. Uses the same
    deterministic logic as the MCP path but reads files locally.
    """
    from patchpoc.schemas.models import (
        CandidateFunction,
        DiffCheckResult,
    )

    candidates_raw = build_deterministic_candidate_seed(
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=count,
        min_confidence=min_confidence,
    )

    if not candidates_raw:
        return None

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

    names = [c.primary_name for c in candidate_functions[:5]]
    summary_text = (
        f"Deterministic BinDiff triage (local): {len(candidate_functions)} "
        f"candidates. Top: {', '.join(names)}."
    )

    return DiffCheckResult(
        total_functions=0,
        candidate_functions=candidate_functions,
        unmatched_functions=[],
        summary=summary_text,
    )
