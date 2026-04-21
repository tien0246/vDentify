#!/usr/bin/env python3
"""PatchPOC - Multi-agent binary patch analysis for vulnerability discovery.

Main entry point that orchestrates:
1. Docker preprocessing (IDA + BinExport + BinDiff + TRAP + CodeQL)
2. MCP server startup
3. CrewAI multi-agent analysis
"""

import argparse
import json
import logging
import re
import subprocess
import sys
import textwrap
import time
from pathlib import Path

logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
# Keep patchpoc at INFO; everything else stays at ERROR
logging.getLogger("patchpoc").setLevel(logging.INFO)
logger = logging.getLogger("patchpoc")

_COMPILER_ARTIFACT_PATTERNS = (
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


def _is_compiler_artifact(function_name: str) -> bool:
    """Return True when a function name appears to be compiler/runtime scaffolding."""
    name = (function_name or "").strip().lower()
    if not name:
        return True
    return any(re.match(pattern, name) for pattern in _COMPILER_ARTIFACT_PATTERNS)


# Regex for normalizing decompiled code before comparison.
# Strips hex addresses and numeric literals that differ only due to relocation.
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{4,16}\b")
_WHITESPACE_RE = re.compile(r"[ \t]+")


def _normalize_decompiled(code: str) -> str:
    """Normalize decompiled code for semantic comparison.

    Strips hex addresses, collapses whitespace, and removes blank lines so
    that two decompilations differing only in relocation offsets or
    formatting are treated as identical.
    """
    text = _HEX_ADDR_RE.sub("ADDR", code)
    lines = []
    for line in text.splitlines():
        line = _WHITESPACE_RE.sub(" ", line).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def _call_tool(tool, **kwargs):
    """Call an MCP tool with INFO logging of tool name and arguments."""
    name = getattr(tool, "name", type(tool).__name__)
    # Abbreviate long arg values for readability
    log_args = {}
    for k, v in kwargs.items():
        s = str(v)
        log_args[k] = s if len(s) <= 120 else s[:117] + "..."
    logger.info("MCP call: %s(%s)", name, ", ".join(f"{k}={v}" for k, v in log_args.items()))
    return tool.run(**kwargs)


def _parse_json_payload(raw: object) -> dict:
    """Parse JSON payloads returned by MCP/CrewAI tools.

    Some tool adapters return the JSON body wrapped in extra text or fenced code
    blocks. This helper extracts the first valid JSON object from the payload.
    """
    if isinstance(raw, dict):
        return raw

    if hasattr(raw, "content"):
        return _parse_json_payload(getattr(raw, "content"))

    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                return _parse_json_payload(item)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        raise ValueError("Unable to parse JSON payload from tool output list")

    if not isinstance(raw, str):
        raise TypeError(f"Unsupported JSON payload type: {type(raw)!r}")

    text = raw.strip()
    if not text:
        raise ValueError("Empty JSON payload")

    try:
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("Expected JSON object payload")
        return payload
    except (TypeError, ValueError, json.JSONDecodeError):
        pass

    fence_match = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fence_match:
        return _parse_json_payload(fence_match.group(1))

    decoder = json.JSONDecoder()
    for idx, char in enumerate(text):
        if char not in "{[":
            continue
        try:
            payload, _ = decoder.raw_decode(text[idx:])
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload

    raise ValueError(
        f"Unable to locate JSON object in tool output ({len(text)} chars): "
        f"{text[:500]}"
    )


def _build_deterministic_candidate_seed(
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
                _is_compiler_artifact(primary_name)
                or _is_compiler_artifact(secondary_name)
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


def _to_mcp_path(host_path: Path, output_dir: Path) -> str:
    """Translate a host output path to the MCP container-visible /data/output path."""
    resolved_host = host_path.resolve()
    resolved_output = output_dir.resolve()

    try:
        rel = resolved_host.relative_to(resolved_output)
    except ValueError:
        return str(resolved_host)

    return str(Path("/data/output") / rel)


def _build_deterministic_candidate_seed_from_mcp(
    diff_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    count: int,
    min_confidence: float,
) -> list[dict]:
    """Build deterministic candidates by calling the Diff MCP tool directly."""
    list_tool = next((t for t in diff_tools if getattr(t, "name", "") == "list_matched_functions"), None)
    if list_tool is None:
        raise RuntimeError("list_matched_functions tool is not available")

    fetch_count = min(max(count * 20, count), 5000)

    raw = _call_tool(
        list_tool,
        diff_path=diff_path,
        primary_export_path=vuln_export,
        secondary_export_path=patched_export,
        count=fetch_count,
        min_confidence=min_confidence,
    )

    payload = _parse_json_payload(raw)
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
        if _is_compiler_artifact(primary_name) or _is_compiler_artifact(secondary_name):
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
            if _is_compiler_artifact(primary_name) or _is_compiler_artifact(secondary_name):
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


def _build_deterministic_diff_result_from_mcp(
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
    from patchpoc.schemas.models import (
        CandidateFunction,
        DiffCheckResult,
        UnmatchedFunction,
    )

    # Build candidate list
    candidates_raw = _build_deterministic_candidate_seed_from_mcp(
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
            raw = _call_tool(summary_tool, diff_path=diff_path)
            payload = _parse_json_payload(raw)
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
            raw = _call_tool(
                unmatched_tool,
                diff_path=diff_path,
                primary_export_path=vuln_export,
                secondary_export_path=patched_export,
            )
            payload = _parse_json_payload(raw)
            if payload.get("status") == "success":
                for f in payload.get("primary_unmatched", []):
                    name = f.get("name", "")
                    if not _is_compiler_artifact(name):
                        unmatched_funcs.append(UnmatchedFunction(
                            name=name,
                            address=f.get("address", "0x0"),
                            binary="vulnerable",
                        ))
                for f in payload.get("secondary_unmatched", []):
                    name = f.get("name", "")
                    if not _is_compiler_artifact(name):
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


def _build_deterministic_diff_result_local(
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

    candidates_raw = _build_deterministic_candidate_seed(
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


# ── Single-function CodeQL query (extracted for reuse) ──────────────


def _query_single_function(
    get_ctx_tool,
    trace_callers_tool,
    trace_callees_tool,
    vuln_db: str,
    patched_db: str,
    primary_name: str,
    primary_addr: str = "",
    secondary_name: str = "",
    secondary_addr: str = "",
) -> "FunctionContext | None":
    """Query CodeQL databases for a single function's context.

    Returns a FunctionContext if meaningful code was found in at least one
    database and the decompiled code differs between versions.  Returns
    None when the function should be skipped (no code, or identical code).
    """
    from patchpoc.schemas.models import FunctionContext

    vuln_code = ""
    vuln_callers: list[str] = []
    vuln_callees: list[str] = []
    vuln_strings: list[str] = []
    patched_code = ""

    # Query vulnerable database
    for lookup in [primary_name, primary_addr]:
        if not lookup:
            continue
        try:
            raw = _call_tool(
                get_ctx_tool,
                database_path=vuln_db,
                function_name_or_address=lookup,
            )
            payload = _parse_json_payload(raw)
            if payload.get("status") == "success":
                ctx = payload.get("context", {})
                vuln_code = _extract_decompiled_code(ctx.get("decompiled_code", ""))
                vuln_callers = _extract_names_from_table(ctx.get("callers", ""))
                vuln_callees = _extract_names_from_table(ctx.get("callees", ""))
                vuln_strings = _extract_strings_from_table(ctx.get("strings", ""))
                if vuln_code:
                    break
        except Exception as e:
            logger.debug("CodeQL vuln query failed for %s: %s", lookup, e)

    # Query patched database
    patched_callers: list[str] = []
    patched_callees: list[str] = []
    patched_strings: list[str] = []
    for lookup in [secondary_name, secondary_addr, primary_name]:
        if not lookup:
            continue
        try:
            raw = _call_tool(
                get_ctx_tool,
                database_path=patched_db,
                function_name_or_address=lookup,
            )
            payload = _parse_json_payload(raw)
            if payload.get("status") == "success":
                ctx = payload.get("context", {})
                patched_code = _extract_decompiled_code(ctx.get("decompiled_code", ""))
                patched_callers = _extract_names_from_table(ctx.get("callers", ""))
                patched_callees = _extract_names_from_table(ctx.get("callees", ""))
                patched_strings = _extract_strings_from_table(ctx.get("strings", ""))
                if patched_code:
                    break
        except Exception as e:
            logger.debug("CodeQL patched query failed for %s: %s", lookup, e)

    if not vuln_code and not patched_code:
        logger.debug("No decompiled code for %s — skipping", primary_name)
        return None

    if vuln_code and patched_code:
        if _normalize_decompiled(vuln_code) == _normalize_decompiled(patched_code):
            logger.debug("Identical normalized code for %s — skipping", primary_name)
            return None

    MAX_CODE_CHARS = 8000
    if len(vuln_code) > MAX_CODE_CHARS:
        vuln_code = vuln_code[:MAX_CODE_CHARS] + "\n// ... truncated ..."
    if len(patched_code) > MAX_CODE_CHARS:
        patched_code = patched_code[:MAX_CODE_CHARS] + "\n// ... truncated ..."

    # Compute unified diff
    code_diff = ""
    if vuln_code and patched_code:
        import difflib
        diff_lines = list(difflib.unified_diff(
            vuln_code.splitlines(keepends=True),
            patched_code.splitlines(keepends=True),
            fromfile=f"vuln/{primary_name}",
            tofile=f"patched/{primary_name}",
            lineterm="",
        ))
        code_diff = "\n".join(diff_lines)

    # Trace call chains
    caller_chain, callee_chain = _trace_call_chains(
        trace_callers_tool=trace_callers_tool,
        trace_callees_tool=trace_callees_tool,
        database_path=vuln_db,
        function_name=primary_name,
        function_address=primary_addr,
    )

    fc = FunctionContext(
        function_name=primary_name,
        address=primary_addr or "unknown",
        vuln_decompiled_code=vuln_code or "(not available)",
        patched_decompiled_code=patched_code or "(not available)",
        callers=vuln_callers,
        callees=vuln_callees,
        string_references=vuln_strings,
        caller_chain=caller_chain,
        callee_chain=callee_chain,
        code_diff=code_diff,
    )
    logger.info(
        "CodeQL context: %s — vuln=%d chars, patched=%d chars, "
        "callers=%d, callees=%d",
        primary_name, len(vuln_code), len(patched_code),
        len(vuln_callers), len(vuln_callees),
    )
    return fc


# ── Recursive discovery: find related functions from findings ───────


def _discover_related_functions(
    function_contexts: list,
    code_analysis: object | None,
    visited: set[str],
) -> list[dict]:
    """Discover new candidate functions from existing analysis results.

    Examines callers, callees, and diff-added calls of already-analyzed
    functions to find related functions that should also be audited.

    Returns a list of candidate dicts (with primary_name) that haven't
    been visited yet.
    """
    discovered: dict[str, dict] = {}  # name → candidate dict

    for fc in function_contexts:
        fname = fc.function_name

        # 1. Direct callers/callees of patched functions
        for caller in getattr(fc, "callers", []):
            if caller and caller not in visited and not _is_compiler_artifact(caller):
                discovered[caller] = {"primary_name": caller, "primary_address": "",
                                      "secondary_name": caller, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"caller of {fname}"}

        for callee in getattr(fc, "callees", []):
            if callee and callee not in visited and not _is_compiler_artifact(callee):
                discovered[callee] = {"primary_name": callee, "primary_address": "",
                                      "secondary_name": callee, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"callee of {fname}"}

        # 2. Functions from traced call chains (entry points & sinks)
        for chain_str in getattr(fc, "caller_chain", [])[:3]:
            for part in chain_str.split(" → "):
                part = part.strip()
                if part and part not in visited and not _is_compiler_artifact(part):
                    discovered.setdefault(part, {
                        "primary_name": part, "primary_address": "",
                        "secondary_name": part, "secondary_address": "",
                        "similarity": 0.0, "confidence": 0.0,
                        "_discovered_via": f"call chain of {fname}",
                    })

    # 3. Functions added/removed in code diffs (from code analysis)
    if code_analysis is not None:
        for change in getattr(code_analysis, "changes", []):
            desc = getattr(change, "change_description", "")
            # Extract "Added calls: func1, func2" from description
            for line in desc.split("\n"):
                if line.startswith("Added calls:") or line.startswith("Removed calls:"):
                    calls_str = line.split(":", 1)[1].strip()
                    for call_name in calls_str.split(","):
                        call_name = call_name.strip()
                        if (call_name and call_name not in visited
                                and not _is_compiler_artifact(call_name)):
                            discovered.setdefault(call_name, {
                                "primary_name": call_name, "primary_address": "",
                                "secondary_name": call_name, "secondary_address": "",
                                "similarity": 0.0, "confidence": 0.0,
                                "_discovered_via": f"diff-call in {getattr(change, 'function_name', '?')}",
                            })

    result = list(discovered.values())
    logger.info(
        "Recursive discovery: found %d new candidate functions", len(result),
    )
    return result


def _build_deterministic_codeql_context(
    binql_tools: list,
    vuln_db: str,
    patched_db: str,
    candidate_functions: list,
    cve_tools: list | None = None,
    cve_id: str | None = None,
) -> "CodeQLQueryResult | None":
    """Build CodeQLQueryResult deterministically by querying both CodeQL databases.

    For each candidate function, queries get_function_context on both the
    vulnerable and patched databases to retrieve decompiled code, callers,
    callees, and string references. Then uses trace_callers/trace_callees
    to build full call chains. Finally resolves feature context via web search.

    Returns None if tools are unavailable or produce no results.
    """
    from patchpoc.schemas.models import CodeQLQueryResult

    get_ctx_tool = next(
        (t for t in binql_tools if getattr(t, "name", "") == "get_function_context"),
        None,
    )
    if get_ctx_tool is None:
        logger.warning("get_function_context tool not available for deterministic CodeQL")
        return None

    trace_callers_tool = next(
        (t for t in binql_tools if getattr(t, "name", "") == "trace_callers"),
        None,
    )
    trace_callees_tool = next(
        (t for t in binql_tools if getattr(t, "name", "") == "trace_callees"),
        None,
    )

    function_contexts = _query_candidate_batch(
        get_ctx_tool=get_ctx_tool,
        trace_callers_tool=trace_callers_tool,
        trace_callees_tool=trace_callees_tool,
        vuln_db=vuln_db,
        patched_db=patched_db,
        candidate_functions=candidate_functions,
    )

    if not function_contexts:
        return None

    # Resolve feature context for each function using web search grounding
    feature_map = _resolve_feature_contexts_batch(
        function_contexts=function_contexts,
        cve_tools=cve_tools,
        cve_id=cve_id,
    )
    for fc in function_contexts:
        if fc.function_name in feature_map:
            fc.feature_context = feature_map[fc.function_name]

    return CodeQLQueryResult(function_contexts=function_contexts)


def _query_candidate_batch(
    get_ctx_tool,
    trace_callers_tool,
    trace_callees_tool,
    vuln_db: str,
    patched_db: str,
    candidate_functions: list,
) -> list:
    """Query CodeQL for a batch of candidate functions, returning FunctionContexts."""
    from patchpoc.schemas.models import FunctionContext  # noqa: F811

    results: list[FunctionContext] = []
    for cand in candidate_functions:
        primary_name = getattr(cand, "primary_name", None) or cand.get("primary_name", "")
        primary_addr = getattr(cand, "primary_address", None) or cand.get("primary_address", "")
        secondary_name = getattr(cand, "secondary_name", None) or cand.get("secondary_name", "")
        secondary_addr = getattr(cand, "secondary_address", None) or cand.get("secondary_address", "")

        fc = _query_single_function(
            get_ctx_tool=get_ctx_tool,
            trace_callers_tool=trace_callers_tool,
            trace_callees_tool=trace_callees_tool,
            vuln_db=vuln_db,
            patched_db=patched_db,
            primary_name=primary_name,
            primary_addr=primary_addr,
            secondary_name=secondary_name,
            secondary_addr=secondary_addr,
        )
        if fc is not None:
            results.append(fc)
    return results


# ── Known source / sink functions for call chain ranking ────────────

# Entry points where attacker-controlled input enters the binary.
# These are used to rank caller chains — chains starting from a known
# source are more exploitable.
KNOWN_SOURCES: set[str] = {
    # Network/IO (generic POSIX/C)
    "recv", "recvfrom", "recvmsg", "read", "fread", "fgets", "gets",
    "readv", "pread", "pread64", "getline", "getdelim",
    # HTTP/API
    "ngx_http_read_client_request_body", "curl_easy_perform",
    # General entry points
    "main", "_start", "processInput", "handleRequest", "parseRequest",
}

# Dangerous operations where tainted data can cause exploitable behavior.
KNOWN_SINKS: set[str] = {
    # Memory corruption
    "memcpy", "memmove", "strcpy", "strncpy", "strcat", "strncat",
    "sprintf", "snprintf", "vsprintf", "vsnprintf",
    "malloc", "calloc", "realloc", "free", "kfree",
    # Execution
    "system", "exec", "execve", "execvp", "popen", "dlopen",
    # File operations
    "fopen", "open", "write", "fwrite", "rename", "unlink",
    # Format string
    "printf", "fprintf", "syslog",
}

# Feature context is resolved dynamically via web search — no static map.
# This ensures the pipeline works for ANY binary, not just specific targets.


def _resolve_feature_context(
    function_name: str,
    caller_chain: list[str],
    callee_chain: list[str],
    cve_tools: list | None,
    cve_id: str | None = None,
) -> str:
    """Map a function and its call chains to application feature context.

    Uses web search and CVE enrichment to dynamically discover what
    application feature a function belongs to.  No hardcoded binary-
    specific knowledge is used — works for any target.

    Strategy:
    1. Use web_search to research the function and its chain members
    2. Fall back to CVE detail description if available

    Returns a human-readable feature context string.
    """
    parts: list[str] = []

    # Collect chain function names for search context
    chain_funcs: list[str] = []
    for chain_str in caller_chain[:3]:
        chain_funcs.extend(p.strip() for p in chain_str.split(" → "))
    for chain_str in callee_chain[:3]:
        chain_funcs.extend(p.strip() for p in chain_str.split(" → "))

    # Use web search to discover function purpose dynamically
    if cve_tools:
        web_search_tool = next(
            (t for t in cve_tools if getattr(t, "name", "") == "web_search"),
            None,
        )
        if web_search_tool:
            search_terms = [function_name]
            if cve_id:
                search_terms.append(cve_id)
            for fn in chain_funcs[:3]:
                if fn != function_name and fn not in ("main", "_start"):
                    search_terms.append(fn)
                    break

            query = " ".join(search_terms) + " function source code"
            try:
                raw = _call_tool(web_search_tool, query=query, max_results=3)
                payload = _parse_json_payload(raw)
                if payload.get("status") == "success":
                    for r in payload.get("results", []):
                        snippet = r.get("snippet", "")
                        title = r.get("title", "")
                        if snippet:
                            parts.append(f"Web: {title} — {snippet[:200]}")
                            break
            except Exception as e:
                logger.warning("Web search for feature context failed for %s: %s", function_name, e)

    # Fall back to CVE-based feature context
    if not parts and cve_id and cve_tools:
        cve_detail_tool = next(
            (t for t in cve_tools if getattr(t, "name", "") == "get_cve_detail"),
            None,
        )
        if cve_detail_tool:
            try:
                raw = _call_tool(cve_detail_tool, cve_id=cve_id)
                payload = _parse_json_payload(raw)
                if payload.get("status") == "success":
                    desc = payload.get("description", "")
                    if desc:
                        parts.append(f"CVE context: {desc[:300]}")
            except Exception as e:
                logger.warning("CVE detail fetch for feature context failed (%s): %s", cve_id, e)

    if not parts:
        return ""

    return "; ".join(parts[:5])


def _resolve_feature_contexts_batch(
    function_contexts: list,
    cve_tools: list | None,
    cve_id: str | None = None,
) -> dict[str, str]:
    """Resolve feature context for multiple functions at once.

    Returns a dict mapping function_name → feature_context string.
    Batches web searches to minimize API calls.
    """
    results: dict[str, str] = {}

    for fc in function_contexts:
        name = getattr(fc, "function_name", "")
        caller_chain = getattr(fc, "caller_chain", [])
        callee_chain = getattr(fc, "callee_chain", [])

        ctx = _resolve_feature_context(
            function_name=name,
            caller_chain=caller_chain,
            callee_chain=callee_chain,
            cve_tools=cve_tools,
            cve_id=cve_id,
        )
        if ctx:
            results[name] = ctx
            logger.info("Feature context for %s: %s", name, ctx[:100])

    return results


def _trace_call_chains(
    trace_callers_tool: object | None,
    trace_callees_tool: object | None,
    database_path: str,
    function_name: str,
    function_address: str,
    caller_depth: int = 5,
    callee_depth: int = 3,
) -> tuple[list[str], list[str]]:
    """Trace caller and callee chains for a function via BinQL MCP tools.

    Returns two lists of serialized chain representations:
      - caller_chain: list of "source → ... → target" strings (upstream)
      - callee_chain: list of "target → ... → sink" strings (downstream)

    Chains are ranked: those containing known source/sink functions appear first.
    """
    caller_chains: list[str] = []
    callee_chains: list[str] = []

    lookup = function_name or function_address

    # Trace callers (upstream)
    if trace_callers_tool and lookup:
        try:
            raw = _call_tool(
                trace_callers_tool,
                database_path=database_path,
                function_name_or_address=lookup,
                max_depth=caller_depth,
            )
            payload = _parse_json_payload(raw)
            if payload.get("status") == "success":
                raw_chains = payload.get("chains", [])
                caller_chains = _rank_chains(raw_chains, direction="callers")
                logger.info(
                    "Traced %d caller chains for %s (from %d raw)",
                    len(caller_chains), function_name, len(raw_chains),
                )
        except Exception as e:
            logger.debug("trace_callers failed for %s: %s", function_name, e)

    # Trace callees (downstream)
    if trace_callees_tool and lookup:
        try:
            raw = _call_tool(
                trace_callees_tool,
                database_path=database_path,
                function_name_or_address=lookup,
                max_depth=callee_depth,
            )
            payload = _parse_json_payload(raw)
            if payload.get("status") == "success":
                raw_chains = payload.get("chains", [])
                callee_chains = _rank_chains(raw_chains, direction="callees")
                logger.info(
                    "Traced %d callee chains for %s (from %d raw)",
                    len(callee_chains), function_name, len(raw_chains),
                )
        except Exception as e:
            logger.debug("trace_callees failed for %s: %s", function_name, e)

    return caller_chains, callee_chains


def _rank_chains(
    raw_chains: list[list[str]],
    direction: str,
    max_chains: int = 20,
) -> list[str]:
    """Rank and format call chains by security relevance.

    Chains containing known source/sink functions are ranked higher.
    Returns formatted strings like "recv → parse_cmd → target_func".
    """
    if not raw_chains:
        return []

    # Deduplicate chains (same sequence of functions)
    seen: set[tuple[str, ...]] = set()
    unique: list[list[str]] = []
    for chain in raw_chains:
        key = tuple(chain)
        if key not in seen:
            seen.add(key)
            unique.append(chain)

    # Score chains: higher = more security-relevant
    def _score(chain: list[str]) -> tuple[int, int, int]:
        has_source = any(fn in KNOWN_SOURCES for fn in chain)
        has_sink = any(fn in KNOWN_SINKS for fn in chain)
        # Prefer chains with known endpoints, then shorter chains
        return (
            -(has_source + has_sink),  # more known endpoints = better (negative for ascending sort)
            len(chain),  # shorter = better
            0,
        )

    unique.sort(key=_score)

    # Format as arrow-separated strings, capped at max_chains
    formatted: list[str] = []
    for chain in unique[:max_chains]:
        formatted.append(" → ".join(chain))

    return formatted


def _pick_best_chain(
    chain_strings: list[str],
    direction: str,
) -> list[str] | None:
    """Pick the most security-relevant chain from a list of formatted chain strings.

    For ``callers``: prefers chains starting from a known source function.
    For ``callees``: prefers chains ending at a known sink function.

    Returns the chain as a list of function names, or None if no chains exist.
    """
    if not chain_strings:
        return None

    best: list[str] | None = None
    best_score = -1

    for chain_str in chain_strings:
        parts = [p.strip() for p in chain_str.split(" → ")]
        if not parts:
            continue

        score = 0
        if direction == "callers":
            if parts[0] in KNOWN_SOURCES:
                score += 10
            # Bonus for having any known source anywhere
            if any(fn in KNOWN_SOURCES for fn in parts):
                score += 3
        else:
            if parts[-1] in KNOWN_SINKS:
                score += 10
            if any(fn in KNOWN_SINKS for fn in parts):
                score += 3

        # Prefer shorter chains (more direct attack paths)
        score -= len(parts)

        if score > best_score or best is None:
            best_score = score
            best = parts

    return best


def _build_deterministic_code_analysis(
    codeql_result: "CodeQLQueryResult",
) -> "CodeAnalysisResult | None":
    """Build CodeAnalysisResult deterministically from CodeQL context diffs.

    For each function with different vuln/patched code, creates a CodeChange
    entry describing the difference. This eliminates the need for the LLM
    to parse and compare decompiled code itself.

    Returns None if no changes were found.
    """
    from patchpoc.schemas.models import CodeAnalysisResult, CodeChange

    changes: list[CodeChange] = []

    for ctx in codeql_result.function_contexts:
        vuln = ctx.vuln_decompiled_code
        patched = ctx.patched_decompiled_code

        if vuln == "(not available)" and patched == "(not available)":
            continue
        if vuln.strip() == patched.strip():
            # Double-check with normalization in case only addresses differ
            if _normalize_decompiled(vuln) == _normalize_decompiled(patched):
                continue

        # Compute what was added and removed
        vuln_lines = set(vuln.splitlines()) if vuln else set()
        patched_lines = set(patched.splitlines()) if patched else set()
        added_lines = patched_lines - vuln_lines
        removed_lines = vuln_lines - patched_lines

        # Build a descriptive summary of the changes
        added_calls = []
        removed_calls = []
        for line in added_lines:
            stripped = line.strip()
            # Detect function calls
            if "(" in stripped and ")" in stripped and not stripped.startswith("//"):
                # Extract the function name
                idx = stripped.find("(")
                prefix = stripped[:idx].strip()
                parts = prefix.split()
                if parts:
                    call_name = parts[-1].lstrip("*&")
                    if call_name and not call_name.startswith("{"):
                        added_calls.append(call_name)

        for line in removed_lines:
            stripped = line.strip()
            if "(" in stripped and ")" in stripped and not stripped.startswith("//"):
                idx = stripped.find("(")
                prefix = stripped[:idx].strip()
                parts = prefix.split()
                if parts:
                    call_name = parts[-1].lstrip("*&")
                    if call_name and not call_name.startswith("{"):
                        removed_calls.append(call_name)

        # Classify security relevance based on patterns
        is_security = False
        reasoning_parts = []

        # General memory safety functions (generic C/POSIX only)
        safety_funcs = {
            # C stdlib memory
            "realloc", "malloc", "calloc", "free",
            "memset", "memcpy", "memmove",
            # C string safety
            "strncpy", "strncat", "snprintf", "strlcpy", "strlcat",
            # POSIX / Linux
            "mmap", "munmap", "mremap", "mprotect",
            "close", "fclose", "shutdown",
        }
        uaf_patterns = [
            "free(", "kfree(", "release(", "unref(", "deref(",
            "put(", "drop(", "destroy(", "dispose(",
        ]
        bounds_patterns = [
            "if (", "assert(", "check(", "guard(",
            "BUG_ON(", "WARN_ON(", "VERIFY(",
        ]
        stack_patterns = [
            "stack", "Stack",
        ]
        # Broad patterns for common vulnerability classes
        auth_patterns = [
            "auth", "login", "password", "credential", "token",
            "session", "permit", "deny", "privilege", "role",
        ]
        crypto_patterns = [
            "encrypt", "decrypt", "hash", "hmac", "sign", "verify",
            "random", "nonce", "iv", "salt", "key", "cipher",
        ]
        input_patterns = [
            "parse", "decode", "deserialize", "unmarshal",
            "scanf", "sscanf", "atoi", "strtol", "strtoul",
        ]

        # Check if patch modifies stack/object management
        if any(p in ctx.code_diff for p in stack_patterns):
            is_security = True
            reasoning_parts.append(
                "Patch modifies stack or object management behavior"
            )

        if any(f in added_calls for f in safety_funcs):
            is_security = True
            reasoning_parts.append(
                f"Patch adds safety function calls: {[f for f in added_calls if f in safety_funcs]}"
            )

        # Check for bounds/null checks added
        for line in added_lines:
            s = line.strip()
            if any(p in s for p in bounds_patterns):
                is_security = True
                reasoning_parts.append(f"Patch adds guard/check: {s[:100]}")
                break

        # Check for new variable assignments before function calls (anchoring)
        new_assignments = [l for l in added_lines
                          if "=" in l and not l.strip().startswith("//")]
        if new_assignments and added_calls:
            is_security = True
            reasoning_parts.append(
                "Patch adds new variable assignments before function calls"
            )

        # UAF patterns in removed lines (removed dangerous frees)
        diff_text = ctx.code_diff.lower() if ctx.code_diff else ""
        for pat in uaf_patterns:
            if pat in diff_text:
                is_security = True
                reasoning_parts.append(
                    f"Patch modifies memory lifecycle operation ({pat.rstrip('(')})"
                )
                break

        # Auth/privilege changes
        if any(p in diff_text for p in auth_patterns):
            is_security = True
            reasoning_parts.append(
                "Patch modifies authentication/authorization logic"
            )

        # Crypto changes
        if any(p in diff_text for p in crypto_patterns):
            is_security = True
            reasoning_parts.append(
                "Patch modifies cryptographic operations"
            )

        # Input validation changes
        if any(p in diff_text for p in input_patterns):
            is_security = True
            reasoning_parts.append(
                "Patch modifies input parsing/validation logic"
            )

        # Build change description
        desc_parts = []
        if added_calls:
            desc_parts.append(f"Added calls: {', '.join(sorted(set(added_calls)))}")
        if removed_calls:
            desc_parts.append(f"Removed calls: {', '.join(sorted(set(removed_calls)))}")
        desc_parts.append(f"Lines added: {len(added_lines)}, removed: {len(removed_lines)}")

        if ctx.code_diff:
            desc_parts.append(f"\nUnified diff:\n{ctx.code_diff}")

        if not reasoning_parts:
            reasoning_parts.append(
                "Change modifies function behavior but security relevance "
                "requires further analysis of the specific modifications"
            )

        change = CodeChange(
            function_name=ctx.function_name,
            change_description="\n".join(desc_parts),
            is_security_relevant=is_security,
            reasoning="; ".join(reasoning_parts),
            needs_more_context=False,
            additional_functions_needed=[],
        )
        changes.append(change)
        logger.info(
            "Code analysis: %s — security_relevant=%s, added_calls=%s",
            ctx.function_name, is_security, added_calls,
        )

    if not changes:
        return None

    return CodeAnalysisResult(changes=changes)


def _build_deterministic_vuln_analysis(
    code_analysis: "CodeAnalysisResult",
    codeql_result: "CodeQLQueryResult",
    cve_id: str | None = None,
) -> "VulnAnalysisResult | None":
    """Build VulnAnalysisResult deterministically from code analysis and CodeQL context.

    Maps ALL code changes to vulnerability findings using pattern matching on
    change descriptions and code diffs. Findings are assigned tiered confidence:
      - 0.8: security-relevant + CWE pattern match (strong evidence)
      - 0.6: security-relevant only (heuristic evidence)
      - 0.5: CWE pattern match only (keyword evidence)
      - 0.3: neither (informational — included for complete audit coverage)

    Returns None if no changes exist at all.
    """
    from patchpoc.schemas.models import (
        SeverityLevel,
        VulnAnalysisResult,
        VulnerabilityFinding,
    )

    # Build a lookup from function name → FunctionContext
    ctx_by_name = {
        fc.function_name: fc for fc in codeql_result.function_contexts
    }

    # CWE pattern matching based on code change keywords
    CWE_PATTERNS: list[tuple[list[str], str, str, float]] = [
        # (keywords, cwe_id, vuln_type, base_cvss)
        (["free", "kfree", "release", "unref", "deref", "use-after-free", "UAF"],
         "CWE-416", "Use-After-Free", 7.5),
        (["stack", "growstack", "anchor", "GC", "garbage", "collect"],
         "CWE-416", "Use-After-Free", 7.5),
        (["out-of-bounds", "OOB", "array index", "subscript"],
         "CWE-125", "Out-of-bounds Read", 7.5),
        (["overflow", "bounds", "MAX_SIZE", "buffer", "memcpy", "strcpy", "strcat"],
         "CWE-120", "Buffer Overflow", 8.1),
        (["integer", "overflow", "underflow", "truncat", "signedness", "wrap"],
         "CWE-190", "Integer Overflow", 7.0),
        (["null", "NULL", "nullptr", "dereference", "nil check"],
         "CWE-476", "NULL Pointer Dereference", 5.5),
        (["inject", "command", "system(", "exec(", "popen(", "eval("],
         "CWE-78", "Command Injection", 9.8),
        (["sql", "query", "SELECT", "INSERT", "UPDATE", "DELETE"],
         "CWE-89", "SQL Injection", 9.8),
        (["path", "traversal", "directory", "../", "..\\"],
         "CWE-22", "Path Traversal", 7.5),
        (["format", "printf", "sprintf", "%s", "%n"],
         "CWE-134", "Format String", 7.5),
        (["double-free", "double free"],
         "CWE-415", "Double Free", 7.5),
        (["race", "TOCTOU", "concurrent", "lock", "mutex", "atomic"],
         "CWE-362", "Race Condition", 5.9),
        (["memset", "zero", "clear", "wipe", "scrub"],
         "CWE-416", "Use-After-Free", 5.5),
        (["auth", "login", "password", "credential", "bypass", "privilege"],
         "CWE-287", "Improper Authentication", 8.1),
        (["permission", "access control", "ACL", "authorize", "forbidden"],
         "CWE-862", "Missing Authorization", 7.5),
        (["encrypt", "decrypt", "cipher", "HMAC", "hash", "random", "nonce"],
         "CWE-327", "Broken Cryptography", 7.5),
        (["deserialization", "unmarshal", "pickle", "unserialize", "yaml.load"],
         "CWE-502", "Deserialization", 8.1),
        (["SSRF", "curl", "request", "url", "redirect", "proxy", "fetch"],
         "CWE-918", "Server-Side Request Forgery", 7.5),
        (["type confus", "type_check", "typeof", "instanceof", "cast"],
         "CWE-843", "Type Confusion", 7.5),
        (["uninitialized", "uninit", "use before init"],
         "CWE-908", "Uninitialized Memory", 5.5),
        (["leak", "disclosure", "expose", "sensitive"],
         "CWE-200", "Information Exposure", 5.3),
    ]

    findings: list[VulnerabilityFinding] = []

    for change in code_analysis.changes:
        # Tiered confidence: security-relevant changes get higher confidence
        is_sec = change.is_security_relevant

        # Get function context for this change
        fc = ctx_by_name.get(change.function_name)

        # Pattern-match to determine CWE
        matched_cwe = "CWE-1000"  # generic weakness
        matched_type = "Unclassified Patch Change"
        base_cvss = 3.0  # low default for non-pattern-matched changes
        cwe_matched = False

        combined_text = (
            f"{change.change_description} {change.reasoning} "
            f"{getattr(fc, 'code_diff', '') if fc else ''}"
        ).lower()

        for keywords, cwe, vuln_type, cvss in CWE_PATTERNS:
            if any(kw.lower() in combined_text for kw in keywords):
                matched_cwe = cwe
                matched_type = vuln_type
                base_cvss = cvss
                cwe_matched = True
                break

        # Tiered confidence based on evidence strength:
        #   is_security_relevant + CWE match  → 0.8 (high)
        #   is_security_relevant only          → 0.6 (medium)
        #   CWE match only                     → 0.5 (moderate)
        #   neither                            → 0.3 (informational)
        if is_sec and cwe_matched:
            confidence = 0.8
        elif is_sec:
            confidence = 0.6
        elif cwe_matched:
            confidence = 0.5
        else:
            confidence = 0.3

        # Determine severity from CVSS
        if base_cvss >= 9.0:
            severity = SeverityLevel.CRITICAL
        elif base_cvss >= 7.0:
            severity = SeverityLevel.HIGH
        elif base_cvss >= 4.0:
            severity = SeverityLevel.MEDIUM
        else:
            severity = SeverityLevel.LOW

        # Build root cause from the change analysis
        root_cause = change.reasoning
        if len(root_cause) < 10:
            root_cause = f"Security-relevant change in {change.function_name}: {change.change_description[:200]}"

        # Extract source/sink and best call chain from traced chains
        source_func = None
        sink_func = None
        call_chain: list[str] = []
        if fc:
            # Use traced caller chains to find the best source → target path
            best_caller_chain = _pick_best_chain(
                fc.caller_chain, direction="callers"
            )
            # Use traced callee chains to find the best target → sink path
            best_callee_chain = _pick_best_chain(
                fc.callee_chain, direction="callees"
            )

            if best_caller_chain:
                source_func = best_caller_chain[0]
                call_chain = list(best_caller_chain)
                # Extend with callee chain (skip duplicate target)
                if best_callee_chain and len(best_callee_chain) > 1:
                    call_chain.extend(best_callee_chain[1:])
                    sink_func = best_callee_chain[-1]
            elif best_callee_chain:
                call_chain = list(best_callee_chain)
                sink_func = best_callee_chain[-1]
            else:
                # Fallback to direct callers/callees
                if fc.callers:
                    source_func = fc.callers[0]
                if fc.callees:
                    sink_func = fc.callees[0]
                if source_func:
                    call_chain = [source_func, change.function_name]
                    if sink_func:
                        call_chain.append(sink_func)

        # Build attack vectors from call chains
        attack_vectors = [f"Exploit {matched_type.lower()} in {change.function_name}"]
        if fc and fc.caller_chain:
            # Add source-to-target attack vectors for each unique source entry point
            seen_sources: set[str] = set()
            for chain_str in fc.caller_chain[:5]:
                parts = chain_str.split(" → ")
                if parts and parts[0] not in seen_sources:
                    seen_sources.add(parts[0])
                    attack_vectors.append(
                        f"Reachable from {parts[0]} via {len(parts)}-hop call chain"
                    )

        address = fc.address if fc else "unknown"

        finding = VulnerabilityFinding(
            function_name=change.function_name,
            function_address=address,
            vulnerability_type=matched_type,
            cwe_id=matched_cwe,
            cve_id=cve_id,
            root_cause=root_cause,
            severity=severity,
            cvss_estimate=base_cvss,
            exploitability=f"{matched_type} potentially leading to denial of service or code execution",
            attack_vectors=attack_vectors,
            confidence=confidence,
            source_function=source_func,
            sink_function=sink_func,
            call_chain=call_chain,
            feature_context=getattr(fc, "feature_context", "") if fc else "",
        )
        findings.append(finding)
        logger.info(
            "Vuln analysis: %s — %s (%s), CVSS %.1f, confidence=%.1f",
            change.function_name, matched_type, matched_cwe, base_cvss, confidence,
        )

    if not findings:
        return None

    # Sort by confidence descending so highest-confidence findings appear first
    findings.sort(key=lambda f: (-f.confidence, -f.cvss_estimate))

    return VulnAnalysisResult(findings=findings)


def _extract_decompiled_code(table_text: str) -> str:
    """Extract decompiled code from a CodeQL table result.

    The CodeQL BQRS decode output is a pipe-delimited table where the code
    column spans multiple lines. We need to extract the full code body.
    Format:
        | func_name | address | code_line_1
        code_line_2
        ...
        code_line_n |
    """
    if not isinstance(table_text, str) or not table_text.strip():
        return ""

    lines = table_text.strip().split("\n")

    # Find the first data row (skip header and separator lines)
    code_start = -1
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("|") and "col" not in stripped.lower() and not stripped.startswith("+-"):
            # This is a data row. Extract the code from the third column onward.
            parts = line.split("|")
            # parts: ['', ' func_name ', ' address ', ' code... ']
            if len(parts) >= 4:
                # The code starts in the 4th part (index 3)
                first_code_part = parts[3].strip()
                code_start = i
                code_lines = [first_code_part]
                break

    if code_start < 0:
        return ""

    # Collect remaining lines that are part of the code body
    for j in range(code_start + 1, len(lines)):
        line = lines[j]
        stripped = line.strip()
        # Stop at the next table separator or empty line
        if stripped.startswith("+-"):
            break
        # If the line ends with ' |', it's the last line of the cell
        if stripped.endswith("|"):
            code_lines.append(stripped.rstrip("|").rstrip())
            break
        code_lines.append(line.rstrip())

    code = "\n".join(code_lines).strip()
    # Unescape HTML entities from CodeQL output
    code = code.replace("&#x27;", "'").replace("&amp;", "&")
    code = code.replace("&#x22;", '"').replace("&lt;", "<")
    code = code.replace("&gt;", ">")
    return code


def _extract_names_from_table(table_text: str) -> list[str]:
    """Extract function names from a CodeQL table result (first column)."""
    if not isinstance(table_text, str) or not table_text.strip():
        return []
    names = []
    for line in table_text.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith("+") or (line.startswith("|") and "col" in line.lower()):
            continue
        if line.startswith("|"):
            parts = [p.strip() for p in line.split("|") if p.strip()]
            if parts and parts[0] and not parts[0].startswith("+"):
                names.append(parts[0])
    return names


def _extract_strings_from_table(table_text: str) -> list[str]:
    """Extract string values from a CodeQL table result (first column)."""
    if not isinstance(table_text, str) or not table_text.strip():
        return []
    strings = []
    for line in table_text.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith("+") or (line.startswith("|") and "col" in line.lower()):
            continue
        if line.startswith("|"):
            parts = [p.strip() for p in line.split("|") if p.strip()]
            if parts and parts[0] and not parts[0].startswith("+"):
                val = parts[0].replace("&#x27;", "'").replace("&amp;", "&")
                strings.append(val)
    return strings


def run_preprocessing(
    vuln_path: Path,
    patched_path: Path,
    output_dir: Path,
    docker_image: str = "patchpoc-preprocessor",
    skip_docker: bool = False,
) -> None:
    """Run Docker preprocessing container.

    Args:
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.
        output_dir: Output directory for preprocessing results.
        docker_image: Docker image name for the preprocessor.
        skip_docker: Skip Docker preprocessing (use pre-computed outputs).
    """
    if skip_docker:
        logger.info("Skipping Docker preprocessing (--skip-preprocessing)")
        return

    vuln_path = vuln_path.resolve()
    patched_path = patched_path.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # Determine input directory (both binaries should be in the same dir or we mount both)
    input_dir = vuln_path.parent

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{input_dir}:/data/input:ro",
        "-v", f"{output_dir}:/data/output",
        docker_image,
        "--vuln", f"/data/input/{vuln_path.name}",
        "--patched", f"/data/input/{patched_path.name}",
        "--output", "/data/output",
    ]

    # If binaries are in different directories, mount both
    if patched_path.parent != input_dir:
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{vuln_path.parent}:/data/input_vuln:ro",
            "-v", f"{patched_path.parent}:/data/input_patched:ro",
            "-v", f"{output_dir}:/data/output",
            docker_image,
            "--vuln", f"/data/input_vuln/{vuln_path.name}",
            "--patched", f"/data/input_patched/{patched_path.name}",
            "--output", "/data/output",
        ]

    logger.info("Running preprocessing: %s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        logger.error(
            "Preprocessing failed (exit %d):\nstdout: %s\nstderr: %s",
            result.returncode,
            (result.stdout or "")[:2000],
            (result.stderr or "")[:2000],
        )
        raise RuntimeError(
            f"Preprocessing failed (exit {result.returncode}): "
            f"{(result.stderr or result.stdout or 'no output')[:500]}"
        )
    logger.info("Preprocessing complete")


def start_mcp_servers(docker_compose_file: Path | None = None) -> bool:
    """Start MCP servers via docker-compose.

    Args:
        docker_compose_file: Path to docker-compose.yml.

    Returns:
        True if servers started successfully.
    """
    compose_file = docker_compose_file or Path("docker-compose.yml")
    if not compose_file.exists():
        logger.warning("docker-compose.yml not found at %s", compose_file)
        return False

    logger.info("Starting MCP servers via docker-compose...")
    try:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "up", "-d",
             "diff-server", "binql-server", "cve-server"],
            check=True, capture_output=True, text=True,
        )
        # Wait for servers to become healthy
        import httpx
        for _ in range(15):
            time.sleep(2)
            try:
                if all(
                    httpx.get(f"http://localhost:{port}/health", timeout=2).status_code == 200
                    for port in (8891, 8892, 8893)
                ):
                    logger.info("All MCP servers are healthy")
                    return True
            except (httpx.HTTPError, httpx.TimeoutException, OSError):
                continue
        logger.warning("MCP servers started but health checks timed out")
        return True
    except subprocess.CalledProcessError as e:
        logger.error("Failed to start MCP servers: %s", e.stderr)
        return False


def run_analysis(
    output_dir: Path,
    count: int = 10,
    cve_id: str | None = None,
    audit_all: bool = False,
) -> dict:
    """Run CrewAI multi-agent analysis with iterative refinement.

    After the main crew run, checks if any code changes flagged
    `needs_more_context`. If so, runs a lightweight refinement crew
    to fetch and analyze those functions, merging new findings into
    the final report.

    Args:
        output_dir: Directory containing preprocessing outputs.
        count: Number of candidate functions to analyze.
        cve_id: CVE identifier for vulnerability enrichment.
        audit_all: When True, audit ALL changed functions (overrides count).

    Returns:
        Analysis result (CrewOutput or dict).
    """
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    from patchpoc.agents.crew import create_crew, create_refinement_crew
    from patchpoc.agents.llm_hooks import register_llm_logging_hooks
    from patchpoc.mcp_client import create_mcp_connection

    load_llm_config()
    register_llm_logging_hooks()

    # Use config value for count if not explicitly overridden
    if audit_all:
        count = 5000  # effectively unlimited — fetch everything
        logger.info("Audit-all mode: analyzing ALL changed functions")
    elif count == 10:  # default was used
        count = get_config_value("candidate_function_count", count)

    seed_min_conf = float(get_config_value("deterministic_seed_min_confidence", 0.2))
    seed_min_conf = max(0.0, min(1.0, seed_min_conf))

    max_refinements = get_config_value("max_refinement_iterations", 2)

    # Connect to MCP servers and run crew with tools
    with create_mcp_connection() as mcp:
        logger.info("MCP server connections:\n%s", mcp.summary())

        if not mcp.diff_tools:
            raise RuntimeError(
                "Diff MCP server not available — BinDiff candidate selection "
                "requires diff tools. Start servers with: make docker-up"
            )
        if not mcp.binql_tools:
            logger.warning(
                "BinQL MCP server not available — codeql_query agent will have "
                "no tools. Analysis may be limited. Start servers: make docker-up"
            )

        inputs = {
            "diff_path": _to_mcp_path(output_dir / "diff.BinDiff", output_dir),
            "vuln_db": _to_mcp_path(output_dir / "vuln" / "codeql-db", output_dir),
            "patched_db": _to_mcp_path(output_dir / "patched" / "codeql-db", output_dir),
            "vuln_export": _to_mcp_path(output_dir / "vuln", output_dir),
            "patched_export": _to_mcp_path(output_dir / "patched", output_dir),
            "count": count,
            "cve_id": cve_id or "",
        }

        # Find the actual BinExport files
        vuln_exports = list((output_dir / "vuln").glob("*.BinExport"))
        patched_exports = list((output_dir / "patched").glob("*.BinExport"))

        if vuln_exports:
            inputs["vuln_export"] = _to_mcp_path(vuln_exports[0], output_dir)
        if patched_exports:
            inputs["patched_export"] = _to_mcp_path(patched_exports[0], output_dir)

        # Deterministic BinDiff candidate selection (no LLM involved).
        # Try MCP first, then local BinDiff reader as fallback.
        prebuilt_diff_result = None
        try:
            prebuilt_diff_result = _build_deterministic_diff_result_from_mcp(
                diff_tools=mcp.diff_tools,
                diff_path=inputs["diff_path"],
                vuln_export=inputs["vuln_export"],
                patched_export=inputs["patched_export"],
                count=count,
                min_confidence=float(seed_min_conf),
            )
            if prebuilt_diff_result:
                logger.info(
                    "Deterministic DiffCheckResult built via MCP: %d candidates",
                    len(prebuilt_diff_result.candidate_functions),
                )
        except Exception as e:
            logger.warning("MCP diff result build failed: %s", e)

        if prebuilt_diff_result is None:
            # Local fallback — read BinDiff file directly (still deterministic)
            try:
                prebuilt_diff_result = _build_deterministic_diff_result_local(
                    diff_path=output_dir / "diff.BinDiff",
                    vuln_export=vuln_exports[0] if vuln_exports else output_dir / "vuln",
                    patched_export=patched_exports[0] if patched_exports else output_dir / "patched",
                    count=count,
                    min_confidence=float(seed_min_conf),
                )
                if prebuilt_diff_result:
                    logger.info(
                        "Deterministic DiffCheckResult built via local fallback: %d candidates",
                        len(prebuilt_diff_result.candidate_functions),
                    )
            except Exception as e:
                logger.warning("Local diff result build also failed: %s", e)

        if prebuilt_diff_result is None:
            raise RuntimeError(
                "Failed to build deterministic BinDiff candidate list from both "
                "MCP and local sources. Check that BinDiff/BinExport files exist "
                "in the output directory and MCP servers are running."
            )

        # ── Check if model supports tool calling ────────────────────
        from patchpoc.config.llm_config import get_config, model_supports_tool_calling
        model_name = get_config().llm.resolve_model()
        can_call_tools = model_supports_tool_calling(model_name)

        if can_call_tools:
            logger.info("Model '%s' supports tool calling — agents will query on-demand", model_name)
        else:
            logger.warning(
                "Model '%s' does not support tool calling — "
                "will pre-fetch context deterministically then let agents analyze",
                model_name,
            )

        # ── Pre-fetch context if model cannot call tools ──────────────
        prebuilt_codeql_result = None
        prebuilt_code_analysis = None
        prebuilt_vuln_analysis = None

        if not can_call_tools and mcp.binql_tools:
            try:
                prebuilt_codeql_result = _build_deterministic_codeql_context(
                    binql_tools=mcp.binql_tools,
                    vuln_db=inputs["vuln_db"],
                    patched_db=inputs["patched_db"],
                    candidate_functions=prebuilt_diff_result.candidate_functions,
                    cve_tools=mcp.cve_tools,
                    cve_id=inputs.get("cve_id"),
                )
            except Exception as e:
                logger.warning("Deterministic CodeQL pre-fetch failed: %s", e)

            if prebuilt_codeql_result:
                logger.info(
                    "Pre-fetched CodeQL context for %d functions",
                    len(prebuilt_codeql_result.function_contexts),
                )
                try:
                    prebuilt_code_analysis = _build_deterministic_code_analysis(
                        prebuilt_codeql_result,
                    )
                except Exception as e:
                    logger.warning("Deterministic code analysis failed: %s", e)

            if prebuilt_code_analysis and prebuilt_codeql_result:
                logger.info(
                    "Pre-built code analysis with %d changes",
                    len(prebuilt_code_analysis.changes),
                )
                try:
                    prebuilt_vuln_analysis = _build_deterministic_vuln_analysis(
                        prebuilt_code_analysis,
                        prebuilt_codeql_result,
                        cve_id=inputs.get("cve_id"),
                    )
                except Exception as e:
                    logger.warning("Deterministic vuln analysis failed: %s", e)

            if prebuilt_vuln_analysis:
                logger.info(
                    "Pre-built vuln analysis with %d findings",
                    len(prebuilt_vuln_analysis.findings),
                )

        # ── Create workspace tools ───────────────────────────────────
        from patchpoc.workspace_tools import create_workspace_tools
        ws_tools = create_workspace_tools(output_dir)

        # ── Autonomous analysis loop ────────────────────────────────
        # Replaces the previous linear flow (crew → fallback → refinement)
        # with a Sisyphus-style persistence loop that iterates until the
        # output quality meets the acceptance threshold or converges.
        from patchpoc.agents.analysis_loop import AnalysisLoop, LoopConfig

        max_loop_iterations = get_config_value("max_loop_iterations", 3)
        accept_threshold = float(get_config_value("loop_accept_threshold", 0.7))

        loop = AnalysisLoop(
            config=LoopConfig(
                max_iterations=max_loop_iterations,
                accept_threshold=accept_threshold,
            ),
            mcp=mcp,
            workspace_tools=ws_tools,
            inputs=inputs,
            prebuilt_diff_result=prebuilt_diff_result,
            can_call_tools=can_call_tools,
            has_cve=bool(cve_id),
            initial_codeql=prebuilt_codeql_result,
            initial_code_analysis=prebuilt_code_analysis,
            initial_vuln_analysis=prebuilt_vuln_analysis,
        )

        logger.info(
            "Starting autonomous analysis loop (max_iter=%d, threshold=%.2f)",
            max_loop_iterations, accept_threshold,
        )

        result = loop.run()

        # ── Validate and normalize result ───────────────────────────
        from patchpoc.schemas.models import VulnerabilityReport

        pydantic_out = getattr(result, "pydantic", None)
        json_out = getattr(result, "json_dict", None)

        # Try to build VulnerabilityReport from whichever output is available
        if pydantic_out is not None and isinstance(pydantic_out, VulnerabilityReport):
            pass  # already have it
        elif json_out is not None:
            try:
                pydantic_out = VulnerabilityReport.model_validate(json_out)
                logger.info("Built VulnerabilityReport from json_dict output")
            except Exception as e:
                logger.warning("Failed to validate json_dict as VulnerabilityReport: %s", e)
                pydantic_out = None
        elif pydantic_out is not None and not isinstance(pydantic_out, VulnerabilityReport):
            # Got a Pydantic model but wrong type — try converting
            try:
                pydantic_out = VulnerabilityReport.model_validate(pydantic_out.model_dump())
            except Exception:
                logger.error(
                    "Expected VulnerabilityReport, got %s", type(pydantic_out).__name__,
                )
                pydantic_out = None

        if pydantic_out is None:
            raw_text = textwrap.shorten(getattr(result, "raw", "") or "", 500)
            # Last resort: try parsing the raw text as JSON
            try:
                import json as _json
                raw_data = _json.loads(getattr(result, "raw", "") or "{}")
                pydantic_out = VulnerabilityReport.model_validate(raw_data)
                logger.info("Built VulnerabilityReport from raw JSON output")
            except Exception:
                logger.error(
                    "Crew did not produce valid VulnerabilityReport — "
                    "Raw: %s", raw_text,
                )
                raise RuntimeError(
                    "Crew did not produce structured output. "
                    "Check LLM connectivity and model compatibility."
                )

        # Ensure result.pydantic is set for downstream consumers
        result.pydantic = pydantic_out

        # ── Iterative refinement loop (context gaps) ────────────────
        # This is separate from the autonomous loop: it targets specific
        # functions flagged as needing more context by the code analysis
        # agent, using lightweight refinement crews.
        all_extra_findings = []
        already_queried: set[str] = set()

        consecutive_failures = 0
        for iteration in range(1, max_refinements + 1):
            needed_functions = _extract_context_gaps(result, already_queried)
            if not needed_functions:
                logger.info("No context gaps found — skipping refinement")
                break

            logger.info(
                "═══ Refinement iteration %d/%d — %d functions need more context: %s",
                iteration,
                max_refinements,
                len(needed_functions),
                ", ".join(needed_functions),
            )
            already_queried.update(needed_functions)

            refinement_crew = create_refinement_crew(
                target_functions=needed_functions,
                binql_mcp_tools=mcp.binql_tools,
                cve_tools=mcp.cve_tools,
                workspace_tools=ws_tools,
            )
            refinement_inputs = {
                "vuln_db": inputs["vuln_db"],
                "patched_db": inputs["patched_db"],
                "cve_id": cve_id or "",
            }

            try:
                ref_result = refinement_crew.kickoff(inputs=refinement_inputs)
                consecutive_failures = 0
            except Exception as e:
                consecutive_failures += 1
                logger.warning(
                    "Refinement iteration %d failed: %s — skipping",
                    iteration, e, exc_info=True,
                )
                if consecutive_failures >= 2:
                    logger.error(
                        "Refinement failed %d consecutive times — aborting refinement loop",
                        consecutive_failures,
                    )
                    break
                continue
            new_findings = _extract_findings(ref_result)
            if new_findings:
                logger.info(
                    "Refinement iteration %d found %d new findings",
                    iteration, len(new_findings),
                )
                all_extra_findings.extend(new_findings)
            else:
                logger.info("Refinement iteration %d: no new findings", iteration)

        # Merge refinement findings into the final result
        if all_extra_findings:
            result = _merge_findings(result, all_extra_findings)
            logger.info(
                "Merged %d refinement findings into final report",
                len(all_extra_findings),
            )

        return result


def _preflight_check(mcp: object, crew: object) -> None:
    """Validate that agents have the tools and configuration they need.

    Logs warnings for issues that may cause silent failures at runtime.
    Does NOT raise — allows analysis to proceed with degraded capabilities.
    """
    # Check BinQL tools (critical — agents query CodeQL on-demand)
    binql_tools = getattr(mcp, "binql_tools", None) or []
    binql_names = {getattr(t, "name", "") for t in binql_tools}
    required_binql = {"get_function_context", "run_query"}
    missing_binql = required_binql - binql_names
    if missing_binql:
        logger.error(
            "BinQL MCP missing tools: %s — agents cannot query function context",
            ", ".join(sorted(missing_binql)),
        )

    # Check CVE tools (needed by Vuln Analysis agent)
    cve_tools = getattr(mcp, "cve_tools", None) or []
    cve_names = {getattr(t, "name", "") for t in cve_tools}
    required_cve = {"get_cve_detail", "web_search"}
    missing_cve = required_cve - cve_names
    if missing_cve:
        logger.warning(
            "CVE MCP missing tools: %s — vulnerability enrichment will be limited",
            ", ".join(sorted(missing_cve)),
        )

    # Check crew has agents (should never be empty but guards against wiring bugs)
    agents = getattr(crew, "agents", [])
    tasks = getattr(crew, "tasks", [])

    # Count workspace tools across agents
    ws_count = 0
    for agent in agents:
        agent_tools = getattr(agent, "tools", [])
        for t in agent_tools:
            if getattr(t, "name", "").startswith("workspace_"):
                ws_count += 1
                break

    if not agents:
        logger.error("Crew has no agents — analysis will fail")
    elif not tasks:
        logger.error("Crew has no tasks — analysis will fail")
    else:
        logger.info(
            "Pre-flight OK: %d agents, %d tasks, binql_tools=%d, cve_tools=%d, "
            "workspace_enabled=%d/%d agents",
            len(agents), len(tasks), len(binql_tools), len(cve_tools),
            ws_count, len(agents),
        )


def _extract_context_gaps(result: object, already_queried: set[str]) -> list[str]:
    """Extract function names that need more context from a crew result."""
    needed: list[str] = []

    # Navigate through CrewOutput → task outputs → CodeAnalysisResult
    tasks_output = getattr(result, "tasks_output", [])
    for task_out in tasks_output:
        pydantic_out = getattr(task_out, "pydantic", None)
        if pydantic_out is None:
            continue
        # Check for CodeAnalysisResult with changes
        changes = getattr(pydantic_out, "changes", None)
        if changes is None:
            continue
        for change in changes:
            if getattr(change, "needs_more_context", False):
                for fn in getattr(change, "additional_functions_needed", []):
                    if fn and fn not in already_queried:
                        needed.append(fn)

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for fn in needed:
        if fn not in seen:
            seen.add(fn)
            unique.append(fn)
    return unique


def _extract_findings(result: object) -> list[dict]:
    """Extract VulnerabilityFinding dicts from a refinement crew result."""
    findings: list[dict] = []

    # Try pydantic output first (preferred path)
    pydantic_out = getattr(result, "pydantic", None)
    if pydantic_out is not None:
        raw_findings = getattr(pydantic_out, "findings", [])
        for f in raw_findings:
            if hasattr(f, "model_dump"):
                findings.append(f.model_dump())
            elif isinstance(f, dict):
                findings.append(f)
        if findings:
            logger.info("Extracted %d findings from structured Pydantic output", len(findings))
        return findings

    # Fallback: dig through individual task outputs
    logger.debug("No top-level pydantic output — checking individual task outputs")
    tasks_output = getattr(result, "tasks_output", [])
    for task_out in tasks_output:
        pydantic_out = getattr(task_out, "pydantic", None)
        if pydantic_out is None:
            continue
        raw_findings = getattr(pydantic_out, "findings", None)
        if raw_findings:
            for f in raw_findings:
                if hasattr(f, "model_dump"):
                    findings.append(f.model_dump())
                elif isinstance(f, dict):
                    findings.append(f)

    if findings:
        logger.info(
            "Extracted %d findings from task outputs (fallback path)", len(findings),
        )
    else:
        logger.warning("No findings extracted from crew result — output may be malformed")
    return findings


def _merge_findings(result: object, extra_findings: list[dict]) -> object:
    """Merge refinement findings into the main crew result.

    Deduplicates by (function_name, vulnerability_type) — existing findings
    take precedence over refinement findings.  Logs every merge decision.
    """
    import json as _json

    if not extra_findings:
        return result

    merged_count = 0
    skipped_dup = 0

    # Get the final report (VulnerabilityReport) from result
    pydantic_out = getattr(result, "pydantic", None)
    if pydantic_out is not None and hasattr(pydantic_out, "findings"):
        # Deduplicate by function_name + vulnerability_type
        existing_keys = {
            (f.function_name, f.vulnerability_type)
            for f in pydantic_out.findings
        }
        for ef in extra_findings:
            key = (ef.get("function_name", ""), ef.get("vulnerability_type", ""))
            if key in existing_keys:
                skipped_dup += 1
                logger.debug("  Skipped duplicate refinement finding: %s (%s)", key[0], key[1])
                continue
            from patchpoc.schemas.models import VulnerabilityReportEntry
            # Ensure patch_description exists (required for report entry)
            if "patch_description" not in ef or ef["patch_description"] is None:
                ef["patch_description"] = {"what_changed": "See refinement analysis", "how_it_fixes": "See refinement analysis"}
            try:
                entry = VulnerabilityReportEntry(**ef)
                pydantic_out.findings.append(entry)
                pydantic_out.total_findings = len(pydantic_out.findings)
                existing_keys.add(key)
                merged_count += 1
                logger.info("  + Added refinement finding: %s (%s)", key[0], key[1])
            except (ValueError, TypeError, KeyError) as e:
                logger.warning("  Could not merge finding %s: %s", key[0], e)

        logger.info(
            "Merge complete: %d added, %d duplicates skipped, %d total findings",
            merged_count, skipped_dup, len(pydantic_out.findings),
        )
        return result

    # Fallback: try to parse raw JSON and merge
    raw = getattr(result, "raw", "")
    if raw:
        try:
            data = _json.loads(raw)
            if "findings" in data:
                existing_keys = {
                    (f.get("function_name", ""), f.get("vulnerability_type", ""))
                    for f in data["findings"]
                }
                for ef in extra_findings:
                    key = (ef.get("function_name", ""), ef.get("vulnerability_type", ""))
                    if key not in existing_keys:
                        data["findings"].append(ef)
                        existing_keys.add(key)
                        merged_count += 1
                data["total_findings"] = len(data["findings"])
                result.raw = _json.dumps(data)
                logger.info("Merge complete (raw JSON path): %d added", merged_count)
        except (ValueError, TypeError):
            logger.warning("Failed to merge findings into raw JSON result")

    return result


def main():
    parser = argparse.ArgumentParser(
        description="PatchPOC - Multi-agent binary patch analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline with CVE enrichment
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234

  # Analyze without CVE (all patches analyzed)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched

  # Audit ALL changed functions (comprehensive)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --audit-all

  # Skip preprocessing (use pre-computed outputs)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234 --skip-preprocessing --output ./precomputed/

  # Analyze more functions
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234 --count 20
        """,
    )
    parser.add_argument(
        "--vuln", type=Path, required=True,
        help="Path to the vulnerable binary",
    )
    parser.add_argument(
        "--patched", type=Path, required=True,
        help="Path to the patched binary",
    )
    parser.add_argument(
        "--cve", type=str, default=None,
        help="CVE identifier for the vulnerability (e.g., CVE-2024-1234). "
             "If omitted, all patches are analyzed without CVE enrichment.",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("./output"),
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--count", type=int, default=10,
        help="Number of candidate functions to analyze (default: 10)",
    )
    parser.add_argument(
        "--audit-all", action="store_true",
        help="Audit ALL changed functions between binaries (overrides --count)",
    )
    parser.add_argument(
        "--skip-preprocessing", action="store_true",
        help="Skip Docker preprocessing (use pre-computed outputs)",
    )
    parser.add_argument(
        "--docker-image", type=str, default="patchpoc-preprocessor",
        help="Docker image name for preprocessing (default: patchpoc-preprocessor)",
    )
    parser.add_argument(
        "--start-servers", action="store_true",
        help="Auto-start MCP servers via docker-compose before analysis",
    )
    parser.add_argument(
        "--output-json", type=Path, default=None,
        help="Path to write the final report as JSON",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose logging",
    )
    args = parser.parse_args()

    # Apply log_level from config if available
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    load_llm_config()
    config_log_level = get_config_value("log_level", "INFO")
    logging.getLogger().setLevel(getattr(logging, config_log_level.upper(), logging.INFO))

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.cve:
        logger.info("Analyzing CVE: %s", args.cve)
    else:
        logger.info("No CVE specified - analyzing all patches without CVE enrichment")

    total_start = time.time()

    # Phase 1: Docker preprocessing
    logger.info("=" * 60)
    logger.info("[Phase 1] Docker Preprocessing")
    logger.info("=" * 60)
    phase1_start = time.time()

    try:
        run_preprocessing(
            args.vuln, args.patched, args.output,
            docker_image=args.docker_image,
            skip_docker=args.skip_preprocessing,
        )
    except subprocess.CalledProcessError as e:
        logger.error("Preprocessing failed: %s", e)
        sys.exit(1)

    phase1_elapsed = time.time() - phase1_start
    logger.info("[Phase 1] Complete (%.2fs)", phase1_elapsed)

    # Phase 1.5: Start MCP servers if requested
    if args.start_servers:
        logger.info("=" * 60)
        logger.info("[Phase 1.5] Starting MCP Servers")
        logger.info("=" * 60)
        if not start_mcp_servers():
            logger.error("Failed to start MCP servers. Start manually: make docker-up")
            sys.exit(1)

    # Phase 2: Multi-agent analysis
    logger.info("=" * 60)
    logger.info("[Phase 2] Multi-Agent Analysis")
    logger.info("=" * 60)
    phase2_start = time.time()

    try:
        result = run_analysis(
            args.output, count=args.count, cve_id=args.cve,
            audit_all=args.audit_all,
        )
    except KeyboardInterrupt:
        logger.info("Analysis interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.error("Analysis failed: %s", e, exc_info=args.verbose)
        sys.exit(1)

    phase2_elapsed = time.time() - phase2_start
    logger.info("[Phase 2] Complete (%.2fs)", phase2_elapsed)

    # Output
    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info("Analysis complete in %.2fs", total_elapsed)
    logger.info("=" * 60)

    from patchpoc.report_formatter import format_report
    format_report(result, elapsed=total_elapsed)

    if args.output_json:
        try:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            with open(args.output_json, "w") as f:
                if hasattr(result, "pydantic") and result.pydantic is not None:
                    json.dump(result.pydantic.model_dump(), f, indent=2)
                elif hasattr(result, "json_dict") and result.json_dict:
                    json.dump(result.json_dict, f, indent=2)
                elif hasattr(result, "model_dump"):
                    json.dump(result.model_dump(), f, indent=2)
                else:
                    json.dump({"result": str(result)}, f, indent=2)
            logger.info("Report saved to %s", args.output_json)
        except OSError as e:
            logger.error("Failed to write report to %s: %s", args.output_json, e)


if __name__ == "__main__":
    main()
