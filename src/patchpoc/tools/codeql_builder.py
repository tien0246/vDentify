"""Deterministic CodeQL context building and vulnerability analysis.

Extracted from ``patchpoc.cli`` to keep the CLI module focused on
orchestration.  All public functions are pure helpers with no side-effects
beyond logging.
"""

from __future__ import annotations

import json
import hashlib
import logging
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from patchpoc.schemas.models import (
        CodeQLQueryResult,
        CandidateFunction,
        DeepAnalysisResult,
        EvidenceBundle,
        FunctionContext,
        UnmatchedFunction,
        VulnAnalysisResult,
    )

logger = logging.getLogger("patchpoc")

_WHITESPACE_RE = re.compile(r"[ \t]+")


def _candidate_id(before_address: str, after_address: str) -> str:
    identity = f"{before_address}\0{after_address}".encode("utf-8")
    return hashlib.sha256(identity).hexdigest()[:24]


def build_deterministic_evidence_bundle(
    binql_tools: list,
    candidate_functions: list["CandidateFunction"],
    unmatched_functions: list["UnmatchedFunction"] | None = None,
) -> "EvidenceBundle":
    """Collect compact evidence for every candidate with one MCP batch call."""
    from patchpoc.schemas.models import EvidenceBundle

    batch_tool = next(
        (tool for tool in binql_tools if tool.name == "compare_function_evidence_batch"),
        None,
    )
    if batch_tool is None:
        raise RuntimeError("compare_function_evidence_batch tool is required")

    requests: list[dict[str, str | float]] = []
    for candidate in candidate_functions:
        requests.append({
            "candidate_id": _candidate_id(
                candidate.primary_address,
                candidate.secondary_address,
            ),
            "before_function": candidate.primary_address,
            "after_function": candidate.secondary_address,
            "similarity": candidate.similarity,
            "confidence": candidate.confidence,
        })
    for unmatched in unmatched_functions or []:
        before_address = unmatched.address if unmatched.binary == "vulnerable" else ""
        after_address = unmatched.address if unmatched.binary == "patched" else ""
        requests.append({
            "candidate_id": _candidate_id(before_address, after_address),
            "before_function": before_address,
            "after_function": after_address,
            "similarity": 0.0,
            "confidence": 1.0,
        })
    if not requests:
        return EvidenceBundle(candidates=[])

    payload = parse_json_payload(call_tool(
        batch_tool,
        candidates=requests,
        hunk_offset=0,
        hunk_limit=20,
        context_lines=3,
        hunk_line_limit=120,
    ))
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "Compact evidence collection failed"))
    collected = EvidenceBundle.model_validate({"candidates": payload["candidates"]})
    source_candidate_digest = hashlib.sha256(
        json.dumps(
            [
                candidate.model_dump(mode="json")
                for candidate in collected.candidates
            ],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    semantic_noops = [
        candidate
        for candidate in collected.candidates
        if not candidate.changed_evidence
    ]
    changed_candidates = [
        candidate
        for candidate in collected.candidates
        if candidate.changed_evidence
    ]
    if semantic_noops:
        logger.info(
            "Excluded %d semantic no-op candidates before LLM analysis",
            len(semantic_noops),
        )
    return EvidenceBundle(
        candidates=changed_candidates,
        semantic_noops=semantic_noops,
        source_candidate_digest=source_candidate_digest,
    )


def normalize_decompiled(code: str) -> str:
    """Normalize decompiled code for semantic comparison.

    Collapses horizontal whitespace and removes blank lines. Numeric literals
    are preserved because a changed address-sized value may be a semantic
    bound, mask, enum value, or other security-relevant constant. Relocations
    may only be normalized when typed extraction evidence identifies them.
    """
    lines = []
    for line in code.splitlines():
        line = _WHITESPACE_RE.sub(" ", line).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def call_tool(tool, **kwargs):
    """Call an MCP tool with INFO logging of tool name and arguments."""
    name = getattr(tool, "name", type(tool).__name__)
    # Abbreviate long arg values for readability
    log_args = {}
    for k, v in kwargs.items():
        s = str(v)
        log_args[k] = s if len(s) <= 120 else s[:117] + "..."
    logger.info("MCP call: %s(%s)", name, ", ".join(f"{k}={v}" for k, v in log_args.items()))
    return tool.run(**kwargs)


def parse_json_payload(raw: object) -> dict:
    """Parse JSON payloads returned by MCP/CrewAI tools.

    Some tool adapters return the JSON body wrapped in extra text or fenced code
    blocks. This helper extracts the first valid JSON object from the payload.
    """
    if isinstance(raw, dict):
        return raw

    if hasattr(raw, "content"):
        return parse_json_payload(getattr(raw, "content"))

    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                return parse_json_payload(item)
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
        return parse_json_payload(fence_match.group(1))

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


def extract_decompiled_code(table_text: str) -> str:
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


def extract_names_from_table(table_text: str) -> list[str]:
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


def extract_strings_from_table(table_text: str) -> list[str]:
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


# ── Single-function CodeQL query (extracted for reuse) ──────────────


def query_single_function(
    compare_ctx_tool,
    trace_callers_tool,
    trace_callees_tool,
    primary_name: str,
    primary_addr: str = "",
    secondary_name: str = "",
    secondary_addr: str = "",
) -> "FunctionContext | None":
    """Query the shared CodeQL dataset for a single function's paired context.

    Returns a FunctionContext whenever either database resolves the function.
    Equivalent pseudocode does not imply an equivalent binary: call edges,
    strings, extractor status, assembly, or microcode may still differ.
    """
    from patchpoc.schemas.models import FunctionContext

    before_lookup = primary_addr or primary_name
    after_lookup = secondary_addr or secondary_name
    if not before_lookup and not after_lookup:
        raise ValueError("At least one function selector is required")
    raw = call_tool(
        compare_ctx_tool,
        before_function=before_lookup,
        after_function=after_lookup,
    )
    payload = parse_json_payload(raw)
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "Function comparison failed"))

    vulnerable_matches = payload.get("before", [])
    patched_matches = payload.get("after", [])
    if len(vulnerable_matches) > 1:
        raise RuntimeError(
            f"Ambiguous before function lookup {before_lookup!r}: "
            f"{len(vulnerable_matches)} matches; use an address"
        )
    if len(patched_matches) > 1:
        raise RuntimeError(
            f"Ambiguous after function lookup {after_lookup!r}: "
            f"{len(patched_matches)} matches; use an address"
        )
    vulnerable_context = vulnerable_matches[0] if vulnerable_matches else {}
    patched_context = patched_matches[0] if patched_matches else {}

    vuln_code = vulnerable_context.get("decompiled_code", "")
    patched_code = patched_context.get("decompiled_code", "")
    vuln_callers = [entry["name"] for entry in vulnerable_context.get("callers", [])]
    vuln_callees = [entry["name"] for entry in vulnerable_context.get("callees", [])]
    vuln_strings = [entry["value"] for entry in vulnerable_context.get("strings", [])]
    patched_callers = [entry["name"] for entry in patched_context.get("callers", [])]
    patched_callees = [entry["name"] for entry in patched_context.get("callees", [])]
    patched_strings = [entry["value"] for entry in patched_context.get("strings", [])]
    vuln_analysis_status = vulnerable_context.get("analysis_status", [])
    patched_analysis_status = patched_context.get("analysis_status", [])

    if not vulnerable_context and not patched_context:
        logger.debug("Function %s was absent from both databases — skipping", primary_name)
        return None

    context_changes: list[str] = []
    if not vulnerable_context:
        context_changes.append("function_added")
    if not patched_context:
        context_changes.append("function_removed")
    if normalize_decompiled(vuln_code) != normalize_decompiled(patched_code):
        context_changes.append("pseudocode")
    if (vuln_callers, vuln_callees) != (patched_callers, patched_callees):
        context_changes.append("call_graph")
    if vuln_strings != patched_strings:
        context_changes.append("string_references")
    if vuln_analysis_status != patched_analysis_status:
        context_changes.append("analysis_status")
    if not context_changes:
        context_changes.append("binary_diff_candidate")

    # Compute the diff from complete evidence before presentation truncation.
    code_diff = ""
    if vuln_code and patched_code:
        import difflib
        diff_lines = list(difflib.unified_diff(
            vuln_code.splitlines(keepends=True),
            patched_code.splitlines(keepends=True),
            fromfile=f"before/{primary_name}",
            tofile=f"after/{primary_name}",
            lineterm="",
        ))
        code_diff = "\n".join(diff_lines)

    MAX_CODE_CHARS = 8000
    vulnerable_code_truncated = len(vuln_code) > MAX_CODE_CHARS
    patched_code_truncated = len(patched_code) > MAX_CODE_CHARS
    if vulnerable_code_truncated:
        vuln_code = vuln_code[:MAX_CODE_CHARS] + "\n// ... truncated ..."
    if patched_code_truncated:
        patched_code = patched_code[:MAX_CODE_CHARS] + "\n// ... truncated ..."

    function_name = (
        vulnerable_context.get("name")
        or patched_context.get("name")
        or primary_name
    )
    function_address = (
        vulnerable_context.get("address")
        or patched_context.get("address")
        or primary_addr
        or "unknown"
    )

    fc = FunctionContext(
        function_name=function_name,
        address=function_address,
        patched_function_name=patched_context.get("name", ""),
        patched_address=patched_context.get("address", ""),
        vuln_decompiled_code=vuln_code or "(not available)",
        patched_decompiled_code=patched_code or "(not available)",
        callers=vuln_callers,
        callees=vuln_callees,
        string_references=vuln_strings,
        patched_callers=patched_callers,
        patched_callees=patched_callees,
        patched_string_references=patched_strings,
        vulnerable_code_truncated=vulnerable_code_truncated,
        patched_code_truncated=patched_code_truncated,
        vulnerable_analysis_status=vuln_analysis_status,
        patched_analysis_status=patched_analysis_status,
        context_changes=context_changes,
        caller_chain=[],
        callee_chain=[],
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


def discover_related_functions(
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
            if caller and caller not in visited:
                discovered[caller] = {"primary_name": caller, "primary_address": "",
                                      "secondary_name": caller, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"caller of {fname}"}

        for callee in getattr(fc, "callees", []):
            if callee and callee not in visited:
                discovered[callee] = {"primary_name": callee, "primary_address": "",
                                      "secondary_name": callee, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"callee of {fname}"}

        # 2. Functions from traced call chains (entry points & sinks)
        for chain_str in getattr(fc, "caller_chain", [])[:3]:
            for part in chain_str.split(" → "):
                part = part.strip()
                if part and part not in visited:
                    discovered.setdefault(part, {
                        "primary_name": part, "primary_address": "",
                        "secondary_name": part, "secondary_address": "",
                        "similarity": 0.0, "confidence": 0.0,
                        "_discovered_via": f"call chain of {fname}",
                    })

    # 3. Functions added/removed in code diffs (from deep analysis)
    if code_analysis is not None:
        entries = getattr(code_analysis, "analyses", None)
        if entries is None:
            entries = getattr(code_analysis, "changes", [])
        for change in entries:
            desc = getattr(change, "change_description", "")
            # Extract "Added calls: func1, func2" from description
            for line in desc.split("\n"):
                if line.startswith("Added calls:") or line.startswith("Removed calls:"):
                    calls_str = line.split(":", 1)[1].strip()
                    for call_name in calls_str.split(","):
                        call_name = call_name.strip()
                        if call_name and call_name not in visited:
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


def build_deterministic_codeql_context(
    binql_tools: list,
    candidate_functions: list[CandidateFunction],
    unmatched_functions: list[UnmatchedFunction] | None = None,
    cve_id: str | None = None,
) -> "CodeQLQueryResult | None":
    """Build CodeQLQueryResult deterministically from the shared CodeQL dataset.

    For each candidate function, performs one paired context query to retrieve
    decompiled code, direct callers, direct callees, and string references.
    Recursive traces and web searches are intentionally excluded: this builder
    supplies bounded database evidence when the model cannot call tools.

    Returns None if tools are unavailable or produce no results.
    """
    from patchpoc.schemas.models import CodeQLQueryResult

    compare_ctx_tool = next(
        (t for t in binql_tools if getattr(t, "name", "") == "compare_function_context"),
        None,
    )
    if compare_ctx_tool is None:
        logger.warning(
            "compare_function_context tool not available for deterministic CodeQL"
        )
        return None

    function_contexts = query_candidate_batch(
        compare_ctx_tool=compare_ctx_tool,
        trace_callers_tool=None,
        trace_callees_tool=None,
        candidate_functions=candidate_functions,
        unmatched_functions=unmatched_functions or [],
    )

    if not function_contexts:
        return None

    return CodeQLQueryResult(function_contexts=function_contexts)


def query_candidate_batch(
    compare_ctx_tool,
    trace_callers_tool,
    trace_callees_tool,
    candidate_functions: list[CandidateFunction],
    unmatched_functions: list[UnmatchedFunction] | None = None,
) -> list[FunctionContext]:
    """Query CodeQL for a batch of candidate functions, returning FunctionContexts."""
    results: list[FunctionContext] = []
    for cand in candidate_functions:
        fc = query_single_function(
            compare_ctx_tool=compare_ctx_tool,
            trace_callers_tool=trace_callers_tool,
            trace_callees_tool=trace_callees_tool,
            primary_name=cand.primary_name,
            primary_addr=cand.primary_address,
            secondary_name=cand.secondary_name,
            secondary_addr=cand.secondary_address,
        )
        if fc is not None:
            results.append(fc)
    for unmatched in unmatched_functions or []:
        vulnerable_name = unmatched.name if unmatched.binary == "vulnerable" else ""
        vulnerable_address = unmatched.address if unmatched.binary == "vulnerable" else ""
        patched_name = unmatched.name if unmatched.binary == "patched" else ""
        patched_address = unmatched.address if unmatched.binary == "patched" else ""
        fc = query_single_function(
            compare_ctx_tool=compare_ctx_tool,
            trace_callers_tool=trace_callers_tool,
            trace_callees_tool=trace_callees_tool,
            primary_name=vulnerable_name,
            primary_addr=vulnerable_address,
            secondary_name=patched_name,
            secondary_addr=patched_address,
        )
        if fc is not None:
            results.append(fc)
    return results


# Feature context is resolved dynamically via web search — no static map.
# This ensures the pipeline works for ANY binary, not just specific targets.


def resolve_feature_context(
    function_name: str,
    caller_chain: list[str],
    callee_chain: list[str],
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
    from patchpoc.tools.web_search import web_search as ws_search

    parts: list[str] = []

    # Collect chain function names for search context
    chain_funcs: list[str] = []
    for chain_str in caller_chain[:3]:
        chain_funcs.extend(p.strip() for p in chain_str.split(" → "))
    for chain_str in callee_chain[:3]:
        chain_funcs.extend(p.strip() for p in chain_str.split(" → "))

    # Use web search to discover function purpose dynamically
    search_terms = [function_name]
    if cve_id:
        search_terms.append(cve_id)
    for fn in chain_funcs[:3]:
        if fn != function_name:
            search_terms.append(fn)
            break

    query = " ".join(search_terms) + " function source code"
    try:
        payload = ws_search(query=query, max_results=3)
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
    if not parts and cve_id:
        try:
            from patchpoc.tools.cve import get_cve_detail
            result = get_cve_detail(cve_id)
            detail = result.get("detail", result)
            if result.get("status") == "success":
                desc = detail.get("description", "")
                if desc:
                    parts.append(f"CVE context: {desc[:300]}")
        except Exception as e:
            logger.warning("CVE detail fetch for feature context failed (%s): %s", cve_id, e)

    if not parts:
        return ""

    return "; ".join(parts[:5])


def resolve_feature_contexts_batch(
    function_contexts: list,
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

        ctx = resolve_feature_context(
            function_name=name,
            caller_chain=caller_chain,
            callee_chain=callee_chain,
            cve_id=cve_id,
        )
        if ctx:
            results[name] = ctx
            logger.info("Feature context for %s: %s", name, ctx[:100])

    return results


def trace_call_chains(
    trace_callers_tool: object | None,
    trace_callees_tool: object | None,
    role: str,
    function_name: str,
    function_address: str,
    caller_depth: int = 5,
    callee_depth: int = 3,
) -> tuple[list[str], list[str]]:
    """Trace caller and callee chains for a function via BinQL MCP tools.

    Returns two lists of serialized chain representations:
      - caller_chain: list of "source → ... → target" strings (upstream)
      - callee_chain: list of "target → ... → sink" strings (downstream)

    Chains are ranked structurally without assigning semantics from function names.
    """
    caller_chains: list[str] = []
    callee_chains: list[str] = []

    lookup = function_name or function_address

    # Trace callers (upstream)
    if trace_callers_tool and lookup:
        try:
            raw = call_tool(
                trace_callers_tool,
                role=role,
                function_name_or_address=lookup,
                max_depth=caller_depth,
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                raw_chains = payload.get("chains", [])
                caller_chains = rank_chains(raw_chains, direction="callers")
                logger.info(
                    "Traced %d caller chains for %s (from %d raw)",
                    len(caller_chains), function_name, len(raw_chains),
                )
        except Exception as e:
            logger.debug("trace_callers failed for %s: %s", function_name, e)

    # Trace callees (downstream)
    if trace_callees_tool and lookup:
        try:
            raw = call_tool(
                trace_callees_tool,
                role=role,
                function_name_or_address=lookup,
                max_depth=callee_depth,
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                raw_chains = payload.get("chains", [])
                callee_chains = rank_chains(raw_chains, direction="callees")
                logger.info(
                    "Traced %d callee chains for %s (from %d raw)",
                    len(callee_chains), function_name, len(raw_chains),
                )
        except Exception as e:
            logger.debug("trace_callees failed for %s: %s", function_name, e)

    return caller_chains, callee_chains


def rank_chains(
    raw_chains: list[list[str]],
    direction: str,
    max_chains: int = 20,
) -> list[str]:
    """Deduplicate and rank call chains by structural directness."""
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

    unique.sort(key=lambda chain: (len(chain), tuple(chain)))

    # Format as arrow-separated strings, capped at max_chains
    formatted: list[str] = []
    for chain in unique[:max_chains]:
        formatted.append(" → ".join(chain))

    return formatted


def pick_best_chain(
    chain_strings: list[str],
    direction: str,
) -> list[str] | None:
    """Pick the shortest chain without inferring semantics from function names."""
    if not chain_strings:
        return None

    candidates: list[list[str]] = []
    for chain_str in chain_strings:
        parts = [p.strip() for p in chain_str.split(" → ")]
        if parts:
            candidates.append(parts)
    return min(candidates, key=len, default=None)


def build_deterministic_deep_analysis(
    codeql_result: "CodeQLQueryResult",
) -> "DeepAnalysisResult | None":
    """Build DeepAnalysisResult deterministically from CodeQL context diffs.

    For each function with different vuln/patched code, creates a DeepAnalysisEntry
    describing the difference. This eliminates the need for the LLM
    to parse and compare decompiled code itself.

    Returns None if no changes were found.
    """
    from patchpoc.schemas.models import DeepAnalysisEntry, DeepAnalysisResult

    entries: list[DeepAnalysisEntry] = []

    for ctx in codeql_result.function_contexts:
        vuln = ctx.vuln_decompiled_code
        patched = ctx.patched_decompiled_code

        if (
            vuln == "(not available)"
            and patched == "(not available)"
            and not ctx.context_changes
        ):
            continue
        if vuln.strip() == patched.strip():
            # Double-check with normalization in case only addresses differ
            if (
                normalize_decompiled(vuln) == normalize_decompiled(patched)
                and not ctx.context_changes
            ):
                continue

        # Preserve structural change evidence without classifying it from names
        # or decompiler text patterns.
        vuln_lines = set(vuln.splitlines()) if vuln else set()
        patched_lines = set(patched.splitlines()) if patched else set()
        added_lines = patched_lines - vuln_lines
        removed_lines = vuln_lines - patched_lines

        # Build change description
        desc_parts = [
            f"Lines added: {len(added_lines)}, removed: {len(removed_lines)}"
        ]

        if ctx.code_diff:
            desc_parts.append(f"\nUnified diff:\n{ctx.code_diff}")
        if ctx.context_changes:
            desc_parts.append(
                "Changed evidence: " + ", ".join(ctx.context_changes)
            )

        entry = DeepAnalysisEntry(
            function_name=ctx.function_name,
            change_description="\n".join(desc_parts),
            is_security_relevant=False,
            reasoning=(
                "Security relevance is intentionally not classified by the "
                "deterministic context builder"
            ),
            needs_more_context=False,
            additional_functions_needed=[],
            summary="",
        )
        entries.append(entry)
        logger.info(
            "Prepared structural code change context for %s",
            ctx.function_name,
        )

    if not entries:
        return None

    return DeepAnalysisResult(analyses=entries, total_functions_explored=len(entries))


def build_deterministic_vuln_analysis(
    deep_analysis: "DeepAnalysisResult",
    codeql_result: "CodeQLQueryResult",
    cve_id: str | None = None,
) -> "VulnAnalysisResult | None":
    """Build VulnAnalysisResult deterministically from deep analysis and CodeQL context.

    Maps every code change to an unclassified finding for downstream analysis.
    Static text and function names are not sufficient to assign a CWE, CVSS score,
    or security impact deterministically.

    Returns None if no changes exist at all.
    """
    from patchpoc.schemas.models import (
        CVSS31Metrics,
        SeverityLevel,
        VulnAnalysisResult,
        VulnerabilityFinding,
    )

    # Build a lookup from function name → FunctionContext
    ctx_by_name = {
        fc.function_name: fc for fc in codeql_result.function_contexts
    }

    findings: list[VulnerabilityFinding] = []

    for change in deep_analysis.analyses:
        # Tiered confidence: security-relevant changes get higher confidence
        is_sec = change.is_security_relevant

        # Get function context for this change
        fc = ctx_by_name.get(change.function_name)

        confidence = 0.5 if is_sec else 0.2

        # Build root cause from the change analysis
        root_cause = change.reasoning
        if len(root_cause) < 10:
            root_cause = f"Security-relevant change in {change.function_name}: {change.change_description[:200]}"

        # FunctionContext contains graph neighborhoods, not source-to-sink or
        # taint evidence. Leave these fields empty until a later stage provides
        # one evidence record for every reported transition.
        source_func = None
        sink_func = None
        call_chain: list[str] = []
        attack_vectors = [
            f"Changed code path in {change.function_name}; external reachability is unverified"
        ]

        address = fc.address if fc else "unknown"

        finding = VulnerabilityFinding(
            function_name=change.function_name,
            function_address=address,
            vulnerability_type="Unclassified Patch Change",
            cwe_id="CWE-1000",
            cve_id=cve_id,
            root_cause=root_cause,
            severity=SeverityLevel.INFO,
            cvss_estimate=0.0,
            cvss_metrics=CVSS31Metrics(
                attack_vector="local",
                attack_complexity="high",
                privileges_required="high",
                user_interaction="required",
                scope="unchanged",
                confidentiality="none",
                integrity="none",
                availability="none",
            ),
            exploitability=(
                "Impact is unverified by deterministic diff classification; "
                "targeted static reachability and value-flow validation are required"
            ),
            attack_vectors=attack_vectors,
            confidence=confidence,
            source_function=source_func,
            sink_function=sink_func,
            call_chain=call_chain,
            feature_context=fc.feature_context if fc is not None else "",
        )
        findings.append(finding)
        logger.info(
            "Vuln analysis: %s — unclassified, confidence=%.1f",
            change.function_name,
            confidence,
        )

    if not findings:
        return None

    # Sort by confidence descending so highest-confidence findings appear first
    findings.sort(key=lambda f: (-f.confidence, -f.cvss_estimate))

    return VulnAnalysisResult(findings=findings)
