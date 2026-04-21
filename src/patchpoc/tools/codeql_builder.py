"""Deterministic CodeQL context building and vulnerability analysis.

Extracted from ``patchpoc.cli`` to keep the CLI module focused on
orchestration.  All public functions are pure helpers with no side-effects
beyond logging.
"""

from __future__ import annotations

import json
import logging
import re

logger = logging.getLogger("patchpoc")

# Regex for normalizing decompiled code before comparison.
# Strips hex addresses and numeric literals that differ only due to relocation.
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{4,16}\b")
_WHITESPACE_RE = re.compile(r"[ \t]+")


def normalize_decompiled(code: str) -> str:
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
            raw = call_tool(
                get_ctx_tool,
                database_path=vuln_db,
                function_name_or_address=lookup,
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                ctx = payload.get("context", {})
                vuln_code = extract_decompiled_code(ctx.get("decompiled_code", ""))
                vuln_callers = extract_names_from_table(ctx.get("callers", ""))
                vuln_callees = extract_names_from_table(ctx.get("callees", ""))
                vuln_strings = extract_strings_from_table(ctx.get("strings", ""))
                if vuln_code:
                    break
        except Exception as e:
            logger.debug("CodeQL vuln query failed for %s: %s", lookup, e)

    # Query patched database
    for lookup in [secondary_name, secondary_addr, primary_name]:
        if not lookup:
            continue
        try:
            raw = call_tool(
                get_ctx_tool,
                database_path=patched_db,
                function_name_or_address=lookup,
            )
            payload = parse_json_payload(raw)
            if payload.get("status") == "success":
                ctx = payload.get("context", {})
                patched_code = extract_decompiled_code(ctx.get("decompiled_code", ""))
                extract_names_from_table(ctx.get("callers", ""))
                extract_names_from_table(ctx.get("callees", ""))
                extract_strings_from_table(ctx.get("strings", ""))
                if patched_code:
                    break
        except Exception as e:
            logger.debug("CodeQL patched query failed for %s: %s", lookup, e)

    if not vuln_code and not patched_code:
        logger.debug("No decompiled code for %s — skipping", primary_name)
        return None

    if vuln_code and patched_code:
        if normalize_decompiled(vuln_code) == normalize_decompiled(patched_code):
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
    caller_chain, callee_chain = trace_call_chains(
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
    from patchpoc.tools.diff_builder import is_compiler_artifact

    discovered: dict[str, dict] = {}  # name → candidate dict

    for fc in function_contexts:
        fname = fc.function_name

        # 1. Direct callers/callees of patched functions
        for caller in getattr(fc, "callers", []):
            if caller and caller not in visited and not is_compiler_artifact(caller):
                discovered[caller] = {"primary_name": caller, "primary_address": "",
                                      "secondary_name": caller, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"caller of {fname}"}

        for callee in getattr(fc, "callees", []):
            if callee and callee not in visited and not is_compiler_artifact(callee):
                discovered[callee] = {"primary_name": callee, "primary_address": "",
                                      "secondary_name": callee, "secondary_address": "",
                                      "similarity": 0.0, "confidence": 0.0,
                                      "_discovered_via": f"callee of {fname}"}

        # 2. Functions from traced call chains (entry points & sinks)
        for chain_str in getattr(fc, "caller_chain", [])[:3]:
            for part in chain_str.split(" → "):
                part = part.strip()
                if part and part not in visited and not is_compiler_artifact(part):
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
                        if (call_name and call_name not in visited
                                and not is_compiler_artifact(call_name)):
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
    vuln_db: str,
    patched_db: str,
    candidate_functions: list,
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

    function_contexts = query_candidate_batch(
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
    feature_map = resolve_feature_contexts_batch(
        function_contexts=function_contexts,
        cve_id=cve_id,
    )
    for fc in function_contexts:
        if fc.function_name in feature_map:
            fc.feature_context = feature_map[fc.function_name]

    return CodeQLQueryResult(function_contexts=function_contexts)


def query_candidate_batch(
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

        fc = query_single_function(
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
        if fn != function_name and fn not in ("main", "_start"):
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
            raw = call_tool(
                trace_callers_tool,
                database_path=database_path,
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
                database_path=database_path,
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


def pick_best_chain(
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

        if vuln == "(not available)" and patched == "(not available)":
            continue
        if vuln.strip() == patched.strip():
            # Double-check with normalization in case only addresses differ
            if normalize_decompiled(vuln) == normalize_decompiled(patched):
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

        entry = DeepAnalysisEntry(
            function_name=ctx.function_name,
            change_description="\n".join(desc_parts),
            is_security_relevant=is_security,
            reasoning="; ".join(reasoning_parts),
            needs_more_context=False,
            additional_functions_needed=[],
            summary="",
        )
        entries.append(entry)
        logger.info(
            "Code analysis: %s — security_relevant=%s, added_calls=%s",
            ctx.function_name, is_security, added_calls,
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

    for change in deep_analysis.analyses:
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
            best_caller_chain = pick_best_chain(
                fc.caller_chain, direction="callers"
            )
            # Use traced callee chains to find the best target → sink path
            best_callee_chain = pick_best_chain(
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
