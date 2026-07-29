"""BinQL MCP Server - query pre-built CodeQL databases.

This server exposes tools to query CodeQL databases that were built
during the Docker preprocessing phase. It does NOT trigger database creation.
"""

import difflib
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, cast

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from mcp_servers.binql.codeql_server import CodeQLServerError, PersistentCodeQLRuntime

logger = logging.getLogger(__name__)

mcp = FastMCP("BinQL MCP Server")

MAX_BATCH_CANDIDATES = 100
MAX_CONTEXT_ITEMS = 64
MAX_CODE_SLICE_LINES = 200
MAX_PAGE_SIZE = 200
MAX_MEMORY_READ_BYTES = 4096
MAX_MEMORY_READ_CACHE_ENTRIES = 1024


def _resolve_ql_lib_dir() -> Path:
    """Locate the shared QL library in an image or source checkout."""
    if configured := os.getenv("VDENTIFY_QL_DIR"):
        ql_dir = Path(configured).expanduser().resolve()
        if not (ql_dir / "Binary.qll").is_file():
            raise RuntimeError(f"VDENTIFY_QL_DIR does not contain Binary.qll: {ql_dir}")
        return ql_dir

    server_path = Path(__file__).resolve()
    candidates = [server_path.parent / "ql", Path.cwd() / "ql"]
    candidates.extend(
        parent / "ql" for parent in server_path.parents if (parent / "pyproject.toml").is_file()
    )
    for candidate in candidates:
        if (candidate / "Binary.qll").is_file():
            return candidate.resolve()
    searched = ", ".join(str(candidate) for candidate in candidates)
    raise RuntimeError(f"Unable to locate ql/Binary.qll; searched: {searched}")


def _resolve_codeql_executable() -> str:
    """Resolve CodeQL from an executable, install directory, or PATH."""
    configured = os.getenv("CODEQL_BINARY_PATH")
    if configured:
        configured_path = Path(configured).expanduser()
        executable = configured_path / "codeql" if configured_path.is_dir() else configured_path
        if executable.is_file() and os.access(executable, os.X_OK):
            return str(executable.resolve())
        if resolved := shutil.which(configured):
            return resolved

    if resolved := shutil.which("codeql"):
        return resolved
    raise RuntimeError("CodeQL executable not found; set CODEQL_BINARY_PATH or add codeql to PATH")


# Temp query files live beside Binary.qll so `import Binary` resolves.
_QL_LIB_DIR = _resolve_ql_lib_dir()
_CODEQL_RUNTIME: PersistentCodeQLRuntime | None = None
_CODEQL_RUNTIME_CREATION_LOCK = threading.Lock()


def _codeql_runtime() -> PersistentCodeQLRuntime:
    global _CODEQL_RUNTIME
    if _CODEQL_RUNTIME is None:
        with _CODEQL_RUNTIME_CREATION_LOCK:
            if _CODEQL_RUNTIME is None:
                _CODEQL_RUNTIME = PersistentCodeQLRuntime(
                    _resolve_codeql_executable(), _QL_LIB_DIR.parent
                )
    return _CODEQL_RUNTIME


InputRole = Literal["before", "after"]


class _LiefBinary(Protocol):
    def get_content_from_virtual_address(
        self, virtual_address: int, size: int
    ) -> bytes | memoryview: ...


@dataclass(frozen=True)
class _MemorySegment:
    name: str
    start: int
    end: int
    permissions: object


@dataclass
class _BinaryMemoryImage:
    path: Path
    logical_name: str
    file_identity: tuple[int, int, int]
    database_identity: tuple[str, int, int]
    binary: _LiefBinary
    segments: tuple[_MemorySegment, ...]
    reads: OrderedDict[tuple[int, int], bytes] = field(default_factory=OrderedDict)
    lock: threading.Lock = field(default_factory=threading.Lock)


_BINARY_IMAGE_CACHE: dict[InputRole, _BinaryMemoryImage] = {}
_BINARY_IMAGE_CACHE_LOCK = threading.Lock()


def _configured_database_path() -> str:
    """Resolve the shared multi-binary database mounted for this analysis."""
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output"))
    return _validate_database_path(str(output_root / "codeql-db"))


def _readiness_error() -> str | None:
    """Return why the BinQL service is not ready, or ``None`` when ready."""
    try:
        _resolve_codeql_executable()
        _configured_database_path()
    except (RuntimeError, ValueError) as error:
        return str(error)
    if not _codeql_runtime().is_ready:
        return "Persistent CodeQL runtime is not ready"
    return None


def _validate_database_path(database_path: str) -> str:
    """Validate and normalize a binary CodeQL database path."""
    path = Path(database_path)
    if not path.is_absolute():
        raise ValueError(
            "database_path must be the absolute path supplied by the task "
            f"context, got {database_path!r}"
        )
    resolved = path.resolve()
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    try:
        resolved.relative_to(output_root)
    except ValueError as error:
        raise ValueError(f"CodeQL database path escapes output root: {database_path!r}") from error
    if not resolved.is_dir():
        raise ValueError(f"CodeQL database directory does not exist: {resolved}")

    dbscheme = resolved / "db-binary" / "binary.dbscheme"
    if not dbscheme.is_file():
        raise ValueError(f"Not a binary CodeQL database: missing {dbscheme}")
    return str(resolved)


@mcp.tool()
def validate_query(ql_query: str) -> str:
    """Check a CodeQL query for syntax and type errors without executing it.

    Use this BEFORE run_query to catch mistakes cheaply — compilation is
    much faster than a full database evaluation.

    Args:
        ql_query: The QL query string to validate.

    Returns:
        JSON string with ``status`` ("valid" or "invalid") and any error details.
    """
    logger.info("Tool call: validate_query(query_length=%d)", len(ql_query))
    query_path = None
    try:
        database_path = _configured_database_path()
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(ql_query)
            query_path = tmp.name

        compile_error = _compile_query(database_path, query_path)
        if compile_error is None:
            logger.info("validate_query: query is valid")
            return json.dumps({"status": "valid"})
        else:
            logger.info("validate_query: query is invalid — %s", compile_error[:200])
            return json.dumps({"status": "invalid", "error": compile_error})
    except Exception as e:
        logger.error("validate_query failed: %s", e)
        return json.dumps({"status": "invalid", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


@mcp.tool()
def run_query(ql_query: str) -> str:
    """Execute an arbitrary CodeQL query against a pre-built binary database.

    Args:
        ql_query: The QL query string to execute.

    Returns:
        JSON string with query results.
    """
    logger.info("Tool call: run_query(query_length=%d)", len(ql_query))
    query_path = None
    try:
        database_path = _configured_database_path()
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(ql_query)
            query_path = tmp.name

        result = _execute_query_file(database_path, query_path)
        logger.info("run_query: status=%s", result.get("status", "unknown"))
        return json.dumps(result)
    except Exception as e:
        logger.error("run_query failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


@mcp.tool()
def get_function_context(
    role: InputRole,
    function_name_or_address: str,
) -> str:
    """Get structured context for a function in one CodeQL evaluation.

    Args:
        role: Comparison input role: ``before`` or ``after``.
        function_name_or_address: Function name or hex address to look up.

    Returns:
        JSON with matched function metadata, decompiled code, direct callers,
        and direct callees. If a name is ambiguous, every matching function is
        returned; use its address for the next lookup.
    """
    logger.info(
        "Tool call: get_function_context(role=%s, function=%s)", role, function_name_or_address
    )
    try:
        database_path = _configured_database_path()
        functions = _query_function_context(database_path, role, function_name_or_address)
        logger.info(
            "get_function_context: completed for %s (%d matches)",
            function_name_or_address,
            len(functions),
        )
        return json.dumps(
            {
                "status": "success",
                "lookup": function_name_or_address,
                "match_count": len(functions),
                "functions": functions,
            }
        )
    except Exception as e:
        logger.error("get_function_context failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def compare_function_context(
    before_function: str = "",
    after_function: str = "",
) -> str:
    """Compare one function across both inputs in one CodeQL evaluation.

    Use this as the first tool for a BinDiff candidate. It avoids duplicate
    tool calls and returns both versions in the same structured response.

    Args:
        before_function: Before-change function name/address, or empty.
        after_function: After-change function name/address, or empty.
    """
    if not before_function and not after_function:
        return json.dumps(
            {
                "status": "failure",
                "error": "At least one function selector is required",
            }
        )
    logger.info(
        "Tool call: compare_function_context(before=%s, after=%s)",
        before_function,
        after_function,
    )
    try:
        contexts = _query_function_contexts(
            _configured_database_path(),
            {"before": before_function, "after": after_function},
        )
        requested_roles: tuple[tuple[InputRole, str], ...] = (
            ("before", before_function),
            ("after", after_function),
        )
        missing_roles = [
            role for role, selector in requested_roles if selector and not contexts[role]
        ]
        if missing_roles:
            return json.dumps(
                {
                    "status": "failure",
                    "error": "No function matched one or more requested selectors",
                    "missing_roles": missing_roles,
                    "before_lookup": before_function,
                    "after_lookup": after_function,
                }
            )
        return json.dumps(
            {
                "status": "success",
                "before_lookup": before_function,
                "after_lookup": after_function,
                "before": contexts["before"],
                "after": contexts["after"],
            }
        )
    except Exception as e:
        logger.error("compare_function_context failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


def _evidence_reference(role: InputRole, context: dict) -> dict:
    code = context["decompiled_code"]
    address = context["address"]
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    identity = hashlib.sha256(f"{role}\0{address}\0decompiled_code".encode("utf-8")).hexdigest()[
        :24
    ]
    return {
        "evidence_id": identity,
        "role": role,
        "function_name": context["name"],
        "function_address": address,
        "kind": "decompiled_code",
        "line_count": len(code.splitlines()),
        "content_digest": digest,
    }


def _diff_hunks(
    before_code: str,
    after_code: str,
    *,
    context_lines: int,
    hunk_offset: int,
    hunk_limit: int,
    hunk_line_limit: int,
) -> tuple[list[dict], bool]:
    diff = list(
        difflib.unified_diff(
            before_code.splitlines(),
            after_code.splitlines(),
            fromfile="before",
            tofile="after",
            n=context_lines,
            lineterm="",
        )
    )
    header = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    raw_hunks: list[dict] = []
    current: dict | None = None
    for line in diff[2:]:
        match = header.match(line)
        if match:
            if current is not None:
                raw_hunks.append(current)
            before_start = int(match.group(1))
            before_count = int(match.group(2) or "1")
            after_start = int(match.group(3))
            after_count = int(match.group(4) or "1")
            current = {
                "before_start": before_start,
                "before_end": before_start + before_count,
                "after_start": after_start,
                "after_end": after_start + after_count,
                "lines": [],
                "truncated": False,
            }
            continue
        if current is not None:
            current["lines"].append(line)
    if current is not None:
        raw_hunks.append(current)

    selected = raw_hunks[hunk_offset : hunk_offset + hunk_limit]
    for hunk in selected:
        lines = hunk["lines"]
        if len(lines) > hunk_line_limit:
            hunk["lines"] = lines[:hunk_line_limit]
            hunk["truncated"] = True
    return selected, hunk_offset + len(selected) < len(raw_hunks)


def _compact_side(
    role: InputRole,
    context: dict | None,
    assembly_digest: str = "",
) -> dict | None:
    if context is None:
        return None
    callers = sorted({entry["name"] for entry in context["callers"]})
    callees = sorted({entry["name"] for entry in context["callees"]})
    strings = sorted({entry["value"] for entry in context["strings"]})
    statuses = sorted(
        context["analysis_status"],
        key=lambda item: (item["stage"], item["status"], item["error_kind"], item["message"]),
    )
    return {
        "role": role,
        "function_name": context["name"],
        "function_address": context["address"],
        "callers": callers[:MAX_CONTEXT_ITEMS],
        "callees": callees[:MAX_CONTEXT_ITEMS],
        "string_references": strings[:MAX_CONTEXT_ITEMS],
        "caller_count": len(callers),
        "callee_count": len(callees),
        "string_reference_count": len(strings),
        "context_truncated": max(len(callers), len(callees), len(strings)) > MAX_CONTEXT_ITEMS,
        "analysis_status": statuses,
        "name_provenance": context.get("name_provenance", {"source": "ida"}),
        "code_reference": _evidence_reference(role, context),
        "assembly_digest": assembly_digest,
    }


def _query_instruction_fingerprints(
    selectors: dict[InputRole, list[str]],
) -> dict[tuple[str, str, str], str]:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and " + _function_filter(selector) + ")"
        for role, role_selectors in selectors.items()
        for selector in sorted(set(role_selectors))
        if selector
    ]
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::Instruction instruction, int operandIndex, string operand
        where input.getFile() = f.getFile() and ({" or ".join(filters)}) and
          instruction.getFunction() = f and (
            operandIndex = -1 and operand = ""
            or exists(Binary::Operand op |
              op.getInstruction() = instruction and
              operandIndex = op.getIndex() and (
                exists(Binary::Function target |
                  target = op.getTargetFunction() and
                  operand = "function:" + target.getName())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  exists(Binary::String s |
                    op.getOperandAddress() = s.getStringAddress() and
                    operand = "string:" + s.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String s |
                    op.getOperandAddress() = s.getStringAddress()) and
                  operand = op.getFormatted()
              ))
          )
        select input.getRole(), f.getName(), f.getAddressStart(),
          instruction.getAddress(), instruction.getMnemonic(), operandIndex, operand
    """
    grouped: dict[tuple[str, str, str], list[tuple[int, int, str, str]]] = {}
    for role, name, function_address, address, mnemonic, index, operand in _run_json_query(query):
        key = (role, name, function_address)
        grouped.setdefault(key, []).append(
            (
                int(address, 16),
                int(index),
                mnemonic,
                operand,
            )
        )
    return {
        key: hashlib.sha256(
            json.dumps(
                [(mnemonic, index, operand) for _, index, mnemonic, operand in sorted(entries)],
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        for key, entries in grouped.items()
    }


@mcp.tool()
def compare_function_evidence_batch(
    candidates: list[dict[str, str | float]],
    hunk_offset: int,
    hunk_limit: int,
    context_lines: int,
    hunk_line_limit: int,
) -> str:
    """Build compact paired evidence for a candidate batch.

    This deterministic collection tool retains full pseudocode in CodeQL and
    returns only changed hunks, graph/string deltas, analysis status, and stable
    references. It is intended for the orchestrator, not for LLM exploration.
    """
    if not candidates:
        return json.dumps({"status": "failure", "error": "candidates is empty"})
    if len(candidates) > MAX_BATCH_CANDIDATES:
        return json.dumps(
            {
                "status": "failure",
                "error": f"candidates exceeds maximum {MAX_BATCH_CANDIDATES}",
            }
        )
    if min(hunk_offset, hunk_limit, context_lines, hunk_line_limit) < 0:
        return json.dumps({"status": "failure", "error": "limits must be non-negative"})
    if hunk_limit == 0 or hunk_line_limit == 0:
        return json.dumps({"status": "failure", "error": "limits must be positive"})

    database_path = _configured_database_path()
    selectors: dict[InputRole, list[str]] = {"before": [], "after": []}
    for candidate in candidates:
        before_selector = str(candidate.get("before_function", ""))
        after_selector = str(candidate.get("after_function", ""))
        if before_selector:
            selectors["before"].append(before_selector)
        if after_selector:
            selectors["after"].append(after_selector)
    contexts = _query_function_context_batch(database_path, selectors)
    instruction_fingerprints = _query_instruction_fingerprints(selectors)

    evidence: list[dict] = []
    for candidate in candidates:
        candidate_id = str(candidate["candidate_id"])
        before_selector = str(candidate.get("before_function", ""))
        after_selector = str(candidate.get("after_function", ""))
        if not before_selector and not after_selector:
            return json.dumps(
                {
                    "status": "failure",
                    "error": f"candidate {candidate_id!r} has no function selector",
                }
            )
        before_matches = _resolve_contexts(contexts["before"], before_selector)
        after_matches = _resolve_contexts(contexts["after"], after_selector)
        if len(before_matches) > 1 or len(after_matches) > 1:
            return json.dumps(
                {
                    "status": "failure",
                    "error": f"candidate {candidate_id!r} resolved ambiguously",
                }
            )
        before_context = before_matches[0] if before_matches else None
        after_context = after_matches[0] if after_matches else None
        if before_selector and before_context is None:
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "before",
                    "selector": before_selector,
                    "error": f"before selector not found: {before_selector}",
                }
            )
        if after_selector and after_context is None:
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "after",
                    "selector": after_selector,
                    "error": f"after selector not found: {after_selector}",
                }
            )

        before_digest = (
            instruction_fingerprints.get(
                ("before", before_context["name"], before_context["address"]), ""
            )
            if before_context
            else ""
        )
        after_digest = (
            instruction_fingerprints.get(
                ("after", after_context["name"], after_context["address"]), ""
            )
            if after_context
            else ""
        )
        before_side = _compact_side("before", before_context, before_digest)
        after_side = _compact_side("after", after_context, after_digest)
        before_code = before_context["decompiled_code"] if before_context else ""
        after_code = after_context["decompiled_code"] if after_context else ""
        hunks, has_more = _diff_hunks(
            before_code,
            after_code,
            context_lines=context_lines,
            hunk_offset=hunk_offset,
            hunk_limit=hunk_limit,
            hunk_line_limit=hunk_line_limit,
        )
        before_callers = (
            {entry["name"] for entry in before_context["callers"]} if before_context else set()
        )
        after_callers = (
            {entry["name"] for entry in after_context["callers"]} if after_context else set()
        )
        before_callees = (
            {entry["name"] for entry in before_context["callees"]} if before_context else set()
        )
        after_callees = (
            {entry["name"] for entry in after_context["callees"]} if after_context else set()
        )
        before_strings = (
            {entry["value"] for entry in before_context["strings"]} if before_context else set()
        )
        after_strings = (
            {entry["value"] for entry in after_context["strings"]} if after_context else set()
        )
        changed: list[str] = []
        if before_context is None or after_context is None:
            changed.append("function")
        if before_code != after_code:
            changed.append("pseudocode")
        if before_digest != after_digest:
            changed.append("assembly")
        if before_callers != after_callers or before_callees != after_callees:
            changed.append("call_graph")
        if before_strings != after_strings:
            changed.append("strings")
        before_status = before_side["analysis_status"] if before_side else []
        after_status = after_side["analysis_status"] if after_side else []
        if before_status != after_status:
            changed.append("analysis_status")

        evidence.append(
            {
                "candidate_id": candidate_id,
                "similarity": float(candidate.get("similarity", 0.0)),
                "confidence": float(candidate.get("confidence", 0.0)),
                "before": before_side,
                "after": after_side,
                "diff_hunks": hunks,
                "changed_evidence": changed,
                "added_callers": sorted(after_callers - before_callers)[:MAX_CONTEXT_ITEMS],
                "removed_callers": sorted(before_callers - after_callers)[:MAX_CONTEXT_ITEMS],
                "added_callees": sorted(after_callees - before_callees)[:MAX_CONTEXT_ITEMS],
                "removed_callees": sorted(before_callees - after_callees)[:MAX_CONTEXT_ITEMS],
                "added_strings": sorted(after_strings - before_strings)[:MAX_CONTEXT_ITEMS],
                "removed_strings": sorted(before_strings - after_strings)[:MAX_CONTEXT_ITEMS],
                "has_more_diff_hunks": has_more,
            }
        )
    return json.dumps({"status": "success", "candidates": evidence})


def _function_selector(variable: str, function_name_or_address: str) -> str:
    """Build a QL predicate from a validated address or escaped name."""
    if function_name_or_address.startswith("0x"):
        if re.fullmatch(r"0x[0-9a-fA-F]+", function_name_or_address) is None:
            raise ValueError("Invalid hexadecimal function address")
        significant_digits = function_name_or_address[2:].lstrip("0") or "0"
        address_pattern = f"^0x0*{significant_digits.lower()}$"
        return f"{variable}.getAddressStart().regexpMatch({json.dumps(address_pattern)})"
    return f"{variable}.getName() = {json.dumps(function_name_or_address)}"


def _function_filter(function_name_or_address: str) -> str:
    return _function_selector("f", function_name_or_address)


def _function_or_instruction_selector(
    variable: str,
    function_name_or_address: str,
) -> str:
    """Select a function by identity or by an instruction it owns."""
    function_selector = _function_selector(variable, function_name_or_address)
    if not function_name_or_address.startswith("0x"):
        return function_selector
    significant_digits = function_name_or_address[2:].lstrip("0") or "0"
    address_pattern = f"^0x0*{significant_digits.lower()}$"
    return (
        f"({function_selector} or exists(Binary::Instruction selectedInstruction | "
        f"selectedInstruction.getFunction() = {variable} and "
        f"selectedInstruction.getAddress().regexpMatch({json.dumps(address_pattern)})))"
    )


def _build_function_context_query(selectors: dict[InputRole, str]) -> str:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and " + _function_filter(selector) + ")"
        for role, selector in selectors.items()
        if selector
    ]
    return _build_function_context_query_from_filter(" or ".join(filters))


def _build_function_context_batch_query(
    selectors: dict[InputRole, list[str]],
) -> str:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and " + _function_filter(selector) + ")"
        for role, role_selectors in selectors.items()
        for selector in sorted(set(role_selectors))
        if selector
    ]
    if not filters:
        raise ValueError("at least one function selector is required")
    return _build_function_context_query_from_filter(" or ".join(filters))


def _build_function_context_query_from_filter(input_filter: str) -> str:
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, string inputRole,
          string functionAddress, string kind, string value, string relatedAddress,
          string analysisStatus, string errorKind, string errorMessage,
          string provenanceName, string provenanceFamily, string provenanceVersion,
          string provenanceReason, string provenancePath, string provenanceSha256,
          string provenanceCommit, int provenanceConfidence
        where input.getFile() = f.getFile() and inputRole = input.getRole() and
          functionAddress = f.getAddressStart() and ({input_filter}) and (
          (
            (
              kind = "function" and value = "" and relatedAddress = "" and
                analysisStatus = "" and errorKind = "" and errorMessage = ""
              or exists(Binary::DecompiledCode d |
                d.getFunction() = f and kind = "decompiled_code" and
                value = d.getCode() and relatedAddress = "" and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Call c |
                c.getCallee() = f and kind = "caller" and
                value = c.getCaller().getName() and
                relatedAddress = c.getCaller().getAddressStart() and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Call c |
                c.getCaller() = f and kind = "callee" and
                value = c.getCallee().getName() and
                relatedAddress = c.getCallee().getAddressStart() and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Instruction i, Binary::Operand o, Binary::String s |
                i.getFunction() = f and o.getInstruction() = i and
                o.getOperandAddress() = s.getStringAddress() and
                kind = "string" and value = s.getValue() and
                relatedAddress = s.getAddress() and analysisStatus = "" and
                errorKind = "" and errorMessage = "")
              or exists(Binary::FunctionAnalysisStatus s |
                s.getFunction() = f and kind = "analysis_status" and
                value = s.getStage() and relatedAddress = "" and
                analysisStatus = s.getStatus() and errorKind = s.getErrorKind() and
                errorMessage = s.getMessage())
            ) and provenanceName = "" and provenanceFamily = "" and
              provenanceVersion = "" and provenanceReason = "" and
              provenancePath = "" and provenanceSha256 = "" and
              provenanceCommit = "" and provenanceConfidence = -1
          )
          or exists(
            Binary::FlirtFunctionMatch match,
            Binary::FlirtSignatureApplication application
          |
            match.getFunction() = f and match.getApplication() = application and
            kind = "flirt_name" and value = "" and relatedAddress = "" and
            analysisStatus = "" and errorKind = "" and errorMessage = "" and
            provenanceName = match.getName() and
            provenanceFamily = application.getLibraryFamily() and
            provenanceVersion = application.getPackageVersion() and
            provenanceReason = application.getSelectionReason() and
            provenancePath = application.getSignaturePath() and
            provenanceSha256 = application.getSignatureSha256() and
            provenanceCommit = application.getRepositoryCommit() and
            provenanceConfidence = application.getConfidence()
          )
        )
        select inputRole, kind, f.getName(), functionAddress, value,
          relatedAddress, analysisStatus, errorKind, errorMessage,
          provenanceName, provenanceFamily, provenanceVersion, provenanceReason,
          provenancePath, provenanceSha256, provenanceCommit, provenanceConfidence
        order by inputRole, functionAddress, kind, relatedAddress, value
    """


def _query_function_context(
    database_path: str,
    role: InputRole,
    function_name_or_address: str,
) -> list[dict]:
    return _query_function_contexts(database_path, {role: function_name_or_address})[role]


def _query_function_contexts(
    database_path: str,
    selectors: dict[InputRole, str],
) -> dict[InputRole, list[dict]]:
    return _execute_function_context_query(
        database_path,
        _build_function_context_query(selectors),
        tuple(selectors),
    )


def _query_function_context_batch(
    database_path: str,
    selectors: dict[InputRole, list[str]],
) -> dict[InputRole, list[dict]]:
    return _execute_function_context_query(
        database_path,
        _build_function_context_batch_query(selectors),
        tuple(selectors),
    )


def _execute_function_context_query(
    database_path: str,
    query: str,
    roles: tuple[InputRole, ...],
) -> dict[InputRole, list[dict]]:
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name

        result = _execute_query_json(database_path, query_path)
        if result.get("status") != "success":
            raise RuntimeError(result.get("error", "CodeQL context query failed"))

        contexts: dict[tuple[str, str, str], dict] = {}
        for row in result["tuples"]:
            (
                role,
                kind,
                name,
                address,
                value,
                related_address,
                analysis_status,
                error_kind,
                error_message,
                provenance_name,
                provenance_family,
                provenance_version,
                provenance_reason,
                provenance_path,
                provenance_sha256,
                provenance_commit,
                provenance_confidence,
            ) = row
            key = (role, name, address)
            context = contexts.setdefault(
                key,
                {
                    "name": name,
                    "address": address,
                    "decompiled_code": "",
                    "callers": [],
                    "callees": [],
                    "strings": [],
                    "analysis_status": [],
                    "name_provenance": {"source": "ida"},
                },
            )
            if kind == "decompiled_code":
                context["decompiled_code"] = value
            elif kind == "caller":
                context["callers"].append(
                    {
                        "name": value,
                        "address": related_address,
                    }
                )
            elif kind == "callee":
                context["callees"].append(
                    {
                        "name": value,
                        "address": related_address,
                    }
                )
            elif kind == "string":
                context["strings"].append(
                    {
                        "value": value,
                        "address": related_address,
                    }
                )
            elif kind == "analysis_status":
                context["analysis_status"].append(
                    {
                        "stage": value,
                        "status": analysis_status,
                        "error_kind": error_kind,
                        "message": error_message,
                    }
                )
            elif kind == "flirt_name":
                context["name_provenance"] = {
                    "source": "custom_flirt",
                    "name": provenance_name,
                    "library_family": provenance_family,
                    "package_version": provenance_version,
                    "selection_reason": provenance_reason,
                    "confidence": provenance_confidence,
                    "signature_path": provenance_path,
                    "signature_sha256": provenance_sha256,
                    "repository_commit": provenance_commit,
                }
        return {
            role: [
                context
                for (context_role, _, _), context in contexts.items()
                if context_role == role
            ]
            for role in roles
        }
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _resolve_contexts(contexts: list[dict], selector: str) -> list[dict]:
    if not selector:
        return []
    if selector.startswith("0x"):
        expected = int(selector, 16)
        return [context for context in contexts if int(context["address"], 16) == expected]
    return [context for context in contexts if context["name"] == selector]


def _run_json_query(query: str) -> list[list]:
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name
        result = _execute_query_json(_configured_database_path(), query_path)
        if result.get("status") != "success":
            raise RuntimeError(result.get("error", "CodeQL query failed"))
        return cast(list[list], result["tuples"])
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _parse_address(address: str) -> int:
    """Parse a canonical hexadecimal virtual address."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", address) is None:
        raise ValueError(f"address must be hexadecimal, got {address!r}")
    return int(address, 16)


def _resolve_address_selector(role: InputRole, selector: str) -> int:
    """Resolve a hexadecimal address or an extracted symbol for one input role."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", selector) is not None:
        return int(selector, 16)
    rows = _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, string resolvedAddress
        where input.getRole() = {json.dumps(role)} and (
          exists(Binary::Name name |
            input.getFile() = name.getFile() and
            name.getValue() = {json.dumps(selector)} and
            resolvedAddress = name.getAddress()
          )
          or
          exists(Binary::ObjectExpression object |
            input.getFile() = object.getFunction().getFile() and
            object.getName() = {json.dumps(selector)} and
            resolvedAddress = object.getTargetAddress().getValue()
          )
        )
        select resolvedAddress
        order by resolvedAddress
    """)
    if len(rows) != 1:
        raise RuntimeError(
            f"address selector {selector!r} resolved to {len(rows)} addresses for role {role!r}"
        )
    return _parse_address(str(rows[0][0]))


def _resolve_archived_binary(role: InputRole) -> tuple[Path, str]:
    """Resolve the one archived input binary associated with a comparison role."""
    query = f"""
        import Binary
        from Binary::BinaryInput input
        where input.getRole() = {json.dumps(role)}
        select input.getFile().getName()
    """
    rows = _run_json_query(query)
    if len(rows) != 1:
        raise RuntimeError(f"role {role!r} resolved to {len(rows)} binary inputs")
    logical_name = str(rows[0][0])
    relative = Path(logical_name)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError(f"unsafe binary input path: {logical_name!r}")
    role_relative = Path(*relative.parts[1:]) if relative.parts[:1] == (role,) else relative
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    archive_root = (output_root / "inputs" / role / "source-archive").resolve()
    binary_path = (archive_root / role_relative).resolve()
    try:
        binary_path.relative_to(archive_root)
    except ValueError as error:
        raise RuntimeError(f"binary input path escapes archive: {logical_name!r}") from error
    if not binary_path.is_file():
        raise RuntimeError(f"archived binary does not exist: {binary_path}")
    return binary_path, logical_name


def _memory_ascii(content: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in content)


def _terminated_string(content: bytes) -> str:
    prefix = content.split(b"\0", 1)[0]
    if not prefix or any(byte < 32 or byte >= 127 for byte in prefix):
        return ""
    return prefix.decode("ascii")


def _database_identity() -> tuple[str, int, int]:
    root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    marker = root / "codeql-db" / "codeql-database.yml"
    if not marker.is_file():
        return str(root), 0, 0
    stat = marker.stat()
    return str(root), stat.st_mtime_ns, stat.st_size


def _file_identity(path: Path) -> tuple[int, int, int]:
    stat = path.stat()
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


def _load_memory_segments(role: InputRole) -> tuple[_MemorySegment, ...]:
    rows = _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, Binary::Segment segment, string segmentStart
        where input.getRole() = {json.dumps(role)} and
          input.getFile() = segment.getFile() and
          segmentStart = segment.getAddressStart()
        select segment.getName(), segmentStart, segment.getAddressEnd(),
          segment.getPermissions()
        order by segmentStart
    """)
    return tuple(
        _MemorySegment(
            name=str(row[0]),
            start=int(str(row[1]), 16),
            end=int(str(row[2]), 16),
            permissions=row[3],
        )
        for row in rows
    )


def _memory_image(role: InputRole) -> _BinaryMemoryImage:
    database_identity = _database_identity()
    with _BINARY_IMAGE_CACHE_LOCK:
        cached = _BINARY_IMAGE_CACHE.get(role)
        if (
            cached is not None
            and cached.database_identity == database_identity
            and cached.path.is_file()
            and cached.file_identity == _file_identity(cached.path)
        ):
            return cached

        binary_path, logical_name = _resolve_archived_binary(role)
        import lief  # type: ignore[import-not-found]

        parsed_binary = lief.parse(binary_path)
        if parsed_binary is None:
            raise RuntimeError(f"LIEF could not parse {logical_name}")
        binary = cast(_LiefBinary, parsed_binary)
        image = _BinaryMemoryImage(
            path=binary_path,
            logical_name=logical_name,
            file_identity=_file_identity(binary_path),
            database_identity=database_identity,
            binary=binary,
            segments=_load_memory_segments(role),
        )
        _BINARY_IMAGE_CACHE[role] = image
        return image


def _read_image(image: _BinaryMemoryImage, address: int, length: int) -> tuple[bytes, bool]:
    key = (address, length)
    with image.lock:
        if content := image.reads.get(key):
            image.reads.move_to_end(key)
            return content, True
        content = bytes(image.binary.get_content_from_virtual_address(address, length))
        if len(content) != length:
            raise RuntimeError(f"requested {length} bytes but only {len(content)} are mapped")
        image.reads[key] = content
        if len(image.reads) > MAX_MEMORY_READ_CACHE_ENTRIES:
            image.reads.popitem(last=False)
        return content, False


def _clear_memory_image_cache() -> None:
    """Clear process-local binary images; used by tests and database rotation."""
    with _BINARY_IMAGE_CACHE_LOCK:
        _BINARY_IMAGE_CACHE.clear()


@mcp.tool()
def read_memory(role: InputRole, address: str, length: int) -> str:
    """Read a bounded virtual-memory range by address or extracted symbol.

    This tool reads on demand and does not store raw segment bytes in CodeQL.
    It supports the executable formats parsed by LIEF and returns hexadecimal,
    ASCII, and NUL-terminated string interpretations.
    """
    if length < 1 or length > MAX_MEMORY_READ_BYTES:
        return json.dumps(
            {
                "status": "failure",
                "error": f"length must be between 1 and {MAX_MEMORY_READ_BYTES}",
            }
        )
    try:
        virtual_address = _resolve_address_selector(role, address)
        image = _memory_image(role)
        content, cached = _read_image(image, virtual_address, length)
        segment_info = next(
            (
                segment
                for segment in image.segments
                if segment.start <= virtual_address < segment.end
            ),
            None,
        )
        segment = (
            {
                "name": segment_info.name,
                "start": f"0x{segment_info.start:016x}",
                "end": f"0x{segment_info.end:016x}",
                "permissions": segment_info.permissions,
            }
            if segment_info is not None
            else None
        )
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "binary": image.logical_name,
                "selector": address,
                "address": f"0x{virtual_address:016x}",
                "length": length,
                "cached": cached,
                "segment": segment,
                "hex": content.hex(),
                "ascii": _memory_ascii(content),
                "string": _terminated_string(content),
            }
        )
    except Exception as error:
        logger.error("read_memory failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_address_references(
    role: InputRole,
    address: str,
    offset: int,
    limit: int,
) -> str:
    """Return IR references to a hexadecimal address or extracted symbol."""
    if offset < 0 or limit < 1 or limit > MAX_PAGE_SIZE:
        return json.dumps({"status": "failure", "error": "invalid pagination"})
    try:
        canonical = f"0x{_resolve_address_selector(role, address):016x}"
        query = f"""
            import Binary
            from Binary::BinaryInput input, string kind, Binary::Function function,
              string functionAddress, string siteAddress, int itemIndex, string text
            where input.getRole() = {json.dumps(role)} and
              input.getFile() = function.getFile() and
              functionAddress = function.getAddressStart() and (
                exists(Binary::Operand operand |
                  operand.getInstruction().getFunction() = function and
                  operand.getAddressOp() = {json.dumps(canonical)} and
                  kind = "assembly_operand" and
                  siteAddress = operand.getInstruction().getAddress() and
                  itemIndex = operand.getIndex() and text = operand.getFormatted())
                or
                exists(Binary::ObjectExpression expression |
                  expression.getFunction() = function and
                  expression.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "pseudocode_object" and siteAddress = expression.getAddress() and
                  itemIndex = expression.getIndex() and text = expression.getText())
                or
                exists(Binary::MicrocodeAddressOperand operand |
                  operand.getInstruction().getFunction() = function and
                  operand.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "microcode_address" and
                  siteAddress = operand.getInstruction().getAddress() and
                  itemIndex = operand.getInstruction().getIndex() and
                  text = operand.getInstruction().getText())
                or
                exists(Binary::MicrocodeKeyInstruction instruction |
                  instruction.getFunction() = function and instruction.isCall() and
                  instruction.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "microcode_call_target" and
                  siteAddress = instruction.getAddress() and
                  itemIndex = instruction.getInstructionIndex() and
                  text = instruction.getText())
              )
            select kind, function.getName(), functionAddress, siteAddress,
              itemIndex, text
            order by kind, functionAddress, siteAddress, itemIndex
        """
        rows = _run_json_query(query)
        page = rows[offset : offset + limit]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "selector": address,
                "address": canonical,
                "offset": offset,
                "total": len(rows),
                "has_more": offset + len(page) < len(rows),
                "references": [
                    {
                        "kind": row[0],
                        "function_name": row[1],
                        "function_address": row[2],
                        "site_address": row[3],
                        "item_index": row[4],
                        "text": row[5],
                    }
                    for row in page
                ],
            }
        )
    except Exception as error:
        logger.error("get_address_references failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_microcode_slice(
    role: InputRole,
    function_name_or_address: str,
    offset: int,
    limit: int,
    start_address: str,
) -> str:
    """Return bounded top-level Hex-Rays microcode instructions for one function."""
    if offset < 0 or limit < 1 or limit > MAX_PAGE_SIZE:
        return json.dumps({"status": "failure", "error": "invalid pagination"})
    try:
        address_filter = (
            f"instruction.getAddress() >= "
            f"{json.dumps(f'0x{_parse_address(start_address):016x}')} and"
            if start_address
            else ""
        )
    except ValueError as error:
        return json.dumps({"status": "failure", "error": str(error)})
    summary_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::FunctionAnalysisStatus status, string digest, string maturity,
          int blockCount, int instructionCount, string detail
        where input.getRole() = {json.dumps(role)} and input.getFile() = f.getFile() and
          {_function_filter(function_name_or_address)} and
          status.getFunction() = f and status.getStage() = "microcode" and (
            exists(Binary::FunctionMicrocodeSummary summary |
              summary.getFunction() = f and digest = summary.getDigest() and
              maturity = summary.getMaturity() and
              blockCount = summary.getBlockCount() and
              instructionCount = summary.getInstructionCount() and (
                summary.hasDetails() and detail = "full"
                or
                not summary.hasDetails() and detail = "top_level"
              )
            )
            or
            status.failed() and digest = "" and maturity = "" and
              blockCount = 0 and instructionCount = 0 and detail = "unavailable"
          )
        select f.getName(), f.getAddressStart(), status.getStatus(),
          status.getErrorKind(), status.getMessage(), digest, maturity,
          blockCount, instructionCount, detail
    """
    detail_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeInstruction instruction, int blockSerial,
          int instructionIndex, string instructionAddress, string opcode, string text
        where input.getRole() = {json.dumps(role)} and input.getFile() = f.getFile() and
          {_function_filter(function_name_or_address)} and
          instruction.getFunction() = f and
          Binary::topLevelMicrocodeInstruction(instruction) and
          {address_filter}
          blockSerial = instruction.getBlock().getSerial() and
          instructionIndex = instruction.getIndex() and
          instructionAddress = instruction.getAddress() and
          opcode = instruction.getOpcode() and text = instruction.getText()
        select f.getName(), f.getAddressStart(), blockSerial, instructionIndex,
          instructionAddress, opcode, text
        order by blockSerial, instructionIndex
    """
    try:
        summary_rows = _run_json_query(summary_query)
        rows = (
            _run_json_query(detail_query)
            if summary_rows and summary_rows[0][9] != "unavailable"
            else []
        )
        identities = {(str(row[0]), str(row[1])) for row in [*summary_rows, *rows]}
        if len(identities) > 1:
            raise RuntimeError(f"selector {function_name_or_address!r} resolved ambiguously")
        page = rows[offset : offset + limit]
        function_name, function_address = identities.pop() if identities else ("", "")
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": function_name,
                "function_address": function_address,
                "offset": offset,
                "start_address": start_address,
                "total": len(rows),
                "has_more": offset + len(page) < len(rows),
                "microcode": (
                    {
                        "status": summary_rows[0][2],
                        "error_kind": summary_rows[0][3],
                        "message": summary_rows[0][4],
                        "digest": summary_rows[0][5],
                        "maturity": summary_rows[0][6],
                        "block_count": summary_rows[0][7],
                        "instruction_count": summary_rows[0][8],
                        "detail": summary_rows[0][9],
                    }
                    if summary_rows
                    else None
                ),
                "instructions": [
                    {
                        "block": row[2],
                        "index": row[3],
                        "address": row[4],
                        "opcode": row[5],
                        "text": row[6],
                    }
                    for row in page
                ],
            }
        )
    except Exception as error:
        logger.error("get_microcode_slice failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _query_assembly(role: InputRole, selector: str) -> tuple[str, str, list[dict]]:
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::Instruction instruction, string functionName, string functionAddress,
          string instructionAddress, string mnemonic, int operandIndex, string operand
        where input.getRole() = {json.dumps(role)} and
          input.getFile() = f.getFile() and {_function_filter(selector)} and
          functionName = f.getName() and functionAddress = f.getAddressStart() and
          instructionAddress = instruction.getAddress() and mnemonic = instruction.getMnemonic() and
          instruction.getFunction() = f and (
            operandIndex = -1 and operand = ""
            or exists(Binary::Operand op |
              op.getInstruction() = instruction and operandIndex = op.getIndex() and (
                exists(Binary::Function target |
                  target = op.getTargetFunction() and
                  operand = "function:" + target.getName())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress() and
                    operand = "string:" + stringTarget.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress()) and
                  exists(Binary::Name namedTarget |
                    namedTarget.getNameAddress() = op.getOperandAddress() and
                    operand = "name:" + namedTarget.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress()) and
                  not exists(Binary::Name namedTarget |
                    namedTarget.getNameAddress() = op.getOperandAddress()) and
                  operand = op.getFormatted()
              ))
          )
        select functionName, functionAddress, instructionAddress, mnemonic,
          operandIndex, operand
        order by instructionAddress, operandIndex
    """
    rows = _run_json_query(query)
    identities = {(str(row[0]), str(row[1])) for row in rows}
    if len(identities) != 1:
        raise RuntimeError(f"selector {selector!r} resolved to {len(identities)} functions")
    function_name, function_address = identities.pop()
    instructions: list[dict] = []
    current_address = ""
    for row in rows:
        instruction_address = str(row[2])
        if instruction_address != current_address:
            instructions.append(
                {
                    "address": instruction_address,
                    "mnemonic": row[3],
                    "operands": [],
                }
            )
            current_address = instruction_address
        if int(row[4]) >= 0:
            instructions[-1]["operands"].append(str(row[5]))
    return function_name, function_address, instructions


def _assembly_line(instruction: dict, include_address: bool) -> str:
    operands = ", ".join(instruction["operands"])
    body = instruction["mnemonic"] + (f" {operands}" if operands else "")
    return f"{instruction['address']}: {body}" if include_address else body


@mcp.tool()
def get_assembly_diff(
    before_function: str,
    after_function: str,
    context_lines: int,
    hunk_limit: int,
    hunk_offset: int,
) -> str:
    """Return paginated assembly hunks for one paired function on demand."""
    if context_lines < 0 or context_lines > 20:
        return json.dumps({"status": "failure", "error": "invalid context_lines"})
    if hunk_limit < 1:
        return json.dumps({"status": "failure", "error": "invalid hunk_limit"})
    if hunk_offset < 0:
        return json.dumps({"status": "failure", "error": "invalid hunk_offset"})
    try:
        before_name, before_address, before_instructions = _query_assembly(
            "before", before_function
        )
        after_name, after_address, after_instructions = _query_assembly("after", after_function)
        before_normalized = [
            _assembly_line(instruction, include_address=False)
            for instruction in before_instructions
        ]
        after_normalized = [
            _assembly_line(instruction, include_address=False) for instruction in after_instructions
        ]
        matcher = difflib.SequenceMatcher(None, before_normalized, after_normalized)
        groups = list(matcher.get_grouped_opcodes(context_lines))
        selected_groups = groups[hunk_offset : hunk_offset + hunk_limit]
        hunks = []
        for group in selected_groups:
            before_indexes = sorted(
                {
                    index
                    for _, before_start, before_end, _, _ in group
                    for index in range(before_start, before_end)
                }
            )
            after_indexes = sorted(
                {
                    index
                    for _, _, _, after_start, after_end in group
                    for index in range(after_start, after_end)
                }
            )
            hunks.append(
                {
                    "operations": [
                        {
                            "tag": tag,
                            "before_start": before_start,
                            "before_end": before_end,
                            "after_start": after_start,
                            "after_end": after_end,
                        }
                        for tag, before_start, before_end, after_start, after_end in group
                    ],
                    "before": [
                        {
                            "index": index,
                            **before_instructions[index],
                        }
                        for index in before_indexes
                    ],
                    "after": [
                        {
                            "index": index,
                            **after_instructions[index],
                        }
                        for index in after_indexes
                    ],
                }
            )
        return json.dumps(
            {
                "status": "success",
                "before": {"name": before_name, "address": before_address},
                "after": {"name": after_name, "address": after_address},
                "before_instruction_count": len(before_instructions),
                "after_instruction_count": len(after_instructions),
                "hunk_offset": hunk_offset,
                "total_hunks": len(groups),
                "hunks": hunks,
                "has_more": hunk_offset + len(selected_groups) < len(groups),
            }
        )
    except Exception as error:
        logger.error("get_assembly_diff failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_code_slice(
    role: InputRole,
    function_name_or_address: str,
    start_line: int,
    line_count: int,
) -> str:
    """Return a compact, numbered pseudocode range for one function."""
    if start_line < 1 or line_count < 1:
        return json.dumps(
            {
                "status": "failure",
                "error": "start_line and line_count must be positive",
            }
        )
    if line_count > MAX_CODE_SLICE_LINES:
        return json.dumps(
            {
                "status": "failure",
                "error": f"line_count exceeds maximum {MAX_CODE_SLICE_LINES}",
            }
        )
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, Binary::DecompiledCode d
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_or_instruction_selector("f", function_name_or_address)} and
          d.getFunction() = f
        select f.getName(), f.getAddressStart(), d.getCode()
    """
    try:
        rows = _run_json_query(query)
        if len(rows) != 1:
            return json.dumps(
                {
                    "status": "failure",
                    "error": f"selector resolved to {len(rows)} functions",
                }
            )
        name, address, code = rows[0]
        if function_name_or_address.startswith("0x"):
            requested_address = int(function_name_or_address, 16)
            resolved_by = (
                "function_entry"
                if requested_address == int(str(address), 16)
                else "instruction_address"
            )
        else:
            resolved_by = "function_name"
        lines = code.splitlines()
        if start_line > len(lines) and lines:
            return json.dumps(
                {
                    "status": "failure",
                    "error": (f"start_line {start_line} exceeds function length {len(lines)}"),
                    "remediation": (f"Retry with start_line between 1 and {len(lines)}."),
                }
            )
        start_index = min(start_line - 1, len(lines))
        selected = lines[start_index : start_index + line_count]
        end_line = start_index + len(selected)
        numbered_code = "\n".join(
            f"{start_index + index + 1}\t{text}" for index, text in enumerate(selected)
        )
        content_digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        slice_digest = hashlib.sha256(numbered_code.encode("utf-8")).hexdigest()
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "resolved_by": resolved_by,
                "function_name": name,
                "function_address": address,
                "start_line": start_index + 1,
                "end_line": end_line,
                "returned_lines": len(selected),
                "total_lines": len(lines),
                "has_more": end_line < len(lines),
                "next_start_line": end_line + 1 if end_line < len(lines) else 0,
                "content_digest": content_digest,
                "slice_digest": slice_digest,
                "code": numbered_code,
            }
        )
    except Exception as error:
        logger.error("get_code_slice failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_function_types(
    role: InputRole,
    function_name_or_address: str,
    offset: int,
    limit: int,
) -> str:
    """Return typed return, argument, and local-variable metadata."""
    if offset < 0 or limit < 1 or limit > MAX_PAGE_SIZE:
        return json.dumps({"status": "failure", "error": "invalid pagination"})
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, string kind,
          int index, string name, string spelling, int width,
          string variableKind, string locationKind
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and (
            exists(Binary::FunctionType ft |
              ft = Binary::TypeModel::getFunctionType(f) and
              kind = "return" and index = -1 and name = "" and
              spelling = ft.getReturnType().getSpelling() and width = 0 and
              variableKind = "" and locationKind = "")
            or
            exists(Binary::LocalVariable variable |
              variable.getFunction() = f and kind = "variable" and
              index = variable.getIndex() and name = variable.getName() and
              spelling = variable.getType().getSpelling() and
              width = variable.getWidth() and
              variableKind = variable.getKind() and
              locationKind = variable.getLocationKind())
          )
        select f.getName(), f.getAddressStart(), kind, index, name, spelling,
          width, variableKind, locationKind
        order by kind, index
    """
    try:
        rows = _run_json_query(query)
        page = rows[offset : offset + limit]
        entries = [
            {
                "kind": row[2],
                "index": row[3],
                "name": row[4],
                "type": row[5],
                "width": row[6],
                "variable_kind": row[7],
                "location_kind": row[8],
            }
            for row in page
        ]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": rows[0][0] if rows else "",
                "function_address": rows[0][1] if rows else "",
                "offset": offset,
                "total": len(rows),
                "has_more": offset + len(page) < len(rows),
                "entries": entries,
            }
        )
    except Exception as error:
        logger.error("get_function_types failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def trace_value_flow(
    role: InputRole,
    function_name_or_address: str,
    offset: int,
    limit: int,
) -> str:
    """Return normalized typed microcode def-use edges for one function.

    Full operand trees are required. The response never substitutes pseudocode
    or call adjacency when detailed microcode is unavailable. Instructions and
    operands are interned into column-described tables so repeated edge endpoints
    do not duplicate their full metadata.
    """
    if offset < 0 or limit < 1 or limit > MAX_PAGE_SIZE:
        return json.dumps({"status": "failure", "error": "invalid pagination"})
    status_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::FunctionAnalysisStatus status, string detail, int edgeCount
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          status.getFunction() = f and status.getStage() = "microcode" and (
            exists(Binary::FunctionMicrocodeSummary summary |
              summary.getFunction() = f and (
                summary.hasDetails() and detail = "full"
                or
                not summary.hasDetails() and detail = "top_level"
              ) and edgeCount = summary.getDefUseEdgeCount()
            )
            or
            status.failed() and detail = "unavailable" and edgeCount = 0
          )
        select f.getName(), f.getAddressStart(), status.getStatus(),
          status.getErrorKind(), status.getMessage(), detail, edgeCount
    """
    flow_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeDefUseEdge edge,
          Binary::MicrocodeOperand source, Binary::MicrocodeOperand sink,
          int edgeIndex,
          int sourceOperandIndex, string sourceRole, string sourceType,
          int sourceSize, string sourceText, int sourceBlock, int sourceInstructionIndex,
          string sourceAddress, string sourceOpcode, string sourceInstructionText,
          int sinkOperandIndex, string sinkRole, string sinkType,
          int sinkSize, string sinkText, int sinkBlock, int sinkInstructionIndex,
          string sinkAddress, string sinkOpcode, string sinkInstructionText,
          string storageKind, string storageKey, string provenance
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          edge.getFunction() = f and
          edgeIndex = edge.getIndex() and
          edgeIndex >= {offset} and edgeIndex < {offset + limit} and
          source = edge.getDefinition() and sink = edge.getUse() and
          sourceOperandIndex = source.getIndex() and sourceRole = source.getRole() and
          sourceType = source.getType() and sourceSize = source.getSize() and
          sourceText = source.getOperand() and
          sourceBlock = source.getInstruction().getBlock().getSerial() and
          sourceInstructionIndex = source.getInstruction().getIndex() and
          sourceAddress = source.getInstruction().getAddress() and
          sourceOpcode = source.getInstruction().getOpcode() and
          sourceInstructionText = source.getInstruction().getText() and
          sinkOperandIndex = sink.getIndex() and sinkRole = sink.getRole() and
          sinkType = sink.getType() and sinkSize = sink.getSize() and
          sinkText = sink.getOperand() and
          sinkBlock = sink.getInstruction().getBlock().getSerial() and
          sinkInstructionIndex = sink.getInstruction().getIndex() and
          sinkAddress = sink.getInstruction().getAddress() and
          sinkOpcode = sink.getInstruction().getOpcode() and
          sinkInstructionText = sink.getInstruction().getText() and
          storageKind = edge.getStorageKind() and
          storageKey = edge.getStorageKey() and
          provenance = edge.getProvenance()
        select f.getName(), f.getAddressStart(),
          sourceOperandIndex, sourceRole, sourceType, sourceSize, sourceText,
          sourceBlock, sourceInstructionIndex, sourceAddress, sourceOpcode,
          sourceInstructionText, sinkOperandIndex, sinkRole, sinkType, sinkSize,
          sinkText, sinkBlock, sinkInstructionIndex, sinkAddress, sinkOpcode,
          sinkInstructionText, storageKind, storageKey, provenance, edgeIndex
        order by edgeIndex
    """
    try:
        status_rows = _run_json_query(status_query)
        if not status_rows:
            return json.dumps(
                {
                    "status": "unavailable",
                    "role": role,
                    "function_name": "",
                    "function_address": "",
                    "reason": "microcode status is missing for the selected function",
                    "edges": [],
                }
            )
        identities = {(str(row[0]), str(row[1])) for row in status_rows}
        if len(identities) != 1:
            raise RuntimeError(f"selector {function_name_or_address!r} resolved ambiguously")
        function_name, function_address = identities.pop()
        status = status_rows[0]
        if status[5] == "unavailable":
            return json.dumps(
                {
                    "status": "unavailable",
                    "role": role,
                    "function_name": function_name,
                    "function_address": function_address,
                    "reason": status[4] or status[3] or "microcode generation failed",
                    "edges": [],
                }
            )
        if status[5] != "full":
            return json.dumps(
                {
                    "status": "unsupported",
                    "role": role,
                    "function_name": function_name,
                    "function_address": function_address,
                    "reason": "full microcode operand details were not extracted",
                    "edges": [],
                }
            )
        rows = _run_json_query(flow_query)
        total = int(status[6])
        instruction_rows: list[list] = []
        instruction_ids: dict[tuple, int] = {}
        operand_rows: list[list] = []
        operand_ids: dict[tuple, int] = {}

        def operand_id(row: list, start: int) -> int:
            instruction_key = (
                row[start + 5],
                row[start + 6],
                row[start + 7],
                row[start + 8],
                row[start + 9],
            )
            instruction_id = instruction_ids.get(instruction_key)
            if instruction_id is None:
                instruction_id = len(instruction_rows)
                instruction_ids[instruction_key] = instruction_id
                instruction_rows.append([instruction_id, *instruction_key])

            operand_key = (
                instruction_id,
                row[start],
                row[start + 1],
                row[start + 2],
                row[start + 3],
                row[start + 4],
            )
            resolved_operand_id = operand_ids.get(operand_key)
            if resolved_operand_id is None:
                resolved_operand_id = len(operand_rows)
                operand_ids[operand_key] = resolved_operand_id
                operand_rows.append([resolved_operand_id, *operand_key])
            return resolved_operand_id

        edges = [
            [
                operand_id(row, 2),
                operand_id(row, 12),
                row[22],
                row[23],
                row[24],
            ]
            for row in rows
        ]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": function_name,
                "function_address": function_address,
                "offset": offset,
                "total": total,
                "has_more": offset + len(rows) < total,
                "instruction_columns": [
                    "id",
                    "block",
                    "index",
                    "address",
                    "opcode",
                    "text",
                ],
                "instructions": instruction_rows,
                "operand_columns": [
                    "id",
                    "instruction_id",
                    "index",
                    "role",
                    "type",
                    "size",
                    "text",
                ],
                "operands": operand_rows,
                "edge_columns": [
                    "source_operand_id",
                    "sink_operand_id",
                    "storage_kind",
                    "storage_key",
                    "provenance",
                ],
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("trace_value_flow failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _build_call_neighbors_query(
    role: InputRole,
    function_name_or_address: str,
    direction: Literal["callers", "callees"],
) -> str:
    root_constraint = "callee = root" if direction == "callers" else "caller = root"
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function root,
          Binary::Function caller, Binary::Function callee, string provenance,
          string siteAddress, string callerAddress, string calleeAddress, int strength
        where input.getFile() = root.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_selector("root", function_name_or_address)} and
          caller.getFile() = root.getFile() and callee.getFile() = root.getFile() and
          callerAddress = caller.getAddressStart() and
          calleeAddress = callee.getAddressStart() and
          {root_constraint} and (
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isDirect() and provenance = "assembly_direct_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 4
            )
            or
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isIndirect() and provenance = "assembly_indirect_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 3
            )
            or
            exists(Binary::CallExpression call |
              call.getFunction() = caller and call.getCallee() = callee and
              provenance = "hexrays_pseudocode" and
              siteAddress = call.getAddress() and strength = 2
            )
            or
            exists(Binary::MicrocodeKeyInstruction instruction |
              instruction.getFunction() = caller and instruction.getCallee() = callee and
              provenance = "hexrays_microcode" and
              siteAddress = instruction.getAddress() and strength = 3
            )
          )
        select root.getName(), root.getAddressStart(), caller.getName(),
          callerAddress, callee.getName(), calleeAddress,
          provenance, siteAddress, strength
        order by callerAddress, calleeAddress, strength desc,
          provenance, siteAddress
    """


def _get_call_neighbors(
    role: InputRole,
    function_name_or_address: str,
    direction: Literal["callers", "callees"],
) -> str:
    try:
        rows = _run_json_query(
            _build_call_neighbors_query(role, function_name_or_address, direction)
        )
        root_rows = rows or _run_json_query(
            f"""
                import Binary
                from Binary::BinaryInput input, Binary::Function f
                where input.getFile() = f.getFile() and
                  input.getRole() = {json.dumps(role)} and
                  {_function_filter(function_name_or_address)}
                select f.getName(), f.getAddressStart()
            """
        )
        grouped: dict[tuple[str, str, str, str], list[list]] = {}
        for row in rows:
            key = (str(row[2]), str(row[3]), str(row[4]), str(row[5]))
            grouped.setdefault(key, []).append(row)

        edges = []
        for (caller, caller_address, callee, callee_address), matches in grouped.items():
            sources = [
                {
                    "provenance": str(row[6]),
                    "site_address": str(row[7]),
                    "strength": int(row[8]),
                }
                for row in matches
            ]
            primary = sources[0]
            edges.append(
                {
                    "caller": caller,
                    "caller_address": caller_address,
                    "callee": callee,
                    "callee_address": callee_address,
                    "verified": primary["provenance"] == "assembly_direct_xref",
                    "provenance": primary["provenance"],
                    "confidence": (
                        "high" if primary["provenance"] == "assembly_direct_xref" else "medium"
                    ),
                    "sources": sources,
                }
            )

        return json.dumps(
            {
                "status": "success",
                "role": role,
                "direction": direction,
                "root": {
                    "name": str(root_rows[0][0]) if root_rows else "",
                    "address": str(root_rows[0][1]) if root_rows else "",
                    "selector": function_name_or_address,
                },
                "found": bool(root_rows),
                "edge_count": len(edges),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("get_%s failed: %s", direction, error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_callers(role: InputRole, function_name_or_address: str) -> str:
    """Return every resolved one-hop caller with source-specific provenance."""
    return _get_call_neighbors(role, function_name_or_address, "callers")


@mcp.tool()
def get_callees(role: InputRole, function_name_or_address: str) -> str:
    """Return every resolved one-hop callee with source-specific provenance."""
    return _get_call_neighbors(role, function_name_or_address, "callees")


@mcp.tool()
def verify_call_chain(role: InputRole, function_names: list[str]) -> str:
    """Resolve an ordered name/address chain and report source provenance."""
    if len(function_names) < 2:
        return json.dumps(
            {
                "status": "failure",
                "error": "function_names must contain at least two names",
            }
        )
    branches = []
    for index, (caller, callee) in enumerate(zip(function_names, function_names[1:])):
        branches.append(
            f"(edgeIndex = {index} and {_function_selector('caller', caller)} and "
            f"{_function_selector('callee', callee)})"
        )
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function caller,
          Binary::Function callee, int edgeIndex, string provenance,
          string siteAddress, int strength
        where input.getFile() = caller.getFile() and
          input.getRole() = {json.dumps(role)} and
          caller.getFile() = callee.getFile() and
          ({" or ".join(branches)}) and (
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isDirect() and provenance = "assembly_direct_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 4
            )
            or
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isIndirect() and provenance = "assembly_indirect_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 3
            )
            or
            exists(Binary::CallExpression call |
              call.getFunction() = caller and call.getCallee() = callee and
              provenance = "hexrays_pseudocode" and
              siteAddress = call.getAddress() and strength = 2
            )
            or
            exists(Binary::MicrocodeKeyInstruction instruction |
              instruction.getFunction() = caller and instruction.getCallee() = callee and
              provenance = "hexrays_microcode" and
              siteAddress = instruction.getAddress() and strength = 3
            )
          )
        select edgeIndex, caller.getName(), caller.getAddressStart(),
          callee.getName(), callee.getAddressStart(), provenance, siteAddress, strength
        order by edgeIndex, strength desc, provenance, siteAddress
    """
    try:
        rows = _run_json_query(query)
        rows_by_index: dict[int, list[list]] = {}
        for row in rows:
            rows_by_index.setdefault(int(row[0]), []).append(row)
        ambiguous = [
            index
            for index, matches in rows_by_index.items()
            if len({(row[2], row[4]) for row in matches}) > 1
        ]
        if ambiguous:
            return json.dumps(
                {
                    "status": "failure",
                    "error": "function names resolved to ambiguous direct edges",
                    "ambiguous_edge_indexes": ambiguous,
                }
            )
        edges = []
        for index, (requested_caller, requested_callee) in enumerate(
            zip(function_names, function_names[1:])
        ):
            matches = rows_by_index.get(index, [])
            match_row = matches[0] if matches else None
            sources = [
                {
                    "provenance": row[5],
                    "site_address": row[6],
                    "strength": int(row[7]),
                }
                for row in matches
            ]
            provenance = str(match_row[5]) if match_row else "unresolved"
            caller = str(match_row[1]) if match_row else requested_caller
            callee = str(match_row[3]) if match_row else requested_callee
            edges.append(
                {
                    "index": index,
                    "caller": caller,
                    "callee": callee,
                    "requested_caller": requested_caller,
                    "requested_callee": requested_callee,
                    "resolved": match_row is not None,
                    "verified": provenance == "assembly_direct_xref",
                    "provenance": provenance,
                    "confidence": (
                        "high"
                        if provenance == "assembly_direct_xref"
                        else "medium"
                        if match_row
                        else "none"
                    ),
                    "caller_address": match_row[2] if match_row else "",
                    "callee_address": match_row[4] if match_row else "",
                    "sources": sources,
                }
            )
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "complete": all(edge["resolved"] for edge in edges),
                "direct_complete": all(edge["verified"] for edge in edges),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("verify_call_chain failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def list_functions(role: InputRole) -> str:
    """List all functions in the database with their metadata.

    Args:
        role: Comparison input role: ``before`` or ``after``.

    Returns:
        JSON string with function names, addresses, and sizes.
    """
    logger.info("Tool call: list_functions(role=%s)", role)

    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f
        where input.getFile() = f.getFile() and input.getRole() = {json.dumps(role)}
        select f.getName(), f.getAddressStart(), f.getAddressEnd(), f.getFuncSize()
    """

    query_path = None
    try:
        database_path = _configured_database_path()
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name

        result = _execute_query_file(database_path, query_path)
        logger.info("list_functions: status=%s", result.get("status", "unknown"))
        return json.dumps(result)
    except Exception as e:
        logger.error("list_functions failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


@mcp.tool()
def get_call_edges(role: InputRole, function_names: list[str]) -> str:
    """Return direct CodeQL call edges within a focused function set.

    Use this to verify a hypothesized chain after identifying its functions.
    It is intentionally bounded and does not expand into unrelated allocator,
    logging, or error-handling subgraphs.

    Args:
        role: Comparison input role: ``before`` or ``after``.
        function_names: Two to fifty function names in the proposed chain.
    """
    unique_names = list(dict.fromkeys(function_names))
    if len(unique_names) < 2 or len(unique_names) > 50:
        return json.dumps(
            {
                "status": "failure",
                "error": "function_names must contain between 2 and 50 names",
            }
        )

    names = ", ".join(json.dumps(name) for name in unique_names)
    query = f"""
        import Binary
        predicate selected(string name) {{ name in [{names}] }}
        from Binary::BinaryInput input, Binary::Call call,
          Binary::Function caller, Binary::Function callee
        where call.getCaller() = caller and call.getCallee() = callee and
          call.isDirect() and
          input.getFile() = caller.getFile() and input.getRole() = {json.dumps(role)} and
          selected(caller.getName()) and selected(callee.getName())
        select caller.getName(), caller.getAddressStart(),
          callee.getName(), callee.getAddressStart()
    """
    query_path = None
    try:
        database_path = _configured_database_path()
        logger.info(
            "Tool call: get_call_edges(role=%s, functions=%s)",
            role,
            unique_names,
        )
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name
        result = _execute_query_json(database_path, query_path)
        if result.get("status") != "success":
            return json.dumps(result)
        edges = [
            {
                "caller": row[0],
                "caller_address": row[1],
                "callee": row[2],
                "callee_address": row[3],
            }
            for row in result["tuples"]
        ]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "requested_functions": unique_names,
                "edge_count": len(edges),
                "edges": edges,
            }
        )
    except Exception as e:
        logger.error("get_call_edges failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _compile_query(database_path: str, query_path: str) -> str | None:
    """Compile a query against the schema and stats of a binary database."""
    try:
        database_path = _validate_database_path(database_path)
    except ValueError as error:
        return str(error)
    dbscheme_path = os.path.join(database_path, "db-binary", "binary.dbscheme")
    return _codeql_runtime().compile_query(database_path, query_path, dbscheme_path)


def _execute_query_file(database_path: str, query_path: str) -> dict:
    """Execute a CodeQL query file and return text-table results."""
    database_path = _validate_database_path(database_path)
    bqrs_path = tempfile.mkstemp(suffix=".bqrs")[1]
    try:
        logger.info("Executing CodeQL query through persistent runtime: %s", query_path)
        runtime = _codeql_runtime()
        runtime.execute_query(database_path, query_path, bqrs_path)
        decoded = runtime.decode_text(bqrs_path)
        logger.info("CodeQL query completed successfully")
        return {"status": "success", "results": decoded}
    except CodeQLServerError as error:
        return {
            "status": "failure",
            "error": f"Query execution failed:\n{error}",
            "hint": "Check database_path exists and the query is correct.",
        }
    finally:
        if os.path.exists(bqrs_path):
            os.unlink(bqrs_path)


def _execute_query_json(database_path: str, query_path: str) -> dict:
    """Execute a query once and decode its select tuples as JSON."""
    database_path = _validate_database_path(database_path)
    bqrs_path = tempfile.mkstemp(suffix=".bqrs")[1]
    try:
        runtime = _codeql_runtime()
        runtime.execute_query(database_path, query_path, bqrs_path)
        payload = json.loads(runtime.decode_json(bqrs_path))
        select_result = payload.get("#select", {})
        return {
            "status": "success",
            "tuples": select_result.get("tuples", []),
        }
    except CodeQLServerError as error:
        return {
            "status": "failure",
            "error": f"Query execution failed:\n{error}",
        }
    finally:
        if os.path.exists(bqrs_path):
            os.unlink(bqrs_path)


@mcp.tool()
def trace_callers(
    role: InputRole,
    function_name_or_address: str,
    max_depth: int = 5,
) -> str:
    """Trace all caller chains leading to a function up to max_depth levels.

    Returns a JSON graph of caller relationships. Each node is a function;
    edges point from caller → callee.  The graph is returned as an adjacency
    list keyed by function name, plus a ``chains`` list enumerating every
    distinct path from a root (a function with no further callers in the DB)
    down to the target.

    Args:
        role: Comparison input role: ``before`` or ``after``.
        function_name_or_address: Target function name or hex address.
        max_depth: Maximum call-chain depth to trace (1-5, default 5).

    Returns:
        JSON string with caller graph and enumerated chains.
    """
    max_depth = max(1, min(max_depth, 5))
    logger.info(
        "Tool call: trace_callers(role=%s, func=%s, depth=%d)",
        role,
        function_name_or_address,
        max_depth,
    )

    database_path = _configured_database_path()
    filter_pred = _function_filter(function_name_or_address)
    full_query = _build_trace_query(filter_pred, max_depth, "callers", role)

    return _run_trace_query(database_path, full_query, function_name_or_address, "callers")


@mcp.tool()
def trace_callees(
    role: InputRole,
    function_name_or_address: str,
    max_depth: int = 5,
) -> str:
    """Trace all callee chains reachable from a function up to max_depth levels.

    Returns a JSON graph of callee relationships plus enumerated chains
    from the target function down to leaf functions (no further callees).

    Args:
        role: Comparison input role: ``before`` or ``after``.
        function_name_or_address: Target function name or hex address.
        max_depth: Maximum call-chain depth to trace (1-5, default 5).

    Returns:
        JSON string with callee graph and enumerated chains.
    """
    max_depth = max(1, min(max_depth, 5))
    logger.info(
        "Tool call: trace_callees(role=%s, func=%s, depth=%d)",
        role,
        function_name_or_address,
        max_depth,
    )

    database_path = _configured_database_path()
    filter_pred = _function_filter(function_name_or_address)
    full_query = _build_trace_query(filter_pred, max_depth, "callees", role)

    return _run_trace_query(database_path, full_query, function_name_or_address, "callees")


def _build_trace_query(
    filter_pred: str,
    max_depth: int,
    direction: str,
    role: InputRole,
) -> str:
    """Build one QL select whose disjuncts unroll call edges by depth."""
    branches: list[str] = []
    for depth in range(1, max_depth + 1):
        calls = [f"Binary::Call c{index}" for index in range(1, depth + 1)]
        constraints: list[str] = []
        for index in range(1, depth + 1):
            if direction == "callers":
                target = "f" if index == 1 else f"c{index - 1}.getCaller()"
                constraints.append(f"c{index}.getCallee() = {target}")
            else:
                source = "f" if index == 1 else f"c{index - 1}.getCallee()"
                constraints.append(f"c{index}.getCaller() = {source}")

        constraints.extend(
            [
                f"caller = c{depth}.getCaller()",
                f"callee = c{depth}.getCallee()",
            ]
        )
        branches.append(
            f"(depth = {depth} and exists({', '.join(calls)} | {' and '.join(constraints)}))"
        )

    return (
        "import Binary\n"
        "from Binary::BinaryInput input, Binary::Function f, Binary::Function caller, "
        "Binary::Function callee, int depth\n"
        f"where input.getFile() = f.getFile() and "
        f"input.getRole() = {json.dumps(role)} and {filter_pred} and (\n  "
        + "\n  or ".join(branches)
        + "\n)\n"
        "select depth, caller.getName(), callee.getName()"
    )


def _run_trace_query(
    database_path: str,
    query: str,
    target_function: str,
    direction: str,
) -> str:
    """Execute a trace query and build a graph + enumerate chains."""
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name

        result = _execute_query_file(database_path, query_path)
        if result.get("status") != "success":
            return json.dumps(result)

        # Parse the BQRS table output into edges
        edges = _parse_trace_edges(result.get("results", ""))[:1000]

        # Build adjacency graph and enumerate chains
        graph, chains = _build_call_graph(edges, target_function, direction)

        return json.dumps(
            {
                "status": "success",
                "target": target_function,
                "direction": direction,
                "edge_count": len(edges),
                "chain_count": len(chains),
                "graph": graph,
                "chains": chains,
            }
        )
    except Exception as e:
        logger.error("trace_%s failed: %s", direction, e)
        return json.dumps({"status": "failure", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _parse_trace_edges(table_text: str) -> list[tuple[int, str, str]]:
    """Parse depth|caller|callee rows from BQRS decode output."""
    edges: list[tuple[int, str, str]] = []
    for line in table_text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        parts = [p.strip() for p in line.split("|")]
        # parts: ['', depth, caller, callee, '']
        if len(parts) < 4:
            continue
        depth_str = parts[1]
        caller = parts[2]
        callee = parts[3]
        # Skip header row
        if depth_str in ("col0", "depth"):
            continue
        try:
            depth = int(depth_str)
        except ValueError:
            continue
        if caller and callee:
            edges.append((depth, caller, callee))
    return edges


def _build_call_graph(
    edges: list[tuple[int, str, str]],
    target: str,
    direction: str,
) -> tuple[dict[str, list[str]], list[list[str]]]:
    """Build adjacency list and enumerate all chains to/from target.

    For ``callers`` direction: chains go root → ... → target (upstream).
    For ``callees`` direction: chains go target → ... → leaf (downstream).

    Returns:
        (graph, chains) where graph maps caller→[callees] and chains is a
        list of function name lists.
    """
    from collections import defaultdict

    # Build adjacency: caller → set of callees
    adj: dict[str, set[str]] = defaultdict(set)
    for _, caller, callee in edges:
        adj[caller].add(callee)

    # Convert to serializable
    graph = {k: sorted(v) for k, v in adj.items()}

    # Enumerate chains using DFS
    chains: list[list[str]] = []
    MAX_CHAINS = 20

    if direction == "callers":
        # We want paths ending at target. Reverse the graph: callee → callers
        rev: dict[str, set[str]] = defaultdict(set)
        for caller, callees in adj.items():
            for callee in callees:
                rev[callee].add(caller)

        def _dfs_up(node: str, path: list[str], visited: set[str]) -> None:
            if len(chains) >= MAX_CHAINS:
                return
            parents = rev.get(node, set())
            reachable = [p for p in sorted(parents) if p not in visited]
            if not reachable or len(path) > 15:
                # root found or max depth — emit chain in source→target order
                chains.append(list(reversed(path)))
                return
            for parent in reachable:
                path.append(parent)
                visited.add(parent)
                _dfs_up(parent, path, visited)
                path.pop()
                visited.discard(parent)

        _dfs_up(target, [target], {target})
    else:
        # callees: paths starting at target going downstream
        def _dfs_down(node: str, path: list[str], visited: set[str]) -> None:
            if len(chains) >= MAX_CHAINS:
                return
            children = adj.get(node, set())
            reachable = [c for c in sorted(children) if c not in visited]
            if not reachable or len(path) > 15:
                chains.append(list(path))
                return
            for child in reachable:
                path.append(child)
                visited.add(child)
                _dfs_down(child, path, visited)
                path.pop()
                visited.discard(child)

        _dfs_down(target, [target], {target})

    return graph, chains


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    if error := _readiness_error():
        return PlainTextResponse(error, status_code=503)
    return PlainTextResponse("OK")


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    port = int(os.getenv("PORT", "8892"))
    database_path = _configured_database_path()
    runtime = _codeql_runtime()
    runtime.start(database_path)
    logger.info("Persistent CodeQL runtime ready for %s", database_path)
    try:
        logger.info("Starting BinQL MCP Server on port %d", port)
        host = os.getenv("HOST", "127.0.0.1")
        mcp.run(transport="http", host=host, port=port)
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
