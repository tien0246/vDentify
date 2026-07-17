"""BinQL MCP Server - query pre-built CodeQL databases.

This server exposes tools to query CodeQL databases that were built
during the Docker preprocessing phase. It does NOT trigger database creation.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Literal

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("BinQL MCP Server")


def _resolve_ql_lib_dir() -> Path:
    """Locate the shared QL library in an image or source checkout."""
    if configured := os.getenv("PATCHPOC_QL_DIR"):
        ql_dir = Path(configured).expanduser().resolve()
        if not (ql_dir / "Binary.qll").is_file():
            raise RuntimeError(
                f"PATCHPOC_QL_DIR does not contain Binary.qll: {ql_dir}"
            )
        return ql_dir

    server_path = Path(__file__).resolve()
    candidates = [server_path.parent / "ql", Path.cwd() / "ql"]
    candidates.extend(
        parent / "ql"
        for parent in server_path.parents
        if (parent / "pyproject.toml").is_file()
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
        executable = (
            configured_path / "codeql"
            if configured_path.is_dir()
            else configured_path
        )
        if executable.is_file() and os.access(executable, os.X_OK):
            return str(executable.resolve())
        if resolved := shutil.which(configured):
            return resolved

    if resolved := shutil.which("codeql"):
        return resolved
    raise RuntimeError(
        "CodeQL executable not found; set CODEQL_BINARY_PATH or add codeql to PATH"
    )


# Temp query files live beside Binary.qll so `import Binary` resolves.
_QL_LIB_DIR = _resolve_ql_lib_dir()

# CodeQL's on-disk evaluator cache is single-writer. FastMCP may dispatch tool
# calls concurrently, so every compiler/evaluator invocation must share a lock.
_CODEQL_LOCK = threading.RLock()

InputRole = Literal["before", "after"]


def _configured_database_path() -> str:
    """Resolve the shared multi-binary database mounted for this analysis."""
    output_root = Path(os.environ.get("PATCHPOC_OUTPUT_ROOT", "/data/output"))
    return _validate_database_path(str(output_root / "codeql-db"))


def _readiness_error() -> str | None:
    """Return why the BinQL service is not ready, or ``None`` when ready."""
    try:
        _resolve_codeql_executable()
        _configured_database_path()
    except (RuntimeError, ValueError) as error:
        return str(error)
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
    output_root = Path(
        os.environ.get("PATCHPOC_OUTPUT_ROOT", "/data/output")
    ).resolve()
    try:
        resolved.relative_to(output_root)
    except ValueError as error:
        raise ValueError(
            f"CodeQL database path escapes output root: {database_path!r}"
        ) from error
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
    logger.info("Tool call: get_function_context(role=%s, function=%s)",
                role, function_name_or_address)
    try:
        database_path = _configured_database_path()
        functions = _query_function_context(database_path, role, function_name_or_address)
        logger.info(
            "get_function_context: completed for %s (%d matches)",
            function_name_or_address,
            len(functions),
        )
        return json.dumps({
            "status": "success",
            "lookup": function_name_or_address,
            "match_count": len(functions),
            "functions": functions,
        })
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
        return json.dumps({
            "status": "failure",
            "error": "At least one function selector is required",
        })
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
        missing_roles = [
            role
            for role, selector in (
                ("before", before_function),
                ("after", after_function),
            )
            if selector and not contexts[role]
        ]
        if missing_roles:
            return json.dumps({
                "status": "failure",
                "error": "No function matched one or more requested selectors",
                "missing_roles": missing_roles,
                "before_lookup": before_function,
                "after_lookup": after_function,
            })
        return json.dumps({
            "status": "success",
            "before_lookup": before_function,
            "after_lookup": after_function,
            "before": contexts["before"],
            "after": contexts["after"],
        })
    except Exception as e:
        logger.error("compare_function_context failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


def _function_filter(function_name_or_address: str) -> str:
    """Build a QL predicate from a validated address or escaped name."""
    if function_name_or_address.startswith("0x"):
        if re.fullmatch(r"0x[0-9a-fA-F]+", function_name_or_address) is None:
            raise ValueError("Invalid hexadecimal function address")
        significant_digits = function_name_or_address[2:].lstrip("0") or "0"
        address_pattern = f"^0x0*{significant_digits.lower()}$"
        return f"f.getAddressStart().regexpMatch({json.dumps(address_pattern)})"
    return f"f.getName() = {json.dumps(function_name_or_address)}"


def _build_function_context_query(selectors: dict[InputRole, str]) -> str:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and "
        + _function_filter(selector) + ")"
        for role, selector in selectors.items()
        if selector
    ]
    input_filter = " or ".join(filters)
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, string kind, string value,
          string relatedAddress, string analysisStatus, string errorKind,
          string errorMessage
        where input.getFile() = f.getFile() and ({input_filter}) and (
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
        )
        select input.getRole(), kind, f.getName(), f.getAddressStart(), value,
          relatedAddress, analysisStatus, errorKind, errorMessage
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
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(_build_function_context_query(selectors))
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
            ) = row
            key = (role, name, address)
            context = contexts.setdefault(key, {
                "name": name,
                "address": address,
                "decompiled_code": "",
                "callers": [],
                "callees": [],
                "strings": [],
                "analysis_status": [],
            })
            if kind == "decompiled_code":
                context["decompiled_code"] = value
            elif kind == "caller":
                context["callers"].append({
                    "name": value, "address": related_address,
                })
            elif kind == "callee":
                context["callees"].append({
                    "name": value, "address": related_address,
                })
            elif kind == "string":
                context["strings"].append({
                    "value": value, "address": related_address,
                })
            elif kind == "analysis_status":
                context["analysis_status"].append({
                    "stage": value,
                    "status": analysis_status,
                    "error_kind": error_kind,
                    "message": error_message,
                })
        return {
            role: [
                context
                for (context_role, _, _), context in contexts.items()
                if context_role == role
            ]
            for role in selectors
        }
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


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
        return json.dumps({
            "status": "failure",
            "error": "function_names must contain between 2 and 50 names",
        })

    names = ", ".join(json.dumps(name) for name in unique_names)
    query = f"""
        import Binary
        predicate selected(string name) {{ name in [{names}] }}
        from Binary::BinaryInput input, Binary::Call call,
          Binary::Function caller, Binary::Function callee
        where call.getCaller() = caller and call.getCallee() = callee and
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
        return json.dumps({
            "status": "success",
            "requested_functions": unique_names,
            "edge_count": len(edges),
            "edges": edges,
        })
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
    dbscheme_path = os.path.join(
        database_path, "db-binary", "binary.dbscheme"
    )
    compile_cmd = [
        _resolve_codeql_executable(), "query", "compile",
        "--check-only",
        f"--dbscheme={dbscheme_path}",
        f"--search-path={_QL_LIB_DIR.parent}",
        query_path,
    ]
    with _CODEQL_LOCK:
        proc = subprocess.run(
            compile_cmd,
            capture_output=True,
            text=True,
        )
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout or "Unknown compilation error").strip()
    return None


def _execute_query_file(database_path: str, query_path: str) -> dict:
    """Execute a CodeQL query file and return text-table results."""
    database_path = _validate_database_path(database_path)
    bqrs_path = tempfile.mkstemp(suffix=".bqrs")[1]
    try:
        dbscheme_path = os.path.join(
            database_path, "db-binary", "binary.dbscheme"
        )
        run_cmd = [
            _resolve_codeql_executable(), "query", "run", query_path,
            f"--database={database_path}",
            f"--dbscheme={dbscheme_path}",
            f"--search-path={_QL_LIB_DIR.parent}",
            f"--output={bqrs_path}",
        ]
        logger.info("Executing CodeQL query: %s", " ".join(run_cmd))
        with _CODEQL_LOCK:
            subprocess.run(
                run_cmd,
                capture_output=True,
                text=True,
                check=True,
            )
            decode_cmd = [
                _resolve_codeql_executable(),
                "bqrs",
                "decode",
                bqrs_path,
            ]
            decode_result = subprocess.run(
                decode_cmd,
                capture_output=True,
                text=True,
                check=True,
            )
        logger.info("CodeQL query completed successfully")
        return {"status": "success", "results": decode_result.stdout}
    except subprocess.CalledProcessError as e:
        error_msg = (e.stderr or e.stdout or "Unknown execution error").strip()
        return {
            "status": "failure",
            "error": f"Query execution failed:\n{error_msg}",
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
        dbscheme_path = os.path.join(
            database_path, "db-binary", "binary.dbscheme"
        )
        run_cmd = [
            _resolve_codeql_executable(), "query", "run", query_path,
            f"--database={database_path}",
            f"--dbscheme={dbscheme_path}",
            f"--search-path={_QL_LIB_DIR.parent}",
            f"--output={bqrs_path}",
        ]
        with _CODEQL_LOCK:
            subprocess.run(
                run_cmd,
                capture_output=True,
                text=True,
                check=True,
            )
            decoded = subprocess.run(
                [
                    _resolve_codeql_executable(),
                    "bqrs",
                    "decode",
                    "--format=json",
                    bqrs_path,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
        payload = json.loads(decoded.stdout)
        select_result = payload.get("#select", {})
        return {
            "status": "success",
            "tuples": select_result.get("tuples", []),
        }
    except subprocess.CalledProcessError as e:
        error_msg = (e.stderr or e.stdout or "Unknown execution error").strip()
        return {
            "status": "failure",
            "error": f"Query execution failed:\n{error_msg}",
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
    logger.info("Tool call: trace_callers(role=%s, func=%s, depth=%d)",
                role, function_name_or_address, max_depth)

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
    logger.info("Tool call: trace_callees(role=%s, func=%s, depth=%d)",
                role, function_name_or_address, max_depth)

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

        constraints.extend([
            f"caller = c{depth}.getCaller()",
            f"callee = c{depth}.getCallee()",
        ])
        branches.append(
            f'(depth = {depth} and exists({", ".join(calls)} | '
            f'{" and ".join(constraints)}))'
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

        return json.dumps({
            "status": "success",
            "target": target_function,
            "direction": direction,
            "edge_count": len(edges),
            "chain_count": len(chains),
            "graph": graph,
            "chains": chains,
        })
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
    logger.info("Starting BinQL MCP Server on port %d", port)
    host = os.getenv("HOST", "127.0.0.1")
    mcp.run(transport="http", host=host, port=port)


if __name__ == "__main__":
    main()
