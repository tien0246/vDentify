"""BinQL MCP Server - query pre-built CodeQL databases.

This server exposes tools to query CodeQL databases that were built
during the Docker preprocessing phase. It does NOT trigger database creation.
"""

import json
import logging
import os
import subprocess
import tempfile

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("BinQL MCP Server")

# Directory where Binary.qll lives — temp query files are written here
# so the CodeQL compiler can resolve `import Binary`.
_QL_LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ql")


@mcp.tool()
def validate_query(database_path: str, ql_query: str) -> str:
    """Check a CodeQL query for syntax and type errors without executing it.

    Use this BEFORE run_query to catch mistakes cheaply — compilation is
    much faster than a full database evaluation.

    Args:
        database_path: Path to the CodeQL database (needed for schema resolution).
        ql_query: The QL query string to validate.

    Returns:
        JSON string with ``status`` ("valid" or "invalid") and any error details.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({
            "status": "invalid",
            "error": "CODEQL_BINARY_PATH environment variable is not set.",
        })

    logger.info("Tool call: validate_query(database_path=%s, query_length=%d)",
                database_path, len(ql_query))
    query_path = None
    try:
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
def run_query(database_path: str, ql_query: str) -> str:
    """Execute an arbitrary CodeQL query against a pre-built binary database.

    Args:
        database_path: Path to the CodeQL database directory.
        ql_query: The QL query string to execute.

    Returns:
        JSON string with query results.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({
            "status": "failure",
            "error": "CODEQL_BINARY_PATH environment variable is not set.",
        })

    logger.info("Tool call: run_query(database_path=%s, query_length=%d)",
                database_path, len(ql_query))
    query_path = None
    try:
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
    database_path: str,
    function_name_or_address: str,
) -> str:
    """Get comprehensive context for a function: decompiled code, callers, callees, strings.

    This is a convenience tool that runs multiple CodeQL queries to extract
    all relevant context for a given function.

    Args:
        database_path: Path to the CodeQL database directory.
        function_name_or_address: Function name or hex address to look up.

    Returns:
        JSON string with decompiled code, callers, callees, string references, and operands.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({
            "status": "failure",
            "error": "CODEQL_BINARY_PATH environment variable is not set.",
        })

    # Build a filter predicate for the function
    logger.info("Tool call: get_function_context(database_path=%s, function=%s)",
                database_path, function_name_or_address)
    if function_name_or_address.startswith("0x"):
        filter_pred = f'f.getAddressStart() = "{function_name_or_address}"'
    else:
        filter_pred = f'f.getName() = "{function_name_or_address}"'

    queries = {
        "decompiled_code": f"""
            import Binary
            from Binary::Function f, Binary::DecompiledCode d
            where {filter_pred} and d.getFunction() = f
            select f.getName(), f.getAddressStart(), d.getCode()
        """,
        "callers": f"""
            import Binary
            from Binary::Function f, Binary::Call c
            where {filter_pred} and c.getCallee() = f
            select c.getCaller().getName(), c.getCaller().getAddressStart()
        """,
        "callees": f"""
            import Binary
            from Binary::Function f, Binary::Call c
            where {filter_pred} and c.getCaller() = f
            select c.getCallee().getName(), c.getCallee().getAddressStart()
        """,
        "strings": f"""
            import Binary
            from Binary::Function f, Binary::Instruction i, Binary::Operand o, Binary::String s
            where {filter_pred} and i.getFunction() = f
                and o.getInstruction() = i
                and (o.getValue() = s.getAddress() or o.getAddressOp() = s.getAddress())
            select s.getValue(), s.getAddress()
        """,
    }

    context = {}
    try:
        for key, query in queries.items():
            logger.info("get_function_context: running sub-query '%s'", key)
            query_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
                ) as tmp:
                    tmp.write(query)
                    query_path = tmp.name

                result = _execute_query_file(database_path, query_path)
                context[key] = result.get("results", "")
                logger.info("get_function_context: sub-query '%s' status=%s",
                             key, result.get("status", "unknown"))
            except Exception as e:
                context[key] = f"Query error: {e}"
                logger.warning("get_function_context: sub-query '%s' error: %s", key, e)
            finally:
                if query_path and os.path.exists(query_path):
                    os.unlink(query_path)

        logger.info("get_function_context: completed for %s", function_name_or_address)
        return json.dumps({"status": "success", "context": context})
    except Exception as e:
        logger.error("get_function_context failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_functions(database_path: str) -> str:
    """List all functions in the database with their metadata.

    Args:
        database_path: Path to the CodeQL database directory.

    Returns:
        JSON string with function names, addresses, and sizes.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({
            "status": "failure",
            "error": "CODEQL_BINARY_PATH environment variable is not set.",
        })

    logger.info("Tool call: list_functions(database_path=%s)", database_path)

    query = """
        import Binary
        from Binary::Function f
        select f.getName(), f.getAddressStart(), f.getAddressEnd(), f.getFuncSize()
    """

    query_path = None
    try:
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


def _compile_query(database_path: str, query_path: str) -> str | None:
    """Compile a query file, returning error message or None on success."""
    compile_cmd = [
        "codeql", "query", "compile",
        f"--database={database_path}",
        "--no-default-compilation-cache",
        query_path,
    ]
    proc = subprocess.run(compile_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout or "Unknown compilation error").strip()
    return None


def _execute_query_file(database_path: str, query_path: str) -> dict:
    """Execute a CodeQL query file and return decoded results.

    Runs a compile check first to return fast, actionable errors on bad queries.
    """
    # Pre-check: compile the query first (fast, no DB evaluation).
    compile_error = _compile_query(database_path, query_path)
    if compile_error:
        return {
            "status": "failure",
            "error": f"Query compilation failed:\n{compile_error}",
            "hint": "Fix the QL syntax/types and retry. "
                    "Use validate_query to check before run_query.",
        }

    bqrs_path = tempfile.mkstemp(suffix=".bqrs")[1]
    try:
        run_cmd = [
            "codeql", "query", "run", query_path,
            f"--database={database_path}",
            f"--output={bqrs_path}",
        ]
        logger.info("Executing CodeQL query: %s", " ".join(run_cmd))
        subprocess.run(run_cmd, capture_output=True, text=True, check=True)

        decode_cmd = ["codeql", "bqrs", "decode", bqrs_path]
        decode_result = subprocess.run(
            decode_cmd, capture_output=True, text=True, check=True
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


@mcp.tool()
def trace_callers(
    database_path: str,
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
        database_path: Path to the CodeQL database directory.
        function_name_or_address: Target function name or hex address.
        max_depth: Maximum call-chain depth to trace (1–10, default 5).

    Returns:
        JSON string with caller graph and enumerated chains.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({"status": "failure", "error": "CODEQL_BINARY_PATH not set."})

    max_depth = max(1, min(max_depth, 10))
    logger.info("Tool call: trace_callers(db=%s, func=%s, depth=%d)",
                database_path, function_name_or_address, max_depth)

    if function_name_or_address.startswith("0x"):
        filter_pred = f'f.getAddressStart() = "{function_name_or_address}"'
    else:
        filter_pred = f'f.getName() = "{function_name_or_address}"'

    # Build a recursive-style query using explicit depth JOINs.
    # CodeQL doesn't support true recursion, so we unroll up to max_depth
    # levels and UNION the results. Each row returns (depth, caller, callee).
    unions: list[str] = []
    for d in range(1, max_depth + 1):
        # Build chain of Call JOINs:  c1.getCallee() = f, c2.getCallee() = c1.getCaller(), ...
        from_parts = ["Binary::Function f"]
        where_parts = [filter_pred]
        for i in range(1, d + 1):
            from_parts.append(f"Binary::Call c{i}")
            if i == 1:
                where_parts.append(f"c{i}.getCallee() = f")
            else:
                where_parts.append(f"c{i}.getCallee() = c{i-1}.getCaller()")
        caller_expr = f"c{d}.getCaller().getName()"
        callee_expr = f"c{d}.getCallee().getName()"
        unions.append(
            f'from {", ".join(from_parts)} '
            f'where {" and ".join(where_parts)} '
            f'select {d} as depth, {caller_expr} as caller, {callee_expr} as callee'
        )

    full_query = "import Binary\n" + "\nunion\n".join(unions)

    return _run_trace_query(database_path, full_query, function_name_or_address, "callers")


@mcp.tool()
def trace_callees(
    database_path: str,
    function_name_or_address: str,
    max_depth: int = 5,
) -> str:
    """Trace all callee chains reachable from a function up to max_depth levels.

    Returns a JSON graph of callee relationships plus enumerated chains
    from the target function down to leaf functions (no further callees).

    Args:
        database_path: Path to the CodeQL database directory.
        function_name_or_address: Target function name or hex address.
        max_depth: Maximum call-chain depth to trace (1–10, default 5).

    Returns:
        JSON string with callee graph and enumerated chains.
    """
    codeql_binary_path = os.getenv("CODEQL_BINARY_PATH")
    if not codeql_binary_path:
        return json.dumps({"status": "failure", "error": "CODEQL_BINARY_PATH not set."})

    max_depth = max(1, min(max_depth, 10))
    logger.info("Tool call: trace_callees(db=%s, func=%s, depth=%d)",
                database_path, function_name_or_address, max_depth)

    if function_name_or_address.startswith("0x"):
        filter_pred = f'f.getAddressStart() = "{function_name_or_address}"'
    else:
        filter_pred = f'f.getName() = "{function_name_or_address}"'

    unions: list[str] = []
    for d in range(1, max_depth + 1):
        from_parts = ["Binary::Function f"]
        where_parts = [filter_pred]
        for i in range(1, d + 1):
            from_parts.append(f"Binary::Call c{i}")
            if i == 1:
                where_parts.append(f"c{i}.getCaller() = f")
            else:
                where_parts.append(f"c{i}.getCaller() = c{i-1}.getCallee()")
        caller_expr = f"c{d}.getCaller().getName()"
        callee_expr = f"c{d}.getCallee().getName()"
        unions.append(
            f'from {", ".join(from_parts)} '
            f'where {" and ".join(where_parts)} '
            f'select {d} as depth, {caller_expr} as caller, {callee_expr} as callee'
        )

    full_query = "import Binary\n" + "\nunion\n".join(unions)

    return _run_trace_query(database_path, full_query, function_name_or_address, "callees")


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
        edges = _parse_trace_edges(result.get("results", ""))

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
    MAX_CHAINS = 50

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
    return PlainTextResponse("OK")


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    port = int(os.getenv("PORT", "8892"))
    logger.info("Starting BinQL MCP Server on port %d", port)
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
