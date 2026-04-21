"""BinQL MCP Server — query pre-built CodeQL databases.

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

    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", delete=False, dir=codeql_binary_path
        ) as tmp:
            tmp.write(ql_query)
            query_path = tmp.name

        result = _execute_query_file(database_path, query_path)
        return json.dumps(result)
    except Exception as e:
        logger.error(f"run_query failed: {e}")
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
                and o.getTargetFunction() = f
            select s.getValue(), s.getAddress()
        """,
    }

    context = {}
    try:
        for key, query in queries.items():
            query_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".ql", delete=False, dir=codeql_binary_path
                ) as tmp:
                    tmp.write(query)
                    query_path = tmp.name

                result = _execute_query_file(database_path, query_path)
                context[key] = result.get("results", "")
            except Exception as e:
                context[key] = f"Query error: {e}"
            finally:
                if query_path and os.path.exists(query_path):
                    os.unlink(query_path)

        return json.dumps({"status": "success", "context": context})
    except Exception as e:
        logger.error(f"get_function_context failed: {e}")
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

    query = """
        import Binary
        from Binary::Function f
        select f.getName(), f.getAddressStart(), f.getAddressEnd(), f.getFuncSize()
    """

    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", delete=False, dir=codeql_binary_path
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name

        result = _execute_query_file(database_path, query_path)
        return json.dumps(result)
    except Exception as e:
        logger.error(f"list_functions failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _execute_query_file(database_path: str, query_path: str) -> dict:
    """Execute a CodeQL query file and return decoded results."""
    bqrs_path = tempfile.mktemp(suffix=".bqrs")
    try:
        run_cmd = [
            "codeql", "query", "run", query_path,
            f"--database={database_path}",
            f"--output={bqrs_path}",
        ]
        subprocess.run(run_cmd, capture_output=True, text=True, check=True)

        decode_cmd = ["codeql", "bqrs", "decode", bqrs_path]
        decode_result = subprocess.run(
            decode_cmd, capture_output=True, text=True, check=True
        )
        return {"status": "success", "results": decode_result.stdout}
    except subprocess.CalledProcessError as e:
        return {
            "status": "failure",
            "command": e.cmd,
            "stdout": e.stdout,
            "stderr": e.stderr,
        }
    finally:
        if os.path.exists(bqrs_path):
            os.unlink(bqrs_path)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    return PlainTextResponse("OK")


def main():
    port = int(os.getenv("PORT", "8892"))
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
