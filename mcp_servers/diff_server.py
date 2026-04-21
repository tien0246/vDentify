"""Diff MCP Server — query-only against pre-computed BinDiff results.

This server exposes tools to query BinDiff results that were generated
during the Docker preprocessing phase. It does NOT trigger any computation.
"""

import json
import logging
import os
import sys

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("Diff MCP Server")


@mcp.tool()
def get_diff_summary(diff_path: str) -> str:
    """Get a summary of a binary diff including similarity, confidence, and function match counts.

    Args:
        diff_path: Path to the pre-computed .BinDiff file.

    Returns:
        JSON string with similarity, confidence, matched/unmatched function counts.
    """
    from bindiff.file import BindiffFile

    try:
        diff = BindiffFile(diff_path)
        summary = {
            "similarity": diff.similarity,
            "confidence": diff.confidence,
            "matched_functions": len(diff.function_matches),
            "unmatched_primary": diff.unmatched_primary_count,
            "unmatched_secondary": diff.unmatched_secondary_count,
        }
        return json.dumps({"status": "success", "summary": summary})
    except Exception as e:
        logger.error(f"get_diff_summary failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_matched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int = 20,
) -> str:
    """List matched functions between two binaries, sorted by (-confidence, +similarity).

    Only returns functions with confidence >= 0.6. Results are sorted to prioritize
    high-confidence, low-similarity matches (most likely security-relevant changes).

    Args:
        diff_path: Path to the pre-computed .BinDiff file.
        primary_export_path: Path to the primary (vulnerable) .BinExport file.
        secondary_export_path: Path to the secondary (patched) .BinExport file.
        count: Maximum number of results to return.

    Returns:
        JSON string with matched function pairs and their metrics.
    """
    from binexport import ProgramBinExport
    from bindiff.file import BindiffFile

    try:
        diff = BindiffFile(diff_path)
        primary_prog = ProgramBinExport(primary_export_path)
        secondary_prog = ProgramBinExport(secondary_export_path)

        # Sort by (-confidence, +similarity) to prioritize high-confidence changes
        sorted_matches = sorted(
            diff.function_matches,
            key=lambda m: (-m.confidence, m.similarity),
        )

        results = []
        for match in sorted_matches:
            if match.confidence < 0.6:
                continue
            if len(results) >= count:
                break

            try:
                primary_func = primary_prog[match.address1]
                secondary_func = secondary_prog[match.address2]
            except KeyError:
                continue

            results.append({
                "primary_name": primary_func.name,
                "primary_address": hex(match.address1),
                "secondary_name": secondary_func.name,
                "secondary_address": hex(match.address2),
                "similarity": match.similarity,
                "confidence": match.confidence,
            })

        return json.dumps({"status": "success", "matched_functions": results})
    except Exception as e:
        logger.error(f"list_matched_functions failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_unmatched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int = 20,
) -> str:
    """List functions that exist in only one version of the binary.

    Args:
        diff_path: Path to the pre-computed .BinDiff file.
        primary_export_path: Path to the primary (vulnerable) .BinExport file.
        secondary_export_path: Path to the secondary (patched) .BinExport file.
        count: Maximum number of results per side.

    Returns:
        JSON string with unmatched functions from both primary and secondary binaries.
    """
    from binexport import ProgramBinExport
    from bindiff.file import BindiffFile

    try:
        diff = BindiffFile(diff_path)
        primary_prog = ProgramBinExport(primary_export_path)
        secondary_prog = ProgramBinExport(secondary_export_path)

        all_primary_addrs = set(primary_prog.keys())
        matched_primary_addrs = set(diff.primary_functions_match.keys())
        unmatched_primary_addrs = all_primary_addrs - matched_primary_addrs

        all_secondary_addrs = set(secondary_prog.keys())
        matched_secondary_addrs = set(diff.secondary_functions_match.keys())
        unmatched_secondary_addrs = all_secondary_addrs - matched_secondary_addrs

        primary_unmatched = []
        for addr in list(unmatched_primary_addrs)[:count]:
            func = primary_prog[addr]
            primary_unmatched.append({"name": func.name, "address": hex(addr)})

        secondary_unmatched = []
        for addr in list(unmatched_secondary_addrs)[:count]:
            func = secondary_prog[addr]
            secondary_unmatched.append({"name": func.name, "address": hex(addr)})

        return json.dumps({
            "status": "success",
            "primary_unmatched": primary_unmatched,
            "secondary_unmatched": secondary_unmatched,
        })
    except Exception as e:
        logger.error(f"list_unmatched_functions failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    return PlainTextResponse("OK")


def main():
    port = int(os.getenv("PORT", "8891"))
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
