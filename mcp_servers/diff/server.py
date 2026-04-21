"""Diff MCP Server - query-only against pre-computed BinDiff results.

This server exposes tools to query BinDiff results that were generated
during the Docker preprocessing phase. It does NOT trigger any computation.
"""

import json
import logging
import os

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

    logger.info("Tool call: get_diff_summary(diff_path=%s)", diff_path)
    try:
        diff = BindiffFile(diff_path)
        summary = {
            "similarity": diff.similarity,
            "confidence": diff.confidence,
            "matched_functions": len(diff.function_matches),
            "unmatched_primary": diff.unmatched_primary_count,
            "unmatched_secondary": diff.unmatched_secondary_count,
        }
        logger.info("get_diff_summary: similarity=%.4f, confidence=%.4f, matched=%d",
                     summary["similarity"], summary["confidence"], summary["matched_functions"])
        return json.dumps({"status": "success", "summary": summary})
    except Exception as e:
        logger.error("get_diff_summary failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_matched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int = 20,
    min_confidence: float = 0.0,
    max_similarity: float | None = None,
) -> str:
    """List matched functions between two binaries, sorted by (+similarity, -confidence).

    Returns functions with confidence >= min_confidence and similarity <= max_similarity.
    Results are sorted to prioritize low-similarity matches first (most changed),
    then highest confidence as a tie-breaker.

    Args:
        diff_path: Path to the pre-computed .BinDiff file.
        primary_export_path: Path to the primary (vulnerable) .BinExport file.
        secondary_export_path: Path to the secondary (patched) .BinExport file.
        count: Maximum number of results to return.
        min_confidence: Minimum confidence score to include.
        max_similarity: Maximum similarity score to include (default: 0.999999).

    Returns:
        JSON string with matched function pairs and their metrics.
    """
    from binexport import ProgramBinExport
    from bindiff.file import BindiffFile

    if max_similarity is None:
        max_similarity = 0.999999
    if min_confidence is None:
        min_confidence = 0.0
    if count is None:
        count = 20

    logger.info(
        "Tool call: list_matched_functions(diff_path=%s, count=%d, min_confidence=%.3f, max_similarity=%.6f)",
        diff_path,
        count,
        min_confidence,
        max_similarity,
    )
    try:
        diff = BindiffFile(diff_path)
        primary_prog = ProgramBinExport(primary_export_path)
        secondary_prog = ProgramBinExport(secondary_export_path)

        # Sort by (+similarity, -confidence) so changed code is surfaced first.
        sorted_matches = sorted(
            diff.function_matches,
            key=lambda m: (m.similarity, -m.confidence),
        )

        results = []
        for match in sorted_matches:
            if match.confidence < min_confidence:
                continue
            if match.similarity > max_similarity:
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

        logger.info("list_matched_functions: returning %d matches", len(results))
        return json.dumps({"status": "success", "matched_functions": results})
    except Exception as e:
        logger.error("list_matched_functions failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_unmatched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int | None = None,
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

    logger.info("Tool call: list_unmatched_functions(diff_path=%s, count=%s)", diff_path, count)
    if count is None:
        count = 20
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

        logger.info("list_unmatched_functions: primary=%d, secondary=%d",
                     len(primary_unmatched), len(secondary_unmatched))
        return json.dumps({
            "status": "success",
            "primary_unmatched": primary_unmatched,
            "secondary_unmatched": secondary_unmatched,
        })
    except Exception as e:
        logger.error("list_unmatched_functions failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    return PlainTextResponse("OK")


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    port = int(os.getenv("PORT", "8891"))
    logger.info("Starting Diff MCP Server on port %d", port)
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
