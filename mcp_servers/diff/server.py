"""Diff MCP Server - query-only against pre-computed BinDiff results.

This server exposes tools to query BinDiff results that were generated
during the Docker preprocessing phase. It does NOT trigger any computation.
"""

import json
import logging
import os
from pathlib import Path
from typing import Protocol, cast

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("Diff MCP Server")


def _output_root() -> Path:
    return Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()


def _validated_artifact_path(
    value: str,
    *,
    expected_suffix: str,
    expected_role: str = "",
) -> str:
    """Resolve an existing analysis artifact confined to the output root.

    ``expected_role`` additionally requires a BinExport to be the one the
    preprocessor wrote for that side. Location, suffix, and existence alone let
    any BinExport under the output root stand in for any other, so passing the
    after-side export as the primary silently inverted the whole analysis —
    every added check read as removed and every removal as an addition — while
    every path check passed and nothing in the result said which side was which.
    """
    path = Path(value)
    if not path.is_absolute():
        msg = f"artifact path must be absolute, got {value!r}"
        raise ValueError(msg)
    resolved = path.resolve()
    try:
        resolved.relative_to(_output_root())
    except ValueError as error:
        msg = f"artifact path escapes output root: {value!r}"
        raise ValueError(msg) from error
    if resolved.suffix != expected_suffix:
        msg = f"expected a {expected_suffix} artifact, got {resolved.name!r}"
        raise ValueError(msg)
    if not resolved.is_file():
        msg = f"artifact file does not exist: {resolved}"
        raise ValueError(msg)
    if expected_role:
        role_dir = (_output_root() / "inputs" / expected_role).resolve()
        if resolved.parent != role_dir:
            msg = f"expected the {expected_role}-side artifact under {role_dir}, got {resolved}"
            raise ValueError(msg)
    return str(resolved)


def _readiness_error() -> str | None:
    """Return why the Diff service is not ready, or ``None`` when ready."""
    try:
        import bindiff.file  # noqa: F401  availability probe
        import binexport  # noqa: F401  availability probe
    except ImportError as error:
        return f"required Python dependency is unavailable: {error.name}"

    return _artifact_readiness_error(_output_root())


def _artifact_readiness_error(root: Path) -> str | None:
    """Validate the precomputed artifacts required by Diff tools."""
    if not root.is_dir():
        return f"output root does not exist: {root}"
    diff_path = root / "diff.BinDiff"
    if not diff_path.is_file():
        return f"required artifact does not exist: {diff_path}"
    for role in ("before", "after"):
        role_dir = root / "inputs" / role
        exports = sorted(role_dir.glob("*.BinExport"))
        if not exports:
            return f"no BinExport artifact found under {role_dir}"
        if len(exports) > 1:
            return f"multiple BinExport artifacts found under {role_dir}"
    return None


class FunctionMatch(Protocol):
    """The subset of ``bindiff.file.FunctionMatch`` this server consumes.

    ``python-bindiff`` ships no ``py.typed`` marker, so its records arrive as
    ``Any``. This protocol pins the contract at our boundary instead.
    """

    @property
    def address1(self) -> int: ...

    @property
    def address2(self) -> int: ...

    @property
    def similarity(self) -> float: ...

    @property
    def confidence(self) -> float: ...


# Keep this contract aligned with vdentify.tools.diff_builder:
# filter confidence >= minimum and similarity < maximum, then order by
# similarity ascending, confidence descending, primary address ascending, and
# secondary address ascending before applying the result limit.
def _candidate_order_key(match: FunctionMatch) -> tuple[float, float, int, int]:
    return (
        match.similarity,
        -match.confidence,
        match.address1,
        match.address2,
    )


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
        diff = BindiffFile(_validated_artifact_path(diff_path, expected_suffix=".BinDiff"))
        summary = {
            "similarity": diff.similarity,
            "confidence": diff.confidence,
            "matched_functions": len(diff.function_matches),
            "unmatched_primary": diff.unmatched_primary_count,
            "unmatched_secondary": diff.unmatched_secondary_count,
        }
        logger.info(
            "get_diff_summary: similarity=%.4f, confidence=%.4f, matched=%d",
            summary["similarity"],
            summary["confidence"],
            summary["matched_functions"],
        )
        return json.dumps({"status": "success", "summary": summary})
    except Exception as e:
        logger.exception("get_diff_summary failed")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_matched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int | None = 20,
    min_confidence: float = 0.0,
    max_similarity: float | None = None,
) -> str:
    """List matches using the documented deterministic candidate contract.

    Returns functions with confidence >= min_confidence and similarity < max_similarity.
    Results prioritize low similarity, then high confidence, then ascending
    primary and secondary addresses. Filtering occurs before limiting.

    Args:
        diff_path: Path to the pre-computed .BinDiff file.
        primary_export_path: Path to the primary (before) .BinExport file.
        secondary_export_path: Path to the secondary (after) .BinExport file.
        count: Maximum number of results, or ``None`` for all matches.
        min_confidence: Minimum confidence score to include.
        max_similarity: Exclusive maximum similarity (default: 1.0).

    Returns:
        JSON string with matched function pairs and their metrics.

    """
    from bindiff.file import BindiffFile
    from binexport import ProgramBinExport

    if max_similarity is None:
        max_similarity = 1.0
    if min_confidence is None:
        min_confidence = 0.0
    logger.info(
        "Tool call: list_matched_functions(diff_path=%s, count=%s, min_confidence=%.3f, "
        "max_similarity=%.6f)",
        diff_path,
        count,
        min_confidence,
        max_similarity,
    )
    try:
        diff = BindiffFile(_validated_artifact_path(diff_path, expected_suffix=".BinDiff"))
        primary_prog = ProgramBinExport(
            _validated_artifact_path(
                primary_export_path,
                expected_suffix=".BinExport",
                expected_role="before",
            ),
        )
        secondary_prog = ProgramBinExport(
            _validated_artifact_path(
                secondary_export_path,
                expected_suffix=".BinExport",
                expected_role="after",
            ),
        )

        sorted_matches: list[FunctionMatch] = sorted(
            cast("list[FunctionMatch]", diff.function_matches),
            key=_candidate_order_key,
        )

        results: list[dict[str, str | float]] = []
        for match in sorted_matches:
            if match.confidence < min_confidence:
                continue
            if match.similarity >= max_similarity:
                continue
            if count is not None and len(results) >= count:
                break

            try:
                primary_func = primary_prog[match.address1]
                secondary_func = secondary_prog[match.address2]
            except KeyError:
                continue

            results.append(
                {
                    "primary_name": primary_func.name,
                    "primary_address": hex(match.address1),
                    "secondary_name": secondary_func.name,
                    "secondary_address": hex(match.address2),
                    "similarity": match.similarity,
                    "confidence": match.confidence,
                },
            )

        logger.info("list_matched_functions: returning %d matches", len(results))
        return json.dumps({"status": "success", "matched_functions": results})
    except Exception as e:
        logger.exception("list_matched_functions failed")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def list_unmatched_functions(
    diff_path: str,
    primary_export_path: str,
    secondary_export_path: str,
    count: int | None = 20,
) -> str:
    """List functions that exist in only one version of the binary.

    Args:
        diff_path: Path to the pre-computed .BinDiff file.
        primary_export_path: Path to the primary (before) .BinExport file.
        secondary_export_path: Path to the secondary (after) .BinExport file.
        count: Maximum number of results per side, or ``None`` for all.

    Returns:
        JSON string with unmatched functions from both primary and secondary binaries.

    """
    from bindiff.file import BindiffFile
    from binexport import ProgramBinExport

    logger.info("Tool call: list_unmatched_functions(diff_path=%s, count=%s)", diff_path, count)
    try:
        diff = BindiffFile(_validated_artifact_path(diff_path, expected_suffix=".BinDiff"))
        primary_prog = ProgramBinExport(
            _validated_artifact_path(
                primary_export_path,
                expected_suffix=".BinExport",
                expected_role="before",
            ),
        )
        secondary_prog = ProgramBinExport(
            _validated_artifact_path(
                secondary_export_path,
                expected_suffix=".BinExport",
                expected_role="after",
            ),
        )

        all_primary_addrs = set(primary_prog.keys())
        matched_primary_addrs = set(diff.primary_functions_match.keys())
        unmatched_primary_addrs = all_primary_addrs - matched_primary_addrs

        all_secondary_addrs = set(secondary_prog.keys())
        matched_secondary_addrs = set(diff.secondary_functions_match.keys())
        unmatched_secondary_addrs = all_secondary_addrs - matched_secondary_addrs

        primary_unmatched = []
        primary_addresses = sorted(unmatched_primary_addrs)
        secondary_addresses = sorted(unmatched_secondary_addrs)
        if count is not None:
            primary_addresses = primary_addresses[:count]
            secondary_addresses = secondary_addresses[:count]

        for addr in primary_addresses:
            func = primary_prog[addr]
            primary_unmatched.append({"name": func.name, "address": hex(addr)})

        secondary_unmatched = []
        for addr in secondary_addresses:
            func = secondary_prog[addr]
            secondary_unmatched.append({"name": func.name, "address": hex(addr)})

        logger.info(
            "list_unmatched_functions: primary=%d, secondary=%d",
            len(primary_unmatched),
            len(secondary_unmatched),
        )
        return json.dumps(
            {
                "status": "success",
                "primary_unmatched": primary_unmatched,
                "secondary_unmatched": secondary_unmatched,
            },
        )
    except Exception as e:
        logger.exception("list_unmatched_functions failed")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    if error := _readiness_error():
        return PlainTextResponse(error, status_code=503)
    return PlainTextResponse("OK")


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    port = int(os.getenv("PORT", "8891"))
    logger.info("Starting Diff MCP Server on port %d", port)
    host = os.getenv("HOST", "127.0.0.1")
    mcp.run(transport="http", host=host, port=port)


if __name__ == "__main__":
    main()
