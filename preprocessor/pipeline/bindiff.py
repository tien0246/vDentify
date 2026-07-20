"""BinDiff execution module.

Runs BinDiff on two BinExport files to produce a diff result.
"""

import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def run_bindiff(
    primary_export: Path,
    secondary_export: Path,
    output_path: Path,
) -> Path:
    """Run BinDiff on two BinExport files.

    Args:
        primary_export: Path to the primary (vulnerable) BinExport file.
        secondary_export: Path to the secondary (patched) BinExport file.
        output_path: Path for the output .BinDiff file.

    Returns:
        Path to the generated BinDiff result file.

    Raises:
        RuntimeError: If BinDiff execution fails.
    """
    from bindiff import BinDiff

    output_path.parent.mkdir(parents=True, exist_ok=True)

    logger.info(f"Running BinDiff: {primary_export.name} vs {secondary_export.name}")
    start_time = time.time()

    try:
        result = BinDiff.from_binexport_files(
            str(primary_export),
            str(secondary_export),
            str(output_path),
            True,
        )
        if result is None or not output_path.is_file():
            raise RuntimeError("python-bindiff did not produce the requested output file")
    except Exception as e:
        raise RuntimeError(
            f"BinDiff failed: {primary_export} vs {secondary_export}: {e}"
        ) from e

    elapsed = time.time() - start_time
    logger.info(f"BinDiff took {elapsed:.2f}s")

    return output_path
