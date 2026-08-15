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

    logger.info("Running BinDiff: %s vs %s", primary_export.name, secondary_export.name)
    start_time = time.time()

    try:
        result = BinDiff.from_binexport_files(
            str(primary_export),
            str(secondary_export),
            str(output_path),
            True,
        )
        if result is None or not output_path.is_file():
            msg = "python-bindiff did not produce the requested output file"
            raise RuntimeError(msg)
    except Exception as e:
        msg = f"BinDiff failed: {primary_export} vs {secondary_export}: {e}"
        raise RuntimeError(
            msg,
        ) from e

    elapsed = time.time() - start_time
    logger.info("BinDiff took %.2fs", elapsed)

    return output_path
