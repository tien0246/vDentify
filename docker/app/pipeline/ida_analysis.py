"""IDA Pro headless analysis module.

Uses ida-domain API to run IDA Pro in headless mode for binary analysis.
"""

import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def run_ida_headless(binary_path: Path, output_dir: Path) -> Path:
    """Run IDA Pro headless analysis on a binary file.

    Args:
        binary_path: Path to the input binary file.
        output_dir: Directory to store the IDA database (.idb/.i64).

    Returns:
        Path to the generated IDA database.

    Raises:
        RuntimeError: If IDA analysis fails.
    """
    from ida_domain import Database
    from ida_domain.database import IdaCommandOptions

    output_dir.mkdir(parents=True, exist_ok=True)
    idb_path = output_dir / f"{binary_path.stem}.i64"

    logger.info(f"Starting IDA headless analysis: {binary_path}")
    start_time = time.time()

    try:
        ida_options = IdaCommandOptions(auto_analysis=True, new_database=True)
        with Database.open(str(binary_path), ida_options, save_on_close=True) as db:
            logger.info(f"IDA analysis complete for {binary_path.name}")
            logger.info(f"Architecture: {db.metadata.architecture}")
            logger.info(f"Bitness: {db.metadata.bitness}")
            logger.info(f"Functions found: {len(list(db.functions.get_all()))}")
    except Exception as e:
        raise RuntimeError(f"IDA headless analysis failed for {binary_path}: {e}") from e

    elapsed = time.time() - start_time
    logger.info(f"IDA analysis took {elapsed:.2f}s for {binary_path.name}")

    return idb_path
