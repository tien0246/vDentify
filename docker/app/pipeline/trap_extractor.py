"""TRAP file extraction module.

Extracts binary information into TRAP files for CodeQL database construction
using the ida-domain API and specialized extractors.
"""

import logging
import time
import sys
from pathlib import Path

logger = logging.getLogger(__name__)


def extract_trap(binary_path: Path, output_dir: Path, source_archive_dir: Path) -> Path:
    """Extract TRAP files from a binary using IDA and the extractor pipeline.

    Args:
        binary_path: Path to the input binary file.
        output_dir: Directory to write TRAP files to.
        source_archive_dir: Root directory of the source archive.

    Returns:
        Path to the directory containing generated TRAP files.

    Raises:
        RuntimeError: If TRAP extraction fails.
    """
    # Add extractor path so imports resolve
    extractor_dir = Path(__file__).parent.parent / "extractor" / "src"
    if str(extractor_dir) not in sys.path:
        sys.path.insert(0, str(extractor_dir))

    from binary_extractor import BinaryExtractor

    output_dir.mkdir(parents=True, exist_ok=True)
    source_archive_dir.mkdir(parents=True, exist_ok=True)

    logger.info(f"Extracting TRAP files: {binary_path}")
    start_time = time.time()

    try:
        source_root = binary_path.parent.resolve()
        extractor = BinaryExtractor(
            str(binary_path),
            str(source_root),
            str(source_archive_dir),
            str(output_dir),
        )
        extractor.extract()
    except Exception as e:
        raise RuntimeError(f"TRAP extraction failed for {binary_path}: {e}") from e

    elapsed = time.time() - start_time
    logger.info(f"TRAP extraction took {elapsed:.2f}s for {binary_path.name}")

    return output_dir
