"""BinExport generation module.

Generates BinExport files from binary files using python-binexport.
"""

import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def generate_binexport(binary_path: Path, output_path: Path) -> Path:
    """Generate a BinExport file from a binary.

    Args:
        binary_path: Path to the input binary file.
        output_path: Path for the output .BinExport file.

    Returns:
        Path to the generated BinExport file.

    Raises:
        RuntimeError: If BinExport generation fails.
    """
    from binexport import ProgramBinExport
    from binexport.types import DisassemblerBackend

    output_path.parent.mkdir(parents=True, exist_ok=True)

    logger.info(f"Generating BinExport: {binary_path} -> {output_path}")
    start_time = time.time()

    try:
        ProgramBinExport.from_binary(
            str(binary_path),
            str(output_path),
            True,
            DisassemblerBackend.IDA,
        )
    except Exception as e:
        raise RuntimeError(f"BinExport generation failed for {binary_path}: {e}") from e

    elapsed = time.time() - start_time
    logger.info(f"BinExport generation took {elapsed:.2f}s for {binary_path.name}")

    return output_path
