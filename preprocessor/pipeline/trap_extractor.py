"""TRAP file extraction module.

Extracts binary information into TRAP files for CodeQL database construction
using the ida-domain API and specialized extractors.
"""

import argparse
import logging
import subprocess
import sys
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def _worker_command(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
    signature_database_root: Path,
) -> list[str]:
    return [
        sys.executable,
        "-X",
        "faulthandler",
        "-u",
        str(Path(__file__).resolve()),
        "--binary",
        str(binary_path.resolve()),
        "--trap-dir",
        str(output_dir.resolve()),
        "--source-archive",
        str(source_archive_dir.resolve()),
        "--binexport",
        str(binexport_path.resolve()),
        "--comparison-key",
        comparison_key,
        "--role",
        role,
        "--ordinal",
        str(ordinal),
        "--signature-database",
        str(signature_database_root.resolve()),
    ]


def extract_trap_isolated(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
    signature_database_root: Path,
) -> Path:
    """Run one ida-domain database lifecycle in a dedicated Python process."""
    binary_path = binary_path.resolve()
    output_dir = output_dir.resolve()
    source_archive_dir = source_archive_dir.resolve()
    binexport_path = binexport_path.resolve()
    signature_database_root = signature_database_root.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    command = _worker_command(
        binary_path,
        output_dir,
        source_archive_dir,
        binexport_path,
        comparison_key,
        role,
        ordinal,
        signature_database_root,
    )
    result = subprocess.run(command, cwd=output_dir, text=True, check=False)
    if result.returncode != 0:
        msg = (
            f"ida-domain extraction worker failed for {binary_path} "
            f"with exit code {result.returncode}"
        )
        raise RuntimeError(
            msg,
        )
    return output_dir


def extract_trap(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
    signature_database_root: Path,
) -> Path:
    """Extract TRAP files from a binary using IDA and the extractor pipeline.

    Args:
        binary_path: Path to the input binary file.
        output_dir: Directory to write TRAP files to.
        source_archive_dir: Root directory of the source archive.
        binexport_path: Path for BinExport2 data generated in the same database session.

    Returns:
        Path to the directory containing generated TRAP files.

    Raises:
        RuntimeError: If TRAP extraction fails.

    """
    # Add /app to sys.path so `extractor` package is importable
    app_dir = str(Path(__file__).parent.parent)
    if app_dir not in sys.path:
        sys.path.insert(0, app_dir)

    from extractor.binary_extractor import BinaryExtractor

    output_dir.mkdir(parents=True, exist_ok=True)
    source_archive_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Extracting TRAP files: %s", binary_path)
    start_time = time.time()

    try:
        source_root = binary_path.parent.resolve()
        extractor = BinaryExtractor(
            str(binary_path),
            str(source_root),
            str(source_archive_dir),
            str(output_dir),
            str(binexport_path),
            comparison_key,
            role,
            ordinal,
            signature_database_root,
        )
        extractor.extract()
    except Exception as e:
        msg = f"TRAP extraction failed for {binary_path}: {e}"
        raise RuntimeError(msg) from e

    elapsed = time.time() - start_time
    logger.info("TRAP extraction took %.2fs for %s", elapsed, binary_path.name)

    return output_dir


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    parser = argparse.ArgumentParser(description="Extract one binary with ida-domain")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--trap-dir", type=Path, required=True)
    parser.add_argument("--source-archive", type=Path, required=True)
    parser.add_argument("--binexport", type=Path, required=True)
    parser.add_argument("--comparison-key", required=True)
    parser.add_argument("--role", choices=("before", "after"), required=True)
    parser.add_argument("--ordinal", type=int, required=True)
    parser.add_argument("--signature-database", type=Path, required=True)
    args = parser.parse_args()
    extract_trap(
        args.binary,
        args.trap_dir,
        args.source_archive,
        args.binexport,
        args.comparison_key,
        args.role,
        args.ordinal,
        args.signature_database,
    )


if __name__ == "__main__":
    main()
