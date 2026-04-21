#!/usr/bin/env python3
"""Main preprocessing entrypoint for the Docker container.

Runs the full binary preprocessing pipeline:
1. IDA headless analysis on both binaries (sequential)
2. Two parallel branches:
   - Branch A: BinExport generation → BinDiff execution
   - Branch B: TRAP extraction → CodeQL database construction
"""

import argparse
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("preprocess")

# Add pipeline module to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from pipeline.ida_analysis import run_ida_headless
from pipeline.binexport import generate_binexport
from pipeline.bindiff import run_bindiff
from pipeline.trap_extractor import extract_trap
from pipeline.codeql_builder import build_codeql_database


def diffing_branch(
    vuln_binary: Path,
    patched_binary: Path,
    output_dir: Path,
) -> Path:
    """Branch A: BinExport generation → BinDiff execution.

    Args:
        vuln_binary: Path to the vulnerable binary.
        patched_binary: Path to the patched binary.
        output_dir: Base output directory.

    Returns:
        Path to the BinDiff result file.
    """
    logger.info("=== Branch A: Starting diffing pipeline ===")
    branch_start = time.time()

    vuln_export = output_dir / "vuln" / f"{vuln_binary.stem}.BinExport"
    patched_export = output_dir / "patched" / f"{patched_binary.stem}.BinExport"

    generate_binexport(vuln_binary, vuln_export)
    generate_binexport(patched_binary, patched_export)

    diff_path = output_dir / "diff.BinDiff"
    run_bindiff(vuln_export, patched_export, diff_path)

    elapsed = time.time() - branch_start
    logger.info(f"=== Branch A: Diffing pipeline complete ({elapsed:.2f}s) ===")

    return diff_path


def codeql_branch(
    vuln_binary: Path,
    patched_binary: Path,
    output_dir: Path,
) -> tuple[Path, Path]:
    """Branch B: TRAP extraction → CodeQL database construction.

    Args:
        vuln_binary: Path to the vulnerable binary.
        patched_binary: Path to the patched binary.
        output_dir: Base output directory.

    Returns:
        Tuple of (vuln_db_path, patched_db_path).
    """
    logger.info("=== Branch B: Starting CodeQL pipeline ===")
    branch_start = time.time()

    vuln_trap_dir = output_dir / "vuln" / "trap"
    patched_trap_dir = output_dir / "patched" / "trap"
    vuln_archive = output_dir / "vuln" / "source-archive"
    patched_archive = output_dir / "patched" / "source-archive"

    extract_trap(vuln_binary, vuln_trap_dir, vuln_archive)
    extract_trap(patched_binary, patched_trap_dir, patched_archive)

    vuln_db = output_dir / "vuln" / "codeql-db"
    patched_db = output_dir / "patched" / "codeql-db"

    build_codeql_database(vuln_binary, vuln_db)
    build_codeql_database(patched_binary, patched_db)

    elapsed = time.time() - branch_start
    logger.info(f"=== Branch B: CodeQL pipeline complete ({elapsed:.2f}s) ===")

    return vuln_db, patched_db


def main():
    parser = argparse.ArgumentParser(
        description="Binary preprocessing pipeline for PatchPOC",
    )
    parser.add_argument(
        "--vuln",
        type=Path,
        required=True,
        help="Path to the vulnerable binary",
    )
    parser.add_argument(
        "--patched",
        type=Path,
        required=True,
        help="Path to the patched binary",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("/data/output"),
        help="Output directory (default: /data/output)",
    )
    args = parser.parse_args()

    vuln_binary = Path(args.vuln)
    patched_binary = Path(args.patched)
    output_dir = Path(args.output)

    if not vuln_binary.exists():
        logger.error(f"Vulnerable binary not found: {vuln_binary}")
        sys.exit(1)
    if not patched_binary.exists():
        logger.error(f"Patched binary not found: {patched_binary}")
        sys.exit(1)

    output_dir.mkdir(parents=True, exist_ok=True)

    total_start = time.time()
    logger.info("=" * 60)
    logger.info("PatchPOC Preprocessing Pipeline")
    logger.info(f"  Vulnerable: {vuln_binary}")
    logger.info(f"  Patched:    {patched_binary}")
    logger.info(f"  Output:     {output_dir}")
    logger.info("=" * 60)

    # Step 1: Sequential IDA headless analysis on both binaries
    logger.info("[Step 1/2] Running IDA headless analysis...")
    step1_start = time.time()
    run_ida_headless(vuln_binary, output_dir / "vuln")
    run_ida_headless(patched_binary, output_dir / "patched")
    step1_elapsed = time.time() - step1_start
    logger.info(f"[Step 1/2] IDA analysis complete ({step1_elapsed:.2f}s)")

    # Step 2: Parallel branches
    logger.info("[Step 2/2] Running parallel pipelines...")
    step2_start = time.time()

    with ThreadPoolExecutor(max_workers=2) as executor:
        future_a = executor.submit(
            diffing_branch, vuln_binary, patched_binary, output_dir
        )
        future_b = executor.submit(
            codeql_branch, vuln_binary, patched_binary, output_dir
        )
        done, _ = wait([future_a, future_b])

        # Check for exceptions
        for future in done:
            exc = future.exception()
            if exc:
                logger.error(f"Pipeline branch failed: {exc}")
                raise exc

    step2_elapsed = time.time() - step2_start
    logger.info(f"[Step 2/2] Parallel pipelines complete ({step2_elapsed:.2f}s)")

    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Preprocessing complete in {total_elapsed:.2f}s")
    logger.info(f"Output directory: {output_dir}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
