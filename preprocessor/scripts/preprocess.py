#!/usr/bin/env python3
"""Main preprocessing entrypoint for the Docker container.

Runs the full binary preprocessing pipeline:
1. BinExport generation via idat64 subprocess (no idalib)
2. TRAP extraction via idalib/ida-domain (opens DB, extracts, closes)
3. BinDiff + CodeQL DB build in parallel (no IDA dependency)

IMPORTANT: idalib and idat64 subprocess cannot coexist. BinExport runs
as a subprocess FIRST, then TRAP extraction uses idalib separately.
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

from pipeline.binexport import generate_binexport
from pipeline.bindiff import run_bindiff
from pipeline.trap_extractor import extract_trap
from pipeline.codeql_builder import build_codeql_database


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

    # ── Step 1: BinExport via idat64 subprocess ──────────────────────────
    # Must run BEFORE idalib is initialized (they can't coexist).
    # idat64 does its own auto-analysis + BinExport plugin in one shot.
    logger.info("[Step 1/3] Generating BinExport files (idat64 subprocess)...")
    step1_start = time.time()

    vuln_export = output_dir / "vuln" / f"{vuln_binary.stem}.BinExport"
    patched_export = output_dir / "patched" / f"{patched_binary.stem}.BinExport"

    generate_binexport(vuln_binary, vuln_export)
    generate_binexport(patched_binary, patched_export)

    step1_elapsed = time.time() - step1_start
    logger.info(f"[Step 1/3] BinExport generation complete ({step1_elapsed:.2f}s)")

    # ── Step 2: TRAP extraction via idalib (main thread) ─────────────────
    # Uses ida-domain to open DB and run extractors. Sequential because
    # idalib is single-instance and requires main thread.
    logger.info("[Step 2/3] Extracting TRAP files (idalib, sequential)...")
    step2_start = time.time()

    vuln_trap_dir = output_dir / "vuln" / "trap"
    patched_trap_dir = output_dir / "patched" / "trap"
    vuln_archive = output_dir / "vuln" / "source-archive"
    patched_archive = output_dir / "patched" / "source-archive"

    extract_trap(vuln_binary, vuln_trap_dir, vuln_archive)
    extract_trap(patched_binary, patched_trap_dir, patched_archive)

    step2_elapsed = time.time() - step2_start
    logger.info(f"[Step 2/3] TRAP extraction complete ({step2_elapsed:.2f}s)")

    # ── Step 3: BinDiff + CodeQL DB build (parallel, no IDA) ─────────────
    logger.info("[Step 3/3] Running BinDiff + CodeQL DB build (parallel)...")
    step3_start = time.time()

    diff_path = output_dir / "diff.BinDiff"
    vuln_db = output_dir / "vuln" / "codeql-db"
    patched_db = output_dir / "patched" / "codeql-db"

    with ThreadPoolExecutor(max_workers=3) as executor:
        future_diff = executor.submit(run_bindiff, vuln_export, patched_export, diff_path)
        future_vuln_db = executor.submit(
            build_codeql_database, vuln_binary, vuln_db, vuln_trap_dir, vuln_archive
        )
        future_patched_db = executor.submit(
            build_codeql_database, patched_binary, patched_db, patched_trap_dir, patched_archive
        )
        done, _ = wait([future_diff, future_vuln_db, future_patched_db])

        for future in done:
            exc = future.exception()
            if exc:
                logger.error(f"Pipeline step failed: {exc}")
                raise exc

    step3_elapsed = time.time() - step3_start
    logger.info(f"[Step 3/3] BinDiff + CodeQL complete ({step3_elapsed:.2f}s)")

    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Preprocessing complete in {total_elapsed:.2f}s")
    logger.info(f"Output directory: {output_dir}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
