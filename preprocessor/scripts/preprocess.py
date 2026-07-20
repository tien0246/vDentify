#!/usr/bin/env python3
"""Main preprocessing entrypoint for the Docker container.

Runs the full binary preprocessing pipeline:
1. Analyze each binary once through ida-domain and extract BinExport + TRAP data
2. Run BinDiff and build one multi-binary CodeQL database in parallel
"""

import argparse
import hashlib
import logging
import os
import shutil
import sys
import tempfile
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
FLIRT_SIGNATURE_ROOT = Path("/data/flirt-signatures")

# Add pipeline module to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from pipeline.bindiff import run_bindiff  # noqa: E402
from pipeline.trap_extractor import extract_trap_isolated  # noqa: E402
from pipeline.codeql_builder import CodeQLInput, build_codeql_database  # noqa: E402


def _comparison_key(before_binary: Path, after_binary: Path) -> str:
    digest = hashlib.sha256()
    for role, path in (("before", before_binary), ("after", after_binary)):
        digest.update(role.encode())
        with path.open("rb") as binary_file:
            for chunk in iter(lambda: binary_file.read(1024 * 1024), b""):
                digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def main():
    parser = argparse.ArgumentParser(
        description="Binary preprocessing pipeline for PatchPOC",
    )
    parser.add_argument(
        "--before",
        "--vuln",
        dest="before",
        type=Path,
        required=True,
        help="Path to the binary before the change",
    )
    parser.add_argument(
        "--after",
        "--patched",
        dest="after",
        type=Path,
        required=True,
        help="Path to the binary after the change",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("/data/output"),
        help="Output directory (default: /data/output)",
    )
    args = parser.parse_args()

    before_binary = Path(args.before)
    after_binary = Path(args.after)
    output_dir = Path(args.output)

    if not before_binary.exists():
        logger.error(f"Before binary not found: {before_binary}")
        sys.exit(1)
    if not after_binary.exists():
        logger.error(f"After binary not found: {after_binary}")
        sys.exit(1)
    if not FLIRT_SIGNATURE_ROOT.is_dir():
        logger.error(f"Required FLIRT signature catalog not found: {FLIRT_SIGNATURE_ROOT}")
        sys.exit(1)

    output_dir.mkdir(parents=True, exist_ok=True)
    inputs_dir = output_dir / "inputs"
    work_dir = output_dir / ".work"
    codeql_db = output_dir / "codeql-db"
    diff_path = output_dir / "diff.BinDiff"
    for owned_directory in (inputs_dir, work_dir, codeql_db):
        shutil.rmtree(owned_directory, ignore_errors=True)
    diff_path.unlink(missing_ok=True)

    temporary_root = (work_dir / "tmp").resolve()
    temporary_root.mkdir(parents=True)
    os.environ["TMPDIR"] = str(temporary_root)
    tempfile.tempdir = str(temporary_root)

    total_start = time.time()
    logger.info("=" * 60)
    logger.info("PatchPOC Preprocessing Pipeline")
    logger.info(f"  Before: {before_binary}")
    logger.info(f"  After:  {after_binary}")
    logger.info(f"  Output:     {output_dir}")
    logger.info("=" * 60)

    # Analyze each binary once and derive both artifacts from the same database.
    logger.info("[Step 1/2] Extracting BinExport and TRAP data through ida-domain...")
    step1_start = time.time()

    before_dir = inputs_dir / "before"
    after_dir = inputs_dir / "after"

    before_export = before_dir / f"{before_binary.stem}.BinExport"
    after_export = after_dir / f"{after_binary.stem}.BinExport"
    before_trap_dir = work_dir / "trap" / "before"
    after_trap_dir = work_dir / "trap" / "after"
    before_archive = before_dir / "source-archive"
    after_archive = after_dir / "source-archive"
    comparison_key = _comparison_key(before_binary, after_binary)

    with ThreadPoolExecutor(max_workers=2) as executor:
        extraction_futures = (
            executor.submit(
                extract_trap_isolated,
                before_binary,
                before_trap_dir,
                before_archive,
                before_export,
                comparison_key,
                "before",
                0,
                FLIRT_SIGNATURE_ROOT,
            ),
            executor.submit(
                extract_trap_isolated,
                after_binary,
                after_trap_dir,
                after_archive,
                after_export,
                comparison_key,
                "after",
                1,
                FLIRT_SIGNATURE_ROOT,
            ),
        )
        done, _ = wait(extraction_futures)
        for future in done:
            if exception := future.exception():
                raise exception

    step1_elapsed = time.time() - step1_start
    logger.info(f"[Step 1/2] IDA extraction complete ({step1_elapsed:.2f}s)")

    logger.info("[Step 2/2] Running BinDiff + CodeQL DB build (parallel)...")
    step2_start = time.time()

    codeql_inputs = (
        CodeQLInput("before", before_binary, before_trap_dir, before_archive),
        CodeQLInput("after", after_binary, after_trap_dir, after_archive),
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        future_diff = executor.submit(run_bindiff, before_export, after_export, diff_path)
        future_database = executor.submit(build_codeql_database, codeql_inputs, codeql_db)
        done, _ = wait([future_diff, future_database])

        for future in done:
            exc = future.exception()
            if exc:
                logger.error(f"Pipeline step failed: {exc}")
                raise exc

    shutil.rmtree(work_dir)

    step2_elapsed = time.time() - step2_start
    logger.info(f"[Step 2/2] BinDiff + CodeQL complete ({step2_elapsed:.2f}s)")

    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Preprocessing complete in {total_elapsed:.2f}s")
    logger.info(f"Output directory: {output_dir}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
