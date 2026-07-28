#!/usr/bin/env python3
"""Main preprocessing entrypoint for the Docker container.

Runs memory-intensive stages sequentially so a case has one dominant memory
consumer at a time:
1. Extract the before binary
2. Extract the after binary
3. Run BinDiff
4. Build one multi-binary CodeQL database
"""

import argparse
import hashlib
import logging
import os
import shutil
import sys
import time
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("preprocess")
SIGNATURE_DATABASE_ROOT = Path("/data/signatures")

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
        description="Binary preprocessing pipeline for vDentify",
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
    if not (SIGNATURE_DATABASE_ROOT / "catalog.json").is_file():
        logger.error(
            "Required signature database catalog not found: %s",
            SIGNATURE_DATABASE_ROOT / "catalog.json",
        )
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

    total_start = time.time()
    logger.info("=" * 60)
    logger.info("vDentify Preprocessing Pipeline")
    logger.info(f"  Before: {before_binary}")
    logger.info(f"  After:  {after_binary}")
    logger.info(f"  Output:     {output_dir}")
    logger.info("=" * 60)

    # Each binary still gets an isolated IDA database session. Running those
    # sessions sequentially avoids overlapping their decompiler heaps.
    logger.info("[Step 1/4] Extracting before binary through ida-domain...")
    before_start = time.time()

    before_dir = inputs_dir / "before"
    after_dir = inputs_dir / "after"

    before_export = before_dir / f"{before_binary.stem}.BinExport"
    after_export = after_dir / f"{after_binary.stem}.BinExport"
    before_trap_dir = work_dir / "trap" / "before"
    after_trap_dir = work_dir / "trap" / "after"
    before_archive = before_dir / "source-archive"
    after_archive = after_dir / "source-archive"
    comparison_key = _comparison_key(before_binary, after_binary)
    extract_trap_isolated(
        before_binary,
        before_trap_dir,
        before_archive,
        before_export,
        comparison_key,
        "before",
        0,
        SIGNATURE_DATABASE_ROOT,
    )
    logger.info(
        "[Step 1/4] Before extraction complete (%.2fs)",
        time.time() - before_start,
    )

    logger.info("[Step 2/4] Extracting after binary through ida-domain...")
    after_start = time.time()
    extract_trap_isolated(
        after_binary,
        after_trap_dir,
        after_archive,
        after_export,
        comparison_key,
        "after",
        1,
        SIGNATURE_DATABASE_ROOT,
    )
    logger.info(
        "[Step 2/4] After extraction complete (%.2fs)",
        time.time() - after_start,
    )

    logger.info("[Step 3/4] Running BinDiff...")
    bindiff_start = time.time()
    run_bindiff(before_export, after_export, diff_path)
    logger.info(
        "[Step 3/4] BinDiff complete (%.2fs)",
        time.time() - bindiff_start,
    )

    logger.info("[Step 4/4] Building shared CodeQL database...")
    codeql_start = time.time()
    codeql_inputs = (
        CodeQLInput("before", before_binary, before_trap_dir, before_archive),
        CodeQLInput("after", after_binary, after_trap_dir, after_archive),
    )

    build_codeql_database(codeql_inputs, codeql_db)

    shutil.rmtree(work_dir)

    logger.info(
        "[Step 4/4] CodeQL build complete (%.2fs)",
        time.time() - codeql_start,
    )

    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Preprocessing complete in {total_elapsed:.2f}s")
    logger.info(f"Output directory: {output_dir}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
