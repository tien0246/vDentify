#!/usr/bin/env python3
"""Main preprocessing entrypoint for the Docker container.

Runs the full binary preprocessing pipeline:
1. Start one full ida-domain extraction worker per binary
2. Run BinDiff as soon as both workers publish BinExport
3. Build one multi-binary CodeQL database after extraction completes
"""

import argparse
import hashlib
import logging
import os
import shutil
import sys
import tempfile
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
from pipeline.trap_extractor import start_trap_extraction  # noqa: E402
from pipeline.codeql_builder import CodeQLInput, build_codeql_database  # noqa: E402


def _comparison_key(before_binary: Path, after_binary: Path) -> str:
    digest = hashlib.sha256()
    for role, path in (("before", before_binary), ("after", after_binary)):
        digest.update(role.encode())
        with path.open("rb") as binary_file:
            for chunk in iter(lambda: binary_file.read(1024 * 1024), b""):
                digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _wait_for_binexports(workers) -> None:
    """Wait until both live workers atomically publish their ready markers."""
    while True:
        for role, process, marker in workers:
            return_code = process.poll()
            if return_code is not None:
                raise RuntimeError(
                    f"ida-domain extraction worker for {role} exited before BinExport "
                    f"readiness with code {return_code}"
                )
        if all(marker.is_file() for _, _, marker in workers):
            return
        time.sleep(0.1)


def _wait_for_workers(workers) -> None:
    pending = {role for role, _, _ in workers}
    while pending:
        for role, process, _ in workers:
            if role not in pending:
                continue
            return_code = process.poll()
            if return_code is None:
                continue
            if return_code != 0:
                raise RuntimeError(
                    f"ida-domain extraction worker for {role} failed with code {return_code}"
                )
            pending.remove(role)
        if pending:
            time.sleep(0.1)


def _terminate_workers(workers) -> None:
    for _, process, _ in workers:
        if process.poll() is None:
            process.terminate()
    for _, process, _ in workers:
        if process.poll() is None:
            process.wait()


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
    tempfile.tempdir = str(temporary_root)

    total_start = time.time()
    logger.info("=" * 60)
    logger.info("PatchPOC Preprocessing Pipeline")
    logger.info(f"  Before: {before_binary}")
    logger.info(f"  After:  {after_binary}")
    logger.info(f"  Output:     {output_dir}")
    logger.info("=" * 60)

    # Each worker extracts one complete binary in its own IDA database session.
    logger.info("[Step 1/3] Starting parallel ida-domain extraction workers...")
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
    signal_dir = work_dir / "signals"
    before_marker = signal_dir / "before.ready"
    after_marker = signal_dir / "after.ready"
    workers = (
        (
            "before",
            start_trap_extraction(
                before_binary,
                before_trap_dir,
                before_archive,
                before_export,
                comparison_key,
                "before",
                0,
                SIGNATURE_DATABASE_ROOT,
                before_marker,
            ),
            before_marker,
        ),
        (
            "after",
            start_trap_extraction(
                after_binary,
                after_trap_dir,
                after_archive,
                after_export,
                comparison_key,
                "after",
                1,
                SIGNATURE_DATABASE_ROOT,
                after_marker,
            ),
            after_marker,
        ),
    )

    try:
        _wait_for_binexports(workers)
        logger.info("[Step 1/3] Both BinExport artifacts are ready")

        logger.info("[Step 2/3] Running BinDiff while full extraction continues...")
        run_bindiff(before_export, after_export, diff_path)
        _wait_for_workers(workers)
    except Exception:
        _terminate_workers(workers)
        raise

    step1_elapsed = time.time() - step1_start
    logger.info(f"[Step 1/3] IDA extraction complete ({step1_elapsed:.2f}s)")

    logger.info("[Step 3/3] Building shared CodeQL database...")
    step2_start = time.time()

    codeql_inputs = (
        CodeQLInput("before", before_binary, before_trap_dir, before_archive),
        CodeQLInput("after", after_binary, after_trap_dir, after_archive),
    )

    build_codeql_database(codeql_inputs, codeql_db)

    shutil.rmtree(work_dir)

    step2_elapsed = time.time() - step2_start
    logger.info(f"[Step 3/3] CodeQL build complete ({step2_elapsed:.2f}s)")

    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Preprocessing complete in {total_elapsed:.2f}s")
    logger.info(f"Output directory: {output_dir}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
