"""CodeQL database construction module.

Builds CodeQL databases from TRAP files using the CodeQL CLI.
"""

import logging
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

logger = logging.getLogger(__name__)

CODEQL_EXTRACTOR_DIR = Path(__file__).parent.parent / "extractor"


def build_codeql_database(
    binary_path: Path,
    output_db_path: Path,
    codeql_binary_path: str | None = None,
) -> Path:
    """Build a CodeQL database from a binary file.

    This function creates a CodeQL database by:
    1. Initializing a new CodeQL database
    2. Running the binary extractor to generate TRAP files
    3. Importing the TRAP dataset
    4. Finalizing the database

    Args:
        binary_path: Path to the input binary file.
        output_db_path: Path for the output CodeQL database directory.
        codeql_binary_path: Path to the CodeQL binary extractor directory.
            Defaults to CODEQL_BINARY_PATH environment variable.

    Returns:
        Path to the built CodeQL database.

    Raises:
        RuntimeError: If database construction fails.
    """
    if codeql_binary_path is None:
        codeql_binary_path = os.getenv("CODEQL_BINARY_PATH", str(CODEQL_EXTRACTOR_DIR))

    dbscheme_path = os.path.join(codeql_binary_path, "binary.dbscheme")
    if not os.path.exists(dbscheme_path):
        raise RuntimeError(f"binary.dbscheme not found at {dbscheme_path}")

    logger.info(f"Building CodeQL database: {binary_path} -> {output_db_path}")
    start_time = time.time()

    try:
        with tempfile.TemporaryDirectory() as source_root:
            shutil.copy2(str(binary_path), source_root)
            logger.info(f"Copied {binary_path.name} to temp source root: {source_root}")

            # Step 1: Initialize database
            logger.info("Initializing CodeQL database...")
            _run_codeql_cmd([
                "codeql", "database", "init", str(output_db_path),
                "--language=binary",
                f"--source-root={source_root}",
                f"--search-path={codeql_binary_path}",
                "--overwrite",
            ])

            # Step 2: Index files (runs the extractor)
            logger.info("Indexing files...")
            _run_codeql_cmd([
                "codeql", "database", "index-files",
                str(output_db_path),
                "--language=binary",
                "-v",
            ])

            # Step 3: Import dataset
            db_binary_path = os.path.join(str(output_db_path), "db-binary")
            trap_path = os.path.join(str(output_db_path), "trap", "binary")

            logger.info("Importing dataset...")
            _run_codeql_cmd([
                "codeql", "dataset", "import",
                f"--dbscheme={dbscheme_path}",
                db_binary_path,
                trap_path,
            ])

            # Step 4: Finalize database
            logger.info("Finalizing database...")
            _run_codeql_cmd([
                "codeql", "database", "finalize", str(output_db_path),
            ])

    except subprocess.CalledProcessError as e:
        raise RuntimeError(
            f"CodeQL database build failed: cmd={e.cmd}, "
            f"stdout={e.stdout}, stderr={e.stderr}"
        ) from e
    except Exception as e:
        raise RuntimeError(f"CodeQL database build failed for {binary_path}: {e}") from e

    elapsed = time.time() - start_time
    logger.info(f"CodeQL database build took {elapsed:.2f}s for {binary_path.name}")

    return output_db_path


def _run_codeql_cmd(cmd: list[str]) -> subprocess.CompletedProcess:
    """Run a CodeQL CLI command with error handling."""
    logger.debug(f"Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    if result.stdout:
        logger.debug(f"stdout: {result.stdout}")
    return result
