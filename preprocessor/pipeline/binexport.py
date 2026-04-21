"""BinExport generation module.

Generates BinExport2 protobuf files by running IDA (idat) with a custom
Python script that populates the protobuf using IDA's Python API.

This does NOT require the BinExport IDA plugin (which is incompatible
with IDA 9.x). Instead, it uses a custom IDA Python script that builds
the BinExport2 protobuf directly from IDA's database.

Must run OUTSIDE of any idalib session (idalib and idat subprocess
cannot coexist in the same process).
"""

import logging
import os
import subprocess
import time
from pathlib import Path

logger = logging.getLogger(__name__)

EXPORT_SCRIPT = Path(__file__).parent.parent / "scripts" / "export_binexport.py"


def generate_binexport(binary_path: Path, output_path: Path) -> Path:
    """Generate a BinExport2 file by running idat with export script.

    Args:
        binary_path: Path to the input binary file.
        output_path: Path for the output .BinExport file.

    Returns:
        Path to the generated BinExport file.

    Raises:
        RuntimeError: If BinExport generation fails.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)

    logger.info(f"Generating BinExport: {binary_path} -> {output_path}")
    start_time = time.time()

    try:
        _run_ida_export(binary_path, output_path)
    except Exception as e:
        raise RuntimeError(f"BinExport generation failed for {binary_path}: {e}") from e

    if not output_path.exists():
        raise RuntimeError(
            f"BinExport generation failed: output not created at {output_path}"
        )

    size = output_path.stat().st_size
    elapsed = time.time() - start_time
    logger.info(f"BinExport generation took {elapsed:.2f}s for {binary_path.name} ({size} bytes)")

    return output_path


def _run_ida_export(binary_path: Path, output_path: Path) -> None:
    """Run idat subprocess with BinExport export script."""
    ida_dir = os.environ.get("IDADIR", "/opt/ida")
    idat = None
    for name in ("idat64", "idat"):
        candidate = Path(ida_dir) / name
        if candidate.exists():
            idat = str(candidate)
            break

    if not idat:
        raise RuntimeError(f"Cannot find idat64/idat in {ida_dir}")

    if not EXPORT_SCRIPT.exists():
        raise RuntimeError(f"Export script not found: {EXPORT_SCRIPT}")

    env = os.environ.copy()
    env["TVHEADLESS"] = "1"
    env["TERM"] = "xterm"

    # Use -S to run script, -A for autonomous mode, -c for new database
    script_arg = f'{EXPORT_SCRIPT} {output_path}'
    cmd = [
        idat, "-A", "-c",
        f"-S{script_arg}",
        str(binary_path),
    ]

    logger.info(f"Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)

    # Log any output from the script
    if result.stdout:
        for line in result.stdout.strip().split("\n"):
            if line.strip():
                logger.info(f"IDA: {line.strip()}")

    if result.returncode != 0:
        raise RuntimeError(
            f"idat exited with code {result.returncode}. "
            f"stdout: {result.stdout[-500:] if result.stdout else '(empty)'}, "
            f"stderr: {result.stderr[-500:] if result.stderr else '(empty)'}"
        )
