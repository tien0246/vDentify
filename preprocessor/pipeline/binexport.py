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
    """Generate a BinExport2 file by running idat with export script."""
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

    # Temporarily hide the idapro package from idat's Python to prevent
    # "Failed to initialize IDA as library" conflict.
    # idat and idalib cannot coexist - idat runs its own IDA instance,
    # but the idapro package tries to init idalib on import.
    import site
    sp = site.getsitepackages()[0] if site.getsitepackages() else None
    idapro_dir = Path(sp) / "idapro" if sp else None
    idapro_hidden = Path(sp) / "_idapro_hidden" if sp else None
    renamed = False
    if idapro_dir and idapro_dir.exists():
        try:
            idapro_dir.rename(idapro_hidden)
            renamed = True
            logger.debug("Temporarily hid idapro package for idat subprocess")
        except OSError:
            pass

    try:
        script_arg = f'{EXPORT_SCRIPT} {output_path}'
        idb_prefix = output_path.parent / binary_path.stem
        cmd = [
            idat, "-A", "-c",
            f"-o{idb_prefix}",
            f"-S{script_arg}",
            str(binary_path),
        ]

        logger.info(f"Running: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)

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
    finally:
        # Restore idapro package
        if renamed and idapro_hidden and idapro_hidden.exists():
            try:
                idapro_hidden.rename(idapro_dir)
                logger.debug("Restored idapro package")
            except OSError:
                pass
