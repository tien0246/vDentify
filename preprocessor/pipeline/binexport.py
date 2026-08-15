"""Generate BinExport2 through the native plugin in an active IDA session."""

import json
import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)

BINEXPORT_PLUGIN_PATH = Path("/opt/ida/plugins/binexport12_ida64.so")


def generate_binexport(
    output_path: Path,
    plugin_path: Path = BINEXPORT_PLUGIN_PATH,
) -> Path:
    """Run the BinExport plugin against the database opened by ida-domain."""
    if not plugin_path.is_file():
        msg = f"BinExport plugin does not exist: {plugin_path}"
        raise RuntimeError(msg)

    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.unlink(missing_ok=True)

    import ida_loader
    import idc

    plugin = ida_loader.load_plugin(str(plugin_path))
    if plugin is None:
        msg = f"IDA could not load the BinExport plugin: {plugin_path}"
        raise RuntimeError(msg)

    logger.info("Generating BinExport through the IDA plugin: %s", output_path)
    start_time = time.monotonic()
    result = idc.eval_idc(f"BinExportBinary({json.dumps(str(output_path))})")
    if result != 0:
        msg = f"BinExport plugin failed with IDC result {result}: {output_path}"
        raise RuntimeError(msg)
    if not output_path.is_file() or output_path.stat().st_size == 0:
        msg = f"BinExport plugin did not produce output: {output_path}"
        raise RuntimeError(msg)

    logger.info(
        "BinExport generation took %.2fs (%d bytes)",
        time.monotonic() - start_time,
        output_path.stat().st_size,
    )
    return output_path
