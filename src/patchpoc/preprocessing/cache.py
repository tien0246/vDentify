"""Hash-based caching for binary preprocessing artifacts."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def compute_binary_hash(path: Path) -> str:
    """SHA-256 of a binary file.

    Args:
        path: Path to the binary file.

    Returns:
        Hash string prefixed with ``sha256:``.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def get_cache_key(vuln_path: Path, patched_path: Path) -> str:
    """Combined hash key for the binary pair.

    Args:
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.

    Returns:
        Combined key in the form ``vuln_hash+patched_hash``.
    """
    return f"{compute_binary_hash(vuln_path)}+{compute_binary_hash(patched_path)}"


_MANIFEST_NAME = ".cache_manifest.json"


def _manifest_path(output_dir: Path) -> Path:
    return output_dir / _MANIFEST_NAME


def is_cached(output_dir: Path, vuln_path: Path, patched_path: Path) -> bool:
    """Check if preprocessing output exists and matches the input binaries.

    Args:
        output_dir: Directory containing preprocessing outputs.
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.

    Returns:
        True if a valid cache manifest exists whose hashes match the inputs.
    """
    manifest = _manifest_path(output_dir)
    if not manifest.exists():
        return False
    try:
        data = json.loads(manifest.read_text())
        return (
            data.get("vuln_hash") == compute_binary_hash(vuln_path)
            and data.get("patched_hash") == compute_binary_hash(patched_path)
        )
    except (json.JSONDecodeError, OSError, KeyError):
        return False


def write_cache_manifest(
    output_dir: Path,
    vuln_path: Path,
    patched_path: Path,
    tool_versions: dict[str, str] | None = None,
) -> None:
    """Write a manifest file recording the input binary hashes.

    Args:
        output_dir: Directory to write the manifest into.
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.
        tool_versions: Optional mapping of tool names to version strings.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "vuln_hash": compute_binary_hash(vuln_path),
        "patched_hash": compute_binary_hash(patched_path),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_versions": tool_versions or {},
    }
    _manifest_path(output_dir).write_text(json.dumps(data, indent=2))
