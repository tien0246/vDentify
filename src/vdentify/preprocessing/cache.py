"""Hash-based caching for binary preprocessing artifacts."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping


PREPROCESSING_CONTRACT_ASSETS = (
    "preprocessor/Dockerfile",
    "preprocessor/requirements.txt",
    "preprocessor/plugins",
    "preprocessor/codeql-pack",
    "preprocessor/extractor",
    "preprocessor/pipeline",
    "preprocessor/scripts",
    "schemas",
    "ql",
)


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


def get_cache_key(before_path: Path, after_path: Path) -> str:
    """Combined hash key for the binary pair.

    Args:
        before_path: Path to the binary before the change.
        after_path: Path to the binary after the change.

    Returns:
        Combined key in the form ``before_hash+after_hash``.
    """
    return f"{compute_binary_hash(before_path)}+{compute_binary_hash(after_path)}"


def compute_contract_fingerprint(
    project_root: Path,
    asset_paths: Iterable[str | Path],
    contract_data: Mapping[str, Mapping[str, str]] | None = None,
) -> str:
    """Hash repository assets and explicit contract data without machine-specific paths."""
    root = project_root.resolve()
    files: dict[str, Path] = {}

    for asset_path in asset_paths:
        relative = Path(asset_path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Contract asset must be relative to the project root: {asset_path}")

        candidate = root / relative
        if candidate.is_file():
            files[relative.as_posix()] = candidate
        elif candidate.is_dir():
            for file_path in candidate.rglob("*"):
                if file_path.is_file():
                    files[file_path.relative_to(root).as_posix()] = file_path
        else:
            raise FileNotFoundError(f"Contract asset does not exist: {relative.as_posix()}")

    assets = [
        {
            "path": relative_path,
            "sha256": compute_binary_hash(file_path),
        }
        for relative_path, file_path in sorted(files.items())
    ]
    payload = {
        "format": 1,
        "assets": assets,
        "contract_data": {
            section: dict(sorted(values.items()))
            for section, values in sorted((contract_data or {}).items())
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def preprocessing_contract_fingerprint(
    tool_versions: Mapping[str, str] | None = None,
    config: Mapping[str, str] | None = None,
    *,
    project_root: Path | None = None,
    asset_paths: Iterable[str | Path] = PREPROCESSING_CONTRACT_ASSETS,
) -> str:
    """Fingerprint the complete preprocessing producer and consumer contract."""
    root = project_root or Path(__file__).resolve().parents[3]
    return compute_contract_fingerprint(
        root,
        asset_paths,
        {
            "tool_versions": dict(tool_versions or {}),
            "config": dict(config or {}),
        },
    )


_MANIFEST_NAME = ".cache_manifest.json"


def _manifest_path(output_dir: Path) -> Path:
    return output_dir / _MANIFEST_NAME


def is_cached(
    output_dir: Path,
    before_path: Path,
    after_path: Path,
    tool_versions: Mapping[str, str] | None = None,
    config: Mapping[str, str] | None = None,
    *,
    project_root: Path | None = None,
    asset_paths: Iterable[str | Path] = PREPROCESSING_CONTRACT_ASSETS,
) -> bool:
    """Check if preprocessing output exists and matches the input binaries.

    Args:
        output_dir: Directory containing preprocessing outputs.
        before_path: Path to the binary before the change.
        after_path: Path to the binary after the change.

    Returns:
        True if a valid cache manifest matches the inputs and preprocessing contract.
    """
    manifest = _manifest_path(output_dir)
    if not manifest.exists():
        return False
    try:
        data = json.loads(manifest.read_text())
        return bool(
            data.get("before_hash") == compute_binary_hash(before_path)
            and data.get("after_hash") == compute_binary_hash(after_path)
            and data.get("contract_fingerprint")
            == preprocessing_contract_fingerprint(
                tool_versions,
                config,
                project_root=project_root,
                asset_paths=asset_paths,
            )
        )
    except (json.JSONDecodeError, OSError, KeyError, ValueError):
        return False


def write_cache_manifest(
    output_dir: Path,
    before_path: Path,
    after_path: Path,
    tool_versions: Mapping[str, str] | None = None,
    config: Mapping[str, str] | None = None,
    *,
    project_root: Path | None = None,
    asset_paths: Iterable[str | Path] = PREPROCESSING_CONTRACT_ASSETS,
) -> None:
    """Write a manifest file recording the input binary hashes.

    Args:
        output_dir: Directory to write the manifest into.
        before_path: Path to the binary before the change.
        after_path: Path to the binary after the change.
        tool_versions: Optional mapping of tool names to version strings.
        config: Optional preprocessing configuration that affects produced artifacts.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "before_hash": compute_binary_hash(before_path),
        "after_hash": compute_binary_hash(after_path),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_versions": dict(tool_versions or {}),
        "config": dict(config or {}),
        "contract_fingerprint": preprocessing_contract_fingerprint(
            tool_versions,
            config,
            project_root=project_root,
            asset_paths=asset_paths,
        ),
    }
    _manifest_path(output_dir).write_text(json.dumps(data, indent=2))
