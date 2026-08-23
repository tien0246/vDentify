"""Hash-based caching for binary preprocessing artifacts."""

import hashlib
import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path

PREPROCESSING_CONTRACT_ASSETS = (
    "preprocessor/Dockerfile",
    "preprocessor/requirements.txt",
    "preprocessor/plugins",
    "preprocessor/codeql-pack",
    "preprocessor/extractor",
    "preprocessor/pipeline",
    "preprocessor/scripts",
    # Copied into the image and used during extraction, so a change to signature
    # application changes the artifacts. It was absent, which meant edits there
    # were served from cache against artifacts produced by the previous version.
    "preprocessor/symbols",
    "schemas",
    "ql",
)

#: Directory and file names that carry no contract. They are build residue that
#: differs between machines and between runs on one machine, so including them
#: made the fingerprint report a changed contract when nothing had changed —
#: every such report costs a full re-extraction.
_CONTRACT_NOISE_DIRECTORIES = frozenset({"__pycache__", ".pytest_cache", ".ruff_cache"})
_CONTRACT_NOISE_SUFFIXES = frozenset({".pyc", ".pyo"})
_CONTRACT_NOISE_NAMES = frozenset({".DS_Store"})


def _is_contract_noise(relative_path: Path) -> bool:
    if _CONTRACT_NOISE_DIRECTORIES.intersection(relative_path.parts):
        return True
    if relative_path.suffix in _CONTRACT_NOISE_SUFFIXES:
        return True
    return relative_path.name in _CONTRACT_NOISE_NAMES


def compute_binary_hash(path: Path) -> str:
    """SHA-256 of a binary file.

    Args:
        path: Path to the binary file.

    Returns:
        Hash string prefixed with ``sha256:``.

    """
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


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
            msg = f"Contract asset must be relative to the project root: {asset_path}"
            raise ValueError(msg)

        candidate = root / relative
        if candidate.is_file():
            files[relative.as_posix()] = candidate
        elif candidate.is_dir():
            for file_path in candidate.rglob("*"):
                if not file_path.is_file():
                    continue
                relative_file = file_path.relative_to(root)
                if _is_contract_noise(relative_file):
                    continue
                files[relative_file.as_posix()] = file_path
        else:
            msg = f"Contract asset does not exist: {relative.as_posix()}"
            raise FileNotFoundError(msg)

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
            ),
        )
    except (json.JSONDecodeError, OSError, KeyError, ValueError):
        return False


def manifest_matches_binaries(
    output_dir: Path,
    before_path: Path,
    after_path: Path,
) -> bool:
    """Report whether the manifest in ``output_dir`` describes these binaries.

    :func:`is_cached` also compares the preprocessing contract fingerprint, which
    needs the tool versions and config that only the preprocessing layer knows. A
    caller that merely has to decide whether existing artifacts still describe a
    given pair of binaries can answer from the recorded hashes alone.

    A missing or unreadable manifest reports ``False``: without one there is no
    evidence the artifacts belong to these binaries, and treating that as a match
    is what silently reuses another build's output.
    """
    manifest = _manifest_path(output_dir)
    if not manifest.exists():
        return False
    try:
        data = json.loads(manifest.read_text())
        return bool(
            data.get("before_hash") == compute_binary_hash(before_path)
            and data.get("after_hash") == compute_binary_hash(after_path),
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
        "created_at": datetime.now(UTC).isoformat(),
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
