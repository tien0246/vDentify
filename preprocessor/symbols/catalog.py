"""Validated loader for the repository-owned FLIRT signature catalog."""

import hashlib
import json
import re
from pathlib import Path, PurePosixPath

from .models import SignatureCandidate, SignatureLibrary, SignatureSource, SignatureTarget

CATALOG_FILE = "catalog.json"
CATALOG_SCHEMA_VERSION = 1
SUPPORTED_ARCHITECTURES = frozenset({"arm", "x86"})
SIGNATURE_TARGET_SCOPES = {
    "portable": frozenset(
        {
            ("linux", "arm", 64, "elf", "sysv"),
            ("linux", "x86", 64, "elf", "sysv"),
            ("windows", "arm", 64, "pe", "msvc"),
            ("windows", "x86", 64, "pe", "msvc"),
        },
    ),
    "linux": frozenset(
        {
            ("linux", "arm", 64, "elf", "sysv"),
            ("linux", "x86", 64, "elf", "sysv"),
        },
    ),
    "windows": frozenset(
        {
            ("windows", "arm", 64, "pe", "msvc"),
            ("windows", "x86", 64, "pe", "msvc"),
        },
    ),
}
SUPPORTED_SIGNATURE_TARGETS = frozenset(
    target
    for scoped_targets in SIGNATURE_TARGET_SCOPES.values()
    for target in scoped_targets
)
ARCHITECTURE_DIRECTORIES = {
    "arm": "arm64",
    "x86": "x86_64",
}


def normalize_evidence(value: str) -> str:
    """Normalize evidence to exact lowercase tokens without fuzzy matching."""
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as signature_file:
        for chunk in iter(lambda: signature_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _strings(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(type(item) is str for item in value):
        msg = f"Catalog field {field} must be a non-empty string array"
        raise ValueError(msg)
    normalized = tuple(dict.fromkeys(item.strip() for item in value))
    if any(not item for item in normalized):
        msg = f"Catalog field {field} contains an empty value"
        raise ValueError(msg)
    return normalized


def _optional_strings(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(type(item) is str for item in value):
        msg = f"Catalog field {field} must be a string array"
        raise ValueError(msg)
    return tuple(dict.fromkeys(item.strip() for item in value if item.strip()))


def _bitnesses(value: object) -> tuple[int, ...]:
    if not isinstance(value, list) or not value or not all(type(item) is int for item in value):
        msg = "Catalog field target.bitnesses must be a non-empty integer array"
        raise ValueError(msg)
    bitnesses = tuple(dict.fromkeys(value))
    if any(item not in {16, 32, 64} for item in bitnesses):
        msg = "Catalog target bitness must be 16, 32, or 64"
        raise ValueError(msg)
    return bitnesses


def _mapping(value: object, field: str) -> dict[str, object]:
    if type(value) is not dict:
        msg = f"Catalog field {field} must be an object"
        raise ValueError(msg)
    return value


def _text(value: object, field: str) -> str:
    if type(value) is not str or not value.strip():
        msg = f"Catalog field {field} must be a non-empty string"
        raise ValueError(msg)
    return value.strip()


def _relative_signature_path(value: object) -> PurePosixPath:
    text = _text(value, "entries[].path")
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts or path.suffix.casefold() != ".sig":
        msg = f"Unsafe signature path in catalog: {text}"
        raise ValueError(msg)
    return path


def _candidate(root: Path, value: object) -> SignatureCandidate:
    entry = _mapping(value, "entries[]")
    relative_path = _relative_signature_path(entry.get("path"))
    path = root.joinpath(*relative_path.parts).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        msg = f"Signature escapes catalog root: {relative_path}"
        raise ValueError(msg) from error
    if not path.is_file():
        msg = f"Catalog signature does not exist: {path}"
        raise FileNotFoundError(msg)

    expected_digest = _text(entry.get("sha256"), "entries[].sha256").casefold()
    actual_digest = file_sha256(path)
    if expected_digest != actual_digest:
        msg = (
            f"Signature checksum mismatch for {relative_path}: "
            f"expected {expected_digest}, got {actual_digest}"
        )
        raise ValueError(
            msg,
        )

    target = _mapping(entry.get("target"), "entries[].target")
    library = _mapping(entry.get("library"), "entries[].library")
    source = _mapping(entry.get("source"), "entries[].source")
    architectures = _strings(target.get("architectures"), "target.architectures")
    unsupported_architectures = set(architectures) - SUPPORTED_ARCHITECTURES
    if unsupported_architectures:
        msg = (
            "Catalog contains unsupported target architectures: "
            f"{sorted(unsupported_architectures)}"
        )
        raise ValueError(
            msg,
        )

    candidate = SignatureCandidate(
        identifier=_text(entry.get("id"), "entries[].id"),
        path=path,
        relative_path=relative_path.as_posix(),
        sha256=actual_digest,
        target=SignatureTarget(
            platforms=_strings(target.get("platforms"), "target.platforms"),
            architectures=architectures,
            bitnesses=_bitnesses(target.get("bitnesses")),
            file_formats=_strings(target.get("file_formats"), "target.file_formats"),
            abis=_strings(target.get("abis"), "target.abis"),
        ),
        library=SignatureLibrary(
            family=_text(library.get("family"), "library.family"),
            artifact=_text(library.get("artifact"), "library.artifact"),
            version=_text(library.get("version"), "library.version"),
            target_scope=_text(
                library.get("target_scope", "portable"),
                "library.target_scope",
            ),
            symbol_markers=_optional_strings(
                library.get("symbol_markers", []), "library.symbol_markers",
            ),
            string_markers=_optional_strings(
                library.get("string_markers", []), "library.string_markers",
            ),
        ),
        source=SignatureSource(
            name=_text(source.get("name"), "source.name"),
            url=_text(source.get("url"), "source.url"),
            revision=_text(source.get("revision"), "source.revision"),
            license=_text(source.get("license"), "source.license"),
            build=_text(source.get("build"), "source.build"),
        ),
    )
    _validate_candidate_path(candidate)
    return candidate


def _single(values: tuple[object, ...], field: str) -> object:
    if len(values) != 1:
        msg = f"Catalog field {field} must contain exactly one value"
        raise ValueError(msg)
    return values[0]


def _validate_candidate_path(candidate: SignatureCandidate) -> None:
    platform = _single(candidate.target.platforms, "target.platforms")
    architecture = _single(candidate.target.architectures, "target.architectures")
    bitness = _single(candidate.target.bitnesses, "target.bitnesses")
    file_format = _single(candidate.target.file_formats, "target.file_formats")
    abi = _single(candidate.target.abis, "target.abis")
    target = (platform, architecture, bitness, file_format, abi)
    if target not in SUPPORTED_SIGNATURE_TARGETS:
        msg = f"Catalog contains unsupported signature target: {target}"
        raise ValueError(msg)
    if candidate.library.target_scope not in SIGNATURE_TARGET_SCOPES:
        msg = (
            f"Catalog contains unsupported target scope: "
            f"{candidate.library.target_scope}"
        )
        raise ValueError(
            msg,
        )
    if target not in SIGNATURE_TARGET_SCOPES[candidate.library.target_scope]:
        msg = (
            f"Catalog target {target} is outside library target scope "
            f"{candidate.library.target_scope}"
        )
        raise ValueError(
            msg,
        )
    if PurePosixPath(candidate.library.artifact).name != candidate.library.artifact:
        msg = f"Catalog artifact must be a filename: {candidate.library.artifact}"
        raise ValueError(
            msg,
        )
    if not candidate.library.artifact.endswith(".a"):
        msg = (
            f"Catalog artifact must identify a static archive: "
            f"{candidate.library.artifact}"
        )
        raise ValueError(
            msg,
        )
    expected = PurePosixPath(
        "files",
        candidate.library.family,
        candidate.library.version,
        str(platform),
        ARCHITECTURE_DIRECTORIES[str(architecture)],
        f"{candidate.library.artifact.removesuffix('.a')}.sig",
    )
    if PurePosixPath(candidate.relative_path) != expected:
        msg = (
            f"Non-canonical signature path: {candidate.relative_path}; "
            f"expected {expected}"
        )
        raise ValueError(
            msg,
        )


def _validate_target_matrix(candidates: tuple[SignatureCandidate, ...]) -> None:
    targets_by_identity: dict[
        tuple[str, str, str, str],
        set[tuple[str, str, int, str, str]],
    ] = {}
    for candidate in candidates:
        identity = (
            candidate.library.family,
            candidate.library.version,
            candidate.library.artifact,
            candidate.library.target_scope,
        )
        target = (
            candidate.target.platforms[0],
            candidate.target.architectures[0],
            candidate.target.bitnesses[0],
            candidate.target.file_formats[0],
            candidate.target.abis[0],
        )
        targets = targets_by_identity.setdefault(identity, set())
        if target in targets:
            msg = f"Catalog contains duplicate target {target} for {identity}"
            raise ValueError(
                msg,
            )
        targets.add(target)
    incomplete = {
        identity: sorted(SIGNATURE_TARGET_SCOPES[identity[3]] - targets)
        for identity, targets in targets_by_identity.items()
        if targets != SIGNATURE_TARGET_SCOPES[identity[3]]
    }
    if incomplete:
        identity = min(incomplete)
        msg = (
            f"Incomplete signature target matrix for {identity}: "
            f"missing={incomplete[identity]}"
        )
        raise ValueError(
            msg,
        )


def load_catalog(root: Path) -> tuple[SignatureCandidate, ...]:
    """Load and fully validate the explicit catalog and its file inventory."""
    root = root.resolve()
    catalog_path = root / CATALOG_FILE
    if not catalog_path.is_file():
        msg = f"FLIRT catalog does not exist: {catalog_path}"
        raise FileNotFoundError(msg)
    document = json.loads(catalog_path.read_text(encoding="utf-8"))
    catalog = _mapping(document, "catalog")
    if catalog.get("schema_version") != CATALOG_SCHEMA_VERSION:
        msg = f"Unsupported FLIRT catalog schema version: {catalog.get('schema_version')!r}"
        raise ValueError(
            msg,
        )
    entries = catalog.get("entries")
    if not isinstance(entries, list) or not entries:
        msg = "FLIRT catalog entries must be a non-empty array"
        raise ValueError(msg)

    candidates = tuple(_candidate(root, entry) for entry in entries)
    identifiers = [candidate.identifier for candidate in candidates]
    paths = [candidate.relative_path for candidate in candidates]
    if len(identifiers) != len(set(identifiers)):
        msg = "FLIRT catalog contains duplicate signature IDs"
        raise ValueError(msg)
    if len(paths) != len(set(paths)):
        msg = "FLIRT catalog contains duplicate signature paths"
        raise ValueError(msg)
    _validate_target_matrix(candidates)

    catalog_paths = set(paths)
    disk_paths = {
        path.relative_to(root).as_posix() for path in root.rglob("*.sig") if path.is_file()
    }
    if catalog_paths != disk_paths:
        missing = sorted(disk_paths - catalog_paths)
        stale = sorted(catalog_paths - disk_paths)
        msg = f"FLIRT catalog inventory mismatch: unlisted={missing[:5]}, missing={stale[:5]}"
        raise ValueError(
            msg,
        )
    return candidates
