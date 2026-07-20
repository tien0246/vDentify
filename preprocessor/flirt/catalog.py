"""Catalog adapter for the directory layout used by FLIRT signature collections."""

import hashlib
import re
import subprocess
from pathlib import Path

from .models import SignatureCandidate


_ARCHITECTURES = {
    "amd64": ("x86", 64),
    "x86_64": ("x86", 64),
    "i386": ("x86", 32),
    "lpia": ("x86", 32),
    "armel": ("arm", 32),
    "armhf": ("arm", 32),
    "powerpc": ("powerpc", 32),
}


def normalize_evidence(value: str) -> str:
    """Normalize metadata while preserving token boundaries."""
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as signature_file:
        for chunk in iter(lambda: signature_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _repository_commit(root: Path) -> str:
    revision_file = root / "REVISION"
    if revision_file.is_file():
        revision = revision_file.read_text(encoding="ascii").strip()
        if re.fullmatch(r"[0-9a-fA-F]{40}", revision):
            return revision.lower()
        raise ValueError(f"Invalid signature catalog REVISION: {revision_file}")

    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    revision = result.stdout.strip()
    if result.returncode == 0 and re.fullmatch(r"[0-9a-fA-F]{40}", revision):
        return revision.lower()
    return "unknown"


def _architecture(parts: tuple[str, ...], stem: str) -> tuple[str, int] | None:
    tokens = tuple(part.casefold() for part in parts) + tuple(
        re.findall(r"[a-z0-9_]+", stem.casefold())
    )
    for token in reversed(tokens):
        if token in _ARCHITECTURES:
            return _ARCHITECTURES[token]
        for architecture, result in _ARCHITECTURES.items():
            if token.endswith(f"_{architecture}"):
                return result
    return None


def _artifact_and_version(stem: str, architecture_token: str | None) -> tuple[str, str]:
    base = stem
    if architecture_token and base.casefold().endswith(f"_{architecture_token}"):
        base = base[: -(len(architecture_token) + 1)]
    if "_" in base:
        artifact, version = base.split("_", 1)
        return artifact, version

    version_match = re.fullmatch(r"(.+?)[-](\d[^/]*)", base)
    if version_match:
        return version_match.group(1), version_match.group(2)
    return base, ""


def _candidate(root: Path, path: Path, repository_commit: str) -> SignatureCandidate | None:
    relative = path.relative_to(root)
    parts = relative.parts
    if len(parts) < 2:
        return None

    source_platform = parts[0].casefold()
    if source_platform == "ubuntu":
        platform, file_format, abi = "unix", "elf", "sysv"
        family = parts[1]
    elif source_platform == "windows":
        platform, file_format, abi = "windows", "pe", "msvc"
        family = parts[1] if len(parts) > 2 else path.stem
    else:
        return None

    architecture = _architecture(parts, path.stem)
    if architecture is None:
        return None
    architecture_name, bitness = architecture
    architecture_token = next(
        (
            token
            for token in _ARCHITECTURES
            if path.stem.casefold().endswith(f"_{token}")
        ),
        None,
    )
    artifact, version = _artifact_and_version(path.stem, architecture_token)
    aliases = {
        normalize_evidence(family),
        normalize_evidence(artifact),
    }
    aliases.discard("")

    return SignatureCandidate(
        path=path.resolve(),
        relative_path=relative.as_posix(),
        repository_commit=repository_commit,
        sha256=_sha256(path),
        platform=platform,
        architecture=architecture_name,
        bitness=bitness,
        file_format=file_format,
        abi=abi,
        library_family=family,
        artifact=artifact,
        package_version=version,
        evidence_aliases=tuple(sorted(aliases)),
    )


def load_catalog(root: Path) -> tuple[SignatureCandidate, ...]:
    """Load compatible metadata from an external signature checkout."""
    root = root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"FLIRT signature root does not exist: {root}")

    repository_commit = _repository_commit(root)
    candidates = (
        candidate
        for path in sorted(root.rglob("*.sig"))
        if (candidate := _candidate(root, path, repository_commit)) is not None
    )
    return tuple(candidates)
