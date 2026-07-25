"""Provenance stamps attached to every benchmark result.

A benchmark number is only meaningful alongside the code, configuration,
container image, and artifacts that produced it. Every stage writes one of
these records next to its output so a result can be traced back to an exact
revision without consulting an external log.
"""

from __future__ import annotations

import hashlib
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

UNKNOWN = "unknown"


class Provenance(BaseModel):
    """Identity of the code, config, and images behind one benchmark output."""

    model_config = _STRICT

    patchpoc_commit: str = Field(default=UNKNOWN, description="git HEAD of the PatchPOC checkout")
    patchpoc_dirty: bool = Field(default=False, description="Whether the checkout had local edits")
    created_at: str = Field(description="UTC ISO-8601 timestamp")
    config_fingerprint: str = Field(
        default="", description="Preprocessing producer/consumer contract fingerprint"
    )
    model_identifier: str = Field(default="", description="LLM model identifier under test")
    image_digests: dict[str, str] = Field(
        default_factory=dict, description="Container image name to resolved digest"
    )
    artifact_hashes: dict[str, str] = Field(
        default_factory=dict, description="Relative artifact path to sha256 digest"
    )


def utc_now() -> str:
    """Current time as a UTC ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def git_head(repo_root: Path) -> tuple[str, bool]:
    """Return ``(commit, dirty)`` for a checkout, falling back to ``unknown``."""
    try:
        commit = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if commit.returncode != 0:
            return UNKNOWN, False
        status = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        return commit.stdout.strip(), bool(status.stdout.strip())
    except (OSError, subprocess.TimeoutExpired) as error:
        logger.warning("Could not read git HEAD from %s: %s", repo_root, error)
        return UNKNOWN, False


def docker_image_digest(image: str) -> str:
    """Return the RepoDigest of a local image, or its ImageID when unpublished."""
    inspect = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{index .RepoDigests 0}}"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    digest = inspect.stdout.strip()
    if inspect.returncode == 0 and digest and digest != "<no value>":
        return digest

    fallback = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if fallback.returncode != 0:
        logger.warning("Could not inspect image %s: %s", image, fallback.stderr.strip())
        return UNKNOWN
    return fallback.stdout.strip() or UNKNOWN


def preprocessing_fingerprint(config: dict[str, str] | None = None) -> str:
    """Fingerprint the preprocessing producer/consumer contract.

    This is the same fingerprint the preprocessing cache uses, so a benchmark
    result records the exact extractor, schema, and query-library revision that
    produced the artifacts it was computed from.
    """
    from patchpoc.preprocessing.cache import preprocessing_contract_fingerprint

    try:
        return preprocessing_contract_fingerprint(config=config or {})
    except (OSError, ValueError) as error:
        logger.warning("Could not compute the preprocessing fingerprint: %s", error)
        return ""


def hash_artifacts(paths: dict[str, Path]) -> dict[str, str]:
    """Hash the named artifacts, skipping any that are absent.

    Directories are summarised by hashing their file names and digests, so a
    CodeQL database is identified without copying gigabytes through memory.
    """
    from patchpoc.benchmark.oracle import file_digest

    digests: dict[str, str] = {}
    for name, path in sorted(paths.items()):
        if path.is_file():
            digests[name] = file_digest(path)
        elif path.is_dir():
            entries = sorted(
                entry for entry in path.rglob("*") if entry.is_file()
            )
            rolling = hashlib.sha256()
            for entry in entries:
                rolling.update(entry.relative_to(path).as_posix().encode("utf-8"))
                rolling.update(file_digest(entry).encode("ascii"))
            digests[name] = f"sha256:{rolling.hexdigest()}"
    return digests


def capture(
    repo_root: Path,
    *,
    config_fingerprint: str = "",
    model_identifier: str = "",
    image_digests: dict[str, str] | None = None,
    artifact_hashes: dict[str, str] | None = None,
) -> Provenance:
    """Build a provenance record for the current process."""
    commit, dirty = git_head(repo_root)
    return Provenance(
        patchpoc_commit=commit,
        patchpoc_dirty=dirty,
        created_at=utc_now(),
        config_fingerprint=config_fingerprint,
        model_identifier=model_identifier,
        image_digests=dict(sorted((image_digests or {}).items())),
        artifact_hashes=dict(sorted((artifact_hashes or {}).items())),
    )
