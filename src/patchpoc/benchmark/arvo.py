"""Pinned ARVO dataset acquisition and import.

ARVO is a reproduction dataset derived from OSS-Fuzz. Its published
patch-location accuracy is 89.4%, so this module only imports rows; it never
treats ARVO metadata as qualified. Qualification lives in
:mod:`patchpoc.benchmark.qualify`.

The release is pinned by tag and by the SHA-256 of ``arvo.db``. A database that
does not hash to the pinned value is rejected rather than used, because every
downstream case ID and split is derived from its contents.
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
from pathlib import Path

import httpx

from patchpoc.benchmark.models import ArvoRecord, ArvoRelease

logger = logging.getLogger(__name__)

# Every field the importer reads. Declared explicitly so that an ARVO schema
# change surfaces as a query error instead of a silent column shift.
_ARVO_COLUMNS = (
    "localId",
    "project",
    "repo_addr",
    "fix_commit",
    "fuzz_target",
    "fuzz_engine",
    "sanitizer",
    "crash_type",
    "severity",
    "language",
    "submodule_bug",
    "report",
    "patch_url",
)

ARVO_RELEASES: dict[str, ArvoRelease] = {
    "v3.0.0": ArvoRelease(
        tag="v3.0.0",
        db_url="https://github.com/n132/ARVO-Meta/releases/download/v3.0.0/arvo.db",
        db_sha256="sha256:331184ca807c2f136f98dac9f1df94c893f4ee2fdf9329dca517ff88e72f97ce",
        record_count=6138,
    ),
}

DEFAULT_ARVO_RELEASE = "v3.0.0"

_DOWNLOAD_CHUNK_BYTES = 1 << 20


class ArvoSyncError(RuntimeError):
    """Raised when the pinned ARVO database cannot be produced."""


def get_release(tag: str = DEFAULT_ARVO_RELEASE) -> ArvoRelease:
    """Return the pinned release descriptor for ``tag``."""
    release = ARVO_RELEASES.get(tag)
    if release is None:
        known = ", ".join(sorted(ARVO_RELEASES))
        raise ArvoSyncError(f"Unknown ARVO release {tag!r}; pinned releases: {known}")
    return release


def file_sha256(path: Path) -> str:
    """SHA-256 of a file, prefixed with ``sha256:``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_DOWNLOAD_CHUNK_BYTES), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def sync_database(
    destination: Path,
    release: ArvoRelease,
    *,
    force: bool = False,
    client: httpx.Client | None = None,
) -> Path:
    """Ensure ``destination`` holds the pinned ``arvo.db`` and return its path.

    An existing file that already matches the pinned digest is reused. A file
    that does not match is replaced when ``force`` is set and rejected
    otherwise, so a corrupted or hand-edited database never silently seeds a
    benchmark run.
    """
    destination = destination.expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)

    if destination.is_file():
        actual = file_sha256(destination)
        if actual == release.db_sha256:
            logger.info("Reusing pinned ARVO database at %s", destination)
            return destination
        if not force:
            raise ArvoSyncError(
                f"{destination} does not match ARVO {release.tag}: "
                f"expected {release.db_sha256}, found {actual}"
            )
        logger.warning("Replacing mismatched ARVO database at %s", destination)

    temporary = destination.with_suffix(destination.suffix + ".partial")
    owned_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=300.0)
    try:
        with http.stream("GET", release.db_url) as response:
            response.raise_for_status()
            with temporary.open("wb") as handle:
                for chunk in response.iter_bytes(_DOWNLOAD_CHUNK_BYTES):
                    handle.write(chunk)
    except httpx.HTTPError as error:
        temporary.unlink(missing_ok=True)
        raise ArvoSyncError(f"Could not download ARVO {release.tag}: {error}") from error
    finally:
        if owned_client:
            http.close()

    actual = file_sha256(temporary)
    if actual != release.db_sha256:
        temporary.unlink(missing_ok=True)
        raise ArvoSyncError(
            f"Downloaded ARVO {release.tag} digest mismatch: "
            f"expected {release.db_sha256}, got {actual}"
        )

    temporary.replace(destination)
    logger.info("Synced ARVO %s to %s", release.tag, destination)
    return destination


def verify_database(path: Path, release: ArvoRelease) -> str:
    """Check ``path`` against the pinned digest and row count; return the digest."""
    if not path.is_file():
        raise ArvoSyncError(f"ARVO database not found: {path}")

    digest = file_sha256(path)
    if digest != release.db_sha256:
        raise ArvoSyncError(
            f"ARVO database digest mismatch for {path}: "
            f"expected {release.db_sha256}, got {digest}"
        )

    count = _row_count(path)
    if count != release.record_count:
        raise ArvoSyncError(
            f"ARVO {release.tag} should hold {release.record_count} records, found {count}"
        )
    return digest


def _row_count(path: Path) -> int:
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        (count,) = connection.execute("SELECT COUNT(*) FROM arvo").fetchone()
    finally:
        connection.close()
    return int(count)


def load_records(path: Path) -> tuple[ArvoRecord, ...]:
    """Read every ARVO row into strict records, ordered by ``localId``.

    Rows whose narrowed fields violate the pinned contract raise, because an
    unexpected enum value means the pinned release assumption no longer holds.
    """
    columns = ", ".join(_ARVO_COLUMNS)
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(f"SELECT {columns} FROM arvo ORDER BY localId").fetchall()
    finally:
        connection.close()

    return tuple(_to_record(row) for row in rows)


def _to_record(row: sqlite3.Row) -> ArvoRecord:
    """Validate one sqlite row at the database boundary.

    SQLite returns untyped values, so the row is coerced to the declared
    Python types once here and validated by Pydantic. An enum value outside the
    pinned contract raises rather than being coerced.
    """
    return ArvoRecord.model_validate(
        {
            "local_id": int(row["localId"]),
            "project": str(row["project"]),
            "repo_addr": str(row["repo_addr"] or ""),
            "fix_commit": str(row["fix_commit"] or ""),
            "fuzz_target": str(row["fuzz_target"] or ""),
            "fuzz_engine": str(row["fuzz_engine"]),
            "sanitizer": str(row["sanitizer"]),
            "crash_type": str(row["crash_type"] or ""),
            "severity": str(row["severity"] or ""),
            "language": str(row["language"]),
            "submodule_bug": bool(row["submodule_bug"]),
            "report": str(row["report"] or ""),
            "patch_url": str(row["patch_url"] or ""),
        }
    )
