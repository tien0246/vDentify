"""Pinned case variants with a reproducible MinGW x86-64 build path."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from vdentify.benchmark.models import BenchmarkCase

SUPPORTED_PROJECTS = frozenset({"dav1d", "lcms", "libxml2", "mongoose", "sqlite3"})

#: sqlite3 cases whose MinGW pair BinDiff reports with no changed function.
EXCLUDED_SOURCE_CASES = frozenset({"680d0cd969105f1e", "e74775aaada33be6"})


def windows_case_id(source_case_id: str) -> str:
    """Give a platform variant its own build and run directory."""
    payload = f"windows\x1f{source_case_id}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def windows_case_variants(cases: Iterable[BenchmarkCase]) -> tuple[BenchmarkCase, ...]:
    """Create Windows variants for projects with a cross-build recipe."""
    variants: list[BenchmarkCase] = []
    for case in sorted(cases, key=lambda entry: entry.case_id):
        if (
            case.platform != "linux"
            or case.project not in SUPPORTED_PROJECTS
            or case.case_id in EXCLUDED_SOURCE_CASES
        ):
            continue
        variants.append(
            case.model_copy(
                update={
                    "case_id": windows_case_id(case.case_id),
                    "platform": "windows",
                    "source_case_id": case.case_id,
                    "challenge_name": f"{case.challenge_name} [Windows x64]",
                },
            ),
        )
    return tuple(variants)
