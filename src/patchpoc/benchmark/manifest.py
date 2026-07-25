"""JSONL manifest persistence for benchmark cases and rejections.

Manifests are the reproducibility contract of the benchmark: the same manifest
must always yield the same case IDs and the same hashes. Lines are therefore
written with sorted keys and compact separators, and read back through strict
JSON validation rather than through a permissive dict conversion.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from patchpoc.benchmark.models import BenchmarkCase, RejectedRecord, SelectionResult

logger = logging.getLogger(__name__)

ModelT = TypeVar("ModelT", bound=BaseModel)

CASES_FILENAME = "cases.jsonl"
REJECTED_FILENAME = "rejected.jsonl"
SELECTION_FILENAME = "candidate-selection.json"


class ManifestError(ValueError):
    """Raised when a manifest line violates the benchmark contract."""


def _encode(model: BaseModel) -> str:
    return json.dumps(
        json.loads(model.model_dump_json()), sort_keys=True, separators=(",", ":")
    )


def write_jsonl(path: Path, models: Iterable[BaseModel]) -> int:
    """Write ``models`` as one canonical JSON object per line; return the count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("w", encoding="utf-8") as handle:
        for model in models:
            handle.write(_encode(model))
            handle.write("\n")
            written += 1
    return written


def read_jsonl(path: Path, model_type: type[ModelT]) -> Iterator[ModelT]:
    """Yield strictly validated models from a JSONL manifest.

    Validation uses ``model_validate_json`` so that JSON arrays map onto the
    declared tuple fields under Pydantic strict mode.
    """
    if not path.is_file():
        raise ManifestError(f"Manifest not found: {path}")

    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                yield model_type.model_validate_json(stripped)
            except ValidationError as error:
                raise ManifestError(
                    f"{path}:{line_number} is not a valid {model_type.__name__}: {error}"
                ) from error


def merge_jsonl(
    path: Path,
    models: Iterable[ModelT],
    model_type: type[ModelT],
    key: Callable[[ModelT], tuple[object, ...]],
) -> int:
    """Write ``models`` into a JSONL manifest, replacing entries with the same key.

    A stage run over a subset of cases -- with ``--limit``, or resumed after a
    failure -- must update only the entries it recomputed. Overwriting the file
    with just that subset would silently discard results for every other case.
    """
    existing: dict[tuple[object, ...], ModelT] = {}
    if path.is_file():
        for entry in read_jsonl(path, model_type):
            existing[key(entry)] = entry
    for model in models:
        existing[key(model)] = model

    ordered = [existing[identity] for identity in sorted(existing, key=repr)]
    return write_jsonl(path, ordered)


class BenchmarkManifest:
    """Filesystem layout of one benchmark manifest directory."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def cases_path(self) -> Path:
        return self.root / CASES_FILENAME

    @property
    def rejected_path(self) -> Path:
        return self.root / REJECTED_FILENAME

    @property
    def selection_path(self) -> Path:
        return self.root / SELECTION_FILENAME

    def write_cases(self, cases: Iterable[BenchmarkCase]) -> int:
        ordered = sorted(cases, key=lambda case: case.case_id)
        _reject_duplicate_case_ids(ordered)
        return write_jsonl(self.cases_path, ordered)

    def read_cases(self) -> tuple[BenchmarkCase, ...]:
        cases = tuple(read_jsonl(self.cases_path, BenchmarkCase))
        _reject_duplicate_case_ids(cases)
        return cases

    def write_rejected(self, rejected: Iterable[RejectedRecord]) -> int:
        return write_jsonl(self.rejected_path, rejected)

    def read_rejected(self) -> tuple[RejectedRecord, ...]:
        return tuple(read_jsonl(self.rejected_path, RejectedRecord))

    def write_selection(self, selection: SelectionResult) -> None:
        self.selection_path.parent.mkdir(parents=True, exist_ok=True)
        self.selection_path.write_text(_encode(selection) + "\n", encoding="utf-8")

    def read_selection(self) -> SelectionResult:
        if not self.selection_path.is_file():
            raise ManifestError(f"Selection not found: {self.selection_path}")
        try:
            return SelectionResult.model_validate_json(
                self.selection_path.read_text(encoding="utf-8")
            )
        except ValidationError as error:
            raise ManifestError(
                f"{self.selection_path} is not a valid SelectionResult: {error}"
            ) from error


def _reject_duplicate_case_ids(cases: Iterable[BenchmarkCase]) -> None:
    seen: set[str] = set()
    for case in cases:
        if case.case_id in seen:
            raise ManifestError(f"Duplicate case_id in manifest: {case.case_id}")
        seen.add(case.case_id)
