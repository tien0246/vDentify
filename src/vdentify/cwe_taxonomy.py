"""Shared access to the vendored MITRE CWE taxonomy."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict

_CWE_ID = re.compile(r"\s*CWE-0*([0-9]+)\s*", flags=re.IGNORECASE)


class CweCatalogError(RuntimeError):
    """Raised when the vendored CWE catalog cannot be loaded."""


class CweRecord(BaseModel):
    """One normalized entry from the vendored MITRE CWE catalog."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    abstraction: str
    status: str
    description: str
    extended_description: str
    parents: tuple[str, ...]


class _CweCatalog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    view: str
    entries: dict[str, CweRecord]


def canonical_cwe_id(value: str) -> str:
    """Normalize CWE syntax without merging distinct weakness identities."""
    match = _CWE_ID.fullmatch(value)
    if match is None:
        return ""
    return f"CWE-{int(match.group(1))}"


def cwe_catalog_path() -> Path:
    """Return the repository's vendored CWE catalog path."""
    current = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = current / "knowledge" / "cwe-catalog.json"
        if candidate.is_file():
            return candidate
        current = current.parent
    raise CweCatalogError("Unable to locate knowledge/cwe-catalog.json")


class CweTaxonomy:
    """Query the parent graph in the vendored MITRE CWE catalog."""

    def __init__(self, path: Path | None = None) -> None:
        catalog_path = path or cwe_catalog_path()
        try:
            catalog = _CweCatalog.model_validate_json(
                catalog_path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as error:
            raise CweCatalogError(
                f"Unable to load CWE catalog {catalog_path}: {error}"
            ) from error

        self.path = catalog_path
        self.source = catalog.source
        self.view = catalog.view
        self._entries = catalog.entries
        children: dict[str, set[str]] = {}
        for child, record in self._entries.items():
            for parent in record.parents:
                children.setdefault(parent, set()).add(child)
        self._children = {
            parent: frozenset(values) for parent, values in children.items()
        }

    def record(self, cwe_id: str) -> CweRecord | None:
        """Return one catalog record after canonicalizing its identifier."""
        return self._entries.get(canonical_cwe_id(cwe_id))

    def parents(self, cwe_id: str) -> frozenset[str]:
        """Return direct parents from MITRE's Comprehensive View."""
        record = self.record(cwe_id)
        return frozenset(record.parents) if record is not None else frozenset()

    def children(self, cwe_id: str) -> frozenset[str]:
        """Return direct children from MITRE's Comprehensive View."""
        return self._children.get(canonical_cwe_id(cwe_id), frozenset())

    def ancestors(self, cwe_id: str) -> frozenset[str]:
        """Return every transitive parent of a CWE."""
        result: set[str] = set()
        frontier = list(self.parents(cwe_id))
        while frontier:
            current = frontier.pop()
            if current in result:
                continue
            result.add(current)
            frontier.extend(self.parents(current))
        return frozenset(result)

    def related(self, cwe_id: str) -> frozenset[str]:
        """Return direct children and same-parent alternatives."""
        canonical = canonical_cwe_id(cwe_id)
        if not canonical:
            return frozenset()
        related = set(self.children(canonical))
        for parent in self.parents(canonical):
            related.update(self.children(parent))
        related.discard(canonical)
        return frozenset(related)

    def classification_scope(self, cwe_ids: set[str]) -> frozenset[str]:
        """Return hypotheses, ancestors, children, and same-parent alternatives."""
        candidates = {
            canonical
            for value in cwe_ids
            if (canonical := canonical_cwe_id(value)) in self._entries
        }
        scoped = set(candidates)
        for candidate in candidates:
            scoped.update(self.ancestors(candidate))
            scoped.update(self.related(candidate))
        return frozenset(scoped)

    def families(self, cwe_id: str) -> frozenset[str]:
        """Return root taxonomy families for a CWE."""
        canonical = canonical_cwe_id(cwe_id)
        if not canonical:
            return frozenset()
        ancestors = set(self.ancestors(canonical))
        if not ancestors:
            return frozenset({canonical})
        roots = {
            node
            for node in ancestors
            if not (set(self.parents(node)) & ancestors)
        }
        return frozenset(roots or {canonical})


@lru_cache(maxsize=1)
def get_cwe_taxonomy() -> CweTaxonomy:
    """Return the process-wide taxonomy loaded from the vendored catalog."""
    return CweTaxonomy()
