"""Shared access to the vendored MITRE CWE taxonomy."""

from __future__ import annotations

import re
from collections.abc import Iterable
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

    def is_pillar(self, cwe_id: str) -> bool:
        """Return whether an identifier is a taxonomy grouping, not a weakness."""
        record = self.record(cwe_id)
        return record is not None and record.abstraction == "Pillar"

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
        """Return hypotheses, ancestors, alternatives, and their specializations.

        A record the reference names as an alternative must itself be selectable, and
        so must that record's specializations: the investigating stage's characteristic
        error is the abstraction level rather than the branch, and the taxonomy stage
        exists to correct it. Closing only over the proposed record's own children left
        a sibling named but unreachable and everything below that sibling invisible, so
        a hypothesis that landed one node away from the right answer could never be
        moved onto it -- the stage meant to catch the error was bounded by the error.
        """
        candidates = {
            canonical
            for value in cwe_ids
            if (canonical := canonical_cwe_id(value)) in self._entries
        }
        scoped = set(candidates)
        alternatives: set[str] = set()
        for candidate in candidates:
            scoped.update(self.ancestors(candidate))
            alternatives.update(self.related(candidate))
        scoped.update(alternatives)
        for alternative in alternatives:
            scoped.update(self.children(alternative))
        # Pillars organize the catalog but cannot name a reportable weakness. If one
        # is selectable, the classifier can choose it and the finding gate will only
        # reject it later, spending a round without acquiring evidence.
        return frozenset(
            cwe_id for cwe_id in scoped if not self.is_pillar(cwe_id)
        )

    def most_specific(self, cwe_ids: Iterable[str]) -> list[str]:
        """Drop each proposed CWE that is an ancestor of another proposed CWE.

        Proposing a record together with its own ancestor asks the taxonomy stage to
        separate two abstraction levels of one claim. Evidence cannot do that, and the
        stage is told to return no finding when it cannot separate candidates, so an
        ancestor/descendant pair reliably yields nothing: five rounds proposing
        ``CWE-416`` alongside its ancestor ``CWE-672`` produced no classified finding
        at all, while every single-record proposal produced one.

        Nothing is lost by pruning. The ancestor is still rendered in the surviving
        record's ancestor chain, is still inside ``classification_scope``, and still
        shares its root family, so the stage may select it when the specialization is
        not established. Only the false choice is removed.

        Order is preserved so the reference renders in the order the analyst proposed.
        """
        canonical: list[str] = []
        for value in cwe_ids:
            resolved = canonical_cwe_id(value)
            if resolved in self._entries and resolved not in canonical:
                canonical.append(resolved)
        return [
            candidate
            for candidate in canonical
            if not any(
                candidate in self.ancestors(other)
                for other in canonical
                if other != candidate
            )
        ]

    def shares_family(self, cwe_id: str, others: Iterable[str]) -> bool:
        """Whether a CWE sits under the same root family as any of ``others``.

        Root families partition the catalog by the kind of thing that goes wrong, so
        two records sharing one are alternative readings of the same weakness rather
        than unrelated claims. The taxonomy stage is explicitly invited to select a
        record the investigation did not propose; gating that choice on the proposed
        records' own neighbourhood contradicted the invitation, because a better
        abstraction is frequently just outside it.
        """
        canonical = canonical_cwe_id(cwe_id)
        if canonical not in self._entries:
            return False
        own = self.families(canonical)
        return any(own & self.families(other) for other in others)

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
