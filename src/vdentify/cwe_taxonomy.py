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
    can_precede: tuple[str, ...] = ()
    """Records MITRE states this weakness can lead to.

    A chain relationship, not an abstraction one: the successor is a different
    weakness this one enables, so it is what a claim about the consequence has to
    name."""

    mapping_usage: str = ""
    """MITRE's own answer to whether this record may classify a real weakness.

    One of Allowed, Allowed-with-Review, Discouraged, or Prohibited. A Discouraged
    or Prohibited record exists to organize the catalog or to name something too
    broad to act on, so naming one as a finding reports less than the run
    established. It is published only in MITRE's XML, so an empty string means the
    vendored catalog predates the field rather than that the record is mappable."""


class _CweCatalog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    view: str
    mapping_usage_source: str = ""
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
    msg = "Unable to locate knowledge/cwe-catalog.json"
    raise CweCatalogError(msg)


class CweTaxonomy:
    """Query the parent graph in the vendored MITRE CWE catalog."""

    def __init__(self, path: Path | None = None) -> None:
        catalog_path = path or cwe_catalog_path()
        try:
            catalog = _CweCatalog.model_validate_json(
                catalog_path.read_text(encoding="utf-8"),
            )
        except (OSError, ValueError) as error:
            msg = f"Unable to load CWE catalog {catalog_path}: {error}"
            raise CweCatalogError(
                msg,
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

    def is_discouraged_mapping(self, cwe_id: str) -> bool:
        """Return whether MITRE states this record must not classify a weakness.

        Abstraction and mapping usage are different judgements and both are
        published: CWE-119 is a Class that MITRE marks Discouraged, so a rule that
        looks only at abstraction accepts it. An unset usage is treated as
        mappable, because a vendored catalog built before the field existed would
        otherwise refuse every record.
        """
        record = self.record(cwe_id)
        if record is None:
            return False
        return record.mapping_usage.strip().lower() in {"discouraged", "prohibited"}

    def mappable_descendants(self, cwe_id: str, max_depth: int = 3) -> frozenset[str]:
        """Return the nearest descendants MITRE allows a weakness to be mapped to.

        A record marked Discouraged cannot be the reported weakness, so proposing
        one offers the next stage nothing it may select. Measured across six
        archived attempts on one candidate, the proposals were ``['CWE-20']``
        five times and ``['CWE-119', 'CWE-20']`` once; CWE-119 is Discouraged, so
        the one attempt that reached the right family still left the stage with
        no record it could choose, and the expected CWE-787 never entered scope.

        Descent stops at the first mappable record on each branch. Going deeper
        would replace one record with a whole subtree and re-introduce the
        abstraction spread the scope is meant to remove, while the depth bound
        stops a Pillar from expanding into most of the catalog.
        """
        found: set[str] = set()
        frontier = [(canonical_cwe_id(cwe_id), 0)]
        seen: set[str] = set()
        while frontier:
            current, depth = frontier.pop()
            if current in seen or depth >= max_depth:
                continue
            seen.add(current)
            for child in self.children(current):
                if self.is_discouraged_mapping(child) or self.is_pillar(child):
                    frontier.append((child, depth + 1))
                else:
                    found.add(child)
        return frozenset(found)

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

    def consequences(self, cwe_id: str) -> frozenset[str]:
        """Return the chain successors of a CWE and their direct children.

        The classification stage is told that a record naming a mechanism is not
        the finding when a supplied record names the violated invariant itself.
        Until these were rendered, the reference listed only ancestors and
        same-parent alternatives, so the consequence it was told to prefer was
        never among the records it could see. Children are included because the
        published successor is often a Class whose reportable form is one level
        down.
        """
        record = self.record(cwe_id)
        if record is None:
            return frozenset()
        result: set[str] = set()
        for successor in record.can_precede:
            result.add(successor)
            result.update(self.children(successor))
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
