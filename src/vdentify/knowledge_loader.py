"""Just-in-time reference retrieval for agent classification stages."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from vdentify.cwe_taxonomy import canonical_cwe_id

logger = logging.getLogger(__name__)


def _find_knowledge_root() -> Path:
    """Locate the repository knowledge directory."""
    current = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = current / "knowledge"
        if candidate.is_dir():
            return candidate
        current = current.parent
    return Path(__file__).resolve().parents[2] / "knowledge"


_KNOWLEDGE_ROOT = _find_knowledge_root()
_CWE_CATALOG_PATH = _KNOWLEDGE_ROOT / "cwe-catalog.json"


@lru_cache(maxsize=1)
def _load_cwe_catalog() -> dict[str, dict[str, object]]:
    """Load the vendored MITRE comprehensive-view subset."""
    try:
        payload = json.loads(_CWE_CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RuntimeError(f"Unable to load CWE catalog: {error}") from error
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        raise RuntimeError("CWE catalog does not contain an entries object")
    return entries


def _label(cwe_id: str, entries: dict[str, dict[str, object]]) -> str:
    record = entries.get(cwe_id)
    title = record.get("name") if record is not None else None
    return f"{cwe_id} — {title}" if title else f"{cwe_id} — definition unavailable"


def _parents(
    cwe_id: str,
    entries: dict[str, dict[str, object]],
) -> list[str]:
    record = entries.get(cwe_id, {})
    parents = record.get("parents", [])
    if not isinstance(parents, list):
        return []
    return [value for value in parents if isinstance(value, str)]


def _ancestor_ids(
    cwe_id: str,
    entries: dict[str, dict[str, object]],
) -> list[str]:
    visited: set[str] = set()
    frontier = list(_parents(cwe_id, entries))
    while frontier:
        current = frontier.pop(0)
        if current in visited:
            continue
        visited.add(current)
        frontier.extend(_parents(current, entries))
    return sorted(visited, key=lambda value: int(value.removeprefix("CWE-")))


def _related_ids(
    cwe_id: str,
    entries: dict[str, dict[str, object]],
) -> list[str]:
    candidate_parents = set(_parents(cwe_id, entries))
    related = {
        other_id
        for other_id in entries
        if other_id != cwe_id
        and (
            bool(candidate_parents & set(_parents(other_id, entries)))
            or cwe_id in _parents(other_id, entries)
        )
    }
    return sorted(related, key=lambda value: int(value.removeprefix("CWE-")))


def get_cwe_classification_scope(cwe_ids: Iterable[str]) -> frozenset[str]:
    """Return every taxonomy ID included by scoped hypothesis retrieval."""
    entries = _load_cwe_catalog()
    candidates = {
        canonical
        for value in cwe_ids
        if (canonical := canonical_cwe_id(value)) in entries
    }
    scoped = set(candidates)
    for candidate in candidates:
        scoped.update(_ancestor_ids(candidate, entries))
        scoped.update(_related_ids(candidate, entries))
    return frozenset(scoped)


def get_cwe_classification_reference(cwe_ids: Iterable[str]) -> str:
    """Render neutral taxonomy context for proposed CWE identifiers.

    The caller must first derive hypotheses from code evidence. This function does
    not infer a CWE from APIs, syntax, patch shapes, products, or effects. It returns
    only titles and structural relationships needed to compare hypotheses.
    """
    candidates: list[str] = []
    for value in cwe_ids:
        canonical = canonical_cwe_id(value)
        if canonical and canonical not in candidates:
            candidates.append(canonical)

    if not candidates:
        return "No CWE hypotheses were supplied; do not invent a classification."

    entries = _load_cwe_catalog()
    lines = [
        "JUST-IN-TIME CWE TAXONOMY REFERENCE",
        "Source: MITRE CWE Comprehensive View (vendored catalog).",
        "This reference describes only hypotheses proposed after code analysis.",
        "It is not evidence and contains no pattern-to-CWE decision rule.",
    ]
    for candidate in candidates:
        record = entries.get(candidate, {})
        ancestors = _ancestor_ids(candidate, entries)
        related = _related_ids(candidate, entries)
        lines.extend(("", f"Candidate: {_label(candidate, entries)}"))
        description = record.get("description")
        if isinstance(description, str) and description:
            lines.append(f"Definition: {description}")
        abstraction = record.get("abstraction")
        if isinstance(abstraction, str) and abstraction:
            lines.append(f"Abstraction: {abstraction}")
        if ancestors:
            lines.append("Ancestor chain:")
            lines.extend(f"- {_label(item, entries)}" for item in ancestors)
        if related:
            lines.append("Same-parent alternatives or direct children:")
            lines.extend(f"- {_label(item, entries)}" for item in related)

    lines.extend((
        "",
        "COMPARISON QUESTIONS",
        "- Which candidate directly describes the violated invariant and causal operation?",
        "- Is a proposed child-specific distinction actually established by the evidence?",
        "- Is a proposed parent necessary because the evidence cannot support a narrower claim?",
        "- Does any candidate describe only a manifestation or impact rather than the weakness?",
        "- If the evidence cannot distinguish candidates, retain the uncertainty.",
    ))
    return "\n".join(lines)


def get_codeql_query_reference() -> str:
    """Load the human-maintained CodeQL binary query reference."""
    ref_path = _KNOWLEDGE_ROOT / "codeql-binary-reference.md"
    if not ref_path.exists():
        logger.warning("CodeQL query reference not found: %s", ref_path)
        return ""
    try:
        content = ref_path.read_text(encoding="utf-8")
    except OSError as error:
        logger.warning("Failed to read CodeQL query reference: %s", error)
        return ""
    lines = content.split("\n", 1)
    return lines[1].strip() if len(lines) > 1 else content.strip()
