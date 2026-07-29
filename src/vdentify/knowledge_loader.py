"""Just-in-time reference retrieval for agent classification stages."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from pathlib import Path

from vdentify.cwe_taxonomy import (
    CweRecord,
    canonical_cwe_id,
    get_cwe_taxonomy,
)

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


def _sort_key(cwe_id: str) -> int:
    return int(cwe_id.removeprefix("CWE-"))


def _label(cwe_id: str, record: CweRecord | None) -> str:
    if record is None:
        return f"{cwe_id} — definition unavailable"
    return f"{cwe_id} — {record.name}"


def get_cwe_classification_scope(cwe_ids: Iterable[str]) -> frozenset[str]:
    """Return every taxonomy ID included by scoped hypothesis retrieval."""
    return get_cwe_taxonomy().classification_scope(set(cwe_ids))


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

    taxonomy = get_cwe_taxonomy()
    lines = [
        "JUST-IN-TIME CWE TAXONOMY REFERENCE",
        "Source: MITRE CWE Comprehensive View (vendored catalog).",
        "This reference describes only hypotheses proposed after code analysis.",
        "It is not evidence and contains no pattern-to-CWE decision rule.",
    ]
    for candidate in candidates:
        record = taxonomy.record(candidate)
        ancestors = sorted(taxonomy.ancestors(candidate), key=_sort_key)
        related = sorted(taxonomy.related(candidate), key=_sort_key)
        lines.extend(("", f"Candidate: {_label(candidate, record)}"))
        if record is not None and record.description:
            lines.append(f"Definition: {record.description}")
        if record is not None and record.abstraction:
            lines.append(f"Abstraction: {record.abstraction}")
        if ancestors:
            lines.append("Ancestor chain:")
            lines.extend(
                f"- {_label(item, taxonomy.record(item))}" for item in ancestors
            )
        if related:
            lines.append("Same-parent alternatives or direct children:")
            lines.extend(
                f"- {_label(item, taxonomy.record(item))}" for item in related
            )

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
