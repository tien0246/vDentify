"""Short model-facing labels for pipeline-owned identifiers.

Hypothesis identities remain opaque digests and are exposed to agents as ``H<n>``.
Normalized pseudocode hunks already own direct candidate-local ``D<n>`` labels, so
they need no digest indirection.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from vdentify.schemas.models import HypothesisRevision

HYPOTHESIS_LABEL_PREFIX = "H"
DIFF_HUNK_LABEL_PREFIX = "D"

HYPOTHESIS_LABEL_PATTERN = r"^H[1-9][0-9]*$"
"""Pattern for a required hypothesis label."""

OPTIONAL_HYPOTHESIS_LABEL_PATTERN = r"^(H[1-9][0-9]*)?$"
"""Pattern for a hypothesis label whose absence is meaningful.

``WeaknessHypothesis.refines`` is empty for a claim this round proposes for the
first time, so the empty string has to validate.

The empty string also has to validate for a label the pipeline has already
resolved into a ``hypothesis_id`` and cleared. A label numbers one round's
enumeration, so keeping it past resolution would let a later stage read a
number that no longer addresses anything; clearing it is what stops that. A
cleared field is still written to the checkpoint, so a pattern that refused the
empty string refused the pipeline's own record on the way back in.
"""

DIFF_HUNK_LABEL_PATTERN = r"^D[1-9][0-9]*$"
"""Pattern for a candidate-local normalized pseudocode diff hunk label."""


def hypothesis_labels(
    revisions: Sequence[HypothesisRevision],
) -> dict[str, str]:
    """Map ``H<n>`` to each distinct hypothesis identity, in first-appearance order.

    The ledger is append-only, so one claim owns several revisions — ``propose``,
    then ``support``, then possibly ``refute``. They share a label because they are
    one hypothesis: the label names the claim, and the revisions are its history.
    """
    labels: dict[str, str] = {}
    seen: set[str] = set()
    for revision in revisions:
        if revision.hypothesis_id in seen:
            continue
        seen.add(revision.hypothesis_id)
        labels[f"{HYPOTHESIS_LABEL_PREFIX}{len(labels) + 1}"] = revision.hypothesis_id
    return labels


def finding_shape_ready(revision: HypothesisRevision) -> bool:
    return bool(
        revision.claim
        and len(revision.claim) >= 10
        and revision.candidate_cwe_ids
        and revision.evidence
        and revision.identity_established
    )


def label_of(labels: dict[str, str], identifier: str) -> str:
    """Return the label a mapping gives an identifier, or ``""`` when it has none."""
    for label, mapped in labels.items():
        if mapped == identifier:
            return label
    return ""


def resolve_labels(labels: dict[str, str], named: Iterable[str]) -> list[str]:
    """Resolve every label that the mapping knows, dropping the rest.

    Unknown labels are dropped rather than raised on: the task guardrail rejects
    them first, so anything reaching here has already survived a re-prompt, and a
    fabricated reference must contribute nothing rather than abort a completed round.
    """
    resolved: list[str] = []
    for label in named:
        identifier = labels.get(label)
        if identifier is not None and identifier not in resolved:
            resolved.append(identifier)
    return resolved


def unknown_labels(labels: dict[str, str], named: Iterable[str]) -> list[str]:
    """Return the named labels the mapping cannot resolve, in stable order."""
    unknown: list[str] = []
    for label in named:
        if label and label not in labels and label not in unknown:
            unknown.append(label)
    return unknown


def format_label_set(labels: dict[str, str]) -> str:
    """Render the valid labels for a guardrail message."""
    return ", ".join(labels) if labels else "(none)"
