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

Hypothesis labels are positional identifiers used only between the one investigation
result and its classifier; they are never persisted as model-authored IDs.

The empty string also has to validate for a label the pipeline has already
resolved into a ``hypothesis_id`` and cleared. A label numbers one classification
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
    """Map ``H<n>`` to each distinct hypothesis identity in list order."""
    labels: dict[str, str] = {}
    seen: set[str] = set()
    for revision in revisions:
        if revision.hypothesis_id in seen:
            continue
        seen.add(revision.hypothesis_id)
        labels[f"{HYPOTHESIS_LABEL_PREFIX}{len(labels) + 1}"] = revision.hypothesis_id
    return labels


def finding_shape_ready(revision: HypothesisRevision) -> bool:
    """Report whether a hypothesis carries the parts a finding is built from.

    This asks about shape only. A hypothesis still holding open edges has a shape a
    finding can be built from, so an unresolved status does not fail this.
    """
    return bool(
        revision.claim
        and len(revision.claim) >= 10
        and revision.candidate_cwe_ids
        and revision.evidence
        and revision.identity_established
    )


def awaits_classification(revision: HypothesisRevision) -> bool:
    """Report whether taxonomy comparison still has a question to answer about this.

    Shape is necessary but not sufficient. A refuted hypothesis is a settled answer:
    the evidence read this round contradicts its claim, so there is no weakness left
    for taxonomy to name. Offering it anyway asks the classifier which CWE a
    disproved claim is, and its only truthful replies are to invent a classification
    or to decline -- and declining on evidence it holds is what its own task forbids,
    which turns one refuted rival into a rejected answer and a lost candidate.
    """
    return finding_shape_ready(revision) and revision.evidence_status != "refuted"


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
