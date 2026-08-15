"""Short model-facing labels for pipeline-owned identifiers.

An agent is never asked to author or copy an opaque identifier. A ``hypothesis_id``
is the leading 24 hex characters of a content digest and a ``change_id`` is a full
sha256: both are unreadable, and one wrong character is indistinguishable from a
different record. Those digests key the append-only hypothesis ledger, so a garbled
one either invents a second identity for one claim or resolves to nothing and drops
a finding that the evidence supported.

Every identifier an agent has to *name* is therefore presented as a short label —
``H1``, ``C2`` — enumerated in the same prompt that asks for it. A label is short
enough to copy reliably, and a wrong one falls outside the enumerated set instead of
looking like another record, so the task guardrail can reject it and re-prompt before
the round is spent. Resolution back to the digest happens here, in code.

This is the same rule :mod:`vdentify.agents.evidence_binding` applies to
``evidence_id``, which agents cite by ``(role, function)`` natural key rather than by
identifier. Labels cover the identifiers that have no natural key: a hypothesis is
identified by the text of a causal claim, and a semantic change unit by a normalized
edit shape, neither of which an agent can restate exactly.

Lives in the schemas package because the label patterns are part of the model
contract that :mod:`vdentify.schemas.models` declares.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from vdentify.schemas.models import HypothesisRevision, SemanticChangeUnit

HYPOTHESIS_LABEL_PREFIX = "H"
CHANGE_LABEL_PREFIX = "C"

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

CHANGE_LABEL_PATTERN = r"^C[1-9][0-9]*$"
"""Pattern for a semantic change label."""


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


def classifiable(revision: HypothesisRevision) -> bool:
    """Whether a finding classified from this claim can survive the finding gate.

    The gate keeps a finding only when its hypothesis cites evidence, names an
    exploitation primitive, and carries at least two ordered causal steps. Offering the
    classifier a label for a claim missing any of those invites a finding the gate then
    discards, which costs the whole candidate. The label set is closed, so filtering on
    this predicate means the incomplete claim cannot be named at all.
    """
    from vdentify.schemas.models import CAUSAL_CHAIN_MIN_STEPS

    return bool(
        revision.evidence_ids
        and revision.exploitation_primitive
        and len(revision.causal_chain) >= CAUSAL_CHAIN_MIN_STEPS,
    )


def change_labels(units: Sequence[SemanticChangeUnit]) -> dict[str, str]:
    """Map ``C<n>`` to each semantic change unit the candidate carries."""
    labels: dict[str, str] = {}
    seen: set[str] = set()
    for unit in units:
        if unit.change_id in seen:
            continue
        seen.add(unit.change_id)
        labels[f"{CHANGE_LABEL_PREFIX}{len(labels) + 1}"] = unit.change_id
    return labels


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
