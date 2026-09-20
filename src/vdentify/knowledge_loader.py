"""Just-in-time reference retrieval for agent classification stages."""

from __future__ import annotations

from collections.abc import Iterable

from vdentify.cwe_taxonomy import (
    CweRecord,
    canonical_cwe_id,
    get_cwe_taxonomy,
)


def _sort_key(cwe_id: str) -> int:
    return int(cwe_id.removeprefix("CWE-"))


def _label(cwe_id: str, record: CweRecord | None) -> str:
    if record is None:
        return f"{cwe_id} — definition unavailable"
    return f"{cwe_id} — {record.name}"


def get_cwe_classification_scope(cwe_ids: Iterable[str]) -> frozenset[str]:
    """Return every taxonomy ID included by scoped hypothesis retrieval.

    The argument is read twice, so it is materialised first: passed a generator,
    the second pass saw an exhausted iterator and the consequence branch of the
    scope silently disappeared — the same call answering differently depending on
    whether the caller happened to hold a list.
    """
    taxonomy = get_cwe_taxonomy()
    proposed = list(cwe_ids)
    scope = set(taxonomy.classification_scope(set(proposed)))
    for cwe_id in proposed:
        for successor in taxonomy.consequences(cwe_id):
            scope.add(successor)
            scope.update(taxonomy.children(successor))
    return frozenset(scope)


def is_taxonomy_pillar(cwe_id: str) -> bool:
    """Whether a CWE is a Pillar, which groups the catalog rather than naming a flaw.

    One definition, because two stages act on it: the classification guardrail
    rejects a Pillar before it costs an evidence round, and the finding gate
    discards one that reaches it anyway.
    """
    return get_cwe_taxonomy().is_pillar(cwe_id)


def is_discouraged_taxonomy_mapping(cwe_id: str) -> bool:
    """Whether MITRE states this record must not classify a real weakness.

    One definition for the same two stages the Pillar rule serves: the
    classification guardrail refuses the record before it costs an evidence round,
    and the finding gate discards one that reaches it anyway.
    """
    return get_cwe_taxonomy().is_discouraged_mapping(cwe_id)


def most_specific_cwe_ids(cwe_ids: Iterable[str]) -> list[str]:
    """Return the proposed CWEs with ancestors of other proposals removed."""
    return get_cwe_taxonomy().most_specific(cwe_ids)


def mappable_cwe_ids(cwe_ids: Iterable[str]) -> list[str]:
    """Return proposals with unmappable records replaced by what may be chosen.

    The classification stage may only select from the records the investigation
    proposed, so a proposal MITRE forbids mapping to leaves it with nothing to
    choose. Across six archived attempts on one candidate the proposals were
    ``['CWE-20']`` five times and ``['CWE-119', 'CWE-20']`` once — both records
    Discouraged — and the expected CWE-787 never entered the scope at all. The
    stage was not choosing wrongly; it was never offered the answer.

    Substitution is not widening: it keeps a proposal on the branch the evidence
    named and moves it to the abstraction the catalog says is reportable. What
    the stage then has to justify is unchanged, and a record whose branch offers
    nothing mappable is left in place so the existing guardrail still refuses it
    rather than the proposal disappearing here.

    A Pillar is not substituted — one expands to 98 records, which would replace a
    single over-broad proposal with most of a family — and it is not dropped here
    either. Dropping it was tried, on the ground that a Pillar is never reportable
    and offering one only invites the refusal that re-runs the classification
    agent. But :func:`most_specific_cwe_ids`, which the caller applies next,
    already removes a Pillar that any other proposal descends from, and that is
    the shape the refusals were measured on. What a further drop removes is the
    remaining shape: a Pillar on a branch no other proposal reaches. There it is
    the only thing carrying that branch, and removing it takes the branch's whole
    scope with it — for ``['CWE-693', 'CWE-787']`` the 66 records under CWE-693,
    each then refused by the family gate as out of scope. That is the failure the
    substitution above exists to prevent, so the Pillar stays and the guardrail
    refuses a Pillar selection as before.
    """
    taxonomy = get_cwe_taxonomy()
    resolved: list[str] = []
    for cwe_id in cwe_ids:
        if not taxonomy.is_discouraged_mapping(cwe_id) or taxonomy.is_pillar(cwe_id):
            resolved.append(cwe_id)
            continue
        descendants = sorted(taxonomy.mappable_descendants(cwe_id))
        resolved.extend(descendants or [cwe_id])
    return resolved


def shares_cwe_family(cwe_id: str, proposed: Iterable[str]) -> bool:
    """Whether a chosen CWE sits under the same root family as a proposed one."""
    return get_cwe_taxonomy().shares_family(cwe_id, proposed)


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
        ancestors = sorted(
            (cwe_id for cwe_id in taxonomy.ancestors(candidate) if not taxonomy.is_pillar(cwe_id)),
            key=_sort_key,
        )
        related = sorted(
            (cwe_id for cwe_id in taxonomy.related(candidate) if not taxonomy.is_pillar(cwe_id)),
            key=_sort_key,
        )
        lines.extend(("", f"Candidate: {_label(candidate, record)}"))
        if record is not None and record.description:
            lines.append(f"Definition: {record.description}")
        if record is not None and record.abstraction:
            lines.append(f"Abstraction: {record.abstraction}")
        # MITRE states per record whether it may classify a real weakness. Showing it
        # is what lets the classifier tell a broad-but-usable record from one the
        # catalog says not to map to; abstraction alone does not, since CWE-119 is a
        # Class and Discouraged at the same time.
        if record is not None and record.mapping_usage:
            lines.append(f"MITRE mapping usage: {record.mapping_usage}")
        if ancestors:
            lines.append("Ancestor chain:")
            lines.extend(f"- {_label(item, taxonomy.record(item))}" for item in ancestors)
        consequences = sorted(
            (
                cwe_id
                for cwe_id in taxonomy.consequences(candidate)
                if not taxonomy.is_pillar(cwe_id) and cwe_id not in related
            ),
            key=_sort_key,
        )
        if consequences:
            lines.append("Weaknesses this record can lead to, and their specializations:")
            for item in consequences:
                lines.append(f"- {_label(item, taxonomy.record(item))}")
                lines.extend(
                    f"  - {_label(child, taxonomy.record(child))}"
                    for child in sorted(taxonomy.children(item), key=_sort_key)
                )
        if related:
            lines.append("Same-parent alternatives or direct children:")
            for item in related:
                lines.append(f"- {_label(item, taxonomy.record(item))}")
                # An alternative's specializations are selectable, so name them here.
                # Listing an alternative without them let the classifier see that a
                # neighbouring reading existed while hiding the record that actually
                # matched the evidence one level below it.
                lines.extend(
                    f"  - {_label(child, taxonomy.record(child))}"
                    for child in sorted(taxonomy.children(item), key=_sort_key)
                )

    # Every record named above is selectable, but only a proposed one carried a
    # definition; the rest were a bare title. The classifier is told to select on
    # "definition and abstraction", so a specialisation the investigation did not
    # propose had nothing to match on and never entered the comparison -- measured:
    # a heap-based overflow whose own claim named the realloc that allocated the
    # object was classified as the generic out-of-bounds write the investigation
    # had proposed, with the heap record absent from rejected_cwe_ids because it
    # was never considered. A Pillar and a discouraged record stay titles: the
    # classifier is forbidden to select either, so describing them would offer a
    # choice it must not make.
    taxonomy_scope = sorted(
        (
            cwe_id
            for cwe_id in get_cwe_classification_scope(candidates)
            if cwe_id not in candidates
            and not taxonomy.is_pillar(cwe_id)
            and not taxonomy.is_discouraged_mapping(cwe_id)
        ),
        key=_sort_key,
    )
    if taxonomy_scope:
        lines.extend(("", "OTHER SELECTABLE RECORDS IN THIS SCOPE"))
        for cwe_id in taxonomy_scope:
            record = taxonomy.record(cwe_id)
            lines.append(f"- {_label(cwe_id, record)}")
            if record is None:
                continue
            if record.description:
                lines.append(f"  Definition: {record.description}")
            if record.abstraction:
                lines.append(f"  Abstraction: {record.abstraction}")
            if record.mapping_usage:
                lines.append(f"  MITRE mapping usage: {record.mapping_usage}")

    lines.extend(
        (
            "",
            "COMPARISON QUESTIONS",
            "- Which candidate directly describes the violated invariant and causal operation?",
            "- Is a proposed child-specific distinction actually established by the evidence?",
            ("- Is a proposed parent necessary because the evidence cannot support a narrower "
            "claim?"),
            ("- Does any candidate name an impact rather than a weakness? Every record listed here "
            "is a weakness, so a record naming the erroneous operation itself is a classification "
            "of that weakness, not an impact."),
            ("- Among the records the evidence already supports, is one an ancestor of another? "
            "Abstraction orders a record against its own ancestors and descendants only, so prefer"
            " the descendant when its added distinction is established. Two records on different "
            "ancestor chains are not ordered by abstraction: choose between them on which "
            "invariant and operation the evidence establishes, not on which sounds more specific."),
            "- If the evidence cannot distinguish candidates, retain the uncertainty.",
        ),
    )
    return "\n".join(lines)
