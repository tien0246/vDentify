"""Deterministic acceptance policy for probed FLIRT signatures."""

from collections import defaultdict
from collections.abc import Callable, Iterable

from .catalog import normalize_evidence
from .models import BinaryIdentity, ProbeResult, SignatureCandidate, SignatureSelection


ProbeFunction = Callable[[SignatureCandidate], ProbeResult]


def _contains_token_sequence(evidence: str, alias: str) -> bool:
    evidence_tokens = evidence.split()
    alias_tokens = alias.split()
    width = len(alias_tokens)
    return any(
        evidence_tokens[index : index + width] == alias_tokens
        for index in range(len(evidence_tokens) - width + 1)
    )


def has_family_evidence(identity: BinaryIdentity, candidate: SignatureCandidate) -> bool:
    return any(
        _contains_token_sequence(normalize_evidence(evidence), alias)
        for evidence in identity.evidence
        for alias in candidate.evidence_aliases
    )


def has_exact_version_evidence(
    identity: BinaryIdentity,
    candidate: SignatureCandidate,
) -> bool:
    version = normalize_evidence(candidate.package_version)
    return bool(version) and any(
        _contains_token_sequence(normalize_evidence(evidence), version)
        for evidence in identity.evidence
    )


def compatible_candidates(
    identity: BinaryIdentity,
    candidates: Iterable[SignatureCandidate],
) -> tuple[SignatureCandidate, ...]:
    return tuple(
        candidate
        for candidate in target_compatible_candidates(identity, candidates)
        if has_family_evidence(identity, candidate)
    )


def target_compatible_candidates(
    identity: BinaryIdentity,
    candidates: Iterable[SignatureCandidate],
) -> tuple[SignatureCandidate, ...]:
    """Filter candidates by binary target properties, before library evidence."""
    return tuple(
        candidate
        for candidate in candidates
        if candidate.platform == identity.platform
        and candidate.architecture == identity.architecture
        and candidate.bitness == identity.bitness
        and candidate.file_format == identity.file_format
        and candidate.abi == identity.abi
    )


def _select_family(
    identity: BinaryIdentity,
    candidates: tuple[SignatureCandidate, ...],
    probe: ProbeFunction,
) -> SignatureSelection | None:
    exact_candidates = tuple(
        candidate
        for candidate in candidates
        if has_exact_version_evidence(identity, candidate)
    )
    probe_candidates = exact_candidates or candidates
    first: ProbeResult | None = None
    for candidate in probe_candidates:
        result = probe(candidate)
        if not result.matches:
            return None
        if first is None:
            first = result
        elif result.mapping != first.mapping:
            return None

    if first is None:
        return None
    if exact_candidates:
        return SignatureSelection(first, "exact_version", 100)
    return SignatureSelection(first, "effect_equivalent", 80)


def select_signatures(
    identity: BinaryIdentity,
    candidates: Iterable[SignatureCandidate],
    probe: ProbeFunction,
) -> tuple[SignatureSelection, ...]:
    """Probe every plausible candidate and select at most one per family."""
    grouped: dict[str, list[SignatureCandidate]] = defaultdict(list)
    for candidate in compatible_candidates(identity, candidates):
        grouped[normalize_evidence(candidate.library_family)].append(candidate)

    selections: list[SignatureSelection] = []
    for family in sorted(grouped):
        family_candidates = tuple(sorted(grouped[family], key=lambda c: c.relative_path))
        selection = _select_family(identity, family_candidates, probe)
        if selection is not None:
            selections.append(selection)

    addresses: dict[int, SignatureSelection] = {}
    rejected: set[str] = set()
    for selection in selections:
        family = normalize_evidence(selection.probe.candidate.library_family)
        for match in selection.probe.matches:
            previous = addresses.get(match.address)
            if previous is None:
                addresses[match.address] = selection
                continue
            rejected.add(family)
            rejected.add(normalize_evidence(previous.probe.candidate.library_family))

    return tuple(
        selection
        for selection in selections
        if normalize_evidence(selection.probe.candidate.library_family) not in rejected
    )
