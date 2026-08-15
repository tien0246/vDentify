"""Deterministic, fail-closed acceptance policy for FLIRT signatures."""

from collections import defaultdict
from collections.abc import Callable, Iterable

from .catalog import normalize_evidence
from .models import BinaryIdentity, ProbeResult, SignatureCandidate, SignatureSelection

ProbeFunction = Callable[[SignatureCandidate], ProbeResult]
MINIMUM_SIGNATURE_FUNCTION_MATCHES = 10


def _artifact_identity(value: str) -> str:
    tokens = normalize_evidence(value).split()
    if tokens and tokens[-1] in {"a", "lib", "archive"}:
        tokens.pop()
    return " ".join(tokens)


def target_compatible_candidates(
    identity: BinaryIdentity,
    candidates: Iterable[SignatureCandidate],
) -> tuple[SignatureCandidate, ...]:
    return tuple(candidate for candidate in candidates if candidate.target.supports(identity))


def has_library_evidence(identity: BinaryIdentity, candidate: SignatureCandidate) -> bool:
    version = normalize_evidence(candidate.library.version)
    imported = {
        normalize_evidence(value)
        for value in (*identity.imported_modules, *identity.imported_symbols)
    }
    strings = tuple(normalize_evidence(value) for value in identity.strings)
    symbol_markers = {
        marker
        for value in candidate.library.symbol_markers
        if (marker := normalize_evidence(value)) != version
    }
    string_markers = tuple(
        marker
        for value in candidate.library.string_markers
        if (marker := normalize_evidence(value)) != version
    )
    return bool(imported & symbol_markers) or any(
        marker in value for marker in string_markers for value in strings
    )


def has_exact_version_evidence(
    identity: BinaryIdentity,
    candidate: SignatureCandidate,
) -> bool:
    version = normalize_evidence(candidate.library.version)
    if version in {"", "unknown"}:
        return False
    family_markers = {
        normalize_evidence(candidate.library.family),
        *(
            normalize_evidence(value)
            for value in (
                *candidate.library.symbol_markers,
                *candidate.library.string_markers,
            )
            if normalize_evidence(value) != version
        ),
    }
    for value in identity.strings:
        normalized = normalize_evidence(value)
        if normalized == version:
            return True
        if version in normalized and any(
            marker in normalized for marker in family_markers
        ):
            return True
    return False


def _dominant_probe(results: tuple[ProbeResult, ...]) -> ProbeResult | None:
    """Return the sole mapping that contains every alternative mapping."""
    mappings = {result: frozenset(result.mapping) for result in results}
    dominant = tuple(
        result
        for result, mapping in mappings.items()
        if all(other <= mapping for other in mappings.values())
    )
    if not dominant:
        return None
    return min(dominant, key=lambda result: result.candidate.identifier)


def _has_name_conflict(results: tuple[ProbeResult, ...]) -> bool:
    names_by_address: dict[int, set[str]] = defaultdict(set)
    for result in results:
        for match in result.matches:
            names_by_address[match.address].add(match.name)
    return any(len(names) > 1 for names in names_by_address.values())


def _select_artifact(
    identity: BinaryIdentity,
    candidates: tuple[SignatureCandidate, ...],
    probe: ProbeFunction,
) -> SignatureSelection | None:
    exact_candidates = tuple(
        candidate
        for candidate in candidates
        if has_exact_version_evidence(identity, candidate)
    )
    candidates_to_probe = exact_candidates or candidates
    results = tuple(
        result
        for candidate in candidates_to_probe
        if len((result := probe(candidate)).matches)
        >= MINIMUM_SIGNATURE_FUNCTION_MATCHES
    )
    if not results:
        return None

    if _has_name_conflict(results):
        return None
    selected = _dominant_probe(results)
    if selected is None:
        return None
    if exact_candidates:
        return SignatureSelection(selected, "exact_version", 100)
    return SignatureSelection(selected, "library_evidence_and_probe", 90)


def _application_order(
    selections: tuple[SignatureSelection, ...],
) -> tuple[SignatureSelection, ...]:
    return tuple(
        sorted(
            selections,
            key=lambda item: (-item.confidence, item.probe.candidate.identifier),
        ),
    )


def select_signatures(
    identity: BinaryIdentity,
    candidates: Iterable[SignatureCandidate],
    probe: ProbeFunction,
) -> tuple[SignatureSelection, ...]:
    """Probe target-compatible files and select only unambiguous mappings."""
    grouped: dict[tuple[str, str], list[SignatureCandidate]] = defaultdict(list)
    compatible = target_compatible_candidates(identity, candidates)
    evidenced = (
        candidate
        for candidate in compatible
        if has_library_evidence(identity, candidate)
    )
    for candidate in evidenced:
        key = (
            normalize_evidence(candidate.library.family),
            _artifact_identity(candidate.library.artifact),
        )
        grouped[key].append(candidate)

    selections: list[SignatureSelection] = []
    for library_artifact in sorted(grouped):
        candidates_for_artifact = tuple(
            sorted(grouped[library_artifact], key=lambda item: item.identifier),
        )
        selection = _select_artifact(identity, candidates_for_artifact, probe)
        if selection is not None:
            selections.append(selection)
    return _application_order(tuple(selections))
