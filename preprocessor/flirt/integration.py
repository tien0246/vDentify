"""ida-domain adapter for deterministic custom FLIRT application."""

import logging
from collections.abc import Callable
from pathlib import Path

from .catalog import load_catalog, normalize_evidence
from .models import (
    BinaryIdentity,
    FlirtApplication,
    ProbeResult,
    SignatureCandidate,
    SignatureMatch,
)
from .selector import compatible_candidates, select_signatures, target_compatible_candidates


logger = logging.getLogger(__name__)


def _canonical_architecture(value: str) -> str:
    architecture = normalize_evidence(value)
    if architecture in {"metapc", "pc", "x86", "x86 64"}:
        return "x86"
    if architecture.startswith("arm"):
        return "arm"
    if architecture.startswith("ppc") or architecture.startswith("powerpc"):
        return "powerpc"
    return architecture


def _format_identity(value: str) -> tuple[str, str, str]:
    normalized = normalize_evidence(value)
    if "elf" in normalized.split():
        return "unix", "elf", "sysv"
    if "portable executable" in normalized or " pe " in f" {normalized} ":
        return "windows", "pe", "msvc"
    return "unknown", normalized, "unknown"


def _binary_identity(db) -> BinaryIdentity:
    metadata = db.metadata
    if metadata.architecture is None or metadata.bitness is None or metadata.format is None:
        raise RuntimeError("IDA did not provide complete architecture metadata for FLIRT")
    platform, file_format, abi = _format_identity(metadata.format)

    evidence = {
        normalize_evidence(module.name) for module in db.imports.get_all_modules()
    }
    evidence.update(
        normalize_evidence(imported.name)
        for imported in db.imports.get_all_imports()
        if imported.name is not None
    )
    for string in db.strings.get_all():
        value = bytes(string).decode("utf-8", errors="replace")
        normalized = normalize_evidence(value)
        if normalized:
            evidence.add(normalized)

    return BinaryIdentity(
        platform=platform,
        architecture=_canonical_architecture(metadata.architecture),
        bitness=metadata.bitness,
        file_format=file_format,
        abi=abi,
        evidence=tuple(sorted(evidence)),
    )


def _database_name_state(db) -> tuple[tuple[int, str], ...]:
    return tuple(db.names.get_all())


def _function_state(db) -> dict[int, tuple[int, str, int]]:
    state: dict[int, tuple[int, str, int]] = {}
    for function in db.functions.get_all():
        state[function.start_ea] = (
            function.end_ea,
            db.functions.get_name(function),
            db.functions.get_flags(function).value,
        )
    return state


def _matches(file_info) -> tuple[SignatureMatch, ...]:
    matches = {
        (match.addr, match.name): SignatureMatch(match.addr, match.name, match.lib)
        for match in file_info.functions
    }
    return tuple(sorted(matches.values()))


class _IdaSignatureSession:
    def __init__(self, db):
        self.db = db
        self.baseline_state = _function_state(db)
        self.baseline_name_state = _database_name_state(db)
        self.baseline_names = {
            address: state[1] for address, state in self.baseline_state.items()
        }
        self.protected_addresses = {
            address
            for address in self.baseline_names
            if db.bytes.has_user_name_at(address)
        }

    def probe(self, candidate: SignatureCandidate) -> ProbeResult:
        try:
            results = self.db.signature_files.apply(candidate.path, probe_only=True)
        except Exception as error:
            raise RuntimeError(f"FLIRT probe failed for {candidate.relative_path}: {error}") from error
        if len(results) != 1:
            raise RuntimeError(
                f"FLIRT probe returned {len(results)} results for one signature: "
                f"{candidate.relative_path}"
            )
        if _function_state(self.db) != self.baseline_state:
            raise RuntimeError(
                f"FLIRT probe did not restore the IDA name baseline: {candidate.relative_path}"
            )
        if _database_name_state(self.db) != self.baseline_name_state:
            raise RuntimeError(
                f"FLIRT probe did not restore the complete IDA name list: "
                f"{candidate.relative_path}"
            )
        if self.db.signature_files.get_index(candidate.path) != -1:
            raise RuntimeError(
                f"FLIRT probe left the signature applied: {candidate.relative_path}"
            )

        matches = _matches(results[0])
        for match in matches:
            if match.address not in self.baseline_names:
                raise RuntimeError(
                    f"FLIRT matched a non-function address {match.address:#x}: "
                    f"{candidate.relative_path}"
                )
            if match.address in self.protected_addresses:
                return ProbeResult(candidate, ())
        return ProbeResult(candidate, matches)

    def apply(self, selection) -> FlirtApplication:
        candidate = selection.probe.candidate
        try:
            results = self.db.signature_files.apply(candidate.path, probe_only=False)
        except Exception as error:
            raise RuntimeError(f"FLIRT apply failed for {candidate.relative_path}: {error}") from error
        if len(results) != 1:
            raise RuntimeError(
                f"FLIRT apply returned {len(results)} results for one signature: "
                f"{candidate.relative_path}"
            )
        apply_matches = _matches(results[0])
        if apply_matches != selection.probe.matches:
            raise RuntimeError(
                f"FLIRT apply mapping differs from probe mapping: {candidate.relative_path}"
            )
        current_state = _function_state(self.db)
        for address in self.protected_addresses:
            if current_state[address][1] != self.baseline_names[address]:
                raise RuntimeError(
                    f"FLIRT apply overwrote a protected function name at {address:#x}: "
                    f"{candidate.relative_path}"
                )
        for match in apply_matches:
            if current_state[match.address][1] != match.name:
                raise RuntimeError(
                    f"FLIRT apply did not persist the probed name at {match.address:#x}: "
                    f"{candidate.relative_path}"
                )
        return FlirtApplication(
            candidate=candidate,
            probe_matches=selection.probe.matches,
            apply_matches=apply_matches,
            selection_reason=selection.reason,
            confidence=selection.confidence,
        )


def apply_custom_signatures(db, signature_root: Path) -> tuple[FlirtApplication, ...]:
    """Select and apply custom signatures, returning complete provenance."""
    candidates = load_catalog(signature_root)
    identity = _binary_identity(db)
    target_candidates = target_compatible_candidates(identity, candidates)
    evidenced_candidates = compatible_candidates(identity, target_candidates)
    session = _IdaSignatureSession(db)
    selections = select_signatures(identity, evidenced_candidates, session.probe)
    applications = tuple(session.apply(selection) for selection in selections)
    logger.info(
        "Applied %d custom FLIRT signature families: target=%s/%s-bit %s, "
        "%d family-evidenced candidates, %d target-compatible candidates, "
        "%d catalog candidates",
        len(applications),
        identity.architecture,
        identity.bitness,
        identity.file_format,
        len(evidenced_candidates),
        len(target_candidates),
        len(candidates),
    )
    return applications


def prepare_database_artifacts(
    db,
    signature_root: Path,
    artifact_writer: Callable[[], None],
) -> tuple[FlirtApplication, ...]:
    """Apply accepted names before invoking a database artifact writer."""
    applications = apply_custom_signatures(db, signature_root)
    artifact_writer()
    return applications
