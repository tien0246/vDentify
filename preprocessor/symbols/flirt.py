"""ida-domain adapter for deterministic FLIRT probing and application."""

import logging
import re
from collections.abc import Callable
from pathlib import Path

from .catalog import load_catalog, normalize_evidence
from .models import BinaryIdentity, FlirtApplication, ProbeResult, SignatureCandidate, SignatureMatch
from .selector import select_signatures, target_compatible_candidates


logger = logging.getLogger(__name__)


def _canonical_architecture(value: str) -> str:
    architecture = normalize_evidence(value)
    if architecture in {"metapc", "pc", "x86", "x86 64"}:
        return "x86"
    if architecture.startswith("arm"):
        return "arm"
    return architecture


def _format_identity(value: str) -> tuple[str, str, str]:
    normalized = normalize_evidence(value)
    tokens = normalized.split()
    if any(token.startswith("elf") for token in tokens):
        return "linux", "elf", "sysv"
    if "portable executable" in normalized or "pe" in tokens:
        return "windows", "pe", "msvc"
    if "mach o" in normalized:
        return "macos", "macho", "darwin"
    return "unknown", normalized, "unknown"


def _binary_identity(db) -> BinaryIdentity:
    metadata = db.metadata
    if metadata.architecture is None or metadata.bitness is None or metadata.format is None:
        raise RuntimeError("IDA did not provide complete target metadata for FLIRT")
    platform, file_format, abi = _format_identity(metadata.format)

    modules = tuple(
        sorted(
            {
                normalize_evidence(module.name)
                for module in db.imports.get_all_modules()
                if module.name
            }
        )
    )
    symbols = tuple(
        sorted(
            {
                normalize_evidence(imported.name)
                for imported in db.imports.get_all_imports()
                if imported.name
            }
        )
    )
    strings = tuple(
        sorted(
            {
                normalized
                for value in db.strings.get_all()
                if (normalized := normalize_evidence(bytes(value).decode("utf-8", errors="replace")))
            }
        )
    )
    return BinaryIdentity(
        platform=platform,
        architecture=_canonical_architecture(metadata.architecture),
        bitness=metadata.bitness,
        file_format=file_format,
        abi=abi,
        imported_modules=modules,
        imported_symbols=symbols,
        strings=strings,
    )


def _database_name_state(db) -> tuple[tuple[int, str], ...]:
    return tuple(db.names.get_all())


def _function_state(db) -> dict[int, tuple[int, str, int]]:
    return {
        function.start_ea: (
            function.end_ea,
            db.functions.get_name(function),
            db.functions.get_flags(function).value,
        )
        for function in db.functions.get_all()
    }


def _reported_matches(file_info) -> tuple[SignatureMatch, ...]:
    matches = {
        (match.addr, match.name): SignatureMatch(match.addr, match.name, match.lib)
        for match in file_info.functions
        if match.name is not None and match.lib is not None
    }
    return tuple(sorted(matches.values()))


def _is_flair_placeholder(name: str) -> bool:
    # FLAIR uses this reserved name when a recognized module entry has no public
    # symbol. It is not semantic evidence and must not replace IDA's auto-name.
    return re.fullmatch(r"unknown_libname(?:_\d+)?", name) is not None


def _matches(file_info) -> tuple[SignatureMatch, ...]:
    return tuple(
        match
        for match in _reported_matches(file_info)
        if not _is_flair_placeholder(match.name)
    )


def _has_automatic_name(db, address: int) -> bool:
    # ida-domain exposes item flags but not IDA's dummy-name predicate. This single
    # low-level predicate preserves PDB/debug/user names without spelling IDA prefixes.
    import ida_bytes

    return ida_bytes.has_dummy_name(db.bytes.get_flags_at(address))


class _IdaSignatureSession:
    def __init__(self, db, automatic_name_predicate=_has_automatic_name):
        self.db = db
        self.baseline_state = _function_state(db)
        self.baseline_name_state = _database_name_state(db)
        self.baseline_names = {
            address: state[1] for address, state in self.baseline_state.items()
        }
        self.protected_addresses = {
            address
            for address in self.baseline_names
            if not automatic_name_predicate(db, address)
        }
        self.claimed_addresses: set[int] = set()

    def probe(self, candidate: SignatureCandidate) -> ProbeResult:
        try:
            results = self.db.signature_files.apply(candidate.path, probe_only=True)
        except Exception as error:
            raise RuntimeError(
                f"FLIRT probe failed for {candidate.relative_path}: {error}"
            ) from error
        if len(results) != 1:
            raise RuntimeError(
                f"FLIRT probe returned {len(results)} results for one signature: "
                f"{candidate.relative_path}"
            )
        if _function_state(self.db) != self.baseline_state:
            raise RuntimeError(
                f"FLIRT probe did not restore the function baseline: {candidate.relative_path}"
            )
        if _database_name_state(self.db) != self.baseline_name_state:
            raise RuntimeError(
                f"FLIRT probe did not restore the name baseline: {candidate.relative_path}"
            )
        if self.db.signature_files.get_index(candidate.path) != -1:
            raise RuntimeError(
                f"FLIRT probe left the signature applied: {candidate.relative_path}"
            )

        reported_matches = _reported_matches(results[0])
        for match in reported_matches:
            if (
                match.address not in self.baseline_names
                and not self.db.bytes.is_code_at(match.address)
            ):
                raise RuntimeError(
                    f"FLIRT matched a non-code address {match.address:#x}: "
                    f"{candidate.relative_path}"
                )
            if match.address in self.protected_addresses:
                return ProbeResult(candidate, ())
        semantic_matches = tuple(
            match
            for match in reported_matches
            if not _is_flair_placeholder(match.name)
        )
        return ProbeResult(candidate, semantic_matches)

    def apply(self, selection) -> FlirtApplication:
        candidate = selection.probe.candidate
        try:
            results = self.db.signature_files.apply(candidate.path, probe_only=False)
        except Exception as error:
            raise RuntimeError(
                f"FLIRT apply failed for {candidate.relative_path}: {error}"
            ) from error
        if len(results) != 1:
            raise RuntimeError(
                f"FLIRT apply returned {len(results)} results for one signature: "
                f"{candidate.relative_path}"
            )
        reported_matches = _reported_matches(results[0])
        for match in reported_matches:
            if (
                _is_flair_placeholder(match.name)
                and match.address not in self.protected_addresses
                and not self.db.names.delete(match.address)
            ):
                raise RuntimeError(
                    f"Could not remove a non-semantic FLAIR placeholder at "
                    f"{match.address:#x}: {candidate.relative_path}"
                )
        apply_matches = tuple(
            match for match in reported_matches if not _is_flair_placeholder(match.name)
        )
        probe_matches = set(selection.probe.matches)
        if not set(apply_matches) <= probe_matches:
            raise RuntimeError(
                f"FLIRT apply introduced mappings absent from its probe: "
                f"{candidate.relative_path}"
            )
        missing_addresses = {
            match.address for match in probe_matches - set(apply_matches)
        }
        if not missing_addresses <= self.claimed_addresses:
            raise RuntimeError(
                f"FLIRT apply omitted unclaimed probed mappings: {candidate.relative_path}"
            )
        current_state = _function_state(self.db)
        current_names = dict(_database_name_state(self.db))
        for address in self.protected_addresses:
            if current_state[address][1] != self.baseline_names[address]:
                raise RuntimeError(
                    f"FLIRT overwrote a protected function name at {address:#x}: "
                    f"{candidate.relative_path}"
                )
        for match in apply_matches:
            if match.address not in current_names:
                raise RuntimeError(
                    f"FLIRT did not persist a name at {match.address:#x}: "
                    f"{candidate.relative_path}"
                )
        function_matches = tuple(
            SignatureMatch(match.address, current_state[match.address][1], match.library_name)
            for match in apply_matches
            if match.address in current_state and match.address not in self.claimed_addresses
        )
        self.claimed_addresses.update(match.address for match in apply_matches)
        return FlirtApplication(
            candidate=candidate,
            probe_matches=selection.probe.matches,
            apply_matches=apply_matches,
            function_matches=function_matches,
            selection_reason=selection.reason,
            confidence=selection.confidence,
        )


def apply_custom_signatures(db, signature_root: Path) -> tuple[FlirtApplication, ...]:
    """Apply only target-compatible, collision-free catalog signatures."""
    candidates = load_catalog(signature_root)
    identity = _binary_identity(db)
    target_candidates = target_compatible_candidates(identity, candidates)
    session = _IdaSignatureSession(db)
    selections = select_signatures(identity, target_candidates, session.probe)
    applications = tuple(session.apply(selection) for selection in selections)
    for application in applications:
        candidate = application.candidate
        logger.info(
            "Applied custom FLIRT signature %s: library=%s, artifact=%s, "
            "version=%s, matches=%d, function_matches=%d, reason=%s, confidence=%d",
            candidate.relative_path,
            candidate.library_family,
            candidate.artifact,
            candidate.package_version,
            len(application.apply_matches),
            len(application.function_matches),
            application.selection_reason,
            application.confidence,
        )
    logger.info(
        "Applied %d custom FLIRT signatures: target=%s/%s-bit %s, "
        "%d target-compatible, %d catalog entries",
        len(applications),
        identity.architecture,
        identity.bitness,
        identity.file_format,
        len(target_candidates),
        len(candidates),
    )
    return applications


def prepare_database_artifacts(
    db,
    signature_root: Path,
    artifact_writer: Callable[[], None],
) -> tuple[FlirtApplication, ...]:
    """Apply accepted names before creating BinExport and downstream artifacts."""
    applications = apply_custom_signatures(db, signature_root)
    artifact_writer()
    return applications
