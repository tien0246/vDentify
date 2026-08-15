"""ida-domain adapter for deterministic FLIRT probing and application."""

import json
import logging
import re
import subprocess
import sys
import tempfile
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
        msg = "IDA did not provide complete target metadata for FLIRT"
        raise RuntimeError(msg)
    platform, file_format, abi = _format_identity(metadata.format)

    modules = tuple(
        sorted(
            {
                normalize_evidence(module.name)
                for module in db.imports.get_all_modules()
                if module.name
            },
        ),
    )
    symbols = tuple(
        sorted(
            {
                normalize_evidence(imported.name)
                for imported in db.imports.get_all_imports()
                if imported.name
            },
        ),
    )
    strings = tuple(
        sorted(
            {
                normalized
                for value in db.strings.get_all()
                if (
                    normalized := normalize_evidence(bytes(value).decode("utf-8", errors="replace"))
                )
            },
        ),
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
        match for match in _reported_matches(file_info) if not _is_flair_placeholder(match.name)
    )


def _has_automatic_name(db, address: int) -> bool:
    # ida-domain exposes item flags but not IDA's dummy-name predicate. This single
    # low-level predicate preserves PDB/debug/user names without spelling IDA prefixes.
    import ida_bytes

    return bool(ida_bytes.has_dummy_name(db.bytes.get_flags_at(address)))


class _IdaSignatureSession:
    def __init__(
        self,
        db,
        probe_provider: Callable[[SignatureCandidate], tuple[SignatureMatch, ...]],
        automatic_name_predicate=_has_automatic_name,
    ) -> None:
        self.db = db
        self.probe_provider = probe_provider
        self.baseline_state = _function_state(db)
        self.baseline_name_state = _database_name_state(db)
        self.baseline_names = {address: state[1] for address, state in self.baseline_state.items()}
        self.protected_addresses = {
            address for address in self.baseline_names if not automatic_name_predicate(db, address)
        }
        self.claimed_addresses: set[int] = set()

    def probe(self, candidate: SignatureCandidate) -> ProbeResult:
        try:
            reported_matches = self.probe_provider(candidate)
        except Exception as error:
            msg = f"FLIRT probe failed for {candidate.relative_path}: {error}"
            raise RuntimeError(msg) from error
        if _function_state(self.db) != self.baseline_state:
            msg = (
                f"Isolated FLIRT probe modified the active function baseline: "
                f"{candidate.relative_path}"
            )
            raise RuntimeError(msg)
        if _database_name_state(self.db) != self.baseline_name_state:
            msg = (
                f"Isolated FLIRT probe modified the active name baseline: {candidate.relative_path}"
            )
            raise RuntimeError(msg)
        if self.db.signature_files.get_index(candidate.path) != -1:
            msg = (
                f"Isolated FLIRT probe modified the active signature state: "
                f"{candidate.relative_path}"
            )
            raise RuntimeError(msg)

        for match in reported_matches:
            if match.address not in self.baseline_names and not self.db.bytes.is_code_at(
                match.address,
            ):
                msg = (
                    f"FLIRT matched a non-code address {match.address:#x}: "
                    f"{candidate.relative_path}"
                )
                raise RuntimeError(msg)
            if match.address in self.protected_addresses:
                return ProbeResult(candidate, ())
        semantic_matches = tuple(
            match for match in reported_matches if not _is_flair_placeholder(match.name)
        )
        return ProbeResult(candidate, semantic_matches)

    def apply(self, selection) -> FlirtApplication:
        candidate = selection.probe.candidate
        try:
            results = self.db.signature_files.apply(candidate.path, probe_only=False)
        except Exception as error:
            msg = f"FLIRT apply failed for {candidate.relative_path}: {error}"
            raise RuntimeError(msg) from error
        if len(results) != 1:
            msg = (
                f"FLIRT apply returned {len(results)} results for one signature: "
                f"{candidate.relative_path}"
            )
            raise RuntimeError(msg)
        reported_matches = _reported_matches(results[0])
        for match in reported_matches:
            if (
                _is_flair_placeholder(match.name)
                and match.address not in self.protected_addresses
                and not self.db.names.delete(match.address)
            ):
                msg = (
                    f"Could not remove a non-semantic FLAIR placeholder at "
                    f"{match.address:#x}: {candidate.relative_path}"
                )
                raise RuntimeError(msg)
        apply_matches = tuple(
            match for match in reported_matches if not _is_flair_placeholder(match.name)
        )
        probe_matches = set(selection.probe.matches)
        if not set(apply_matches) <= probe_matches:
            msg = (
                f"FLIRT apply introduced mappings absent from its probe: {candidate.relative_path}"
            )
            raise RuntimeError(msg)
        missing_addresses = {match.address for match in probe_matches - set(apply_matches)}
        if not missing_addresses <= self.claimed_addresses:
            msg = f"FLIRT apply omitted unclaimed probed mappings: {candidate.relative_path}"
            raise RuntimeError(msg)
        current_state = _function_state(self.db)
        current_names = dict(_database_name_state(self.db))
        for address in self.protected_addresses:
            if current_state[address][1] != self.baseline_names[address]:
                msg = (
                    f"FLIRT overwrote a protected function name at {address:#x}: "
                    f"{candidate.relative_path}"
                )
                raise RuntimeError(msg)
        for match in apply_matches:
            if match.address not in current_names:
                msg = (
                    f"FLIRT did not persist a name at {match.address:#x}: {candidate.relative_path}"
                )
                raise RuntimeError(msg)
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


class _IsolatedSignatureProbe:
    """Probe signatures against a saved baseline without using IDA undo."""

    def __init__(self) -> None:
        self._temporary_directory: tempfile.TemporaryDirectory[str] | None = None
        self._database_path: Path | None = None

    def _prepare(self) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        if self._temporary_directory is not None and self._database_path is not None:
            return self._temporary_directory, self._database_path
        temporary_directory = tempfile.TemporaryDirectory(prefix="vdentify-flirt-probe-")
        database_path = Path(temporary_directory.name) / "baseline.i64"
        import ida_loader

        if not ida_loader.save_database(str(database_path), ida_loader.DBFL_COMP):
            temporary_directory.cleanup()
            msg = "Could not save the baseline IDA database for FLIRT probing"
            raise RuntimeError(msg)
        self._temporary_directory = temporary_directory
        self._database_path = database_path
        return temporary_directory, database_path

    def close(self) -> None:
        if self._temporary_directory is not None:
            self._temporary_directory.cleanup()
            self._temporary_directory = None
            self._database_path = None

    def probe(self, candidate: SignatureCandidate) -> tuple[SignatureMatch, ...]:
        temporary_directory, database_path = self._prepare()
        result_path = Path(temporary_directory.name) / "probe-result.json"
        result_path.unlink(missing_ok=True)
        command = [
            sys.executable,
            str(Path(__file__).with_name("flirt_probe.py")),
            "--database",
            str(database_path),
            "--signature",
            str(candidate.path),
            "--output",
            str(result_path),
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip()
            msg = f"FLIRT probe failed for {candidate.relative_path}: {detail}"
            raise RuntimeError(msg)
        try:
            payload = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            msg = f"FLIRT probe returned invalid output for {candidate.relative_path}: {error}"
            raise RuntimeError(msg) from error
        return tuple(
            SignatureMatch(
                address=match["address"],
                name=match["name"],
                library_name=match["library_name"],
            )
            for match in payload["matches"]
        )


def apply_custom_signatures(db, signature_root: Path) -> tuple[FlirtApplication, ...]:
    """Apply only target-compatible, collision-free catalog signatures."""
    candidates = load_catalog(signature_root)
    identity = _binary_identity(db)
    target_candidates = target_compatible_candidates(identity, candidates)
    isolated_probe = _IsolatedSignatureProbe()
    try:
        session = _IdaSignatureSession(db, isolated_probe.probe)
        selections = select_signatures(identity, target_candidates, session.probe)
    finally:
        isolated_probe.close()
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
