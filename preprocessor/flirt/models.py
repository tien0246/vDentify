"""Typed contracts shared by the FLIRT catalog, selector, and IDA adapter."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BinaryIdentity:
    platform: str
    architecture: str
    bitness: int
    file_format: str
    abi: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class SignatureCandidate:
    path: Path
    relative_path: str
    repository_commit: str
    sha256: str
    platform: str
    architecture: str
    bitness: int
    file_format: str
    abi: str
    library_family: str
    artifact: str
    package_version: str
    evidence_aliases: tuple[str, ...]


@dataclass(frozen=True, order=True)
class SignatureMatch:
    address: int
    name: str
    library_name: str


@dataclass(frozen=True)
class ProbeResult:
    candidate: SignatureCandidate
    matches: tuple[SignatureMatch, ...]

    @property
    def mapping(self) -> tuple[tuple[int, str], ...]:
        return tuple((match.address, match.name) for match in self.matches)


@dataclass(frozen=True)
class SignatureSelection:
    probe: ProbeResult
    reason: str
    confidence: int


@dataclass(frozen=True)
class FlirtApplication:
    candidate: SignatureCandidate
    probe_matches: tuple[SignatureMatch, ...]
    apply_matches: tuple[SignatureMatch, ...]
    selection_reason: str
    confidence: int
