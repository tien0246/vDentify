"""Typed contracts for deterministic native symbol enrichment."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BinaryIdentity:
    platform: str
    architecture: str
    bitness: int
    file_format: str
    abi: str
    imported_modules: tuple[str, ...]
    imported_symbols: tuple[str, ...]
    strings: tuple[str, ...]


@dataclass(frozen=True)
class SignatureTarget:
    platforms: tuple[str, ...]
    architectures: tuple[str, ...]
    bitnesses: tuple[int, ...]
    file_formats: tuple[str, ...]
    abis: tuple[str, ...]

    def supports(self, identity: BinaryIdentity) -> bool:
        return (
            identity.platform in self.platforms
            and identity.architecture in self.architectures
            and identity.bitness in self.bitnesses
            and identity.file_format in self.file_formats
            and identity.abi in self.abis
        )


@dataclass(frozen=True)
class SignatureLibrary:
    family: str
    artifact: str
    version: str
    target_scope: str
    symbol_markers: tuple[str, ...]
    string_markers: tuple[str, ...]


@dataclass(frozen=True)
class SignatureSource:
    name: str
    url: str
    revision: str
    license: str
    build: str


@dataclass(frozen=True)
class SignatureCandidate:
    identifier: str
    path: Path
    relative_path: str
    sha256: str
    target: SignatureTarget
    library: SignatureLibrary
    source: SignatureSource

    @property
    def repository_commit(self) -> str:
        return self.source.revision

    @property
    def library_family(self) -> str:
        return self.library.family

    @property
    def artifact(self) -> str:
        return self.library.artifact

    @property
    def package_version(self) -> str:
        return self.library.version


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
    function_matches: tuple[SignatureMatch, ...]
    selection_reason: str
    confidence: int
