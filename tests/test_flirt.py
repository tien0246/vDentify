"""Deterministic custom FLIRT catalog and selection tests."""

from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from preprocessor.flirt.catalog import load_catalog
from preprocessor.flirt.integration import _IdaSignatureSession
from preprocessor.flirt.models import (
    BinaryIdentity,
    ProbeResult,
    SignatureCandidate,
    SignatureMatch,
    SignatureSelection,
)
from preprocessor.flirt.selector import select_signatures, target_compatible_candidates


def _candidate(
    tmp_path: Path,
    name: str,
    *,
    family: str = "OpenSSL",
    version: str = "1.2.3",
    architecture: str = "x86",
    bitness: int = 64,
) -> SignatureCandidate:
    path = tmp_path / name
    path.write_bytes(name.encode())
    return SignatureCandidate(
        path=path,
        relative_path=name,
        repository_commit="a" * 40,
        sha256=name,
        platform="unix",
        architecture=architecture,
        bitness=bitness,
        file_format="elf",
        abi="sysv",
        library_family=family,
        artifact="libssl",
        package_version=version,
        evidence_aliases=("libssl", "openssl"),
    )


def _identity(*evidence: str) -> BinaryIdentity:
    return BinaryIdentity("unix", "x86", 64, "elf", "sysv", evidence)


def _probe(candidate: SignatureCandidate, *matches: tuple[int, str]) -> ProbeResult:
    return ProbeResult(
        candidate,
        tuple(SignatureMatch(address, name, candidate.library_family) for address, name in matches),
    )


def test_catalog_parses_ubuntu_architecture_and_version(tmp_path):
    root = tmp_path / "signatures"
    signature = root / "ubuntu" / "OpenSSL" / "18.04" / "amd64"
    signature.mkdir(parents=True)
    (root / "REVISION").write_text("b" * 40, encoding="ascii")
    (signature / "libssl_1.1.0g-2ubuntu4_amd64.sig").write_bytes(b"signature")

    candidates = load_catalog(root)

    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.architecture == "x86"
    assert candidate.bitness == 64
    assert candidate.library_family == "OpenSSL"
    assert candidate.artifact == "libssl"
    assert candidate.package_version == "1.1.0g-2ubuntu4"
    assert candidate.repository_commit == "b" * 40


def test_exact_version_selects_one_effect_when_other_versions_conflict(tmp_path):
    exact = _candidate(tmp_path, "exact.sig", version="1.2.3")
    other = _candidate(tmp_path, "other.sig", version="1.2.4")
    results = {
        exact.path: _probe(exact, (0x1000, "parse")),
        other.path: _probe(other, (0x1000, "parse_other")),
    }

    selected = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (exact, other),
        lambda candidate: results[candidate.path],
    )

    assert len(selected) == 1
    assert selected[0].probe.candidate == exact
    assert selected[0].reason == "exact_version"
    assert selected[0].confidence == 100


def test_conflicting_versions_without_exact_evidence_are_rejected(tmp_path):
    first = _candidate(tmp_path, "first.sig", version="1.2.3")
    second = _candidate(tmp_path, "second.sig", version="1.2.4")
    results = {
        first.path: _probe(first, (0x1000, "parse")),
        second.path: _probe(second, (0x1000, "parse_other")),
    }

    selected = select_signatures(
        _identity("linked with OpenSSL"),
        (first, second),
        lambda candidate: results[candidate.path],
    )

    assert selected == ()


def test_equivalent_versions_select_deterministically(tmp_path):
    first = _candidate(tmp_path, "a.sig", version="1.2.3")
    second = _candidate(tmp_path, "b.sig", version="1.2.4")
    mapping = ((0x1000, "parse"), (0x2000, "cleanup"))

    selected = select_signatures(
        _identity("linked with OpenSSL"),
        (second, first),
        lambda candidate: _probe(candidate, *mapping),
    )

    assert len(selected) == 1
    assert selected[0].probe.candidate == first
    assert selected[0].reason == "effect_equivalent"
    assert selected[0].confidence == 80


def test_incompatible_candidate_is_not_probed(tmp_path):
    candidate = _candidate(tmp_path, "arm.sig", architecture="arm", bitness=32)

    def unexpected_probe(candidate: SignatureCandidate) -> ProbeResult:
        raise AssertionError(f"must not probe {candidate.relative_path}")

    assert select_signatures(_identity("OpenSSL"), (candidate,), unexpected_probe) == ()


def test_target_compatibility_is_separate_from_family_evidence(tmp_path):
    compatible = _candidate(tmp_path, "x86.sig")
    incompatible = _candidate(tmp_path, "arm.sig", architecture="arm", bitness=32)

    assert target_compatible_candidates(
        _identity("unrelated library"), (compatible, incompatible)
    ) == (compatible,)


def test_missing_family_evidence_leaves_binary_unchanged(tmp_path):
    candidate = _candidate(tmp_path, "openssl.sig")

    def unexpected_probe(candidate: SignatureCandidate) -> ProbeResult:
        raise AssertionError(f"must not probe {candidate.relative_path}")

    assert select_signatures(_identity("unrelated library"), (candidate,), unexpected_probe) == ()


def test_selection_is_stable_for_before_and_after_inputs(tmp_path):
    candidates = (
        _candidate(tmp_path, "a.sig", version="1.2.3"),
        _candidate(tmp_path, "b.sig", version="1.2.4"),
    )

    def run(identity: BinaryIdentity):
        return select_signatures(
            identity,
            candidates,
            lambda candidate: _probe(candidate, (0x1000, "parse")),
        )

    before = run(_identity("linked with OpenSSL"))
    after = run(_identity("linked with OpenSSL"))

    assert before == after


@dataclass
class _Function:
    start_ea: int
    end_ea: int


class _Functions:
    def __init__(self, names: dict[int, str]):
        self.names = names

    def get_all(self):
        return iter(_Function(address, address + 16) for address in sorted(self.names))

    def get_name(self, function: _Function) -> str:
        return self.names[function.start_ea]

    def get_flags(self, function: _Function):
        return SimpleNamespace(value=0)


class _Bytes:
    def __init__(self, protected: set[int]):
        self.protected = protected

    def has_user_name_at(self, address: int) -> bool:
        return address in self.protected


class _Names:
    def __init__(self, functions: _Functions):
        self.functions = functions

    def get_all(self):
        return iter(sorted(self.functions.names.items()))


class _SignatureFiles:
    def __init__(
        self,
        functions: _Functions,
        *,
        restore_probe: bool = True,
        fail: bool = False,
        apply_name: str = "recognized",
    ):
        self.functions = functions
        self.restore_probe = restore_probe
        self.fail = fail
        self.apply_name = apply_name

    def apply(self, path: Path, probe_only: bool):
        if self.fail:
            raise ValueError("malformed signature")
        original = dict(self.functions.names)
        name = "recognized" if probe_only else self.apply_name
        self.functions.names[0x1000] = name
        result = SimpleNamespace(
            functions=[SimpleNamespace(addr=0x1000, name=name, lib="library")]
        )
        if probe_only and self.restore_probe:
            self.functions.names.clear()
            self.functions.names.update(original)
        return [result]

    def get_index(self, path: Path) -> int:
        return -1


def _database(
    *,
    protected: set[int] | None = None,
    restore_probe: bool = True,
    fail: bool = False,
    apply_name: str = "recognized",
):
    functions = _Functions({0x1000: "sub_1000"})
    return SimpleNamespace(
        functions=functions,
        names=_Names(functions),
        bytes=_Bytes(protected or set()),
        signature_files=_SignatureFiles(
            functions,
            restore_probe=restore_probe,
            fail=fail,
            apply_name=apply_name,
        ),
    )


def test_probe_rejects_signature_that_would_overwrite_protected_name(tmp_path):
    candidate = _candidate(tmp_path, "protected.sig")
    session = _IdaSignatureSession(_database(protected={0x1000}))

    assert session.probe(candidate).matches == ()


def test_probe_fails_when_ida_does_not_restore_baseline(tmp_path):
    candidate = _candidate(tmp_path, "broken.sig")
    session = _IdaSignatureSession(_database(restore_probe=False))

    with pytest.raises(RuntimeError, match="did not restore"):
        session.probe(candidate)


def test_malformed_signature_fails_closed(tmp_path):
    candidate = _candidate(tmp_path, "malformed.sig")
    session = _IdaSignatureSession(_database(fail=True))

    with pytest.raises(RuntimeError, match="probe failed"):
        session.probe(candidate)


def test_apply_must_equal_probe_mapping(tmp_path):
    candidate = _candidate(tmp_path, "mismatch.sig")
    session = _IdaSignatureSession(_database(apply_name="different"))
    selection = SignatureSelection(session.probe(candidate), "exact_version", 100)

    with pytest.raises(RuntimeError, match="differs from probe"):
        session.apply(selection)


def test_binexport_is_generated_after_custom_flirt(monkeypatch, tmp_path):
    from preprocessor.flirt import integration

    events: list[str] = []
    applications = (SimpleNamespace(),)
    monkeypatch.setattr(
        integration,
        "apply_custom_signatures",
        lambda db, root: events.append("flirt") or applications,
    )

    result = integration.prepare_database_artifacts(
        SimpleNamespace(),
        tmp_path / "signatures",
        lambda: events.append("binexport"),
    )

    assert result == applications
    assert events == ["flirt", "binexport"]
