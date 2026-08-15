"""Deterministic native-symbol catalog and FLIRT selection tests."""

import json
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from preprocessor.symbols.catalog import file_sha256, load_catalog
from preprocessor.symbols.flirt import (
    _IdaSignatureSession,
    _IsolatedSignatureProbe,
    _matches,
)
from preprocessor.symbols.models import (
    BinaryIdentity,
    FlirtApplication,
    ProbeResult,
    SignatureCandidate,
    SignatureLibrary,
    SignatureMatch,
    SignatureSelection,
    SignatureSource,
    SignatureTarget,
)
from preprocessor.symbols.pdb import MICROSOFT_PUBLIC_SYMBOL_SERVER, pdb_symbol_environment
from preprocessor.symbols.selector import select_signatures, target_compatible_candidates


def _candidate(
    tmp_path: Path,
    name: str,
    *,
    family: str = "OpenSSL",
    version: str = "1.2.3",
    artifact: str = "libssl",
    architecture: str = "x86",
    bitness: int = 64,
) -> SignatureCandidate:
    path = tmp_path / name
    path.write_bytes(name.encode())
    return SignatureCandidate(
        identifier=name,
        path=path,
        relative_path=name,
        sha256=file_sha256(path),
        target=SignatureTarget(
            platforms=("linux",),
            architectures=(architecture,),
            bitnesses=(bitness,),
            file_formats=("elf",),
            abis=("sysv",),
        ),
        library=SignatureLibrary(
            family=family,
            artifact=artifact,
            version=version,
            target_scope="portable",
            symbol_markers=("libssl", "openssl"),
            string_markers=("openssl",),
        ),
        source=SignatureSource("source", "https://example.test", "rev", "MIT", "test"),
    )


def _identity(*strings: str) -> BinaryIdentity:
    return BinaryIdentity("linux", "x86", 64, "elf", "sysv", (), (), strings)


def _probe(candidate: SignatureCandidate, *matches: tuple[int, str]) -> ProbeResult:
    return ProbeResult(
        candidate,
        tuple(
            SignatureMatch(address, name, candidate.library_family)
            for address, name in matches
        ),
    )


def _accepted_probe(
    candidate: SignatureCandidate,
    *matches: tuple[int, str],
) -> ProbeResult:
    padded_matches = list(matches)
    padded_matches.extend(
        (0x100000 + index * 0x10, f"fixture_{index}")
        for index in range(len(padded_matches), 10)
    )
    return _probe(candidate, *padded_matches)


def _catalog_entry(root: Path, signature: Path) -> dict[str, object]:
    return {
        "id": "test:signature",
        "path": signature.relative_to(root).as_posix(),
        "sha256": file_sha256(signature),
        "target": {
            "platforms": ["windows"],
            "architectures": ["x86"],
            "bitnesses": [32, 64],
            "file_formats": ["pe"],
            "abis": ["msvc"],
        },
        "library": {
            "family": "runtime",
            "artifact": "runtime.a",
            "version": "1.0",
            "symbol_markers": ["runtime"],
            "string_markers": [],
        },
        "source": {
            "name": "fixture",
            "url": "https://example.test/source",
            "revision": "v1",
            "license": "MIT",
            "build": "fixture build",
        },
    }


def _matrix_entries(root: Path) -> list[dict[str, object]]:
    targets = (
        ("linux", "arm", "arm64", "elf", "sysv"),
        ("linux", "x86", "x86_64", "elf", "sysv"),
        ("windows", "arm", "arm64", "pe", "msvc"),
        ("windows", "x86", "x86_64", "pe", "msvc"),
    )
    entries: list[dict[str, object]] = []
    for platform, architecture, architecture_dir, file_format, abi in targets:
        signature = (
            root
            / "files"
            / "runtime"
            / "1.0"
            / platform
            / architecture_dir
            / "runtime.sig"
        )
        signature.parent.mkdir(parents=True, exist_ok=True)
        signature.write_bytes(f"{platform}-{architecture}".encode())
        entry = _catalog_entry(root, signature)
        entry["id"] = f"test:{platform}:{architecture}"
        entry["target"] = {
            "platforms": [platform],
            "architectures": [architecture],
            "bitnesses": [64],
            "file_formats": [file_format],
            "abis": [abi],
        }
        entries.append(entry)
    return entries


def _write_catalog(root: Path, entries: list[dict[str, object]]) -> None:
    (root / "catalog.json").write_text(
        json.dumps({"schema_version": 1, "entries": entries}),
        encoding="utf-8",
    )


def test_catalog_uses_explicit_windows_target_metadata(tmp_path):
    root = tmp_path / "signatures"
    _write_catalog(root, _matrix_entries(root))

    candidate = next(
        item
        for item in load_catalog(root)
        if item.target.platforms == ("windows",)
        and item.target.architectures == ("x86",)
    )

    assert candidate.target.platforms == ("windows",)
    assert candidate.target.bitnesses == (64,)
    assert candidate.library_family == "runtime"
    assert candidate.source.license == "MIT"


def test_catalog_rejects_checksum_mismatch(tmp_path):
    root = tmp_path / "signatures"
    entries = _matrix_entries(root)
    entries[0]["sha256"] = "0" * 64
    _write_catalog(root, entries)

    with pytest.raises(ValueError, match="checksum mismatch"):
        load_catalog(root)


def test_catalog_rejects_unlisted_signature(tmp_path):
    root = tmp_path / "signatures"
    unlisted = root / "files" / "unlisted.sig"
    entries = _matrix_entries(root)
    unlisted.write_bytes(b"unlisted")
    _write_catalog(root, entries)

    with pytest.raises(ValueError, match="inventory mismatch"):
        load_catalog(root)


def test_catalog_rejects_unsupported_architecture(tmp_path):
    root = tmp_path / "signatures"
    entries = _matrix_entries(root)
    entries[0]["target"]["architectures"] = ["unsupported"]
    _write_catalog(root, entries)

    with pytest.raises(ValueError, match="unsupported target architectures"):
        load_catalog(root)


def test_catalog_rejects_incomplete_target_matrix(tmp_path):
    root = tmp_path / "signatures"
    entries = _matrix_entries(root)
    missing = entries.pop()
    Path(root / str(missing["path"])).unlink()
    _write_catalog(root, entries)

    with pytest.raises(ValueError, match="Incomplete signature target matrix"):
        load_catalog(root)


def test_catalog_accepts_complete_linux_system_library_matrix(tmp_path):
    root = tmp_path / "signatures"
    entries = _matrix_entries(root)
    linux_entries = []
    for entry in entries:
        if entry["target"]["platforms"] == ["linux"]:
            entry["library"]["target_scope"] = "linux"
            linux_entries.append(entry)
        else:
            Path(root / str(entry["path"])).unlink()
    _write_catalog(root, linux_entries)

    candidates = load_catalog(root)

    assert len(candidates) == 2
    assert {candidate.library.target_scope for candidate in candidates} == {"linux"}


def test_catalog_rejects_target_outside_declared_scope(tmp_path):
    root = tmp_path / "signatures"
    entries = _matrix_entries(root)
    for entry in entries:
        entry["library"]["target_scope"] = "linux"
    _write_catalog(root, entries)

    with pytest.raises(ValueError, match="outside library target scope"):
        load_catalog(root)


def test_exact_version_selects_one_effect_when_other_versions_conflict(tmp_path):
    exact = _candidate(tmp_path, "exact.sig", version="1.2.3")
    other = _candidate(tmp_path, "other.sig", version="1.2.4")
    probed: list[SignatureCandidate] = []

    def probe(candidate: SignatureCandidate) -> ProbeResult:
        probed.append(candidate)
        if candidate != exact:
            raise AssertionError("non-exact version must not be probed")
        return _accepted_probe(candidate, (0x1000, "parse"))

    selected = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (exact, other),
        probe,
    )

    assert len(selected) == 1
    assert selected[0].probe.candidate == exact
    assert selected[0].reason == "exact_version"
    assert selected[0].confidence == 100
    assert probed == [exact]


def test_signature_requires_ten_function_matches(tmp_path):
    candidate = _candidate(tmp_path, "library.sig", version="1.2.3")
    nine_matches = tuple(
        (0x1000 + index * 0x10, f"function_{index}")
        for index in range(9)
    )

    rejected = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (candidate,),
        lambda item: _probe(item, *nine_matches),
    )
    accepted = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (candidate,),
        lambda item: _accepted_probe(item, *nine_matches),
    )

    assert rejected == ()
    assert len(accepted) == 1


def test_conflicting_versions_without_exact_evidence_are_rejected(tmp_path):
    first = _candidate(tmp_path, "first.sig", version="1.2.3")
    second = _candidate(tmp_path, "second.sig", version="1.2.4")

    selected = select_signatures(
        _identity("linked runtime"),
        (first, second),
        lambda candidate: _accepted_probe(
            candidate,
            (0x1000, "parse" if candidate == first else "parse_other"),
        ),
    )

    assert selected == ()


def test_equivalent_versions_select_deterministically(tmp_path):
    first = _candidate(tmp_path, "a.sig", version="1.2.3")
    second = _candidate(tmp_path, "b.sig", version="1.2.4")
    mapping = ((0x1000, "parse"), (0x2000, "cleanup"))

    selected = select_signatures(
        _identity("linked with OpenSSL"),
        (second, first),
        lambda candidate: _accepted_probe(candidate, *mapping),
    )

    assert len(selected) == 1
    assert selected[0].probe.candidate == first
    assert selected[0].reason == "library_evidence_and_probe"
    assert selected[0].confidence == 90


def test_distinct_artifacts_in_one_library_family_are_both_selected(tmp_path):
    crypto = _candidate(tmp_path, "crypto.sig", artifact="libcrypto")
    tls = _candidate(tmp_path, "tls.sig", artifact="libssl")

    selected = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (crypto, tls),
        lambda candidate: _accepted_probe(
            candidate,
            (0x1000 if candidate == crypto else 0x2000, candidate.artifact),
        ),
    )

    assert {item.probe.candidate for item in selected} == {crypto, tls}


def test_archive_extension_does_not_split_version_alternatives(tmp_path):
    exact = _candidate(tmp_path, "exact.sig", artifact="libssl.a")
    legacy = _candidate(
        tmp_path,
        "legacy.sig",
        artifact="libssl",
        version="0.9.8",
    )

    selected = select_signatures(
        _identity("OpenSSL 1.2.3"),
        (legacy, exact),
        lambda candidate: (
            _accepted_probe(candidate, (0x1000, "SSL_new"))
            if candidate == exact
            else pytest.fail("legacy version must not be probed")
        ),
    )

    assert tuple(item.probe.candidate for item in selected) == (exact,)


def test_candidate_without_library_or_version_evidence_is_not_probed(tmp_path):
    candidate = _candidate(tmp_path, "library.sig")

    def unexpected_probe(item: SignatureCandidate) -> ProbeResult:
        raise AssertionError(f"must not probe {item.relative_path}")

    selected = select_signatures(
        _identity("unrelated strings"),
        (candidate,),
        unexpected_probe,
    )

    assert selected == ()


def test_version_only_does_not_establish_library_family(tmp_path):
    candidate = _candidate(
        tmp_path,
        "library.sig",
        family="brotli",
        version="1.1.0",
    )

    selected = select_signatures(
        _identity("api-ms-win-crt-runtime-l1-1-0.dll"),
        (candidate,),
        lambda item: pytest.fail(f"must not probe {item.relative_path}"),
    )

    assert selected == ()


def test_exact_version_must_be_standalone_or_coupled_to_family(tmp_path):
    exact = _candidate(tmp_path, "exact.sig", version="1.1.0")
    other = _candidate(tmp_path, "other.sig", version="1.2.3")
    identity = _identity("OpenSSL", "api-ms-win-crt-runtime-l1-1-0.dll")

    selected = select_signatures(
        identity,
        (exact, other),
        lambda candidate: _accepted_probe(candidate, (0x1000, "parse")),
    )

    assert len(selected) == 1
    assert selected[0].probe.candidate == exact
    assert selected[0].reason == "library_evidence_and_probe"


def test_incompatible_candidate_is_not_probed(tmp_path):
    candidate = _candidate(tmp_path, "arm.sig", architecture="arm", bitness=32)

    def unexpected_probe(item: SignatureCandidate) -> ProbeResult:
        raise AssertionError(f"must not probe {item.relative_path}")

    assert select_signatures(_identity(), (candidate,), unexpected_probe) == ()


def test_target_compatibility_is_independent_of_library_evidence(tmp_path):
    compatible = _candidate(tmp_path, "x86.sig")
    incompatible = _candidate(tmp_path, "arm.sig", architecture="arm", bitness=32)

    assert target_compatible_candidates(
        _identity("unrelated library"), (compatible, incompatible),
    ) == (compatible,)


def test_selection_is_stable_for_before_and_after_inputs(tmp_path):
    candidates = (
        _candidate(tmp_path, "a.sig", version="1.2.3"),
        _candidate(tmp_path, "b.sig", version="1.2.4"),
    )

    def run(identity: BinaryIdentity):
        return select_signatures(
            identity,
            candidates,
            lambda candidate: _accepted_probe(candidate, (0x1000, "parse")),
        )

    assert run(_identity("OpenSSL")) == run(_identity("OpenSSL"))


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
    def get_flags_at(self, address: int) -> int:
        return address

    def is_code_at(self, address: int) -> bool:
        return address == 0x1000


class _Names:
    def __init__(self, functions: _Functions):
        self.functions = functions

    def get_all(self):
        return iter(sorted(self.functions.names.items()))

    def delete(self, address: int) -> bool:
        return self.functions.names.pop(address, None) is not None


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
            functions=[SimpleNamespace(addr=0x1000, name=name, lib="library")],
        )
        if probe_only and self.restore_probe:
            self.functions.names.clear()
            self.functions.names.update(original)
        return [result]

    def get_index(self, path: Path) -> int:
        return -1


class _PlaceholderSignatureFiles(_SignatureFiles):
    def apply(self, path: Path, probe_only: bool):
        original = dict(self.functions.names)
        self.functions.names[0x1000] = "unknown_libname_1"
        result = SimpleNamespace(
            functions=[
                SimpleNamespace(
                    addr=0x1000,
                    name="unknown_libname_1",
                    lib="library",
                ),
            ],
        )
        if probe_only:
            self.functions.names.clear()
            self.functions.names.update(original)
        return [result]


def _database(
    *,
    protected: bool = False,
    restore_probe: bool = True,
    fail: bool = False,
    apply_name: str = "recognized",
):
    functions = _Functions({0x1000: "named" if protected else "sub_1000"})
    database = SimpleNamespace(
        functions=functions,
        names=_Names(functions),
        bytes=_Bytes(),
        signature_files=_SignatureFiles(
            functions,
            restore_probe=restore_probe,
            fail=fail,
            apply_name=apply_name,
        ),
    )
    def automatic(db, address):
        return not protected

    return database, automatic


def _session(database, automatic):
    def probe_provider(candidate):
        results = database.signature_files.apply(candidate.path, probe_only=True)
        if len(results) != 1:
            raise RuntimeError("unexpected test probe result count")
        return tuple(
            SignatureMatch(match.addr, match.name, match.lib)
            for match in results[0].functions
            if match.name is not None and match.lib is not None
        )

    return _IdaSignatureSession(database, probe_provider, automatic)


def test_probe_rejects_signature_that_would_overwrite_protected_name(tmp_path):
    candidate = _candidate(tmp_path, "protected.sig")
    database, automatic = _database(protected=True)
    session = _session(database, automatic)

    assert session.probe(candidate).matches == ()


def test_probe_fails_when_ida_does_not_restore_baseline(tmp_path):
    candidate = _candidate(tmp_path, "broken.sig")
    database, automatic = _database(restore_probe=False)
    session = _session(database, automatic)

    with pytest.raises(RuntimeError, match="modified the active"):
        session.probe(candidate)


def test_malformed_signature_fails_closed(tmp_path):
    candidate = _candidate(tmp_path, "malformed.sig")
    database, automatic = _database(fail=True)
    session = _session(database, automatic)

    with pytest.raises(RuntimeError, match="probe failed"):
        session.probe(candidate)


def test_isolated_probe_saves_one_baseline_and_uses_a_worker(
    monkeypatch,
    tmp_path,
):
    from preprocessor.symbols import flirt

    candidate = _candidate(tmp_path, "isolated.sig")
    saved_paths: list[str] = []
    monkeypatch.setitem(
        sys.modules,
        "ida_loader",
        SimpleNamespace(
            DBFL_COMP=2,
            save_database=lambda path, flags: saved_paths.append(path) or True,
        ),
    )

    commands: list[list[str]] = []

    def run_worker(command, **_kwargs):
        commands.append(command)
        output_path = Path(command[command.index("--output") + 1])
        output_path.write_text(
            json.dumps(
                {
                    "matches": [
                        {
                            "address": 0x1000,
                            "name": "recognized",
                            "library_name": "library",
                        },
                    ],
                },
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(flirt.subprocess, "run", run_worker)
    probe = _IsolatedSignatureProbe()
    assert saved_paths == []

    assert probe.probe(candidate) == (
        SignatureMatch(0x1000, "recognized", "library"),
    )
    assert probe.probe(candidate) == (
        SignatureMatch(0x1000, "recognized", "library"),
    )
    probe.close()

    assert len(saved_paths) == 1
    assert len(commands) == 2
    assert all("flirt_probe.py" in command[1] for command in commands)


def test_flair_placeholder_is_not_semantic_match():
    result = SimpleNamespace(
        functions=[
            SimpleNamespace(addr=0x0800, name=None, lib="library"),
            SimpleNamespace(addr=0x1000, name="unknown_libname_1", lib="library"),
            SimpleNamespace(addr=0x2000, name="recognized", lib="library"),
        ],
    )

    assert _matches(result) == (SignatureMatch(0x2000, "recognized", "library"),)


def test_placeholder_only_signature_is_not_selected(tmp_path):
    candidate = _candidate(tmp_path, "placeholder.sig")
    database, automatic = _database()
    database.signature_files = _PlaceholderSignatureFiles(database.functions)
    session = _session(database, automatic)

    assert session.probe(candidate).matches == ()


def test_apply_must_equal_probe_mapping(tmp_path):
    candidate = _candidate(tmp_path, "mismatch.sig")
    database, automatic = _database(apply_name="different")
    session = _session(database, automatic)
    selection = SignatureSelection(session.probe(candidate), "exact_version", 100)

    with pytest.raises(RuntimeError, match="introduced mappings absent"):
        session.apply(selection)


def test_apply_may_omit_mapping_claimed_by_prior_signature(tmp_path):
    candidate = _candidate(tmp_path, "second.sig")
    database, automatic = _database()
    session = _session(database, automatic)
    selection = SignatureSelection(session.probe(candidate), "exact_version", 100)
    session.claimed_addresses.add(0x1000)
    database.signature_files.apply = lambda path, probe_only: [
        SimpleNamespace(functions=[]),
    ]

    application = session.apply(selection)

    assert application.apply_matches == ()
    assert application.function_matches == ()


def test_non_function_code_match_is_valid_but_not_function_provenance(tmp_path):
    candidate = _candidate(tmp_path, "labels.sig")
    database, automatic = _database()
    database.signature_files.apply = lambda path, probe_only: [
        SimpleNamespace(
            functions=[
                SimpleNamespace(addr=0x1000, name="recognized", lib="library"),
                SimpleNamespace(addr=0x1008, name="internal_label", lib="library"),
            ],
        ),
    ]
    database.bytes.is_code_at = lambda address: address in {0x1000, 0x1008}
    session = _session(database, automatic)
    selection = SignatureSelection(session.probe(candidate), "exact_version", 100)

    database.functions.names[0x1000] = "recognized"
    database.names.get_all = lambda: iter(
        [(0x1000, "recognized"), (0x1008, "internal_label")],
    )
    application = session.apply(selection)

    assert len(application.apply_matches) == 2
    assert application.function_matches == (
        SignatureMatch(0x1000, "recognized", "library"),
    )


def test_binexport_is_generated_after_custom_flirt(monkeypatch, tmp_path):
    from preprocessor.symbols import flirt

    events: list[str] = []
    applications = (SimpleNamespace(),)
    monkeypatch.setattr(
        flirt,
        "apply_custom_signatures",
        lambda db, root: events.append("flirt") or applications,
    )

    result = flirt.prepare_database_artifacts(
        SimpleNamespace(),
        tmp_path / "signatures",
        lambda: events.append("binexport"),
    )

    assert result == applications
    assert events == ["flirt", "binexport"]


def test_applied_signature_details_are_logged(monkeypatch, tmp_path, caplog):
    from preprocessor.symbols import flirt

    candidate = _candidate(tmp_path, "openssl.sig")
    match = SignatureMatch(0x1000, "recognized", "OpenSSL")
    application = FlirtApplication(
        candidate=candidate,
        probe_matches=(match,),
        apply_matches=(match,),
        function_matches=(match,),
        selection_reason="exact_version",
        confidence=100,
    )

    monkeypatch.setattr(flirt, "load_catalog", lambda root: (candidate,))
    monkeypatch.setattr(flirt, "_binary_identity", lambda db: _identity("openssl"))
    monkeypatch.setattr(
        flirt,
        "target_compatible_candidates",
        lambda identity, candidates: candidates,
    )
    monkeypatch.setattr(
        flirt,
        "select_signatures",
        lambda identity, candidates, probe: (SimpleNamespace(),),
    )
    monkeypatch.setattr(
        flirt,
        "_IdaSignatureSession",
        lambda db, probe_provider: SimpleNamespace(
            probe=lambda candidate: None,
            apply=lambda selection: application,
        ),
    )
    monkeypatch.setattr(
        flirt,
        "_IsolatedSignatureProbe",
        lambda: SimpleNamespace(probe=lambda candidate: (), close=lambda: None),
    )

    with caplog.at_level(logging.INFO):
        assert flirt.apply_custom_signatures(SimpleNamespace(), tmp_path) == (application,)

    assert "Applied custom FLIRT signature openssl.sig" in caplog.text
    assert "library=OpenSSL" in caplog.text
    assert "artifact=libssl" in caplog.text
    assert "version=1.2.3" in caplog.text
    assert "matches=1" in caplog.text
    assert "reason=exact_version" in caplog.text
    assert "confidence=100" in caplog.text


def test_pdb_environment_uses_run_cache_and_restores_environment(monkeypatch, tmp_path):
    monkeypatch.delenv("_NT_SYMBOL_PATH", raising=False)

    with pdb_symbol_environment(tmp_path / "cache"):
        assert os.environ["_NT_SYMBOL_PATH"] == (
            f"srv*{(tmp_path / 'cache').resolve()}*{MICROSOFT_PUBLIC_SYMBOL_SERVER}"
        )

    assert "_NT_SYMBOL_PATH" not in os.environ


def test_pdb_environment_preserves_existing_symbol_sources(monkeypatch, tmp_path):
    monkeypatch.setenv("_NT_SYMBOL_PATH", "srv*/existing/cache*https://symbols.example")

    with pdb_symbol_environment(tmp_path / "cache"):
        assert os.environ["_NT_SYMBOL_PATH"] == (
            "srv*/existing/cache*https://symbols.example;"
            f"srv*{(tmp_path / 'cache').resolve()}*{MICROSOFT_PUBLIC_SYMBOL_SERVER}"
        )

    assert os.environ["_NT_SYMBOL_PATH"] == (
        "srv*/existing/cache*https://symbols.example"
    )
