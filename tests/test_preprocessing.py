"""Tests for the vdentify.preprocessing module."""

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from vdentify.preprocessing.artifacts import PreprocessingArtifacts
from vdentify.preprocessing.cache import (
    compute_binary_hash,
    compute_contract_fingerprint,
    is_cached,
    write_cache_manifest,
)


def _docker_run_calls(mock_run):
    """The `docker run` invocations, excluding the image-inspect cache lookup."""
    return [
        call for call in mock_run.call_args_list
        if len(call[0]) and "run" in call[0][0]
    ]


def _create_source_archive(output_dir: Path) -> None:
    """Archive one binary per side, as the extractor does.

    ``read_memory`` resolves every address through this copy, so artifacts
    without it cannot answer a memory question.
    """
    for role in ("before", "after"):
        archive = output_dir / "inputs" / role / "source-archive"
        archive.mkdir(parents=True, exist_ok=True)
        (archive / "target").write_bytes(b"\x7fELF")


def _create_codeql_database(path: Path) -> None:
    (path / "db-binary").mkdir(parents=True)
    (path / "codeql-database.yml").write_text("primaryLanguage: binary\n")
    (path / "db-binary" / "binary.dbscheme").write_text("binary schema\n")
    # Written last by `codeql dataset measure`; every query needs it to compile.
    (path / "db-binary" / "binary.dbscheme.stats").write_text("<stats/>\n")


class TestComputeBinaryHash:
    """Test binary file hashing."""

    def test_hash_deterministic(self, tmp_path):
        f = tmp_path / "binary"
        f.write_bytes(b"\x7fELF fake binary content")
        h1 = compute_binary_hash(f)
        h2 = compute_binary_hash(f)
        assert h1 == h2

    def test_hash_starts_with_sha256(self, tmp_path):
        f = tmp_path / "binary"
        f.write_bytes(b"test")
        assert compute_binary_hash(f).startswith("sha256:")

    def test_different_content_different_hash(self, tmp_path):
        a = tmp_path / "a"
        b = tmp_path / "b"
        a.write_bytes(b"content_a")
        b.write_bytes(b"content_b")
        assert compute_binary_hash(a) != compute_binary_hash(b)

    def test_empty_file(self, tmp_path):
        f = tmp_path / "empty"
        f.write_bytes(b"")
        h = compute_binary_hash(f)
        assert h.startswith("sha256:")
        assert len(h) == len("sha256:") + 64


class TestPreprocessingArtifacts:
    """Test artifact path resolution and completeness check."""

    def test_is_complete_when_all_exist(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        _create_source_archive(tmp_path)
        (tmp_path / "diff.BinDiff").write_bytes(b"diff")

        arts = PreprocessingArtifacts(tmp_path)
        assert arts.is_complete()

    def test_a_database_without_query_statistics_is_not_reusable(self, tmp_path):
        """`codeql dataset measure` writes the stats last; queries need them.

        Accepting the database without them skipped preprocessing as cached and
        then failed the first query on a missing file, which reads as an
        analysis fault rather than the truncated build it is.
        """
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "codeql-db" / "db-binary" / "binary.dbscheme.stats").unlink()
        (tmp_path / "diff.BinDiff").write_bytes(b"diff")

        assert not PreprocessingArtifacts(tmp_path).is_complete()

    def test_an_empty_diff_is_not_reusable(self, tmp_path):
        """A zero-byte diff is a BinDiff run that started and never finished."""
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "diff.BinDiff").touch()

        assert not PreprocessingArtifacts(tmp_path).is_complete()

    def test_artifacts_without_the_source_archive_are_not_complete(self, tmp_path):
        """BinQL resolves every read_memory address through the archived binary.

        Without it the artifacts read as complete while the run cannot answer a
        single memory question, and the failure surfaces mid-analysis as
        "archived binary does not exist" rather than as incomplete
        preprocessing.
        """
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "diff.BinDiff").write_bytes(b"diff")

        assert not PreprocessingArtifacts(tmp_path).is_complete()

        _create_source_archive(tmp_path)
        assert PreprocessingArtifacts(tmp_path).is_complete()

    def test_a_zero_byte_binexport_is_not_a_complete_artifact(self, tmp_path):
        """An empty export is an export that began and did not finish.

        The diff and the CodeQL database are already judged by size here. An
        empty export was accepted as present, so the pair read as complete,
        preprocessing was skipped as cached, and the failure surfaced later as
        an unreadable artifact rather than as the truncated build it is.
        """
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").touch()
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "diff.BinDiff").write_bytes(b"BD")

        artifacts = PreprocessingArtifacts(tmp_path)

        assert artifacts.before_binexport is None
        assert not artifacts.is_complete()

    def test_is_incomplete_missing_binexport(self, tmp_path):
        (tmp_path / "inputs" / "before").mkdir(parents=True)
        (tmp_path / "inputs" / "after").mkdir()
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "diff.BinDiff").touch()

        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_is_incomplete_missing_diff(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        # No diff.BinDiff

        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_is_incomplete_empty_dir(self, tmp_path):
        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_is_incomplete_with_empty_codeql_database_directories(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        (tmp_path / "codeql-db").mkdir()
        (tmp_path / "diff.BinDiff").touch()

        assert not PreprocessingArtifacts(tmp_path).is_complete()

    def test_is_incomplete_with_empty_codeql_database_marker(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").write_bytes(b"BE")
        (after / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "codeql-db" / "db-binary" / "binary.dbscheme").write_text("")
        (tmp_path / "diff.BinDiff").touch()

        assert not PreprocessingArtifacts(tmp_path).is_complete()

    def test_binexport_returns_none_when_missing(self, tmp_path):
        (tmp_path / "inputs" / "before").mkdir(parents=True)
        arts = PreprocessingArtifacts(tmp_path)
        assert arts.before_binexport is None

    def test_binexport_returns_path_when_present(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        before.mkdir(parents=True)
        export = before / "test.BinExport"
        export.write_bytes(b"BE")
        arts = PreprocessingArtifacts(tmp_path)
        assert arts.before_binexport == export

    def test_multiple_binexports_are_rejected_as_ambiguous(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        before.mkdir(parents=True)
        (before / "old.BinExport").write_bytes(b"BE")
        (before / "new.BinExport").write_bytes(b"BE")

        with pytest.raises(RuntimeError, match="Multiple BinExport artifacts"):
            _ = PreprocessingArtifacts(tmp_path).before_binexport

    def test_summary_contains_status(self, tmp_path):
        (tmp_path / "inputs" / "before").mkdir(parents=True)
        (tmp_path / "inputs" / "after").mkdir()
        arts = PreprocessingArtifacts(tmp_path)
        s = arts.summary()
        assert "MISSING" in s
        assert str(tmp_path) in s


class TestCacheRoundTrip:
    """Test cache write and read round-trip."""

    def test_write_then_check_cached(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln_binary")
        p.write_bytes(b"patched_binary")
        out = tmp_path / "output"

        write_cache_manifest(out, v, p)
        assert is_cached(out, v, p)

    def test_not_cached_when_no_manifest(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        assert not is_cached(tmp_path, v, p)

    def test_not_cached_after_binary_change(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln_v1")
        p.write_bytes(b"patched_v1")
        out = tmp_path / "output"

        write_cache_manifest(out, v, p)
        assert is_cached(out, v, p)

        # Change binary content
        v.write_bytes(b"vuln_v2")
        assert not is_cached(out, v, p)

    def test_manifest_contains_expected_fields(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        out = tmp_path / "output"

        write_cache_manifest(out, v, p, tool_versions={"ida": "9.1", "codeql": "2.20"})

        manifest = json.loads((out / ".cache_manifest.json").read_text())
        assert manifest["before_hash"].startswith("sha256:")
        assert manifest["after_hash"].startswith("sha256:")
        assert "created_at" in manifest
        assert manifest["tool_versions"] == {"ida": "9.1", "codeql": "2.20"}
        assert manifest["contract_fingerprint"].startswith("sha256:")

    def test_contract_fingerprint_is_independent_of_project_path(self, tmp_path):
        roots = (tmp_path / "checkout-a", tmp_path / "checkout-b")
        for root in roots:
            (root / "producer").mkdir(parents=True)
            (root / "producer" / "extract.py").write_text("produce()\n")
            (root / "schema.dbscheme").write_text("schema\n")

        first = compute_contract_fingerprint(
            roots[0],
            ("producer", "schema.dbscheme"),
            {"tools": {"codeql": "2.25.0"}},
        )
        second = compute_contract_fingerprint(
            roots[1],
            ("schema.dbscheme", "producer"),
            {"tools": {"codeql": "2.25.0"}},
        )

        assert first == second

    def test_build_residue_does_not_change_the_contract(self, tmp_path):
        """Nothing about the contract changed, so the fingerprint must not.

        ``rglob`` swept in ``__pycache__`` and ``.DS_Store``, which differ
        between machines and between runs on one machine. Each spurious change
        reports a changed producer contract, and that costs a full
        re-extraction.
        """
        root = tmp_path / "checkout"
        (root / "producer").mkdir(parents=True)
        (root / "producer" / "extract.py").write_text("produce()\n")

        before = compute_contract_fingerprint(root, ("producer",))

        (root / "producer" / "__pycache__").mkdir()
        (root / "producer" / "__pycache__" / "extract.cpython-313.pyc").write_bytes(
            b"\x00compiled",
        )
        (root / "producer" / ".DS_Store").write_bytes(b"\x00finder")

        assert compute_contract_fingerprint(root, ("producer",)) == before

    def test_the_symbol_stage_is_part_of_the_contract(self):
        """It is copied into the image and runs during extraction.

        Absent from the asset list, an edit to signature application was served
        from cache against artifacts the previous version had produced.
        """
        from vdentify.preprocessing.cache import PREPROCESSING_CONTRACT_ASSETS

        assert "preprocessor/symbols" in PREPROCESSING_CONTRACT_ASSETS

    def test_cache_invalidates_when_contract_asset_changes(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        contract_root = tmp_path / "contract"
        (contract_root / "producer").mkdir(parents=True)
        producer = contract_root / "producer" / "extract.py"
        producer.write_text("version = 1\n")
        out = tmp_path / "output"

        write_cache_manifest(
            out,
            v,
            p,
            project_root=contract_root,
            asset_paths=("producer",),
        )
        assert is_cached(
            out,
            v,
            p,
            project_root=contract_root,
            asset_paths=("producer",),
        )

        producer.write_text("version = 2\n")
        assert not is_cached(
            out,
            v,
            p,
            project_root=contract_root,
            asset_paths=("producer",),
        )

    def test_cache_invalidates_when_tool_or_config_contract_changes(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        contract_root = tmp_path / "contract"
        contract_root.mkdir()
        (contract_root / "schema").write_text("schema\n")
        out = tmp_path / "output"

        write_cache_manifest(
            out,
            v,
            p,
            tool_versions={"codeql": "2.25.0"},
            config={"docker_image": "preprocessor:v1"},
            project_root=contract_root,
            asset_paths=("schema",),
        )

        assert not is_cached(
            out,
            v,
            p,
            tool_versions={"codeql": "2.26.0"},
            config={"docker_image": "preprocessor:v1"},
            project_root=contract_root,
            asset_paths=("schema",),
        )
        assert not is_cached(
            out,
            v,
            p,
            tool_versions={"codeql": "2.25.0"},
            config={"docker_image": "preprocessor:v2"},
            project_root=contract_root,
            asset_paths=("schema",),
        )

    def test_corrupted_manifest_returns_not_cached(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        tmp_path.mkdir(exist_ok=True)
        (tmp_path / ".cache_manifest.json").write_text("not json")
        assert not is_cached(tmp_path, v, p)


def test_signature_database_is_owned_by_repository():
    from vdentify.preprocessing.docker import SIGNATURE_DATABASE_ROOT

    repository_root = Path(__file__).resolve().parents[1]
    assert repository_root / "signatures" == SIGNATURE_DATABASE_ROOT
    assert (SIGNATURE_DATABASE_ROOT / "catalog.json").is_file()


class TestRunPreprocessingWithCache:
    """Test that run_preprocessing respects caching."""

    @pytest.fixture(autouse=True)
    def required_signature_database(self, monkeypatch, tmp_path):
        signatures = tmp_path / "signatures"
        signatures.mkdir()
        (signatures / "catalog.json").write_text("{}", encoding="utf-8")
        (signatures / "library_1.0_amd64.sig").write_bytes(b"signature")
        monkeypatch.setattr(
            "vdentify.preprocessing.docker.SIGNATURE_DATABASE_ROOT", signatures,
        )
        monkeypatch.setattr(
            "vdentify.preprocessing.docker._signature_database_hash",
            lambda root: "sha256:test-signature-database",
        )

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_skip_docker_flag(self, mock_run):
        from vdentify.preprocessing import run_preprocessing

        run_preprocessing(
            Path("/tmp/v"), Path("/tmp/p"), Path("/tmp/out"), skip_docker=True,
        )
        assert _docker_run_calls(mock_run) == []

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_cached_skips_docker(self, mock_run, tmp_path):
        """When cache is valid and artifacts are complete, Docker is skipped."""
        from vdentify.preprocessing import run_preprocessing

        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        out = tmp_path / "output"

        # Set up complete artifacts + cache manifest
        write_cache_manifest(
            out,
            v,
            p,
            config={
                "docker_image": "vdentify-preprocessor",
                # No daemon under test, so the lookup yields the empty ID.
                "docker_image_id": "",
                "docker_platform": "linux/amd64",
                "signature_database": "sha256:test-signature-database",
            },
        )
        before_dir = out / "inputs" / "before"
        after_dir = out / "inputs" / "after"
        before_dir.mkdir(parents=True)
        after_dir.mkdir(parents=True)
        (before_dir / "target.BinExport").write_bytes(b"BE")
        (after_dir / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(out / "codeql-db")
        _create_source_archive(out)
        (out / "diff.BinDiff").write_bytes(b"diff")

        run_preprocessing(v, p, out)
        assert _docker_run_calls(mock_run) == []

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_force_bypasses_cache(self, mock_run, tmp_path):
        """force=True should run Docker even if cached."""
        from vdentify.preprocessing import run_preprocessing

        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        out = tmp_path / "output"

        write_cache_manifest(
            out,
            v,
            p,
            config={
                "docker_image": "vdentify-preprocessor",
                # No daemon under test, so the lookup yields the empty ID.
                "docker_image_id": "",
                "docker_platform": "linux/amd64",
                "signature_database": "sha256:test-signature-database",
            },
        )
        before_dir = out / "inputs" / "before"
        after_dir = out / "inputs" / "after"
        before_dir.mkdir(parents=True)
        after_dir.mkdir(parents=True)
        (before_dir / "target.BinExport").write_bytes(b"BE")
        (after_dir / "target.BinExport").write_bytes(b"BE")
        _create_codeql_database(out / "codeql-db")
        (out / "diff.BinDiff").touch()

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        run_preprocessing(v, p, out, force=True)
        assert len(_docker_run_calls(mock_run)) == 1
        assert not (out / "inputs" / "before" / "target.BinExport").exists()
        assert not (out / "inputs" / "after" / "target.BinExport").exists()
        assert not (out / "diff.BinDiff").exists()

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_cache_miss_removes_stale_pair_artifacts(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        vuln = tmp_path / "vuln-input"
        patched = tmp_path / "patched-input"
        vuln.write_bytes(b"vulnerable")
        patched.write_bytes(b"patched")
        output = tmp_path / "output"
        (output / "vuln").mkdir(parents=True)
        (output / "patched").mkdir()
        (output / "vuln" / "stale.BinExport").write_bytes(b"BE")
        (output / "patched" / "stale.BinExport").write_bytes(b"BE")
        (output / "diff.BinDiff").touch()
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )

        run_preprocessing(vuln, patched, output)

        assert not (output / "vuln").exists()
        assert not (output / "patched").exists()
        assert not (output / "diff.BinDiff").exists()

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_source_mount_is_read_only(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.write_bytes(b"vulnerable")
        patched.write_bytes(b"patched")

        run_preprocessing(vuln, patched, tmp_path / "output")

        command = mock_run.call_args.args[0]
        assert command[:6] == [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--name",
        ]
        assert f"{tmp_path.resolve()}:/data/input:ro" in command
        assert f"{(tmp_path / 'output').resolve()}:/data/output" in command

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_signature_database_is_mounted_read_only(
        self, mock_run, tmp_path, monkeypatch,
    ):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        before = tmp_path / "before"
        after = tmp_path / "after"
        before.write_bytes(b"before")
        after.write_bytes(b"after")
        signatures = tmp_path / "signatures"
        signatures.mkdir(exist_ok=True)
        (signatures / "catalog.json").write_text("{}", encoding="utf-8")
        (signatures / "library_1.0_amd64.sig").write_bytes(b"signature")
        monkeypatch.setattr(
            "vdentify.preprocessing.docker.SIGNATURE_DATABASE_ROOT", signatures,
        )

        run_preprocessing(before, after, tmp_path / "output")

        command = mock_run.call_args.args[0]
        assert f"{signatures.resolve()}:/data/signatures:ro" in command
        assert "--signature-database" not in command

    def test_missing_required_signature_database_fails_fast(self, tmp_path, monkeypatch):
        from vdentify.preprocessing import run_preprocessing

        monkeypatch.setattr(
            "vdentify.preprocessing.docker.SIGNATURE_DATABASE_ROOT",
            tmp_path / "missing-signatures",
        )
        before = tmp_path / "before"
        after = tmp_path / "after"
        before.write_bytes(b"before")
        after.write_bytes(b"after")

        with pytest.raises(FileNotFoundError, match="catalog not found"):
            run_preprocessing(before, after, tmp_path / "output")

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_different_directories_with_spaces_create_output(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        vuln_dir = tmp_path / "vulnerable builds"
        patched_dir = tmp_path / "patched builds"
        vuln_dir.mkdir()
        patched_dir.mkdir()
        vuln = vuln_dir / "old binary"
        patched = patched_dir / "new binary"
        vuln.write_bytes(b"vulnerable")
        patched.write_bytes(b"patched")
        output = tmp_path / "analysis output"

        run_preprocessing(vuln, patched, output)

        assert output.is_dir()
        command = mock_run.call_args.args[0]
        assert command[:6] == [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--name",
        ]
        assert f"{vuln_dir.resolve()}:/data/input_before:ro" in command
        assert f"{patched_dir.resolve()}:/data/input_after:ro" in command
        assert "/data/input_before/old binary" in command
        assert "/data/input_after/new binary" in command

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_interrupt_force_removes_named_container(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.write_bytes(b"vulnerable")
        patched.write_bytes(b"patched")
        mock_run.side_effect = [
            # The image-ID lookup that builds the cache key runs first.
            subprocess.CompletedProcess(args=[], returncode=0, stdout="sha256:img"),
            KeyboardInterrupt,
            subprocess.CompletedProcess(args=[], returncode=0),
        ]

        with pytest.raises(KeyboardInterrupt):
            run_preprocessing(vuln, patched, tmp_path / "output")

        run_command = mock_run.call_args_list[1].args[0]
        cleanup_command = mock_run.call_args_list[2].args[0]
        container_name = run_command[run_command.index("--name") + 1]
        assert cleanup_command == ["docker", "rm", "-f", container_name]

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_failure_message_preserves_trailing_exception(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        before = tmp_path / "before"
        after = tmp_path / "after"
        before.write_bytes(b"before")
        after.write_bytes(b"after")
        stderr = "initial log\n" + ("progress\n" * 500) + "fatal importer error"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr=stderr,
        )

        with pytest.raises(RuntimeError, match="fatal importer error"):
            run_preprocessing(before, after, tmp_path / "output")


class TestStartMCPServers:
    """These cover the compose invocation; readiness is covered in test_mcp_client.

    ``start_mcp_servers`` polls ``/health`` after compose returns, because compose
    reports a service with no healthcheck ready as soon as it is running. Left
    unpatched here, that poll runs its full timeout against ports nothing is
    serving.
    """

    @pytest.fixture(autouse=True)
    def _ready(self):
        with patch("vdentify.tools.mcp.wait_until_ready", return_value=True) as ready:
            yield ready

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_passes_resolved_output_dir_to_compose(
        self, mock_run, tmp_path,
    ):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")
        output = tmp_path / "relative output"

        assert start_mcp_servers(compose, output_dir=output) is True

        assert mock_run.call_args.kwargs["env"]["VDENTIFY_OUTPUT_DIR"] == str(
            output.resolve(),
        )

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_isolates_compose_project_and_host_ports(self, mock_run, tmp_path):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")

        assert start_mcp_servers(
            compose,
            output_dir=tmp_path / "case",
            project_name="vdentify-benchmark-2",
            diff_port=19001,
            binql_port=19002,
        )

        command = mock_run.call_args.args[0]
        environment = mock_run.call_args.kwargs["env"]
        assert command[:6] == [
            "docker",
            "compose",
            "-f",
            str(compose),
            "--project-name",
            "vdentify-benchmark-2",
        ]
        assert environment["VDENTIFY_MCP_DIFF_PORT"] == "19001"
        assert environment["VDENTIFY_MCP_BINQL_PORT"] == "19002"
        assert environment["VDENTIFY_MCP_MEMORY_MB"] == "8192"

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_server_source_changes_reach_the_started_containers(
        self, mock_run, monkeypatch, tmp_path,
    ):
        """Compose reuses a per-project image until told to rebuild.

        Without this the servers keep running whatever source they were first
        built from: a benchmark ran a full pass on two slots pinned to
        different stale builds, and a newly added diff tool was reported
        absent by a server whose source defined it.
        """
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")

        monkeypatch.setenv("VDENTIFY_REBUILD_MCP", "1")
        assert start_mcp_servers(compose, output_dir=tmp_path / "case")

        command = mock_run.call_args.args[0]
        assert "--build" in command
        assert command.index("--build") > command.index("up")

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_mcp_memory_is_half_the_preprocessing_limit(
        self, mock_run, monkeypatch, tmp_path,
    ):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")
        monkeypatch.setenv("VDENTIFY_PREPROCESS_MEMORY_MB", "12000")

        assert start_mcp_servers(compose, output_dir=tmp_path / "case")

        assert mock_run.call_args.kwargs["env"]["VDENTIFY_MCP_MEMORY_MB"] == "6000"


class TestImageIdentityInCacheKey:
    """A tag is mutable; the artifacts a rebuild produces are not the same."""

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_a_rebuilt_image_is_a_cache_miss(self, mock_run, tmp_path):
        """Recording only the tag let a new fingerprint land on old artifacts.

        Source changes, the image is not rebuilt, the run executes the old
        image and then writes the new source's fingerprint — so the next run
        hits the cache and reuses artifacts the current source never produced.
        """
        from vdentify.preprocessing.cache import is_cached, write_cache_manifest

        vuln = tmp_path / "v"
        patched = tmp_path / "p"
        vuln.write_bytes(b"vuln")
        patched.write_bytes(b"patched")
        out = tmp_path / "output"
        out.mkdir()

        config = {"docker_image": "vdentify-preprocessor", "docker_image_id": "sha256:old"}
        write_cache_manifest(out, vuln, patched, config=config)

        assert is_cached(out, vuln, patched, config=config)
        assert not is_cached(
            out,
            vuln,
            patched,
            config={**config, "docker_image_id": "sha256:rebuilt"},
        )

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_an_unavailable_daemon_yields_an_empty_id(self, mock_run, tmp_path):
        """Refusing to compute a key would turn a missing cache into a failed run."""
        from vdentify.preprocessing.docker import _docker_image_id

        mock_run.side_effect = OSError("no docker")

        assert _docker_image_id("vdentify-preprocessor") == ""


class TestStartMCPServersReadiness:
    """Compose returning is not the same as the servers being able to answer.

    ``docker compose up --wait`` waits for *healthy* only where a healthcheck is
    declared. There is none: a 5s container healthcheck polled ``/health`` for the
    life of the container, and every probe was an access-log line. So readiness is
    established once, here, and a failure to reach it is a startup failure.
    """

    def test_servers_that_never_answer_fail_the_startup(self, tmp_path):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")

        with patch("vdentify.preprocessing.docker.subprocess.run"), patch(
            "vdentify.tools.mcp.wait_until_ready", return_value=False,
        ):
            assert start_mcp_servers(compose, output_dir=tmp_path / "out") is False

    def test_the_configured_ports_are_the_ones_polled(self, tmp_path):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")

        with patch("vdentify.preprocessing.docker.subprocess.run"), patch(
            "vdentify.tools.mcp.wait_until_ready", return_value=True,
        ) as ready:
            assert start_mcp_servers(
                compose,
                output_dir=tmp_path / "out",
                diff_port=19001,
                binql_port=19002,
            )

        assert ready.call_args.args[0] == (
            "http://127.0.0.1:19001",
            "http://127.0.0.1:19002",
        )
