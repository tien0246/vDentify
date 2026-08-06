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
    get_cache_key,
    is_cached,
    write_cache_manifest,
)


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


class TestGetCacheKey:
    """Test combined cache key generation."""

    def test_key_format(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        key = get_cache_key(v, p)
        assert "+" in key
        parts = key.split("+")
        assert len(parts) == 2
        assert all(part.startswith("sha256:") for part in parts)


class TestPreprocessingArtifacts:
    """Test artifact path resolution and completeness check."""

    def test_is_complete_when_all_exist(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
        _create_codeql_database(tmp_path / "codeql-db")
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
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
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
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
        _create_codeql_database(tmp_path / "codeql-db")
        (tmp_path / "diff.BinDiff").touch()

        assert not PreprocessingArtifacts(tmp_path).is_complete()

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
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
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
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
        (tmp_path / "codeql-db").mkdir()
        (tmp_path / "diff.BinDiff").touch()

        assert not PreprocessingArtifacts(tmp_path).is_complete()

    def test_is_incomplete_with_empty_codeql_database_marker(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        after = tmp_path / "inputs" / "after"
        before.mkdir(parents=True)
        after.mkdir()
        (before / "target.BinExport").touch()
        (after / "target.BinExport").touch()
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
        export.touch()
        arts = PreprocessingArtifacts(tmp_path)
        assert arts.before_binexport == export

    def test_multiple_binexports_are_rejected_as_ambiguous(self, tmp_path):
        before = tmp_path / "inputs" / "before"
        before.mkdir(parents=True)
        (before / "old.BinExport").touch()
        (before / "new.BinExport").touch()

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
    assert SIGNATURE_DATABASE_ROOT == repository_root / "signatures"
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
            "vdentify.preprocessing.docker.SIGNATURE_DATABASE_ROOT", signatures
        )
        monkeypatch.setattr(
            "vdentify.preprocessing.docker._signature_database_hash",
            lambda root: "sha256:test-signature-database",
        )

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_skip_docker_flag(self, mock_run):
        from vdentify.preprocessing import run_preprocessing

        run_preprocessing(
            Path("/tmp/v"), Path("/tmp/p"), Path("/tmp/out"), skip_docker=True
        )
        mock_run.assert_not_called()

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
                "docker_platform": "linux/amd64",
                "signature_database": "sha256:test-signature-database",
            },
        )
        before_dir = out / "inputs" / "before"
        after_dir = out / "inputs" / "after"
        before_dir.mkdir(parents=True)
        after_dir.mkdir(parents=True)
        (before_dir / "target.BinExport").touch()
        (after_dir / "target.BinExport").touch()
        _create_codeql_database(out / "codeql-db")
        (out / "diff.BinDiff").write_bytes(b"diff")

        run_preprocessing(v, p, out)
        mock_run.assert_not_called()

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
                "docker_platform": "linux/amd64",
                "signature_database": "sha256:test-signature-database",
            },
        )
        before_dir = out / "inputs" / "before"
        after_dir = out / "inputs" / "after"
        before_dir.mkdir(parents=True)
        after_dir.mkdir(parents=True)
        (before_dir / "target.BinExport").touch()
        (after_dir / "target.BinExport").touch()
        _create_codeql_database(out / "codeql-db")
        (out / "diff.BinDiff").touch()

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        run_preprocessing(v, p, out, force=True)
        mock_run.assert_called_once()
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
        (output / "vuln" / "stale.BinExport").touch()
        (output / "patched" / "stale.BinExport").touch()
        (output / "diff.BinDiff").touch()
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )

        run_preprocessing(vuln, patched, output)

        assert not (output / "vuln").exists()
        assert not (output / "patched").exists()
        assert not (output / "diff.BinDiff").exists()

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_source_mount_is_read_only(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.write_bytes(b"vulnerable")
        patched.write_bytes(b"patched")

        run_preprocessing(vuln, patched, tmp_path / "output")

        command = mock_run.call_args.args[0]
        assert command[:6] == [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--name"
        ]
        assert f"{tmp_path.resolve()}:/data/input:ro" in command
        assert f"{(tmp_path / 'output').resolve()}:/data/output" in command

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_signature_database_is_mounted_read_only(
        self, mock_run, tmp_path, monkeypatch
    ):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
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
            "vdentify.preprocessing.docker.SIGNATURE_DATABASE_ROOT", signatures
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
            args=[], returncode=0, stdout="", stderr=""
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
            "docker", "run", "--rm", "--platform", "linux/amd64", "--name"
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
            KeyboardInterrupt,
            subprocess.CompletedProcess(args=[], returncode=0),
        ]

        with pytest.raises(KeyboardInterrupt):
            run_preprocessing(vuln, patched, tmp_path / "output")

        run_command = mock_run.call_args_list[0].args[0]
        cleanup_command = mock_run.call_args_list[1].args[0]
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
            args=[], returncode=1, stdout="", stderr=stderr
        )

        with pytest.raises(RuntimeError, match="fatal importer error"):
            run_preprocessing(before, after, tmp_path / "output")


class TestStartMCPServers:
    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_passes_resolved_output_dir_to_compose(
        self, mock_run, tmp_path
    ):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")
        output = tmp_path / "relative output"

        assert start_mcp_servers(compose, output_dir=output) is True

        assert mock_run.call_args.kwargs["env"]["VDENTIFY_OUTPUT_DIR"] == str(
            output.resolve()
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
        self, mock_run, tmp_path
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

        assert start_mcp_servers(compose, output_dir=tmp_path / "case")

        command = mock_run.call_args.args[0]
        assert "--build" in command
        assert command.index("--build") > command.index("up")

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_mcp_memory_is_half_the_preprocessing_limit(
        self, mock_run, monkeypatch, tmp_path
    ):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}", encoding="utf-8")
        monkeypatch.setenv("VDENTIFY_PREPROCESS_MEMORY_MB", "12000")

        assert start_mcp_servers(compose, output_dir=tmp_path / "case")

        assert mock_run.call_args.kwargs["env"]["VDENTIFY_MCP_MEMORY_MB"] == "6000"
