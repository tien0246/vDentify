"""Tests for the patchpoc.preprocessing module."""

import json
import subprocess
from pathlib import Path
from unittest.mock import patch


from patchpoc.preprocessing.artifacts import PreprocessingArtifacts
from patchpoc.preprocessing.cache import (
    compute_binary_hash,
    get_cache_key,
    is_cached,
    write_cache_manifest,
)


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
        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.mkdir()
        patched.mkdir()
        (vuln / "target.BinExport").touch()
        (patched / "target.BinExport").touch()
        (vuln / "codeql-db").mkdir()
        (patched / "codeql-db").mkdir()
        (tmp_path / "diff.BinDiff").touch()

        arts = PreprocessingArtifacts(tmp_path)
        assert arts.is_complete()

    def test_is_incomplete_missing_binexport(self, tmp_path):
        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.mkdir()
        patched.mkdir()
        # No BinExport files
        (vuln / "codeql-db").mkdir()
        (patched / "codeql-db").mkdir()
        (tmp_path / "diff.BinDiff").touch()

        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_is_incomplete_missing_diff(self, tmp_path):
        vuln = tmp_path / "vuln"
        patched = tmp_path / "patched"
        vuln.mkdir()
        patched.mkdir()
        (vuln / "target.BinExport").touch()
        (patched / "target.BinExport").touch()
        (vuln / "codeql-db").mkdir()
        (patched / "codeql-db").mkdir()
        # No diff.BinDiff

        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_is_incomplete_empty_dir(self, tmp_path):
        arts = PreprocessingArtifacts(tmp_path)
        assert not arts.is_complete()

    def test_binexport_returns_none_when_missing(self, tmp_path):
        (tmp_path / "vuln").mkdir()
        arts = PreprocessingArtifacts(tmp_path)
        assert arts.vuln_binexport is None

    def test_binexport_returns_path_when_present(self, tmp_path):
        vuln = tmp_path / "vuln"
        vuln.mkdir()
        export = vuln / "test.BinExport"
        export.touch()
        arts = PreprocessingArtifacts(tmp_path)
        assert arts.vuln_binexport == export

    def test_summary_contains_status(self, tmp_path):
        (tmp_path / "vuln").mkdir()
        (tmp_path / "patched").mkdir()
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
        assert manifest["vuln_hash"].startswith("sha256:")
        assert manifest["patched_hash"].startswith("sha256:")
        assert "created_at" in manifest
        assert manifest["tool_versions"] == {"ida": "9.1", "codeql": "2.20"}

    def test_corrupted_manifest_returns_not_cached(self, tmp_path):
        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        tmp_path.mkdir(exist_ok=True)
        (tmp_path / ".cache_manifest.json").write_text("not json")
        assert not is_cached(tmp_path, v, p)


class TestRunPreprocessingWithCache:
    """Test that run_preprocessing respects caching."""

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_skip_docker_flag(self, mock_run):
        from patchpoc.preprocessing import run_preprocessing

        run_preprocessing(
            Path("/tmp/v"), Path("/tmp/p"), Path("/tmp/out"), skip_docker=True
        )
        mock_run.assert_not_called()

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_cached_skips_docker(self, mock_run, tmp_path):
        """When cache is valid and artifacts are complete, Docker is skipped."""
        from patchpoc.preprocessing import run_preprocessing

        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        out = tmp_path / "output"

        # Set up complete artifacts + cache manifest
        write_cache_manifest(out, v, p)
        vuln_dir = out / "vuln"
        patched_dir = out / "patched"
        vuln_dir.mkdir(parents=True)
        patched_dir.mkdir(parents=True)
        (vuln_dir / "target.BinExport").touch()
        (patched_dir / "target.BinExport").touch()
        (vuln_dir / "codeql-db").mkdir()
        (patched_dir / "codeql-db").mkdir()
        (out / "diff.BinDiff").touch()

        run_preprocessing(v, p, out)
        mock_run.assert_not_called()

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_force_bypasses_cache(self, mock_run, tmp_path):
        """force=True should run Docker even if cached."""
        from patchpoc.preprocessing import run_preprocessing

        v = tmp_path / "v"
        p = tmp_path / "p"
        v.write_bytes(b"vuln")
        p.write_bytes(b"patched")
        out = tmp_path / "output"

        write_cache_manifest(out, v, p)
        vuln_dir = out / "vuln"
        patched_dir = out / "patched"
        vuln_dir.mkdir(parents=True)
        patched_dir.mkdir(parents=True)
        (vuln_dir / "target.BinExport").touch()
        (patched_dir / "target.BinExport").touch()
        (vuln_dir / "codeql-db").mkdir()
        (patched_dir / "codeql-db").mkdir()
        (out / "diff.BinDiff").touch()

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        run_preprocessing(v, p, out, force=True)
        mock_run.assert_called_once()
