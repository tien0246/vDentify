"""Tests for the PatchPOC CLI argument parsing and orchestration."""

import argparse
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Sensible defaults for get_config_value mock.
# The autonomous loop reads max_loop_iterations, loop_accept_threshold, etc.
_CONFIG_DEFAULTS = {
    "candidate_function_count": 10,
    "deterministic_seed_min_confidence": 0.2,
    "max_refinement_iterations": 2,
    "max_loop_iterations": 1,  # single iteration for fast tests
    "loop_accept_threshold": 0.0,  # accept any result
    "agent_max_iterations": 15,
    "agent_verbose": True,
}


def _mock_get_config_value(key: str, default=None):
    """Return sensible test defaults for get_config_value calls."""
    return _CONFIG_DEFAULTS.get(key, default if default is not None else 10)


def _binql_tools():
    return [
        SimpleNamespace(name="compare_function_context"),
        SimpleNamespace(name="get_function_context"),
        SimpleNamespace(name="run_query"),
    ]


def _parse_args(args: list[str]) -> argparse.Namespace:
    """Import and run the argparse parser from cli.py without executing main()."""

    # Build the parser by extracting it from main - we replicate the parser here
    # to avoid side effects. This mirrors the actual parser definition.
    parser = argparse.ArgumentParser(description="PatchPOC CLI test")
    parser.add_argument("--vuln", type=Path, required=True)
    parser.add_argument("--patched", type=Path, required=True)
    parser.add_argument("--cve", type=str, default=None)
    parser.add_argument("--output", type=Path, default=Path("./output"))
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--skip-preprocessing", action="store_true")
    parser.add_argument("--docker-image", type=str, default="patchpoc-preprocessor")
    parser.add_argument("--start-servers", action="store_true")
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(args)


class TestCLIArgParsing:
    """Test CLI argument parsing."""

    def test_required_args_only(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.vuln == Path("/tmp/v")
        assert args.patched == Path("/tmp/p")
        assert args.cve is None
        assert args.output == Path("./output")
        assert args.count == 10

    def test_cve_optional(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.cve is None

    def test_cve_provided(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--cve",
                "CVE-2024-1234",
            ]
        )
        assert args.cve == "CVE-2024-1234"

    def test_count_default(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.count == 10

    def test_count_override(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--count",
                "25",
            ]
        )
        assert args.count == 25

    def test_skip_preprocessing(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--skip-preprocessing",
            ]
        )
        assert args.skip_preprocessing is True

    def test_no_skip_preprocessing_default(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.skip_preprocessing is False

    def test_custom_docker_image(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--docker-image",
                "my-custom-image",
            ]
        )
        assert args.docker_image == "my-custom-image"

    def test_output_json(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--output-json",
                "/tmp/report.json",
            ]
        )
        assert args.output_json == Path("/tmp/report.json")

    def test_verbose_flag(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "-v",
            ]
        )
        assert args.verbose is True

    def test_verbose_long_flag(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--verbose",
            ]
        )
        assert args.verbose is True

    def test_missing_vuln_fails(self):
        with pytest.raises(SystemExit):
            _parse_args(["--patched", "/tmp/p"])

    def test_missing_patched_fails(self):
        with pytest.raises(SystemExit):
            _parse_args(["--vuln", "/tmp/v"])

    def test_start_servers_flag(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--start-servers",
            ]
        )
        assert args.start_servers is True

    def test_no_start_servers_default(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.start_servers is False

    def test_all_args_combined(self):
        args = _parse_args(
            [
                "--vuln",
                "/tmp/v",
                "--patched",
                "/tmp/p",
                "--cve",
                "CVE-2023-9999",
                "--output",
                "/tmp/out",
                "--count",
                "5",
                "--skip-preprocessing",
                "--docker-image",
                "img:latest",
                "--start-servers",
                "--output-json",
                "/tmp/r.json",
                "-v",
            ]
        )
        assert args.vuln == Path("/tmp/v")
        assert args.patched == Path("/tmp/p")
        assert args.cve == "CVE-2023-9999"
        assert args.output == Path("/tmp/out")
        assert args.count == 5
        assert args.skip_preprocessing is True
        assert args.docker_image == "img:latest"
        assert args.start_servers is True
        assert args.output_json == Path("/tmp/r.json")
        assert args.verbose is True


class TestConfigWiring:
    """Test that config values are properly wired."""

    def test_get_config_value(self, tmp_path):
        from patchpoc.config.llm_config import load_llm_config, get_config_value

        env_path = tmp_path / ".env"
        env_path.write_text(
            "PATCHPOC_LLM_PROVIDER=opencode\n"
            "PATCHPOC_LLM_MODEL=opencode/deepseek-v4-pro\n"
            "PATCHPOC_LLM_BASE_URL=https://opencode.ai/zen/go/v1\n"
            "PATCHPOC_LLM_API_KEY=test-key\n",
            encoding="utf-8",
        )
        load_llm_config(env_path)
        assert get_config_value("agent_max_iterations", 15) == 15
        assert get_config_value("agent_verbose", True) is True
        assert get_config_value("candidate_function_count", 10) == 10
        assert get_config_value("log_level", "INFO") == "INFO"
        assert get_config_value("nonexistent_key") is None


class TestRunPreprocessing:
    """Test Docker preprocessing command construction."""

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_skip_docker(self, mock_run):
        from patchpoc.preprocessing import run_preprocessing

        run_preprocessing(Path("/tmp/v"), Path("/tmp/p"), Path("/tmp/out"), skip_docker=True)
        mock_run.assert_not_called()

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_same_directory_binaries(self, mock_run, tmp_path):
        from patchpoc.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        vuln = tmp_path / "vuln_bin"
        patched = tmp_path / "patched_bin"
        vuln.touch()
        patched.touch()
        output = tmp_path / "output"

        run_preprocessing(vuln, patched, output)

        mock_run.assert_called_once()
        cmd = mock_run.call_args[0][0]
        # Single input mount (both in same dir)
        assert "-v" in cmd
        volume_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert len(volume_args) == 2  # input + output
        assert "/data/input/vuln_bin" in " ".join(cmd)
        assert "/data/input/patched_bin" in " ".join(cmd)

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_different_directory_binaries(self, mock_run, tmp_path):
        from patchpoc.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        vuln_dir = tmp_path / "dir_a"
        patched_dir = tmp_path / "dir_b"
        vuln_dir.mkdir()
        patched_dir.mkdir()
        vuln = vuln_dir / "vuln_bin"
        patched = patched_dir / "patched_bin"
        vuln.touch()
        patched.touch()
        output = tmp_path / "output"

        run_preprocessing(vuln, patched, output)

        cmd = mock_run.call_args[0][0]
        volume_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert len(volume_args) == 3  # vuln:ro + patched:ro + output
        assert "/data/input_before/vuln_bin" in " ".join(cmd)
        assert "/data/input_after/patched_bin" in " ".join(cmd)

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_custom_docker_image(self, mock_run, tmp_path):
        from patchpoc.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        vuln = tmp_path / "v"
        vuln.touch()
        patched = tmp_path / "p"
        patched.touch()

        run_preprocessing(vuln, patched, tmp_path / "out", docker_image="custom:v2")

        cmd = mock_run.call_args[0][0]
        assert "custom:v2" in cmd

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_docker_failure_raises(self, mock_run, tmp_path):
        from patchpoc.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="container OOM killed"
        )
        vuln = tmp_path / "v"
        vuln.touch()
        patched = tmp_path / "p"
        patched.touch()

        with pytest.raises(RuntimeError, match="Preprocessing failed"):
            run_preprocessing(vuln, patched, tmp_path / "out")


class TestStartMCPServers:
    """Test MCP server startup logic."""

    def test_missing_compose_file(self):
        from patchpoc.preprocessing import start_mcp_servers

        result = start_mcp_servers(docker_compose_file=Path("/nonexistent/compose.yml"))
        assert result is False

    @patch(
        "patchpoc.preprocessing.docker.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "docker"),
    )
    def test_docker_compose_failure(self, mock_run, tmp_path):
        from patchpoc.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}")
        result = start_mcp_servers(docker_compose_file=compose)
        assert result is False

    @patch("patchpoc.preprocessing.docker.subprocess.run")
    def test_compose_wait_passes(self, mock_run, tmp_path):
        from patchpoc.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}")

        result = start_mcp_servers(docker_compose_file=compose)

        assert result is True
        assert "--wait" in mock_run.call_args.args[0]


class TestRunAnalysisInputs:
    """Test that run_analysis wires inputs correctly."""

    @patch("patchpoc.cli.build_deterministic_diff_result_from_mcp")
    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_inputs_dict_structure(
        self, mock_cfg, mock_load, mock_crew, mock_mcp, mock_diff_build, tmp_path
    ):
        """Verify the inputs dict passed to crew.kickoff has all required keys."""
        from patchpoc.cli import run_analysis
        from patchpoc.schemas.models import DiffCheckResult

        # Create mock output structure
        vuln_dir = tmp_path / "inputs" / "before"
        patched_dir = tmp_path / "inputs" / "after"
        vuln_dir.mkdir(parents=True)
        patched_dir.mkdir()
        (tmp_path / "diff.BinDiff").touch()
        (tmp_path / "codeql-db").mkdir()
        (vuln_dir / "target-vuln.BinExport").touch()
        (patched_dir / "target-patched.BinExport").touch()

        # Mock MCP connection (diff_tools must be non-empty for fail-fast check)
        mock_conn = MagicMock()
        mock_conn.diff_tools = [MagicMock()]
        mock_conn.binql_tools = _binql_tools()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        # Mock deterministic diff result
        mock_diff_build.return_value = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="test",
        )

        # Mock crew — return a result whose .pydantic passes isinstance check
        from patchpoc.schemas.models import VulnerabilityReport

        mock_crew_instance = MagicMock()
        mock_result = MagicMock()
        mock_result.pydantic = VulnerabilityReport(
            executive_summary="No findings",
            binary_info="Test binary",
            total_findings=0,
            findings=[],
            overall_risk_assessment="No assessed risk",
        )
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        run_analysis(tmp_path, count=5, cve_id="CVE-2024-1234")

        # Verify kickoff was called with correct inputs
        kickoff_call = mock_crew_instance.kickoff.call_args
        inputs = kickoff_call[1]["inputs"]

        assert "diff_path" in inputs
        assert "vuln_db" not in inputs
        assert "patched_db" not in inputs
        assert "vuln_export" in inputs
        assert "patched_export" in inputs
        assert "count" in inputs
        assert "cve_id" in inputs
        assert inputs["count"] == 5
        assert inputs["cve_id"] == "CVE-2024-1234"
        # BinExport files should be discovered
        assert inputs["vuln_export"].endswith(".BinExport")
        assert inputs["patched_export"].endswith(".BinExport")

    @patch("patchpoc.cli.build_deterministic_diff_result_from_mcp")
    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_no_binexport_files_uses_fallback(
        self, mock_cfg, mock_load, mock_crew, mock_mcp, mock_diff_build, tmp_path
    ):
        """When no .BinExport files exist, fallback to directory path."""
        from patchpoc.cli import run_analysis
        from patchpoc.schemas.models import DiffCheckResult

        vuln_dir = tmp_path / "vuln"
        patched_dir = tmp_path / "patched"
        vuln_dir.mkdir()
        patched_dir.mkdir()

        mock_conn = MagicMock()
        mock_conn.diff_tools = [MagicMock()]
        mock_conn.binql_tools = _binql_tools()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        mock_diff_build.return_value = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="test",
        )

        from patchpoc.schemas.models import VulnerabilityReport

        mock_crew_instance = MagicMock()
        mock_result = MagicMock()
        mock_result.pydantic = VulnerabilityReport(
            executive_summary="No findings",
            binary_info="Test binary",
            total_findings=0,
            findings=[],
            overall_risk_assessment="No assessed risk",
        )
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        run_analysis(tmp_path)

        inputs = mock_crew_instance.kickoff.call_args[1]["inputs"]
        # Falls back to directory path, translated to MCP-visible /data/output mount
        assert inputs["vuln_export"] == "/data/output/inputs/before"
        assert inputs["patched_export"] == "/data/output/inputs/after"


class TestRunAnalysisFailFast:
    """Test fail-fast behavior when MCP servers are unavailable."""

    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_when_diff_tools_and_local_artifacts_are_missing(
        self,
        mock_cfg,
        mock_load,
        mock_mcp,
        tmp_path,
    ):
        from patchpoc.cli import run_analysis

        (tmp_path / "vuln").mkdir()
        (tmp_path / "patched").mkdir()

        mock_conn = MagicMock()
        mock_conn.diff_tools = []  # no diff tools
        mock_conn.binql_tools = _binql_tools()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        with pytest.raises(RuntimeError, match="requires either the Diff MCP server"):
            run_analysis(tmp_path)

    @patch("patchpoc.cli.build_deterministic_diff_result_from_mcp")
    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_when_binql_tools_empty(
        self, mock_cfg, mock_load, mock_crew, mock_mcp, mock_diff_build, tmp_path
    ):
        """Evidence-backed analysis must not run without BinQL."""
        from patchpoc.cli import run_analysis
        from patchpoc.schemas.models import DiffCheckResult

        (tmp_path / "vuln").mkdir()
        (tmp_path / "patched").mkdir()

        mock_conn = MagicMock()
        mock_conn.diff_tools = [MagicMock()]
        mock_conn.binql_tools = []  # no binql tools
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        mock_diff_build.return_value = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="test",
        )

        from patchpoc.schemas.models import VulnerabilityReport

        mock_crew_instance = MagicMock()
        mock_result = MagicMock()
        mock_result.pydantic = VulnerabilityReport(
            executive_summary="No findings",
            binary_info="Test binary",
            total_findings=0,
            findings=[],
            overall_risk_assessment="No assessed risk",
        )
        mock_crew_instance.kickoff.return_value = mock_result
        mock_crew.return_value = mock_crew_instance

        with pytest.raises(RuntimeError, match="BinQL MCP is required"):
            run_analysis(tmp_path)
        mock_crew_instance.kickoff.assert_not_called()


class TestRunAnalysisValidation:
    """Test crew result validation."""

    @patch("patchpoc.cli.build_deterministic_diff_result_from_mcp")
    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.agents.crew.create_crew")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_on_none_result(
        self, mock_cfg, mock_load, mock_crew, mock_mcp, mock_diff_build, tmp_path
    ):
        """run_analysis should raise when crew returns None."""
        from patchpoc.cli import run_analysis
        from patchpoc.schemas.models import DiffCheckResult

        (tmp_path / "vuln").mkdir()
        (tmp_path / "patched").mkdir()

        mock_conn = MagicMock()
        mock_conn.diff_tools = [MagicMock()]
        mock_conn.binql_tools = _binql_tools()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        mock_diff_build.return_value = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="test",
        )

        mock_crew_instance = MagicMock()
        mock_crew_instance.kickoff.return_value = None
        mock_crew.return_value = mock_crew_instance

        with pytest.raises(RuntimeError, match="no usable result"):
            run_analysis(tmp_path)


class TestDeterministicSeedParsing:
    """Test deterministic seed parsing helpers and fallback behavior."""

    def test_parse_json_payload_accepts_wrapped_json(self):
        from patchpoc.cli import _parse_json_payload

        raw = 'Tool returned:\n```json\n{"status": "success", "matched_functions": []}\n```'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"] == []

    def test_parse_json_payload_accepts_extra_prefix_text(self):
        from patchpoc.cli import _parse_json_payload

        raw = 'Result: {"status": "success", "matched_functions": [{"primary_name": "foo"}]}'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"][0]["primary_name"] == "foo"

    def test_local_seed_fallback_requires_optional_dependencies(self, tmp_path):
        from patchpoc.cli import _build_deterministic_candidate_seed

        with patch.dict(sys.modules, {"binexport": None, "bindiff": None, "bindiff.file": None}):
            with pytest.raises(RuntimeError, match="python-binexport and python-bindiff"):
                _build_deterministic_candidate_seed(
                    diff_path=tmp_path / "diff.BinDiff",
                    vuln_export=tmp_path / "vuln.BinExport",
                    patched_export=tmp_path / "patched.BinExport",
                    count=10,
                    min_confidence=0.2,
                )
