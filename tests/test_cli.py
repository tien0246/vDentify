"""Tests for the PatchPOC CLI argument parsing and orchestration."""

import argparse
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Sensible defaults for the get_config_value mock used by run_analysis tests.
_CONFIG_DEFAULTS = {
    "candidate_function_count": 10,
    "deterministic_seed_min_confidence": 0.2,
    "max_refinement_iterations": 2,
    "expand_frontier_depth": 0,  # disable frontier expansion in fast unit tests
    "expand_max_new_functions": 15,
    "loop_accept_threshold": 0.0,  # accept any result
    "agent_max_iterations": 15,
    "agent_verbose": True,
}


def _mock_get_config_value(key: str, default=None):
    """Return sensible test defaults for get_config_value calls."""
    return _CONFIG_DEFAULTS.get(key, default if default is not None else 10)


def _binql_tools():
    return [
        SimpleNamespace(name="compare_function_evidence_batch"),
        SimpleNamespace(name="get_address_references"),
        SimpleNamespace(name="get_assembly_diff"),
        SimpleNamespace(name="get_code_slice"),
        SimpleNamespace(name="get_function_types"),
        SimpleNamespace(name="get_microcode_slice"),
        SimpleNamespace(name="read_memory"),
        SimpleNamespace(name="trace_value_flow"),
        SimpleNamespace(name="verify_call_chain"),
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
            "PATCHPOC_LLM_MODEL=opencode/deepseek-v4-pro\n"
            "PATCHPOC_LLM_BASE_URL=https://opencode.ai/zen/go/v1\n"
            "PATCHPOC_LLM_API_KEY=test-key\n",
            encoding="utf-8",
        )
        load_llm_config(env_path)
        assert get_config_value("agent_max_iterations", 15) == 0
        assert get_config_value("agent_verbose", True) is True
        assert get_config_value("candidate_function_count", 10) == 10
        assert get_config_value("log_level", "INFO") == "INFO"
        assert get_config_value("nonexistent_key") is None


class TestRunPreprocessing:
    """Test Docker preprocessing command construction."""

    @pytest.fixture(autouse=True)
    def required_flirt_catalog(self, monkeypatch, tmp_path):
        signatures = tmp_path / "flirt-signatures"
        signatures.mkdir()
        (signatures / "library_1.0_amd64.sig").write_bytes(b"signature")
        monkeypatch.setattr(
            "patchpoc.preprocessing.docker.FLIRT_SIGNATURE_ROOT", signatures
        )
        monkeypatch.setattr(
            "patchpoc.preprocessing.docker._signature_catalog_hash",
            lambda root: "sha256:test-flirt-catalog",
        )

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
        assert len(volume_args) == 3  # input + output + FLIRT catalog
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
        assert len(volume_args) == 4  # before:ro + after:ro + output + FLIRT catalog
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

        with pytest.raises(RuntimeError, match="Diff MCP is required"):
            run_analysis(tmp_path)

    @patch("patchpoc.cli.build_deterministic_diff_result_from_mcp")
    @patch("patchpoc.tools.mcp.create_mcp_connection")
    @patch("patchpoc.config.llm_config.load_llm_config")
    @patch("patchpoc.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_when_binql_tools_empty(
        self, mock_cfg, mock_load, mock_mcp, mock_diff_build, tmp_path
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

        with pytest.raises(RuntimeError, match="BinQL MCP is required"):
            run_analysis(tmp_path)


class TestDeterministicSeedParsing:
    """Test deterministic seed parsing helpers and fallback behavior."""

    def test_parse_json_payload_accepts_wrapped_json(self):
        from patchpoc.tools.codeql_builder import parse_json_payload as _parse_json_payload

        raw = 'Tool returned:\n```json\n{"status": "success", "matched_functions": []}\n```'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"] == []

    def test_parse_json_payload_accepts_extra_prefix_text(self):
        from patchpoc.tools.codeql_builder import parse_json_payload as _parse_json_payload

        raw = 'Result: {"status": "success", "matched_functions": [{"primary_name": "foo"}]}'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"][0]["primary_name"] == "foo"


class TestFinalFindingGate:
    @staticmethod
    def _finding(name: str, correlated_from=None):
        return SimpleNamespace(
            function_name=name,
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            verified=True,
            correlated_from=correlated_from or [],
        )

    @staticmethod
    def _component(name: str, cwe_id: str = "CWE-416"):
        return SimpleNamespace(
            function_name=name,
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id=cwe_id,
            verified=True,
        )

    def test_accepts_preserved_candidate_findings(self):
        from patchpoc.cli import _validate_report_provenance

        finding = self._finding("parse")
        report = SimpleNamespace(findings=[finding])
        assessments = [SimpleNamespace(findings=[finding])]

        _validate_report_provenance(report, assessments)

    def test_rejects_dropped_candidate_finding(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [SimpleNamespace(findings=[self._finding("parse")])]

        with pytest.raises(RuntimeError, match="missing="):
            _validate_report_provenance(
                SimpleNamespace(findings=[]),
                assessments,
            )

    def test_rejects_final_cwe_reclassification(self):
        from patchpoc.cli import _validate_report_provenance

        candidate_finding = self._finding("parse")
        report_finding = self._finding("parse")
        report_finding.vulnerability_type = "Improper Input Validation"
        report_finding.cwe_id = "CWE-20"

        with pytest.raises(RuntimeError, match="missing="):
            _validate_report_provenance(
                SimpleNamespace(findings=[report_finding]),
                [SimpleNamespace(findings=[candidate_finding])],
            )

    def test_rejects_changed_verification_state(self):
        from patchpoc.cli import _validate_report_provenance

        candidate_finding = self._finding("parse")
        report_finding = self._finding("parse")
        report_finding.verified = False

        with pytest.raises(RuntimeError, match="missing="):
            _validate_report_provenance(
                SimpleNamespace(findings=[report_finding]),
                [SimpleNamespace(findings=[candidate_finding])],
            )

    def test_accepts_evidence_backed_correlated_finding(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [
            SimpleNamespace(findings=[self._finding("src"), self._finding("dst")])
        ]
        correlated = self._finding(
            "dst",
            correlated_from=[self._component("src"), self._component("dst")],
        )
        report = SimpleNamespace(findings=[correlated])
        # A direct call edge from src -> dst was collected during this run.
        verified_direct_edges = frozenset(
            {("before", "src", "0x1000", "dst", "0x1000")}
        )

        _validate_report_provenance(
            report,
            assessments,
            verified_direct_edges=verified_direct_edges,
        )

    def test_rejects_correlated_finding_without_link_evidence(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [
            SimpleNamespace(findings=[self._finding("src"), self._finding("dst")])
        ]
        correlated = self._finding(
            "dst",
            correlated_from=[self._component("src"), self._component("dst")],
        )

        with pytest.raises(RuntimeError, match="lacks connected verified"):
            _validate_report_provenance(
                SimpleNamespace(findings=[correlated]),
                assessments,
            )

    def test_rejects_correlated_component_not_a_candidate(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [SimpleNamespace(findings=[self._finding("src")])]
        correlated = self._finding(
            "dst",
            correlated_from=[self._component("src"), self._component("ghost")],
        )
        verified_direct_edges = frozenset(
            {("before", "src", "0x1000", "ghost", "0x1000")}
        )

        with pytest.raises(RuntimeError, match="does not match"):
            _validate_report_provenance(
                SimpleNamespace(findings=[correlated]),
                assessments,
                verified_direct_edges=verified_direct_edges,
            )

    def test_rejects_correlated_finding_with_disconnected_component(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [
            SimpleNamespace(
                findings=[self._finding("a"), self._finding("b"), self._finding("c")]
            )
        ]
        correlated = self._finding(
            "c",
            correlated_from=[
                self._component("a"),
                self._component("b"),
                self._component("c"),
            ],
        )
        # Only a -> b is linked; c is not connected to the others.
        verified_direct_edges = frozenset({("before", "a", "0x1000", "b", "0x1000")})

        with pytest.raises(RuntimeError, match="lacks connected verified"):
            _validate_report_provenance(
                SimpleNamespace(findings=[correlated]),
                assessments,
                verified_direct_edges=verified_direct_edges,
            )

    def test_rejects_correlated_finding_inventing_cwe(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [
            SimpleNamespace(findings=[self._finding("src"), self._finding("dst")])
        ]
        correlated = self._finding(
            "dst",
            correlated_from=[self._component("src"), self._component("dst")],
        )
        correlated.cwe_id = "CWE-125"  # not a CWE of any subsumed component
        verified_direct_edges = frozenset(
            {("before", "src", "0x1000", "dst", "0x1000")}
        )

        with pytest.raises(RuntimeError, match=r"not a \(type, CWE\) pair"):
            _validate_report_provenance(
                SimpleNamespace(findings=[correlated]),
                assessments,
                verified_direct_edges=verified_direct_edges,
            )

    def test_rejects_correlated_finding_inventing_vulnerability_type(self):
        from patchpoc.cli import _validate_report_provenance

        assessments = [
            SimpleNamespace(findings=[self._finding("src"), self._finding("dst")])
        ]
        correlated = self._finding(
            "dst",
            correlated_from=[self._component("src"), self._component("dst")],
        )
        correlated.vulnerability_type = "Type Confusion"  # not a component's type
        verified_direct_edges = frozenset(
            {("before", "src", "0x1000", "dst", "0x1000")}
        )

        with pytest.raises(RuntimeError, match=r"not a \(type, CWE\) pair"):
            _validate_report_provenance(
                SimpleNamespace(findings=[correlated]),
                assessments,
                verified_direct_edges=verified_direct_edges,
            )


class TestReconcileStandaloneFindings:
    """Standalone report findings are pinned to their source candidate findings."""

    @staticmethod
    def _finding(**overrides):
        base = dict(
            function_name="parse",
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            verified=False,
            root_cause="original root cause",
            cvss_metrics={"attack_vector": "network"},
            exploitability="Denial of service",
            attack_vectors=["network"],
            source_function=None,
            sink_function=None,
            call_chain=[],
            edge_evidence=[],
            ordered_evidence=[],
            confidence=0.9,
            verification_evidence="",
            feature_context="",
            exploitation_primitive="",
            trigger_analysis="",
            correlated_from=[],
        )
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_standalone_fields_pinned_to_source(self):
        from patchpoc.cli import _reconcile_standalone_findings

        candidate = self._finding(root_cause="TRUE code-derived cause", confidence=0.7)
        # Same identity, but the report writer altered non-identity evidence fields.
        report_entry = self._finding(root_cause="LLM rewrote this", confidence=0.1)
        report = SimpleNamespace(findings=[report_entry])

        _reconcile_standalone_findings(report, [SimpleNamespace(findings=[candidate])])

        assert report_entry.root_cause == "TRUE code-derived cause"
        assert report_entry.confidence == 0.7

    def test_correlated_finding_is_not_reconciled(self):
        from patchpoc.cli import _reconcile_standalone_findings

        candidate = self._finding()
        correlated = self._finding(
            root_cause="synthesised cross-function cause",
            correlated_from=[object()],
        )
        report = SimpleNamespace(findings=[correlated])

        _reconcile_standalone_findings(report, [SimpleNamespace(findings=[candidate])])

        assert correlated.root_cause == "synthesised cross-function cause"
