"""Tests for the vDentify CLI argument parsing and orchestration."""

import argparse
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from vdentify.cli import _evidence_failure_payload
from vdentify.config.llm_config import ModelProbeStatus

# Sensible defaults for the get_config_value mock used by run_analysis tests.
_CONFIG_DEFAULTS = {
    "candidate_function_count": 10,
    "deterministic_seed_min_confidence": 0.2,
    "max_evidence_rounds": 2,
    "expand_frontier_depth": 0,  # disable frontier expansion in fast unit tests
    "expand_max_new_functions": 15,
    "report_quality_threshold": 0.0,  # accept any result
    "agent_max_iterations": 15,
    "agent_verbose": True,
}


def test_value_flow_failure_preserves_reason_and_guides_agent():
    payload = _evidence_failure_payload(
        "value_flow",
        {
            "status": "unavailable",
            "reason": "microcode status is missing for the selected function",
            "edges": [],
        },
    )

    assert payload["status"] == "failure"
    assert payload["tool_status"] == "unavailable"
    assert payload["failure"]["reason"] == (
        "microcode status is missing for the selected function"
    )
    assert payload["failure"]["retryable"] is False
    assert any(
        "not proof that no flow exists" in instruction
        for instruction in payload["failure"]["remediation"]
    )


def _mock_get_config_value(key: str, default=None):
    """Return sensible test defaults for get_config_value calls."""
    return _CONFIG_DEFAULTS.get(key, default if default is not None else 10)


def _binql_tools():
    return [
        SimpleNamespace(name="compare_function_evidence_batch"),
        SimpleNamespace(name="get_address_references"),
        SimpleNamespace(name="get_assembly_diff"),
        SimpleNamespace(name="get_pseudocode"),
        SimpleNamespace(name="get_function_types"),
        SimpleNamespace(name="get_microcode_slice"),
        SimpleNamespace(name="list_local_def_use_edges"),
        SimpleNamespace(name="summarize_local_def_use_edges"),
        SimpleNamespace(name="list_call_arguments"),
        SimpleNamespace(name="read_memory"),
        SimpleNamespace(name="check_local_microcode_def_use"),
        SimpleNamespace(name="verify_call_chain"),
    ]


def _parse_args(args: list[str]) -> argparse.Namespace:
    """Use the production parser shared with both runtime entrypoints."""
    from vdentify.cli import build_parser

    return build_parser().parse_args(args)


class TestCLIArgParsing:
    """Test CLI argument parsing."""

    def test_required_args_only(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.before == Path("/tmp/v")
        assert args.after == Path("/tmp/p")
        assert args.output == Path("./output")
        assert args.count == 10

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
            ],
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
            ],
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
            ],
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
            ],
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
            ],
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
            ],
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
            ],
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
            ],
        )
        assert args.before == Path("/tmp/v")
        assert args.after == Path("/tmp/p")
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
        from vdentify.config.llm_config import get_config_value, load_llm_config

        env_path = tmp_path / ".env"
        env_path.write_text(
            "VDENTIFY_LLM_MODEL=opencode/deepseek-v4-pro\n"
            "VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1\n"
            "VDENTIFY_LLM_API_KEY=test-key\n",
            encoding="utf-8",
        )
        load_llm_config(env_path)
        assert get_config_value("agent_max_iterations", 15) == 10
        assert get_config_value("agent_verbose", True) is True
        assert get_config_value("candidate_function_count", 10) == 10
        assert get_config_value("log_level", "INFO") == "INFO"
        assert get_config_value("nonexistent_key") is None


class TestRunPreprocessing:
    """Test Docker preprocessing command construction."""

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

    # Skipping Docker is a preprocessing behaviour, so it is asserted once, in
    # test_preprocessing.py::test_skip_docker_flag. The copy here was identical.

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_same_directory_binaries(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        vuln = tmp_path / "vuln_bin"
        patched = tmp_path / "patched_bin"
        vuln.touch()
        patched.touch()
        output = tmp_path / "output"

        run_preprocessing(vuln, patched, output)

        run_calls = [
            call for call in mock_run.call_args_list
            if len(call[0]) and "run" in call[0][0]
        ]
        assert len(run_calls) == 1
        cmd = run_calls[0][0][0]
        # Single input mount (both in same dir)
        assert "-v" in cmd
        volume_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert len(volume_args) == 3  # input + output + signature database
        assert "/data/input/vuln_bin" in " ".join(cmd)
        assert "/data/input/patched_bin" in " ".join(cmd)

    def test_an_input_inside_the_output_directory_is_refused(self, tmp_path):
        """Preprocessing clears that directory before the container runs.

        The clearing removes whole subtrees, ``vuln`` and ``patched`` among
        them, so a binary stored there is deleted by the very run meant to
        analyse it.
        """
        import pytest

        from vdentify.preprocessing import run_preprocessing

        output = tmp_path / "output"
        (output / "vuln").mkdir(parents=True)
        vuln = output / "vuln" / "binary"
        vuln.touch()
        patched = tmp_path / "patched_bin"
        patched.touch()

        with pytest.raises(ValueError, match="inside the output directory"):
            run_preprocessing(vuln, patched, output)

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_different_directory_binaries(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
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

        cmd = mock_run.call_args_list[-1][0][0]
        volume_args = [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == "-v"]
        assert len(volume_args) == 4  # before:ro + after:ro + output + signature database
        assert "/data/input_before/vuln_bin" in " ".join(cmd)
        assert "/data/input_after/patched_bin" in " ".join(cmd)

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_custom_docker_image(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        vuln = tmp_path / "v"
        vuln.touch()
        patched = tmp_path / "p"
        patched.touch()

        run_preprocessing(vuln, patched, tmp_path / "out", docker_image="custom:v2")

        cmd = mock_run.call_args_list[-1][0][0]
        assert "custom:v2" in cmd

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_docker_failure_raises(self, mock_run, tmp_path):
        from vdentify.preprocessing import run_preprocessing

        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="container OOM killed",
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
        from vdentify.preprocessing import start_mcp_servers

        result = start_mcp_servers(docker_compose_file=Path("/nonexistent/compose.yml"))
        assert result is False

    @patch(
        "vdentify.preprocessing.docker.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "docker"),
    )
    def test_docker_compose_failure(self, mock_run, tmp_path):
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}")
        result = start_mcp_servers(docker_compose_file=compose)
        assert result is False

    @patch("vdentify.preprocessing.docker.subprocess.run")
    def test_compose_wait_passes(self, mock_run, tmp_path):
        """Readiness is patched: compose returning is not the servers answering.

        There is no container healthcheck, so ``--wait`` returns once the service
        is running and ``start_mcp_servers`` polls ``/health`` itself. Unpatched,
        that poll runs its timeout against ports nothing is serving.
        """
        from vdentify.preprocessing import start_mcp_servers

        compose = tmp_path / "docker-compose.yml"
        compose.write_text("services: {}")

        with patch("vdentify.tools.mcp.wait_until_ready", return_value=True):
            result = start_mcp_servers(docker_compose_file=compose)

        assert result is True
        assert "--wait" in mock_run.call_args.args[0]


class TestRunAnalysisFailFast:
    """Test fail-fast behavior when MCP servers are unavailable."""

    @patch("vdentify.tools.mcp.create_mcp_connection")
    @patch("vdentify.config.llm_config.load_llm_config")
    @patch("vdentify.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_when_diff_tools_and_local_artifacts_are_missing(
        self,
        mock_cfg,
        mock_load,
        mock_mcp,
        tmp_path,
    ):
        from vdentify.cli import run_analysis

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

    @patch("vdentify.cli.build_deterministic_diff_result_from_mcp")
    @patch("vdentify.tools.mcp.create_mcp_connection")
    @patch("vdentify.config.llm_config.load_llm_config")
    @patch("vdentify.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_raises_when_binql_tools_empty(
        self, mock_cfg, mock_load, mock_mcp, mock_diff_build, tmp_path,
    ):
        """Evidence-backed analysis must not run without BinQL."""
        from vdentify.cli import run_analysis
        from vdentify.schemas.models import DiffCheckResult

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

    @patch("vdentify.tools.codeql_builder.build_deterministic_evidence_bundle")
    @patch(
        "vdentify.config.llm_config.probe_model_endpoint",
        return_value=ModelProbeStatus.REACHABLE,
    )
    @patch("vdentify.config.llm_config.get_config")
    @patch("vdentify.cli.build_deterministic_diff_result_from_mcp")
    @patch("vdentify.tools.mcp.create_mcp_connection")
    @patch("vdentify.config.llm_config.load_llm_config")
    @patch("vdentify.config.llm_config.get_config_value", side_effect=_mock_get_config_value)
    def test_compact_evidence_progress_event_does_not_require_a_scope(
        self,
        mock_cfg,
        mock_load,
        mock_mcp,
        mock_diff_build,
        mock_get_config,
        mock_probe_tools,
        mock_evidence_build,
        tmp_path,
    ):
        """Regression test: the classic CLI (no TUI, no configured event sink) never
        establishes a run-level event scope, so `current_event_context().run_id` stays
        None throughout. A direct `emit_event(...)` call that skips the same
        `if ...run_id is not None:` guard used everywhere else in this function raises
        `RuntimeError: run_id, scope_id, and group are required to emit an event` —
        surfacing as a spurious "Analysis failed" even though nothing is actually
        wrong. Building the compact evidence bundle must not crash regardless of
        whether a structured event sink is configured.
        """
        from vdentify.cli import run_analysis
        from vdentify.schemas.models import CandidateFunction, DiffCheckResult, EvidenceBundle

        (tmp_path / "vuln").mkdir()
        (tmp_path / "patched").mkdir()

        mock_conn = MagicMock()
        mock_conn.diff_tools = [
            SimpleNamespace(name="get_diff_summary"),
            SimpleNamespace(name="list_matched_functions"),
            SimpleNamespace(name="list_unmatched_functions"),
        ]
        mock_conn.binql_tools = [
            *_binql_tools(),
            SimpleNamespace(name="get_callers"),
            SimpleNamespace(name="get_callees"),
        ]
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        mock_mcp.return_value = mock_conn

        mock_diff_build.return_value = DiffCheckResult(
            total_functions=100,
            candidate_functions=[
                CandidateFunction(
                    primary_name="parse_record",
                    primary_address="0x1000",
                    secondary_name="parse_record",
                    secondary_address="0x1000",
                    similarity=0.9,
                    confidence=0.9,
                ),
            ],
            summary="test",
        )
        mock_get_config.return_value.llm.resolve_model.return_value = "test-model"
        # An empty bundle lets execution reach the later "no candidates" gate — the
        # bug under test fires *before* that gate, inside the compact-evidence scope.
        mock_evidence_build.return_value = EvidenceBundle(candidates=[], semantic_noops=[])

        with pytest.raises(RuntimeError, match="semantic no-ops"):
            run_analysis(tmp_path)


class TestDeterministicSeedParsing:
    """Test deterministic seed parsing helpers and fallback behavior."""

    def test_parse_json_payload_accepts_wrapped_json(self):
        from vdentify.tools.codeql_builder import parse_json_payload as _parse_json_payload

        raw = 'Tool returned:\n```json\n{"status": "success", "matched_functions": []}\n```'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"] == []

    def test_parse_json_payload_accepts_extra_prefix_text(self):
        from vdentify.tools.codeql_builder import parse_json_payload as _parse_json_payload

        raw = 'Result: {"status": "success", "matched_functions": [{"primary_name": "foo"}]}'

        payload = _parse_json_payload(raw)

        assert payload["status"] == "success"
        assert payload["matched_functions"][0]["primary_name"] == "foo"


class TestFinalFindingGate:
    @staticmethod
    def _finding(name: str):
        return SimpleNamespace(
            function_name=name,
            function_address="0x1000",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
        )

    def test_accepts_preserved_candidate_findings(self):
        from vdentify.cli import _validate_report_provenance

        finding = self._finding("parse")
        report = SimpleNamespace(findings=[finding])
        assessments = [SimpleNamespace(findings=[finding])]

        _validate_report_provenance(report, assessments)

    def test_accepts_multiple_findings_from_one_candidate(self):
        from vdentify.cli import _validate_report_provenance

        first = self._finding("parse")
        second = self._finding("copy")
        second.function_address = "0x2000"

        _validate_report_provenance(
            SimpleNamespace(findings=[first, second]),
            [SimpleNamespace(findings=[first, second])],
        )

    def test_accepts_the_same_address_spelled_with_different_padding(self):
        """Identity is the address, not the way a stage spells it.

        The candidate assessment carries the extractor's zero-padded address while
        the report stage restates the same entry point unpadded. Compared as text the
        single finding counted as both an unexpected report entry and a missing
        candidate entry, so a completed analysis that had already classified the
        weakness was discarded as a provenance divergence.
        """
        from vdentify.cli import _validate_report_provenance

        candidate_finding = self._finding("parse")
        candidate_finding.function_address = "0x00000000001c7130"
        report_finding = self._finding("parse")
        report_finding.function_address = "0x1c7130"

        _validate_report_provenance(
            SimpleNamespace(findings=[report_finding]),
            [SimpleNamespace(findings=[candidate_finding])],
        )

    def test_accepts_a_retyped_function_name_at_the_same_address(self):
        """The address identifies the function; the generated name only labels it.

        Every stage that restates a finding retypes the name as an opaque token, and
        a transcription slip in one cannot be normalized the way a differently
        spelled number can. One measured run wrote ``sub_1EF5F5F0`` for the
        candidate's ``sub_1EF5F0`` while address, type, and CWE
        all matched; the finding counted as one unexpected report entry and one
        missing candidate entry, and a correctly classified case was lost.
        """
        from vdentify.cli import _reconcile_report_findings, _validate_report_provenance

        candidate_finding = self._finding("sub_1EF5F0")
        report_finding = self._finding("sub_1EF5F5F0")
        report = SimpleNamespace(findings=[report_finding])
        assessments = [SimpleNamespace(findings=[candidate_finding])]

        _validate_report_provenance(report, assessments)

        # The report still carries the pipeline's spelling, not the retyped one.
        _reconcile_report_findings(report, assessments)
        assert report_finding.function_name == "sub_1EF5F0"

    def test_still_rejects_a_finding_at_an_address_no_candidate_reported(self):
        """Dropping the name from the identity must not weaken the address check."""
        from vdentify.cli import _validate_report_provenance

        candidate_finding = self._finding("parse")
        report_finding = self._finding("parse")
        report_finding.function_address = "0x2000"

        with pytest.raises(RuntimeError, match="unexpected="):
            _validate_report_provenance(
                SimpleNamespace(findings=[report_finding]),
                [SimpleNamespace(findings=[candidate_finding])],
            )

    def test_rejects_dropped_candidate_finding(self):
        from vdentify.cli import _validate_report_provenance

        assessments = [SimpleNamespace(findings=[self._finding("parse")])]

        with pytest.raises(RuntimeError, match="missing="):
            _validate_report_provenance(
                SimpleNamespace(findings=[]),
                assessments,
            )

    def test_rejects_final_cwe_reclassification(self):
        from vdentify.cli import _validate_report_provenance

        candidate_finding = self._finding("parse")
        report_finding = self._finding("parse")
        report_finding.vulnerability_type = "Improper Input Validation"
        report_finding.cwe_id = "CWE-20"

        with pytest.raises(RuntimeError, match="missing="):
            _validate_report_provenance(
                SimpleNamespace(findings=[report_finding]),
                [SimpleNamespace(findings=[candidate_finding])],
            )

class TestReportWithoutFindings:
    """A run that classified nothing gets a code-built report, not an LLM call."""

    def test_report_is_schema_valid_and_claims_nothing(self):
        from vdentify.cli import _build_report_without_findings

        diff_result = SimpleNamespace(
            candidate_functions=[object(), object()],
            summary="Two functions changed in libfoo.so.",
        )

        report = _build_report_without_findings(diff_result)

        assert report.total_findings == 0
        assert report.findings == []
        assert "2 candidate function(s)" in report.executive_summary
        assert "found no evidence-backed vulnerability" in report.executive_summary
        assert report.unresolved_hypotheses == 0
        assert report.analysis_incomplete is False
        assert report.binary_info == "Two functions changed in libfoo.so."
        assert "No evidence-backed security risk" in report.overall_risk_assessment
        assert any("Apply the analyzed patch" in item for item in report.recommendations)

    def test_unresolved_hypothesis_is_not_rendered_as_a_clean_result(self):
        from vdentify.cli import _build_report_without_findings

        assessment = SimpleNamespace(
            conclusion="unresolved",
            evidence_requests=[],
            weakness_hypotheses=[
                SimpleNamespace(
                    evidence_status="unresolved",
                    invariant="Managed object reachability remains unresolved.",
                ),
            ],
        )

        report = _build_report_without_findings(
            SimpleNamespace(candidate_functions=[object()], summary="One changed function."),
            [assessment],
        )

        assert report.unresolved_hypotheses == 1
        assert report.unresolved_hypothesis_summaries == [
            "Managed object reachability remains unresolved.",
        ]
        assert report.analysis_incomplete is True
        assert "No reportable vulnerabilities" in report.executive_summary
        assert "1 unresolved security hypothesis" in report.executive_summary
        assert {item.code for item in report.analysis_diagnostics} == {
            "unresolved_security_hypotheses",
        }

    def test_multiple_unresolved_hypotheses_are_counted(self):
        from vdentify.cli import _build_report_without_findings

        assessment = SimpleNamespace(
            conclusion="unresolved",
            evidence_requests=[],
            weakness_hypotheses=[
                SimpleNamespace(evidence_status="unresolved", invariant="First gap."),
                SimpleNamespace(evidence_status="unresolved", invariant="Second gap."),
                SimpleNamespace(evidence_status="unresolved", invariant="Third gap."),
            ],
        )

        report = _build_report_without_findings(
            SimpleNamespace(candidate_functions=[object()], summary="One changed function."),
            [assessment],
        )

        assert report.unresolved_hypotheses == 3
        assert "3 unresolved security hypothesis" in report.executive_summary

    def test_report_survives_a_diff_result_without_a_summary(self):
        from vdentify.cli import _build_report_without_findings

        report = _build_report_without_findings(
            SimpleNamespace(candidate_functions=[], summary=""),
        )

        assert report.total_findings == 0
        assert "0 candidate function(s)" in report.binary_info

    def test_deterministic_result_exposes_the_crew_result_surface(self):
        from vdentify.cli import (
            _build_report_without_findings,
            _DeterministicReportResult,
        )

        report = _build_report_without_findings(
            SimpleNamespace(candidate_functions=[], summary=""),
        )

        result = _DeterministicReportResult(report)

        assert result.pydantic is report
        assert result.json_dict["total_findings"] == 0
        assert '"total_findings":0' in result.raw.replace(" ", "")
        assert result.token_usage.total_tokens == 0


class TestReconcileReportFindings:
    """Report findings are pinned to their source candidate findings."""

    @staticmethod
    def _finding(**overrides):
        base = {
            "function_name": "parse",
            "function_address": "0x1000",
            "vulnerability_type": "Use-After-Free",
            "cwe_id": "CWE-416",
            "root_cause": "original root cause",
            "severity": "high",
            "exploitability": "Denial of service",
            "attack_vectors": ["network"],
            "source_function": None,
            "sink_function": None,
            "call_chain": [],
            "edge_evidence": [],
            "ordered_evidence": [],
            "confidence": 0.9,
            "analysis_status": "unresolved",
            "feature_context": "",
            "exploitation_primitive": "",
            "trigger_analysis": "",
        }
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_classified_fields_are_pinned_to_source(self):
        from vdentify.cli import _reconcile_report_findings

        candidate = self._finding(
            root_cause="TRUE code-derived cause",
            confidence=0.7,
            analysis_status="supported",
        )
        # Same identity, but the report writer altered non-identity evidence fields.
        report_entry = self._finding(root_cause="LLM rewrote this", confidence=0.1)
        report = SimpleNamespace(findings=[report_entry])

        _reconcile_report_findings(report, [SimpleNamespace(findings=[candidate])])

        assert report_entry.root_cause == "TRUE code-derived cause"
        assert report_entry.confidence == 0.7
        assert report_entry.analysis_status == "supported"


class TestUnfulfilledEvidenceRequests:
    """The CLI filter must use the pipeline's complete-function request identity."""

    @staticmethod
    def _request(**overrides):
        from vdentify.schemas.models import EvidenceRequest

        base = {
            "kind": "pseudocode",
            "role": "after",
            "function_name_or_address": "parse_header",
            "reason": "need the bounds check region",
        }
        base.update(overrides)
        return EvidenceRequest(**base)

    def test_different_functions_are_distinct(self):
        from vdentify.cli import _unfulfilled_evidence_requests

        answered = self._request(function_name_or_address="parse_header")
        pending = self._request(function_name_or_address="parse_body")

        remaining = _unfulfilled_evidence_requests(
            [answered, pending],
            [SimpleNamespace(request=answered)],
        )

        assert remaining == [pending]

    def test_exact_repeat_request_is_dropped(self):
        from vdentify.cli import _unfulfilled_evidence_requests

        answered = self._request()
        repeat = self._request(reason="asking once more")

        remaining = _unfulfilled_evidence_requests(
            [repeat],
            [SimpleNamespace(request=answered)],
        )

        assert remaining == []


class TestTaxonomyReadiness:
    def test_open_evidence_requests_no_longer_block_taxonomy(self):
        """A finding-shaped hypothesis is classified even while its frontier is open.

        The old ``_taxonomy_must_wait`` gate handed control back to the pipeline
        whenever any evidence request remained, which blocked classification of an
        already finding-shaped hypothesis. CWE identity and evidence completeness are
        separate decisions now, so the gate was removed.
        """
        import vdentify.cli as cli

        assert not hasattr(cli, "_taxonomy_must_wait")


class TestLabelResolution:
    """The CLI is where an agent's labels become the identifiers the ledger keys on.

    Nothing downstream of these two functions works in label space: the hypothesis
    ledger, the finding gate, and the cross-round merge all key on digests. Getting
    the translation wrong is indistinguishable from an agent hallucinating a digest,
    which is exactly what the labels were introduced to prevent.
    """

    @staticmethod
    def _candidate(change_ids=("change-a", "change-b")):
        from vdentify.schemas.models import (
            FunctionEvidencePair,
            SemanticChangeInstance,
            SemanticChangeUnit,
        )

        return FunctionEvidencePair(
            candidate_id="candidate-1",
            similarity=0.9,
            confidence=0.9,
            change_units=[
                SemanticChangeUnit(
                    change_id=change_id,
                    fingerprint=f"fingerprint-{change_id}",
                    instances=[SemanticChangeInstance(candidate_id="candidate-1")],
                    occurrence_count=1,
                    provenance="normalized_ctree",
                )
                for change_id in change_ids
            ],
        )

    @staticmethod
    def _hypothesis(**overrides):
        from vdentify.schemas.models import WeaknessHypothesis

        fields = {
            "evidence_status": "supported",
            "invariant": "The destination must stay inside its allocated object.",
            "causal_operation": "copies a caller-supplied length",
            "demonstrated_effect": "writes past the destination object",
            "candidate_cwe_ids": ["CWE-787"],
        }
        fields.update(overrides)
        return WeaknessHypothesis(**fields)

    @staticmethod
    def _prior(hypothesis_id, action="support"):
        from vdentify.schemas.models import HypothesisRevision

        return HypothesisRevision(
            hypothesis_id=hypothesis_id,
            action=action,
            invariant="An earlier reading of the same change.",
            causal_operation="reads a caller-supplied length",
            demonstrated_effect="reads past the source object",
            candidate_cwe_ids=["CWE-125"],
        )

    def test_refines_preserves_a_claim_identity_across_a_refinement(self):
        """A refined claim keeps its identity; without this it forked in the ledger.

        ``hypothesis_id`` is derived from the invariant, causal operation, and
        demonstrated effect, so refining any of that wording yields a different
        digest. The refined claim would then register as a second, competing
        hypothesis while the original stayed in the ledger unrefuted.
        """
        from vdentify.cli import _resolve_investigation_labels
        from vdentify.schemas.models import CandidateInvestigation

        candidate = self._candidate()
        prior = self._prior("prior-digest")
        refined = self._hypothesis(
            refines="H1",
            demonstrated_effect="writes past the destination object by four bytes",
            change_labels=["C1"],
        )
        assert refined.hypothesis_id != "prior-digest"
        investigation = CandidateInvestigation(
            analyses=[], weakness_hypotheses=[refined],
        )

        _resolve_investigation_labels(candidate, investigation, (prior,))

        assert investigation.weakness_hypotheses[0].hypothesis_id == "prior-digest"
        assert investigation.candidate_id == "candidate-1"

    def test_a_new_claim_keeps_its_derived_identity(self):
        from vdentify.cli import _resolve_investigation_labels
        from vdentify.schemas.models import CandidateInvestigation

        candidate = self._candidate()
        fresh = self._hypothesis(change_labels=["C1"])
        derived = fresh.hypothesis_id
        investigation = CandidateInvestigation(
            analyses=[], weakness_hypotheses=[fresh],
        )

        _resolve_investigation_labels(
            candidate, investigation, (self._prior("prior-digest"),),
        )

        assert investigation.weakness_hypotheses[0].hypothesis_id == derived

    def test_a_hypothesis_claims_only_the_changes_it_named(self):
        """The fix for a collapse that could report at most one weakness per candidate.

        Every hypothesis used to be handed the candidate's entire ``change_ids``
        list, because nothing ever asked which change a claim explained.
        ``_gate_findings`` reads that list as "the changes this finding claims" and
        keeps one finding per change, so the first finding claimed every change and
        every sibling was dropped as a competing reading of it.
        """
        from vdentify.cli import _resolve_investigation_labels
        from vdentify.schemas.models import CandidateInvestigation

        candidate = self._candidate()
        investigation = CandidateInvestigation(
            analyses=[],
            weakness_hypotheses=[
                self._hypothesis(change_labels=["C1"]),
                self._hypothesis(
                    causal_operation="frees the object before its last use",
                    demonstrated_effect="dereferences a reclaimed object",
                    change_labels=["C2"],
                ),
            ],
        )

        _resolve_investigation_labels(candidate, investigation, ())

        claimed = [h.change_ids for h in investigation.weakness_hypotheses]
        assert claimed == [["change-a"], ["change-b"]]
        # Nothing is left in label space for a later stage to reinterpret.
        assert all(h.change_labels == [] for h in investigation.weakness_hypotheses)
        assert all(h.refines == "" for h in investigation.weakness_hypotheses)

    def test_a_refutation_naming_no_known_claim_is_dropped_not_propagated(self):
        """An unresolvable withdrawal must withdraw nothing.

        The task guardrail rejects unknown labels first, so reaching here means the
        analyst could not comply across every retry. Keeping the hypothesis is the
        conservative outcome; propagating an empty target would have made
        ``_merge_round_artifacts`` discard the whole round.
        """
        from vdentify.cli import _resolve_investigation_labels
        from vdentify.schemas.models import (
            CandidateInvestigation,
            HypothesisRefutation,
        )

        candidate = self._candidate()
        investigation = CandidateInvestigation(
            analyses=[],
            hypothesis_refutations=[
                HypothesisRefutation(
                    hypothesis_label="H1",
                    reason="The microcode contradicts the recorded operation.",
                ),
                HypothesisRefutation(
                    hypothesis_label="H9",
                    reason="This label was never offered by the task.",
                ),
            ],
        )

        _resolve_investigation_labels(
            candidate, investigation, (self._prior("prior-digest"),),
        )

        assert [r.hypothesis_id for r in investigation.hypothesis_refutations] == [
            "prior-digest",
        ]

    def test_classification_labels_resolve_to_the_recorded_hypotheses(self):
        from vdentify.cli import _resolve_classification_labels
        from vdentify.schemas.models import (
            CandidateClassification,
            CweAdjudication,
            SeverityLevel,
            VulnerabilityFinding,
        )

        candidate = self._candidate()
        recorded = [
            self._hypothesis(),
            self._hypothesis(
                causal_operation="frees the object before its last use",
                demonstrated_effect="dereferences a reclaimed object",
            ),
        ]
        finding = VulnerabilityFinding(
            function_name="copy_field",
            function_address="0x1000",
            hypothesis_label="H2",
            vulnerability_type="use after free",
            cwe_id="CWE-416",
            root_cause="The object is reclaimed before its last use.",
            severity=SeverityLevel.HIGH,
            exploitability="Reclaimed object state is reachable.",
            attack_vectors=["network"],
            confidence=0.8,
        )
        classification = CandidateClassification(
            findings=[finding],
            cwe_adjudications=[
                CweAdjudication(
                    hypothesis_label="H2",
                    selected_cwe_id="CWE-416",
                    rationale="The lifetime evidence matches this record exactly.",
                ),
                CweAdjudication(
                    hypothesis_label="H5",
                    decision="taxonomy_gap",
                    selected_cwe_id=None,
                    rationale="This label was never recorded by the investigation.",
                ),
            ],
        )

        _resolve_classification_labels(candidate, classification, recorded)

        assert classification.candidate_id == "candidate-1"
        assert (
            classification.findings[0].hypothesis_id == recorded[1].hypothesis_id
        )
        assert classification.findings[0].hypothesis_label == ""
        # The unresolvable adjudication is dropped rather than left keyed to nothing,
        # where it would have looked like an adjudication for a real hypothesis.
        assert [a.hypothesis_id for a in classification.cwe_adjudications] == [
            recorded[1].hypothesis_id,
        ]

    def test_a_resolved_classification_still_survives_a_checkpoint_round_trip(self):
        """Clearing a consumed label must not make the record unreadable.

        The pipeline writes each assessment to a checkpoint and validates it back on
        the next run. Resolution clears the labels by assignment, which no field
        constraint sees, so a constraint that refused the cleared value only ever
        failed on the way back in — and it failed the whole run, for three of four
        measured cases, before a single candidate was analysed.
        """
        from vdentify.cli import _resolve_classification_labels
        from vdentify.schemas.models import (
            CandidateClassification,
            CweAdjudication,
        )

        classification = CandidateClassification(
            findings=[],
            cwe_adjudications=[
                CweAdjudication(
                    hypothesis_label="H1",
                    decision="insufficient_evidence",
                    selected_cwe_id=None,
                    rationale="The terminal lifetime witness remains unresolved.",
                ),
            ],
        )
        recorded = [self._hypothesis()]

        _resolve_classification_labels(self._candidate(), classification, recorded)
        assert classification.cwe_adjudications[0].hypothesis_label == ""

        restored = CandidateClassification.model_validate(
            classification.model_dump(mode="json"),
        )
        assert restored.cwe_adjudications[0].decision == "insufficient_evidence"
        assert restored.cwe_adjudications[0].selected_cwe_id is None

    def test_the_response_schema_still_demands_an_adjudication_label(self):
        """Accepting the cleared value must not make the field optional to emit."""
        from vdentify.schemas.models import CweAdjudication

        schema = CweAdjudication.model_json_schema()

        assert "hypothesis_label" in schema["required"]
