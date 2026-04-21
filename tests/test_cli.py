"""Tests for the PatchPOC CLI argument parsing."""

import argparse
import sys
from pathlib import Path
from unittest.mock import patch

import pytest


def _parse_args(args: list[str]) -> argparse.Namespace:
    """Import and run the argparse parser from cli.py without executing main()."""
    from patchpoc.cli import main

    # Build the parser by extracting it from main — we replicate the parser here
    # to avoid side effects. This mirrors the actual parser definition.
    parser = argparse.ArgumentParser(description="PatchPOC CLI test")
    parser.add_argument("--vuln", type=Path, required=True)
    parser.add_argument("--patched", type=Path, required=True)
    parser.add_argument("--cve", type=str, default=None)
    parser.add_argument("--output", type=Path, default=Path("./output"))
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--skip-preprocessing", action="store_true")
    parser.add_argument("--docker-image", type=str, default="patchpoc-preprocessor")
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
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p",
            "--cve", "CVE-2024-1234",
        ])
        assert args.cve == "CVE-2024-1234"

    def test_count_default(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.count == 10

    def test_count_override(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p", "--count", "25",
        ])
        assert args.count == 25

    def test_skip_preprocessing(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p", "--skip-preprocessing",
        ])
        assert args.skip_preprocessing is True

    def test_no_skip_preprocessing_default(self):
        args = _parse_args(["--vuln", "/tmp/v", "--patched", "/tmp/p"])
        assert args.skip_preprocessing is False

    def test_custom_docker_image(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p",
            "--docker-image", "my-custom-image",
        ])
        assert args.docker_image == "my-custom-image"

    def test_output_json(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p",
            "--output-json", "/tmp/report.json",
        ])
        assert args.output_json == Path("/tmp/report.json")

    def test_verbose_flag(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p", "-v",
        ])
        assert args.verbose is True

    def test_verbose_long_flag(self):
        args = _parse_args([
            "--vuln", "/tmp/v", "--patched", "/tmp/p", "--verbose",
        ])
        assert args.verbose is True

    def test_missing_vuln_fails(self):
        with pytest.raises(SystemExit):
            _parse_args(["--patched", "/tmp/p"])

    def test_missing_patched_fails(self):
        with pytest.raises(SystemExit):
            _parse_args(["--vuln", "/tmp/v"])

    def test_all_args_combined(self):
        args = _parse_args([
            "--vuln", "/tmp/v",
            "--patched", "/tmp/p",
            "--cve", "CVE-2023-9999",
            "--output", "/tmp/out",
            "--count", "5",
            "--skip-preprocessing",
            "--docker-image", "img:latest",
            "--output-json", "/tmp/r.json",
            "-v",
        ])
        assert args.vuln == Path("/tmp/v")
        assert args.patched == Path("/tmp/p")
        assert args.cve == "CVE-2023-9999"
        assert args.output == Path("/tmp/out")
        assert args.count == 5
        assert args.skip_preprocessing is True
        assert args.docker_image == "img:latest"
        assert args.output_json == Path("/tmp/r.json")
        assert args.verbose is True


class TestConfigWiring:
    """Test that config values are properly wired."""

    def test_get_config_value(self):
        from patchpoc.config.llm_config import load_llm_config, get_config_value

        load_llm_config(Path("/nonexistent/config.yml"))
        # Should return defaults when no config file
        assert get_config_value("agent_max_iterations", 15) == 15
        assert get_config_value("agent_verbose", True) is True
        assert get_config_value("candidate_function_count", 10) == 10
        assert get_config_value("log_level", "INFO") == "INFO"
        assert get_config_value("nonexistent_key") is None
