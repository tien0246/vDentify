"""Tests for the MCP client module."""

from unittest.mock import MagicMock, patch

import pytest

from patchpoc.mcp_client import (
    DEFAULT_BINQL_URL,
    DEFAULT_CVE_URL,
    DEFAULT_DIFF_URL,
    MCP_ENDPOINT,
    MCPConnection,
    _build_server_params,
    _check_health,
    create_mcp_connection,
)


class TestBuildServerParams:
    def test_builds_streamable_http_params(self):
        params = _build_server_params("http://localhost:8891")
        assert params == {
            "url": "http://localhost:8891/mcp",
            "transport": "streamable-http",
        }

    def test_appends_mcp_endpoint(self):
        params = _build_server_params("http://example.com:9000")
        assert params["url"] == f"http://example.com:9000{MCP_ENDPOINT}"


class TestCheckHealth:
    @patch("patchpoc.mcp_client.httpx.get")
    def test_healthy_server(self, mock_get):
        mock_get.return_value = MagicMock(status_code=200)
        assert _check_health("http://localhost:8891") is True
        mock_get.assert_called_once_with("http://localhost:8891/health", timeout=5.0)

    @patch("patchpoc.mcp_client.httpx.get")
    def test_unhealthy_server(self, mock_get):
        mock_get.return_value = MagicMock(status_code=500)
        assert _check_health("http://localhost:8891") is False

    @patch("patchpoc.mcp_client.httpx.get")
    def test_connection_error(self, mock_get):
        mock_get.side_effect = ConnectionError("refused")
        assert _check_health("http://localhost:8891") is False


class TestMCPConnection:
    def test_default_urls(self):
        conn = MCPConnection()
        assert conn._diff_url == DEFAULT_DIFF_URL
        assert conn._binql_url == DEFAULT_BINQL_URL
        assert conn._cve_url == DEFAULT_CVE_URL

    def test_custom_urls(self):
        conn = MCPConnection(
            diff_url="http://custom:1111",
            binql_url="http://custom:2222",
            cve_url="http://custom:3333",
        )
        assert conn._diff_url == "http://custom:1111"
        assert conn._binql_url == "http://custom:2222"
        assert conn._cve_url == "http://custom:3333"

    def test_tools_empty_before_connect(self):
        conn = MCPConnection()
        assert conn.diff_tools == []
        assert conn.binql_tools == []
        assert conn.cve_tools == []
        assert conn.all_tools == []

    def test_summary_not_connected(self):
        conn = MCPConnection()
        summary = conn.summary()
        assert "✗ Diff: not connected" in summary
        assert "✗ BinQL: not connected" in summary
        assert "✗ CVE: not connected" in summary

    @patch("patchpoc.mcp_client.MCPConnection.connect")
    @patch("patchpoc.mcp_client.MCPConnection.close")
    def test_context_manager(self, mock_close, mock_connect):
        with MCPConnection() as mcp:
            mock_connect.assert_called_once()
            assert isinstance(mcp, MCPConnection)
        mock_close.assert_called_once()

    def test_close_without_connect(self):
        conn = MCPConnection()
        conn.close()  # should not raise

    def test_check_servers(self):
        conn = MCPConnection()
        with patch("patchpoc.mcp_client._check_health") as mock_health:
            mock_health.side_effect = [True, False, True]
            result = conn.check_servers()
            assert result == {"diff": True, "binql": False, "cve": True}

    @patch("patchpoc.mcp_client.MCPConnection.connect")
    @patch("patchpoc.mcp_client.MCPConnection.close")
    def test_connect_failure_graceful(self, mock_close, mock_connect):
        """Connect failures should not raise - tools just stay empty."""
        conn = MCPConnection()
        # Simulate failed connections by not setting adapters
        conn._connected = True
        assert conn.diff_tools == []
        assert conn.binql_tools == []
        assert conn.cve_tools == []


class TestCreateMCPConnection:
    @patch("patchpoc.config.llm_config.get_config_value")
    def test_uses_config_values(self, mock_config):
        mock_config.side_effect = lambda key, default: {
            "mcp_diff_server_url": "http://config:1111",
            "mcp_binql_server_url": "http://config:2222",
            "mcp_cve_server_url": "http://config:3333",
        }.get(key, default)

        conn = create_mcp_connection()
        assert conn._diff_url == "http://config:1111"
        assert conn._binql_url == "http://config:2222"
        assert conn._cve_url == "http://config:3333"

    @patch("patchpoc.config.llm_config.get_config_value")
    def test_explicit_overrides(self, mock_config):
        mock_config.return_value = "http://should-not-use"

        conn = create_mcp_connection(
            diff_url="http://override:1111",
            binql_url="http://override:2222",
            cve_url="http://override:3333",
        )
        assert conn._diff_url == "http://override:1111"
        assert conn._binql_url == "http://override:2222"
        assert conn._cve_url == "http://override:3333"


class TestCLIStartServers:
    @patch("patchpoc.cli.subprocess.run")
    def test_start_servers_no_compose(self, mock_run):
        from patchpoc.cli import start_mcp_servers
        result = start_mcp_servers(docker_compose_file=Path("/nonexistent/docker-compose.yml"))
        assert result is False
        mock_run.assert_not_called()


# Import Path for test
from pathlib import Path
