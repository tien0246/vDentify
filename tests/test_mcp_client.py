import re

"""Tests for the MCP client module."""

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vdentify.tools.mcp import (
    DEFAULT_BINQL_URL,
    DEFAULT_DIFF_URL,
    MCP_ENDPOINT,
    MCPConnection,
    MCPWorkerPool,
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
    @patch("vdentify.tools.mcp.httpx.get")
    def test_healthy_server(self, mock_get):
        mock_get.return_value = MagicMock(status_code=200)
        assert _check_health("http://localhost:8891") is True
        mock_get.assert_called_once_with("http://localhost:8891/health", timeout=5.0)

    @patch("vdentify.tools.mcp.httpx.get")
    def test_unhealthy_server(self, mock_get):
        mock_get.return_value = MagicMock(status_code=500)
        assert _check_health("http://localhost:8891") is False

    @patch("vdentify.tools.mcp.httpx.get")
    def test_connection_error(self, mock_get):
        mock_get.side_effect = ConnectionError("refused")
        assert _check_health("http://localhost:8891") is False


class TestMCPConnection:
    def test_default_urls(self):
        conn = MCPConnection()
        assert conn._diff_url == DEFAULT_DIFF_URL
        assert conn._binql_url == DEFAULT_BINQL_URL

    def test_custom_urls(self):
        conn = MCPConnection(
            diff_url="http://custom:1111",
            binql_url="http://custom:2222",
        )
        assert conn._diff_url == "http://custom:1111"
        assert conn._binql_url == "http://custom:2222"

    def test_tools_empty_before_connect(self):
        conn = MCPConnection()
        assert conn.diff_tools == []
        assert conn.binql_tools == []
        assert conn.all_tools == []

    def test_summary_not_connected(self):
        conn = MCPConnection()
        summary = conn.summary()
        assert "✗ Diff: not connected" in summary
        assert "✗ BinQL: not connected" in summary

    @patch("vdentify.tools.mcp.MCPConnection.connect")
    @patch("vdentify.tools.mcp.MCPConnection.close")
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
        with patch("vdentify.tools.mcp._check_health") as mock_health:
            mock_health.side_effect = [True, False]
            result = conn.check_servers()
            assert result == {"diff": True, "binql": False}

    @patch("vdentify.tools.mcp.MCPConnection.connect")
    @patch("vdentify.tools.mcp.MCPConnection.close")
    def test_connect_failure_graceful(self, mock_close, mock_connect):
        """Connect failures should not raise - tools just stay empty."""
        conn = MCPConnection()
        # Simulate failed connections by not setting adapters
        conn._connected = True
        assert conn.diff_tools == []
        assert conn.binql_tools == []

    @patch("crewai_tools.MCPServerAdapter")
    def test_tool_discovery_failure_does_not_retain_adapter(self, adapter_class):
        failed_adapter = MagicMock()
        type(failed_adapter).tools = property(
            lambda _self: (_ for _ in ()).throw(RuntimeError("discovery failed")),
        )
        adapter_class.return_value = failed_adapter

        conn = MCPConnection()
        conn.connect()

        assert conn.diff_tools == []
        assert conn.binql_tools == []
        assert conn._diff_adapter is None
        assert conn._binql_adapter is None
        assert failed_adapter.stop.call_count == 2


def test_worker_pool_uses_one_connection_per_thread():
    barrier = threading.Barrier(2)
    created = []

    def factory():
        connection = MagicMock()
        connection.binql_tools = [object()]
        created.append(connection)
        return connection

    def get_tools(pool):
        tools = pool.binql_tools()
        barrier.wait()
        assert pool.binql_tools() == tools
        return tools

    with MCPWorkerPool(factory) as pool, ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.map(get_tools, (pool, pool))

    assert first != second
    assert len(created) == 2
    assert all(connection.connect.call_count == 1 for connection in created)
    assert all(connection.close.call_count == 1 for connection in created)


class TestCreateMCPConnection:
    @patch("vdentify.config.llm_config.get_config_value")
    def test_uses_config_values(self, mock_config):
        mock_config.side_effect = {
            "mcp_diff_server_url": "http://config:1111",
            "mcp_binql_server_url": "http://config:2222",
        }.get

        conn = create_mcp_connection()
        assert conn._diff_url == "http://config:1111"
        assert conn._binql_url == "http://config:2222"

    @patch("vdentify.config.llm_config.get_config_value")
    def test_explicit_overrides(self, mock_config):
        mock_config.return_value = "http://should-not-use"

        conn = create_mcp_connection(
            diff_url="http://override:1111",
            binql_url="http://override:2222",
        )
        assert conn._diff_url == "http://override:1111"
        assert conn._binql_url == "http://override:2222"


class TestCLIStartServers:
    @patch("vdentify.cli.subprocess.run")
    def test_start_servers_no_compose(self, mock_run):
        from vdentify.cli import start_mcp_servers
        result = start_mcp_servers(docker_compose_file=Path("/nonexistent/docker-compose.yml"))
        assert result is False
        mock_run.assert_not_called()


class TestStandaloneBinQLResolution:
    def test_resolves_configured_ql_directory(self, monkeypatch, tmp_path):
        from mcp_servers.binql import server

        ql_dir = tmp_path / "shared ql"
        ql_dir.mkdir()
        (ql_dir / "Binary.qll").touch()
        monkeypatch.setenv("VDENTIFY_QL_DIR", str(ql_dir))

        assert server._resolve_ql_lib_dir() == ql_dir.resolve()

    def test_resolves_ql_directory_next_to_packaged_server(self, monkeypatch, tmp_path):
        from mcp_servers.binql import server

        app_dir = tmp_path / "app"
        ql_dir = app_dir / "ql"
        ql_dir.mkdir(parents=True)
        (ql_dir / "Binary.qll").touch()
        packaged_server = app_dir / "server.py"
        packaged_server.touch()
        monkeypatch.delenv("VDENTIFY_QL_DIR", raising=False)
        monkeypatch.setattr(server, "__file__", str(packaged_server))
        monkeypatch.chdir(tmp_path)

        assert server._resolve_ql_lib_dir() == ql_dir.resolve()

    def test_rejects_invalid_configured_ql_directory(self, monkeypatch, tmp_path):
        from mcp_servers.binql import server

        monkeypatch.setenv("VDENTIFY_QL_DIR", str(tmp_path))

        with pytest.raises(RuntimeError, match=re.escape("does not contain Binary.qll")):
            server._resolve_ql_lib_dir()

    def test_resolves_codeql_from_install_directory(self, monkeypatch, tmp_path):
        from mcp_servers.binql import server

        install_dir = tmp_path / "codeql install"
        install_dir.mkdir()
        executable = install_dir / "codeql"
        executable.touch(mode=0o755)
        executable.chmod(executable.stat().st_mode | os.X_OK)
        monkeypatch.setenv("CODEQL_BINARY_PATH", str(install_dir))

        assert server._resolve_codeql_executable() == str(executable.resolve())

    def test_function_context_query_extracts_string_references(self):
        from mcp_servers.binql import server

        query = server._build_function_context_batch_query({"before": ["parse_input"]})

        assert 'kind = "string"' in query
        assert "o.getOperandAddress() = s.getStringAddress()" in query
        assert 'kind = "analysis_status"' in query
        assert "inputRole = input.getRole()" in query
        assert "functionAddress = f.getAddressStart()" in query
        assert (
            "order by inputRole, functionAddress, kind, relatedAddress, value"
            in query
        )

    def test_function_context_decoder_preserves_analysis_failure(self, monkeypatch):
        from mcp_servers.binql import server

        monkeypatch.setattr(
            server,
            "_execute_query_json",
            lambda _database, _query: {
                "status": "success",
                "tuples": [
                    [
                        "before",
                        "analysis_status",
                        "parse_input",
                        "0x0000000000001000",
                        "decompile",
                        "",
                        "failure",
                        "DecompilerError",
                        "decompiler unavailable",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        -1,
                    ],
                ],
            },
        )

        contexts = server._query_function_context_batch("/unused", {"before": ["parse_input"]})[
            "before"
        ]

        assert contexts[0]["analysis_status"] == [
            {
                "stage": "decompile",
                "status": "failure",
                "error_kind": "DecompilerError",
                "message": "decompiler unavailable",
            },
        ]


class TestDiffServerArtifactBoundary:
    def test_accepts_role_qualified_binexport_artifacts(self, monkeypatch, tmp_path):
        from mcp_servers.diff import server

        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))
        (tmp_path / "diff.BinDiff").touch()
        for role in ("before", "after"):
            role_dir = tmp_path / "inputs" / role
            role_dir.mkdir(parents=True)
            (role_dir / f"{role}.BinExport").touch()

        assert server._artifact_readiness_error(tmp_path) is None

    def test_does_not_use_legacy_vulnerability_directories(
        self, monkeypatch, tmp_path,
    ):
        from mcp_servers.diff import server

        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))
        (tmp_path / "diff.BinDiff").touch()
        for side in ("vuln", "patched"):
            side_dir = tmp_path / side
            side_dir.mkdir()
            (side_dir / f"{side}.BinExport").touch()

        assert server._artifact_readiness_error(tmp_path) == (
            f"no BinExport artifact found under {tmp_path / 'inputs' / 'before'}"
        )

    def test_accepts_existing_artifact_under_output_root(self, monkeypatch, tmp_path):
        from mcp_servers.diff import server

        artifact = tmp_path / "diff.BinDiff"
        artifact.touch()
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))

        assert server._validated_artifact_path(
            str(artifact), expected_suffix=".BinDiff",
        ) == str(artifact.resolve())

    def test_rejects_artifact_outside_output_root(self, monkeypatch, tmp_path):
        import pytest

        from mcp_servers.diff import server

        output_root = tmp_path / "output"
        output_root.mkdir()
        outside = tmp_path / "outside.BinDiff"
        outside.touch()
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(output_root))

        with pytest.raises(ValueError, match="escapes output root"):
            server._validated_artifact_path(
                str(outside), expected_suffix=".BinDiff",
            )

    def test_readiness_reports_missing_runtime_contract(self, monkeypatch, tmp_path):
        from mcp_servers.diff import server

        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(tmp_path))

        assert server._readiness_error() is not None


class TestBinQLDatabaseBoundary:
    def test_rejects_database_outside_output_root(self, monkeypatch, tmp_path):
        import pytest

        from mcp_servers.binql import server

        output_root = tmp_path / "output"
        output_root.mkdir()
        database = tmp_path / "database"
        schema_dir = database / "db-binary"
        schema_dir.mkdir(parents=True)
        (schema_dir / "binary.dbscheme").write_text("schema", encoding="utf-8")
        monkeypatch.setenv("VDENTIFY_OUTPUT_ROOT", str(output_root))

        with pytest.raises(ValueError, match="escapes output root"):
            server._validate_database_path(str(database))


class TestWaitUntilReady:
    """Readiness is established once, at startup, not by a container healthcheck.

    ``docker compose up --wait`` treats a service with no healthcheck as ready as
    soon as it is running, which is before the server binds its port — so the wait
    has to happen here. The compose healthcheck it replaced probed ``/health``
    every five seconds for the life of the container, and every probe was an
    access-log line.
    """

    @staticmethod
    def _wait(**kwargs):
        from vdentify.tools.mcp import wait_until_ready

        return wait_until_ready(**kwargs)

    @patch("vdentify.tools.mcp.httpx.get")
    def test_returns_once_every_server_answers(self, mock_get):
        mock_get.return_value = MagicMock(status_code=200)

        assert self._wait(urls=("http://a:1", "http://b:2")) is True
        assert {call.args[0] for call in mock_get.call_args_list} == {
            "http://a:1/health",
            "http://b:2/health",
        }

    @patch("vdentify.tools.mcp.time.sleep", lambda _seconds: None)
    @patch("vdentify.tools.mcp.httpx.get")
    def test_a_server_that_answers_late_is_still_waited_for(self, mock_get):
        """One slow server must not be dropped, and a ready one is not re-polled."""
        answers = {"http://a:1/health": [200], "http://b:2/health": [500, 500, 200]}

        def respond(url, **_kwargs):
            queue = answers[url]
            return MagicMock(status_code=queue.pop(0) if len(queue) > 1 else queue[0])

        mock_get.side_effect = respond

        assert self._wait(urls=("http://a:1", "http://b:2")) is True
        # The ready server is polled once; only the pending one is retried.
        polled = [call.args[0] for call in mock_get.call_args_list]
        assert polled.count("http://a:1/health") == 1
        assert polled.count("http://b:2/health") == 3

    @patch("vdentify.tools.mcp.time.sleep", lambda _seconds: None)
    @patch("vdentify.tools.mcp.httpx.get")
    def test_an_unreachable_server_times_out_rather_than_hanging(self, mock_get):
        mock_get.side_effect = ConnectionError("refused")

        assert self._wait(urls=("http://a:1",), timeout=0.0) is False
