"""MCP client - connects to MCP servers and provides CrewAI-compatible tools.

Manages connections to two MCP servers:
- Diff Server (BinDiff query)
- BinQL Server (CodeQL database query)


Uses CrewAI's MCPServerAdapter with streamable-http transport.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from typing import Any, Self

import httpx

logger = logging.getLogger(__name__)

# Default MCP server URLs
DEFAULT_DIFF_URL = "http://localhost:8891"
DEFAULT_BINQL_URL = "http://localhost:8892"

# FastMCP streamable-http endpoint path
MCP_ENDPOINT = "/mcp"


def _check_health(base_url: str, timeout: float = 5.0) -> bool:
    """Check if an MCP server is healthy via its /health endpoint."""
    try:
        resp = httpx.get(f"{base_url}/health", timeout=timeout)
        healthy = resp.status_code == 200
        logger.debug(
            "Health check %s: %s (status=%d)",
            base_url,
            "OK" if healthy else "FAIL",
            resp.status_code,
        )
        return healthy
    except (httpx.HTTPError, httpx.TimeoutException, OSError) as e:
        logger.debug("Health check %s: unreachable (%s)", base_url, e)
        return False


def wait_until_ready(
    urls: tuple[str, ...],
    timeout: float = 120.0,
    poll_interval: float = 2.0,
) -> bool:
    """Poll ``/health`` until every server answers, or the timeout elapses.

    Readiness is checked here, once, rather than by a container healthcheck.
    ``docker compose up --wait`` treats a service with no healthcheck as ready as
    soon as it is *running*, which is before the server can accept a connection —
    so something has to wait, and doing it here is the only place the wait is
    bounded by one startup rather than repeated for the life of the container. A
    5s compose healthcheck probed forever and every probe was an access-log line,
    which left a run's server log mostly health checks.

    The timeout only has to cover the gap between compose reporting the service
    running and the server binding its port, because ``up --wait`` has already
    waited for the container. It is bounded rather than generous on purpose: this
    is reachable from a unit test that mocks compose but not this, and a long
    default turns that into a hang instead of a failure.
    """
    deadline = time.monotonic() + timeout
    pending = list(urls)
    while pending:
        pending = [url for url in pending if not _check_health(url, timeout=poll_interval)]
        if not pending:
            return True
        if time.monotonic() >= deadline:
            logger.error(
                "MCP servers did not become ready within %.0fs: %s",
                timeout,
                ", ".join(pending),
            )
            return False
        time.sleep(poll_interval)
    return True


def _build_server_params(base_url: str) -> dict[str, Any]:
    """Build MCPServerAdapter-compatible params for a streamable-http server."""
    return {
        "url": f"{base_url}{MCP_ENDPOINT}",
        "transport": "streamable-http",
    }


class MCPConnection:
    """Manages lifecycle of MCP server connections and provides CrewAI tools.

    Usage as context manager (recommended):
        with MCPConnection(diff_url, binql_url) as mcp:
            crew, _task = create_candidate_investigation_crew(
                evidence, mcp.binql_tools,
            )
            result = crew.kickoff()

    Usage with manual lifecycle:
        mcp = MCPConnection(diff_url, binql_url)
        mcp.connect()
        try:
            ...
        finally:
            mcp.close()
    """

    def __init__(
        self,
        diff_url: str = DEFAULT_DIFF_URL,
        binql_url: str = DEFAULT_BINQL_URL,
        connect_timeout: int = 30,
        enabled_servers: tuple[str, ...] = ("diff", "binql"),
    ) -> None:
        self._diff_url = diff_url
        self._binql_url = binql_url
        self._connect_timeout = connect_timeout
        invalid_servers = set(enabled_servers) - {"diff", "binql"}
        if invalid_servers:
            msg = f"Unknown MCP servers: {sorted(invalid_servers)}"
            raise ValueError(msg)
        self._enabled_servers = enabled_servers

        self._diff_adapter = None
        self._binql_adapter = None

        self._connected = False

    def check_servers(self) -> dict[str, bool]:
        """Check health of all MCP servers.

        Returns:
            Dict mapping server name to health status.

        """
        logger.info("Checking MCP server health...")
        status = {
            "diff": _check_health(self._diff_url),
            "binql": _check_health(self._binql_url),
        }
        for name, healthy in status.items():
            logger.info(
                "  %s (%s): %s",
                name,
                getattr(self, f"_{name}_url"),
                "healthy" if healthy else "unreachable",
            )
        return status

    def connect(self) -> None:
        """Connect to all available MCP servers.

        Connects to each server independently - if one server is down,
        the others can still provide tools.
        """
        from crewai_tools import MCPServerAdapter

        servers = {
            "diff": self._diff_url,
            "binql": self._binql_url,
        }

        for name in self._enabled_servers:
            url = servers[name]
            adapter = None
            try:
                logger.info("Connecting to %s MCP server at %s ...", name, url)
                params = _build_server_params(url)
                adapter = MCPServerAdapter(params, connect_timeout=self._connect_timeout)
                tools = list(adapter.tools)
                setattr(self, f"_{name}_adapter", adapter)
                tool_names = [t.name for t in tools]
                logger.info(
                    "Connected to %s MCP server: %d tools [%s]",
                    name,
                    len(tools),
                    ", ".join(tool_names),
                )
            except (ConnectionError, TimeoutError, OSError, RuntimeError) as e:
                if adapter is not None:
                    with contextlib.suppress(ConnectionError, OSError, RuntimeError):
                        adapter.stop()
                setattr(self, f"_{name}_adapter", None)
                logger.warning("Failed to connect to %s MCP server at %s: %s", name, url, e)

        self._connected = True

    @property
    def diff_tools(self) -> list:
        """CrewAI tools from the Diff MCP server."""
        if self._diff_adapter is None:
            return []
        return list(self._diff_adapter.tools)

    @property
    def binql_tools(self) -> list:
        """CrewAI tools from the BinQL MCP server."""
        if self._binql_adapter is None:
            return []
        return list(self._binql_adapter.tools)

    @property
    def all_tools(self) -> list:
        """All CrewAI tools from all connected MCP servers."""
        return self.diff_tools + self.binql_tools

    def close(self) -> None:
        """Close all MCP server connections."""
        logger.info("Closing MCP server connections...")
        for name in ("diff", "binql"):
            adapter = getattr(self, f"_{name}_adapter", None)
            if adapter is not None:
                try:
                    adapter.stop()
                    logger.info("Closed %s MCP connection", name)
                except (ConnectionError, OSError, RuntimeError) as e:
                    logger.debug("Error closing %s adapter: %s", name, e)
                setattr(self, f"_{name}_adapter", None)
        self._connected = False

    def __enter__(self) -> Self:
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def summary(self) -> str:
        """Return a human-readable summary of connection status."""
        lines = []
        for name, tools in [
            ("Diff", self.diff_tools),
            ("BinQL", self.binql_tools),
        ]:
            if tools:
                tool_names = ", ".join(t.name for t in tools)
                lines.append(f"  ✓ {name}: {len(tools)} tools ({tool_names})")
            else:
                lines.append(f"  ✗ {name}: not connected")
        return "\n".join(lines)


class MCPWorkerPool:
    """Provide one isolated MCP connection per candidate worker thread."""

    def __init__(self, connection_factory: Callable[[], MCPConnection]) -> None:
        self._connection_factory = connection_factory
        self._local = threading.local()
        self._connections: list[MCPConnection] = []
        self._lock = threading.Lock()

    def binql_tools(self) -> list:
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = self._connection_factory()
            connection.connect()
            if not connection.binql_tools:
                connection.close()
                msg = "Candidate worker could not connect to BinQL MCP"
                raise RuntimeError(msg)
            self._local.connection = connection
            with self._lock:
                self._connections.append(connection)
        return connection.binql_tools

    def close(self) -> None:
        with self._lock:
            connections = self._connections
            self._connections = []
        for connection in connections:
            connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def create_mcp_connection(
    diff_url: str | None = None,
    binql_url: str | None = None,
    connect_timeout: int = 30,
    enabled_servers: tuple[str, ...] = ("diff", "binql"),
) -> MCPConnection:
    """Create an MCPConnection using config values with explicit overrides.

    Reads MCP server URLs from the vdentify config file, then applies
    any explicit overrides passed as arguments.
    """
    from vdentify.config.llm_config import get_config_value

    return MCPConnection(
        diff_url=diff_url or get_config_value("mcp_diff_server_url", DEFAULT_DIFF_URL),
        binql_url=binql_url or get_config_value("mcp_binql_server_url", DEFAULT_BINQL_URL),
        connect_timeout=connect_timeout,
        enabled_servers=enabled_servers,
    )
