"""MCP client - connects to MCP servers and provides CrewAI-compatible tools.

Manages connections to three MCP servers:
- Diff Server (BinDiff query)
- BinQL Server (CodeQL database query)
- CVE Intelligence Server (vulnerability enrichment)

Uses CrewAI's MCPServerAdapter with streamable-http transport.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Default MCP server URLs
DEFAULT_DIFF_URL = "http://localhost:8891"
DEFAULT_BINQL_URL = "http://localhost:8892"
DEFAULT_CVE_URL = "http://localhost:8893"

# FastMCP streamable-http endpoint path
MCP_ENDPOINT = "/mcp"


def _check_health(base_url: str, timeout: float = 5.0) -> bool:
    """Check if an MCP server is healthy via its /health endpoint."""
    try:
        resp = httpx.get(f"{base_url}/health", timeout=timeout)
        healthy = resp.status_code == 200
        logger.debug("Health check %s: %s (status=%d)", base_url, "OK" if healthy else "FAIL", resp.status_code)
        return healthy
    except (httpx.HTTPError, httpx.TimeoutException, OSError) as e:
        logger.debug("Health check %s: unreachable (%s)", base_url, e)
        return False


def _build_server_params(base_url: str) -> dict[str, Any]:
    """Build MCPServerAdapter-compatible params for a streamable-http server."""
    return {
        "url": f"{base_url}{MCP_ENDPOINT}",
        "transport": "streamable-http",
    }


class MCPConnection:
    """Manages lifecycle of MCP server connections and provides CrewAI tools.

    Usage as context manager (recommended):
        with MCPConnection(diff_url, binql_url, cve_url) as mcp:
            crew = create_crew(
                diff_mcp_tools=mcp.diff_tools,
                binql_mcp_tools=mcp.binql_tools,
                cve_tools=mcp.cve_tools,
            )
            result = crew.kickoff(inputs=...)

    Usage with manual lifecycle:
        mcp = MCPConnection(diff_url, binql_url, cve_url)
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
        cve_url: str = DEFAULT_CVE_URL,
        connect_timeout: int = 30,
    ):
        self._diff_url = diff_url
        self._binql_url = binql_url
        self._cve_url = cve_url
        self._connect_timeout = connect_timeout

        self._diff_adapter = None
        self._binql_adapter = None
        self._cve_adapter = None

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
            "cve": _check_health(self._cve_url),
        }
        for name, healthy in status.items():
            logger.info("  %s (%s): %s", name, getattr(self, f"_{name}_url"),
                        "healthy" if healthy else "unreachable")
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
            "cve": self._cve_url,
        }

        for name, url in servers.items():
            try:
                logger.info("Connecting to %s MCP server at %s ...", name, url)
                params = _build_server_params(url)
                adapter = MCPServerAdapter(params, connect_timeout=self._connect_timeout)
                setattr(self, f"_{name}_adapter", adapter)
                tools = list(adapter.tools)
                tool_names = [t.name for t in tools]
                logger.info("Connected to %s MCP server: %d tools [%s]",
                             name, len(tools), ", ".join(tool_names))
            except (ConnectionError, TimeoutError, OSError, RuntimeError) as e:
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
    def cve_tools(self) -> list:
        """CrewAI tools from the CVE Intelligence MCP server."""
        if self._cve_adapter is None:
            return []
        return list(self._cve_adapter.tools)

    @property
    def all_tools(self) -> list:
        """All CrewAI tools from all connected MCP servers."""
        return self.diff_tools + self.binql_tools + self.cve_tools

    def close(self) -> None:
        """Close all MCP server connections."""
        logger.info("Closing MCP server connections...")
        for name in ("diff", "binql", "cve"):
            adapter = getattr(self, f"_{name}_adapter", None)
            if adapter is not None:
                try:
                    adapter.stop()
                    logger.info("Closed %s MCP connection", name)
                except (ConnectionError, OSError, RuntimeError) as e:
                    logger.debug("Error closing %s adapter: %s", name, e)
                setattr(self, f"_{name}_adapter", None)
        self._connected = False

    def __enter__(self) -> MCPConnection:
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
            ("CVE", self.cve_tools),
        ]:
            if tools:
                tool_names = ", ".join(t.name for t in tools)
                lines.append(f"  ✓ {name}: {len(tools)} tools ({tool_names})")
            else:
                lines.append(f"  ✗ {name}: not connected")
        return "\n".join(lines)


def create_mcp_connection(
    diff_url: str | None = None,
    binql_url: str | None = None,
    cve_url: str | None = None,
    connect_timeout: int = 30,
) -> MCPConnection:
    """Create an MCPConnection using config values with explicit overrides.

    Reads MCP server URLs from the patchpoc config file, then applies
    any explicit overrides passed as arguments.
    """
    from patchpoc.config.llm_config import get_config_value

    return MCPConnection(
        diff_url=diff_url or get_config_value("mcp_diff_server_url", DEFAULT_DIFF_URL),
        binql_url=binql_url or get_config_value("mcp_binql_server_url", DEFAULT_BINQL_URL),
        cve_url=cve_url or get_config_value("mcp_cve_server_url", DEFAULT_CVE_URL),
        connect_timeout=connect_timeout,
    )
