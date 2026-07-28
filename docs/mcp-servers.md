# MCP Servers

vDentify uses [FastMCP](https://github.com/jlowin/fastmcp) servers to expose query interfaces over the preprocessed data. These servers are **query-only** - they never trigger computation.

## Server Overview

| Server | Port | Purpose | Required |
|--------|------|---------|----------|
| Diff Server | 8891 | Query BinDiff results | Yes |
| BinQL Server | 8892 | Query CodeQL databases | Yes |

## Running Servers

### Docker (Recommended)

```bash
# Build all server images
make docker-build-all

# Start all MCP servers
make docker-up

# Or start via docker-compose directly
docker compose up -d diff-server binql-server

# Check health
curl http://localhost:8891/health
curl http://localhost:8892/health
```

### Auto-Start from CLI

The CLI can auto-start MCP servers before analysis:

```bash
vdentify --vuln ./bins/vuln --patched ./bins/patched --start-servers
```

This runs `docker compose up -d` and waits for health checks to pass.

### Agent Integration

The CLI uses `MCPServerAdapter` from CrewAI to connect agents to MCP servers.
Each agent receives tools from the appropriate MCP server:

| Stage | MCP Server | Tools |
|-------|------------|-------|
| BinDiff Selection (deterministic) | Diff (8891) | get_diff_summary, list_matched_functions, list_unmatched_functions |
| CodeQL Query (deterministic) | BinQL (8892) | compare_function_context, get_call_edges |

Connection uses streamable-http transport (FastMCP 3.x default).
Server URLs are configured with `VDENTIFY_MCP_DIFF_SERVER_URL` and
`VDENTIFY_MCP_BINQL_SERVER_URL` in `.env`.

### Standalone

```bash
# Diff server
python mcp_servers/diff/server.py

# BinQL server (requires CodeQL CLI)
CODEQL_BINARY_PATH=/path/to/codeql python mcp_servers/binql/server.py
```

---

## Diff MCP Server (`mcp_servers/diff/server.py`)

Queries pre-computed BinDiff results using `python-bindiff` and `python-binexport`.

### Tools

#### `get_diff_summary`

Returns overall diff metrics.

```
Parameters:
  diff_path: str - Path to .BinDiff file

Returns: JSON with:
  - similarity: float (0.0-1.0)
  - confidence: float (0.0-1.0)
  - total_functions_primary: int
  - total_functions_secondary: int
  - matched_functions: int
  - unmatched_primary: int
  - unmatched_secondary: int
```

Example response:
```json
{
  "similarity": 0.92,
  "confidence": 0.87,
  "total_functions_primary": 1423,
  "total_functions_secondary": 1425,
  "matched_functions": 1410,
  "unmatched_primary": 13,
  "unmatched_secondary": 15
}
```

#### `list_matched_functions`

Returns matched function pairs, sorted by (-confidence, +similarity) to prioritize high-confidence changes.

```
Parameters:
  diff_path: str - Path to .BinDiff file
  primary_export_path: str - Path to primary .BinExport file
  secondary_export_path: str - Path to secondary .BinExport file
  count: int (default: 20) - Maximum results to return

Filters:
  - confidence >= 0.6

Returns: JSON array of:
  - primary_name: str
  - primary_address: str (hex)
  - secondary_name: str
  - secondary_address: str (hex)
  - similarity: float
  - confidence: float
  - algorithm: str
```

#### `list_unmatched_functions`

Returns functions present in only one binary version.

```
Parameters:
  diff_path: str - Path to .BinDiff file
  primary_export_path: str - Path to primary .BinExport file
  secondary_export_path: str - Path to secondary .BinExport file
  count: int (default: 20) - Maximum results per side

Returns: JSON with:
  - primary_only: list of {name, address}
  - secondary_only: list of {name, address}
```

---

## BinQL MCP Server (`mcp_servers/binql/server.py`)

Queries pre-built CodeQL databases using the CodeQL CLI.

The server starts one long-lived `query-server2` evaluator and one long-lived
`cli-server` decoder. Tool calls therefore reuse warmed JVMs and CodeQL caches.
Independent evaluations may run concurrently and always write distinct BQRS
files; the CLI protocol serializes only the short decode operation. A failed
query is returned to its caller without cancelling other in-flight queries.
The service does not maintain a second database or SQLite result cache.

### Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `CODEQL_BINARY_PATH` | - | Path to CodeQL CLI binary |
| `VDENTIFY_QL_DIR` | Repository `ql/` | Directory containing `Binary.qll` |
| `PORT` | `8892` | Server port |

### Tools

#### `run_query`

Executes an arbitrary QL query against the shared multi-binary database.

```
Parameters:
  ql_query: str - QL query string

Returns: JSON query results (format depends on query)
```

Example:
```python
run_query(
    ql_query="""
    import Binary
    from Binary::BinaryInput input, Binary::Function f
    where input.getFile() = f.getFile() and input.isBefore()
    select input.getRole(), f.getName(), f.getAddressStart()
    """
)
```

#### `get_function_context`

Convenience tool that retrieves comprehensive context for a function.

```
Parameters:
  role: str - Exactly "before" or "after"
  function_name_or_address: str - Function name or hex address

Returns: JSON with:
  - function_name: str
  - address: str
  - decompiled_code: str
  - callers: list[str]
  - callees: list[str]
  - string_references: list[str]
```

#### `list_functions`

Lists all functions for one input role.

```
Parameters:
  role: str - Exactly "before" or "after"

Returns: JSON array of:
  - name: str
  - address: str
  - size: int
```

---

## Health Checks

All servers expose a `GET /health` endpoint:

```bash
curl http://localhost:8891/health
# OK

curl http://localhost:8892/health
# OK
```

---

## Transport Protocol

All servers use HTTP transport via FastMCP's `run_http()`:

```python
mcp = FastMCP("diff-mcp")
mcp.run(transport="http", host="0.0.0.0", port=int(os.environ.get("PORT", "8891")))
```

Agents connect via CrewAI tool wrappers that call the MCP endpoints.

---

## Adding Custom Tools

To add a new tool to an existing MCP server:

```python
@mcp.tool()
def my_new_tool(param1: str, param2: int = 10) -> str:
    """Tool description (shown to agents as context)."""
    result = do_something(param1, param2)
    return json.dumps(result)
```

To create a new MCP server, follow the pattern in existing servers and add a new service to `docker-compose.yml`.
