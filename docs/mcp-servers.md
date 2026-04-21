# MCP Servers

PatchPOC uses [FastMCP](https://github.com/jlowin/fastmcp) servers to expose query interfaces over the preprocessed data. These servers are **query-only** - they never trigger computation.

## Server Overview

| Server | Port | Purpose | Required |
|--------|------|---------|----------|
| Diff Server | 8891 | Query BinDiff results | Yes |
| BinQL Server | 8892 | Query CodeQL databases | Yes |
| CVE Crawler | 8893 | NVD CVE lookup | Required |

## Running Servers

### Docker (Recommended)

```bash
# Build all server images
make docker-build-all

# Start all MCP servers
make docker-up

# Or start via docker-compose directly
docker compose up -d diff-server binql-server cve-server

# Check health
curl http://localhost:8891/health
curl http://localhost:8892/health
curl http://localhost:8893/health
```

### Auto-Start from CLI

The CLI can auto-start MCP servers before analysis:

```bash
patchpoc --vuln ./bins/vuln --patched ./bins/patched --start-servers
```

This runs `docker compose up -d` and waits for health checks to pass.

### Agent Integration

The CLI uses `MCPServerAdapter` from CrewAI to connect agents to MCP servers.
Each agent receives tools from the appropriate MCP server:

| Stage | MCP Server | Tools |
|-------|------------|-------|
| BinDiff Selection (deterministic) | Diff (8891) | get_diff_summary, list_matched_functions, list_unmatched_functions |
| CodeQL Query (deterministic) | BinQL (8892) | run_query, get_function_context, list_functions |
| Vuln Analysis (CVE enrichment) | CVE (8893) | get_cve_detail, search_cve, get_epss_score, get_exploit_availability, get_cve_priority |

Connection uses streamable-http transport (FastMCP 3.x default).
Server URLs are configurable via `config.yml` or `config.example.yml`.

### Standalone

```bash
# Diff server
python mcp_servers/diff/server.py

# BinQL server (requires CodeQL CLI)
CODEQL_BINARY_PATH=/path/to/codeql python mcp_servers/binql/server.py

# CVE crawler
python mcp_servers/cve/server.py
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

### Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `CODEQL_BINARY_PATH` | - | Path to CodeQL CLI binary |
| `PORT` | `8892` | Server port |

### Tools

#### `run_query`

Executes an arbitrary CodeQL QL query against a database.

```
Parameters:
  database_path: str - Path to CodeQL database directory
  ql_query: str - QL query string

Returns: JSON query results (format depends on query)
```

Example:
```python
run_query(
    database_path="/data/output/vuln/codeql-db",
    ql_query="""
    import Binary
    from Function f
    where f.getName().matches("%parse%")
    select f.getName(), f.getAddress()
    """
)
```

#### `get_function_context`

Convenience tool that retrieves comprehensive context for a function.

```
Parameters:
  database_path: str - Path to CodeQL database directory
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

Lists all functions in a CodeQL database.

```
Parameters:
  database_path: str - Path to CodeQL database directory

Returns: JSON array of:
  - name: str
  - address: str
  - size: int
```

---

## CVE Intelligence MCP Server (`mcp_servers/cve/server.py`)

Multi-source CVE intelligence server inspired by [SploitScan](https://github.com/xaitax/SploitScan).
Queries multiple vulnerability databases to build comprehensive exploit intelligence profiles.

### Data Sources

| Source | Coverage | Auth |
|--------|----------|------|
| cvelistV5 (GitHub) | Full CVE details | None |
| NVD API v2.0 | CVSS, CWE, references | None (API key for higher rate limits) |
| EPSS (FIRST.org) | Exploitation probability | None |
| CISA KEV | Known exploited vulnerabilities | None |
| GitHub PoC Index | Public PoC repositories | None |
| ExploitDB | Published exploit code | None |

### Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `PORT` | `8893` | Server port |

### Tools

#### `get_cve_detail`

Retrieves comprehensive CVE intelligence from all sources.

```
Parameters:
  cve_id: str - CVE identifier (e.g., "CVE-2021-41773")

Returns: JSON with:
  - description, published, CVSS score/severity/vector, CWEs
  - epss_score (0.0-1.0), epss_percentile
  - cisa_kev: {in_kev, ransomware_use, required_action, ...}
  - github_pocs: [{url, description, stars, created_at}]
  - exploitdb_exploits: [{exploit_id, description, url, type}]
  - has_public_exploits: bool
  - priority_rating: "A+" | "A" | "B" | "C" | "D"
```

#### `search_cve`

Searches NVD by keywords.

```
Parameters:
  keywords: str - Search keywords (e.g., "apache httpd path traversal")
  results_per_page: int (default: 10)

Returns: JSON list of {cve_id, description, cvss_score, published}
```

#### `get_epss_score`

Gets EPSS exploitation probability score for a CVE.

```
Parameters:
  cve_id: str - CVE identifier

Returns: JSON with epss_score (0.0-1.0) and epss_percentile
```

#### `get_exploit_availability`

Checks public exploit availability across GitHub PoCs, ExploitDB, and CISA KEV.

```
Parameters:
  cve_id: str - CVE identifier

Returns: JSON with github_pocs, exploitdb_exploits, cisa_kev status,
  has_public_exploits, actively_exploited, total_exploit_count
```

#### `get_cve_priority`

Calculates patching priority rating using CVSS, EPSS, KEV, and exploit data.

```
Parameters:
  cve_id: str - CVE identifier

Returns: JSON with priority_rating (A+ to D) and contributing factors
  Priority levels:
  - A+: In CISA KEV or public exploits exist
  - A: CVSS >= 6.0 AND EPSS >= 0.2
  - B: CVSS >= 6.0 only
  - C: EPSS >= 0.2 only
  - D: Low priority
```

---

## Health Checks

All servers expose a `GET /health` endpoint:

```bash
curl http://localhost:8891/health
# {"status": "ok", "server": "diff-mcp"}

curl http://localhost:8892/health
# {"status": "ok", "server": "binql-mcp"}

curl http://localhost:8893/health
# {"status": "ok", "server": "cve-crawler-mcp"}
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
