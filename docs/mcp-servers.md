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
| BinDiff candidate selection (deterministic) | Diff (8891) | `get_diff_summary`, `list_matched_functions`, `list_unmatched_functions` |
| Compact evidence per candidate (deterministic) | BinQL (8892) | `compare_function_evidence_batch` |
| Targeted evidence (native `tool_calls` by the candidate analyst) | BinQL (8892) | the 14 evidence tools below |
| Frontier expansion (deterministic) | Diff (8891) + BinQL (8892) | `list_matched_functions`, `list_unmatched_functions`, `compare_function_evidence_batch` |

**One agent receives MCP tools.** The candidate analyst holds the 14 evidence tools
below, assembled by `analyst_tools`, and calls them itself. The classifier and the
Evidence Report writer are still built with `tools=[]`: classification is a taxonomy
decision over a completed investigation and must not be able to acquire or alter code
evidence, and the report writer assembles what the pipeline already established.

`compare_function_evidence_batch` is withheld from the analyst even though it lives on
the same server. It builds the paired pseudocode diff the analyst is *handed*, over any
candidate set it is asked for, so exposing it would let the analyst rebuild its own input
or reach a candidate outside its scope. The Diff MCP tools are orchestrator tools for
candidate discovery and frontier expansion, and are not offered to the analyst either.

Connection uses FastMCP's HTTP transport (`mcp.run(transport="http", ...)`);
`pyproject.toml` and both server images pin `fastmcp>=2.0.0`.
Server URLs are configured with `VDENTIFY_MCP_DIFF_SERVER_URL` and
`VDENTIFY_MCP_BINQL_SERVER_URL` in `.env`.

### Standalone

Run both as modules from the repository root; `mcp_servers.binql.server` imports
`mcp_servers.binql.codeql_server` and needs the package on `sys.path`.

```bash
# Diff server
python -m mcp_servers.diff.server

# BinQL server (requires CodeQL CLI)
CODEQL_BINARY_PATH=/path/to/codeql python -m mcp_servers.binql.server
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

Returns: JSON with status and a summary object:
  - similarity: float (0.0-1.0)
  - confidence: float (0.0-1.0)
  - matched_functions: int
  - unmatched_primary: int
  - unmatched_secondary: int
```

Example response:
```json
{
  "status": "success",
  "summary": {
    "similarity": 0.92,
    "confidence": 0.87,
    "matched_functions": 1410,
    "unmatched_primary": 13,
    "unmatched_secondary": 15
  }
}
```

#### `list_matched_functions`

Returns matched function pairs under the deterministic candidate contract:
filter on `confidence >= min_confidence` and `similarity < max_similarity`,
then order by similarity ascending, confidence descending, primary address
ascending, and secondary address ascending. Filtering happens before limiting,
so low-similarity (most-changed) pairs come first.

```
Parameters:
  diff_path: str - Path to .BinDiff file
  primary_export_path: str - Path to primary (before) .BinExport file
  secondary_export_path: str - Path to secondary (after) .BinExport file
  count: int | None (default: 20) - Maximum results, or None for all matches
  min_confidence: float (default: 0.0) - Minimum confidence to include
  max_similarity: float | None (default: None → 1.0) - Exclusive maximum similarity

Returns: JSON with status and matched_functions, a list of:
  - primary_name: str
  - primary_address: str (hex)
  - secondary_name: str
  - secondary_address: str (hex)
  - similarity: float
  - confidence: float
```

The server default for `min_confidence` is `0.0`. The pipeline always passes an
explicit value from the `deterministic_seed_min_confidence` setting
(`VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE`, default `0.2`), and
`vdentify.tools.diff_builder` passes `max_similarity=1.0`. No BinDiff match
metadata beyond these fields is returned.

#### `list_unmatched_functions`

Returns functions present in only one binary version, ordered by ascending
address on each side.

```
Parameters:
  diff_path: str - Path to .BinDiff file
  primary_export_path: str - Path to primary (before) .BinExport file
  secondary_export_path: str - Path to secondary (after) .BinExport file
  count: int | None (default: 20) - Maximum results per side, or None for all

Returns: JSON with status and:
  - primary_unmatched: list of {name, address}
  - secondary_unmatched: list of {name, address}
```

All three tools require absolute paths that resolve inside
`VDENTIFY_OUTPUT_ROOT` (default `/data/output`) and have the expected suffix.

---

## BinQL MCP Server (`mcp_servers/binql/server.py`)

Queries pre-built CodeQL databases using the CodeQL CLI.

The server starts one long-lived `query-server2` evaluator and one long-lived
`cli-server` decoder. Tool calls therefore reuse warmed JVMs and CodeQL caches.
Independent evaluations may run concurrently and always write distinct BQRS
files; the CLI protocol serializes only the short decode operation. A failed
query is returned to its caller without cancelling other in-flight queries.
The service does not maintain a second database or SQLite result cache. It does retain
answers to queries it has already run, bounded to `QUERY_CACHE_LIMIT` distinct query texts
and keyed on the query itself. The database is built during preprocessing and never
written during analysis, so one query text has one answer while it is mounted; the
retained set is discarded whenever the database identity changes, the same identity the
memory-image cache uses. A failed query is never retained.

Caching here rather than in the agent framework is deliberate. A CrewAI cache belongs to
an agent, the framework hands every copy of an agent a fresh one by design, and one crew
is built per candidate round — so it cannot span the rounds where a candidate re-asks the
same question. One measured candidate repeated 35 of its 70 distinct argument sets, some
six times. Deterministic pipeline calls reach this path too.

### Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `CODEQL_BINARY_PATH` | - | CodeQL CLI executable or install directory (falls back to `codeql` on `PATH`) |
| `VDENTIFY_QL_DIR` | Repository `ql/` | Directory containing `Binary.qll` |
| `VDENTIFY_OUTPUT_ROOT` | `/data/output` | Analysis output root; holds `codeql-db/` and `inputs/` |
| `HOST` | `127.0.0.1` | Bind address |
| `PORT` | `8892` | Server port |

The Diff server reads the same `VDENTIFY_OUTPUT_ROOT`, `HOST`, and `PORT`
(default `8891`).

The database is not a tool parameter: every tool resolves the one shared database
at `$VDENTIFY_OUTPUT_ROOT/codeql-db` (default `/data/output/codeql-db`). There is
no arbitrary-query tool. Every tool returns a JSON string whose `status` is
`"success"` or `"failure"` (the two def-use tools can also return `"unavailable"` or
`"unsupported"`).

`role` is always the literal `"before"` or `"after"`. Selectors named
`function_name_or_address` accept an extracted function name or a `0x…`
hexadecimal address; `address` selectors accept a `0x…` address or an extracted
symbol name.

Per-function paging (`offset`, `limit`) is optional on `get_address_references`,
`get_function_types`, `get_microcode_slice`, and `list_local_def_use_edges`. Omitting it — or
passing `null`, which CrewAI's MCP adapter does for any optional parameter the model
leaves out — returns a full page (`limit` = 200) from the start. An explicitly
out-of-range page is still refused with `{"status": "failure", "error": "invalid
pagination"}`. The bounded-range arguments on `compare_function_evidence_batch` and
`get_assembly_diff` stay required: they shape how much of a diff is returned, so a
caller must state them.

### Tools

The server exposes 15 tools. One serves the compact-evidence pass; the other 14 are the
candidate analyst's own tool surface, called through native `tool_calls`.

Because a model chooses the arguments now, the bounds that keep one answer from filling a
context have to live in the tools rather than in a caller:

- `list_call_arguments` returns the **index** — one line per call, no argument detail —
  unless `callee_name_contains` names a callee. Detail for every call in a function is a
  dump rather than a map: one measured function produced 38k characters of it, retained
  and re-rendered in every later round. `include_arguments` overrides the default in
  either direction when the shape of the answer, rather than its size, is the point.
- `get_microcode_slice` honours `start_address`. Without one, every call returns the same
  first page: one measured candidate spent three rounds re-requesting a widening window
  and grew its prompt past 200k tokens without reaching the instructions it named.
- `check_local_microcode_def_use` marks a `not_found` answer `final: true` with explicit
  remediation. The query is deterministic over a database that does not change during a
  run; measured across saved runs it answered this way 352 times against 79 successes,
  and the same pair was re-asked every later round.

| Tool | Consumer |
|------|----------|
| `compare_function_evidence_batch` | Compact-evidence pass |
| `read_memory` | Candidate analyst |
| `get_address_references` | Candidate analyst |
| `get_microcode_slice` | Candidate analyst |
| `get_assembly_diff` | Candidate analyst |
| `get_pseudocode` | Candidate analyst |
| `get_function_types` | Candidate analyst |
| `list_local_def_use_edges` | Candidate analyst |
| `check_local_microcode_def_use` | Candidate analyst |
| `get_callers` | Candidate analyst |
| `get_callees` | Candidate analyst |
| `verify_call_chain` | Candidate analyst |

#### `compare_function_evidence_batch` (orchestrator)

```python
compare_function_evidence_batch(
    candidates: list[dict[str, str | float]],
    hunk_offset: int,
    hunk_limit: int,
    context_lines: int,
    hunk_line_limit: int,
    function_name_map: dict[str, str] | None = None,
) -> str
```

Builds compact paired evidence for a batch of candidates. Its docstring states it
is "intended for the orchestrator, not for LLM exploration": full pseudocode stays
in CodeQL and only changed hunks, graph/string deltas, analysis status, and stable
references leave the server.

Each `candidates` entry carries `candidate_id`, optional `before_function` and
`after_function` selectors (at least one is required), and optional `similarity`
and `confidence`. `function_name_map` is the global unambiguous BinDiff mapping from
after-side symbol spelling to before-side spelling. At most 100 candidates per call.

Returns `candidates`, a list of:
- `candidate_id`, `similarity`, `confidence`
- `before` / `after`: per-role side with `function_name`, `function_address`,
  truncated `callers` / `callees` / `string_references` plus their full counts,
  `context_truncated`, `analysis_status`, `name_provenance`, `assembly_digest`,
  and a `code_reference` (evidence id, kind, line count, content digest) - never
  the pseudocode itself. `null` when the role has no matching function.
- `pseudocode_diff_hunks`: selected grouped hunks of lightly normalized before/after
  pseudocode. Each hunk has a candidate-local `D<n>` label, before/after line ranges,
  readable `lines`, and a per-hunk `truncated` flag; `has_more_pseudocode_diff_hunks`
  signals paging. Normalization is deliberately conservative: after-side BinDiff-matched
  function names are rewritten to their before-side spellings and formatting/address-only
  autogenerated comment noise is ignored. Constants, operators, casts, types, member
  offsets, string literals, and local-variable spellings are not normalized.
- `changed_evidence`: which of `function`, `pseudocode`, `assembly`,
  `call_graph`, `strings`, `analysis_status` differ
- `added_callers` / `removed_callers` / `added_callees` / `removed_callees` /
  `added_strings` / `removed_strings`

Ambiguous or unresolvable selectors return a failure with `error_code`
`function_selector_not_found` and the offending role and selector.

#### `read_memory`

```python
read_memory(role: InputRole, address: str, length: int) -> str
```

Reads a bounded virtual-memory range from the archived input binary via LIEF
(1-4096 bytes). Returns `binary`, `selector`, canonical `address`, `length`,
`cached`, the containing `segment` (name, start, end, permissions) or `null`, and
`hex`, `ascii`, and NUL-terminated `string` interpretations. Raw segment bytes
are never stored in CodeQL.

#### `get_address_references`

```python
get_address_references(
    role: InputRole,
    address: str,
    offset: int | None = None,
    limit: int | None = None,
) -> str
```

Returns IR references to an address or symbol. Paginated (`limit` <= 200); returns
`total`, `has_more`, and `references` of `{kind, function_name, function_address,
site_address, item_index, text}`, where `kind` is `assembly_operand`,
`pseudocode_object`, `microcode_address`, or `microcode_call_target`.

#### `get_microcode_slice`

```python
get_microcode_slice(
    role: InputRole,
    function_name_or_address: str,
    offset: int | None = None,
    limit: int | None = None,
    start_address: str | None = None,
) -> str
```

Returns bounded top-level Hex-Rays microcode instructions for one function
(`limit` <= 200; `start_address` may be empty for no lower bound). Returns a
`microcode` summary (`status`, `error_kind`, `message`, `digest`, `maturity`,
`block_count`, `instruction_count`, and `detail` of `full`, `top_level`, or
`unavailable`) plus `instructions` of `{block, index, address, opcode, text}`.

#### `get_assembly_diff`

```python
get_assembly_diff(
    before_function: str,
    after_function: str,
    context_lines: int,
    hunk_limit: int,
    hunk_offset: int,
) -> str
```

Paginated assembly hunks for one paired function, diffed on address-independent
instruction text (`context_lines` 0-20). Returns `before` / `after` identities,
both instruction counts, `total_hunks`, `has_more`, and `hunks`, each with
`operations` (difflib opcode ranges) and the `before` / `after` instructions
(`index`, `address`, `mnemonic`, `operands`).

Address independence comes from rendering an operand that names a function as
`function:<name>`, so the same call compares equal across two binaries whose
layouts differ. That resolution requires the operand address to *be* the
function's entry (`Operand.getReferencedFunction`). The extracted
`operand_target_functions` relation resolves a target address to whatever function
contains it, so without that requirement every intra-function branch renders as
`function:<enclosing>` and its target is erased. One measured case differed in
exactly one byte of one binary — the displacement of a `jnz` whose target moved
past two `free` calls, which was the entire patch — and both sides normalized to
the same text: this tool reported `total_hunks: 0` over 47 instructions, the
instruction fingerprints matched, and the analysis was told a changed function was
identical and rejected the candidate. Branch targets now render as addresses and
the hunk appears; calls keep the symbolic form. Only the queries changed, so
existing databases are read correctly without re-extraction.

#### `get_pseudocode`

```python
get_pseudocode(
    role: InputRole,
    function_name_or_address: str,
    start_line: int | None = None,
    line_count: int | None = None,
) -> str
```

A compact, tab-numbered pseudocode range for one function (`line_count` <= 200).
Omitted or null pagination selects the first page with a 200-line limit.
An address selector also resolves through any instruction the function owns;
`resolved_by` reports `function_name`, `function_entry`, or
`instruction_address`. Returns `start_line`, `end_line`, `returned_lines`,
`total_lines`, `has_more`, `next_start_line`, `content_digest` (whole function),
`slice_digest`, and `code`. An out-of-range `start_line` fails with a
`remediation` hint.

#### `get_function_types`

```python
get_function_types(
    role: InputRole,
    function_name_or_address: str,
    offset: int | None = None,
    limit: int | None = None,
) -> str
```

Declared return type, parameter positions, and local-variable storage (`limit` <= 200).
Returns `entries` of `{kind, index, name, type, width, variable_kind,
argument_position, location_kind}`, where `kind` is `return` (with `index` -1) or
`variable`, plus `total` and `has_more`.

`index` is the decompiler's local-variable number, which orders arguments and locals
together and is **not** a position; `index_meaning` says so in every response.
`argument_position` is the position among the arguments, and is null for a local.

The tool establishes declared type, width, and storage only. It does not establish
external influence, structure field identity, ownership, lifetime, or aliasing.

#### `list_local_def_use_edges`

```python
list_local_def_use_edges(
    role: InputRole,
    function_name_or_address: str,
    storage_key: str = "",
    offset: int | None = None,
    limit: int | None = None,
) -> str
```

Every direct same-block microcode def-use edge inside one function, so a caller can
find an endpoint pair that exists instead of guessing one. `storage_key` keeps only
edges carrying one storage location, which is how to follow a single register or stack
slot. Returns `scope` `same_block_direct_def_use`, `total`, `has_more`, and `edges` of
`{edge_index, storage_kind, storage_key, provenance, source, sink}`, where each
endpoint carries `instruction_address`, `block`, `opcode`, `instruction`, `operand`,
and `operand_role`.

Full operand trees are required, so `status` is `unavailable` when microcode generation
failed and `unsupported` when only instruction summaries were kept — both with a
`reason` and empty `edges`.

The listing is the extracted local def-use relation and nothing more: it does not order
edges into a path, join edges across blocks, resolve memory aliases, or relate an
argument to a callee parameter.

#### `check_local_microcode_def_use`

```python
check_local_microcode_def_use(
    role: InputRole,
    function_name_or_address: str,
    source_instruction_address: str = "",
    sink_instruction_address: str = "",
) -> str
```

Confirms one direct same-block microcode def-use relation between two instruction
addresses. Both endpoints are required: without them the response is
`needs_endpoints` with a `remediation` pointing at `list_local_def_use_edges`.
Returns the same `unavailable` and `unsupported` statuses as the listing, `not_found`
when the two addresses are not connected, and otherwise `success` with `scope`
`same_block_direct_def_use`, `edge_count`, and `edges`.

A `success` proves the returned edge and nothing beyond it — not a cross-block chain,
not an interprocedural path, not a memory alias, not a field relationship, and not an
argument reaching a callee parameter. A `not_found` does not establish that no longer
or cross-block flow exists.

#### `get_callers` / `get_callees`

```python
get_callers(role: InputRole, function_name_or_address: str) -> str
get_callees(role: InputRole, function_name_or_address: str) -> str
```

Every resolved one-hop caller or callee with source-specific provenance. Returns
`direction`, the resolved `root` (`name`, `address`, `selector`), `found`,
`edge_count`, and `edges` of `{caller, caller_address, callee, callee_address,
verified, provenance, confidence, sources}`. `provenance` is one of
`assembly_direct_xref`, `assembly_indirect_xref`, `hexrays_microcode`, or
`hexrays_pseudocode`; only `assembly_direct_xref` is `verified` and `high`
confidence. `sources` lists every corroborating site with its provenance,
`site_address`, and `strength`.

`get_callees` additionally returns `unresolved_indirect_sites` — each
`{site_address, mnemonic}` for a call the disassembler marks indirect and
resolves no target for — and a `bound` stating what they mean. Such a call
appears in no edge list, so a body whose last resolved call is followed by
dispatch through a function pointer is otherwise indistinguishable from one that
does nothing further, and the two support opposite conclusions about whether an
operation can be reached. The site says the target is unknown, not absent; it is
neither a reachability claim nor an exclusion.

A name carried by more than one function fails with `resolved ambiguously`
rather than answering. Answering reported one of them as the `root` while
listing both functions' edges beneath it, which attributes one function's call
sites to another; the pseudocode and microcode readers already refuse the same
selector. Pass an address to disambiguate.

#### `verify_call_chain`

```python
verify_call_chain(role: InputRole, function_names: list[str]) -> str
```

Resolves an ordered chain of at least two names or addresses into consecutive
call edges. Returns `complete` (every edge resolved), `direct_complete` (every
edge a direct assembly xref), and per-edge `{index, caller, callee,
requested_caller, requested_callee, resolved, verified, provenance, confidence,
caller_address, callee_address, sources}`. Unresolved edges report provenance
`unresolved` and confidence `none`. Names that resolve to ambiguous edges fail
with `ambiguous_edge_indexes`.

---

## Health Checks

All servers expose a `GET /health` endpoint, registered with
`@mcp.custom_route("/health", methods=["GET"])`:

```bash
curl http://localhost:8891/health
# OK

curl http://localhost:8892/health
# OK
```

It returns `503` with the reason when the server is not ready. The Diff server
requires `python-bindiff` / `python-binexport` plus `diff.BinDiff` and exactly one
`.BinExport` under each `inputs/<role>/`. The BinQL server requires a resolvable
CodeQL executable, a valid `codeql-db/`, and a ready persistent runtime.

---

## Transport Protocol

Both servers run FastMCP's HTTP transport:

```python
mcp = FastMCP("Diff MCP Server")
mcp.run(transport="http", host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8891")))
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
