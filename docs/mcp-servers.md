# MCP Servers

Two FastMCP servers expose the preprocessing artifacts read-only. They run as
Docker Compose services (`docker-compose.yml`) and mount the output directory
at `/data/output`.

```mermaid
flowchart LR
    subgraph HOST["vdentify"]
        SEL["Candidate selection"]
        EVD["Compact evidence"]
        INV["Investigation agent"]
    end
    subgraph COMPOSE["Docker Compose"]
        DIFF["diff-server :8891"]
        BINQL["binql-server :8892"]
    end
    OUT[("output directory<br/>diff.BinDiff, inputs/, codeql-db/")]
    SEL --> DIFF
    EVD --> BINQL
    INV -- "subset of tools" --> BINQL
    DIFF --> OUT
    BINQL --> OUT
```

| Server | Service | Default port | Backed by |
|---|---|---|---|
| Diff MCP | `diff-server` | 8891 | `diff.BinDiff` and the BinExport files |
| BinQL MCP | `binql-server` | 8892 | The shared CodeQL database and `ql/` |

Start them with `make docker-up`, or let `vdentify --start-servers` start them.
The candidate selection and evidence stages call these tools directly; the
investigation agent gets a subset of the BinQL tools.

## Diff MCP tools

| Tool | Returns |
|---|---|
| `get_diff_summary` | Overall similarity, confidence, and match counts |
| `list_matched_functions` | Matched function pairs with similarity and confidence, in candidate order |
| `list_unmatched_functions` | Functions present in only one binary |

## BinQL MCP tools

Most tools take `role` (`before` or `after`) and a function name or address.

| Tool | Returns |
|---|---|
| `compare_function_evidence_batch` | Compact paired evidence for a batch of candidates (diff hunks, callers, callees, strings) |
| `get_pseudocode` | A numbered pseudocode range of one function (up to 200 lines per call) |
| `get_assembly_diff` | Paginated assembly diff hunks for a function pair |
| `get_microcode_slice` | Hex-Rays microcode instructions of one function |
| `get_function_types` | Return type, parameters, and local variable storage |
| `get_callers`, `get_callees` | Resolved one-hop callers or callees |
| `find_call_path` | Shortest resolved call path between two functions |
| `verify_call_chain` | Checks an ordered chain of functions against the call graph |
| `list_call_arguments` | Arguments passed at each call site and where they are defined |
| `check_local_microcode_def_use` | Whether one direct def-use edge exists inside a basic block |
| `summarize_local_def_use_edges`, `list_local_def_use_edges` | Local def-use edges of a function |
| `get_address_references` | References to an address or symbol |
| `read_memory` | A bounded memory range by address or symbol |

Call edges from these tools show that a call exists statically; they do not
prove data flow, reachability at run time, or exploitability.

## Building

```bash
make docker-build-diff
make docker-build-binql
```

The BinQL image contains CodeQL and the query library, so rebuild it after
changing `ql/`, `schemas/binary.dbscheme`, or `mcp_servers/binql/`.
