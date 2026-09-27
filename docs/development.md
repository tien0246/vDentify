# Development

## Setup

```bash
make dev-install
make tui-install     # only when working on the TUI
```

## Checks

| Command | Runs |
|---|---|
| `make test` | pytest over `tests/` |
| `make lint` / `make lint-fix` | Ruff (line length 100) |
| `make format` | Black over `src/`, `mcp_servers/`, `preprocessor/`, `tools/`, `tests/` |
| `make type-check` | mypy over `src/vdentify/`, `mcp_servers/`, `preprocessor/`, `tools/` |
| `make check` | lint, type-check, and tests |
| `make check-all` | `make check` plus TUI type check and Bun tests |
| `make tui-test`, `make tui-typecheck`, `make tui-build` | TUI only |

Run one module while iterating: `uv run pytest tests/test_candidate_pipeline.py -q`.
Tests that need a toolchain emitting ELF with DWARF skip on macOS.

Before submitting, run `make check` and `git diff --check`. CI runs lint, type
check, tests (with the CodeQL CLI installed), a wheel build and smoke test, and
the whitespace check.

## Repository rules

`AGENTS.md` holds the full rules. The ones that matter most:

- Keep analysis generic: never special-case a product, advisory, function
  name, crash, or file name.
- Use `ida_domain` APIs; never call `idat` or another IDA command-line tool.
- Change the database contract as one unit: extractor, TRAP output,
  `schemas/binary.dbscheme`, `ql/Binary.qll`, queries, and tests together.
- Keep settings and credentials in `.env`, and add new settings to
  `.env.example`.
- Separate agent output errors from pipeline limitations. Static call edges do
  not prove data flow, reachability, or exploitability.
- Do not commit generated outputs, databases, caches, `tui/dist/`, API keys, or
  IDA licences.

## Where things live

| Change | Files |
|---|---|
| Prompts and crews | `src/vdentify/agents/crew.py`, `candidate_analyst.py` |
| Candidate states and gates | `src/vdentify/agents/candidate_pipeline.py` |
| Analysis procedures | `src/vdentify/analysis_skills/<name>/SKILL.md` |
| Data models | `src/vdentify/schemas/models.py` |
| BinQL tools | `mcp_servers/binql/server.py`, `ql/` |
| Extraction | `preprocessor/extractor/`, `preprocessor/pipeline/` |
| FLIRT catalog | `signatures/`, `tools/signatures/` |
| CWE catalog | `knowledge/cwe-catalog.json`, regenerated with `tools/update_cwe_catalog.py` |
| TUI event protocol | `src/vdentify/runtime/events.py` and `tui/src/protocol.ts` (keep in sync) |

Changing a prompt template, output schema, or tool list changes the analysis
contract digest, which invalidates saved `analysis-state.json` checkpoints.
