# Repository Guidelines

## Project Structure & Ownership

Application code lives in `src/vdentify/`; extraction is in `preprocessor/`, and query services are in `mcp_servers/`. `schemas/binary.dbscheme` is the database contract; `ql/` contains the query library and `qlpack.yml`. Tests use `tests/test_*.py`. Do not commit generated outputs, databases, or caches.

## Core Engineering Rules

- Keep all analysis generic. Never special-case an advisory, product, function name, PoC, file suffix, or one observed crash. Model capabilities and evidence, not known answers.
- Use `ida_domain` APIs. Do not invoke `idat`, `idat64`, or another IDA headless CLI. Check library documentation and source before implementing manual dispatch.
- Prefer explicit typed APIs and concrete contracts. Do not add `hasattr`/`isinstance` fallback chains unless handling an unavoidable external boundary; document why when used.
- Do not create schema entities, QL classes, fields, or `toString()` methods without extracted data and a query use case. Keep identities unique, normalize relationships, avoid duplicate keys, and hide internal state.
- Update extractor code, TRAP output, `binary.dbscheme`, `Binary.qll`, queries, and tests together when changing the database contract.
- Install IDA and its licence inside the preprocessing image from `preprocessor/assets/`. Do not mount or require a host IDA installation at run time. Do not add filename-specific artifact skips; clean unwanted files separately.
- Keep runtime settings and credentials in the ignored `.env` file; update `.env.example` when adding a setting.
- Distinguish agent output errors from pipeline limitations. Static call edges do not prove taint flow, exploitability, or runtime impact.
- Avoid overengineering, solve the immediate, concrete requirement without building speculative abstractions, unnecessary wrapper layers, generic plugin architectures, or premature performance optimizations.
- Implement the simplest design that satisfies typed contracts, passes tests, and preserves generic analysis. Refactor for abstraction only when at least two distinct concrete use cases demand it.

## Build, Test, and Development

- `make dev-install`: install development dependencies with `uv`; the supported floor is Python 3.12+ while local development pins 3.13 via `.python-version`.
- `make test`: run pytest; use `uv run pytest tests/test_<area>.py -q` while iterating.
- `make lint`, `make type-check`, and `make check`: run Ruff over the whole repository, mypy over `src/vdentify/`, `mcp_servers/`, `preprocessor/`, and `tools/`, then the full suite.
- `make docker-build-all`: build preprocessing and MCP images from root-owned schemas.
- `make docker-up`: start Diff MCP on `:8891` and BinQL MCP on `:8892`.
- `make run VULN=<file> PATCHED=<file>`: execute the full pipeline.

## Style & Testing

Use four-space indentation, Black/Ruff formatting, a 100-character line limit, `snake_case` functions, and `PascalCase` classes. Add focused regression tests for schema invariants, extraction, MCP contracts, agent evidence handling, and deterministic fallbacks. Run `make check` and `git diff --check` before submission.

## Commits, Reviews, and Security

Use short imperative commits such as `feat: ...` or `Fix ...`. Pull requests must explain behavior and schema changes, tests run, Docker synchronization, and unresolved evidence gaps. Never commit API keys, IDA licenses, generated credentials, local absolute paths, or unrelated changes.
