# Configuration

All settings live in `.env` at the repository root (gitignored). Start from
`.env.example`. Only the first three are required; the defaults below are the
values used when a key is missing or empty.

## LLM

| Key | Default | Description |
|---|---|---|
| `VDENTIFY_LLM_MODEL` | required | Model identifier, passed to the endpoint unchanged |
| `VDENTIFY_LLM_BASE_URL` | required | Endpoint base URL |
| `VDENTIFY_LLM_API_KEY` | required | API key |
| `VDENTIFY_LLM_API_FLAVOR` | `auto` | `auto`, `openai`, or `anthropic`. `auto` uses the Anthropic Messages API for model names containing `claude` and OpenAI-compatible chat completions for everything else |
| `VDENTIFY_LLM_TEMPERATURE` | `0.1` | Sampling temperature |
| `VDENTIFY_LLM_MAX_TOKENS` | unset | Completion token limit |
| `VDENTIFY_LLM_REASONING_EFFORT` | unset | Passed as `reasoning_effort` when set |
| `VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE` | `auto` | `auto`, `json_schema`, `json_object`, or `prompt`. Use `prompt` for endpoints that ignore `response_format` |
| `VDENTIFY_LLM_STREAM` | `false` | Stream completions |
| `VDENTIFY_LLM_REQUEST_TIMEOUT_SECONDS` | `300` | Per-request timeout |
| `VDENTIFY_LLM_TRUNCATED_RESPONSE_RETRIES` | `2` | Retries for a response cut off by the token limit |
| `VDENTIFY_LLM_CONTEXT_WINDOW_TOKENS` | `0` | Context window size; `0` means use the provider's |
| `VDENTIFY_LLM_AGENT_MODELS` | `{}` | JSON map from agent name to model, for example `{"candidate_analyst": "other-model"}` |
| `VDENTIFY_LLM_AGENT_TEMPERATURES` | `{}` | JSON map from agent name to temperature |

`vdentify --model NAME` overrides `VDENTIFY_LLM_MODEL` and clears the per-agent
overrides for one run.

## Analysis

| Key | Default | Description |
|---|---|---|
| `VDENTIFY_CANDIDATE_FUNCTION_COUNT` | `10` | Candidates analysed per run (`--count` overrides) |
| `VDENTIFY_CANDIDATE_CONCURRENCY` | `5` | Candidates analysed in parallel |
| `VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE` | `0.2` | Minimum BinDiff confidence for a candidate |
| `VDENTIFY_DIFF_HUNK_LINE_LIMIT` | `600` | Paired pseudocode lines kept per diff hunk (40 to 4000) |
| `VDENTIFY_AGENT_MAX_ITERATIONS` | `10` | Agent iteration budget per task |
| `VDENTIFY_AGENT_VERBOSE` | `true` | CrewAI verbose output |
| `VDENTIFY_LOG_LEVEL` | `INFO` | Log level |

## MCP servers and preprocessing

| Key | Default | Description |
|---|---|---|
| `VDENTIFY_MCP_DIFF_SERVER_URL` | `http://localhost:8891` | Diff MCP server |
| `VDENTIFY_MCP_BINQL_SERVER_URL` | `http://localhost:8892` | BinQL MCP server |
| `VDENTIFY_PREPROCESS_MEMORY_MB` | unset | Memory limit of the preprocessing container. The MCP servers get half of it (half of 16384 when unset) |
| `VDENTIFY_CODEQL_RAM_MB` | derived | CodeQL heap for the database build; by default a share of the container memory |
| `VDENTIFY_CODEQL_DISK_CACHE_MB` | derived | CodeQL disk cache; by default a share of free disk |

## Benchmark

| Key | Default | Description |
|---|---|---|
| `VDENTIFY_BENCHMARK_CONCURRENCY` | `1` | Benchmark cases run in parallel. Multiplies with the candidate concurrency |
| `VDENTIFY_BENCHMARK_MCP_BASE_PORT` | `18891` | First port of the per-slot MCP port pairs |
| `VDENTIFY_BENCHMARK_CASE_MEMORY_MB` | `0` | Memory per slot; `0` divides Docker memory across slots |
| `VDENTIFY_BENCHMARK_ALL_CASES` | unset | Set to `1` (process environment) to use the synced manifest instead of the pinned one |

## TUI

`VDENTIFY_TUI_THEME=light` in the environment of `vdentify-tui` opens the
dashboard in light mode (the default is dark).
