# Configuration Guide

vDentify reads user configuration exclusively from `.env` in the current working
directory. There is no command-line flag to select a different file. It does not
search home directories, load YAML, merge provider-specific API-key variables,
or select a default LLM.

## Setup

```bash
cp .env.example .env
```

The following values are required and must be non-empty:

```dotenv
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=replace-with-your-key
```

`.env` is ignored by Git. Do not add credentials to `.env.example`, command
lines, Compose files, or committed documentation.

## Optional LLM Settings

```dotenv
VDENTIFY_LLM_TEMPERATURE=0.1
VDENTIFY_LLM_MAX_TOKENS=
VDENTIFY_LLM_REASONING_EFFORT=
VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE=auto
VDENTIFY_LLM_STREAM=false
VDENTIFY_LLM_AGENT_MODELS={}
VDENTIFY_LLM_AGENT_TEMPERATURES={}
```

Model identifiers containing `claude` use Anthropic's native Messages API. All model
identifiers are passed through unchanged. Other model identifiers require an
OpenAI-compatible chat-completions endpoint.
Per-agent maps use JSON objects keyed by agent name. The three keys the pipeline
requests are `candidate_analyst` (investigation and classification),
`vuln_analysis` (finding correlation), and `report_writer`:

```dotenv
VDENTIFY_LLM_AGENT_MODELS={"candidate_analyst":"anthropic/claude-sonnet-4-20250514","report_writer":"openai/gpt-4o"}
VDENTIFY_LLM_AGENT_TEMPERATURES={"candidate_analyst":0.1}
```

An unrecognised key is silently ignored, because lookup happens when an agent
requests its model. `--model` on the command line overrides
`VDENTIFY_LLM_MODEL` and clears the per-agent map, so the whole run uses one
model.

`VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE=auto` probes and caches endpoint support in
this order: `json_schema`, then `json_object`, then prompt-constrained JSON. Calls
that expose MCP tools do not use a response format; their final result is still
validated against the task's Pydantic model. Set an explicit mode only to work
around an endpoint that advertises a capability incorrectly.

Native Claude uses CrewAI's Anthropic structured-output implementation instead of
`VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE`. The configured base URL must expose the
Anthropic Messages API, not an OpenAI-compatible proxy route.

## Analysis Settings

```dotenv
VDENTIFY_AGENT_MAX_ITERATIONS=10
VDENTIFY_AGENT_VERBOSE=true
VDENTIFY_CANDIDATE_FUNCTION_COUNT=10
VDENTIFY_CANDIDATE_CONCURRENCY=5
VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE=0.2
VDENTIFY_MAX_REFINEMENT_ITERATIONS=2
VDENTIFY_LOOP_ACCEPT_THRESHOLD=0.7
VDENTIFY_EXPAND_FRONTIER_DEPTH=1
VDENTIFY_EXPAND_MAX_NEW_FUNCTIONS=15
VDENTIFY_LOG_LEVEL=INFO
```

These are the `.env.example` values, which are not always the `AppConfig`
defaults used when a variable is absent or empty:

| Variable | `.env.example` | Code default | Constraint |
|----------|----------------|--------------|------------|
| `VDENTIFY_AGENT_MAX_ITERATIONS` | `10` | `0` | `ge=0` |
| `VDENTIFY_AGENT_VERBOSE` | `true` | `true` | — |
| `VDENTIFY_CANDIDATE_FUNCTION_COUNT` | `10` | `10` | `gt=0` |
| `VDENTIFY_CANDIDATE_CONCURRENCY` | `5` | `1` | `gt=0` |
| `VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE` | `0.2` | `0.2` | `0.0`–`1.0` |
| `VDENTIFY_MAX_REFINEMENT_ITERATIONS` | `2` | `2` | `ge=0` |
| `VDENTIFY_LOOP_ACCEPT_THRESHOLD` | `0.7` | `0.7` | `0.0`–`1.0` |
| `VDENTIFY_EXPAND_FRONTIER_DEPTH` | `1` | `1` | `ge=0` |
| `VDENTIFY_EXPAND_MAX_NEW_FUNCTIONS` | `15` | `15` | `gt=0` |
| `VDENTIFY_LOG_LEVEL` | `INFO` | `INFO` | — |

## Benchmark Settings

```dotenv
VDENTIFY_BENCHMARK_CONCURRENCY=4
VDENTIFY_BENCHMARK_MCP_BASE_PORT=18891
```

`VDENTIFY_BENCHMARK_CONCURRENCY` (default `1`, `gt=0`) is how many benchmark
cases run at once. `VDENTIFY_BENCHMARK_MCP_BASE_PORT` (default `18891`, must be
`1024`–`65534`) is the first host port of the isolated MCP port range. Each
concurrent slot takes two consecutive ports (diff, then BinQL), so the runner
reserves `base_port` through `base_port + 2 × jobs - 1` and refuses to start if
any of them is already bound or the range leaves the valid port space.

## MCP Settings

```dotenv
VDENTIFY_MCP_DIFF_SERVER_URL=http://localhost:8891
VDENTIFY_MCP_BINQL_SERVER_URL=http://localhost:8892
```

The CLI runs on the host and connects to the published MCP ports. Docker
Compose does not receive or override LLM configuration.

## Validation

Startup fails when `.env` is absent or any required LLM setting is empty.
Values exported by the parent shell do not override LLM values read from the
file. `load_llm_config(Path("alternative.env"))` may be used by tests or
embedded callers that provide an explicit file.
