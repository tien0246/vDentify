# Configuration Guide

vDentify reads user configuration exclusively from the `.env` selected by
`--env-file` (default: `.env` in the current working directory). It does not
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
Per-agent maps use JSON objects. For example:

```dotenv
VDENTIFY_LLM_AGENT_MODELS={"deep_analysis":"anthropic/claude-sonnet-4-20250514","report_writer":"openai/gpt-4o"}
VDENTIFY_LLM_AGENT_TEMPERATURES={"deep_analysis":0.1}
```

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
