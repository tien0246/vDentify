# Configuration Guide

PatchPOC supports flexible configuration via YAML files and environment variables. The LLM backend can be switched without code changes, and individual agents can use different models.

## Configuration File

### Location

The config loader searches in order:
1. Path specified by `--config` CLI argument
2. `~/.patchpoc/config.yml`
3. `./config.yml`
4. `./config.yaml`

### Full Configuration Reference

```yaml
# =============================================================
# PatchPOC Configuration
# =============================================================

# --- LLM Provider Configuration ---

# Provider: openai | google | anthropic | deepseek
llm_provider: openai

# Model identifier (provider-specific)
llm_model: gpt-4o

# API key (can also be set via environment variable)
api_key: sk-...

# Generation temperature (0.0 = deterministic, 1.0 = creative)
temperature: 0.1

# Maximum tokens per response (optional)
max_tokens: 4096

# Custom API base URL (optional, for proxies or self-hosted)
base_url: null

# --- Per-Agent Model Overrides ---
# Assign different models to different agents for cost/quality optimization
agent_models:
  diff_check: gpt-4o                         # Fast, good at tool use
  codeql_query: gpt-4o                       # Fast, good at tool use
  code_analysis: anthropic/claude-sonnet-4-20250514   # Deep reasoning
  vuln_analysis: anthropic/claude-sonnet-4-20250514   # Deep reasoning
  report_writer: gpt-4o                      # Good structured output

# --- MCP Server URLs ---
mcp_servers:
  diff_server: http://localhost:8891
  binql_server: http://localhost:8892
  cve_server: http://localhost:8893

# --- Docker Configuration ---
docker:
  preprocessor_image: patchpoc-preprocessor

# --- Agent Behavior ---
agents:
  max_iterations: 25        # Max tool-call iterations per agent
  verbose: true              # Enable agent logging

# --- Analysis Settings ---
analysis:
  candidate_function_count: 10   # Top N candidate functions to analyze

# --- Logging ---
logging:
  log_level: INFO            # DEBUG | INFO | WARNING | ERROR
```

---

## Environment Variables

Environment variables override config file values:

### Global LLM Settings

| Variable | Description | Example |
|----------|-------------|---------|
| `PATCHPOC_LLM_PROVIDER` | LLM provider | `openai` |
| `PATCHPOC_LLM_MODEL` | Model identifier | `gpt-4o` |
| `PATCHPOC_LLM_API_KEY` | API key | `sk-...` |

### Provider-Specific API Keys

| Variable | Provider |
|----------|----------|
| `OPENAI_API_KEY` | OpenAI |
| `GOOGLE_API_KEY` | Google Gemini |
| `ANTHROPIC_API_KEY` | Anthropic Claude |
| `DEEPSEEK_API_KEY` | DeepSeek |

### Service Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `CODEQL_BINARY_PATH` | — | Path to CodeQL CLI |
| `PORT` | varies | MCP server port |
| `TVHEADLESS` | `1` | IDA headless mode |

---

## Supported LLM Backends

### OpenAI

```yaml
llm_provider: openai
llm_model: gpt-4o           # or: gpt-4o-mini, o1-preview, o1-mini
```

CrewAI model string: `gpt-4o` (no prefix needed)

### Google Gemini

```yaml
llm_provider: google
llm_model: gemini-2.5-pro-preview-03-25
```

CrewAI model string: `gemini/gemini-2.5-pro-preview-03-25`

### Anthropic Claude

```yaml
llm_provider: anthropic
llm_model: claude-sonnet-4-20250514
```

CrewAI model string: `anthropic/claude-sonnet-4-20250514`

### DeepSeek

```yaml
llm_provider: deepseek
llm_model: deepseek-chat      # or: deepseek-reasoner
```

CrewAI model string: `deepseek/deepseek-chat`

---

## Per-Agent Model Strategy

Different agents have different requirements:

| Agent | Recommended Model | Rationale |
|-------|------------------|-----------|
| Diff Check | `gpt-4o` | Tool-heavy, needs fast responses |
| CodeQL Query | `gpt-4o` | Tool-heavy, needs fast responses |
| Code Analysis | `claude-sonnet-4-20250514` | Deep reasoning over decompiled code |
| Vuln Analysis | `claude-sonnet-4-20250514` | Complex classification reasoning |
| Report Writer | `gpt-4o` | Structured output, synthesis |

### Cost Optimization

For cost-sensitive deployments:

```yaml
llm_model: gpt-4o-mini
agent_models:
  code_analysis: gpt-4o     # Only upgrade the reasoning-heavy agent
  vuln_analysis: gpt-4o
```

### Quality Optimization

For maximum accuracy:

```yaml
llm_model: anthropic/claude-sonnet-4-20250514
agent_models: {}  # Use the same model for all agents
```

---

## LLM Config Module API

The `config/llm_config.py` module provides two functions:

### `load_llm_config(config_path=None) → dict`

Loads configuration from YAML file and environment variables.

```python
from config.llm_config import load_llm_config

config = load_llm_config()
# Returns: {
#     "llm_provider": "openai",
#     "llm_model": "gpt-4o",
#     "api_key": "sk-...",
#     "temperature": 0.1,
#     "agent_models": {...},
#     ...
# }
```

Priority: Environment variables > Config file > Defaults

### `get_llm(agent_name=None) → LLM`

Returns a CrewAI `LLM` instance configured for the specified agent.

```python
from config.llm_config import get_llm

# Default model
llm = get_llm()

# Agent-specific model
llm = get_llm("code_analysis")  # Uses agent_models.code_analysis if set
```

The returned `LLM` object includes:
- Model string with provider prefix (e.g., `anthropic/claude-sonnet-4-20250514`)
- Temperature setting
- API key
- Optional `base_url` and `max_tokens`

---

## Configuration Precedence

```
CLI arguments
    └─ overrides ─→ Environment variables
                        └─ overrides ─→ Config file (YAML)
                                            └─ overrides ─→ Defaults
```

### Defaults

| Setting | Default Value |
|---------|--------------|
| `llm_provider` | `openai` |
| `llm_model` | `gpt-4o` |
| `temperature` | `0.1` |
| `candidate_function_count` | `10` |
| `log_level` | `INFO` |
| `verbose` | `true` |
| `max_iterations` | `25` |
