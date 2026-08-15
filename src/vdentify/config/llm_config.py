"""LLM configuration for native Anthropic and OpenAI-compatible APIs.

All user configuration is loaded from a project-local ``.env`` file. Different
agents can use different model identifiers on the same configured endpoint.
"""

import json
import logging
import time
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from dotenv import dotenv_values
from pydantic import BaseModel, Field

from vdentify.config.compatible_llm import StructuredOutputMode

if TYPE_CHECKING:
    from crewai.llms.base_llm import BaseLLM

logger = logging.getLogger(__name__)

_TOOL_CALL_PROBE_ATTEMPTS = 3
_TOOL_CALL_PROBE_RETRY_DELAY_SECONDS = 2.0


def _is_retryable_probe_failure(error: Exception) -> bool:
    """Whether a failed probe reflects the endpoint rather than the model.

    The probe decides whether analysis starts at all, so treating every failure as
    a verdict on the model let one transient gateway response discard a run whose
    endpoint answered normally moments later. A refused or malformed request is a
    real answer about capability and is not retried; a server-side or rate-limit
    condition says nothing about tool support and is.
    """
    from openai import APIConnectionError, APIStatusError, APITimeoutError

    if isinstance(error, APIConnectionError | APITimeoutError):
        return True
    if isinstance(error, APIStatusError):
        status = getattr(error, "status_code", None)
        return isinstance(status, int) and (status >= 500 or status == 429)
    return False


_REQUIRED_LLM_KEYS = (
    "VDENTIFY_LLM_MODEL",
    "VDENTIFY_LLM_BASE_URL",
    "VDENTIFY_LLM_API_KEY",
)


def _uses_anthropic_adapter(model: str, api_flavor: str = "auto") -> bool:
    if api_flavor == "anthropic":
        return True
    if api_flavor == "openai":
        return False
    return "claude" in model.casefold()


class ToolCallProbeStatus(StrEnum):
    """Whether the configured endpoint accepted a tool definition."""

    SUPPORTED = "supported"
    UNAVAILABLE = "unavailable"


def probe_model_tool_calling(
    model_name: str | None = None,
) -> ToolCallProbeStatus:
    """Probe the selected native or compatible API for tool support.

    Sends a trivial completion with a dummy tool via the selected client.
    A successful response proves that the endpoint accepts tool definitions.
    The model may choose not to call a tool for an individual probe, so tool
    selection itself is not used as the capability signal.

    An exception does not establish whether the endpoint supports tools: API
    gateways commonly use the same error shape for transient failures and
    unsupported request features. Preserve that uncertainty for the caller
    instead of guessing from provider-specific message text.
    """
    cfg = get_config().llm
    model = model_name or cfg.resolve_model()
    api_key = cfg.api_key

    if _uses_anthropic_adapter(model, cfg.api_flavor):
        from anthropic import Anthropic

        anthropic_client = Anthropic(
            api_key=api_key,
            base_url=cfg.base_url,
            timeout=cfg.resolve_timeout(),
        )
        try:
            anthropic_client.messages.create(
                model=model,
                messages=[{"role": "user", "content": "Call the ping tool."}],
                tools=[{
                    "name": "ping",
                    "description": "Return pong",
                    "input_schema": {
                        "type": "object",
                        "properties": {},
                        "required": [],
                    },
                }],
                tool_choice={"type": "auto"},
                max_tokens=32,
            )
            logger.info("Tool-call probe: Claude model '%s' accepted tools", model)
            return ToolCallProbeStatus.SUPPORTED
        except Exception as exc:
            logger.warning(
                "Tool-call probe unavailable for Claude model '%s': %s",
                model,
                exc,
            )
            return ToolCallProbeStatus.UNAVAILABLE

    from openai import OpenAI
    from openai.types.chat import ChatCompletionMessageParam, ChatCompletionToolParam

    openai_client = OpenAI(
        api_key=api_key,
        base_url=cfg.base_url,
        timeout=cfg.resolve_timeout(),
    )

    messages: list[ChatCompletionMessageParam] = [
        {"role": "user", "content": "Call the ping tool."},
    ]
    dummy_tool: ChatCompletionToolParam = {
        "type": "function",
        "function": {
            "name": "ping",
            "description": "Return pong",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    }
    for attempt in range(_TOOL_CALL_PROBE_ATTEMPTS):
        try:
            resp = openai_client.chat.completions.create(
                model=model,
                messages=messages,
                tools=[dummy_tool],
                tool_choice="auto",
                max_tokens=32,
            )
            choice = resp.choices[0] if resp.choices else None
            called_tool = bool(choice and getattr(choice.message, "tool_calls", None))
            logger.info(
                "Tool-call probe: model '%s' accepted tools (called ping=%s)",
                model,
                called_tool,
            )
            return ToolCallProbeStatus.SUPPORTED
        except Exception as exc:
            if (
                attempt + 1 < _TOOL_CALL_PROBE_ATTEMPTS
                and _is_retryable_probe_failure(exc)
            ):
                logger.warning(
                    "Tool-call probe for '%s' hit a retryable endpoint condition "
                    "(%s); retrying (attempt %d/%d)",
                    model,
                    exc,
                    attempt + 1,
                    _TOOL_CALL_PROBE_ATTEMPTS,
                )
                time.sleep(_TOOL_CALL_PROBE_RETRY_DELAY_SECONDS)
                continue
            logger.warning(
                "Tool-call probe unavailable for '%s': %s",
                model,
                exc,
            )
            return ToolCallProbeStatus.UNAVAILABLE
    return ToolCallProbeStatus.UNAVAILABLE


class LLMConfig(BaseModel):
    """Pydantic model for LLM configuration with validation."""

    model: str = Field(min_length=1)
    api_key: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, gt=0)
    truncated_response_retries: int = Field(default=2, ge=0, le=10)
    reasoning_effort: str | None = Field(default=None, min_length=1)
    structured_output_mode: StructuredOutputMode = StructuredOutputMode.AUTO
    api_flavor: Literal["auto", "anthropic", "openai"] = "auto"
    agent_models: dict[str, str] = Field(default_factory=dict)
    # Per-agent temperature overrides.
    agent_temperatures: dict[str, float] = Field(default_factory=dict)
    # Enable streaming responses from the LLM.
    stream: bool = False
    request_timeout_seconds: float = Field(default=300.0, ge=0.0)
    context_window_tokens: int = Field(default=0, ge=0)

    def resolve_model(self, agent_name: str | None = None) -> str:
        """Resolve the final model string for a given agent.

        Uses agent-specific override if configured, otherwise the global model.
        Bare model names use the OpenAI-compatible adapter.
        """
        if agent_name and agent_name in self.agent_models:
            model = self.agent_models[agent_name]
            logger.info("Using agent-specific model for %s: %s", agent_name, model)
        else:
            model = self.model

        return model

    def resolve_temperature(self, agent_name: str | None = None) -> float:
        """Resolve the effective temperature for a given agent."""
        if agent_name and agent_name in self.agent_temperatures:
            return self.agent_temperatures[agent_name]
        return self.temperature

    def resolve_timeout(self) -> float | None:
        """Return the per-request HTTP timeout, or ``None`` to wait indefinitely."""
        return self.request_timeout_seconds or None

    def build_llm(self, agent_name: str | None = None) -> "BaseLLM":
        """Build a CrewAI LLM instance for the specified agent.

        Claude identifiers use Anthropic's native Messages API. Other identifiers
        use the OpenAI-compatible chat-completions adapter.
        """
        model = self.resolve_model(agent_name)
        api_key = self.api_key
        temperature = self.resolve_temperature(agent_name)

        kwargs: dict[str, Any] = {
            "model": model,
            "temperature": temperature,
            "timeout": self.resolve_timeout(),
            "api_key": api_key,
            "base_url": self.base_url,
        }
        if self.max_tokens:
            kwargs["max_tokens"] = self.max_tokens
        if self.stream:
            kwargs["stream"] = True

        if _uses_anthropic_adapter(model, self.api_flavor):
            from crewai.llms.providers.anthropic.completion import AnthropicCompletion

            anthropic_llm = AnthropicCompletion(**kwargs)
            logger.info(
                "Building LLM: model=%s, adapter=%s, base_url=%s, credential=%s, "
                "temperature=%.2f%s",
                model,
                "anthropic-native",
                self.base_url,
                "configured",
                temperature,
                f" (agent={agent_name})" if agent_name else "",
            )
            return anthropic_llm

        if self.reasoning_effort:
            # CrewAI only forwards its reasoning_effort field for selected
            # OpenAI model names. additional_params preserves the compatible
            # API contract for other reasoning models such as DeepSeek.
            kwargs["additional_params"] = {
                "reasoning_effort": self.reasoning_effort,
            }
        from vdentify.config.compatible_llm import CompatibleCompletion

        kwargs["structured_output_mode"] = self.structured_output_mode
        kwargs["truncated_response_retries"] = self.truncated_response_retries
        kwargs["context_window_tokens"] = self.context_window_tokens
        compatible_llm = CompatibleCompletion(**kwargs)

        logger.info(
            "Building LLM: model=%s, adapter=%s, base_url=%s, credential=%s, "
            "temperature=%.2f, structured_output=%s%s",
            model,
            "openai-compatible",
            self.base_url,
            "configured",
            temperature,
            self.structured_output_mode.value,
            f" (agent={agent_name})" if agent_name else "",
        )
        return compatible_llm


_APP_FIELD_ALIASES = {
    "VDENTIFY_MAX_REFINEMENT_ITERATIONS": "max_evidence_rounds",
    "VDENTIFY_LOOP_ACCEPT_THRESHOLD": "report_quality_threshold",
}
"""Retired environment variable names, still honored so existing .env files work."""


class AppConfig(BaseModel):
    """Full application configuration."""

    llm: LLMConfig

    # MCP servers
    mcp_diff_server_url: str = "http://localhost:8891"
    mcp_binql_server_url: str = "http://localhost:8892"

    # Agent settings
    agent_max_iterations: int = Field(default=10, ge=0)
    agent_verbose: bool = True

    # Analysis
    candidate_function_count: int = Field(default=10, gt=0)
    candidate_concurrency: int = Field(default=1, gt=0)
    deterministic_seed_min_confidence: float = Field(default=0.2, ge=0.0, le=1.0)
    # Named for what they do. The former names described a report-refinement loop
    # that no longer exists: max_refinement_iterations bounds a candidate's
    # evidence rounds, and the threshold only labels the final report's quality
    # score — nothing re-runs when it is not met. The old environment variables
    # remain accepted (see _APP_FIELD_ALIASES).
    max_evidence_rounds: int = Field(default=2, ge=0)
    report_quality_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    expand_frontier_depth: int = Field(default=1, ge=0)
    expand_max_new_functions: int = Field(default=15, gt=0)

    # Benchmark
    benchmark_concurrency: int = Field(default=1, gt=0)
    benchmark_case_memory_mb: int = Field(default=0, ge=0)
    benchmark_mcp_base_port: int = Field(default=18891, ge=1024, le=65534)

    # Logging
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, raw: dict[str, str]) -> "AppConfig":
        """Build validated application configuration from parsed ``.env`` values."""
        llm_fields = {
            "model": raw["VDENTIFY_LLM_MODEL"],
            "api_key": raw["VDENTIFY_LLM_API_KEY"],
            "base_url": raw["VDENTIFY_LLM_BASE_URL"],
        }
        optional_llm_fields = {
            "VDENTIFY_LLM_TEMPERATURE": "temperature",
            "VDENTIFY_LLM_MAX_TOKENS": "max_tokens",
            "VDENTIFY_LLM_TRUNCATED_RESPONSE_RETRIES": "truncated_response_retries",
            "VDENTIFY_LLM_REASONING_EFFORT": "reasoning_effort",
            "VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE": "structured_output_mode",
            "VDENTIFY_LLM_STREAM": "stream",
            "VDENTIFY_LLM_REQUEST_TIMEOUT_SECONDS": "request_timeout_seconds",
            "VDENTIFY_LLM_CONTEXT_WINDOW_TOKENS": "context_window_tokens",
            "VDENTIFY_LLM_API_FLAVOR": "api_flavor",
        }
        for env_key, field_name in optional_llm_fields.items():
            if value := raw.get(env_key):
                llm_fields[field_name] = value
        for env_key, field_name in (
            ("VDENTIFY_LLM_AGENT_MODELS", "agent_models"),
            ("VDENTIFY_LLM_AGENT_TEMPERATURES", "agent_temperatures"),
        ):
            if value := raw.get(env_key):
                llm_fields[field_name] = json.loads(value)
        llm = LLMConfig.model_validate(llm_fields)

        app_fields: dict[str, Any] = {"llm": llm}
        optional_app_fields = {
            "VDENTIFY_MCP_DIFF_SERVER_URL": "mcp_diff_server_url",
            "VDENTIFY_MCP_BINQL_SERVER_URL": "mcp_binql_server_url",
            "VDENTIFY_AGENT_MAX_ITERATIONS": "agent_max_iterations",
            "VDENTIFY_AGENT_VERBOSE": "agent_verbose",
            "VDENTIFY_CANDIDATE_FUNCTION_COUNT": "candidate_function_count",
            "VDENTIFY_CANDIDATE_CONCURRENCY": "candidate_concurrency",
            "VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE": "deterministic_seed_min_confidence",
            "VDENTIFY_MAX_EVIDENCE_ROUNDS": "max_evidence_rounds",
            "VDENTIFY_REPORT_QUALITY_THRESHOLD": "report_quality_threshold",
            "VDENTIFY_EXPAND_FRONTIER_DEPTH": "expand_frontier_depth",
            "VDENTIFY_EXPAND_MAX_NEW_FUNCTIONS": "expand_max_new_functions",
            "VDENTIFY_BENCHMARK_CONCURRENCY": "benchmark_concurrency",
            "VDENTIFY_BENCHMARK_CASE_MEMORY_MB": "benchmark_case_memory_mb",
            "VDENTIFY_BENCHMARK_MCP_BASE_PORT": "benchmark_mcp_base_port",
            "VDENTIFY_LOG_LEVEL": "log_level",
        }
        for env_key, field_name in optional_app_fields.items():
            if value := raw.get(env_key):
                app_fields[field_name] = value
        # Deprecated names still work; the current name wins when both are set.
        for env_key, field_name in _APP_FIELD_ALIASES.items():
            if field_name not in app_fields and (value := raw.get(env_key)):
                app_fields[field_name] = value

        return cls.model_validate(app_fields)


# ── Module-level singleton ──────────────────────────────────────────────

_config: AppConfig | None = None


def override_model(model: str) -> AppConfig:
    """Force the model for this process, overriding the ``.env`` value.

    Per-agent overrides are cleared at the same time. A caller that names one
    model is asserting that the whole run used it, and leaving
    ``VDENTIFY_LLM_AGENT_MODELS`` in place would let part of the run go to a
    different model while still being reported under this name.

    Returns the updated configuration so the caller can record what it resolved.
    """
    global _config

    if not model.strip():
        msg = "Model override must be a non-empty identifier"
        raise ValueError(msg)
    if _config is None:
        msg = "Load the configuration before overriding the model"
        raise RuntimeError(msg)

    _config = _config.model_copy(
        update={
            "llm": _config.llm.model_copy(
                update={"model": model, "agent_models": {}},
            ),
        },
    )
    logger.info("Model overridden on the command line: %s", model)
    return _config


def load_llm_config(env_path: Path | None = None) -> AppConfig:
    """Load application configuration exclusively from a ``.env`` file."""
    global _config

    path = env_path or Path(".env")
    if not path.is_file():
        msg = f"Configuration file not found: {path}. Create it from .env.example."
        raise FileNotFoundError(
            msg,
        )

    parsed = dotenv_values(path)
    raw = {key: value for key, value in parsed.items() if value is not None}
    missing = [key for key in _REQUIRED_LLM_KEYS if not raw.get(key)]
    if missing:
        msg = f"Missing required .env settings: {', '.join(missing)}"
        raise ValueError(msg)

    _config = AppConfig.from_env(raw)
    logger.info("Loaded configuration from %s", path)
    logger.info(
        "Config loaded: model=%s, base_url=%s",
        _config.llm.model,
        _config.llm.base_url,
    )
    return _config


def get_config() -> AppConfig:
    """Get the loaded AppConfig singleton."""
    if _config is None:
        msg = "Configuration is not loaded. Call load_llm_config() first."
        raise RuntimeError(msg)
    return _config


def get_config_value(key: str, default: Any = None) -> Any:
    """Get a configuration value by key (backward-compatible helper).

    Checks AppConfig fields first, then falls back to LLM config fields.
    """
    cfg = get_config()
    if key in AppConfig.model_fields:
        return cfg.__dict__[key]
    if key in LLMConfig.model_fields:
        return cfg.llm.__dict__[key]
    return default


def get_llm(agent_name: str | None = None) -> "BaseLLM":
    """Get a CrewAI LLM instance for the specified agent.

    Args:
        agent_name: Optional agent name for per-agent model selection.

    Returns:
        Configured CrewAI LLM instance.

    """
    return get_config().llm.build_llm(agent_name)
