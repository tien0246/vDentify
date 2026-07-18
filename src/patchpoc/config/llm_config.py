"""Multi-backend LLM configuration for CrewAI agents.

All user configuration is loaded from a project-local ``.env`` file.
Supported backends:
- OpenAI: gpt-4o, o1-preview
- Google Gemini: gemini-2.5-pro
- Anthropic: claude-sonnet-4
- DeepSeek: deepseek-v3

Different agents CAN use different models if configured per-agent.
"""

import json
import logging
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from dotenv import dotenv_values
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from crewai.llms.base_llm import BaseLLM

logger = logging.getLogger(__name__)


class LLMProvider(str, Enum):
    OPENAI = "openai"
    OPENCODE = "opencode"
    GOOGLE = "google"
    ANTHROPIC = "anthropic"
    DEEPSEEK = "deepseek"


_REQUIRED_LLM_KEYS = (
    "PATCHPOC_LLM_PROVIDER",
    "PATCHPOC_LLM_MODEL",
    "PATCHPOC_LLM_BASE_URL",
    "PATCHPOC_LLM_API_KEY",
)


def model_supports_tool_calling(model_name: str | None = None) -> bool:
    """Probe the configured LLM to check if it supports structured tool calling.

    Sends a trivial chat completion with a dummy tool via the OpenAI client.
    A successful response proves that the endpoint accepts tool definitions.
    The model may choose not to call a tool for an individual probe, so tool
    selection itself is not used as the capability signal.
    Uses the OpenAI client directly — works with any OpenAI-compatible endpoint
    without litellm's model name resolution interfering.
    """
    from openai import OpenAI
    from openai.types.chat import ChatCompletionMessageParam, ChatCompletionToolParam

    cfg = get_config().llm
    model = model_name or cfg.resolve_model()
    api_key = cfg.api_key

    # OpenCode config uses provider/model while its Go API receives model only.
    bare_model = model
    for prefix in ("openai/", "opencode/"):
        if bare_model.startswith(prefix):
            bare_model = bare_model[len(prefix) :]
            break

    client = OpenAI(
        api_key=api_key,
        base_url=cfg.base_url,
        timeout=None,
    )

    messages: list[ChatCompletionMessageParam] = [
        {"role": "user", "content": "Call the ping tool."}
    ]
    dummy_tool: ChatCompletionToolParam = {
        "type": "function",
        "function": {
            "name": "ping",
            "description": "Return pong",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    }
    try:
        resp = client.chat.completions.create(
            model=bare_model,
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
        return True
    except Exception as exc:
        logger.warning("Tool-call probe failed for '%s': %s — assuming no tool support", model, exc)
        return False


class LLMConfig(BaseModel):
    """Pydantic model for LLM configuration with validation."""

    provider: LLMProvider
    model: str = Field(min_length=1)
    api_key: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, gt=0)
    agent_models: dict[str, str] = Field(default_factory=dict)
    # Per-agent temperature overrides.
    agent_temperatures: dict[str, float] = Field(default_factory=dict)
    # CrewAI native provider to use (e.g. "openai", "anthropic", "gemini").
    # When set, CrewAI uses the native SDK instead of LiteLLM.
    # Auto-detected from base_url when not explicitly configured.
    crewai_provider: Optional[str] = None
    # Enable streaming responses from the LLM.
    stream: bool = False

    def resolve_model(self, agent_name: Optional[str] = None) -> str:
        """Resolve the final model string for a given agent.

        Uses agent-specific override if configured, otherwise the global model.
        Prepends provider prefix for LiteLLM when base_url is set.
        """
        if agent_name and agent_name in self.agent_models:
            model = self.agent_models[agent_name]
            logger.info("Using agent-specific model for %s: %s", agent_name, model)
        else:
            model = self.model

        # LiteLLM needs "provider/model" to route correctly with custom base_url
        if "/" not in model:
            model = f"{self.provider.value}/{model}"
            logger.info("Custom base_url set; using LiteLLM model string: %s", model)

        return model

    def resolve_temperature(self, agent_name: Optional[str] = None) -> float:
        """Resolve the effective temperature for a given agent."""
        if agent_name and agent_name in self.agent_temperatures:
            return self.agent_temperatures[agent_name]
        return self.temperature

    def build_llm(self, agent_name: Optional[str] = None) -> "BaseLLM":
        """Build a CrewAI LLM instance for the specified agent.

        When crewai_provider is set (or auto-detected from base_url),
        forces CrewAI's native SDK provider instead of LiteLLM fallback.
        """
        from crewai import LLM

        model = self.resolve_model(agent_name)
        api_key = self.api_key
        temperature = self.resolve_temperature(agent_name)

        # OpenAI-compatible transports receive the API model without the
        # configuration-level provider prefix.
        bare_model = model
        for prefix in ("openai/", "opencode/"):
            if bare_model.startswith(prefix):
                bare_model = bare_model[len(prefix) :]
                break

        kwargs: dict[str, Any] = {
            "model": bare_model,
            "temperature": temperature,
            "timeout": None,
        }
        kwargs["api_key"] = api_key
        if self.max_tokens:
            kwargs["max_tokens"] = self.max_tokens
        kwargs["base_url"] = self.base_url

        # Determine CrewAI native provider:
        # 1. Explicit crewai_provider from config
        # 2. Auto-detect "openai" when base_url is set (OpenAI-compatible API)
        native_provider = self.crewai_provider
        if native_provider is None:
            native_provider = "openai"
        if native_provider:
            kwargs["provider"] = native_provider
        if self.stream:
            kwargs["stream"] = True

        logger.info(
            "Building LLM: model=%s, provider=%s, base_url=%s, credential=%s, temperature=%.2f%s",
            bare_model,
            native_provider or "(auto)",
            self.base_url,
            "configured",
            temperature,
            f" (agent={agent_name})" if agent_name else "",
        )

        if self.provider == LLMProvider.OPENCODE:
            from patchpoc.config.opencode_llm import OpenCodeCompletion

            kwargs.pop("provider", None)
            return OpenCodeCompletion(**kwargs)

        return LLM(**kwargs)


class AppConfig(BaseModel):
    """Full application configuration."""

    llm: LLMConfig

    # MCP servers
    mcp_diff_server_url: str = "http://localhost:8891"
    mcp_binql_server_url: str = "http://localhost:8892"
    github_token: str | None = None

    # Agent settings
    agent_max_iterations: int = Field(default=0, ge=0)
    agent_verbose: bool = True

    # Analysis
    candidate_function_count: int = Field(default=10, gt=0)
    candidate_concurrency: int = Field(default=1, gt=0)
    deterministic_seed_min_confidence: float = Field(default=0.2, ge=0.0, le=1.0)
    max_refinement_iterations: int = Field(default=2, ge=0)
    max_loop_iterations: int = Field(default=3, gt=0)
    loop_accept_threshold: float = Field(default=0.7, ge=0.0, le=1.0)

    # Logging
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, raw: dict[str, str]) -> "AppConfig":
        """Build validated application configuration from parsed ``.env`` values."""
        llm_fields = {
            "provider": raw["PATCHPOC_LLM_PROVIDER"],
            "model": raw["PATCHPOC_LLM_MODEL"],
            "api_key": raw["PATCHPOC_LLM_API_KEY"],
            "base_url": raw["PATCHPOC_LLM_BASE_URL"],
        }
        optional_llm_fields = {
            "PATCHPOC_LLM_TEMPERATURE": "temperature",
            "PATCHPOC_LLM_MAX_TOKENS": "max_tokens",
            "PATCHPOC_LLM_CREWAI_PROVIDER": "crewai_provider",
            "PATCHPOC_LLM_STREAM": "stream",
        }
        for env_key, field_name in optional_llm_fields.items():
            if value := raw.get(env_key):
                llm_fields[field_name] = value
        for env_key, field_name in (
            ("PATCHPOC_LLM_AGENT_MODELS", "agent_models"),
            ("PATCHPOC_LLM_AGENT_TEMPERATURES", "agent_temperatures"),
        ):
            if value := raw.get(env_key):
                llm_fields[field_name] = json.loads(value)
        llm = LLMConfig.model_validate(llm_fields)

        app_fields: dict[str, Any] = {"llm": llm}
        optional_app_fields = {
            "PATCHPOC_MCP_DIFF_SERVER_URL": "mcp_diff_server_url",
            "PATCHPOC_MCP_BINQL_SERVER_URL": "mcp_binql_server_url",
            "PATCHPOC_GITHUB_TOKEN": "github_token",
            "PATCHPOC_AGENT_MAX_ITERATIONS": "agent_max_iterations",
            "PATCHPOC_AGENT_VERBOSE": "agent_verbose",
            "PATCHPOC_CANDIDATE_FUNCTION_COUNT": "candidate_function_count",
            "PATCHPOC_CANDIDATE_CONCURRENCY": "candidate_concurrency",
            "PATCHPOC_DETERMINISTIC_SEED_MIN_CONFIDENCE": "deterministic_seed_min_confidence",
            "PATCHPOC_MAX_REFINEMENT_ITERATIONS": "max_refinement_iterations",
            "PATCHPOC_MAX_LOOP_ITERATIONS": "max_loop_iterations",
            "PATCHPOC_LOOP_ACCEPT_THRESHOLD": "loop_accept_threshold",
            "PATCHPOC_LOG_LEVEL": "log_level",
        }
        for env_key, field_name in optional_app_fields.items():
            if value := raw.get(env_key):
                app_fields[field_name] = value

        return cls.model_validate(app_fields)


# ── Module-level singleton ──────────────────────────────────────────────

_config: AppConfig | None = None


def load_llm_config(env_path: Path | None = None) -> AppConfig:
    """Load application configuration exclusively from a ``.env`` file."""
    global _config

    path = env_path or Path(".env")
    if not path.is_file():
        raise FileNotFoundError(
            f"Configuration file not found: {path}. Create it from .env.example."
        )

    parsed = dotenv_values(path)
    raw = {key: value for key, value in parsed.items() if value is not None}
    missing = [key for key in _REQUIRED_LLM_KEYS if not raw.get(key)]
    if missing:
        raise ValueError(f"Missing required .env settings: {', '.join(missing)}")

    _config = AppConfig.from_env(raw)
    logger.info("Loaded configuration from %s", path)
    logger.info(
        "Config loaded: provider=%s, model=%s, base_url=%s",
        _config.llm.provider.value,
        _config.llm.model,
        _config.llm.base_url,
    )
    return _config


def get_config() -> AppConfig:
    """Get the loaded AppConfig singleton."""
    if _config is None:
        raise RuntimeError("Configuration is not loaded. Call load_llm_config() first.")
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


def get_llm(agent_name: Optional[str] = None) -> "BaseLLM":
    """Get a CrewAI LLM instance for the specified agent.

    Args:
        agent_name: Optional agent name for per-agent model selection.

    Returns:
        Configured CrewAI LLM instance.
    """
    return get_config().llm.build_llm(agent_name)
