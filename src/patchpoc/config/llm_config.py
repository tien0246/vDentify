"""Multi-backend LLM configuration for CrewAI agents.

Supports switching LLM backend via environment variables or config file.
Supported backends:
- OpenAI: gpt-4o, o1-preview
- Google Gemini: gemini-2.5-pro
- Anthropic: claude-sonnet-4
- DeepSeek: deepseek-v3

Different agents CAN use different models if configured per-agent.
"""

import logging
import os
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import yaml
from pydantic import BaseModel, Field, model_validator

if TYPE_CHECKING:
    from crewai import LLM

logger = logging.getLogger(__name__)


class LLMProvider(str, Enum):
    OPENAI = "openai"
    GOOGLE = "google"
    ANTHROPIC = "anthropic"
    DEEPSEEK = "deepseek"


# Default model per provider
DEFAULT_MODELS: dict[str, str] = {
    LLMProvider.OPENAI: "gpt-4o",
    LLMProvider.GOOGLE: "gemini/gemini-2.5-pro-preview-03-25",
    LLMProvider.ANTHROPIC: "anthropic/claude-sonnet-4-20250514",
    LLMProvider.DEEPSEEK: "deepseek/deepseek-chat",
}

# Provider prefix → environment variable name
_PROVIDER_ENV_KEYS: dict[str, list[str]] = {
    "openai": ["OPENAI_API_KEY"],
    "gemini": ["GOOGLE_API_KEY", "GEMINI_API_KEY"],
    "anthropic": ["ANTHROPIC_API_KEY"],
    "deepseek": ["DEEPSEEK_API_KEY"],
}


def model_supports_tool_calling(model_name: str | None = None) -> bool:
    """Probe the configured LLM to check if it supports structured tool calling.

    Sends a trivial chat completion with a dummy tool via the OpenAI client.
    If the model responds with a tool_call, it supports function calling.
    Uses the OpenAI client directly — works with any OpenAI-compatible endpoint
    without litellm's model name resolution interfering.
    """
    from openai import OpenAI

    cfg = _config.llm
    model = model_name or cfg.resolve_model()
    api_key = cfg.resolve_api_key(model) or "dummy"

    # Strip provider prefix (e.g. "openai/cx/gpt-5.3-codex" → "cx/gpt-5.3-codex")
    bare_model = model
    if bare_model.startswith("openai/"):
        bare_model = bare_model[len("openai/"):]

    client = OpenAI(
        api_key=api_key,
        base_url=cfg.base_url or None,
        timeout=15,
    )

    dummy_tool = {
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
            messages=[{"role": "user", "content": "Call the ping tool."}],
            tools=[dummy_tool],
            tool_choice={"type": "function", "function": {"name": "ping"}},
            max_tokens=32,
        )
        choice = resp.choices[0] if resp.choices else None
        if choice and getattr(choice.message, "tool_calls", None):
            logger.info("Tool-call probe: model '%s' supports tool calling ✓", model)
            return True
        logger.info("Tool-call probe: model '%s' did NOT return tool_calls ✗", model)
        return False
    except Exception as exc:
        logger.warning("Tool-call probe failed for '%s': %s — assuming no tool support", model, exc)
        return False


class LLMConfig(BaseModel):
    """Pydantic model for LLM configuration with validation."""

    provider: LLMProvider = LLMProvider.OPENAI
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, gt=0)
    timeout: int = Field(default=300, gt=0)
    agent_models: dict[str, str] = Field(default_factory=dict)
    # Per-agent temperature overrides.
    agent_temperatures: dict[str, float] = Field(
        default_factory=dict
    )
    # CrewAI native provider to use (e.g. "openai", "anthropic", "gemini").
    # When set, CrewAI uses the native SDK instead of LiteLLM.
    # Auto-detected from base_url when not explicitly configured.
    crewai_provider: Optional[str] = None
    # Enable streaming responses from the LLM.
    stream: bool = False

    @model_validator(mode="after")
    def _set_default_model(self) -> "LLMConfig":
        if self.model is None:
            self.model = DEFAULT_MODELS.get(self.provider, "gpt-4o")
        return self

    def resolve_model(self, agent_name: Optional[str] = None) -> str:
        """Resolve the final model string for a given agent.

        Uses agent-specific override if configured, otherwise the global model.
        Prepends provider prefix for LiteLLM when base_url is set.
        """
        if agent_name and agent_name in self.agent_models:
            model = self.agent_models[agent_name]
            logger.info("Using agent-specific model for %s: %s", agent_name, model)
        else:
            model = self.model or DEFAULT_MODELS.get(self.provider, "gpt-4o")

        # LiteLLM needs "provider/model" to route correctly with custom base_url
        if "/" not in model and self.base_url:
            model = f"{self.provider.value}/{model}"
            logger.info("Custom base_url set; using LiteLLM model string: %s", model)

        return model

    def resolve_api_key(self, model: str) -> Optional[str]:
        """Resolve the API key for a given model string.

        Priority: explicit config key → environment variable by provider prefix.
        """
        if self.api_key:
            return self.api_key

        # Auto-detect from environment based on model prefix
        for prefix, env_vars in _PROVIDER_ENV_KEYS.items():
            if model.startswith(f"{prefix}/"):
                for var in env_vars:
                    val = os.getenv(var)
                    if val:
                        return val
                return None

        # Default to OpenAI
        return os.getenv("OPENAI_API_KEY")

    def _set_env_vars(self, model: str, api_key: Optional[str]) -> None:
        """Set environment variables that LiteLLM reads directly."""
        is_openai = model.startswith("openai/") or not any(
            model.startswith(f"{p}/") for p in ("gemini", "anthropic", "deepseek")
        )

        if api_key:
            if is_openai:
                os.environ["OPENAI_API_KEY"] = api_key
            elif model.startswith("anthropic/"):
                os.environ["ANTHROPIC_API_KEY"] = api_key
            elif model.startswith("gemini/"):
                os.environ.setdefault("GEMINI_API_KEY", api_key)
            elif model.startswith("deepseek/"):
                os.environ["DEEPSEEK_API_KEY"] = api_key

        if self.base_url and is_openai:
            os.environ["OPENAI_API_BASE"] = self.base_url

    def resolve_temperature(self, agent_name: Optional[str] = None) -> float:
        """Resolve the effective temperature for a given agent."""
        if agent_name and agent_name in self.agent_temperatures:
            return self.agent_temperatures[agent_name]
        return self.temperature

    def build_llm(self, agent_name: Optional[str] = None) -> "LLM":
        """Build a CrewAI LLM instance for the specified agent.

        When crewai_provider is set (or auto-detected from base_url),
        forces CrewAI's native SDK provider instead of LiteLLM fallback.
        """
        from crewai import LLM

        model = self.resolve_model(agent_name)
        api_key = self.resolve_api_key(model)
        self._set_env_vars(model, api_key)
        temperature = self.resolve_temperature(agent_name)

        # Strip "openai/" prefix added by resolve_model — native provider
        # receives the bare model name and routes via provider kwarg.
        bare_model = model
        if bare_model.startswith("openai/"):
            bare_model = bare_model[len("openai/"):]

        kwargs: dict[str, Any] = {
            "model": bare_model,
            "temperature": temperature,
            "timeout": self.timeout,
        }
        if api_key:
            kwargs["api_key"] = api_key
        if self.max_tokens:
            kwargs["max_tokens"] = self.max_tokens
        if self.base_url:
            kwargs["base_url"] = self.base_url

        # Determine CrewAI native provider:
        # 1. Explicit crewai_provider from config
        # 2. Auto-detect "openai" when base_url is set (OpenAI-compatible API)
        native_provider = self.crewai_provider
        if native_provider is None and self.base_url:
            native_provider = "openai"
        if native_provider:
            kwargs["provider"] = native_provider
        if self.stream:
            kwargs["stream"] = True

        key_display = f"{api_key[:8]}...{api_key[-4:]}" if api_key and len(api_key) > 16 else "***"
        logger.info("Building LLM: model=%s, provider=%s, base_url=%s, api_key=%s, temperature=%.2f%s",
                     bare_model, native_provider or "(auto)", self.base_url or "(default)",
                     key_display, temperature,
                     f" (agent={agent_name})" if agent_name else "")

        return LLM(**kwargs)


class AppConfig(BaseModel):
    """Full application configuration."""

    llm: LLMConfig = Field(default_factory=LLMConfig)

    # MCP servers
    mcp_diff_server_url: str = "http://localhost:8891"
    mcp_binql_server_url: str = "http://localhost:8892"
    mcp_cve_server_url: str = "http://localhost:8893"

    # Docker
    docker_image: str = "patchpoc-preprocessor"

    # Agent settings
    agent_max_iterations: int = Field(default=15, gt=0)
    agent_verbose: bool = True

    # Analysis
    candidate_function_count: int = Field(default=10, gt=0)
    deterministic_seed_min_confidence: float = Field(default=0.2, ge=0.0, le=1.0)
    max_refinement_iterations: int = Field(default=2, ge=0)

    # Logging
    log_level: str = "INFO"

    @classmethod
    def from_yaml(cls, raw: dict) -> "AppConfig":
        """Build AppConfig from a flat YAML dict (legacy config format)."""
        llm_fields = {
            "provider": raw.get("llm_provider"),
            "model": raw.get("llm_model"),
            "api_key": raw.get("llm_api_key"),
            "base_url": raw.get("llm_base_url"),
            "temperature": raw.get("temperature"),
            "max_tokens": raw.get("max_tokens"),
            "timeout": raw.get("llm_timeout"),
            "agent_models": raw.get("agent_models"),
            "agent_temperatures": raw.get("agent_temperatures"),
            "crewai_provider": raw.get("crewai_provider"),
            "stream": raw.get("stream"),
        }
        # Remove None values so Pydantic uses defaults
        llm_fields = {k: v for k, v in llm_fields.items() if v is not None}
        llm = LLMConfig(**llm_fields)

        app_fields: dict[str, Any] = {"llm": llm}
        for key in (
            "mcp_diff_server_url", "mcp_binql_server_url", "mcp_cve_server_url",
            "docker_image", "agent_max_iterations", "agent_verbose",
            "candidate_function_count", "deterministic_seed_min_confidence",
            "max_refinement_iterations", "log_level",
            "agent_temperatures",
        ):
            if key in raw:
                app_fields[key] = raw[key]

        return cls(**app_fields)


# ── Module-level singleton ──────────────────────────────────────────────

_config: AppConfig = AppConfig()


def load_llm_config(config_path: Optional[Path] = None) -> dict:
    """Load LLM configuration from YAML file or environment.

    Configuration priority:
    1. Environment variables (PATCHPOC_LLM_PROVIDER, PATCHPOC_LLM_MODEL)
    2. Config file (config.yml)
    3. Defaults (OpenAI gpt-4o)

    Returns:
        Raw config dict (for backward compatibility).
    """
    global _config

    raw: dict = {}

    # Find config file
    if config_path is None:
        for p in (
            Path.home() / ".patchpoc" / "config.yml",
            Path("config.yml"),
            Path("config.yaml"),
        ):
            if p.exists():
                config_path = p
                break

    if config_path and config_path.exists():
        try:
            with open(config_path, "r") as f:
                raw = yaml.safe_load(f) or {}
            logger.info("Loaded config from %s", config_path)
        except (OSError, IOError) as e:
            logger.warning("Failed to read config %s: %s — using defaults", config_path, e)
        except yaml.YAMLError as e:
            logger.warning("Invalid YAML in %s: %s — using defaults", config_path, e)
    else:
        logger.info("No config file found, using defaults")

    # Environment variable overrides
    env_map = {
        "PATCHPOC_LLM_PROVIDER": "llm_provider",
        "PATCHPOC_LLM_MODEL": "llm_model",
        "PATCHPOC_LLM_API_KEY": "llm_api_key",
        "PATCHPOC_LLM_BASE_URL": "llm_base_url",
    }
    for env_var, config_key in env_map.items():
        val = os.getenv(env_var)
        if val:
            raw[config_key] = val

    _config = AppConfig.from_yaml(raw)
    logger.info("Config loaded: provider=%s, model=%s, base_url=%s",
                _config.llm.provider.value, _config.llm.model,
                _config.llm.base_url or "(default)")

    # Return raw dict for backward compatibility
    return raw


def get_config() -> AppConfig:
    """Get the loaded AppConfig singleton."""
    return _config


def get_config_value(key: str, default: Any = None) -> Any:
    """Get a configuration value by key (backward-compatible helper).

    Checks AppConfig fields first, then falls back to LLM config fields.
    """
    cfg = _config
    # Check top-level AppConfig fields
    if hasattr(cfg, key):
        return getattr(cfg, key)
    # Check LLM sub-config fields
    if hasattr(cfg.llm, key):
        return getattr(cfg.llm, key)
    return default


def get_llm(agent_name: Optional[str] = None) -> "LLM":
    """Get a CrewAI LLM instance for the specified agent.

    Args:
        agent_name: Optional agent name for per-agent model selection.

    Returns:
        Configured CrewAI LLM instance.
    """
    return _config.llm.build_llm(agent_name)
