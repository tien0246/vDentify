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
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import yaml

if TYPE_CHECKING:
    from crewai import LLM

logger = logging.getLogger(__name__)

# Default model per provider
DEFAULT_MODELS = {
    "openai": "gpt-4o",
    "google": "gemini/gemini-2.5-pro-preview-03-25",
    "anthropic": "anthropic/claude-sonnet-4-20250514",
    "deepseek": "deepseek/deepseek-chat",
}

# Agent-specific model overrides (loaded from config)
_agent_model_overrides: dict[str, str] = {}
_global_config: dict = {}


def load_llm_config(config_path: Optional[Path] = None) -> dict:
    """Load LLM configuration from YAML file or environment.

    Configuration priority:
    1. Environment variables (PATCHPOC_LLM_PROVIDER, PATCHPOC_LLM_MODEL)
    2. Config file (config.yml)
    3. Defaults (OpenAI gpt-4o)
    """
    global _agent_model_overrides, _global_config

    config = {}

    # Try loading from config file
    if config_path is None:
        search_paths = [
            Path.home() / ".patchpoc" / "config.yml",
            Path("config.yml"),
            Path("config.yaml"),
        ]
        for p in search_paths:
            if p.exists():
                config_path = p
                break

    if config_path and config_path.exists():
        with open(config_path, "r") as f:
            config = yaml.safe_load(f) or {}

    # Environment variable overrides
    env_provider = os.getenv("PATCHPOC_LLM_PROVIDER")
    env_model = os.getenv("PATCHPOC_LLM_MODEL")
    env_api_key = os.getenv("PATCHPOC_LLM_API_KEY")

    if env_provider:
        config["llm_provider"] = env_provider
    if env_model:
        config["llm_model"] = env_model
    if env_api_key:
        config["llm_api_key"] = env_api_key

    # Load agent-specific overrides
    agent_models = config.get("agent_models", {})
    if isinstance(agent_models, dict):
        _agent_model_overrides = agent_models

    _global_config = config
    return config


def get_config_value(key: str, default: Any = None) -> Any:
    """Get a configuration value from the loaded config."""
    if not _global_config:
        load_llm_config()
    return _global_config.get(key, default)


def get_llm(agent_name: Optional[str] = None) -> "LLM":
    """Get a CrewAI LLM instance for the specified agent.

    Args:
        agent_name: Optional agent name for per-agent model selection.
            If the agent has a specific model override in config, that is used.
            Otherwise, the global model is used.

    Returns:
        Configured CrewAI LLM instance.
    """
    from crewai import LLM

    if not _global_config:
        load_llm_config()

    # Check for agent-specific model override
    if agent_name and agent_name in _agent_model_overrides:
        model = _agent_model_overrides[agent_name]
        logger.info(f"Using agent-specific model for {agent_name}: {model}")
    else:
        provider = _global_config.get("llm_provider", "openai")
        model = _global_config.get("llm_model", DEFAULT_MODELS.get(provider, "gpt-4o"))

    temperature = _global_config.get("temperature", 0.1)

    # Build the LLM with appropriate API key
    llm_kwargs: dict[str, Any] = {
        "model": model,
        "temperature": temperature,
    }

    # Set API key based on provider prefix
    api_key = _resolve_api_key(model)
    if api_key:
        llm_kwargs["api_key"] = api_key

    max_tokens = _global_config.get("max_tokens")
    if max_tokens:
        llm_kwargs["max_tokens"] = max_tokens

    base_url = _global_config.get("llm_base_url")
    if base_url:
        llm_kwargs["base_url"] = base_url

    return LLM(**llm_kwargs)


def _resolve_api_key(model: str) -> Optional[str]:
    """Resolve the API key for a given model string.

    CrewAI LLM model strings use provider prefixes:
    - 'gpt-*' or 'o1-*' → OpenAI
    - 'gemini/*' → Google
    - 'anthropic/*' → Anthropic
    - 'deepseek/*' → DeepSeek
    """
    # Check explicit config key first
    explicit_key = _global_config.get("llm_api_key")
    if explicit_key:
        return explicit_key

    # Auto-detect from environment based on model prefix
    if model.startswith("gemini/"):
        return os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY")
    elif model.startswith("anthropic/"):
        return os.getenv("ANTHROPIC_API_KEY")
    elif model.startswith("deepseek/"):
        return os.getenv("DEEPSEEK_API_KEY")
    else:
        # Default to OpenAI
        return os.getenv("OPENAI_API_KEY")
