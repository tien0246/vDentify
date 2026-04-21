"""Tests for LLM configuration module."""

import os
from unittest.mock import patch

import pytest

from patchpoc.config.llm_config import (
    DEFAULT_MODELS,
    AppConfig,
    LLMConfig,
    LLMProvider,
    get_config_value,
    load_llm_config,
)


class TestLLMProvider:
    def test_values(self):
        assert LLMProvider.OPENAI == "openai"
        assert LLMProvider.GOOGLE == "google"
        assert LLMProvider.ANTHROPIC == "anthropic"
        assert LLMProvider.DEEPSEEK == "deepseek"


class TestDefaultModels:
    def test_providers_defined(self):
        assert "openai" in DEFAULT_MODELS
        assert "google" in DEFAULT_MODELS
        assert "anthropic" in DEFAULT_MODELS
        assert "deepseek" in DEFAULT_MODELS


class TestLLMConfig:
    def test_defaults(self):
        cfg = LLMConfig()
        assert cfg.provider == LLMProvider.OPENAI
        assert cfg.model == "gpt-4o"
        assert cfg.temperature == 0.1
        assert cfg.api_key is None
        assert cfg.base_url is None
        assert cfg.max_tokens is None
        assert cfg.agent_models == {}

    def test_custom_provider_default_model(self):
        cfg = LLMConfig(provider=LLMProvider.ANTHROPIC)
        assert cfg.model == DEFAULT_MODELS[LLMProvider.ANTHROPIC]

    def test_explicit_model(self):
        cfg = LLMConfig(provider=LLMProvider.OPENAI, model="gpt-5")
        assert cfg.model == "gpt-5"

    def test_temperature_validation(self):
        with pytest.raises(Exception):
            LLMConfig(temperature=3.0)
        with pytest.raises(Exception):
            LLMConfig(temperature=-0.1)

    def test_max_tokens_validation(self):
        with pytest.raises(Exception):
            LLMConfig(max_tokens=0)
        cfg = LLMConfig(max_tokens=1000)
        assert cfg.max_tokens == 1000


class TestResolveModel:
    def test_global_model(self):
        cfg = LLMConfig(model="gpt-4o")
        assert cfg.resolve_model() == "gpt-4o"

    def test_agent_override(self):
        cfg = LLMConfig(model="gpt-4o", agent_models={"code_analysis": "gpt-5"})
        assert cfg.resolve_model("code_analysis") == "gpt-5"
        assert cfg.resolve_model("vuln_analysis") == "gpt-4o"

    def test_bare_model_with_base_url_gets_prefix(self):
        cfg = LLMConfig(provider=LLMProvider.OPENAI, model="spex", base_url="https://custom/v1")
        assert cfg.resolve_model() == "openai/spex"

    def test_prefixed_model_unchanged_with_base_url(self):
        cfg = LLMConfig(model="anthropic/claude-sonnet-4", base_url="https://custom/v1")
        assert cfg.resolve_model() == "anthropic/claude-sonnet-4"

    def test_bare_model_no_prefix_without_base_url(self):
        cfg = LLMConfig(model="gpt-4o")
        assert cfg.resolve_model() == "gpt-4o"

    def test_agent_override_gets_prefix_with_base_url(self):
        cfg = LLMConfig(
            provider=LLMProvider.OPENAI,
            model="default",
            base_url="https://custom/v1",
            agent_models={"code_analysis": "special"},
        )
        assert cfg.resolve_model("code_analysis") == "openai/special"


class TestResolveApiKey:
    def test_explicit_key_takes_priority(self):
        cfg = LLMConfig(api_key="explicit-key")
        assert cfg.resolve_api_key("gpt-4o") == "explicit-key"

    @patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False)
    def test_openai_key_from_env(self):
        cfg = LLMConfig()
        assert cfg.resolve_api_key("gpt-4o") == "sk-test"

    @patch.dict(os.environ, {"GOOGLE_API_KEY": "goog-test"}, clear=False)
    def test_google_key_from_env(self):
        cfg = LLMConfig()
        assert cfg.resolve_api_key("gemini/gemini-2.5-pro") == "goog-test"

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "ant-test"}, clear=False)
    def test_anthropic_key_from_env(self):
        cfg = LLMConfig()
        assert cfg.resolve_api_key("anthropic/claude-sonnet-4") == "ant-test"

    @patch.dict(os.environ, {"DEEPSEEK_API_KEY": "ds-test"}, clear=False)
    def test_deepseek_key_from_env(self):
        cfg = LLMConfig()
        assert cfg.resolve_api_key("deepseek/deepseek-chat") == "ds-test"


class TestAppConfig:
    def test_defaults(self):
        cfg = AppConfig()
        assert cfg.llm.provider == LLMProvider.OPENAI
        assert cfg.agent_max_iterations == 15
        assert cfg.agent_verbose is True
        assert cfg.candidate_function_count == 10

    def test_from_yaml(self):
        raw = {
            "llm_provider": "anthropic",
            "llm_model": "anthropic/claude-sonnet-4",
            "llm_api_key": "sk-test",
            "temperature": 0.5,
            "agent_max_iterations": 20,
            "candidate_function_count": 5,
        }
        cfg = AppConfig.from_yaml(raw)
        assert cfg.llm.provider == LLMProvider.ANTHROPIC
        assert cfg.llm.model == "anthropic/claude-sonnet-4"
        assert cfg.llm.api_key == "sk-test"
        assert cfg.llm.temperature == 0.5
        assert cfg.agent_max_iterations == 20
        assert cfg.candidate_function_count == 5

    def test_from_yaml_empty(self):
        cfg = AppConfig.from_yaml({})
        assert cfg.llm.provider == LLMProvider.OPENAI
        assert cfg.llm.model == "gpt-4o"


class TestBuildLlm:
    def test_builds_with_custom_base_url(self):
        cfg = LLMConfig(
            provider=LLMProvider.OPENAI,
            model="spex",
            base_url="https://custom.api/v1",
            api_key="sk-test",
        )
        with patch("crewai.LLM") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args[1]
            # resolve_model adds "openai/" prefix, build_llm strips it
            # and passes provider="openai" for native SDK routing
            assert kwargs["model"] == "spex"
            assert kwargs["base_url"] == "https://custom.api/v1"
            assert kwargs["api_key"] == "sk-test"
            assert kwargs["provider"] == "openai"

    def test_builds_with_explicit_crewai_provider(self):
        cfg = LLMConfig(
            provider=LLMProvider.OPENAI,
            model="my-model",
            base_url="https://custom.api/v1",
            api_key="sk-test",
            crewai_provider="anthropic",
        )
        with patch("crewai.LLM") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args[1]
            assert kwargs["provider"] == "anthropic"

    def test_no_provider_without_base_url(self):
        cfg = LLMConfig(model="gpt-4o", api_key="sk-test")
        with patch("crewai.LLM") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args[1]
            assert "provider" not in kwargs

    def test_builds_standard_provider(self):
        cfg = LLMConfig(model="gpt-4o", api_key="sk-test")
        with patch("crewai.LLM") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args[1]
            assert kwargs["model"] == "gpt-4o"
            assert "base_url" not in kwargs

    def test_sets_env_vars_for_litellm(self):
        cfg = LLMConfig(
            provider=LLMProvider.OPENAI,
            model="spex",
            base_url="https://custom.api/v1",
            api_key="sk-env-test",
        )
        with patch("crewai.LLM"):
            cfg.build_llm()
            assert os.environ.get("OPENAI_API_KEY") == "sk-env-test"
            assert os.environ.get("OPENAI_API_BASE") == "https://custom.api/v1"


class TestLoadLlmConfig:
    @patch.dict(os.environ, {"PATCHPOC_LLM_PROVIDER": "anthropic"}, clear=False)
    def test_env_override_provider(self):
        config = load_llm_config()
        assert config["llm_provider"] == "anthropic"

    @patch.dict(os.environ, {"PATCHPOC_LLM_MODEL": "gpt-5"}, clear=False)
    def test_env_override_model(self):
        config = load_llm_config()
        assert config["llm_model"] == "gpt-5"

    def test_default_config(self):
        config = load_llm_config()
        assert isinstance(config, dict)


class TestGetConfigValue:
    def test_top_level_key(self):
        from patchpoc.config import llm_config
        llm_config._config = AppConfig(agent_max_iterations=25)
        assert get_config_value("agent_max_iterations") == 25
        llm_config._config = AppConfig()

    def test_llm_key(self):
        from patchpoc.config import llm_config
        llm_config._config = AppConfig(llm=LLMConfig(temperature=0.7))
        assert get_config_value("temperature") == 0.7
        llm_config._config = AppConfig()

    def test_missing_key_returns_default(self):
        assert get_config_value("nonexistent_key", 42) == 42
