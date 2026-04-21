"""Tests for LLM configuration module."""

import os
from unittest.mock import patch

import pytest

from patchpoc.config.llm_config import (
    DEFAULT_MODELS,
    _resolve_api_key,
    load_llm_config,
)


class TestDefaultModels:
    def test_providers_defined(self):
        assert "openai" in DEFAULT_MODELS
        assert "google" in DEFAULT_MODELS
        assert "anthropic" in DEFAULT_MODELS
        assert "deepseek" in DEFAULT_MODELS


class TestResolveApiKey:
    @patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False)
    def test_openai_key(self):
        from patchpoc.config import llm_config
        llm_config._global_config = {}
        key = _resolve_api_key("gpt-4o")
        assert key == "sk-test"

    @patch.dict(os.environ, {"GOOGLE_API_KEY": "goog-test"}, clear=False)
    def test_google_key(self):
        from patchpoc.config import llm_config
        llm_config._global_config = {}
        key = _resolve_api_key("gemini/gemini-2.5-pro")
        assert key == "goog-test"

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "ant-test"}, clear=False)
    def test_anthropic_key(self):
        from patchpoc.config import llm_config
        llm_config._global_config = {}
        key = _resolve_api_key("anthropic/claude-sonnet-4")
        assert key == "ant-test"

    @patch.dict(os.environ, {"DEEPSEEK_API_KEY": "ds-test"}, clear=False)
    def test_deepseek_key(self):
        from patchpoc.config import llm_config
        llm_config._global_config = {}
        key = _resolve_api_key("deepseek/deepseek-chat")
        assert key == "ds-test"

    def test_explicit_config_key_takes_priority(self):
        from patchpoc.config import llm_config
        llm_config._global_config = {"llm_api_key": "explicit-key"}
        key = _resolve_api_key("gpt-4o")
        assert key == "explicit-key"
        llm_config._global_config = {}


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
