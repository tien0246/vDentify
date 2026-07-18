"""Tests for LLM configuration module."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import BaseModel

from patchpoc.config.llm_config import (
    AppConfig,
    LLMConfig,
    LLMProvider,
    get_config_value,
    load_llm_config,
    model_supports_tool_calling,
)


def make_llm_config(**overrides):
    values = {
        "provider": LLMProvider.OPENCODE,
        "model": "opencode/deepseek-v4-pro",
        "base_url": "https://opencode.ai/zen/go/v1",
        "api_key": "test-key",
    }
    values.update(overrides)
    return LLMConfig(**values)


def make_app_config(**overrides):
    values = {"llm": make_llm_config()}
    values.update(overrides)
    return AppConfig(**values)


def write_env(path, **overrides):
    values = {
        "PATCHPOC_LLM_PROVIDER": "opencode",
        "PATCHPOC_LLM_MODEL": "opencode/deepseek-v4-pro",
        "PATCHPOC_LLM_BASE_URL": "https://opencode.ai/zen/go/v1",
        "PATCHPOC_LLM_API_KEY": "file-key",
    }
    values.update(overrides)
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()),
        encoding="utf-8",
    )
    return path


@pytest.fixture(autouse=True)
def configured_singleton():
    from patchpoc.config import llm_config

    previous = llm_config._config
    llm_config._config = make_app_config()
    yield
    llm_config._config = previous


class TestToolCallingProbe:
    @patch("openai.OpenAI")
    def test_forces_ping_tool(self, mock_openai):
        tool_call = MagicMock()
        response = MagicMock()
        response.choices = [MagicMock()]
        response.choices[0].message.tool_calls = [tool_call]
        mock_openai.return_value.chat.completions.create.return_value = response

        assert model_supports_tool_calling("opencode/deepseek-v4-pro") is True

        kwargs = mock_openai.return_value.chat.completions.create.call_args.kwargs
        assert kwargs["model"] == "deepseek-v4-pro"
        assert kwargs["tool_choice"] == "auto"

    @patch("openai.OpenAI")
    def test_successful_request_is_capability_signal(self, mock_openai):
        response = MagicMock()
        response.choices = [MagicMock()]
        response.choices[0].message.tool_calls = None
        mock_openai.return_value.chat.completions.create.return_value = response

        assert model_supports_tool_calling("opencode/deepseek-v4-pro") is True


class TestLLMProvider:
    def test_values(self):
        assert LLMProvider.OPENAI == "openai"
        assert LLMProvider.OPENCODE == "opencode"
        assert LLMProvider.GOOGLE == "google"
        assert LLMProvider.ANTHROPIC == "anthropic"
        assert LLMProvider.DEEPSEEK == "deepseek"


class TestLLMConfig:
    def test_non_model_defaults(self):
        cfg = make_llm_config()
        assert cfg.temperature == 0.1
        assert cfg.max_tokens is None
        assert cfg.agent_models == {}

    @pytest.mark.parametrize("missing", ["provider", "model", "base_url", "api_key"])
    def test_model_settings_are_required(self, missing):
        values = {
            "provider": LLMProvider.OPENCODE,
            "model": "opencode/deepseek-v4-pro",
            "base_url": "https://opencode.ai/zen/go/v1",
            "api_key": "test-key",
        }
        del values[missing]
        with pytest.raises(Exception):
            LLMConfig(**values)

    def test_explicit_model(self):
        cfg = make_llm_config(provider=LLMProvider.OPENAI, model="gpt-5")
        assert cfg.model == "gpt-5"

    def test_temperature_validation(self):
        with pytest.raises(Exception):
            make_llm_config(temperature=3.0)
        with pytest.raises(Exception):
            make_llm_config(temperature=-0.1)

    def test_max_tokens_validation(self):
        with pytest.raises(Exception):
            make_llm_config(max_tokens=0)
        cfg = make_llm_config(max_tokens=1000)
        assert cfg.max_tokens == 1000


class TestResolveModel:
    def test_global_model(self):
        cfg = make_llm_config(provider=LLMProvider.OPENAI, model="gpt-4o")
        assert cfg.resolve_model() == "openai/gpt-4o"

    def test_agent_override(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENAI,
            model="gpt-4o",
            agent_models={"code_analysis": "gpt-5"},
        )
        assert cfg.resolve_model("code_analysis") == "openai/gpt-5"
        assert cfg.resolve_model("vuln_analysis") == "openai/gpt-4o"

    def test_bare_model_with_base_url_gets_prefix(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENAI, model="spex", base_url="https://custom/v1"
        )
        assert cfg.resolve_model() == "openai/spex"

    def test_prefixed_model_unchanged_with_base_url(self):
        cfg = make_llm_config(
            provider=LLMProvider.ANTHROPIC,
            model="anthropic/claude-sonnet-4",
            base_url="https://custom/v1",
        )
        assert cfg.resolve_model() == "anthropic/claude-sonnet-4"

    def test_opencode_model_uses_provider_model_identifier(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENCODE,
            model="opencode/deepseek-v4-pro",
            base_url="https://opencode.ai/zen/go/v1",
        )
        assert cfg.resolve_model() == "opencode/deepseek-v4-pro"

    def test_agent_override_gets_prefix_with_base_url(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENAI,
            model="default",
            base_url="https://custom/v1",
            agent_models={"code_analysis": "special"},
        )
        assert cfg.resolve_model("code_analysis") == "openai/special"


class TestAppConfig:
    def test_defaults(self):
        cfg = make_app_config()
        assert cfg.llm.provider == LLMProvider.OPENCODE
        assert cfg.agent_max_iterations == 0
        assert cfg.agent_verbose is True
        assert cfg.candidate_function_count == 10
        assert cfg.candidate_concurrency == 1
        assert cfg.max_loop_iterations == 3
        assert cfg.loop_accept_threshold == 0.7

    def test_from_env(self):
        raw = {
            "PATCHPOC_LLM_PROVIDER": "anthropic",
            "PATCHPOC_LLM_MODEL": "anthropic/claude-sonnet-4",
            "PATCHPOC_LLM_API_KEY": "sk-test",
            "PATCHPOC_LLM_BASE_URL": "https://llm.example/v1",
            "PATCHPOC_LLM_TEMPERATURE": "0.5",
            "PATCHPOC_AGENT_MAX_ITERATIONS": "20",
            "PATCHPOC_CANDIDATE_FUNCTION_COUNT": "5",
            "PATCHPOC_CANDIDATE_CONCURRENCY": "3",
            "PATCHPOC_MAX_LOOP_ITERATIONS": "4",
            "PATCHPOC_LOOP_ACCEPT_THRESHOLD": "0.8",
        }
        cfg = AppConfig.from_env(raw)
        assert cfg.llm.provider == LLMProvider.ANTHROPIC
        assert cfg.llm.model == "anthropic/claude-sonnet-4"
        assert cfg.llm.api_key == "sk-test"
        assert cfg.llm.temperature == 0.5
        assert cfg.agent_max_iterations == 20
        assert cfg.candidate_function_count == 5
        assert cfg.candidate_concurrency == 3
        assert cfg.max_loop_iterations == 4
        assert cfg.loop_accept_threshold == 0.8


class TestBuildLlm:
    def test_builds_with_custom_base_url(self):
        cfg = make_llm_config(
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
            assert kwargs["timeout"] is None

    def test_builds_with_explicit_crewai_provider(self):
        cfg = make_llm_config(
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

    def test_builds_opencode_model_for_compatible_api(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENCODE,
            model="opencode/deepseek-v4-pro",
            base_url="https://opencode.ai/zen/go/v1",
            api_key="sk-test",
        )
        with patch("patchpoc.config.opencode_llm.OpenCodeCompletion") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args.kwargs
            assert kwargs["model"] == "deepseek-v4-pro"
            assert "provider" not in kwargs

    def test_builds_standard_provider(self):
        cfg = make_llm_config(
            provider=LLMProvider.OPENAI,
            model="gpt-4o",
            api_key="sk-test",
        )
        with patch("crewai.LLM") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args[1]
            assert kwargs["model"] == "gpt-4o"
            assert kwargs["base_url"] == "https://opencode.ai/zen/go/v1"


class TestOpenCodeCompletion:
    class Result(BaseModel):
        status: str

    def test_drops_native_response_model_but_keeps_tools(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion
        from patchpoc.config.opencode_llm import OpenCodeCompletion

        completion = OpenCodeCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
        )
        tools = [{"type": "function", "function": {"name": "ping"}}]
        with patch.object(OpenAICompletion, "call", return_value="ok") as call:
            result = completion.call(
                messages="ping",
                tools=tools,
                response_model=self.Result,
            )

        assert result == "ok"
        assert call.call_args.kwargs["tools"] == tools
        assert call.call_args.kwargs["response_model"] is None

    @pytest.mark.asyncio
    async def test_async_drops_native_response_model(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion
        from patchpoc.config.opencode_llm import OpenCodeCompletion

        completion = OpenCodeCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
        )
        with patch.object(
            OpenAICompletion, "acall", new_callable=AsyncMock, return_value="ok"
        ) as call:
            result = await completion.acall(
                messages="ping",
                response_model=self.Result,
            )

        assert result == "ok"
        assert call.call_args.kwargs["response_model"] is None


class TestLoadLlmConfig:
    def test_explicit_env_path(self, tmp_path):
        env_path = write_env(
            tmp_path / ".env",
            PATCHPOC_MAX_LOOP_ITERATIONS="5",
        )

        config = load_llm_config(env_path)

        assert config.llm.model == "opencode/deepseek-v4-pro"
        assert get_config_value("max_loop_iterations") == 5

    def test_default_path_is_project_env(self, tmp_path, monkeypatch):
        write_env(tmp_path / ".env")
        monkeypatch.chdir(tmp_path)

        config = load_llm_config()
        assert config.llm.api_key == "file-key"

    def test_shell_llm_values_are_ignored(self, tmp_path, monkeypatch):
        env_path = write_env(tmp_path / ".env")
        monkeypatch.setenv("PATCHPOC_LLM_MODEL", "shell/model")
        monkeypatch.setenv("PATCHPOC_LLM_API_KEY", "shell-key")

        config = load_llm_config(env_path)

        assert config.llm.model == "opencode/deepseek-v4-pro"
        assert config.llm.api_key == "file-key"

    def test_missing_env_file_fails(self, tmp_path):
        with pytest.raises(FileNotFoundError, match="Create it from .env.example"):
            load_llm_config(tmp_path / ".env")

    @pytest.mark.parametrize(
        "missing",
        [
            "PATCHPOC_LLM_PROVIDER",
            "PATCHPOC_LLM_MODEL",
            "PATCHPOC_LLM_BASE_URL",
            "PATCHPOC_LLM_API_KEY",
        ],
    )
    def test_missing_required_llm_setting_fails(self, tmp_path, missing):
        env_path = write_env(tmp_path / ".env")
        lines = [
            line
            for line in env_path.read_text(encoding="utf-8").splitlines()
            if not line.startswith(f"{missing}=")
        ]
        env_path.write_text("\n".join(lines), encoding="utf-8")

        with pytest.raises(ValueError, match=missing):
            load_llm_config(env_path)


class TestGetConfigValue:
    def test_top_level_key(self):
        from patchpoc.config import llm_config

        llm_config._config = make_app_config(agent_max_iterations=25)
        assert get_config_value("agent_max_iterations") == 25
        llm_config._config = make_app_config()

    def test_llm_key(self):
        from patchpoc.config import llm_config

        llm_config._config = make_app_config(llm=make_llm_config(temperature=0.7))
        assert get_config_value("temperature") == 0.7
        llm_config._config = make_app_config()

    def test_missing_key_returns_default(self):
        assert get_config_value("nonexistent_key", 42) == 42
