"""Tests for LLM configuration module."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import BaseModel, ValidationError

from vdentify.config.compatible_llm import StructuredOutputMode
from vdentify.config.llm_config import (
    AppConfig,
    LLMConfig,
    ToolCallProbeStatus,
    get_config_value,
    load_llm_config,
    probe_model_tool_calling,
)


def make_llm_config(**overrides):
    values = {
        "model": "deepseek-v4-pro",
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
        "VDENTIFY_LLM_MODEL": "deepseek-v4-pro",
        "VDENTIFY_LLM_BASE_URL": "https://opencode.ai/zen/go/v1",
        "VDENTIFY_LLM_API_KEY": "file-key",
    }
    values.update(overrides)
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()),
        encoding="utf-8",
    )
    return path


@pytest.fixture(autouse=True)
def configured_singleton():
    from vdentify.config import llm_config

    previous = llm_config._config
    llm_config._config = make_app_config()
    yield
    llm_config._config = previous


class TestToolCallingProbe:
    @patch("anthropic.Anthropic")
    def test_claude_uses_native_anthropic_probe(self, mock_anthropic):
        assert probe_model_tool_calling("anthropic/claude-sonnet-4-5") is (
            ToolCallProbeStatus.SUPPORTED
        )

        client = mock_anthropic.return_value
        kwargs = client.messages.create.call_args.kwargs
        assert kwargs["model"] == "anthropic/claude-sonnet-4-5"
        assert kwargs["tool_choice"] == {"type": "auto"}
        assert kwargs["tools"][0]["name"] == "ping"

    @patch("openai.OpenAI")
    def test_forces_ping_tool(self, mock_openai):
        tool_call = MagicMock()
        response = MagicMock()
        response.choices = [MagicMock()]
        response.choices[0].message.tool_calls = [tool_call]
        mock_openai.return_value.chat.completions.create.return_value = response

        assert probe_model_tool_calling("opencode/deepseek-v4-pro") is (
            ToolCallProbeStatus.SUPPORTED
        )

        kwargs = mock_openai.return_value.chat.completions.create.call_args.kwargs
        assert kwargs["model"] == "opencode/deepseek-v4-pro"
        assert kwargs["tool_choice"] == "auto"

    @patch("openai.OpenAI")
    def test_successful_request_is_capability_signal(self, mock_openai):
        response = MagicMock()
        response.choices = [MagicMock()]
        response.choices[0].message.tool_calls = None
        mock_openai.return_value.chat.completions.create.return_value = response

        assert probe_model_tool_calling("opencode/deepseek-v4-pro") is (
            ToolCallProbeStatus.SUPPORTED
        )


class TestLLMConfig:
    def test_non_model_defaults(self):
        cfg = make_llm_config()
        assert cfg.temperature == 0.1
        assert cfg.max_tokens is None
        assert cfg.reasoning_effort is None
        assert cfg.agent_models == {}

    @pytest.mark.parametrize("missing", ["model", "base_url", "api_key"])
    def test_model_settings_are_required(self, missing):
        values = {
            "model": "deepseek-v4-pro",
            "base_url": "https://opencode.ai/zen/go/v1",
            "api_key": "test-key",
        }
        del values[missing]
        with pytest.raises(ValidationError):
            LLMConfig(**values)

    def test_explicit_model(self):
        cfg = make_llm_config(model="openai/gpt-5")
        assert cfg.model == "openai/gpt-5"

    def test_model_identifier_with_slash_is_preserved(self):
        cfg = make_llm_config(model="deepseek/deepseek-r1")
        assert cfg.resolve_model() == "deepseek/deepseek-r1"

    def test_temperature_validation(self):
        with pytest.raises(ValidationError):
            make_llm_config(temperature=3.0)
        with pytest.raises(ValidationError):
            make_llm_config(temperature=-0.1)

    def test_max_tokens_validation(self):
        with pytest.raises(ValidationError):
            make_llm_config(max_tokens=0)
        cfg = make_llm_config(max_tokens=1000)
        assert cfg.max_tokens == 1000


class TestResolveModel:
    def test_global_model(self):
        cfg = make_llm_config(model="openai/gpt-4o")
        assert cfg.resolve_model() == "openai/gpt-4o"

    def test_bare_global_model_is_unchanged(self):
        cfg = make_llm_config(model="deepseek-v4-pro")
        assert cfg.resolve_model() == "deepseek-v4-pro"

    def test_agent_override(self):
        cfg = make_llm_config(
            model="openai/gpt-4o",
            agent_models={"code_analysis": "openai/gpt-5"},
        )
        assert cfg.resolve_model("code_analysis") == "openai/gpt-5"
        assert cfg.resolve_model("vuln_analysis") == "openai/gpt-4o"

    def test_model_with_slash_is_unchanged_with_base_url(self):
        cfg = make_llm_config(
            model="anthropic/claude-sonnet-4",
            base_url="https://custom/v1",
        )
        assert cfg.resolve_model() == "anthropic/claude-sonnet-4"

    def test_opencode_style_model_identifier_is_unchanged(self):
        cfg = make_llm_config(
            model="opencode/deepseek-v4-pro",
            base_url="https://opencode.ai/zen/go/v1",
        )
        assert cfg.resolve_model() == "opencode/deepseek-v4-pro"

    def test_agent_override_is_unchanged_with_base_url(self):
        cfg = make_llm_config(
            model="openai/default",
            base_url="https://custom/v1",
            agent_models={"code_analysis": "openai/special"},
        )
        assert cfg.resolve_model("code_analysis") == "openai/special"


_MINIMAL_ENV = {
    "VDENTIFY_LLM_MODEL": "anthropic/claude-sonnet-4",
    "VDENTIFY_LLM_API_KEY": "sk-test",
    "VDENTIFY_LLM_BASE_URL": "https://llm.example/v1",
}


class TestUnparseableJsonRetry:
    """A response that never parsed is retryable; a wrong answer is not.

    The endpoint applies a response format only to calls exposing no tools, so a
    tool-using agent's final answer is merely prompt-constrained. A gateway that
    does not truly honour ``json_schema`` therefore returns prose, an empty body,
    or malformed JSON — all transient, all worth one cheap retry rather than a
    whole pipeline round.
    """

    @staticmethod
    def _error(raw: str) -> ValidationError:
        class Payload(BaseModel):
            candidate_id: str

        try:
            Payload.model_validate_json(raw)
        except ValidationError as exc:
            return exc
        raise AssertionError(f"{raw!r} unexpectedly parsed")

    @pytest.mark.parametrize(
        "raw",
        [
            "",                                   # empty content
            "   ",                                # whitespace only
            '{"candidate_id": "c1"',              # truncated mid-object
            "Here is the investigation:",         # preamble, no JSON at all
            '```json\n{"candidate_id": "c1"}\n```',  # markdown fence
            '{"candidate_id" "c1"}',              # malformed mid-structure
        ],
    )
    def test_parse_failures_are_retryable(self, raw):
        from vdentify.config.compatible_llm import _is_unparseable_json

        assert _is_unparseable_json(self._error(raw)) is True

    def test_schema_mismatch_is_not_retryable(self):
        """Valid JSON that omits a required field is a wrong answer, not a glitch.

        Retrying would spend the budget re-requesting the same rejected content.
        """
        from vdentify.config.compatible_llm import _is_unparseable_json

        assert _is_unparseable_json(self._error("{}")) is False
        assert _is_unparseable_json(self._error('{"candidate_id": 42}')) is False


class TestStructuredOutputIsNotStreamed:
    """The SDK cannot stream a schema-constrained reply safely.

    Its streaming helper re-parses the accumulated body after every chunk with
    a partial JSON parser, so a reply opening with a preamble or a leaked
    reasoning block dies on the first content chunk with a bare ``ValueError``
    — no field named, no body kept, indistinguishable from a transport fault.
    """

    @staticmethod
    def _llm(stream: bool):
        from vdentify.config.compatible_llm import CompatibleCompletion

        return CompatibleCompletion(model="probe", stream=stream)

    def test_a_schema_call_drops_the_stream(self):
        class Payload(BaseModel):
            ok: bool

        llm = self._llm(stream=True)
        caller = llm._caller_for(Payload)

        assert caller.stream is False
        assert llm.stream is True, "the shared instance must not be mutated"

    def test_a_call_without_a_schema_keeps_streaming(self):
        llm = self._llm(stream=True)

        assert llm._caller_for(None) is llm

    def test_a_non_streaming_llm_is_used_as_is(self):
        class Payload(BaseModel):
            ok: bool

        llm = self._llm(stream=False)

        assert llm._caller_for(Payload) is llm


class TestSalvagingStructuredOutput:
    """A complete object wrapped in prose is an answer, not a failed call.

    Streaming validates the whole accumulated text, so one line of preamble
    fails a response that is otherwise correct. Re-requesting cannot help: the
    same prompt produces the same preamble.
    """

    class Payload(BaseModel):
        candidate_id: str

    @classmethod
    def _error(cls, raw: str) -> ValidationError:
        try:
            cls.Payload.model_validate_json(raw)
        except ValidationError as exc:
            return exc
        raise AssertionError(f"{raw!r} unexpectedly parsed")

    @pytest.mark.parametrize(
        "raw",
        [
            '```json\n{"candidate_id": "c1"}\n```',
            'Here is the investigation:\n{"candidate_id": "c1"}',
            '{"candidate_id": "c1"}\n\nLet me know if you need more.',
            '<think>weighing the evidence</think>{"candidate_id": "c1"}',
        ],
    )
    def test_an_object_surrounded_by_prose_is_read_out(self, raw):
        from vdentify.config.compatible_llm import _salvage_structured_output

        salvaged = _salvage_structured_output(self._error(raw), self.Payload)

        assert salvaged is not None
        assert salvaged.candidate_id == "c1"

    def test_the_answer_is_found_past_a_reasoning_block_of_its_own_braces(self):
        """A leaked reasoning block holds braces, so the first object is not it."""
        from vdentify.config.compatible_llm import _salvage_structured_output

        raw = '<think>{"draft": "c0"} on reflection</think>{"candidate_id": "c1"}'
        salvaged = _salvage_structured_output(self._error(raw), self.Payload)

        assert salvaged is not None
        assert salvaged.candidate_id == "c1"

    def test_a_brace_inside_a_string_does_not_end_the_object(self):
        from vdentify.config.compatible_llm import _salvage_structured_output

        raw = 'Result:\n{"candidate_id": "a}b"}'
        salvaged = _salvage_structured_output(self._error(raw), self.Payload)

        assert salvaged is not None
        assert salvaged.candidate_id == "a}b"

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "Here is the investigation:",
            '{"candidate_id": "c1"',
        ],
    )
    def test_nothing_is_invented_when_no_object_is_present(self, raw):
        from vdentify.config.compatible_llm import _salvage_structured_output

        assert _salvage_structured_output(self._error(raw), self.Payload) is None

    def test_a_salvaged_object_that_breaks_the_schema_is_not_accepted(self):
        """Extracting JSON must not smuggle past the schema it has to satisfy."""
        from vdentify.config.compatible_llm import _salvage_structured_output

        raw = 'Result:\n{"candidate_id": 42}'
        assert _salvage_structured_output(self._error(raw), self.Payload) is None


class TestAppConfig:
    def test_defaults(self):
        cfg = make_app_config()
        assert cfg.agent_max_iterations == 10
        assert cfg.agent_verbose is True
        assert cfg.candidate_function_count == 10
        assert cfg.candidate_concurrency == 1
        assert cfg.expand_frontier_depth == 1
        assert cfg.report_quality_threshold == 0.7
        assert cfg.max_evidence_rounds == 2
        assert cfg.benchmark_concurrency == 1
        assert cfg.benchmark_mcp_base_port == 18891

    def test_api_flavor_overrides_model_name_inference(self):
        """A gateway may serve a Claude model over an OpenAI-compatible route.

        Inferring the wire protocol from the model name then selects the native
        Anthropic adapter for an endpoint that never exposed the Messages API — and
        that adapter requests structured output as a non-strict tool call, so
        nothing enforces the schema.
        """
        from vdentify.config.llm_config import _uses_anthropic_adapter

        # Default: inference from the identifier, unchanged.
        assert _uses_anthropic_adapter("claude-opus-4-8-je") is True
        assert _uses_anthropic_adapter("deepseek-v4-pro") is False

        # Explicit flavor wins in both directions.
        assert _uses_anthropic_adapter("claude-opus-4-8-je", "openai") is False
        assert _uses_anthropic_adapter("deepseek-v4-pro", "anthropic") is True
        assert _uses_anthropic_adapter("claude-opus-4-8-je", "auto") is True

    def test_api_flavor_defaults_to_auto(self):
        assert make_app_config().llm.api_flavor == "auto"

    def test_request_timeout_is_explicit_and_bounded_by_default(self):
        """A stalled endpoint must not be able to hang a candidate forever.

        Passing no timeout leaves whichever default the transport happens to carry
        in force, which is not a value this project chose.
        """
        cfg = make_app_config()
        assert cfg.llm.request_timeout_seconds == 300.0
        assert cfg.llm.resolve_timeout() == 300.0

    def test_zero_request_timeout_waits_indefinitely(self):
        cfg = make_app_config()
        cfg.llm.request_timeout_seconds = 0.0
        assert cfg.llm.resolve_timeout() is None

    def test_from_env(self):
        raw = {
            "VDENTIFY_LLM_MODEL": "anthropic/claude-sonnet-4",
            "VDENTIFY_LLM_API_KEY": "sk-test",
            "VDENTIFY_LLM_BASE_URL": "https://llm.example/v1",
            "VDENTIFY_LLM_TEMPERATURE": "0.5",
            "VDENTIFY_LLM_REQUEST_TIMEOUT_SECONDS": "120",
            "VDENTIFY_LLM_API_FLAVOR": "openai",
            "VDENTIFY_LLM_TRUNCATED_RESPONSE_RETRIES": "4",
            "VDENTIFY_LLM_REASONING_EFFORT": "high",
            "VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE": "json_object",
            "VDENTIFY_AGENT_MAX_ITERATIONS": "20",
            "VDENTIFY_CANDIDATE_FUNCTION_COUNT": "5",
            "VDENTIFY_CANDIDATE_CONCURRENCY": "3",
            "VDENTIFY_EXPAND_FRONTIER_DEPTH": "2",
            "VDENTIFY_LOOP_ACCEPT_THRESHOLD": "0.8",
            "VDENTIFY_BENCHMARK_CONCURRENCY": "4",
            "VDENTIFY_BENCHMARK_MCP_BASE_PORT": "19891",
        }
        cfg = AppConfig.from_env(raw)
        assert cfg.llm.model == "anthropic/claude-sonnet-4"
        assert cfg.llm.api_key == "sk-test"
        assert cfg.llm.temperature == 0.5
        assert cfg.llm.truncated_response_retries == 4
        assert cfg.llm.reasoning_effort == "high"
        assert cfg.llm.structured_output_mode == StructuredOutputMode.JSON_OBJECT
        assert cfg.llm.request_timeout_seconds == 120.0
        assert cfg.llm.api_flavor == "openai"
        assert cfg.agent_max_iterations == 20
        assert cfg.candidate_function_count == 5
        assert cfg.candidate_concurrency == 3
        assert cfg.expand_frontier_depth == 2
        # Supplied under its retired name; the alias keeps existing .env files working.
        assert cfg.report_quality_threshold == 0.8
        assert cfg.benchmark_concurrency == 4
        assert cfg.benchmark_mcp_base_port == 19891

    def test_retired_env_names_are_still_honored(self):
        """The old names described a report-refinement loop that no longer exists.

        ``max_refinement_iterations`` bounds a candidate's evidence rounds and the
        threshold only labels the final report's quality score — nothing re-runs
        when it is not met. Renaming them must not break an existing ``.env``.
        """
        cfg = AppConfig.from_env({
            **_MINIMAL_ENV,
            "VDENTIFY_MAX_REFINEMENT_ITERATIONS": "5",
            "VDENTIFY_LOOP_ACCEPT_THRESHOLD": "0.9",
        })

        assert cfg.max_evidence_rounds == 5
        assert cfg.report_quality_threshold == 0.9

    def test_current_env_name_wins_over_its_retired_alias(self):
        cfg = AppConfig.from_env({
            **_MINIMAL_ENV,
            "VDENTIFY_MAX_EVIDENCE_ROUNDS": "7",
            "VDENTIFY_MAX_REFINEMENT_ITERATIONS": "5",
            "VDENTIFY_REPORT_QUALITY_THRESHOLD": "0.3",
            "VDENTIFY_LOOP_ACCEPT_THRESHOLD": "0.9",
        })

        assert cfg.max_evidence_rounds == 7
        assert cfg.report_quality_threshold == 0.3


class TestBuildLlm:
    def test_claude_model_uses_native_anthropic_adapter(self):
        cfg = make_llm_config(
            model="anthropic/claude-sonnet-4-5",
            base_url="https://api.anthropic.com",
            api_key="sk-ant-test",
        )
        with patch(
            "crewai.llms.providers.anthropic.completion.AnthropicCompletion"
        ) as mock_llm:
            cfg.build_llm()

        assert mock_llm.call_args.kwargs == {
            "model": "anthropic/claude-sonnet-4-5",
            "temperature": 0.1,
            "timeout": 300.0,
            "api_key": "sk-ant-test",
            "base_url": "https://api.anthropic.com",
        }

    def test_agent_claude_override_uses_native_anthropic_adapter(self):
        cfg = make_llm_config(
            model="deepseek-v4-pro",
            agent_models={"candidate_analyst": "claude-sonnet-4-5"},
        )
        with patch(
            "crewai.llms.providers.anthropic.completion.AnthropicCompletion"
        ) as mock_llm:
            cfg.build_llm("candidate_analyst")

        assert mock_llm.call_args.kwargs["model"] == "claude-sonnet-4-5"

    def test_non_claude_anthropic_prefix_keeps_compatible_adapter(self):
        cfg = make_llm_config(model="anthropic/custom-model")
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as mock_llm:
            cfg.build_llm()

        assert mock_llm.call_args.kwargs["model"] == "anthropic/custom-model"

    def test_bare_model_builds_with_compatible_adapter(self):
        cfg = make_llm_config(model="deepseek-v4-pro")
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm()

        kwargs = MockLLM.call_args.kwargs
        assert kwargs["model"] == "deepseek-v4-pro"
        assert "provider" not in kwargs

    def test_reasoning_effort_is_forwarded_to_compatible_api(self):
        cfg = make_llm_config(
            model="deepseek-v4-pro",
            reasoning_effort="high",
        )
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm()

        assert MockLLM.call_args.kwargs["additional_params"] == {
            "reasoning_effort": "high",
        }

    def test_builds_with_custom_base_url(self):
        cfg = make_llm_config(
            model="openai/spex",
            base_url="https://custom.api/v1",
            api_key="sk-test",
        )
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm()
        kwargs = MockLLM.call_args.kwargs
        assert kwargs["model"] == "openai/spex"
        assert kwargs["base_url"] == "https://custom.api/v1"
        assert kwargs["api_key"] == "sk-test"
        assert "provider" not in kwargs
        assert kwargs["timeout"] == 300.0

    def test_builds_model_identifier_containing_slash(self):
        cfg = make_llm_config(
            model="opencode/deepseek-v4-pro",
            base_url="https://opencode.ai/zen/go/v1",
            api_key="sk-test",
        )
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args.kwargs
            assert kwargs["model"] == "opencode/deepseek-v4-pro"
            assert "provider" not in kwargs

    def test_agent_model_override_uses_compatible_adapter(self):
        cfg = make_llm_config(
            model="openai/gpt-5",
            agent_models={"code_analysis": "opencode/deepseek-v4-pro"},
        )
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm("code_analysis")

        assert MockLLM.call_args.kwargs["model"] == "opencode/deepseek-v4-pro"

    def test_model_identifier_is_passed_through_to_compatible_adapter(self):
        cfg = make_llm_config(
            model="openai/gpt-4o",
            api_key="sk-test",
        )
        with patch("vdentify.config.compatible_llm.CompatibleCompletion") as MockLLM:
            cfg.build_llm()
            kwargs = MockLLM.call_args.kwargs
            assert kwargs["model"] == "openai/gpt-4o"
            assert kwargs["base_url"] == "https://opencode.ai/zen/go/v1"


class TestCompatibleCompletion:
    class Result(BaseModel):
        status: str

    def test_drops_native_response_model_but_keeps_tools(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_SCHEMA,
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
    async def test_async_keeps_native_response_model_without_tools(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_SCHEMA,
        )
        with patch.object(
            OpenAICompletion, "acall", new_callable=AsyncMock, return_value="ok"
        ) as call:
            result = await completion.acall(
                messages="ping",
                response_model=self.Result,
            )

        assert result == "ok"
        assert call.call_args.kwargs["response_model"] is self.Result

    def test_json_object_response_is_validated_locally(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_OBJECT,
        )
        with patch.object(
            OpenAICompletion,
            "call",
            return_value='{"status":"ok"}',
        ) as call:
            result = completion.call(messages="Return JSON", response_model=self.Result)

        assert result == self.Result(status="ok")
        assert call.call_args.kwargs["response_model"] is None

    def test_retries_truncated_structured_response(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        with pytest.raises(ValidationError) as captured:
            self.Result.model_validate_json('{"status":"tru')

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_SCHEMA,
            truncated_response_retries=1,
        )
        with (
            patch.object(
                OpenAICompletion,
                "call",
                side_effect=[captured.value, self.Result(status="ok")],
            ) as call,
            patch("vdentify.config.compatible_llm.time.sleep"),
        ):
            result = completion.call(
                messages="Return JSON",
                response_model=self.Result,
            )

        assert result == self.Result(status="ok")
        assert call.call_count == 2

    def test_retries_an_empty_response(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            truncated_response_retries=1,
        )
        with (
            patch.object(OpenAICompletion, "call", side_effect=["", "ok"]) as call,
            patch("vdentify.config.compatible_llm.time.sleep"),
        ):
            result = completion.call(messages="ping")

        assert result == "ok"
        assert call.call_count == 2

    @pytest.mark.asyncio
    async def test_async_retries_truncated_structured_response(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        with pytest.raises(ValidationError) as captured:
            self.Result.model_validate_json('{"status":"tru')

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_SCHEMA,
            truncated_response_retries=1,
        )
        with (
            patch.object(
                OpenAICompletion,
                "acall",
                new_callable=AsyncMock,
                side_effect=[captured.value, self.Result(status="ok")],
            ) as call,
            patch("vdentify.config.compatible_llm.asyncio.sleep", new_callable=AsyncMock),
        ):
            result = await completion.acall(
                messages="Return JSON",
                response_model=self.Result,
            )

        assert result == self.Result(status="ok")
        assert call.call_count == 2

    @pytest.mark.asyncio
    async def test_async_retries_an_empty_response(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            truncated_response_retries=1,
        )
        with (
            patch.object(
                OpenAICompletion,
                "acall",
                new_callable=AsyncMock,
                side_effect=["", "ok"],
            ) as call,
            patch("vdentify.config.compatible_llm.asyncio.sleep", new_callable=AsyncMock),
        ):
            result = await completion.acall(messages="ping")

        assert result == "ok"
        assert call.call_count == 2

    def test_does_not_retry_complete_json_with_wrong_schema(self):
        from crewai.llms.providers.openai.completion import OpenAICompletion

        from vdentify.config.compatible_llm import CompatibleCompletion

        with pytest.raises(ValidationError) as captured:
            self.Result.model_validate_json('{"unexpected":"value"}')

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            structured_output_mode=StructuredOutputMode.JSON_SCHEMA,
            truncated_response_retries=2,
        )
        with patch.object(
            OpenAICompletion,
            "call",
            side_effect=captured.value,
        ) as call, pytest.raises(type(captured.value)):
            completion.call(
                messages="Return JSON",
                response_model=self.Result,
            )

        assert call.call_count == 1

    def test_auto_mode_probes_in_order_and_caches_result(self):
        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="capability-probe-test-model",
            api_key="sk-test",
            base_url="https://capability-probe.invalid/v1",
        )
        with patch.object(
            completion,
            "_probe_structured_output",
            side_effect=lambda mode: mode == StructuredOutputMode.JSON_OBJECT,
        ) as probe:
            first = completion._resolve_structured_output_mode()
            second = completion._resolve_structured_output_mode()

        assert first == StructuredOutputMode.JSON_OBJECT
        assert second == StructuredOutputMode.JSON_OBJECT
        assert [call.args[0] for call in probe.call_args_list] == [
            StructuredOutputMode.JSON_SCHEMA,
            StructuredOutputMode.JSON_OBJECT,
        ]


class TestLoadLlmConfig:
    def test_explicit_env_path(self, tmp_path):
        env_path = write_env(
            tmp_path / ".env",
            VDENTIFY_EXPAND_FRONTIER_DEPTH="5",
        )

        config = load_llm_config(env_path)

        assert config.llm.model == "deepseek-v4-pro"
        assert get_config_value("expand_frontier_depth") == 5

    def test_default_path_is_project_env(self, tmp_path, monkeypatch):
        write_env(tmp_path / ".env")
        monkeypatch.chdir(tmp_path)

        config = load_llm_config()
        assert config.llm.api_key == "file-key"

    def test_shell_llm_values_are_ignored(self, tmp_path, monkeypatch):
        env_path = write_env(tmp_path / ".env")
        monkeypatch.setenv("VDENTIFY_LLM_MODEL", "shell/model")
        monkeypatch.setenv("VDENTIFY_LLM_API_KEY", "shell-key")

        config = load_llm_config(env_path)

        assert config.llm.model == "deepseek-v4-pro"
        assert config.llm.api_key == "file-key"

    def test_missing_env_file_fails(self, tmp_path):
        with pytest.raises(FileNotFoundError, match="Create it from .env.example"):
            load_llm_config(tmp_path / ".env")

    @pytest.mark.parametrize(
        "missing",
        [
            "VDENTIFY_LLM_MODEL",
            "VDENTIFY_LLM_BASE_URL",
            "VDENTIFY_LLM_API_KEY",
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
        from vdentify.config import llm_config

        llm_config._config = make_app_config(agent_max_iterations=25)
        assert get_config_value("agent_max_iterations") == 25
        llm_config._config = make_app_config()

    def test_llm_key(self):
        from vdentify.config import llm_config

        llm_config._config = make_app_config(llm=make_llm_config(temperature=0.7))
        assert get_config_value("temperature") == 0.7
        llm_config._config = make_app_config()

    def test_missing_key_returns_default(self):
        assert get_config_value("nonexistent_key", 42) == 42


class TestContextOverflowTranslation:
    """A context overflow must reach CrewAI as the exception it acts on.

    ``CrewAgentExecutor`` summarizes and continues on
    ``LLMContextLengthExceededError`` and re-raises anything else, so an
    untranslated overflow loses the whole run. Detection reads the structured
    ``code`` field because gateways localize the message: CrewAI's own English
    phrase list contains ``context_length_exceeded`` but not this gateway's
    ``context_too_large``, and never matches its Chinese prose.
    """

    @staticmethod
    def _status_error(body):
        import httpx
        from openai import APIStatusError

        request = httpx.Request("POST", "https://gateway.invalid/v1/chat/completions")
        response = httpx.Response(400, request=request)
        return APIStatusError("boom", response=response, body=body)

    def test_localized_gateway_code_is_detected(self):
        from vdentify.config.compatible_llm import _context_overflow_code

        error = self._status_error({
            "error": {
                "message": "请求内容过大，当前模型或商家无法处理。",
                "type": "context_too_large",
                "code": "context_too_large",
            }
        })

        assert _context_overflow_code(error) == "context_too_large"

    def test_openai_canonical_code_is_detected(self):
        from vdentify.config.compatible_llm import _context_overflow_code

        error = self._status_error({
            "error": {"message": "...", "code": "context_length_exceeded"}
        })

        assert _context_overflow_code(error) == "context_length_exceeded"

    def test_unrelated_and_malformed_bodies_are_not_claimed(self):
        from vdentify.config.compatible_llm import _context_overflow_code

        assert _context_overflow_code(
            self._status_error({"error": {"code": "insufficient_quota"}})
        ) == ""
        assert _context_overflow_code(self._status_error({"error": "flat string"})) == ""
        assert _context_overflow_code(self._status_error(None)) == ""
        assert _context_overflow_code(self._status_error("not a dict")) == ""

    def test_translation_is_the_exception_crewai_acts_on(self):
        """The integration point: CrewAI's own matcher must accept the result."""
        from crewai.utilities.agent_utils import is_context_length_exceeded

        from vdentify.config.compatible_llm import _as_context_length_error

        overflow = self._status_error({"error": {"code": "context_too_large"}})
        translated = _as_context_length_error(overflow)

        assert translated is not None
        assert is_context_length_exceeded(translated) is True
        # Untranslated, the same error is invisible to CrewAI and would be re-raised.
        assert is_context_length_exceeded(overflow) is False

    def test_other_errors_are_left_alone(self):
        from vdentify.config.compatible_llm import _as_context_length_error

        quota = self._status_error({"error": {"code": "insufficient_quota"}})

        assert _as_context_length_error(quota) is None


class TestStatedContextWindow:
    """Summarization sizes its chunks by the reported window.

    CrewAI infers the window from the model identifier, which a gateway alias
    defeats — one alias resolved to 890,439 tokens against a gateway that refused
    a 261,781-token prompt. An over-estimate collapses the history into a single
    chunk that overflows again, so the compaction call itself fails.
    """

    def test_stated_window_has_the_usage_ratio_applied(self):
        from crewai.llm import CONTEXT_WINDOW_USAGE_RATIO

        from vdentify.config.compatible_llm import CompatibleCompletion

        llm = CompatibleCompletion(
            model="gateway-alias",
            api_key="k",
            base_url="https://gateway.invalid/v1",
            context_window_tokens=262_144,
        )

        assert llm.get_context_window_size() == int(
            262_144 * CONTEXT_WINDOW_USAGE_RATIO
        )

    def test_zero_defers_to_crewai_inference(self):
        from vdentify.config.compatible_llm import CompatibleCompletion

        stated = CompatibleCompletion(
            model="gpt-4o", api_key="k", base_url="https://gateway.invalid/v1"
        )

        assert stated.context_window_tokens == 0
        assert stated.get_context_window_size() > 0


class TestUnavailableToolCallProbe:
    """A failed probe must remain unavailable rather than becoming a verdict."""

    @patch("openai.OpenAI")
    def test_a_probe_fault_preserves_the_unknown_capability(self, mock_openai):
        mock_openai.return_value.chat.completions.create.side_effect = RuntimeError(
            "Error code: 400 - {'error': {'message': 'system busy, retry later'}}"
        )

        assert probe_model_tool_calling("some-openai-model") is (
            ToolCallProbeStatus.UNAVAILABLE
        )
