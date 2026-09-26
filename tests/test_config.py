import re

"""Tests for LLM configuration module."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from pydantic import BaseModel, ValidationError

from vdentify.config.compatible_llm import StructuredOutputMode
from vdentify.config.llm_config import (
    AppConfig,
    LLMConfig,
    ModelProbeStatus,
    get_config_value,
    load_llm_config,
    probe_model_endpoint,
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


class TestEndpointProbe:
    @staticmethod
    def _openai_tool_response():
        call = MagicMock()
        call.type = "function"
        call.function.name = "vdentify_capability_probe"
        response = MagicMock()
        response.choices[0].message.tool_calls = [call]
        return response

    @staticmethod
    def _anthropic_tool_response():
        block = MagicMock()
        block.type = "tool_use"
        block.name = "vdentify_capability_probe"
        response = MagicMock()
        response.content = [block]
        return response

    @patch("anthropic.Anthropic")
    def test_claude_uses_native_anthropic_probe(self, mock_anthropic):
        mock_anthropic.return_value.messages.create.return_value = (
            self._anthropic_tool_response()
        )
        assert probe_model_endpoint("anthropic/claude-sonnet-4-5") is (
            ModelProbeStatus.REACHABLE
        )

        client = mock_anthropic.return_value
        kwargs = client.messages.create.call_args.kwargs
        assert kwargs["model"] == "anthropic/claude-sonnet-4-5"
        assert kwargs["tools"][0]["name"] == "vdentify_capability_probe"
        assert "tool_choice" not in kwargs

    @patch("openai.OpenAI")
    def test_the_probe_requires_a_native_tool_call(self, mock_openai):
        mock_openai.return_value.chat.completions.create.return_value = (
            self._openai_tool_response()
        )

        assert probe_model_endpoint("opencode/deepseek-v4-pro") is (
            ModelProbeStatus.REACHABLE
        )

        kwargs = mock_openai.return_value.chat.completions.create.call_args.kwargs
        assert kwargs["model"] == "opencode/deepseek-v4-pro"
        assert kwargs["tools"][0]["function"]["name"] == "vdentify_capability_probe"
        assert "tool_choice" not in kwargs

    @patch("openai.OpenAI")
    def test_a_plain_completion_is_not_enough(self, mock_openai):
        response = MagicMock()
        response.choices[0].message.tool_calls = None
        mock_openai.return_value.chat.completions.create.return_value = response

        assert probe_model_endpoint("opencode/deepseek-v4-pro") is (
            ModelProbeStatus.UNAVAILABLE
        )

    @patch("openai.OpenAI")
    def test_transient_gateway_failure_is_retried(self, mock_openai):
        """A probe is a pre-flight check, so one bad gateway must not end the run.

        The probe issued a single request, and any failure marked the model
        unsupported, which aborts before analysis starts. A gateway returning one
        504 therefore discarded a run whose endpoint was healthy seconds later, in
        the one request the adapter's own transient-status retry does not cover.
        """
        import httpx
        from openai import APIStatusError

        response = self._openai_tool_response()
        create = mock_openai.return_value.chat.completions.create
        create.side_effect = [
            APIStatusError(
                "gateway timeout",
                response=httpx.Response(
                    504, request=httpx.Request("POST", "https://endpoint.invalid"),
                ),
                body=None,
            ),
            response,
        ]

        assert probe_model_endpoint("opencode/deepseek-v4-pro") is (
            ModelProbeStatus.REACHABLE
        )
        assert create.call_count == 2

    @patch("openai.OpenAI")
    def test_a_non_transient_rejection_is_not_retried(self, mock_openai):
        """A 4xx is an answer about the request; repeating it changes nothing."""
        import httpx
        from openai import APIStatusError

        create = mock_openai.return_value.chat.completions.create
        create.side_effect = APIStatusError(
            "model not found",
            response=httpx.Response(400, request=httpx.Request("POST", "https://endpoint.invalid")),
            body=None,
        )

        assert probe_model_endpoint("opencode/deepseek-v4-pro") is (
            ModelProbeStatus.UNAVAILABLE
        )
        assert create.call_count == 1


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
        assert cfg.resolve_model("report_writer") == "openai/gpt-4o"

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
            "",  # empty content
            "   ",  # whitespace only
            '{"candidate_id": "c1"',  # truncated mid-object
            "Here is the investigation:",  # preamble, no JSON at all
            '```json\n{"candidate_id": "c1"}\n```',  # markdown fence
            '{"candidate_id" "c1"}',  # malformed mid-structure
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
        assert cfg.candidate_concurrency == 5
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
        assert cfg.benchmark_concurrency == 4
        assert cfg.benchmark_mcp_base_port == 19891

class TestBuildLlm:
    def test_claude_model_uses_native_anthropic_adapter(self):
        cfg = make_llm_config(
            model="anthropic/claude-sonnet-4-5",
            base_url="https://api.anthropic.com",
            api_key="sk-ant-test",
        )
        with patch(
            "vdentify.config.compatible_llm.AnthropicSalvagingCompletion",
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
            "vdentify.config.compatible_llm.AnthropicSalvagingCompletion",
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
            OpenAICompletion, "acall", new_callable=AsyncMock, return_value="ok",
        ) as call:
            result = await completion.acall(
                messages="ping",
                response_model=self.Result,
            )

        assert result == "ok"
        assert call.call_args.kwargs["response_model"] is self.Result

    def test_the_structuring_shape_binds_the_schema_at_the_endpoint(self):
        """The guardrail's transcription must not fall back to prompt constraint.

        The tool loop is deliberately prompt-constrained, which is how a finished
        answer reached the guardrail as Markdown. Transcribing it is only worth a
        call if the schema is enforced by the endpoint, so assert the exact call
        shape the guardrail issues resolves to a negotiated structured mode.
        """
        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
        )
        with patch.object(
            CompatibleCompletion,
            "_probe_structured_output",
            side_effect=lambda mode: mode == StructuredOutputMode.JSON_SCHEMA,
        ):
            mode = completion._mode_for_call(None, self.Result)

        assert mode == StructuredOutputMode.JSON_SCHEMA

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

    def test_retries_a_timeout_the_provider_rewrapped(self):
        """CrewAI turns APIConnectionError into a builtin ConnectionError.

        The retry was written against the openai exception, so it never matched
        what actually arrives. Measured over one benchmark run: 14 of 84
        candidates ended as agent_error on a request timeout with not one retry
        logged.
        """
        from crewai.llms.providers.openai.completion import OpenAICompletion
        from openai import APITimeoutError

        from vdentify.config.compatible_llm import CompatibleCompletion

        wrapped = ConnectionError("Failed to connect to OpenAI API: Request timed out.")
        wrapped.__cause__ = APITimeoutError(request=Mock())

        completion = CompatibleCompletion(
            model="deepseek-v4-flash",
            api_key="sk-test",
            base_url="https://opencode.ai/zen/go/v1",
            truncated_response_retries=1,
        )
        with (
            patch.object(OpenAICompletion, "call", side_effect=[wrapped, "ok"]) as call,
            patch("vdentify.config.compatible_llm.time.sleep"),
        ):
            result = completion.call(messages="ping")

        assert result == "ok"
        assert call.call_count == 2

    def test_a_connection_error_of_unknown_origin_stays_fatal(self):
        """Retrying a failure whose origin is not visible spends the budget blind."""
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
                "call",
                side_effect=[ConnectionError("socket closed"), "ok"],
            ) as call,
            patch("vdentify.config.compatible_llm.time.sleep"),
            pytest.raises(ConnectionError),
        ):
            completion.call(messages="ping")

        assert call.call_count == 1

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
        with (
            patch.object(
                OpenAICompletion,
                "call",
                side_effect=captured.value,
            ) as call,
            pytest.raises(type(captured.value)),
        ):
            completion.call(
                messages="Return JSON",
                response_model=self.Result,
            )

        assert call.call_count == 1

    def test_a_non_object_probe_reply_reads_as_an_unsupported_mode(self):
        """The measured loss this answer replaces.

        A probe reply that is not an object has not demonstrated the contract, which
        is what the probe reports. Raising instead discarded the fallback chain the
        caller owns -- json_object, then prompt-constrained JSON -- and ended the run:
        one case died on "Endpoint accepted json_schema but returned invalid object
        JSON" while the same model, artifacts and code produced a finding on the runs
        either side of it.
        """
        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="capability-probe-test-model",
            api_key="sk-test",
            base_url="https://capability-probe.invalid/v1",
        )
        reply = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="Sure! {ok: true}"))],
        )
        with patch.object(
            CompatibleCompletion,
            "_get_sync_client",
            return_value=SimpleNamespace(
                chat=SimpleNamespace(
                    completions=SimpleNamespace(create=lambda **_kwargs: reply),
                ),
            ),
        ):
            assert completion._probe_structured_output(
                StructuredOutputMode.JSON_SCHEMA,
            ) is False

    def test_a_non_object_reply_still_reaches_the_prompt_fallback(self):
        """Every mode answering unusably must land on prompt constraint, not an error."""
        from vdentify.config.compatible_llm import CompatibleCompletion

        completion = CompatibleCompletion(
            model="capability-probe-fallback-model",
            api_key="sk-test",
            base_url="https://capability-probe-fallback.invalid/v1",
        )
        reply = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="not an object"))],
        )
        with patch.object(
            CompatibleCompletion,
            "_get_sync_client",
            return_value=SimpleNamespace(
                chat=SimpleNamespace(
                    completions=SimpleNamespace(create=lambda **_kwargs: reply),
                ),
            ),
        ):
            assert (
                completion._resolve_structured_output_mode()
                == StructuredOutputMode.PROMPT
            )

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
            VDENTIFY_AGENT_MAX_ITERATIONS="5",
        )

        config = load_llm_config(env_path)

        assert config.llm.model == "deepseek-v4-pro"
        assert get_config_value("agent_max_iterations") == 5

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
        with pytest.raises(FileNotFoundError, match=re.escape("Create it from .env.example")):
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

        error = self._status_error(
            {
                "error": {
                    # Verbatim gateway response; the point of the test is that it is not ASCII.
            "message": "请求内容过大，当前模型或商家无法处理。",  # noqa: RUF001
                    "type": "context_too_large",
                    "code": "context_too_large",
                },
            },
        )

        assert _context_overflow_code(error) == "context_too_large"

    def test_openai_canonical_code_is_detected(self):
        from vdentify.config.compatible_llm import _context_overflow_code

        error = self._status_error({"error": {"message": "...", "code": "context_length_exceeded"}})

        assert _context_overflow_code(error) == "context_length_exceeded"

    def test_unrelated_and_malformed_bodies_are_not_claimed(self):
        from vdentify.config.compatible_llm import _context_overflow_code

        assert (
            _context_overflow_code(self._status_error({"error": {"code": "insufficient_quota"}}))
            == ""
        )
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


class TestTransientStatusRetry:
    """A delivered server-side failure must be retried like a failed transport.

    ``APIConnectionError`` and ``APITimeoutError`` only cover a response that never
    arrived. A gateway that answers with a read timeout or a bad gateway raises
    ``APIStatusError``, which was re-raised and ended a candidate outright: one run
    lost six of ten cases to 221 read timeouts and 45 bad-gateway responses. The
    class of the HTTP status decides, not a provider's error vocabulary.
    """

    @staticmethod
    def _status(code: int):
        import httpx
        from openai import APIStatusError

        request = httpx.Request("POST", "https://gateway.invalid/v1/chat/completions")
        return APIStatusError("boom", response=httpx.Response(code, request=request), body=None)

    def test_server_errors_and_rate_limits_are_retryable(self):
        from vdentify.config.compatible_llm import _is_transient_status

        # 524 and 520 are the gateway-specific server errors observed in practice.
        for code in (500, 502, 503, 504, 520, 524, 429):
            assert _is_transient_status(self._status(code)) is True, code

    def test_client_errors_stay_fatal(self):
        from vdentify.config.compatible_llm import _is_transient_status

        # Repeating these spends the retry budget on the same rejection.
        for code in (400, 401, 403, 404, 422):
            assert _is_transient_status(self._status(code)) is False, code

    def test_structured_unavailable_client_response_is_retryable(self):
        import httpx
        from openai import APIStatusError

        from vdentify.config.compatible_llm import _is_transient_status

        request = httpx.Request("POST", "https://gateway.invalid/v1/chat/completions")
        error = APIStatusError(
            "boom",
            response=httpx.Response(400, request=request),
            body={
                "error": {
                    "message": "localized prose",
                    "type": "upstream_unavailable",
                    "code": "upstream_unavailable",
                },
            },
        )

        assert _is_transient_status(error) is True

    def test_other_structured_client_errors_remain_fatal(self):
        import httpx
        from openai import APIStatusError

        from vdentify.config.compatible_llm import _is_transient_status

        request = httpx.Request("POST", "https://gateway.invalid/v1/chat/completions")
        error = APIStatusError(
            "boom",
            response=httpx.Response(400, request=request),
            body={"error": {"type": "invalid_request", "code": "invalid_request"}},
        )

        assert _is_transient_status(error) is False

    def test_context_overflow_is_still_translated_before_the_status_test(self):
        """A 400 overflow must reach CrewAI, not be judged by status class."""
        import httpx
        from openai import APIStatusError

        from vdentify.config.compatible_llm import (
            _as_context_length_error,
            _is_transient_status,
        )

        request = httpx.Request("POST", "https://gateway.invalid/v1/chat/completions")
        overflow = APIStatusError(
            "boom",
            response=httpx.Response(400, request=request),
            body={"error": {"code": "context_too_large"}},
        )

        assert _as_context_length_error(overflow) is not None
        assert _is_transient_status(overflow) is False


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

        assert llm.get_context_window_size() == int(262_144 * CONTEXT_WINDOW_USAGE_RATIO)

    def test_zero_defers_to_crewai_inference(self):
        from vdentify.config.compatible_llm import CompatibleCompletion

        stated = CompatibleCompletion(
            model="gpt-4o", api_key="k", base_url="https://gateway.invalid/v1",
        )

        assert stated.context_window_tokens == 0
        assert stated.get_context_window_size() > 0


class TestProactiveCompaction:
    """Compaction has to be reachable without the endpoint refusing first.

    CrewAI implements the compaction; what it lacks is a trigger. The executor
    summarizes only after a call raises, and this adapter raises only after the
    endpoint refuses, so an endpoint that accepts an oversized prompt disables
    the mechanism. One measured candidate sent 22 of 214 calls above the window
    — the largest 332,691 tokens against a 222,822 threshold — and recorded no
    compaction event while spending 13.4M tokens.

    Raising instead of compacting is not a substitute: with planning enabled
    CrewAI runs an executor that reads the same exception as a failed step, and
    a measured run turned one oversized request into a discarded step and a
    replan without ever shrinking the prompt.
    """

    @staticmethod
    def _llm(**overrides):
        from vdentify.config.compatible_llm import CompatibleCompletion

        return CompatibleCompletion(
            model="gateway-alias",
            api_key="k",
            base_url="https://gateway.invalid/v1",
            context_window_tokens=1_000,
            **overrides,
        )

    @staticmethod
    def _summarizes_to(text: str):
        """Stand in for CrewAI's summarizer with its in-place contract."""

        def summarize(*, messages, llm, callbacks, verbose):
            messages.clear()
            messages.append({"role": "assistant", "content": text})

        return summarize

    @pytest.fixture(autouse=True)
    def calibrated(self):
        """Give the estimator one reply agreeing with it, then take it away.

        Compaction is inert until the endpoint has priced a request, so a test
        about compaction has to establish that condition; a test about the
        condition itself resets and asserts its own.
        """
        from vdentify.config.compatible_llm import (
            _PENDING_ESTIMATE,
            record_prompt_usage,
            reset_calibration,
        )

        reset_calibration()
        _PENDING_ESTIMATE.set(1_000)
        record_prompt_usage(1_000, "gateway-alias")
        yield
        reset_calibration()

    def test_a_prompt_past_the_window_is_compacted_before_it_is_sent(self, monkeypatch):
        from crewai.utilities import agent_utils

        monkeypatch.setattr(agent_utils, "summarize_messages", self._summarizes_to("summary"))
        llm = self._llm()
        messages = [{"role": "user", "content": "word " * 20_000}]

        llm._compact_if_oversized(messages, None)

        assert messages == [{"role": "assistant", "content": "summary"}]

    def test_a_prompt_within_the_window_is_left_alone(self, monkeypatch):
        from crewai.utilities import agent_utils

        def fail(**_kwargs):
            raise AssertionError("compaction ran on a request that already fits")

        monkeypatch.setattr(agent_utils, "summarize_messages", fail)
        llm = self._llm()
        messages = [{"role": "user", "content": "hi"}]

        llm._compact_if_oversized(messages, None)

        assert messages == [{"role": "user", "content": "hi"}]

    def test_tool_schemas_count_toward_the_estimate(self, monkeypatch):
        from crewai.utilities import agent_utils

        monkeypatch.setattr(agent_utils, "summarize_messages", self._summarizes_to("summary"))
        llm = self._llm()
        messages = [{"role": "user", "content": "hi"}]
        tools = [
            {"type": "function", "function": {"name": f"t{index}", "description": "d " * 400}}
            for index in range(20)
        ]

        llm._compact_if_oversized(messages, tools)

        assert messages == [{"role": "assistant", "content": "summary"}]

    def test_the_summarizers_own_calls_are_not_measured_again(self, monkeypatch):
        from crewai.utilities import agent_utils

        seen: list[int] = []

        def summarize(*, messages, llm, callbacks, verbose):
            # The summarizer issues its own model calls through this adapter.
            # Measuring those against the window would compact the compaction.
            llm._compact_if_oversized([{"role": "user", "content": "word " * 20_000}], None)
            seen.append(len(messages))
            messages.clear()
            messages.append({"role": "assistant", "content": "summary"})

        monkeypatch.setattr(agent_utils, "summarize_messages", summarize)
        llm = self._llm()
        messages = [{"role": "user", "content": "word " * 20_000}]

        llm._compact_if_oversized(messages, None)

        assert seen == [1]
        assert messages == [{"role": "assistant", "content": "summary"}]

    def test_a_history_compaction_cannot_shrink_is_still_sent(self, monkeypatch):
        from crewai.utilities import agent_utils

        calls: list[int] = []

        def summarize(*, messages, llm, callbacks, verbose):
            calls.append(1)

        monkeypatch.setattr(agent_utils, "summarize_messages", summarize)
        llm = self._llm()
        messages = [{"role": "user", "content": "word " * 20_000}]

        llm._compact_if_oversized(messages, None)

        # One attempt, then the request proceeds: compacting again on a history
        # the summarizer already declined to reduce would spin.
        assert calls == [1]

    def test_a_failed_compaction_does_not_lose_the_request(self, monkeypatch):
        from crewai.utilities import agent_utils

        def explode(**_kwargs):
            raise RuntimeError("summarizer unavailable")

        monkeypatch.setattr(agent_utils, "summarize_messages", explode)
        llm = self._llm()
        messages = [{"role": "user", "content": "word " * 20_000}]

        llm._compact_if_oversized(messages, None)

        assert messages[0]["role"] == "user"

    def test_an_inferred_window_still_gates_the_request(self, monkeypatch):
        from crewai.utilities import agent_utils

        from vdentify.config.compatible_llm import (
            _PENDING_ESTIMATE,
            CompatibleCompletion,
            record_prompt_usage,
        )

        monkeypatch.setattr(agent_utils, "summarize_messages", self._summarizes_to("summary"))
        inferred = CompatibleCompletion(
            model="gpt-4o", api_key="k", base_url="https://gateway.invalid/v1",
        )
        # The correction is kept per model, and the fixture priced a different
        # one. Compaction stays inert until this model's own meter has spoken.
        _PENDING_ESTIMATE.set(1_000)
        record_prompt_usage(1_000, "gpt-4o")
        assert inferred.context_window_tokens == 0
        messages = [{"role": "user", "content": "word " * 400_000}]

        inferred._compact_if_oversized(messages, None)

        assert messages == [{"role": "assistant", "content": "summary"}]

    def test_recent_turns_survive_compaction_verbatim(self, monkeypatch):
        """The evidence the current step is working from must not be summarized.

        Handing the whole history to the summarizer replaced 326,119 tokens with
        7,743 of prose thirteen times in one run, and the agent answered every
        erasure by re-fetching what it had lost: 895 tool calls over 25 distinct
        signatures, ``get_microcode_slice(before, sub_11CE0)`` 227 times, and 168
        step executions that produced no hypothesis at all.
        """
        from crewai.utilities import agent_utils

        from vdentify.config.compatible_llm import COMPACTION_PRESERVED_TAIL

        monkeypatch.setattr(agent_utils, "summarize_messages", self._summarizes_to("summary"))
        llm = self._llm()
        older = [
            {"role": "user", "content": f"old {index} " + "word " * 4_000} for index in range(12)
        ]
        recent = [
            {"role": "assistant", "content": f"microcode at 0x0001214{index}"}
            for index in range(COMPACTION_PRESERVED_TAIL)
        ]
        messages = older + recent

        llm._compact_if_oversized(messages, None)

        assert messages[-COMPACTION_PRESERVED_TAIL:] == recent
        assert messages[:-COMPACTION_PRESERVED_TAIL] == [
            {"role": "assistant", "content": "summary"},
        ]

    def test_the_tail_never_exempts_the_whole_history(self, monkeypatch):
        """A short history of enormous turns is the case that must be reduced."""
        from crewai.utilities import agent_utils

        summarized: list[int] = []

        def summarize(*, messages, llm, callbacks, verbose):
            summarized.append(len(messages))
            messages.clear()
            messages.append({"role": "assistant", "content": "summary"})

        monkeypatch.setattr(agent_utils, "summarize_messages", summarize)
        llm = self._llm()
        messages = [{"role": "user", "content": "word " * 20_000} for _ in range(2)]

        llm._compact_if_oversized(messages, None)

        assert summarized == [1]
        assert len(messages) == 2

    def test_the_summarizer_gets_a_smaller_window_than_the_request(self):
        """Chunks are sized by this number and then wrapped in an instruction.

        Sizing a chunk by the whole window produces a summarization request
        larger than the window it was measured against; three compaction calls
        in one run were refused for ``context_too_large`` that way.
        """
        from vdentify.config.compatible_llm import (
            _SUMMARIZING,
            SUMMARIZATION_WINDOW_RATIO,
        )

        llm = self._llm()
        outer = llm.get_context_window_size()

        token = _SUMMARIZING.set(True)
        try:
            assert llm.get_context_window_size() == int(outer * SUMMARIZATION_WINDOW_RATIO)
        finally:
            _SUMMARIZING.reset(token)

        assert llm.get_context_window_size() == outer


class TestUsageCalibration:
    """The endpoint's meter, not a local count, decides what is too large.

    Counting tokens locally answers a different question than the endpoint does.
    Against this gateway, requests estimated at 194,043 and 180,870 tokens were
    billed as 60,202 and 48,228 — over three times out — so compaction fired on
    histories that were never near the window, and compaction discards evidence.
    """

    @pytest.fixture(autouse=True)
    def uncalibrated(self):
        from vdentify.config.compatible_llm import reset_calibration

        reset_calibration()
        yield
        reset_calibration()

    MODEL = "gateway-alias"

    @classmethod
    def _observe(cls, estimate: int, billed: int, model: str | None = None) -> None:
        from vdentify.config.compatible_llm import (
            _PENDING_ESTIMATE,
            record_prompt_usage,
        )

        _PENDING_ESTIMATE.set(estimate)
        record_prompt_usage(billed, model or cls.MODEL)

    def test_the_first_reply_sets_the_correction(self):
        from vdentify.config.compatible_llm import calibration_state

        self._observe(200_000, 60_000)

        scale, samples = calibration_state(self.MODEL)
        assert samples == 1
        assert scale == pytest.approx(0.3)

    def test_later_replies_move_it_without_replacing_it(self):
        from vdentify.config.compatible_llm import calibration_state

        self._observe(200_000, 60_000)
        self._observe(200_000, 100_000)

        scale, samples = calibration_state(self.MODEL)
        assert samples == 2
        # One unusual request must not be able to move the factor to itself.
        assert 0.3 < scale < 0.5

    def test_an_impossible_ratio_is_discarded_rather_than_learned(self):
        from vdentify.config.compatible_llm import calibration_state

        self._observe(1_000, 500_000)

        # A reply that prices a request at 500x the estimate is a broken
        # measurement, and following it would be worse than following none.
        assert calibration_state(self.MODEL) == (1.0, 0)

    def test_a_reply_nothing_asked_for_teaches_nothing(self):
        from vdentify.config.compatible_llm import calibration_state, record_prompt_usage

        record_prompt_usage(50_000, self.MODEL)

        assert calibration_state(self.MODEL) == (1.0, 0)

    def test_the_summarizers_own_reply_does_not_price_the_outer_request(self):
        """Compaction runs on this adapter, so its usage arrives here too.

        Measured against the estimate of the request being compacted, a summary
        of a few thousand tokens reads as an enormous overestimate: 200,000 met
        by 7,000 gives a scale of 0.035, and every later request is then judged
        about twenty-eight times too small — the estimator stops firing exactly
        when the history has grown large enough to need it.
        """
        from vdentify.config.compatible_llm import (
            _PENDING_ESTIMATE,
            _SUMMARIZING,
            calibration_state,
            record_prompt_usage,
        )

        _PENDING_ESTIMATE.set(200_000)
        token = _SUMMARIZING.set(True)
        try:
            record_prompt_usage(7_000, self.MODEL)
        finally:
            _SUMMARIZING.reset(token)

        assert calibration_state(self.MODEL) == (1.0, 0)

        # The outer request is still pending, so its own reply still prices it.
        record_prompt_usage(60_000, self.MODEL)
        assert calibration_state(self.MODEL) == (pytest.approx(0.3), 1)

    def test_one_model_does_not_price_another(self):
        """Models tokenize differently and gateways bill them differently.

        A single shared factor let a ratio learned from one model decide when a
        different model's history was too large — a correction applied to a
        measurement it was never taken from.
        """
        from vdentify.config.compatible_llm import calibration_state

        self._observe(200_000, 60_000, model="model-a")

        assert calibration_state("model-a") == (pytest.approx(0.3), 1)
        assert calibration_state("model-b") == (1.0, 0)

    def test_each_estimate_is_priced_at_most_once(self):
        from vdentify.config.compatible_llm import calibration_state, record_prompt_usage

        self._observe(200_000, 60_000)
        record_prompt_usage(60_000, self.MODEL)

        # The pending estimate is consumed, so a second reply cannot be paired
        # with a request that was already accounted for.
        assert calibration_state(self.MODEL)[1] == 1

    def test_nothing_is_compacted_before_the_endpoint_has_priced_a_request(self, monkeypatch):
        from crewai.utilities import agent_utils

        from vdentify.config.compatible_llm import CompatibleCompletion

        def fail(**_kwargs):
            raise AssertionError("compacted on an uncalibrated estimate")

        monkeypatch.setattr(agent_utils, "summarize_messages", fail)
        llm = CompatibleCompletion(
            model="gateway-alias",
            api_key="k",
            base_url="https://gateway.invalid/v1",
            context_window_tokens=1_000,
        )
        messages = [{"role": "user", "content": "word " * 20_000} for _ in range(4)]

        llm._compact_if_oversized(messages, None)

        assert len(messages) == 4

    def test_a_calibrated_estimate_below_the_window_is_left_alone(self, monkeypatch):
        from crewai.utilities import agent_utils

        from vdentify.config.compatible_llm import CompatibleCompletion

        def fail(**_kwargs):
            raise AssertionError("compacted a request the endpoint prices as small")

        monkeypatch.setattr(agent_utils, "summarize_messages", fail)
        # Three times out is what was measured; the raw estimate clears the
        # window and the priced one does not.
        self._observe(300_000, 100_000)
        llm = CompatibleCompletion(
            model="gateway-alias",
            api_key="k",
            base_url="https://gateway.invalid/v1",
            context_window_tokens=100_000,
        )
        messages = [{"role": "user", "content": "word " * 20_000} for _ in range(4)]

        llm._compact_if_oversized(messages, None)

        assert len(messages) == 4


class TestUnavailableToolCallProbe:
    """A failed probe must remain unavailable rather than becoming a verdict."""

    @patch("openai.OpenAI")
    def test_a_probe_fault_preserves_the_unknown_capability(self, mock_openai):
        mock_openai.return_value.chat.completions.create.side_effect = RuntimeError(
            "Error code: 400 - {'error': {'message': 'system busy, retry later'}}",
        )

        assert probe_model_endpoint("some-openai-model") is (ModelProbeStatus.UNAVAILABLE)


class _FakeStream:
    """An iterator with no ``choices``, which is what identifies a stream.

    A stand-in cannot play this part: it answers ``choices`` truthily and would be
    classified as a completion, which is the confusion the classifier guards.
    """

    def __init__(self, chunks):
        self._chunks = list(chunks)

    def __iter__(self):
        return iter(self._chunks)

    def __next__(self):
        raise StopIteration

    def __enter__(self):
        return self

    def __exit__(self, *details):
        return False


class TestReasoningCapture:
    """Reasoning text is recorded when the endpoint returns it.

    Some endpoints bill reasoning tokens and return nothing, and some return the
    text alongside the answer. The audit recorded neither, so a run whose model
    did expose its reasoning still left the most expensive part of every response
    unavailable for review.
    """

    @staticmethod
    def _chunk(reasoning: str | None = None, content: str | None = None):
        """One streamed chunk, carrying reasoning under the gateway's field name."""
        delta = MagicMock()
        delta.content = content
        for name in ("reasoning_content", "reasoning"):
            if reasoning is not None and name == "reasoning":
                delta.reasoning = reasoning
            else:
                delattr(delta, name)
        choice = MagicMock()
        choice.delta = delta
        chunk = MagicMock()
        chunk.choices = [choice]
        return chunk

    @staticmethod
    def _response(reasoning: str | None, field: str = "reasoning_content"):
        """A completion carrying reasoning under one endpoint's field name, or none.

        A stand-in answers every attribute with a truthy object, so the absent case
        has to delete both names the capture reads; leaving one in place is a fake
        that no endpoint produces.
        """
        message = MagicMock()
        message.content = "the answer"
        for name in ("reasoning_content", "reasoning"):
            if reasoning is not None and name == field:
                setattr(message, name, reasoning)
            else:
                delattr(message, name)
        choice = MagicMock()
        choice.message = message
        response = MagicMock()
        response.choices = [choice]
        return response

    def test_reasoning_text_is_captured_for_the_completed_call(self):
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        client.chat.completions.create.return_value = self._response("weighing two readings")
        attach_reasoning_capture(client)

        client.chat.completions.create(model="m", messages=[])

        assert take_last_reasoning() == "weighing two readings"
        # Reading it clears it, so the next call cannot inherit a stale trace.
        assert take_last_reasoning() is None

    def test_absent_reasoning_records_nothing(self):
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        client.chat.completions.create.return_value = self._response(None)
        attach_reasoning_capture(client)

        client.chat.completions.create(model="m", messages=[])

        assert take_last_reasoning() is None

    def test_the_gateway_field_name_is_read_too(self):
        """The measured miss this fallback exists for.

        DeepSeek's own API names the field ``reasoning_content``; OpenRouter
        normalizes the same text to ``reasoning``. Reading only the first left the
        audit with ``reasoning: null`` on every call of a run against a reasoning
        model whose text was present on every response.
        """
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        client.chat.completions.create.return_value = self._response(
            "counting the letters",
            field="reasoning",
        )
        attach_reasoning_capture(client)

        client.chat.completions.create(model="m", messages=[])

        assert take_last_reasoning() == "counting the letters"

    def test_a_streamed_call_accumulates_its_reasoning_deltas(self):
        """A stream holds no choices, so reading it as a response recorded nothing.

        Reasoning arrives one delta at a time and is complete only when iteration
        ends. The chunks must reach the caller untouched.
        """
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        chunks = [
            self._chunk(reasoning="count"),
            self._chunk(reasoning=" the letters"),
            self._chunk(content="three"),
        ]
        client = MagicMock()
        client.chat.completions.create.return_value = _FakeStream(chunks)
        attach_reasoning_capture(client)

        stream = client.chat.completions.create(model="m", messages=[], stream=True)
        seen = list(stream)

        assert seen == chunks
        assert take_last_reasoning() == "count the letters"

    def test_a_consumed_stream_does_not_republish_its_trace(self):
        """Reading clears the slot, so a second publish would resurrect the trace."""
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        client.chat.completions.create.return_value = _FakeStream(
            [self._chunk(reasoning="once")],
        )
        attach_reasoning_capture(client)

        stream = client.chat.completions.create(model="m", messages=[], stream=True)
        with stream as opened:
            list(opened)

        assert take_last_reasoning() == "once"
        assert take_last_reasoning() is None

    def test_a_stream_with_no_reasoning_records_nothing(self):
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        client.chat.completions.create.return_value = _FakeStream(
            [self._chunk(content="three")],
        )
        attach_reasoning_capture(client)

        list(client.chat.completions.create(model="m", messages=[], stream=True))

        assert take_last_reasoning() is None

    def test_capture_is_attached_only_once(self):
        from vdentify.config.compatible_llm import attach_reasoning_capture

        client = MagicMock()
        client.chat.completions.create.return_value = self._response("x")
        original = client.chat.completions.create
        attach_reasoning_capture(client)
        wrapped = client.chat.completions.create
        # Attaching must actually replace the call, not read a stand-in's truthy
        # attribute as proof that it already had.
        assert wrapped is not original
        attach_reasoning_capture(client)

        assert client.chat.completions.create is wrapped

    def test_a_failing_capture_never_breaks_the_call(self):
        """Auditing is observation; it must not be able to fail the request."""
        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        client = MagicMock()
        broken = MagicMock()
        type(broken).choices = property(lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
        client.chat.completions.create.return_value = broken
        attach_reasoning_capture(client)

        assert client.chat.completions.create(model="m", messages=[]) is broken
        assert take_last_reasoning() is None

    def test_an_async_client_is_captured_after_the_call_resolves(self):
        """An async client hands back an awaitable, not a response."""
        import asyncio

        from vdentify.config.compatible_llm import (
            attach_reasoning_capture,
            take_last_reasoning,
        )

        response = self._response("async trace")

        async def create(**_kwargs):
            return response

        client = MagicMock()
        client.chat.completions.create = create
        attach_reasoning_capture(client)

        async def call_and_read():
            # Read inside the same context the call ran in, which is where the
            # audit hook runs: a value set in a task does not propagate back out.
            returned = await client.chat.completions.create(model="m", messages=[])
            return returned, take_last_reasoning()

        returned, reasoning = asyncio.run(call_and_read())

        assert returned is response
        assert reasoning == "async trace"


class TestAnthropicSalvagingCompletion:
    """The native-Anthropic adapter must read a fenced object out of its own answer.

    CrewAI's provider validates structured output with ``model_validate_json`` on the
    raw response text, so a model that fences its JSON fails the whole call. One
    measured run lost a finished report to ``expected value at line 1 column 1`` with
    a complete object inside the fence. The OpenAI-compatible adapter already
    recovered this; the two disagreed only by model name.
    """

    class Payload(BaseModel):
        candidate_id: str

    @staticmethod
    def _completion():
        from vdentify.config.compatible_llm import AnthropicSalvagingCompletion

        return AnthropicSalvagingCompletion(model="claude-probe", api_key="probe")

    @classmethod
    def _json_error(cls, raw: str) -> ValidationError:
        try:
            cls.Payload.model_validate_json(raw)
        except ValidationError as exc:
            return exc
        raise AssertionError(f"{raw!r} unexpectedly parsed")

    def test_a_fenced_object_is_read_out_instead_of_failing_the_call(self, monkeypatch):
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion

        error = self._json_error('```json\n{"candidate_id": "c1"}\n```')

        def raise_validation(*_args, **_kwargs):
            raise error

        monkeypatch.setattr(AnthropicCompletion, "call", raise_validation)
        completion = self._completion()

        salvaged = completion.call("prompt", response_model=self.Payload)

        assert salvaged.candidate_id == "c1"

    def test_a_schema_mismatch_still_raises(self, monkeypatch):
        """A rejected judgement is not a formatting artifact; salvage must not mask it."""
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion

        try:
            self.Payload.model_validate_json('{"wrong_field": 1}')
        except ValidationError as exc:
            mismatch = exc

        def raise_validation(*_args, **_kwargs):
            raise mismatch

        monkeypatch.setattr(AnthropicCompletion, "call", raise_validation)
        completion = self._completion()

        with pytest.raises(ValidationError):
            completion.call("prompt", response_model=self.Payload)

    def test_an_unrecoverable_response_still_raises(self, monkeypatch):
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion

        error = self._json_error("no object here at all")

        def raise_validation(*_args, **_kwargs):
            raise error

        monkeypatch.setattr(AnthropicCompletion, "call", raise_validation)
        completion = self._completion()

        with pytest.raises(ValidationError):
            completion.call("prompt", response_model=self.Payload)

    def test_the_configured_response_format_is_used_when_none_is_passed(
        self, monkeypatch,
    ):
        """CrewAI passes the model per call, but the adapter may also hold one."""
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion

        error = self._json_error('```json\n{"candidate_id": "c2"}\n```')

        def raise_validation(*_args, **_kwargs):
            raise error

        monkeypatch.setattr(AnthropicCompletion, "call", raise_validation)
        completion = self._completion()
        completion.response_format = self.Payload

        salvaged = completion.call("prompt")

        assert salvaged.candidate_id == "c2"
