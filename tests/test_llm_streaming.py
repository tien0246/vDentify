from __future__ import annotations

import inspect
import json

import pytest

from vdentify.agents import llm_hooks
from vdentify.runtime import (
    EventEnvelope,
    EventGroup,
    EventSink,
    configure_event_sink,
    event_scope,
    reset_event_sink,
)


class _RecordingSink(EventSink):
    def __init__(self) -> None:
        self.events: list[EventEnvelope] = []

    def emit(self, event: EventEnvelope) -> None:
        self.events.append(event)

    def close(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _clean_state():
    reset_event_sink()
    for state in (
        llm_hooks._stream_previews,
        llm_hooks._thinking_previews,
        llm_hooks._stream_chunk_counts,
        llm_hooks._thinking_chunk_counts,
    ):
        state.clear()
    yield
    reset_event_sink()
    for state in (
        llm_hooks._stream_previews,
        llm_hooks._thinking_previews,
        llm_hooks._stream_chunk_counts,
        llm_hooks._thinking_chunk_counts,
    ):
        state.clear()


def _feed_chunks(chunk: str, count: int, previews: dict, counts: dict, data_key: str) -> None:
    for _ in range(count):
        llm_hooks._emit_stream_progress(chunk, previews, counts, data_key)


def test_no_event_emitted_outside_any_scope() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    token = llm_hooks._llm_operation_context.set("call-1")
    try:
        llm_hooks._emit_stream_progress(
            "hello",
            llm_hooks._stream_previews,
            llm_hooks._stream_chunk_counts,
            "stream_preview",
        )
    finally:
        llm_hooks._llm_operation_context.reset(token)
    assert sink.events == []


def test_no_event_emitted_without_an_active_call_id() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    with event_scope(run_id="run-1", scope_id="run", group=EventGroup.SYSTEM):
        # _llm_operation_context defaults to None when no LLM call is active.
        llm_hooks._emit_stream_progress(
            "hello",
            llm_hooks._stream_previews,
            llm_hooks._stream_chunk_counts,
            "stream_preview",
        )
    assert sink.events == []


def test_throttles_emission_to_every_n_chunks() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    with event_scope(
        run_id="run-1",
        scope_id="candidate:a:investigation:r1",
        group=EventGroup.INITIAL,
        candidate_id="a",
    ):
        token = llm_hooks._llm_operation_context.set("call-1")
        try:
            _feed_chunks(
                "x",
                llm_hooks._STREAM_CHUNK_EMIT_EVERY - 1,
                llm_hooks._stream_previews,
                llm_hooks._stream_chunk_counts,
                "stream_preview",
            )
            assert sink.events == []
            _feed_chunks(
                "x",
                1,
                llm_hooks._stream_previews,
                llm_hooks._stream_chunk_counts,
                "stream_preview",
            )
        finally:
            llm_hooks._llm_operation_context.reset(token)
    assert len(sink.events) == 1
    event = sink.events[0]
    assert event.name == "operation.progress"
    assert event.operation_id == "call-1"
    assert event.scope_id == "candidate:a:investigation:r1"
    assert event.candidate_id == "a"
    assert event.data["kind"] == "llm"
    assert event.data["stream_preview"] == "x" * llm_hooks._STREAM_CHUNK_EMIT_EVERY


def test_preview_slides_to_the_last_max_chars_instead_of_growing_forever() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    with event_scope(run_id="run-1", scope_id="run", group=EventGroup.SYSTEM):
        token = llm_hooks._llm_operation_context.set("call-1")
        try:
            long_chunk = "y" * (llm_hooks._MAX_STREAM_PREVIEW_CHARS + 50)
            _feed_chunks(
                long_chunk,
                llm_hooks._STREAM_CHUNK_EMIT_EVERY,
                llm_hooks._stream_previews,
                llm_hooks._stream_chunk_counts,
                "stream_preview",
            )
        finally:
            llm_hooks._llm_operation_context.reset(token)
    assert len(sink.events[-1].data["stream_preview"]) == llm_hooks._MAX_STREAM_PREVIEW_CHARS


def test_thinking_chunks_use_a_distinct_buffer_and_data_key() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    with event_scope(run_id="run-1", scope_id="run", group=EventGroup.SYSTEM):
        token = llm_hooks._llm_operation_context.set("call-1")
        try:
            _feed_chunks(
                "t",
                llm_hooks._STREAM_CHUNK_EMIT_EVERY,
                llm_hooks._thinking_previews,
                llm_hooks._thinking_chunk_counts,
                "thinking_preview",
            )
        finally:
            llm_hooks._llm_operation_context.reset(token)
    assert "thinking_preview" in sink.events[-1].data
    assert "stream_preview" not in sink.events[-1].data


def test_clear_stream_buffers_drops_all_state_for_that_call() -> None:
    llm_hooks._stream_previews["call-1"] = "abc"
    llm_hooks._thinking_previews["call-1"] = "def"
    llm_hooks._stream_chunk_counts["call-1"] = 3
    llm_hooks._thinking_chunk_counts["call-1"] = 3
    llm_hooks._clear_stream_buffers("call-1")
    assert "call-1" not in llm_hooks._stream_previews
    assert "call-1" not in llm_hooks._thinking_previews
    assert "call-1" not in llm_hooks._stream_chunk_counts
    assert "call-1" not in llm_hooks._thinking_chunk_counts


def test_clear_stream_buffers_is_a_no_op_for_no_call_id() -> None:
    llm_hooks._clear_stream_buffers(None)


class _FakeLLM:
    def __init__(self, model: str, base_url: str) -> None:
        self.model = model
        self.base_url = base_url


def test_log_call_started_includes_model_and_base_url_for_the_summary_tab() -> None:
    # The TUI's Summary tab shows which model/endpoint is currently in use,
    # derived live from operation.started events rather than waiting for the
    # one-shot final report — so both fields must be on every LLM call's
    # start event, not just in the audit log.
    sink = _RecordingSink()
    configure_event_sink(sink)
    llm = _FakeLLM(model="gpt-4o", base_url="https://api.example.com/v1")
    with event_scope(run_id="run-1", scope_id="candidate:a", group=EventGroup.INITIAL):
        llm_hooks._log_call_started(llm)
    assert len(sink.events) == 1
    assert sink.events[0].data["model"] == "gpt-4o"
    assert sink.events[0].data["base_url"] == "https://api.example.com/v1"


def test_log_call_started_tolerates_an_llm_object_without_a_base_url() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)

    class _MinimalLLM:
        model = "gpt-4o"

    with event_scope(run_id="run-1", scope_id="candidate:a", group=EventGroup.INITIAL):
        llm_hooks._log_call_started(_MinimalLLM())
    assert sink.events[0].data["base_url"] == ""


def test_json_parser_patch_still_earns_its_place() -> None:
    # The patch was written for trailing text after a JSON object, which CrewAI
    # 1.15 now recovers from on its own. What still justifies it is an answer whose
    # first top-level value is not the schema-valid one — upstream resolves that
    # only by re-prompting the model. Measured against an unpatched converter, the
    # last two cases below raise there and pass here; that comparison is not
    # re-derived per run because unpatching is global state other tests share.
    from crewai.utilities import converter
    from pydantic import BaseModel

    class _Investigation(BaseModel):
        candidate_id: str
        conclusion: str

    valid = json.dumps({"candidate_id": "candidate-1", "conclusion": "supported"})
    # agent=None throughout: every one of these has to resolve without a model
    # call, because paying for one is exactly what the patch exists to avoid. The
    # first three are cases upstream already recovers from; the last two are the
    # ones it can only answer by re-prompting.
    answers = (
        f"{valid}\n\nThat completes the analysis.",
        f"Here is my answer:\n{valid}",
        f"```json\n{valid}\n```",
        f"{json.dumps({'unrelated': 1})}\n{valid}",
        f"{json.dumps({'candidate_id': 5})}\n{valid}",
    )

    llm_hooks._patch_crewai_json_parser()
    for raw in answers:
        parsed = converter.convert_to_model(raw, _Investigation, None, None, None)
        assert isinstance(parsed, _Investigation), raw
        assert parsed.candidate_id == "candidate-1"


def test_tool_failure_reasons_split_agent_errors_from_pipeline_limitations() -> None:
    # The report has to keep the two apart: a bad argument is the agent's mistake,
    # an unreachable MCP server is a limit on what this run could establish. Every
    # reason CrewAI can classify must land on one side or the other.
    from crewai.tools.tool_failure import ToolFailureReason

    mapping = llm_hooks._TOOL_FAILURE_DIAGNOSTIC_KINDS

    assert {reason.value for reason in ToolFailureReason} == set(mapping)
    assert set(mapping.values()) == {"agent_error", "pipeline_limitation"}
    assert mapping["invalid_input"] == "agent_error"
    assert mapping["mcp_error"] == "pipeline_limitation"


def test_tool_failure_event_records_a_typed_diagnostic() -> None:
    from crewai.events.event_bus import crewai_event_bus
    from crewai.events.types.tool_usage_events import ToolFailureDetectedEvent
    from crewai.tools.tool_failure import (
        ToolFailure,
        ToolFailurePolicy,
        ToolFailureReason,
    )

    llm_hooks.reset_tool_call_counter()
    llm_hooks.register_llm_logging_hooks()

    crewai_event_bus.emit(
        None,
        ToolFailureDetectedEvent(
            tool_name="get_pseudocode",
            tool_args={"role": "before"},
            policy=ToolFailurePolicy.WARN,
            failure=ToolFailure(
                message="BinQL server returned isError",
                reason=ToolFailureReason.MCP_ERROR,
                code="mcp_unavailable",
                retryable=True,
                details={},
            ),
        ),
    )
    crewai_event_bus.flush()

    diagnostics = llm_hooks.get_tool_diagnostics()
    assert len(diagnostics) == 1
    kind, code, message = diagnostics[0]
    assert kind == "pipeline_limitation"
    assert code == "mcp_unavailable"
    assert "get_pseudocode" in message
    assert "retryable" in message


def test_wrapped_call_arguments_names_values_a_later_crewai_release_may_reorder() -> None:
    # The emit wrappers read arguments by name out of whatever CrewAI passed,
    # so a caller may supply them positionally, by keyword, or omit the ones
    # with defaults entirely.
    def reference(self, response, call_type, usage=None, finish_reason=None) -> None:
        return None

    signature = inspect.signature(reference)

    positional = llm_hooks._wrapped_call_arguments(signature, ("self", "answer", "llm_call"), {})
    assert positional["response"] == "answer"
    assert positional["call_type"] == "llm_call"
    assert "usage" not in positional

    keyword = llm_hooks._wrapped_call_arguments(
        signature,
        ("self",),
        {"response": "answer", "call_type": "llm_call", "finish_reason": "stop"},
    )
    assert keyword["response"] == "answer"
    assert keyword["finish_reason"] == "stop"


def test_wrapped_call_arguments_falls_back_to_keywords_on_an_unbindable_call() -> None:
    # A signature mismatch must degrade the audit record, never the LLM call:
    # the wrapper still forwards to CrewAI unchanged.
    def reference(self, response) -> None:
        return None

    bound = llm_hooks._wrapped_call_arguments(
        inspect.signature(reference), ("self", "answer"), {"unexpected": 1},
    )
    assert bound == {"unexpected": 1}


def test_emit_wrappers_accept_any_argument_list_crewai_declares() -> None:
    # CrewAI owns the parameter list of the private _emit_call_* helpers and
    # extends it between minor releases: 1.15 added finish_reason/response_id to
    # the completed event and nine sampling parameters to the started event.
    # Wrappers that restate that list raise TypeError against a live endpoint
    # while every stubbed unit test still passes, so pin the property that makes
    # additions harmless — the wrappers take *args/**kwargs and forward as-is.
    from crewai.llms.base_llm import BaseLLM

    originals = {
        name: getattr(BaseLLM, name)
        for name in (
            "_emit_call_started_event",
            "_emit_call_completed_event",
            "_emit_call_failed_event",
        )
    }
    try:
        llm_hooks._patch_crewai_llm_emit()
        for name in originals:
            parameters = inspect.signature(getattr(BaseLLM, name)).parameters
            kinds = [parameter.kind for parameter in parameters.values()]
            assert inspect.Parameter.VAR_POSITIONAL in kinds, name
            assert inspect.Parameter.VAR_KEYWORD in kinds, name
    finally:
        for name, original in originals.items():
            setattr(BaseLLM, name, original)


class TestAuditSecrecy:
    """The audit holds whole prompts, tool output, and reasoning traces."""

    @pytest.mark.parametrize(
        ("raw", "expected_absent"),
        [
            ("Authorization: Bearer abc123def456xyz", "abc123def456xyz"),
            ("x-api-key: sk_live_9f8e7d6c5b4a3210", "sk_live_9f8e7d6c5b4a3210"),
            ("https://user:hunter2@api.example.com/v1", "hunter2"),
            ("client_secret=topsecretvalue&grant_type=x", "topsecretvalue"),
            ("https://api.example.com/v1?api_key=ABCDEF123456", "ABCDEF123456"),
        ],
    )
    def test_credentials_carried_in_free_text_are_removed(self, raw, expected_absent):
        """Each of these reaches the log by an ordinary route.

        A base URL with userinfo, an endpoint whose key rides in the query
        string, a gateway authenticating with ``x-api-key``, an OAuth exchange —
        none of which the earlier bearer-and-``sk-`` pair matched.
        """
        redacted = llm_hooks._redact_audit_string(raw)

        assert expected_absent not in redacted
        assert "REDACTED" in redacted

    def test_ordinary_text_is_left_alone(self):
        assert (
            llm_hooks._redact_audit_string("sub_22EF30 frees buf then reads it")
            == "sub_22EF30 frees buf then reads it"
        )

    @pytest.mark.parametrize(
        "field",
        ["x-api-key", "client_secret", "openai_api_key", "X-Api-Key"],
    )
    def test_a_credential_field_is_redacted_whatever_the_sdk_calls_it(self, field):
        """``api_key`` was redacted while these were written verbatim.

        They are the header and the OAuth field this project's own gateways
        actually use, so the spelling that got through was the common one.
        """
        redacted = llm_hooks._audit_value({field: "top-secret"})

        assert redacted[field] == "[REDACTED]"

    def test_an_ordinary_field_is_left_alone(self):
        assert llm_hooks._audit_value({"note": "sub_22EF30 frees buf"}) == {
            "note": "sub_22EF30 frees buf",
        }

    def test_the_audit_directory_and_files_are_owner_only(self, tmp_path):
        """Whole prompts and tool output were written world-readable."""
        llm_hooks.configure_audit(tmp_path)
        llm_hooks._write_audit("api.jsonl", "test", detail="x")

        audit_dir = tmp_path / "audit"
        assert audit_dir.stat().st_mode & 0o077 == 0
        assert (audit_dir / "api.jsonl").stat().st_mode & 0o077 == 0


def test_a_framework_failure_code_is_normalized_into_the_diagnostic_contract() -> None:
    """A tool failure must not be able to abort the run at report finalization.

    ``AnalysisDiagnostic.code`` is snake_case by contract, and CrewAI's
    ``ToolFailure.code`` is whatever the failing tool raised -- one measured run got
    ``"ValueError"``, which reached ``finalize_tool_provenance``, failed that pattern,
    and took the whole analysis down with it after every candidate had finished. The
    code is an external value, so it is converted at this boundary rather than trusted.
    """
    from crewai.events.event_bus import crewai_event_bus
    from crewai.events.types.tool_usage_events import ToolFailureDetectedEvent
    from crewai.tools.tool_failure import (
        ToolFailure,
        ToolFailurePolicy,
        ToolFailureReason,
    )

    from vdentify.schemas.models import AnalysisDiagnostic, DiagnosticCategory

    llm_hooks.reset_tool_call_counter()
    llm_hooks.register_llm_logging_hooks()

    crewai_event_bus.emit(
        None,
        ToolFailureDetectedEvent(
            tool_name="get_pseudocode",
            tool_args={"role": "before"},
            policy=ToolFailurePolicy.WARN,
            failure=ToolFailure(
                message="invalid literal for int() with base 16",
                reason=ToolFailureReason.EXCEPTION,
                code="ValueError",
                retryable=False,
                details={},
            ),
        ),
    )
    crewai_event_bus.flush()

    diagnostics = llm_hooks.get_tool_diagnostics()
    assert len(diagnostics) == 1
    category, code, message = diagnostics[0]
    assert code == "value_error"
    # The whole point: the tuple this returns has to construct.
    AnalysisDiagnostic(
        category=DiagnosticCategory(category),
        code=code,
        message=message,
    )


def test_a_framework_code_with_nothing_usable_falls_back_to_the_reason() -> None:
    """An unusable code still has to yield a contract-valid one."""
    assert llm_hooks._diagnostic_code("!!!", "mcp_error") == "mcp_error"
    assert llm_hooks._diagnostic_code("", "mcp_error") == "mcp_error"
    assert llm_hooks._diagnostic_code("HTTP-503 Retry", "mcp_error") == "http_503_retry"
    assert llm_hooks._diagnostic_code("503", "mcp_error") == "mcp_error"
