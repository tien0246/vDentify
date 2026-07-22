from __future__ import annotations

import pytest

from patchpoc.agents import llm_hooks
from patchpoc.runtime import (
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
            "hello", llm_hooks._stream_previews, llm_hooks._stream_chunk_counts, "stream_preview",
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
            "hello", llm_hooks._stream_previews, llm_hooks._stream_chunk_counts, "stream_preview",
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
                "x", 1, llm_hooks._stream_previews, llm_hooks._stream_chunk_counts, "stream_preview",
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
