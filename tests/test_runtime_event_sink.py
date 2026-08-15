from __future__ import annotations

import io
import json
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

import pytest

from vdentify.runtime import (
    CompositeEventSink,
    EventCategory,
    EventEnvelope,
    EventGroup,
    EventStatus,
    JsonlEventSink,
    NullEventSink,
    StdoutEventSink,
    configure_event_sink,
    get_event_sink,
    reset_event_sink,
)

if TYPE_CHECKING:
    from pathlib import Path


def _event(index: int) -> EventEnvelope:
    return EventEnvelope(
        run_id="run-1",
        scope_id="preprocessing",
        group=EventGroup.PREPROCESSING,
        category=EventCategory.LIFECYCLE,
        name="scope.progress",
        status=EventStatus.RUNNING,
        message=f"event {index}",
        data={"index": index},
    )


@pytest.fixture(autouse=True)
def _clean_global_sink() -> None:
    reset_event_sink()
    yield
    reset_event_sink()


def test_concurrent_jsonl_writes_are_complete_and_monotonic(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    sink = JsonlEventSink(path)
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda index: sink.emit(_event(index)), range(100)))
    sink.close()

    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(records) == 100
    assert [record["sequence"] for record in records] == list(range(1, 101))
    assert {record["data"]["index"] for record in records} == set(range(100))


def test_composite_sink_uses_same_sequence_for_every_destination(tmp_path: Path) -> None:
    stream = io.StringIO()
    jsonl = JsonlEventSink(tmp_path / "audit" / "tui-events.jsonl")
    sink = CompositeEventSink(jsonl, StdoutEventSink(stream))
    sink.emit(_event(1))
    sink.emit(_event(2))
    sink.close()

    stdout_records = [json.loads(line) for line in stream.getvalue().splitlines()]
    file_records = [
        json.loads(line)
        for line in (tmp_path / "audit" / "tui-events.jsonl").read_text().splitlines()
    ]
    assert stdout_records == file_records
    assert [record["sequence"] for record in file_records] == [1, 2]


def test_jsonl_sink_appends(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    first = JsonlEventSink(path)
    first.emit(_event(1))
    first.close()
    second = JsonlEventSink(path)
    second.emit(_event(2))
    second.close()

    assert [json.loads(line)["data"]["index"] for line in path.read_text().splitlines()] == [
        1,
        2,
    ]


def test_stdout_sink_emits_ndjson() -> None:
    stream = io.StringIO()
    sink = StdoutEventSink(stream)
    sink.emit(_event(1))
    sink.emit(_event(2))

    assert [json.loads(line)["sequence"] for line in stream.getvalue().splitlines()] == [1, 2]


def test_global_sink_configures_once_and_resets() -> None:
    configured = NullEventSink()
    configure_event_sink(configured)
    assert get_event_sink() is configured
    with pytest.raises(RuntimeError, match="already configured"):
        configure_event_sink(NullEventSink())

    reset_event_sink()
    assert isinstance(get_event_sink(), NullEventSink)
    configure_event_sink(NullEventSink())
