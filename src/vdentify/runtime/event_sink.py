"""Thread-safe NDJSON sinks for compact structured runtime events."""

from __future__ import annotations

import json
import sys
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from types import TracebackType
from typing import Any, Self, TextIO

from vdentify.runtime.event_context import current_event_context
from vdentify.runtime.events import (
    EventCategory,
    EventEnvelope,
    EventName,
    EventStatus,
)


class EventSink(ABC):
    """Destination for structured events."""

    @abstractmethod
    def emit(self, event: EventEnvelope) -> None:
        """Assign a sequence and write one complete event."""

    @abstractmethod
    def close(self) -> None:
        """Flush and release resources owned by the sink."""

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


class _SequencedEventSink(EventSink):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sequence = 0
        self._closed = False

    def emit(self, event: EventEnvelope) -> None:
        with self._lock:
            if self._closed:
                msg = "event sink is closed"
                raise RuntimeError(msg)
            self._sequence += 1
            sequenced = event.model_copy(update={"sequence": self._sequence})
            line = json.dumps(
                sequenced.model_dump(mode="json"),
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ) + "\n"
            self._write_serialized(line)

    @abstractmethod
    def _write_serialized(self, line: str) -> None:
        """Write and flush a serialized line while the sequencing lock is held."""

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._close_resource()
                self._closed = True

    def _close_resource(self) -> None:
        return None


class NullEventSink(_SequencedEventSink):
    """Discard structured events."""

    def _write_serialized(self, line: str) -> None:
        return None


class JsonlEventSink(_SequencedEventSink):
    """Append events to an explicitly named JSONL path."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._stream = self.path.open("a", encoding="utf-8")

    @classmethod
    def for_output(cls, output_dir: Path) -> JsonlEventSink:
        """Create the required ``<output>/audit/tui-events.jsonl`` sink."""
        return cls(output_dir / "audit" / "tui-events.jsonl")

    def _write_serialized(self, line: str) -> None:
        self._stream.write(line)
        self._stream.flush()

    def _close_resource(self) -> None:
        self._stream.close()


class StdoutEventSink(_SequencedEventSink):
    """Write protocol-only NDJSON to stdout or another text stream."""

    def __init__(self, stream: TextIO | None = None) -> None:
        super().__init__()
        self._stream = stream if stream is not None else sys.stdout

    def _write_serialized(self, line: str) -> None:
        self._stream.write(line)
        self._stream.flush()

    def _close_resource(self) -> None:
        self._stream.flush()


class CompositeEventSink(_SequencedEventSink):
    """Fan each event out with one shared sequence to multiple sinks."""

    def __init__(self, *sinks: EventSink) -> None:
        if not sinks:
            msg = "a composite event sink requires at least one sink"
            raise ValueError(msg)
        if any(not isinstance(sink, _SequencedEventSink) for sink in sinks):
            msg = "composite children must be built-in sequenced event sinks"
            raise TypeError(msg)
        super().__init__()
        self._sinks = sinks

    def _write_serialized(self, line: str) -> None:
        for sink in self._sinks:
            assert isinstance(sink, _SequencedEventSink)
            with sink._lock:
                if sink._closed:
                    msg = "composite child event sink is closed"
                    raise RuntimeError(msg)
                sink._write_serialized(line)

    def _close_resource(self) -> None:
        for sink in self._sinks:
            sink.close()


_SINK_LOCK = threading.Lock()
_EVENT_SINK: EventSink = NullEventSink()
_SINK_CONFIGURED = False


def configure_event_sink(sink: EventSink) -> None:
    """Configure the process sink once for an analysis run."""
    global _EVENT_SINK, _SINK_CONFIGURED
    with _SINK_LOCK:
        if _SINK_CONFIGURED:
            msg = "event sink is already configured"
            raise RuntimeError(msg)
        _EVENT_SINK = sink
        _SINK_CONFIGURED = True


def get_event_sink() -> EventSink:
    """Return the configured sink, or a no-op sink before configuration."""
    with _SINK_LOCK:
        return _EVENT_SINK


def reset_event_sink() -> None:
    """Close the current sink and restore a fresh no-op sink."""
    global _EVENT_SINK, _SINK_CONFIGURED
    with _SINK_LOCK:
        _EVENT_SINK.close()
        _EVENT_SINK = NullEventSink()
        _SINK_CONFIGURED = False


def emit_event(
    *,
    category: EventCategory,
    name: EventName,
    status: EventStatus,
    message: str = "",
    operation_id: str | None = None,
    data: dict[str, Any] | None = None,
) -> EventEnvelope:
    """Build an event from the active context and send it to the global sink."""
    context = current_event_context()
    if context.run_id is None or context.scope_id is None or context.group is None:
        msg = "run_id, scope_id, and group are required to emit an event"
        raise RuntimeError(msg)
    event = EventEnvelope(
        run_id=context.run_id,
        scope_id=context.scope_id,
        parent_scope_id=context.parent_scope_id,
        candidate_id=context.candidate_id,
        group=context.group,
        category=category,
        name=name,
        status=status,
        message=message,
        operation_id=operation_id,
        data=data or {},
    )
    get_event_sink().emit(event)
    return event

