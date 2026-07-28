from __future__ import annotations

import logging

import pytest

from vdentify.runtime import (
    EventEnvelope,
    EventGroup,
    EventSink,
    EventStatus,
    configure_event_sink,
    event_scope,
    install_scoped_logging_bridge,
    reset_event_sink,
)
from vdentify.runtime.logging_bridge import ScopedEventLogHandler

_LOGGER = logging.getLogger("vdentify.test_logging_bridge")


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
    yield
    reset_event_sink()
    bridged = logging.getLogger("vdentify")
    for handler in list(bridged.handlers):
        if isinstance(handler, ScopedEventLogHandler):
            bridged.removeHandler(handler)


def test_log_outside_any_scope_emits_nothing() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    install_scoped_logging_bridge()

    _LOGGER.info("no scope is active")

    assert sink.events == []


def test_log_inside_a_scope_is_promoted_to_a_scoped_diagnostic_event() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    install_scoped_logging_bridge()

    with event_scope(
        run_id="run-1",
        scope_id="candidate:abc:investigation:r1",
        group=EventGroup.INITIAL,
        candidate_id="abc",
    ):
        _LOGGER.warning("evidence round is running long")

    assert len(sink.events) == 1
    event = sink.events[0]
    assert event.scope_id == "candidate:abc:investigation:r1"
    assert event.candidate_id == "abc"
    assert event.name == "diagnostic.warning"
    assert event.status == EventStatus.WARNING
    assert event.message == "evidence round is running long"


def test_error_level_maps_to_diagnostic_error_with_failed_status() -> None:
    sink = _RecordingSink()
    configure_event_sink(sink)
    install_scoped_logging_bridge()

    with event_scope(run_id="run-1", scope_id="run", group=EventGroup.SYSTEM):
        _LOGGER.error("boom")

    assert len(sink.events) == 1
    assert sink.events[0].name == "diagnostic.error"
    assert sink.events[0].status == EventStatus.FAILED


def test_install_is_idempotent() -> None:
    install_scoped_logging_bridge()
    install_scoped_logging_bridge()

    bridge_handlers = [
        handler
        for handler in logging.getLogger("vdentify").handlers
        if isinstance(handler, ScopedEventLogHandler)
    ]
    assert len(bridge_handlers) == 1
