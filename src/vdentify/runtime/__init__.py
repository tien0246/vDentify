"""Structured runtime protocol and event infrastructure."""

from vdentify.runtime.event_context import EventContext, current_event_context, event_scope
from vdentify.runtime.event_sink import (
    CompositeEventSink,
    EventSink,
    JsonlEventSink,
    NullEventSink,
    StdoutEventSink,
    configure_event_sink,
    emit_event,
    get_event_sink,
    reset_event_sink,
)
from vdentify.runtime.events import (
    SCHEMA_VERSION,
    EventCategory,
    EventEnvelope,
    EventGroup,
    EventStatus,
    build_scope_id,
)
from vdentify.runtime.logging_bridge import install_scoped_logging_bridge

__all__ = [
    "SCHEMA_VERSION",
    "CompositeEventSink",
    "EventCategory",
    "EventContext",
    "EventEnvelope",
    "EventGroup",
    "EventSink",
    "EventStatus",
    "JsonlEventSink",
    "NullEventSink",
    "StdoutEventSink",
    "build_scope_id",
    "configure_event_sink",
    "current_event_context",
    "emit_event",
    "event_scope",
    "get_event_sink",
    "install_scoped_logging_bridge",
    "reset_event_sink",
]
