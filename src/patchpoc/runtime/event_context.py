"""Thread- and task-local context for structured runtime events."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Iterator, NotRequired, TypedDict, Unpack

from patchpoc.runtime.events import EventGroup


@dataclass(frozen=True, slots=True)
class EventContext:
    """Metadata inherited by events emitted inside an analysis scope."""

    run_id: str | None = None
    scope_id: str | None = None
    parent_scope_id: str | None = None
    group: EventGroup | None = None
    candidate_id: str | None = None
    frontier_round: int | None = None
    analysis_round: int | None = None
    stage: str | None = None
    agent_role: str | None = None


class EventScopeFields(TypedDict):
    run_id: NotRequired[str | None]
    scope_id: NotRequired[str | None]
    parent_scope_id: NotRequired[str | None]
    group: NotRequired[EventGroup | None]
    candidate_id: NotRequired[str | None]
    frontier_round: NotRequired[int | None]
    analysis_round: NotRequired[int | None]
    stage: NotRequired[str | None]
    agent_role: NotRequired[str | None]


_EVENT_CONTEXT: ContextVar[EventContext] = ContextVar(
    "patchpoc_event_context", default=EventContext()
)


def current_event_context() -> EventContext:
    """Return the immutable context active in the current task or thread."""

    return _EVENT_CONTEXT.get()


@contextmanager
def event_scope(**fields: Unpack[EventScopeFields]) -> Iterator[EventContext]:
    """Temporarily overlay event metadata, preserving outer scope values."""

    current = current_event_context()
    if "scope_id" in fields and "parent_scope_id" not in fields:
        fields["parent_scope_id"] = current.scope_id
    context = replace(current, **fields)
    token = _EVENT_CONTEXT.set(context)
    try:
        yield context
    finally:
        _EVENT_CONTEXT.reset(token)
