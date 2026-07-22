"""Bridge stdlib ``logging`` records into scoped structured events.

Every module already logs through the standard library
(``logging.getLogger(__name__)``). Rather than hand-instrument each call
site with ``emit_event``, this handler promotes any record reaching the
``patchpoc`` logger hierarchy into a ``diagnostic.*`` event tagged with
whatever scope is active on the current task/thread. Outside a structured
run (``current_event_context().run_id is None``, e.g. the classic CLI),
it is a silent no-op: stderr output is unaffected either way.
"""

from __future__ import annotations

import logging

from patchpoc.runtime.event_context import current_event_context
from patchpoc.runtime.event_sink import emit_event
from patchpoc.runtime.events import EventCategory, EventName, EventStatus

_BRIDGED_LOGGER_NAME = "patchpoc"


class ScopedEventLogHandler(logging.Handler):
    """Re-emit log records as diagnostic events scoped to the active context."""

    def emit(self, record: logging.LogRecord) -> None:
        context = current_event_context()
        if context.run_id is None or context.scope_id is None or context.group is None:
            return
        name: EventName
        status: EventStatus
        if record.levelno >= logging.ERROR:
            name, status = "diagnostic.error", EventStatus.FAILED
        elif record.levelno >= logging.WARNING:
            name, status = "diagnostic.warning", EventStatus.WARNING
        else:
            name, status = "diagnostic.info", EventStatus.COMPLETED
        try:
            message = self.format(record) if self.formatter else record.getMessage()
        except Exception:
            return
        try:
            emit_event(
                category=EventCategory.DIAGNOSTIC,
                name=name,
                status=status,
                message=message,
                data={"logger": record.name},
            )
        except Exception:
            return


def install_scoped_logging_bridge() -> None:
    """Attach the bridge once to the ``patchpoc`` logger hierarchy."""

    logger = logging.getLogger(_BRIDGED_LOGGER_NAME)
    if any(isinstance(handler, ScopedEventLogHandler) for handler in logger.handlers):
        return
    logger.addHandler(ScopedEventLogHandler())
