from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from pydantic import ValidationError

from patchpoc.runtime import (
    EventCategory,
    EventEnvelope,
    EventGroup,
    EventStatus,
    build_scope_id,
    current_event_context,
    event_scope,
)


def _event(**changes: object) -> EventEnvelope:
    values: dict[str, object] = {
        "run_id": "run-1",
        "scope_id": "preprocessing",
        "group": EventGroup.PREPROCESSING,
        "category": EventCategory.LIFECYCLE,
        "name": "scope.started",
        "status": EventStatus.RUNNING,
    }
    values.update(changes)
    return EventEnvelope.model_validate(values)


def test_event_validation_and_json_serialization() -> None:
    event = _event(data={"path": "input.bin", "count": 3})
    encoded = event.model_dump_json()

    assert json.loads(encoded)["data"] == {"path": "input.bin", "count": 3}
    assert event.timestamp.endswith("Z")

    with pytest.raises(ValidationError, match="JSON serializable"):
        _event(data={"bad": object()})
    with pytest.raises(ValidationError, match="operation events require operation_id"):
        _event(
            category=EventCategory.OPERATION,
            name="operation.started",
            data={"kind": "tool"},
        )
    with pytest.raises(ValidationError, match="requires category"):
        _event(name="diagnostic.info")


def test_event_truncates_messages_and_previews_by_utf8_size() -> None:
    event = _event(
        message="é" * 700,
        data={
            "arguments_preview": "a" * 3000,
            "result_preview": "b" * 5000,
            "llm_output_preview": "c" * 900,
        },
    )

    assert len(event.message.encode()) <= 1024
    assert len(event.data["arguments_preview"].encode()) <= 2048
    assert len(event.data["result_preview"].encode()) <= 4096
    assert len(event.data["llm_output_preview"].encode()) <= 500


def test_event_removes_ansi_from_protocol_text() -> None:
    event = _event(
        message="\x1b[31mfailed\x1b[0m",
        data={"result_preview": "\x1b[1mresult\x1b[0m"},
    )
    assert event.message == "failed"
    assert event.data["result_preview"] == "result"


def test_diagnostic_message_has_larger_limit() -> None:
    event = _event(
        category=EventCategory.DIAGNOSTIC,
        name="diagnostic.warning",
        status=EventStatus.WARNING,
        message="x" * 5000,
    )
    assert len(event.message.encode()) == 4096


def test_scope_context_nests_and_restores() -> None:
    assert current_event_context().run_id is None
    with event_scope(
        run_id="run-1", scope_id="candidate-selection", group=EventGroup.SYSTEM
    ):
        assert current_event_context().parent_scope_id is None
        with event_scope(scope_id="candidate:abc:investigation:r1", candidate_id="abc"):
            current = current_event_context()
            assert current.run_id == "run-1"
            assert current.parent_scope_id == "candidate-selection"
            assert current.candidate_id == "abc"
        assert current_event_context().scope_id == "candidate-selection"
    assert current_event_context().run_id is None


def test_context_is_isolated_between_threads() -> None:
    def inspect(candidate_id: str) -> tuple[str | None, str | None]:
        with event_scope(candidate_id=candidate_id, scope_id=f"candidate-{candidate_id}"):
            context = current_event_context()
            return context.candidate_id, context.parent_scope_id

    with event_scope(scope_id="parent"):
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(inspect, ("a", "b")))

    assert results == [("a", None), ("b", None)]
    assert current_event_context().scope_id is None


def test_scope_id_uses_one_generic_builder() -> None:
    assert build_scope_id("frontier", 2, "candidate", "abc", "classification", "r3") == (
        "frontier:2:candidate:abc:classification:r3"
    )
    with pytest.raises(ValueError):
        build_scope_id("candidate", "")
