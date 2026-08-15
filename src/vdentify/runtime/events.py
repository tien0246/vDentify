"""Validated, compact events emitted by structured vDentify runtimes."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = 1

EventName = Literal[
    "run.started",
    "run.phase",
    "run.completed",
    "run.failed",
    "run.cancelled",
    "scope.created",
    "scope.started",
    "scope.progress",
    "scope.completed",
    "scope.failed",
    "scope.skipped",
    "candidate.registered",
    "candidate.state",
    "candidate.cache_hit",
    "candidate.cache_miss",
    "operation.started",
    "operation.progress",
    "operation.completed",
    "operation.failed",
    "artifact.ready",
    "metrics.updated",
    "diagnostic.info",
    "diagnostic.warning",
    "diagnostic.error",
]


class EventGroup(StrEnum):
    """Top-level pipeline grouping used by the frontend."""

    PREPROCESSING = "preprocessing"
    SYSTEM = "system"
    INITIAL = "initial"
    FRONTIER = "frontier"
    REPORT = "report"
    FINALIZATION = "finalization"


class EventCategory(StrEnum):
    """Stable event category independent of a particular pipeline stage."""

    LIFECYCLE = "lifecycle"
    OPERATION = "operation"
    ARTIFACT = "artifact"
    METRIC = "metric"
    DIAGNOSTIC = "diagnostic"


class EventStatus(StrEnum):
    """Lifecycle state represented by an event."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    WARNING = "warning"


def utc_timestamp() -> str:
    """Return a protocol timestamp in canonical UTC form."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_scope_id(*parts: str | int) -> str:
    """Build a scope identifier from non-empty, colon-free components."""
    if not parts:
        msg = "a scope ID requires at least one component"
        raise ValueError(msg)
    normalized = [str(part).strip() for part in parts]
    if any(not part for part in normalized):
        msg = "scope ID components cannot be empty"
        raise ValueError(msg)
    if any(":" in part for part in normalized):
        msg = "scope ID components cannot contain ':'"
        raise ValueError(msg)
    return ":".join(normalized)


def _truncate_utf8(value: str, byte_limit: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= byte_limit:
        return value
    suffix = "…"
    prefix = encoded[: byte_limit - len(suffix.encode("utf-8"))]
    while prefix:
        try:
            return prefix.decode("utf-8") + suffix
        except UnicodeDecodeError:
            prefix = prefix[:-1]
    return suffix


_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def _plain_text(value: str) -> str:
    """Remove terminal control sequences from protocol-visible text."""
    return _ANSI_ESCAPE.sub("", value)


_PREVIEW_LIMITS = {
    "arguments_preview": 2 * 1024,
    "tool_arguments_preview": 2 * 1024,
    "result_preview": 4 * 1024,
    "tool_result_preview": 4 * 1024,
    "output_preview": 500,
    "llm_output_preview": 500,
}


def _truncate_previews(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                _truncate_utf8(_plain_text(item), _PREVIEW_LIMITS[key])
                if key in _PREVIEW_LIMITS and isinstance(item, str)
                else _truncate_previews(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_truncate_previews(item) for item in value]
    if isinstance(value, str):
        return _plain_text(value)
    return value


class EventEnvelope(BaseModel):
    """The sole wire-level event model for the structured runtime."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=True)

    schema_version: int = Field(default=SCHEMA_VERSION, ge=1)
    sequence: int = Field(default=0, ge=0)
    timestamp: str = Field(default_factory=utc_timestamp)
    run_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)
    parent_scope_id: str | None = None
    candidate_id: str | None = None
    group: EventGroup
    category: EventCategory
    name: EventName
    status: EventStatus
    message: str = ""
    operation_id: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            msg = "timestamp must be ISO 8601"
            raise ValueError(msg) from exc
        if parsed.tzinfo is None or parsed.utcoffset() != UTC.utcoffset(parsed):
            msg = "timestamp must use UTC"
            raise ValueError(msg)
        return parsed.astimezone(UTC).isoformat(timespec="milliseconds").replace(
            "+00:00", "Z",
        )

    @field_validator("message")
    @classmethod
    def _truncate_message(cls, value: str, info: Any) -> str:
        category = info.data.get("category")
        limit = 4 * 1024 if category == EventCategory.DIAGNOSTIC else 1024
        return _truncate_utf8(_plain_text(value), limit)

    @field_validator("data")
    @classmethod
    def _validate_data(cls, value: dict[str, Any]) -> dict[str, Any]:
        compact = _truncate_previews(value)
        try:
            json.dumps(compact, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            msg = "event data must be JSON serializable"
            raise ValueError(msg) from exc
        return cast("dict[str, Any]", compact)

    @model_validator(mode="after")
    def _validate_operation(self) -> EventEnvelope:
        is_operation = self.name.startswith("operation.")
        if is_operation and not self.operation_id:
            msg = "operation events require operation_id"
            raise ValueError(msg)
        if not is_operation and self.operation_id is not None:
            msg = "operation_id is only valid for operation events"
            raise ValueError(msg)
        if is_operation and self.data.get("kind") not in {
            "llm",
            "tool",
            "work_order",
            "checkpoint",
        }:
            msg = "operation events require a supported data.kind"
            raise ValueError(msg)
        expected_category = {
            "operation": EventCategory.OPERATION,
            "artifact": EventCategory.ARTIFACT,
            "metrics": EventCategory.METRIC,
            "diagnostic": EventCategory.DIAGNOSTIC,
        }.get(self.name.split(".", maxsplit=1)[0], EventCategory.LIFECYCLE)
        if self.category != expected_category:
            msg = f"{self.name} requires category {expected_category.value}"
            raise ValueError(msg)
        return self
