"""Audit, usage, provenance, and structured events for CrewAI activity.

All agent progress output (agent transitions, LLM call timing, tool dispatches)
is driven by the CrewAI event bus rather than global LLM hooks.  This avoids
interfering with CrewAI's internal execution pipeline — global after_llm_call
hooks trigger ``_setup_after_llm_call_hooks`` which stringifies tool call lists,
breaking the executor's tool detection.

Event sources used:
• ``AgentExecutionStartedEvent``  — agent transition display
• ``LLMCallStartedEvent``        — LLM call start + timing
• ``LLMCallCompletedEvent``      — LLM call completion + response classification
• ``ToolUsageStarted/Finished/ErrorEvent`` — tool execution tracking

Call ``register_llm_logging_hooks()`` before ``crew.kickoff()``.
"""

from __future__ import annotations

import inspect
import json
import logging
import os
import re
import textwrap
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vdentify.runtime import (
    EventCategory,
    EventStatus,
    current_event_context,
    emit_event,
)

logger = logging.getLogger("vdentify.llm")


def _extract_preview(text: str, max_len: int = 100) -> str:
    """Extract a meaningful preview from an LLM response string.

    Strips markdown fences, JSON braces, and common boilerplate to surface
    the actual content the model produced.
    """
    s = text.strip()

    # Try to extract a meaningful field from JSON responses. An answer that only
    # starts like an object is expected — a truncated stream, a prose preamble —
    # so a decode failure falls through to the line-based preview below. The dict
    # check keeps that the only failure this has to tolerate.
    if s.startswith("{"):
        try:
            obj, _ = json.JSONDecoder().raw_decode(s)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            # Look for common summary fields
            for key in ("executive_summary", "summary", "description",
                        "analysis", "root_cause", "vulnerability_type"):
                val = obj.get(key)
                if isinstance(val, str) and len(val) > 10:
                    return textwrap.shorten(val, max_len)
            # Fall back to first string value
            for val in obj.values():
                if isinstance(val, str) and len(val) > 10:
                    return textwrap.shorten(val, max_len)

    # Strip markdown code fences
    for fence in ("```json", "```", "~~~"):
        s = s.replace(fence, "")

    # Clean up and return first meaningful line
    for raw_line in s.splitlines():
        line = raw_line.strip().strip("#").strip()
        if len(line) > 10:
            return textwrap.shorten(line, max_len)

    return textwrap.shorten(s, max_len) if s else ""


def _format_tool_args(args: Any, max_len: int = 200) -> str:
    """Format tool arguments into a compact display string."""
    if not args:
        return ""
    if isinstance(args, str):
        return textwrap.shorten(args.replace("\n", " "), max_len)
    if isinstance(args, dict):
        parts: list[str] = []
        for k, v in args.items():
            sv = str(v).replace("\n", " ")
            if len(sv) > 60:
                sv = sv[:57] + "…"
            parts.append(f"{k}={sv}")
        return textwrap.shorten(", ".join(parts), max_len)
    return textwrap.shorten(str(args).replace("\n", " "), max_len)


def _format_tool_result(output: Any, max_len: int = 300) -> str:
    """Format tool output into a compact multi-line display string."""
    if output is None:
        return ""
    s = str(output).strip()
    if not s:
        return ""
    # Truncate very long results
    if len(s) > max_len:
        s = s[:max_len] + f"… (+{len(str(output)) - max_len} chars)"
    return s


# ── State ───────────────────────────────────────────────────────────────────

# Track timing per LLM call (keyed by call_id)
_call_starts: dict[str, float] = {}

# Live streaming state, keyed by call_id. Cleared when the call completes or
# fails so long-running crews don't accumulate stale buffers.
_MAX_STREAM_PREVIEW_CHARS = 800
_STREAM_CHUNK_EMIT_EVERY = 8
_stream_previews: dict[str, str] = {}
_thinking_previews: dict[str, str] = {}
_stream_chunk_counts: dict[str, int] = {}
_thinking_chunk_counts: dict[str, int] = {}
_stream_lock = threading.Lock()

# Global counter of tool calls made by agents during a crew run.
# Reset before each crew.kickoff() via reset_tool_call_counter().
_agent_tool_call_count: int = 0
_verified_direct_edges: set[tuple[str, str, str, str, str]] = set()
_value_flow_paths: set[tuple[str, str, str, str, str]] = set()
_tool_diagnostics: list[tuple[str, str, str]] = []
_tool_state_lock = threading.Lock()


@dataclass
class LLMUsageSummary:
    """Process-local usage recorded from every completed LLM call."""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_prompt_tokens: int = 0
    reasoning_tokens: int = 0
    failed_calls: int = 0


_llm_usage = LLMUsageSummary()
_llm_usage_lock = threading.Lock()


@dataclass
class ToolTrace:
    """Evidence and usage emitted by one candidate execution context."""

    tool_calls: int = 0
    records: list[Any] = field(default_factory=list)
    """Every tool call this context made, as ``ToolEvidence``.

    The analyst calls the BinQL tools itself, so this transcript is the pipeline's
    only record of what evidence the round actually obtained. It is what later
    rounds are shown, what provenance is attributed to, and what a checkpoint
    restores. Typed as ``Any`` because this module is imported by the event bus
    during CrewAI startup and must not pull the schema package in with it; every
    element is a :class:`vdentify.schemas.models.ToolEvidence`.
    """
    verified_direct_edges: set[tuple[str, str, str, str, str]] = field(
        default_factory=set,
    )
    value_flow_paths: set[tuple[str, str, str, str, str]] = field(default_factory=set)
    diagnostics: list[tuple[str, str, str]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

# Module-level singleton — keeps bus subscriptions alive for the process lifetime
_event_logger: _EventLogger | None = None
_framework_patched = False
_logging_filter_installed = False
_audit_dir: Path | None = None
_audit_run_id = ""
_audit_lock = threading.Lock()
_audit_context: ContextVar[dict[str, str] | None] = ContextVar(
    "vdentify_audit_context",
    default=None,
)
_tool_trace_context: ContextVar[ToolTrace | None] = ContextVar(
    "vdentify_tool_trace_context",
    default=None,
)
_llm_operation_context: ContextVar[str | None] = ContextVar(
    "vdentify_llm_operation_context",
    default=None,
)


def configure_audit(output_dir: Path) -> None:
    """Configure append-only local API and tool audit logs for one analysis run.

    The audit holds whole prompts, tool arguments, tool output, responses, and
    reasoning traces — the most sensitive material the run touches, including
    anything the analysed binary contains. It was created with the process
    umask, which on a normal account means world-readable, so every other user
    on the machine could read it. The directory and the files are restricted to
    the owner instead; redaction stays a second line of defence rather than the
    only one.
    """
    global _audit_dir, _audit_run_id
    _audit_dir = output_dir.resolve() / "audit"
    _audit_dir.mkdir(parents=True, exist_ok=True)
    # An existing directory keeps whatever mode it had, so it is set either way.
    _audit_dir.chmod(0o700)
    _audit_run_id = uuid.uuid4().hex
    reset_llm_usage_summary()


@contextmanager
def audit_scope(**context: str):
    """Attach stable stage and candidate metadata to nested LLM/tool calls."""
    current = dict(_audit_context.get() or {})
    current.update({key: value for key, value in context.items() if value})
    token = _audit_context.set(current)
    try:
        yield
    finally:
        _audit_context.reset(token)


@contextmanager
def capture_tool_trace():
    """Capture tool usage and provenance without sharing it across workers."""
    trace = ToolTrace()
    token = _tool_trace_context.set(trace)
    try:
        yield trace
    finally:
        _tool_trace_context.reset(token)


#: Credential shapes that appear in free text rather than as their own field.
#: A bearer header and an ``sk-`` key were covered; the rest were not, and each
#: reaches the log by an ordinary route — a base URL with userinfo, an endpoint
#: whose key rides in the query string, a gateway that authenticates with
#: ``x-api-key`` instead of ``Authorization``, an OAuth exchange.
_AUDIT_STRING_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic)\s+)[^\s\"']+",
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(x-api-key|api[-_]?key|client[-_]?secret|access[-_]?token"
            r"|refresh[-_]?token|password)"
            r"([\"']?\s*[:=]\s*[\"']?)[^\s\"',}&]+",
        ),
        r"\1\2[REDACTED]",
    ),
    # userinfo in a URL: scheme://user:secret@host
    (
        re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@\"']+:[^\s/@\"']+@"),
        r"\1[REDACTED]@",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
)


def _redact_audit_string(value: str) -> str:
    for pattern, replacement in _AUDIT_STRING_REDACTIONS:
        value = pattern.sub(replacement, value)
    return value


#: Field names whose value is a credential. The suffix rule beside this covers
#: vendor-prefixed spellings (``x_api_key``, ``openai_api_key``) without needing
#: one entry per SDK.
_AUDIT_SECRET_KEYS = frozenset({
    "api_key",
    "apikey",
    "authorization",
    "password",
    "secret",
    "access_token",
    "refresh_token",
    "client_secret",
    "x_api_key",
    "token",
    "session_key",
})


def _audit_value(value: Any) -> Any:
    """Convert an external event payload to JSON-safe data while redacting secrets."""
    if value is None or type(value) in {bool, int, float}:
        return value
    if type(value) is str:
        return _redact_audit_string(value)
    if type(value) in {list, tuple}:
        return [_audit_value(item) for item in value]
    if type(value) is dict:
        redacted = {}
        for key, item in value.items():
            key_text = str(key)
            normalized = key_text.lower().replace("-", "_")
            # A field is a credential by what it holds, not by which spelling a
            # given SDK chose. ``api_key`` was redacted while ``x-api-key`` --
            # normalized to ``x_api_key`` -- and ``client_secret`` were written
            # to the audit verbatim, and those are the header and the OAuth field
            # this project's own gateways actually use.
            if normalized in _AUDIT_SECRET_KEYS or normalized.endswith(
                ("_api_key", "_secret", "_token", "_password"),
            ):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = _audit_value(item)
        return redacted
    return _redact_audit_string(str(value))


def _write_audit(filename: str, event: str, **payload: Any) -> None:
    if _audit_dir is None:
        return
    safe_payload = _audit_value(payload)
    if type(safe_payload) is not dict:
        msg = "audit payload must serialize to an object"
        raise TypeError(msg)
    record = {
        "run_id": _audit_run_id,
        "timestamp": time.time(),
        "event": event,
        **(_audit_context.get() or {}),
        **safe_payload,
    }
    encoded = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
    path = _audit_dir / filename
    with _audit_lock:
        # Created owner-only. Opening first and chmod-ing after would leave the
        # file world-readable for the width of the first write.
        existed = path.exists()
        with path.open("a", encoding="utf-8") as stream:
            if not existed:
                os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
            stream.write("\n")


def reset_tool_call_counter() -> None:
    """Reset the tool-call counter to 0 (call before crew.kickoff)."""
    global _agent_tool_call_count
    with _tool_state_lock:
        _agent_tool_call_count = 0
        _verified_direct_edges.clear()
        _value_flow_paths.clear()
        _tool_diagnostics.clear()


def reset_llm_usage_summary() -> None:
    """Reset LLM usage before starting a new top-level analysis run."""
    global _llm_usage
    with _llm_usage_lock:
        _llm_usage = LLMUsageSummary()


def get_llm_usage_summary() -> dict[str, int]:
    """Return usage for all completed calls, including failed conversion retries."""
    with _llm_usage_lock:
        return {
            "calls": _llm_usage.calls,
            "prompt_tokens": _llm_usage.prompt_tokens,
            "completion_tokens": _llm_usage.completion_tokens,
            "total_tokens": _llm_usage.total_tokens,
            "cached_prompt_tokens": _llm_usage.cached_prompt_tokens,
            "reasoning_tokens": _llm_usage.reasoning_tokens,
            # A call that failed and was retried by the framework. Counted
            # separately from `calls`, which records completions.
            "failed_calls": _llm_usage.failed_calls,
        }


def _record_llm_usage(usage: Any) -> None:
    if type(usage) is not dict:
        return
    prompt_tokens = usage.get("prompt_tokens", 0) or usage.get("input_tokens", 0) or 0
    completion_tokens = (
        usage.get("completion_tokens", 0) or usage.get("output_tokens", 0) or 0
    )
    with _llm_usage_lock:
        _llm_usage.calls += 1
        _llm_usage.prompt_tokens += int(prompt_tokens)
        _llm_usage.completion_tokens += int(completion_tokens)
        _llm_usage.total_tokens += int(
            usage.get("total_tokens", 0) or prompt_tokens + completion_tokens,
        )
        _llm_usage.cached_prompt_tokens += int(
            usage.get("cached_prompt_tokens", 0) or 0,
        )
        _llm_usage.reasoning_tokens += int(usage.get("reasoning_tokens", 0) or 0)


def get_tool_call_count() -> int:
    """Return the number of tool calls agents made since the last reset."""
    with _tool_state_lock:
        return _agent_tool_call_count


def get_verified_direct_edges() -> frozenset[tuple[str, str, str, str, str]]:
    """Return direct call edges observed from bounded verification tools."""
    with _tool_state_lock:
        return frozenset(_verified_direct_edges)


def get_value_flow_paths() -> frozenset[tuple[str, str, str, str, str]]:
    """Return exact local source/sink paths with successful value-flow evidence."""
    with _tool_state_lock:
        return frozenset(_value_flow_paths)


def get_tool_diagnostics() -> tuple[tuple[str, str, str], ...]:
    """Return deterministic diagnostics collected from invalid tool arguments."""
    with _tool_state_lock:
        return tuple(_tool_diagnostics)


_TOOL_FAILURE_DIAGNOSTIC_KINDS: dict[str, str] = {
    # The agent asked for something the tool contract does not offer.
    "invalid_input": "agent_error",
    "unknown_tool": "agent_error",
    "usage_limit": "agent_error",
    # The tool or the server behind it could not answer.
    "mcp_error": "pipeline_limitation",
    "exception": "pipeline_limitation",
    "tool_reported": "pipeline_limitation",
}
"""Split CrewAI's typed failure reasons the way the report has to read them.

AGENTS.md requires agent output errors and pipeline limitations to stay
distinguishable, and until 1.15 the only signal was prose in a
``ToolUsageErrorEvent``. ``ToolFailureDetectedEvent`` carries a ``ToolFailure``
whose ``reason`` already draws that line, so the classification is read from the
framework rather than pattern-matched out of an error string.
"""


def _diagnostic_code(code: str | None, reason: str) -> str:
    """Convert a framework-supplied failure code into the report's own contract.

    ``AnalysisDiagnostic.code`` is snake_case by contract, and this is an external
    boundary: ``ToolFailure.code`` is whatever the failing tool raised, so CrewAI hands
    over values like ``"ValueError"``. One measured run carried that straight into
    ``finalize_tool_provenance``, where it failed the field pattern and raised — after
    every candidate had already finished, so the analysis was complete and the run still
    exited with nothing. The code is descriptive text in a report field, not a decision
    the pipeline reads, so converting it is enough; ``reason`` is the fallback because
    CrewAI's own classification is always a valid code.
    """
    # Split CamelCase first: these codes are usually exception class names, and lowering
    # ``ValueError`` in one step gives ``valueerror``. The second alternative keeps an
    # acronym prefix readable, so ``JSONDecodeError`` becomes ``json_decode_error``.
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", code or "")
    normalized = re.sub(r"[^a-z0-9]+", "_", spaced.lower()).strip("_")
    # A code that begins with a digit cannot satisfy the pattern, and stripping the
    # digits would rename the failure rather than describe it.
    if not normalized or not normalized[0].isalpha():
        return reason
    return normalized


def _record_diagnostic(diagnostic: tuple[str, str, str]) -> None:
    with _tool_state_lock:
        if diagnostic not in _tool_diagnostics:
            _tool_diagnostics.append(diagnostic)
    if trace := _tool_trace_context.get():
        with trace.lock:
            if diagnostic not in trace.diagnostics:
                trace.diagnostics.append(diagnostic)


def _record_direct_edge(edge: tuple[str, str, str, str, str]) -> None:
    with _tool_state_lock:
        _verified_direct_edges.add(edge)
    if trace := _tool_trace_context.get():
        with trace.lock:
            trace.verified_direct_edges.add(edge)


def _record_value_flow(value_flow: tuple[str, str, str, str, str]) -> None:
    with _tool_state_lock:
        _value_flow_paths.add(value_flow)
    if trace := _tool_trace_context.get():
        with trace.lock:
            trace.value_flow_paths.add(value_flow)


def _record_invalid_input_role(tool_name: str, tool_args: dict | str) -> None:
    """Record model-supplied roles outside the BinQL tool contract."""
    if tool_name not in {
        "get_pseudocode",
        "get_address_references",
        "read_memory",
        "get_function_types",
        "get_microcode_slice",
        "get_callers",
        "get_callees",
        "list_local_def_use_edges",
        "check_local_microcode_def_use",
        "verify_call_chain",
    }:
        return
    match tool_args:
        case str() as encoded_args:
            try:
                decoded_args = json.loads(encoded_args)
            except json.JSONDecodeError:
                return
            if type(decoded_args) is not dict:
                return
            args = decoded_args
        case dict() as args:
            pass
    role = args.get("role")
    if role in {"before", "after"}:
        return
    diagnostic = (
        "agent_error",
        "invalid_input_role",
        (
            f"The agent called {tool_name} with role={role!r}; "
            "the allowed values are 'before' and 'after'."
        ),
    )
    _record_diagnostic(diagnostic)


def _record_tool_evidence(
    tool_name: str,
    tool_args: dict | str,
    output: Any,
) -> None:
    """Add one completed tool call to the active candidate's transcript.

    Only inside a candidate context. A tool call made outside one belongs to no
    candidate, so there is nothing to attribute it to.
    """
    trace = _tool_trace_context.get()
    if trace is None:
        return
    if tool_name in {"invoke_function", "load_analysis_procedure"}:
        # Structured task output and methodology are not binary evidence.
        return
    from vdentify.schemas.models import ToolEvidence

    match tool_args:
        case dict() as arguments:
            pass
        case str() as encoded_args:
            try:
                decoded_args = json.loads(encoded_args)
            except json.JSONDecodeError:
                arguments = {"raw": encoded_args}
            else:
                arguments = (
                    decoded_args if type(decoded_args) is dict else {"raw": encoded_args}
                )
        case _:
            arguments = {}

    # A tool that answered in something other than JSON still happened, and the
    # round still spent an iteration on it. Recording the raw text keeps the
    # transcript complete and lets the failure reach the report as a pipeline
    # limitation rather than vanishing.
    from vdentify.tools.codeql_builder import parse_json_payload

    try:
        payload = parse_json_payload(output)
    except (TypeError, ValueError, json.JSONDecodeError):
        payload = {
            "status": "failure",
            "error": "tool output was not a JSON payload",
            "raw": _format_tool_result(output, max_len=2000),
        }

    rendered_output = _format_tool_result(output, max_len=2000)
    if re.search(r"\btool\b.{0,100}\bnot found\b", rendered_output, re.IGNORECASE):
        _record_diagnostic(
            (
                "agent_error",
                "unknown_tool_call",
                (
                    f"The agent attempted unavailable tool {tool_name!r}; the call "
                    "is retained in the audit log but is not static binary evidence."
                ),
            ),
        )
        return

    record = ToolEvidence(
        tool_name=tool_name,
        arguments=arguments,
        payload=payload,
    )
    with trace.lock:
        trace.records.append(record)


def _record_verified_direct_edges(tool_name: str, output: Any) -> None:
    """Record direct edges from the bounded CodeQL edge-verification tool."""
    if not tool_name.endswith("verify_call_chain"):
        return

    match output:
        case str() as encoded_output:
            try:
                payload = json.loads(encoded_output)
            except json.JSONDecodeError:
                return
        case dict() as payload:
            pass
        case _:
            return

    if payload.get("status") != "success":
        return
    role = payload.get("role")
    if role not in {"before", "after"}:
        return
    for edge in payload.get("edges", []):
        match edge:
            case {
                "caller": str() as caller,
                "caller_address": str() as caller_address,
                "callee": str() as callee,
                "callee_address": str() as callee_address,
                "verified": True,
            }:
                _record_direct_edge(
                    (role, caller, caller_address, callee, callee_address),
                )


def _record_value_flow_evidence(tool_name: str, output: Any) -> None:
    if not tool_name.endswith("check_local_microcode_def_use"):
        return
    match output:
        case str() as encoded_output:
            try:
                payload = json.loads(encoded_output)
            except json.JSONDecodeError:
                return
        case dict() as payload:
            pass
        case _:
            return
    match payload:
        case {
            "status": "success",
            "role": str() as role,
            "function_name": str() as function_name,
            "function_address": str() as function_address,
            "source_instruction_address": str() as source_instruction_address,
            "sink_instruction_address": str() as sink_instruction_address,
            "edges": [_, *_],
        }:
            _record_value_flow(
                (
                    role,
                    function_name,
                    function_address,
                    source_instruction_address,
                    sink_instruction_address,
                ),
            )


def _events_enabled() -> bool:
    """Return whether the current thread has a complete structured context."""
    context = current_event_context()
    return bool(context.run_id and context.scope_id and context.group)


def _emit_stream_progress(
    chunk: str,
    previews: dict[str, str],
    chunk_counts: dict[str, int],
    data_key: str,
) -> None:
    """Accumulate one streaming chunk and, throttled, emit its live preview.

    Shared by the token-stream and thinking-stream handlers; only the
    buffer, counter, and event data key differ between the two. The
    preview is a sliding window of the last `_MAX_STREAM_PREVIEW_CHARS`
    characters seen so far, not the full response — the audit JSONL
    (llm-calls.jsonl) remains the authoritative full-content record once
    the call completes; this is only a live "typing" preview.
    """
    call_key = _llm_operation_context.get()
    if not call_key or not _events_enabled():
        return
    with _stream_lock:
        preview = (previews.get(call_key, "") + chunk)[-_MAX_STREAM_PREVIEW_CHARS:]
        previews[call_key] = preview
        count = chunk_counts.get(call_key, 0) + 1
        chunk_counts[call_key] = count
        if count % _STREAM_CHUNK_EMIT_EVERY != 0:
            return
    emit_event(
        category=EventCategory.OPERATION,
        name="operation.progress",
        status=EventStatus.RUNNING,
        operation_id=call_key,
        message="Streaming response",
        data={"kind": "llm", data_key: preview},
    )


def _clear_stream_buffers(call_key: str | None) -> None:
    """Drop live-streaming state once a call completes or fails."""
    if call_key is None:
        return
    with _stream_lock:
        _stream_previews.pop(call_key, None)
        _thinking_previews.pop(call_key, None)
        _stream_chunk_counts.pop(call_key, None)
        _thinking_chunk_counts.pop(call_key, None)


# ── Event bus listener ──────────────────────────────────────────────────────

class _EventLogger:
    """Subscribes to CrewAI event bus for all agent activity logging.

    Replaces the previous approach of global LLM hooks (which interfered with
    tool call execution) with event-driven listeners that are purely observational.
    """

    def __init__(self) -> None:
        from crewai.events.event_bus import crewai_event_bus
        from crewai.events.types.agent_events import (
            AgentExecutionStartedEvent,
        )
        from crewai.events.types.llm_events import (
            LLMStreamChunkEvent,
            LLMThinkingChunkEvent,
        )
        from crewai.events.types.tool_usage_events import (
            ToolFailureDetectedEvent,
            ToolUsageErrorEvent,
            ToolUsageFinishedEvent,
            ToolUsageStartedEvent,
        )

        # ── Agent transitions ───────────────────────────────────────────

        @crewai_event_bus.on(AgentExecutionStartedEvent)
        def on_agent_started(_source: Any, event: AgentExecutionStartedEvent) -> None:
            try:
                _on_agent_started(event)
            except Exception:
                logger.debug("on_agent_started handler error", exc_info=True)

        def _on_agent_started(event: AgentExecutionStartedEvent) -> None:
            agent_role = getattr(event.agent, "role", None)
            if not agent_role:
                return
            # Structured events reach a sink only under the TUI entrypoint, which
            # is the one that calls configure_event_sink; a plain CLI run holds a
            # NullEventSink, so this transition was observable in one mode and
            # invisible in the other. Which agent a stage is running in is the
            # coarsest thing a reader needs to follow a multi-stage pipeline, so
            # it is logged unconditionally and emitted when a sink exists.
            logger.info("Agent started: %s", agent_role)
            if _events_enabled():
                emit_event(
                    category=EventCategory.DIAGNOSTIC,
                    name="diagnostic.info",
                    status=EventStatus.RUNNING,
                    message=f"Agent started: {agent_role}",
                    data={"agent_role": agent_role},
                )

        # LLM start, completion and failure are recorded by the synchronous
        # patches, which are the only place a call's operation ID and audit
        # payload are paired. Subscribing here as well registered three handlers
        # that did nothing but cost a dispatch, and one of them made the bus
        # report "Event pairing mismatch. 'llm_call_failed' closed" on every
        # failure — an observation about the empty subscriber, not about the run.

        # ── LLM streaming / thinking chunks ────────────────────────────

        @crewai_event_bus.on(LLMStreamChunkEvent)
        def on_stream_chunk(_source: Any, event: LLMStreamChunkEvent) -> None:
            try:
                _on_stream_chunk(event)
            except Exception:
                # Best-effort: a dropped preview must not fail the LLM call. Logged
                # at debug because chunks arrive per token, so a warning per chunk
                # would bury the run's real output.
                logger.debug("on_stream_chunk handler error", exc_info=True)

        def _on_stream_chunk(event: LLMStreamChunkEvent) -> None:
            _emit_stream_progress(
                event.chunk, _stream_previews, _stream_chunk_counts, "stream_preview",
            )

        @crewai_event_bus.on(LLMThinkingChunkEvent)
        def on_thinking_chunk(_source: Any, event: LLMThinkingChunkEvent) -> None:
            try:
                _on_thinking_chunk(event)
            except Exception:
                logger.debug("on_thinking_chunk handler error", exc_info=True)

        def _on_thinking_chunk(event: LLMThinkingChunkEvent) -> None:
            _emit_stream_progress(
                event.chunk, _thinking_previews, _thinking_chunk_counts, "thinking_preview",
            )

        # ── Tool execution ──────────────────────────────────────────────

        @crewai_event_bus.on(ToolUsageStartedEvent)
        def on_tool_started(_source: Any, event: ToolUsageStartedEvent) -> None:
            try:
                _on_tool_started(event)
            except Exception:
                logger.warning("on_tool_started handler error", exc_info=True)

        def _on_tool_started(event: ToolUsageStartedEvent) -> None:
            global _agent_tool_call_count
            with _tool_state_lock:
                _agent_tool_call_count += 1
            if trace := _tool_trace_context.get():
                with trace.lock:
                    trace.tool_calls += 1

            tool_name = event.tool_name or "?"
            _record_invalid_input_role(tool_name, event.tool_args)
            args_str = _format_tool_args(event.tool_args)
            _write_audit(
                "tool-calls.jsonl",
                "tool_request",
                call_id=event.event_id,
                tool_name=tool_name,
                arguments=event.tool_args,
            )
            if _events_enabled():
                emit_event(
                    category=EventCategory.OPERATION,
                    name="operation.started",
                    status=EventStatus.RUNNING,
                    operation_id=event.event_id,
                    message=tool_name,
                    data={
                        "kind": "tool",
                        "tool_name": tool_name,
                        "origin": "mcp",
                        "arguments_preview": args_str,
                    },
                )

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug("  → tool args (full) %s: %s", tool_name, event.tool_args)

        @crewai_event_bus.on(ToolUsageFinishedEvent)
        def on_tool_finished(_source: Any, event: ToolUsageFinishedEvent) -> None:
            try:
                _on_tool_finished(event)
            except Exception:
                logger.warning("on_tool_finished handler error", exc_info=True)

        def _on_tool_finished(event: ToolUsageFinishedEvent) -> None:
            tool_name = event.tool_name or "?"
            _record_verified_direct_edges(tool_name, event.output)
            _record_value_flow_evidence(tool_name, event.output)
            _record_tool_evidence(tool_name, event.tool_args, event.output)
            elapsed = (event.finished_at - event.started_at).total_seconds()
            _write_audit(
                "tool-calls.jsonl",
                "tool_response",
                call_id=event.started_event_id,
                tool_name=tool_name,
                elapsed_seconds=elapsed,
                from_cache=event.from_cache,
                output=event.output,
            )
            result_str = _format_tool_result(event.output)
            if _events_enabled():
                emit_event(
                    category=EventCategory.OPERATION,
                    name="operation.completed",
                    status=EventStatus.COMPLETED,
                    operation_id=event.started_event_id,
                    message=tool_name,
                    data={
                        "kind": "tool",
                        "tool_name": tool_name,
                        "elapsed_seconds": elapsed,
                        "from_cache": event.from_cache,
                        "result_preview": result_str,
                    },
                )

        @crewai_event_bus.on(ToolUsageErrorEvent)
        def on_tool_error(_source: Any, event: ToolUsageErrorEvent) -> None:
            try:
                _on_tool_error(event)
            except Exception:
                logger.warning("on_tool_error handler error", exc_info=True)

        def _on_tool_error(event: ToolUsageErrorEvent) -> None:
            tool_name = event.tool_name or "?"
            error_msg = textwrap.shorten(str(event.error), 200)
            _write_audit(
                "tool-calls.jsonl",
                "tool_error",
                call_id=event.started_event_id,
                tool_name=tool_name,
                error=event.error,
            )
            if _events_enabled():
                emit_event(
                    category=EventCategory.OPERATION,
                    name="operation.failed",
                    status=EventStatus.FAILED,
                    operation_id=event.started_event_id,
                    message=error_msg,
                    data={"kind": "tool", "tool_name": tool_name},
                )

        @crewai_event_bus.on(ToolFailureDetectedEvent)
        def on_tool_failure(_source: Any, event: ToolFailureDetectedEvent) -> None:
            try:
                _on_tool_failure(event)
            except Exception:
                logger.warning("on_tool_failure handler error", exc_info=True)

        def _on_tool_failure(event: ToolFailureDetectedEvent) -> None:
            """Record a tool failure under the reason CrewAI classified it with.

            Complements ``_on_tool_error``, which only ever sees an error string.
            The report separates what the agent got wrong from what this pipeline
            could not supply, and ``ToolFailure.reason`` is that distinction stated
            by the framework instead of inferred from prose.
            """
            failure = event.failure
            tool_name = event.tool_name or "?"
            reason = str(getattr(failure.reason, "value", failure.reason))
            _write_audit(
                "tool-calls.jsonl",
                "tool_failure",
                call_id=event.started_event_id,
                tool_name=tool_name,
                reason=reason,
                code=failure.code,
                retryable=failure.retryable,
                policy=str(event.policy),
                message=failure.message,
            )
            _record_diagnostic((
                _TOOL_FAILURE_DIAGNOSTIC_KINDS.get(reason, "pipeline_limitation"),
                _diagnostic_code(failure.code, reason),
                f"{tool_name} failed ({reason}"
                + (", retryable" if failure.retryable else "")
                + f"): {failure.message}",
            ))


def _log_call_started(llm_self: Any, messages: Any = None,
                      tools: Any = None) -> str:
    """Record an audited and paired synchronous LLM operation."""
    call_key = str(uuid.uuid4())
    try:
        _call_starts[call_key] = time.time()
        model = getattr(llm_self, "model", "") or ""
        base_url = getattr(llm_self, "base_url", "") or ""
        _write_audit(
            "llm-calls.jsonl",
            "llm_request",
            call_id=call_key,
            model=model,
            base_url=base_url,
            messages=messages,
            tools=tools,
        )
        if _events_enabled():
            context = current_event_context()
            emit_event(
                category=EventCategory.OPERATION,
                name="operation.started",
                status=EventStatus.RUNNING,
                operation_id=call_key,
                message=str(model),
                data={
                    "kind": "llm",
                    "model": str(model),
                    "base_url": str(base_url),
                    "agent_role": context.agent_role or "",
                    "call_type": "completion",
                },
            )
    except Exception:
        logger.debug("Could not record LLM start", exc_info=True)
    return call_key


def _log_call_completed(call_key: str | None, response: Any = None,
                        call_type: Any = None, usage: Any = None) -> None:
    """Complete the exact LLM operation started by this synchronous call."""
    _clear_stream_buffers(call_key)
    try:
        _record_llm_usage(usage)
        start = _call_starts.pop(call_key, None) if call_key else None
        elapsed = time.time() - start if start else 0.0
        from vdentify.config.compatible_llm import take_last_reasoning

        _write_audit(
            "llm-calls.jsonl",
            "llm_response",
            call_id=call_key,
            elapsed_seconds=elapsed,
            call_type=call_type,
            usage=usage,
            response=response,
            reasoning=take_last_reasoning(),
        )
        usage_dict = usage or {}
        in_tok = usage_dict.get("prompt_tokens", 0) or usage_dict.get("input_tokens", 0) or 0
        out_tok = usage_dict.get("completion_tokens", 0) or usage_dict.get("output_tokens", 0) or 0
        response_preview = _extract_preview(response, 500) if isinstance(response, str) else ""
        if call_key and _events_enabled():
            emit_event(
                category=EventCategory.OPERATION,
                name="operation.completed",
                status=EventStatus.COMPLETED,
                operation_id=call_key,
                message="LLM call completed",
                data={
                    "kind": "llm",
                    "call_type": str(call_type or "completion"),
                    "elapsed_seconds": elapsed,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cached_tokens": usage_dict.get("cached_tokens", 0),
                    "response_preview": response_preview,
                },
            )
    except Exception:
        logger.debug("Could not record LLM completion", exc_info=True)


def _log_call_failed(call_key: str | None, error: Any = None) -> None:
    """Fail the exact LLM operation started by this synchronous call."""
    _clear_stream_buffers(call_key)
    with _llm_usage_lock:
        _llm_usage.failed_calls += 1
    try:
        start = _call_starts.pop(call_key, None) if call_key else None
        elapsed = time.time() - start if start else 0.0
        _write_audit(
            "llm-calls.jsonl",
            "llm_error",
            call_id=call_key,
            elapsed_seconds=elapsed,
            error=error,
        )
        if call_key and _events_enabled():
            emit_event(
                category=EventCategory.OPERATION,
                name="operation.failed",
                status=EventStatus.FAILED,
                operation_id=call_key,
                message=textwrap.shorten(str(error), 4096),
                data={"kind": "llm", "elapsed_seconds": elapsed},
            )
    except Exception:
        logger.debug("Could not record LLM failure", exc_info=True)


def _wrapped_call_arguments(
    signature: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Name the arguments of a call to a wrapped CrewAI method.

    A monkey-patched method is an unavoidable external boundary: CrewAI owns the
    parameter list of the private ``_emit_call_*`` helpers and extends it between
    minor releases — 1.15 added ``finish_reason`` and ``response_id`` to the
    completed event and nine sampling parameters to the started event. Wrappers
    that restate that list raise ``TypeError`` the moment it grows, and unit tests
    that stub the LLM never execute the wrapper, so the break only surfaces
    against a live endpoint. The wrappers therefore accept ``*args``/``**kwargs``
    and read the few values they need through this function, which binds them
    against the signature actually installed at patch time.

    Falls back to the keyword arguments alone when binding fails, so an
    unexpected call shape degrades the audit record instead of the LLM call.
    """
    try:
        return dict(signature.bind_partial(*args, **kwargs).arguments)
    except TypeError:
        logger.debug("Could not bind wrapped call arguments", exc_info=True)
        return dict(kwargs)


def _patch_crewai_llm_emit() -> None:
    """Patch ``BaseLLM`` so the activity log updates on the calling thread.

    CrewAI's own event bus dispatches sync handlers through a
    ``ThreadPoolExecutor`` (``CrewAIEventsBus.emit``), fire-and-forget. It copies
    the context, so :func:`audit_scope` and :func:`event_scope` survive, but the
    handlers neither run in order nor complete before the call returns — and the
    TUI renders a live operation timeline that needs both. These wrappers record
    the operation synchronously, then hand off to CrewAI's own emit.

    Only the native-provider path is patched. ``crewai.llm.LLM`` dispatches to a
    provider subclass on construction (``LLM(model=...)`` returns an
    ``OpenAICompletion``), and its own litellm path requires the ``litellm``
    extra that vdentify does not install — so ``BaseLLM._emit_call_*`` is the
    only reachable emit site.
    """
    from crewai.llms.base_llm import BaseLLM

    original_emit_started = BaseLLM._emit_call_started_event
    original_emit_completed = BaseLLM._emit_call_completed_event
    original_emit_failed = BaseLLM._emit_call_failed_event

    started_signature = inspect.signature(original_emit_started)
    completed_signature = inspect.signature(original_emit_completed)

    def _patched_emit_started(self, *args: Any, **kwargs: Any):
        bound = _wrapped_call_arguments(started_signature, (self, *args), kwargs)
        call_key = _log_call_started(self, bound.get("messages"), bound.get("tools"))
        _llm_operation_context.set(call_key)
        return original_emit_started(self, *args, **kwargs)

    def _patched_emit_completed(self, *args: Any, **kwargs: Any):
        bound = _wrapped_call_arguments(completed_signature, (self, *args), kwargs)
        call_key = _llm_operation_context.get()
        _log_call_completed(
            call_key,
            bound.get("response"),
            bound.get("call_type"),
            bound.get("usage"),
        )
        _llm_operation_context.set(None)
        return original_emit_completed(self, *args, **kwargs)

    def _patched_emit_failed(self, *args: Any, **kwargs: Any):
        call_key = _llm_operation_context.get()
        _log_call_failed(call_key, args[0] if args else kwargs.get("error"))
        _llm_operation_context.set(None)
        return original_emit_failed(self, *args, **kwargs)

    BaseLLM._emit_call_started_event = _patched_emit_started  # type: ignore[method-assign]
    BaseLLM._emit_call_completed_event = _patched_emit_completed  # type: ignore[method-assign]
    BaseLLM._emit_call_failed_event = _patched_emit_failed  # type: ignore[method-assign]

    logger.debug("Patched BaseLLM emit helpers for audit and structured events")


# ── JSON parser patch ───────────────────────────────────────────────────────

def _patch_crewai_json_parser() -> None:
    """Resolve a multi-object answer without paying for another LLM call.

    This was written when CrewAI's converter failed on any trailing text after a
    JSON object. It no longer does: as of 1.15 its own recovery handles a trailing
    explanation, a leading preamble, and a markdown fence unaided, so none of
    those justify this patch any more.

    What it still buys is the case CrewAI can only resolve by re-prompting: the
    answer contains more than one top-level JSON value, and the first one is not
    the schema-valid one — a tool result echoed ahead of the real answer, or a
    partial object written before a retry. CrewAI hands that to
    ``convert_with_instructions``, which spends a whole extra LLM round trip per
    occurrence. Scanning for the first value that validates costs nothing.

    ``test_llm_streaming`` pins exactly that difference. If those cases start
    passing unpatched, this function has no remaining purpose — delete it rather
    than keep a monkeypatch alive for a problem upstream has fixed.
    """
    import json as _json

    import crewai.task as _task
    import crewai.utilities.converter as _converter
    from pydantic import ValidationError

    _original_convert = _converter.convert_to_model

    def _patched_convert_to_model(result, output_pydantic=None, output_json=None,
                                   agent=None, converter_cls=None):
        model = output_pydantic or output_json
        if model is None or converter_cls is not None:
            return _original_convert(
                result, output_pydantic, output_json, agent, converter_cls,
            )

        # Try raw_decode — handles trailing chars that json.loads rejects.
        # Scans for every top-level '{' and attempts to parse + validate.
        text = result.strip() if isinstance(result, str) else str(result)
        decoder = _json.JSONDecoder()
        idx = 0
        while idx < len(text):
            char = text[idx]
            if char not in "{[":
                idx += 1
                continue
            try:
                payload, end = decoder.raw_decode(text[idx:])
                if isinstance(payload, dict):
                    clean_json = _json.dumps(payload)
                    return _converter.validate_model(
                        result=clean_json,
                        model=model,
                        is_json_output=bool(output_json),
                    )
                # Skip past this JSON blob to avoid re-scanning its contents
                idx += end
            except _json.JSONDecodeError:
                idx += 1
            except ValidationError:
                # Valid JSON but wrong schema — skip past it and keep looking
                try:
                    _, end = decoder.raw_decode(text[idx:])
                    idx += end
                except _json.JSONDecodeError:
                    idx += 1
            except Exception:
                logger.warning(
                    "Aborting JSON payload scan after an unexpected error",
                    exc_info=True,
                )
                break

        # Fall through to original for LLM re-prompting and other recovery paths.
        # Wrap in try/except because CrewAI's handle_partial_json re-raises
        # ValidationError instead of falling through to convert_with_instructions.
        try:
            return _original_convert(
                result, output_pydantic, output_json, agent, converter_cls,
            )
        except (ValidationError, _json.JSONDecodeError):
            # Last resort: ask CrewAI to re-prompt the LLM with format instructions
            return _converter.convert_with_instructions(
                result=result,
                model=model,
                is_json_output=bool(output_json),
                agent=agent,
                converter_cls=converter_cls,
            )

    # Patch both the module-level function AND the already-imported reference
    # in crewai.task (which uses `from ... import convert_to_model`)
    _converter.convert_to_model = _patched_convert_to_model
    _task.convert_to_model = _patched_convert_to_model
    logger.debug("Patched CrewAI convert_to_model with raw_decode JSON parser")


# ── Registration ────────────────────────────────────────────────────────────

def register_llm_logging_hooks() -> None:
    """Register event bus listeners for agent activity logging.

    Uses CrewAI's native event bus exclusively — no global LLM hooks that could
    interfere with the executor's tool call pipeline.

    Safe to call multiple times. Framework patches, logging filters, and event
    subscriptions are installed only once per process.
    """
    global _event_logger
    global _framework_patched, _logging_filter_installed

    if not _framework_patched:
        _patch_crewai_json_parser()
        _patch_crewai_llm_emit()
        _framework_patched = True

    # Silence noisy third-party libraries — only errors matter
    for name in (
        "openai", "openai._base_client", "openai.http_client",
        "httpx", "httpcore",
        "crewai", "crewai.agent", "crewai.task", "crewai.crew",
        "crewai.tools", "crewai.utilities",
    ):
        logging.getLogger(name).setLevel(logging.ERROR)

    # crewai.llms.providers.utils.common uses bare logging.info() (root logger)
    # to log "OpenAI: Successfully validated tool '...'" for every single tool.
    class _CrewAIToolValidationFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            return "Successfully validated tool" not in record.getMessage()

    if not _logging_filter_installed:
        logging.getLogger().addFilter(_CrewAIToolValidationFilter())
        _logging_filter_installed = True

    if _event_logger is None:
        try:
            _event_logger = _EventLogger()
            logger.info("Event bus logging registered (agent + LLM + tool events)")
        except Exception as exc:  # pragma: no cover
            logger.warning("Event bus logging failed: %s", exc)
            logger.info("Logging hooks not registered — output will be minimal")
