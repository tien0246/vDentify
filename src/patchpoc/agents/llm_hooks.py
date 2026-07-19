"""Rich-formatted agent activity feed via CrewAI event bus.

All agent progress output (agent transitions, LLM call timing, tool dispatches)
is driven by the CrewAI event bus rather than global LLM hooks.  This avoids
interfering with CrewAI's internal execution pipeline — global after_llm_call
hooks trigger ``_setup_after_llm_call_hooks`` which stringifies tool call lists,
breaking the executor's tool detection.

The live floating panel (``ActivityLog`` + Rich ``Live``) provides a fixed-height
scrolling display of tool/MCP calls pinned at the bottom of the terminal.  Static
output (agent headers, task completions) appears above the panel via normal
``console.print()`` calls.

Event sources used:
• ``AgentExecutionStartedEvent``  — agent transition display
• ``LLMCallStartedEvent``        — LLM call start + timing
• ``LLMCallCompletedEvent``      — LLM call completion + response classification
• ``ToolUsageStarted/Finished/ErrorEvent`` — tool execution tracking

Call ``register_llm_logging_hooks()`` before ``crew.kickoff()``.
"""

from __future__ import annotations

import json
import logging
import re
import textwrap
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

from rich.text import Text

from patchpoc.agents.console import (
    ActivityLog,
    ToolEntry,
    agent_icon,
    console,
    format_pipeline_progress,
    format_timing,
    tool_origin,
)

logger = logging.getLogger("patchpoc.llm")


class _StreamState(TypedDict):
    chars: int
    thinking: str


def _extract_preview(text: str, max_len: int = 100) -> str:
    """Extract a meaningful preview from an LLM response string.

    Strips markdown fences, JSON braces, and common boilerplate to surface
    the actual content the model produced.
    """
    import json as _json

    s = text.strip()

    # Try to extract a meaningful field from JSON responses
    if s.startswith("{"):
        try:
            obj, _ = _json.JSONDecoder().raw_decode(s)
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
        except Exception:
            pass

    # Strip markdown code fences
    for fence in ("```json", "```", "~~~"):
        s = s.replace(fence, "")

    # Clean up and return first meaningful line
    for raw_line in s.splitlines():
        line = raw_line.strip().strip("#").strip()
        if len(line) > 10:
            return textwrap.shorten(line, max_len)

    return textwrap.shorten(s, max_len) if s else ""


def _extract_prompt_preview(messages: Any, max_len: int = 120) -> str:
    """Extract a short preview of the last user/system message from messages list."""
    if not isinstance(messages, list) or not messages:
        return ""
    # Walk backwards to find the last user or system message
    for msg in reversed(messages):
        if not isinstance(msg, dict):
            continue
        role = msg.get("role", "")
        content = msg.get("content", "")
        if role in ("user", "system") and isinstance(content, str) and len(content) > 5:
            # Strip common CrewAI boilerplate prefixes
            text = content.strip()
            for prefix in ("You are ", "Current Task:", "This is the summary", "Begin!"):
                if text.startswith(prefix):
                    text = text[len(prefix):]
                    break
            return textwrap.shorten(text.replace("\n", " ").strip(), max_len)
    return ""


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
_prev_agent: str | None = None

# Global counter of tool calls made by agents during a crew run.
# Reset before each crew.kickoff() via reset_tool_call_counter().
_agent_tool_call_count: int = 0
_verified_direct_edges: set[tuple[str, str, str, str, str]] = set()
_value_flow_functions: set[tuple[str, str, str]] = set()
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


_llm_usage = LLMUsageSummary()
_llm_usage_lock = threading.Lock()


@dataclass
class ToolTrace:
    """Evidence and usage emitted by one candidate execution context."""

    tool_calls: int = 0
    verified_direct_edges: set[tuple[str, str, str, str, str]] = field(
        default_factory=set
    )
    value_flow_functions: set[tuple[str, str, str]] = field(default_factory=set)
    diagnostics: list[tuple[str, str, str]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

# Pipeline step tracking
_current_step: int = 0
_total_steps: int = 4
_step_start_time: float = 0.0
_step_tool_calls: int = 0
_step_tool_time: float = 0.0

# Live panel state
_activity_log: ActivityLog = ActivityLog()
_live: Any = None  # rich.live.Live | None
_concurrent_agent_mode = False

# Module-level singleton — keeps bus subscriptions alive for the process lifetime
_event_logger: _EventLogger | None = None
_framework_patched = False
_logging_filter_installed = False
_audit_dir: Path | None = None
_audit_run_id = ""
_audit_lock = threading.Lock()
_audit_context: ContextVar[dict[str, str]] = ContextVar(
    "patchpoc_audit_context",
    default={},
)
_tool_trace_context: ContextVar[ToolTrace | None] = ContextVar(
    "patchpoc_tool_trace_context",
    default=None,
)


def configure_audit(output_dir: Path) -> None:
    """Configure append-only local API and tool audit logs for one analysis run."""
    global _audit_dir, _audit_run_id
    _audit_dir = output_dir.resolve() / "audit"
    _audit_dir.mkdir(parents=True, exist_ok=True)
    _audit_run_id = uuid.uuid4().hex
    reset_llm_usage_summary()


@contextmanager
def audit_scope(**context: str):
    """Attach stable stage and candidate metadata to nested LLM/tool calls."""
    current = dict(_audit_context.get())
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


def _redact_audit_string(value: str) -> str:
    value = re.sub(
        r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?bearer\s+)[^\s\"']+",
        r"\1[REDACTED]",
        value,
    )
    return re.sub(r"\bsk-[A-Za-z0-9_-]{20,}\b", "[REDACTED_API_KEY]", value)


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
            if normalized in {
                "api_key",
                "authorization",
                "password",
                "secret",
                "access_token",
                "refresh_token",
            }:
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
        raise TypeError("audit payload must serialize to an object")
    record = {
        "run_id": _audit_run_id,
        "timestamp": time.time(),
        "event": event,
        **_audit_context.get(),
        **safe_payload,
    }
    encoded = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
    with _audit_lock:
        with (_audit_dir / filename).open("a", encoding="utf-8") as stream:
            stream.write(encoded)
            stream.write("\n")


def reset_tool_call_counter() -> None:
    """Reset the tool-call counter to 0 (call before crew.kickoff)."""
    global _agent_tool_call_count
    with _tool_state_lock:
        _agent_tool_call_count = 0
        _verified_direct_edges.clear()
        _value_flow_functions.clear()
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
            usage.get("total_tokens", 0) or prompt_tokens + completion_tokens
        )
        _llm_usage.cached_prompt_tokens += int(
            usage.get("cached_prompt_tokens", 0) or 0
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


def get_value_flow_functions() -> frozenset[tuple[str, str, str]]:
    """Return role/function pairs with successful value-flow evidence."""
    with _tool_state_lock:
        return frozenset(_value_flow_functions)


def get_tool_diagnostics() -> tuple[tuple[str, str, str], ...]:
    """Return deterministic diagnostics collected from invalid tool arguments."""
    with _tool_state_lock:
        return tuple(_tool_diagnostics)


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


def _record_value_flow(value_flow: tuple[str, str, str]) -> None:
    with _tool_state_lock:
        _value_flow_functions.add(value_flow)
    if trace := _tool_trace_context.get():
        with trace.lock:
            trace.value_flow_functions.add(value_flow)


def _record_invalid_input_role(tool_name: str, tool_args: dict | str) -> None:
    """Record model-supplied roles outside the BinQL tool contract."""
    if tool_name not in {
        "get_code_slice",
        "get_address_references",
        "read_memory",
        "get_function_types",
        "get_microcode_slice",
        "get_function_context",
        "get_callers",
        "get_callees",
        "list_functions",
        "get_call_edges",
        "trace_value_flow",
        "verify_call_chain",
        "trace_callers",
        "trace_callees",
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


def _record_verified_direct_edges(tool_name: str, output: Any) -> None:
    """Record direct edges from the bounded CodeQL edge-verification tool."""
    if not (
        tool_name.endswith("get_call_edges")
        or tool_name.endswith("verify_call_chain")
    ):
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
        match tool_name, edge:
            case _, {
                "caller": str() as caller,
                "caller_address": str() as caller_address,
                "callee": str() as callee,
                "callee_address": str() as callee_address,
                "verified": True,
            }:
                _record_direct_edge(
                    (role, caller, caller_address, callee, callee_address)
                )
            case name, {
                "caller": str() as caller,
                "caller_address": str() as caller_address,
                "callee": str() as callee,
                "callee_address": str() as callee_address,
            } if name.endswith("get_call_edges"):
                _record_direct_edge(
                    (role, caller, caller_address, callee, callee_address)
                )


def _record_value_flow_evidence(tool_name: str, output: Any) -> None:
    if not tool_name.endswith("trace_value_flow"):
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
            "edges": [_, *_],
        }:
            _record_value_flow((role, function_name, function_address))


def get_current_step() -> int:
    """Return the current pipeline step (1-indexed, 0 if not started)."""
    return _current_step


def set_total_steps(total: int) -> None:
    """Set the total number of pipeline steps."""
    global _total_steps
    _total_steps = total


def set_concurrent_agent_mode(enabled: bool) -> None:
    """Suppress single-agent live rendering while candidate workers overlap."""
    global _concurrent_agent_mode
    if enabled:
        stop_live_panel()
    _concurrent_agent_mode = enabled


# ── Live panel management ───────────────────────────────────────────────────

def start_live_panel() -> None:
    """Start the floating activity panel (Rich Live).

    No-op if already running or if the console is not a terminal.
    """
    global _live
    if _live is not None:
        return
    if not console.is_terminal:
        return
    try:
        from rich.live import Live
        _live = Live(
            _activity_log,
            console=console,
            refresh_per_second=4,
            transient=True,
        )
        _live.start()
    except Exception:
        _live = None


def stop_live_panel() -> None:
    """Stop the floating activity panel.  Safe to call when not running."""
    global _live
    if _live is not None:
        try:
            _live.stop()
        except Exception:
            pass
        _live = None


def _emit_tool_summary() -> None:
    """Print a compact summary of tool calls for the just-completed step.

    Skipped when the Live panel was active (stats shown in panel footer).
    """
    if _step_tool_calls > 0 and not console.is_terminal:
        line = Text("    ")
        line.append("📊 ", style="dim")
        line.append(
            f"{_step_tool_calls} tool call{'s' if _step_tool_calls != 1 else ''} · ",
            style="dim",
        )
        line.append_text(format_timing(_step_tool_time))
        line.append(" total", style="dim")
        console.print(line)


# ── Event bus listener ──────────────────────────────────────────────────────

class _EventLogger:
    """Subscribes to CrewAI event bus for all agent activity logging.

    Replaces the previous approach of global LLM hooks (which interfered with
    tool call execution) with event-driven listeners that are purely observational.
    """

    def __init__(self) -> None:
        from crewai.events.event_listener import event_listener as _crewai_listener  # noqa: F401
        from crewai.events.event_bus import crewai_event_bus

        from crewai.events.types.agent_events import (
            AgentExecutionStartedEvent,
        )
        from crewai.events.types.llm_events import (
            LLMCallCompletedEvent,
            LLMCallFailedEvent,
            LLMCallStartedEvent,
            LLMStreamChunkEvent,
            LLMThinkingChunkEvent,
        )
        from crewai.events.types.tool_usage_events import (
            ToolUsageErrorEvent,
            ToolUsageFinishedEvent,
            ToolUsageStartedEvent,
        )

        # ── Shared mutable state for streaming ──────────────────────────
        _stream_state: _StreamState = {"chars": 0, "thinking": ""}

        # ── Agent transitions ───────────────────────────────────────────

        @crewai_event_bus.on(AgentExecutionStartedEvent)
        def on_agent_started(_source: Any, event: AgentExecutionStartedEvent) -> None:
            try:
                _on_agent_started(event)
            except Exception:
                logger.debug("on_agent_started handler error", exc_info=True)

        def _on_agent_started(event: AgentExecutionStartedEvent) -> None:
            global _prev_agent, _current_step, _step_start_time
            global _step_tool_calls, _step_tool_time
            agent_role = getattr(event.agent, "role", None)
            if not agent_role:
                return
            if _concurrent_agent_mode:
                return

            if agent_role != _prev_agent:
                # Stop previous Live panel (clears the old floating panel)
                stop_live_panel()

                _current_step += 1
                _step_start_time = time.time()
                _step_tool_calls = 0
                _step_tool_time = 0.0

                icon = agent_icon(agent_role)

                # Print permanent header above the Live panel
                console.print()
                pipeline = format_pipeline_progress(_current_step, _total_steps)
                console.print(f"  {pipeline}")
                console.print(
                    f"  [pipeline.active]► Step {_current_step}/{_total_steps}:[/pipeline.active] "
                    f"[agent.name]{icon} {agent_role}[/agent.name]"
                )

                # Reset activity log and start new floating panel
                _activity_log.reset(
                    agent_name=agent_role,
                    agent_icon=icon,
                    step=_current_step,
                    total_steps=_total_steps,
                )
                start_live_panel()

                _prev_agent = agent_role

        # ── LLM call timing ────────────────────────────────────────────

        @crewai_event_bus.on(LLMCallStartedEvent)
        def on_llm_started(_source: Any, event: LLMCallStartedEvent) -> None:
            try:
                _on_llm_started(event)
            except Exception:
                logger.debug("on_llm_started handler error", exc_info=True)

        def _on_llm_started(event: LLMCallStartedEvent) -> None:
            # LLM start is handled synchronously by _patched_emit_started.
            # This handler only resets streaming state (not handled by patch).
            _stream_state["chars"] = 0
            _stream_state["thinking"] = ""

        @crewai_event_bus.on(LLMCallCompletedEvent)
        def on_llm_completed(_source: Any, event: LLMCallCompletedEvent) -> None:
            # Handled synchronously by _patched_emit_completed — no-op here.
            pass

        # ── LLM failure handling ───────────────────────────────────────

        @crewai_event_bus.on(LLMCallFailedEvent)
        def on_llm_failed(_source: Any, event: LLMCallFailedEvent) -> None:
            # Handled synchronously by _patched_emit_failed — no-op here.
            pass

        # ── LLM streaming / thinking chunks ────────────────────────────

        @crewai_event_bus.on(LLMStreamChunkEvent)
        def on_stream_chunk(_source: Any, event: LLMStreamChunkEvent) -> None:
            try:
                _on_stream_chunk(event)
            except Exception:
                pass  # streaming chunks are best-effort

        def _on_stream_chunk(event: LLMStreamChunkEvent) -> None:
            if _concurrent_agent_mode:
                return
            chunk = getattr(event, "chunk", "") or ""
            _stream_state["chars"] += len(chunk)

            # Update detail on the running Thinking entry
            detail_parts: list[str] = []
            if _stream_state["chars"] > 0:
                detail_parts.append(f"{_stream_state['chars']:,} chars")
            # Check for tool call in chunk
            tc = getattr(event, "tool_call", None)
            if tc:
                fn_name = getattr(getattr(tc, "function", None), "name", "")
                if fn_name:
                    detail_parts.append(f"→ {fn_name}")

            if detail_parts:
                _activity_log.update_running_by_kind(
                    "llm_think",
                    detail=" · ".join(detail_parts),
                )

        @crewai_event_bus.on(LLMThinkingChunkEvent)
        def on_thinking_chunk(_source: Any, event: LLMThinkingChunkEvent) -> None:
            try:
                _on_thinking_chunk(event)
            except Exception:
                pass  # thinking chunks are best-effort

        def _on_thinking_chunk(event: LLMThinkingChunkEvent) -> None:
            if _concurrent_agent_mode:
                return
            chunk = getattr(event, "chunk", "") or ""
            _stream_state["thinking"] += chunk
            # Update the running entry with a preview of reasoning
            if len(_stream_state["thinking"]) > 20:
                preview = textwrap.shorten(
                    _stream_state["thinking"].replace("\n", " ").strip(), 80,
                )
                _activity_log.update_running_by_kind(
                    "llm_think",
                    detail=preview,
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
            origin = tool_origin(tool_name)
            args_str = _format_tool_args(event.tool_args)
            _write_audit(
                "tool-calls.jsonl",
                "tool_request",
                call_id=event.event_id,
                tool_name=tool_name,
                arguments=event.tool_args,
            )
            if _concurrent_agent_mode:
                return

            _activity_log.add(ToolEntry(
                icon="🔧",
                name=tool_name,
                status="running",
                origin=origin,
                tool_args_str=args_str,
                event_id=event.event_id,
            ))

            # Fallback: print to console when Live panel is not active
            if _live is None:
                line = Text("    ")
                line.append("🔧 ", style="bold bright_cyan")
                if origin:
                    badge = {"mcp": "MCP", "ws": "WS"}.get(origin, "")
                    if badge:
                        line.append(f"[{badge}] ", style="dim bright_cyan")
                line.append(tool_name, style="tool.name")
                line.append(" ...", style="dim")
                console.print(line)

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug("  → tool args (full) %s: %s", tool_name, event.tool_args)

        @crewai_event_bus.on(ToolUsageFinishedEvent)
        def on_tool_finished(_source: Any, event: ToolUsageFinishedEvent) -> None:
            try:
                _on_tool_finished(event)
            except Exception:
                logger.warning("on_tool_finished handler error", exc_info=True)

        def _on_tool_finished(event: ToolUsageFinishedEvent) -> None:
            global _step_tool_calls, _step_tool_time
            tool_name = event.tool_name or "?"
            _record_verified_direct_edges(tool_name, event.output)
            _record_value_flow_evidence(tool_name, event.output)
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
            if _concurrent_agent_mode:
                return
            _step_tool_calls += 1
            _step_tool_time += elapsed

            status = "cached" if event.from_cache else "done"
            result_str = _format_tool_result(event.output)
            _activity_log.update_event(
                event.started_event_id,
                status=status,
                elapsed=elapsed,
                tool_result_str=result_str,
            )
            _activity_log.tool_count += 1
            _activity_log.tool_total_time += elapsed

            # Fallback: print to console when Live panel is not active
            if _live is None:
                origin = tool_origin(tool_name)
                line = Text("    ")
                line.append("🔧 ", style="bold bright_cyan")
                if origin:
                    badge = {"mcp": "MCP", "ws": "WS"}.get(origin, "")
                    if badge:
                        line.append(f"[{badge}] ", style="dim bright_cyan")
                line.append(tool_name, style="tool.name")
                line.append(" → ", style="dim")
                line.append_text(format_timing(elapsed))
                if event.from_cache:
                    line.append(" cached", style="tool.cached")
                line.append(" ✓", style="green")
                console.print(line)

        @crewai_event_bus.on(ToolUsageErrorEvent)
        def on_tool_error(_source: Any, event: ToolUsageErrorEvent) -> None:
            try:
                _on_tool_error(event)
            except Exception:
                logger.warning("on_tool_error handler error", exc_info=True)

        def _on_tool_error(event: ToolUsageErrorEvent) -> None:
            global _step_tool_calls
            _step_tool_calls += 1
            tool_name = event.tool_name or "?"
            error_msg = textwrap.shorten(str(event.error), 200)
            _write_audit(
                "tool-calls.jsonl",
                "tool_error",
                call_id=event.started_event_id,
                tool_name=tool_name,
                error=event.error,
            )
            if _concurrent_agent_mode:
                return

            _activity_log.update_event(
                event.started_event_id,
                status="error",
                detail=error_msg,
            )
            _activity_log.tool_count += 1

            # Fallback: print to console when Live panel is not active
            if _live is None:
                line = Text("    ✗ ", style="bold red")
                line.append(tool_name, style="tool.name")
                line.append(f" {error_msg}", style="tool.error")
                console.print(line)


def _log_call_started(llm_self: Any, messages: Any = None,
                      tools: Any = None) -> str:
    """Shared logic: record LLM call start in activity log. Returns call_key."""
    call_key = str(id(llm_self)) + str(time.monotonic())
    try:
        _call_starts[call_key] = time.time()
        model = getattr(llm_self, "model", "") or ""
        _write_audit(
            "llm-calls.jsonl",
            "llm_request",
            call_id=call_key,
            model=model,
            messages=messages,
            tools=tools,
        )
        if _concurrent_agent_mode:
            return call_key

        _activity_log.thinking = True
        _activity_log.thinking_start = time.time()
        if model:
            short = model.rsplit("/", 1)[-1] if "/" in model else model
            _activity_log.model_name = short

        msg_count = len(messages) if isinstance(messages, list) else 0
        tool_count = len(tools) if isinstance(tools, list) else 0

        parts: list[str] = []
        if msg_count:
            parts.append(f"{msg_count} msgs")
        if tool_count:
            parts.append(f"{tool_count} tools")

        prompt_preview = _extract_prompt_preview(messages)

        _activity_log.add(ToolEntry(
            icon="💭", name="Thinking", status="running",
            detail=" · ".join(parts), kind="llm_think",
            prompt_preview=prompt_preview,
        ))
    except Exception:
        pass
    return call_key


def _log_call_completed(call_key: str | None, response: Any = None,
                        call_type: Any = None, usage: Any = None) -> None:
    """Shared logic: record LLM call completion in activity log."""
    try:
        _record_llm_usage(usage)
        if call_key and call_key in _call_starts:
            start = _call_starts.pop(call_key)
        else:
            for k in list(_call_starts):
                start = _call_starts.pop(k)
                break
            else:
                start = None
        elapsed = time.time() - start if start else 0.0
        _write_audit(
            "llm-calls.jsonl",
            "llm_response",
            call_id=call_key,
            elapsed_seconds=elapsed,
            call_type=call_type,
            usage=usage,
            response=response,
        )
        if _concurrent_agent_mode:
            return

        _activity_log.thinking = False
        _activity_log.thinking_start = 0.0
        _activity_log.llm_calls += 1
        _activity_log.llm_total_time += elapsed

        # Token usage
        usage_dict = usage or {}
        in_tok = usage_dict.get("prompt_tokens", 0) or usage_dict.get("input_tokens", 0) or 0
        out_tok = usage_dict.get("completion_tokens", 0) or usage_dict.get("output_tokens", 0) or 0
        _activity_log.input_tokens += in_tok
        _activity_log.output_tokens += out_tok

        from crewai.events.types.llm_events import LLMCallType
        is_tool_call = (call_type == LLMCallType.TOOL_CALL)

        if isinstance(response, str):
            resp_len = len(response)
        elif isinstance(response, list):
            resp_len = len(response)
        else:
            resp_len = 0

        detail_parts: list[str] = []
        if is_tool_call:
            if isinstance(response, list):
                detail_parts.append(f"{resp_len} call{'s' if resp_len != 1 else ''}")
            else:
                detail_parts.append(f"{resp_len:,} chars")
        else:
            detail_parts.append(f"{resp_len:,} chars")
        if out_tok:
            detail_parts.append(f"{out_tok:,} tok")
        detail = " · ".join(detail_parts)

        content_preview = ""
        response_body = ""
        if isinstance(response, str) and response.strip():
            content_preview = _extract_preview(response)
            response_body = response.strip()
            if len(response_body) > 500:
                response_body = response_body[:500] + f"… (+{len(response) - 500} chars)"
        elif isinstance(response, list):
            tool_names: list[str] = []
            tool_details: list[str] = []
            for tc in response:
                if isinstance(tc, dict):
                    fn = tc.get("function", {})
                    name = fn.get("name", "") if isinstance(fn, dict) else ""
                    args = fn.get("arguments", "") if isinstance(fn, dict) else ""
                else:
                    name = getattr(getattr(tc, "function", None), "name", "")
                    args = getattr(getattr(tc, "function", None), "arguments", "")
                if name:
                    tool_names.append(name)
                    args_short = textwrap.shorten(str(args).replace("\n", " "), 80) if args else ""
                    tool_details.append(f"→ {name}({args_short})")
            if tool_names:
                content_preview = "→ " + ", ".join(tool_names)
            if tool_details:
                response_body = "\n".join(tool_details)

        if is_tool_call:
            _activity_log.update_running_by_kind(
                "llm_think", icon="⚡", name="Tool dispatch", status="done",
                elapsed=elapsed, detail=detail, kind="llm_tool",
                content_preview=content_preview,
                response_body=response_body,
            )
        else:
            _activity_log.update_running_by_kind(
                "llm_think", icon="💬", name="Response", status="done",
                elapsed=elapsed, detail=detail,
                content_preview=content_preview,
                response_body=response_body,
            )

        if _live is None:
            line = Text("    ")
            if is_tool_call:
                line.append("⚡ tool call", style="bold bright_cyan")
            else:
                line.append("💬 response", style="bold bright_white")
            line.append(" ")
            line.append_text(format_timing(elapsed))
            line.append(f" · {detail}", style="dim")
            console.print(line)
            if content_preview:
                pline = Text("      ")
                pline.append(textwrap.shorten(content_preview, 120), style="dim italic")
                console.print(pline)
    except Exception:
        pass


def _log_call_failed(call_key: str | None, error: Any = None) -> None:
    """Shared logic: record LLM call failure in activity log."""
    try:
        if call_key and call_key in _call_starts:
            start = _call_starts.pop(call_key)
        else:
            for k in list(_call_starts):
                start = _call_starts.pop(k)
                break
            else:
                start = None
        elapsed = time.time() - start if start else 0.0
        _write_audit(
            "llm-calls.jsonl",
            "llm_error",
            call_id=call_key,
            elapsed_seconds=elapsed,
            error=error,
        )
        if _concurrent_agent_mode:
            return

        _activity_log.thinking = False
        _activity_log.thinking_start = 0.0
        error_msg = textwrap.shorten(str(error), 80)
        _activity_log.update_running_by_kind(
            "llm_think", icon="❌", name="LLM Error", status="error",
            elapsed=elapsed, detail=error_msg,
        )
        if _live is None:
            line = Text("    ")
            line.append("❌ LLM failed", style="bold red")
            line.append(f" · {error_msg}", style="dim red")
            console.print(line)
    except Exception:
        pass


def _patch_crewai_llm_emit() -> None:
    """Monkey-patch both ``LLM`` (litellm) and ``BaseLLM`` (native providers)
    to update the activity log synchronously on the calling thread.

    CrewAI ≥1.14 has **two** LLM code paths:

    1. **LiteLLM path** — ``crewai.llm.LLM`` emits events directly in
       ``call()`` and ``_handle_emit_call_events()``; never calls the
       ``BaseLLM._emit_call_*`` helpers.

    2. **Native provider path** — subclasses like ``OpenAICompletion``,
       ``AnthropicCompletion`` etc. extend ``BaseLLM`` directly and DO
       call ``self._emit_call_started_event()`` / ``_emit_call_completed_event()``.

    We patch **both** paths so the activity log works regardless of which
    provider is active.
    """
    from crewai.llm import LLM
    from crewai.llms.base_llm import BaseLLM

    # ── Path 1: LiteLLM (LLM.call + _handle_emit_call_events) ─────────

    _original_llm_call = LLM.call
    _original_handle_emit = LLM._handle_emit_call_events

    def _patched_llm_call(self, messages=None, tools=None, callbacks=None,
                          available_functions=None, from_task=None,
                          from_agent=None, response_model=None):
        call_key = _log_call_started(self, messages, tools)
        self._patchpoc_call_key = call_key
        try:
            return _original_llm_call(
                self, messages=messages, tools=tools, callbacks=callbacks,
                available_functions=available_functions, from_task=from_task,
                from_agent=from_agent, response_model=response_model,
            )
        except Exception:
            _log_call_failed(call_key, "call failed")
            raise

    def _patched_handle_emit(self, response=None, call_type=None,
                             from_task=None, from_agent=None,
                             messages=None, usage=None):
        call_key = getattr(self, "_patchpoc_call_key", None)
        _log_call_completed(call_key, response, call_type, usage)
        return _original_handle_emit(
            self, response=response, call_type=call_type,
            from_task=from_task, from_agent=from_agent,
            messages=messages, usage=usage,
        )

    LLM.call = _patched_llm_call  # type: ignore[method-assign]
    LLM._handle_emit_call_events = _patched_handle_emit  # type: ignore[method-assign]

    # ── Path 2: Native providers (BaseLLM._emit_call_* helpers) ────────

    _original_emit_started = BaseLLM._emit_call_started_event
    _original_emit_completed = BaseLLM._emit_call_completed_event
    _original_emit_failed = BaseLLM._emit_call_failed_event

    def _patched_emit_started(self, messages=None, tools=None,
                              callbacks=None, available_functions=None,
                              from_task=None, from_agent=None):
        call_key = _log_call_started(self, messages, tools)
        self._patchpoc_call_key = call_key
        return _original_emit_started(
            self, messages=messages, tools=tools,
            callbacks=callbacks, available_functions=available_functions,
            from_task=from_task, from_agent=from_agent,
        )

    def _patched_emit_completed(self, response=None, call_type=None,
                                from_task=None, from_agent=None,
                                messages=None, usage=None):
        call_key = getattr(self, "_patchpoc_call_key", None)
        _log_call_completed(call_key, response, call_type, usage)
        return _original_emit_completed(
            self, response=response, call_type=call_type,
            from_task=from_task, from_agent=from_agent,
            messages=messages, usage=usage,
        )

    def _patched_emit_failed(self, error=None, from_task=None,
                             from_agent=None):
        call_key = getattr(self, "_patchpoc_call_key", None)
        _log_call_failed(call_key, error)
        return _original_emit_failed(
            self, error=error, from_task=from_task, from_agent=from_agent,
        )

    BaseLLM._emit_call_started_event = _patched_emit_started  # type: ignore[method-assign]
    BaseLLM._emit_call_completed_event = _patched_emit_completed  # type: ignore[method-assign]
    BaseLLM._emit_call_failed_event = _patched_emit_failed  # type: ignore[method-assign]

    logger.debug("Patched LLM + BaseLLM for activity log (litellm + native providers)")


# ── JSON parser patch (still needed) ────────────────────────────────────────

def _patch_crewai_json_parser() -> None:
    """Monkey-patch CrewAI's convert_to_model to use raw_decode.

    CrewAI's built-in JSON parser fails on trailing characters after valid JSON
    (e.g., when the LLM appends explanation text after a JSON object). Its
    fallback uses a greedy regex that over-captures. We replace the initial
    json.loads() with JSONDecoder.raw_decode() which stops at the first valid
    JSON boundary.
    """
    import json as _json
    from pydantic import ValidationError

    import crewai.utilities.converter as _converter
    import crewai.task as _task

    _original_convert = _converter.convert_to_model

    def _patched_convert_to_model(result, output_pydantic=None, output_json=None,
                                   agent=None, converter_cls=None):
        model = output_pydantic or output_json
        if model is None or converter_cls is not None:
            return _original_convert(
                result, output_pydantic, output_json, agent, converter_cls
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
                break

        # Fall through to original for LLM re-prompting and other recovery paths.
        # Wrap in try/except because CrewAI's handle_partial_json re-raises
        # ValidationError instead of falling through to convert_with_instructions.
        try:
            return _original_convert(
                result, output_pydantic, output_json, agent, converter_cls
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

    Safe to call multiple times. Per-run display state is reset every time,
    while framework patches, logging filters, and event subscriptions are
    installed only once per process.
    """
    global _prev_agent, _event_logger, _current_step, _step_start_time
    global _step_tool_calls, _step_tool_time
    global _framework_patched, _logging_filter_installed

    stop_live_panel()
    _prev_agent = None
    _current_step = 0
    _step_start_time = 0.0
    _step_tool_calls = 0
    _step_tool_time = 0.0
    _activity_log.reset()

    if not _framework_patched:
        _patch_crewai_json_parser()
        _patch_crewai_llm_emit()
        _framework_patched = True

    # Silence noisy third-party libraries — only errors matter
    for name in (
        "LiteLLM", "litellm", "litellm.utils", "litellm.proxy",
        "litellm.router", "litellm.cost_calculator",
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
