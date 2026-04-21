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

import logging
import textwrap
import time
from typing import Any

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

# ── State ───────────────────────────────────────────────────────────────────

# Track timing per LLM call (keyed by call_id)
_call_starts: dict[str, float] = {}
_prev_agent: str | None = None

# Global counter of tool calls made by agents during a crew run.
# Reset before each crew.kickoff() via reset_tool_call_counter().
_agent_tool_call_count: int = 0

# Pipeline step tracking
_current_step: int = 0
_total_steps: int = 4
_step_start_time: float = 0.0
_step_tool_calls: int = 0
_step_tool_time: float = 0.0

# Live panel state
_activity_log: ActivityLog = ActivityLog()
_live: Any = None  # rich.live.Live | None

# Module-level singleton — keeps bus subscriptions alive for the process lifetime
_event_logger: _EventLogger | None = None


def reset_tool_call_counter() -> None:
    """Reset the tool-call counter to 0 (call before crew.kickoff)."""
    global _agent_tool_call_count
    _agent_tool_call_count = 0


def get_tool_call_count() -> int:
    """Return the number of tool calls agents made since the last reset."""
    return _agent_tool_call_count


def get_current_step() -> int:
    """Return the current pipeline step (1-indexed, 0 if not started)."""
    return _current_step


def set_total_steps(total: int) -> None:
    """Set the total number of pipeline steps."""
    global _total_steps
    _total_steps = total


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
            LLMCallType,
            LLMStreamChunkEvent,
            LLMThinkingChunkEvent,
        )
        from crewai.events.types.tool_usage_events import (
            ToolUsageErrorEvent,
            ToolUsageFinishedEvent,
            ToolUsageStartedEvent,
        )

        # ── Shared mutable state for streaming ──────────────────────────
        _stream_state = {"chars": 0, "thinking": ""}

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
            _agent_tool_call_count += 1

            tool_name = event.tool_name or "?"
            origin = tool_origin(tool_name)

            _activity_log.add(ToolEntry(
                icon="🔧",
                name=tool_name,
                status="running",
                origin=origin,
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
            elapsed = (event.finished_at - event.started_at).total_seconds()
            _step_tool_calls += 1
            _step_tool_time += elapsed

            status = "cached" if event.from_cache else "done"
            _activity_log.update_running(
                tool_name,
                status=status,
                elapsed=elapsed,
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

            _activity_log.update_running(
                tool_name,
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


def _patch_crewai_llm_emit() -> None:
    """Monkey-patch BaseLLM emit methods to update activity log synchronously.

    CrewAI's event bus runs sync handlers in a ThreadPoolExecutor, which means
    our event handlers run on a different thread.  When the LLM call completes,
    the event bus ``emit()`` returns immediately and our handler might not run
    until much later — after the Live panel has already been stopped/reset for
    the next agent.

    This patch intercepts the emit methods on ``BaseLLM`` to update the
    activity log directly on the calling thread, guaranteeing immediate
    visibility in the floating panel.
    """
    import sys as _sys
    from crewai.llms.base_llm import BaseLLM

    _original_emit_completed = BaseLLM._emit_call_completed_event
    _original_emit_failed = BaseLLM._emit_call_failed_event
    _original_emit_started = BaseLLM._emit_call_started_event

    def _patched_emit_started(self, **kwargs):
        """Intercept LLM call start to update activity log synchronously."""
        try:
            call_id_val = kwargs.get("call_id") or ""
            _call_starts[call_id_val if call_id_val else str(id(self))] = time.time()
            _activity_log.thinking = True
            _activity_log.thinking_start = time.time()

            model = getattr(self, "model", "") or ""
            if model:
                short = model.rsplit("/", 1)[-1] if "/" in model else model
                _activity_log.model_name = short

            messages = kwargs.get("messages")
            msg_count = len(messages) if isinstance(messages, list) else 0
            tools = kwargs.get("tools")
            tool_count = len(tools) if isinstance(tools, list) else 0

            parts = []
            if msg_count:
                parts.append(f"{msg_count} msgs")
            if tool_count:
                parts.append(f"{tool_count} tools")

            _activity_log.add(ToolEntry(
                icon="💭", name="Thinking", status="running",
                detail=" · ".join(parts), kind="llm_think",
            ))
        except Exception:
            pass
        return _original_emit_started(self, **kwargs)

    def _patched_emit_completed(self, **kwargs):
        """Intercept LLM call completion to update activity log synchronously."""
        try:
            response = kwargs.get("response")
            call_type = kwargs.get("call_type")
            usage = kwargs.get("usage") or {}

            # Resolve elapsed — match call_id from kwargs, fall back to first entry
            call_id_val = kwargs.get("call_id") or ""
            if call_id_val and call_id_val in _call_starts:
                start = _call_starts.pop(call_id_val)
            else:
                # Fallback: pop first entry (single concurrent call case)
                for k in list(_call_starts):
                    start = _call_starts.pop(k, None)
                    break
                else:
                    start = None
            elapsed = time.time() - start if start else 0.0

            _activity_log.thinking = False
            _activity_log.thinking_start = 0.0
            _activity_log.llm_calls += 1
            _activity_log.llm_total_time += elapsed

            # Token usage
            in_tok = usage.get("prompt_tokens", 0) or usage.get("input_tokens", 0) or 0
            out_tok = usage.get("completion_tokens", 0) or usage.get("output_tokens", 0) or 0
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

            detail_parts = []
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

            # Content preview
            content_preview = ""
            if isinstance(response, str) and response.strip():
                content_preview = _extract_preview(response)
            elif isinstance(response, list):
                tool_names = []
                for tc in response:
                    if isinstance(tc, dict):
                        fn = tc.get("function", {})
                        name = fn.get("name", "") if isinstance(fn, dict) else ""
                    else:
                        name = getattr(getattr(tc, "function", None), "name", "")
                    if name:
                        tool_names.append(name)
                if tool_names:
                    content_preview = "→ " + ", ".join(tool_names)

            if is_tool_call:
                _activity_log.update_running_by_kind(
                    "llm_think", icon="⚡", name="Tool dispatch", status="done",
                    elapsed=elapsed, detail=detail, kind="llm_tool",
                    content_preview=content_preview,
                )
            else:
                _activity_log.update_running_by_kind(
                    "llm_think", icon="💬", name="Response", status="done",
                    elapsed=elapsed, detail=detail,
                    content_preview=content_preview,
                )

            # Print to console when Live not active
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
        return _original_emit_completed(self, **kwargs)

    def _patched_emit_failed(self, **kwargs):
        """Intercept LLM call failure to update activity log synchronously."""
        try:
            error = kwargs.get("error", "unknown")
            call_id_val = kwargs.get("call_id") or ""
            if call_id_val and call_id_val in _call_starts:
                start = _call_starts.pop(call_id_val)
            else:
                for k in list(_call_starts):
                    start = _call_starts.pop(k, None)
                    break
                else:
                    start = None
            elapsed = time.time() - start if start else 0.0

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
        return _original_emit_failed(self, **kwargs)

    BaseLLM._emit_call_started_event = _patched_emit_started
    BaseLLM._emit_call_completed_event = _patched_emit_completed
    BaseLLM._emit_call_failed_event = _patched_emit_failed
    logger.debug("Patched BaseLLM emit methods for synchronous activity log updates")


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

    Safe to call multiple times — a fresh _EventLogger instance is created each
    time (e.g., between analysis runs).
    """
    global _prev_agent, _event_logger, _current_step, _step_start_time
    global _step_tool_calls, _step_tool_time

    stop_live_panel()
    _prev_agent = None
    _current_step = 0
    _step_start_time = 0.0
    _step_tool_calls = 0
    _step_tool_time = 0.0
    _activity_log.reset()

    _patch_crewai_json_parser()
    _patch_crewai_llm_emit()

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

    logging.getLogger().addFilter(_CrewAIToolValidationFilter())

    try:
        _event_logger = _EventLogger()
        logger.info("Event bus logging registered (agent + LLM + tool events)")
    except Exception as exc:  # pragma: no cover
        logger.warning("Event bus logging failed: %s", exc)
        logger.info("Logging hooks not registered — output will be minimal")
