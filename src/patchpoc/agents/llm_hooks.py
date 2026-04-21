"""Rich-formatted agent activity feed via CrewAI event bus.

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

import json
import logging
import textwrap
import time
from typing import Any

from rich.text import Text

from patchpoc.agents.console import agent_icon, console, format_timing

logger = logging.getLogger("patchpoc.llm")

# ── State ───────────────────────────────────────────────────────────────────

# Track timing per LLM call (keyed by call_id)
_call_starts: dict[str, float] = {}
_prev_agent: str | None = None

# Global counter of tool calls made by agents during a crew run.
# Reset before each crew.kickoff() via reset_tool_call_counter().
_agent_tool_call_count: int = 0

# Module-level singleton — keeps bus subscriptions alive for the process lifetime
_event_logger: _EventLogger | None = None


def reset_tool_call_counter() -> None:
    """Reset the tool-call counter to 0 (call before crew.kickoff)."""
    global _agent_tool_call_count
    _agent_tool_call_count = 0


def get_tool_call_count() -> int:
    """Return the number of tool calls agents made since the last reset."""
    return _agent_tool_call_count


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
            LLMCallStartedEvent,
            LLMCallType,
        )
        from crewai.events.types.tool_usage_events import (
            ToolUsageErrorEvent,
            ToolUsageFinishedEvent,
            ToolUsageStartedEvent,
        )

        # ── Agent transitions ───────────────────────────────────────────

        @crewai_event_bus.on(AgentExecutionStartedEvent)
        def on_agent_started(_source: Any, event: AgentExecutionStartedEvent) -> None:
            global _prev_agent
            agent_role = getattr(event.agent, "role", None)
            if not agent_role:
                return

            if agent_role != _prev_agent:
                icon = agent_icon(agent_role)
                style = "agent.transition"
                label_style = "agent.name" if _prev_agent is None else "agent.transition"
                console.print()
                console.rule(
                    f"[{label_style}]{icon} {agent_role}[/{label_style}]",
                    style=style,
                )
                _prev_agent = agent_role

        # ── LLM call timing ────────────────────────────────────────────

        @crewai_event_bus.on(LLMCallStartedEvent)
        def on_llm_started(_source: Any, event: LLMCallStartedEvent) -> None:
            call_id = getattr(event, "call_id", "")
            _call_starts[call_id] = time.time()

            msg_count = len(event.messages) if event.messages else 0
            line = Text("    LLM", style="llm.iter")
            line.append(f" · {msg_count} messages", style="llm.iter")
            console.print(line)

        @crewai_event_bus.on(LLMCallCompletedEvent)
        def on_llm_completed(_source: Any, event: LLMCallCompletedEvent) -> None:
            call_id = getattr(event, "call_id", "")
            start = _call_starts.pop(call_id, None)
            elapsed = time.time() - start if start else 0.0

            is_tool_call = event.call_type == LLMCallType.TOOL_CALL

            response = event.response
            if isinstance(response, str):
                resp_len = len(response)
            elif isinstance(response, list):
                resp_len = len(response)
            else:
                resp_len = 0

            line = Text("    ")
            if is_tool_call:
                line.append("⚡ tool call", style="bold bright_cyan")
                line.append(" ")
                line.append_text(format_timing(elapsed))
                if isinstance(response, list):
                    line.append(f" · {resp_len} call{'s' if resp_len != 1 else ''}", style="dim")
                else:
                    line.append(f" · {resp_len:,} chars", style="dim")
            else:
                line.append("💬 response", style="bold bright_white")
                line.append(" ")
                line.append_text(format_timing(elapsed))
                line.append(f" · {resp_len:,} chars", style="dim")
            console.print(line)

        # ── Tool execution ──────────────────────────────────────────────

        @crewai_event_bus.on(ToolUsageStartedEvent)
        def on_tool_started(_source: Any, event: ToolUsageStartedEvent) -> None:
            global _agent_tool_call_count
            _agent_tool_call_count += 1
            tool_name = event.tool_name or "?"
            args = event.tool_args
            if isinstance(args, dict):
                args_summary = ", ".join(
                    f"{k}={textwrap.shorten(repr(v), 200)}"
                    for k, v in list(args.items())[:10]
                )
            else:
                args_summary = textwrap.shorten(str(args), 400)

            line = Text("    → ", style="bold bright_cyan")
            line.append(tool_name, style="tool.name")
            line.append(f"({args_summary})", style="tool.args")
            console.print(line)

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug("  → tool args (full) %s: %s", tool_name, args)

        @crewai_event_bus.on(ToolUsageFinishedEvent)
        def on_tool_finished(_source: Any, event: ToolUsageFinishedEvent) -> None:
            tool_name = event.tool_name or "?"
            elapsed = (event.finished_at - event.started_at).total_seconds()
            output = event.output
            if isinstance(output, str):
                output_summary = textwrap.shorten(output, 120)
            else:
                try:
                    output_summary = textwrap.shorten(json.dumps(output), 120)
                except (TypeError, ValueError):
                    output_summary = textwrap.shorten(repr(output), 120)

            line = Text("    ← ", style="bold green")
            line.append(tool_name, style="tool.name")
            line.append(" ")
            line.append_text(format_timing(elapsed))
            if event.from_cache:
                line.append(" cached", style="tool.cached")
            line.append(f" · {output_summary}", style="dim")
            console.print(line)

        @crewai_event_bus.on(ToolUsageErrorEvent)
        def on_tool_error(_source: Any, event: ToolUsageErrorEvent) -> None:
            tool_name = event.tool_name or "?"
            error_msg = textwrap.shorten(str(event.error), 200)

            line = Text("    ✗ ", style="bold red")
            line.append(tool_name, style="tool.name")
            line.append(f" {error_msg}", style="tool.error")
            console.print(line)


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
    global _prev_agent, _event_logger

    _prev_agent = None

    _patch_crewai_json_parser()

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
