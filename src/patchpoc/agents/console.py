"""Shared Rich console for agent progress output.

All intermediate agent activity (LLM calls, tool dispatches, task completions)
is rendered through this module's console instance, which writes to stderr so
it doesn't interfere with structured stdout output (JSON, final report).

The ``ActivityLog`` class provides a thread-safe, fixed-height scrolling log
of tool and LLM activity that renders inside a Rich ``Live`` display — giving
the "floating panel" effect where tool calls scroll within a pinned panel at
the bottom of the terminal.
"""

from __future__ import annotations

import threading
import textwrap
from collections import deque
from dataclasses import dataclass
from typing import Any

from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme

# ── Theme ───────────────────────────────────────────────────────────────

AGENT_THEME = Theme({
    "agent.name": "bold bright_magenta",
    "agent.transition": "bright_magenta",
    "tool.name": "bold bright_cyan",
    "tool.args": "dim",
    "tool.result": "green",
    "tool.cached": "dim italic",
    "tool.error": "bold red",
    "llm.iter": "dim",
    "timing": "dim cyan",
    "task.done": "bold green",
    "task.name": "bold bright_white",
    "task.agent": "dim",
    "task.key": "bold bright_white",
    "task.value": "",
    "separator": "dim bright_black",
    "pipeline.done": "green",
    "pipeline.active": "bold bright_cyan",
    "pipeline.pending": "dim",
    "quality.bar": "bright_cyan",
    "quality.empty": "dim",
    "quality.pass": "bold green",
    "quality.fail": "yellow",
})

# Singleton console writing to stderr (keeps stdout clean for reports/JSON)
console = Console(stderr=True, theme=AGENT_THEME)


# ── Pipeline steps ──────────────────────────────────────────────────────

PIPELINE_STEPS = ["CodeQL Query", "Deep Analysis", "Vuln Classification", "Report"]


# ── Formatting helpers ──────────────────────────────────────────────────

AGENT_ICONS = {
    "codeql": "🔎",
    "deep": "🔬",
    "research": "🔬",
    "code": "📝",
    "vuln": "🛡️",
    "report": "📊",
}


def agent_icon(role: str) -> str:
    """Pick an emoji for an agent role based on keyword matching."""
    role_lower = role.lower()
    for keyword, icon in AGENT_ICONS.items():
        if keyword in role_lower:
            return icon
    return "🤖"


def format_timing(seconds: float) -> Text:
    """Format seconds as a compact timing badge."""
    if seconds >= 60:
        mins = int(seconds // 60)
        secs = seconds % 60
        return Text(f"{mins}m{secs:.0f}s", style="timing")
    return Text(f"{seconds:.1f}s", style="timing")


def format_pipeline_progress(current_step: int, total_steps: int) -> str:
    """Return a compact pipeline visualization string with Rich markup.

    Steps are 1-indexed.  Steps before *current_step* are marked done (✓),
    the current step is marked active (►), and remaining steps are pending (○).

    Example (current_step=3, total_steps=5):
        [✓ CodeQL] → [✓ Research] → [► Analysis] → [○ Vuln] → [○ Report]
    """
    steps = PIPELINE_STEPS[:total_steps]
    # Short labels for compact display
    short = {
        "CodeQL Query": "CodeQL",
        "Deep Analysis": "Analysis",
        "Vuln Classification": "Vuln",
        "Report": "Report",
    }
    parts: list[str] = []
    for i, step in enumerate(steps, 1):
        label = short.get(step, step)
        if i < current_step:
            parts.append(f"[pipeline.done]\\[✓ {label}][/pipeline.done]")
        elif i == current_step:
            parts.append(f"[pipeline.active]\\[► {label}][/pipeline.active]")
        else:
            parts.append(f"[pipeline.pending]\\[○ {label}][/pipeline.pending]")
    return " → ".join(parts)


def format_quality_bar(score: float, threshold: float, width: int = 10) -> str:
    """Return a visual quality score bar with Rich markup.

    Example: Quality: ████████░░ 0.82/0.70
    """
    filled = int(round(score * width))
    filled = max(0, min(filled, width))
    empty = width - filled
    style = "quality.pass" if score >= threshold else "quality.fail"
    bar = f"[quality.bar]{'█' * filled}[/quality.bar][quality.empty]{'░' * empty}[/quality.empty]"
    return f"{bar} [{style}]{score:.2f}[/{style}]/[dim]{threshold:.2f}[/dim]"


# ── Tool origin classification ──────────────────────────────────────

MCP_TOOL_NAMES = frozenset({
    "compare_function_context", "get_function_context", "get_call_edges",
    "get_callers", "get_callees",
    "get_data_flow", "get_xrefs", "run_codeql_query",
})
def tool_origin(name: str) -> str:
    """Classify a tool by its origin: ``'mcp'`` or ``''``."""
    if name in MCP_TOOL_NAMES:
        return "mcp"
    return ""


# ── Activity log (floating scroll panel) ────────────────────────────

@dataclass
class ToolEntry:
    """Single entry in the activity log (tool call or LLM event)."""
    icon: str = "🔧"
    name: str = ""
    status: str = "running"   # running | done | error | cached
    elapsed: float = 0.0
    detail: str = ""
    origin: str = ""          # mcp | ws | ""
    kind: str = "tool"        # tool | llm_think | llm_tool
    content_preview: str = "" # short snippet of LLM response content
    # Rich content for Claude Code-style display
    prompt_preview: str = ""  # last user/system message snippet
    response_body: str = ""   # full LLM response text (truncated for display)
    tool_args_str: str = ""   # formatted tool arguments
    tool_result_str: str = "" # formatted tool output
    event_id: str = ""        # CrewAI start event used to pair concurrent calls


class ActivityLog:
    """Fixed-height scrolling log of agent tool/LLM activity.

    Thread-safe: Rich ``Live`` reads from a background refresh thread while
    CrewAI event handlers write from the execution thread.

    Renders as a Rich ``Panel`` with:
    - LLM call entries (thinking, tool dispatch) with elapsed timers
    - Tool call entries (MCP, workspace, other) with origin badges
    - Stats footer (LLM calls, tool calls, timing)
    """

    MAX_VISIBLE = 12

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.entries: deque[ToolEntry] = deque(maxlen=80)
        self.agent_name: str = ""
        self.agent_icon: str = "🤖"
        self.step: int = 0
        self.total_steps: int = 4
        self.thinking: bool = False
        self.thinking_start: float = 0.0
        self.llm_calls: int = 0
        self.llm_total_time: float = 0.0
        self.tool_count: int = 0
        self.tool_total_time: float = 0.0
        self.input_tokens: int = 0
        self.output_tokens: int = 0
        self.model_name: str = ""

    # ── Mutations (called from CrewAI thread) ───────────────────────

    def add(self, entry: ToolEntry) -> None:
        with self._lock:
            self.entries.append(entry)

    def update_running(self, name: str, **kwargs: Any) -> None:
        """Update the most recent *running* entry matching *name*."""
        with self._lock:
            for entry in reversed(self.entries):
                if entry.name == name and entry.status == "running":
                    for k, v in kwargs.items():
                        setattr(entry, k, v)
                    return

    def update_event(self, event_id: str | None, **kwargs: Any) -> None:
        """Update the running entry created by a specific CrewAI event."""
        if event_id is None:
            return
        with self._lock:
            for entry in reversed(self.entries):
                if entry.event_id == event_id and entry.status == "running":
                    for key, value in kwargs.items():
                        setattr(entry, key, value)
                    return

    def update_running_by_kind(self, match_kind: str, **kwargs: Any) -> None:
        """Update the most recent *running* entry matching *match_kind*."""
        with self._lock:
            for entry in reversed(self.entries):
                if entry.kind == match_kind and entry.status == "running":
                    for k, v in kwargs.items():
                        setattr(entry, k, v)
                    return

    def reset(self, *, agent_name: str = "", agent_icon: str = "🤖",
              step: int = 0, total_steps: int = 4) -> None:
        with self._lock:
            self.entries.clear()
            self.agent_name = agent_name
            self.agent_icon = agent_icon
            self.step = step
            self.total_steps = total_steps
            self.thinking = False
            self.thinking_start = 0.0
            self.llm_calls = 0
            self.llm_total_time = 0.0
            self.tool_count = 0
            self.tool_total_time = 0.0
            self.input_tokens = 0
            self.output_tokens = 0
            self.model_name = ""

    # ── Rich renderable ─────────────────────────────────────────────

    @staticmethod
    def _wrap_body(text: str, *, max_lines: int = 4, indent: str = "      ",
                   style: str = "dim") -> list[Text]:
        """Wrap a body text into indented lines, truncating after *max_lines*."""
        if not text:
            return []
        raw_lines = text.splitlines()
        out: list[Text] = []
        for raw in raw_lines[:max_lines]:
            t = Text(indent)
            t.append(textwrap.shorten(raw, 120), style=style)
            out.append(t)
        if len(raw_lines) > max_lines:
            t = Text(indent)
            t.append(f"… +{len(raw_lines) - max_lines} more lines", style="dim italic")
            out.append(t)
        return out

    def __rich__(self) -> Panel:
        import time as _time

        with self._lock:
            lines: list[Text] = []

            # Show most recent MAX_VISIBLE entries (each entry may produce
            # multiple rendered lines, so budget carefully).
            visible = list(self.entries)[-self.MAX_VISIBLE:]

            for entry in visible:
                line = Text("  ")

                if entry.kind in ("llm_think", "llm_tool"):
                    # ── LLM call entry ──────────────────────────────────
                    if entry.status == "running":
                        elapsed_now = _time.time() - self.thinking_start if self.thinking_start else 0.0
                        line.append(f"{entry.icon} ", style="bright_yellow")
                        line.append(entry.name, style="bold bright_white")
                        line.append(f"  {elapsed_now:.0f}s", style="dim bright_yellow")
                        line.append(" ⏳", style="bright_yellow")
                        if entry.detail:
                            line.append(f"  {entry.detail}", style="dim")
                        lines.append(line)

                        # Show prompt preview while thinking
                        if entry.prompt_preview:
                            p = Text("    📝 ", style="dim bright_magenta")
                            p.append(textwrap.shorten(entry.prompt_preview, 110),
                                     style="dim bright_magenta")
                            lines.append(p)

                        # Show streaming response body as it comes in
                        if entry.response_body:
                            lines.extend(self._wrap_body(
                                entry.response_body, max_lines=3,
                                indent="      ", style="dim bright_white",
                            ))
                    else:
                        # Completed LLM call
                        style = "bold bright_white" if entry.kind == "llm_think" else "bold bright_cyan"
                        line.append(f"{entry.icon} ", style=style)
                        line.append(entry.name, style=style)
                        line.append("  → ", style="dim")
                        line.append_text(format_timing(entry.elapsed))
                        if entry.detail:
                            line.append(f" · {entry.detail}", style="dim")
                        lines.append(line)

                        # Prompt preview (dim)
                        if entry.prompt_preview:
                            p = Text("    📝 ", style="dim")
                            p.append(textwrap.shorten(entry.prompt_preview, 110),
                                     style="dim")
                            lines.append(p)

                        # Response body preview
                        if entry.response_body:
                            lines.extend(self._wrap_body(
                                entry.response_body, max_lines=4,
                                indent="      ", style="dim bright_white",
                            ))
                        elif entry.content_preview:
                            preview_line = Text("      ")
                            preview_line.append(
                                textwrap.shorten(entry.content_preview, 100),
                                style="dim italic",
                            )
                            lines.append(preview_line)
                else:
                    # ── Tool call entry ─────────────────────────────────
                    icon_style = "bold red" if entry.status == "error" else "bold bright_cyan"
                    line.append(f"{entry.icon} ", style=icon_style)

                    if entry.origin:
                        badge = {"mcp": "MCP", "ws": "WS"}.get(entry.origin, "")
                        if badge:
                            line.append(f"[{badge}] ", style="dim bright_cyan")

                    name_style = "tool.error" if entry.status == "error" else "tool.name"
                    line.append(entry.name, style=name_style)

                    if entry.status == "running":
                        line.append("  ⏳", style="bright_yellow")
                    elif entry.status == "done":
                        line.append("  → ", style="dim")
                        line.append_text(format_timing(entry.elapsed))
                        line.append(" ✓", style="green")
                    elif entry.status == "cached":
                        line.append("  → ", style="dim")
                        line.append_text(format_timing(entry.elapsed))
                        line.append(" cached", style="dim italic")
                    elif entry.status == "error":
                        line.append(" ✗ ", style="bold red")
                        if entry.detail:
                            line.append(
                                textwrap.shorten(entry.detail, 80),
                                style="dim red",
                            )

                    if entry.detail and entry.status == "done":
                        line.append(f" · {entry.detail}", style="dim")

                    lines.append(line)

                    # Tool arguments
                    if entry.tool_args_str:
                        a = Text("    ▸ ", style="dim bright_cyan")
                        a.append(textwrap.shorten(entry.tool_args_str, 110),
                                 style="dim")
                        lines.append(a)

                    # Tool result (output)
                    if entry.tool_result_str and entry.status != "running":
                        lines.extend(self._wrap_body(
                            entry.tool_result_str, max_lines=3,
                            indent="      ", style="dim green",
                        ))

            # Scrolled-off indicator
            total_entries = len(self.entries)
            if total_entries > self.MAX_VISIBLE:
                hidden = total_entries - self.MAX_VISIBLE
                lines.insert(0, Text(
                    f"  ↑ {hidden} earlier entr{'y' if hidden == 1 else 'ies'}",
                    style="dim",
                ))

            # Minimum visible height
            while len(lines) < 2:
                lines.append(Text(""))

            # Stats footer
            stats = Text("  ")
            if self.model_name:
                stats.append(f"🧠 {self.model_name}", style="dim bright_magenta")
                stats.append("  ", style="dim")
            stats.append(f"⚡ {self.llm_calls} LLM", style="dim")
            if self.llm_total_time > 0:
                stats.append(f" · {self.llm_total_time:.0f}s", style="dim cyan")
            stats.append(f"    🔧 {self.tool_count} tools", style="dim")
            if self.tool_total_time > 0:
                stats.append(f" · {self.tool_total_time:.1f}s", style="dim cyan")
            if self.input_tokens > 0 or self.output_tokens > 0:
                stats.append(
                    f"    📊 {self.input_tokens:,}→{self.output_tokens:,} tok",
                    style="dim",
                )
            lines.append(Text(""))
            lines.append(stats)

            content = Group(*lines)

            title = (
                f"{self.agent_icon} {self.agent_name}"
                if self.agent_name else "Activity"
            )
            subtitle = f"Step {self.step}/{self.total_steps}" if self.step else ""

            return Panel(
                content,
                title=f"[bold bright_cyan]{title}[/bold bright_cyan]",
                subtitle=f"[dim]{subtitle}[/dim]" if subtitle else None,
                border_style="dim bright_cyan",
                padding=(0, 1),
            )
