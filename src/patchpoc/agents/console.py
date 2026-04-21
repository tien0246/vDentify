"""Shared Rich console for agent progress output.

All intermediate agent activity (LLM calls, tool dispatches, task completions)
is rendered through this module's console instance, which writes to stderr so
it doesn't interfere with structured stdout output (JSON, final report).
"""

from __future__ import annotations

from rich.console import Console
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
})

# Singleton console writing to stderr (keeps stdout clean for reports/JSON)
console = Console(stderr=True, theme=AGENT_THEME)


# ── Formatting helpers ──────────────────────────────────────────────────

AGENT_ICONS = {
    "codeql": "🔎",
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
