"""Shared Rich console retained only for final CLI presentation helpers."""

from rich.console import Console
from rich.theme import Theme


AGENT_THEME = Theme(
    {
        "agent.name": "bold bright_magenta",
        "tool.name": "bold bright_cyan",
        "tool.error": "bold red",
        "task.done": "bold green",
        "task.name": "bold bright_white",
        "task.agent": "dim",
        "task.key": "bold bright_white",
        "task.value": "",
        "separator": "dim bright_black",
    }
)


# stderr keeps structured stdout available exclusively for NDJSON.
console = Console(stderr=True, theme=AGENT_THEME)
