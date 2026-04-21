"""Task result display formatting for the Rich console.

This module extracts display logic that was previously embedded in crew.py.
For backwards compatibility, the crew.py continues to use its own copy.
New pipeline code should import from here.
"""

from __future__ import annotations

# Re-export the display functions from the existing crew module
# to avoid duplicating 500+ lines of display code.
# When the old crew.py is retired, this will become the primary location.
from patchpoc.agents.crew import (
    _detect_model_name as detect_model_name,
    _format_data_summary as format_data_summary,
    _shorten_task_name as shorten_task_name,
    _task_completion_callback as task_completion_callback,
)

__all__ = [
    "task_completion_callback",
    "format_data_summary",
    "detect_model_name",
    "shorten_task_name",
]
