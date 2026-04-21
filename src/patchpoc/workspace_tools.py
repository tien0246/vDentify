"""Sandboxed workspace tools for CrewAI agents.

Provides file read, write, and directory listing operations restricted to a
single workspace directory (typically the ``output/`` folder).  All paths are
resolved and validated to prevent directory traversal.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from crewai.tools import BaseTool
from pydantic import Field

logger = logging.getLogger("patchpoc.workspace")

# Maximum file size agents are allowed to write (256 KB)
MAX_WRITE_SIZE = 256 * 1024


def _safe_resolve(workspace: Path, relative: str) -> Path:
    """Resolve *relative* inside *workspace*, rejecting traversal attempts.

    Raises ``PermissionError`` if the resolved path escapes the workspace.
    """
    # Normalise: strip leading slashes so it's always treated as relative
    cleaned = relative.lstrip("/").lstrip("\\")
    resolved = (workspace / cleaned).resolve()
    ws_resolved = workspace.resolve()
    try:
        resolved.relative_to(ws_resolved)
    except ValueError:
        raise PermissionError(
            f"Path '{relative}' resolves outside workspace ({ws_resolved})"
        )
    return resolved


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------


class WorkspaceWriteTool(BaseTool):
    """Write or append text content to a file in the agent workspace."""

    name: str = "workspace_write"
    description: str = (
        "Write text content to a file in the workspace. "
        "Provide a relative path (e.g. 'notes/analysis.md') and the content. "
        "Parent directories are created automatically. "
        "Set mode='append' to add to an existing file instead of overwriting."
    )
    workspace: Path = Field(description="Root workspace directory")

    def _run(self, path: str, content: str, mode: str = "overwrite") -> str:
        """Execute the write operation."""
        try:
            target = _safe_resolve(self.workspace, path)
        except PermissionError as e:
            return f"Error: {e}"

        if len(content) > MAX_WRITE_SIZE:
            return (
                f"Error: content size ({len(content)} bytes) exceeds "
                f"limit ({MAX_WRITE_SIZE} bytes)"
            )

        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            open_mode = "a" if mode == "append" else "w"
            target.write_text(content) if open_mode == "w" else _append(target, content)
            logger.info("workspace_write: %s (%d bytes, %s)", path, len(content), mode)
            return f"OK: wrote {len(content)} bytes to {path}"
        except OSError as e:
            return f"Error writing {path}: {e}"


def _append(path: Path, content: str) -> None:
    with open(path, "a") as f:
        f.write(content)


class WorkspaceReadTool(BaseTool):
    """Read text content from a file in the agent workspace."""

    name: str = "workspace_read"
    description: str = (
        "Read text content from a file in the workspace. "
        "Provide a relative path (e.g. 'notes/analysis.md'). "
        "Returns the file content as text. "
        "For large files, use offset and limit to read a portion."
    )
    workspace: Path = Field(description="Root workspace directory")

    def _run(self, path: str, offset: int = 0, limit: int = 0) -> str:
        """Execute the read operation."""
        try:
            target = _safe_resolve(self.workspace, path)
        except PermissionError as e:
            return f"Error: {e}"

        if not target.exists():
            return f"Error: file not found: {path}"
        if not target.is_file():
            return f"Error: not a file: {path}"

        try:
            text = target.read_text(errors="replace")
            if offset > 0:
                text = text[offset:]
            if limit > 0:
                text = text[:limit]
            logger.info("workspace_read: %s (%d chars)", path, len(text))
            return text
        except OSError as e:
            return f"Error reading {path}: {e}"


class WorkspaceListTool(BaseTool):
    """List files and directories in the agent workspace."""

    name: str = "workspace_list"
    description: str = (
        "List files and directories in the workspace. "
        "Provide a relative directory path (e.g. '.' for root, 'notes/' for a subfolder). "
        "Returns a listing with file sizes. Use this to discover available files."
    )
    workspace: Path = Field(description="Root workspace directory")

    def _run(self, path: str = ".") -> str:
        """Execute the listing operation."""
        try:
            target = _safe_resolve(self.workspace, path)
        except PermissionError as e:
            return f"Error: {e}"

        if not target.exists():
            return f"Error: directory not found: {path}"
        if not target.is_dir():
            return f"Error: not a directory: {path}"

        try:
            entries = sorted(target.iterdir())
            lines = []
            for entry in entries:
                rel = entry.relative_to(self.workspace.resolve())
                if entry.is_dir():
                    lines.append(f"  {rel}/")
                else:
                    size = entry.stat().st_size
                    lines.append(f"  {rel}  ({_human_size(size)})")
            header = f"Workspace: {path}/ ({len(entries)} entries)"
            logger.info("workspace_list: %s (%d entries)", path, len(entries))
            return header + "\n" + "\n".join(lines) if lines else header + "\n  (empty)"
        except OSError as e:
            return f"Error listing {path}: {e}"


def _human_size(size: int) -> str:
    """Format bytes as human-readable size."""
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def create_workspace_tools(workspace: Path) -> list[BaseTool]:
    """Create sandboxed workspace tools rooted at the given directory.

    Args:
        workspace: Root directory for all file operations.
            Agents cannot read or write outside this directory.

    Returns:
        List of [WorkspaceWriteTool, WorkspaceReadTool, WorkspaceListTool].
    """
    workspace = workspace.resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    logger.info("Workspace tools initialised at: %s", workspace)

    return [
        WorkspaceWriteTool(workspace=workspace),
        WorkspaceReadTool(workspace=workspace),
        WorkspaceListTool(workspace=workspace),
    ]
