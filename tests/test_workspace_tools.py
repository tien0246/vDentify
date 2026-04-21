"""Tests for sandboxed workspace tools."""

from __future__ import annotations

import pytest
from pathlib import Path

from patchpoc.workspace_tools import (
    _safe_resolve,
    create_workspace_tools,
    WorkspaceWriteTool,
    WorkspaceReadTool,
    WorkspaceListTool,
    MAX_WRITE_SIZE,
)


# ── Path resolution & traversal prevention ──────────────────────────


class TestSafeResolve:
    """Tests for _safe_resolve path validation."""

    def test_simple_relative_path(self, tmp_path):
        result = _safe_resolve(tmp_path, "notes/analysis.md")
        assert result == tmp_path / "notes" / "analysis.md"

    def test_root_path(self, tmp_path):
        result = _safe_resolve(tmp_path, ".")
        assert result == tmp_path.resolve()

    def test_rejects_parent_traversal(self, tmp_path):
        with pytest.raises(PermissionError, match="outside workspace"):
            _safe_resolve(tmp_path, "../etc/passwd")

    def test_absolute_path_stripped_to_relative(self, tmp_path):
        # Leading slashes are stripped, so /etc/passwd becomes etc/passwd
        # which resolves safely inside the workspace
        result = _safe_resolve(tmp_path, "/etc/passwd")
        assert str(result).startswith(str(tmp_path.resolve()))

    def test_rejects_double_dot_in_middle(self, tmp_path):
        with pytest.raises(PermissionError, match="outside workspace"):
            _safe_resolve(tmp_path, "a/b/../../..")

    def test_strips_leading_slash(self, tmp_path):
        # Leading slash is stripped, treated as relative
        result = _safe_resolve(tmp_path, "/notes/file.txt")
        assert str(result).startswith(str(tmp_path.resolve()))

    def test_nested_path(self, tmp_path):
        result = _safe_resolve(tmp_path, "a/b/c/d.txt")
        assert result == tmp_path / "a" / "b" / "c" / "d.txt"


# ── WorkspaceWriteTool ──────────────────────────────────────────────


class TestWorkspaceWriteTool:
    """Tests for workspace_write tool."""

    def test_write_creates_file(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        result = tool._run(path="test.txt", content="hello world")
        assert "OK" in result
        assert (tmp_path / "test.txt").read_text() == "hello world"

    def test_write_creates_parent_dirs(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        result = tool._run(path="a/b/c/deep.txt", content="nested")
        assert "OK" in result
        assert (tmp_path / "a" / "b" / "c" / "deep.txt").read_text() == "nested"

    def test_write_overwrites_by_default(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        tool._run(path="file.txt", content="first")
        tool._run(path="file.txt", content="second")
        assert (tmp_path / "file.txt").read_text() == "second"

    def test_write_append_mode(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        tool._run(path="log.txt", content="line1\n")
        tool._run(path="log.txt", content="line2\n", mode="append")
        assert (tmp_path / "log.txt").read_text() == "line1\nline2\n"

    def test_write_rejects_traversal(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        result = tool._run(path="../escape.txt", content="bad")
        assert "Error" in result
        assert "outside workspace" in result

    def test_write_rejects_oversized_content(self, tmp_path):
        tool = WorkspaceWriteTool(workspace=tmp_path)
        big_content = "x" * (MAX_WRITE_SIZE + 1)
        result = tool._run(path="big.txt", content=big_content)
        assert "Error" in result
        assert "exceeds limit" in result


# ── WorkspaceReadTool ───────────────────────────────────────────────


class TestWorkspaceReadTool:
    """Tests for workspace_read tool."""

    def test_read_existing_file(self, tmp_path):
        (tmp_path / "data.txt").write_text("content here")
        tool = WorkspaceReadTool(workspace=tmp_path)
        result = tool._run(path="data.txt")
        assert result == "content here"

    def test_read_nonexistent_file(self, tmp_path):
        tool = WorkspaceReadTool(workspace=tmp_path)
        result = tool._run(path="missing.txt")
        assert "Error" in result
        assert "not found" in result

    def test_read_rejects_traversal(self, tmp_path):
        tool = WorkspaceReadTool(workspace=tmp_path)
        result = tool._run(path="../../../etc/passwd")
        assert "Error" in result
        assert "outside workspace" in result

    def test_read_with_offset_and_limit(self, tmp_path):
        (tmp_path / "data.txt").write_text("0123456789")
        tool = WorkspaceReadTool(workspace=tmp_path)
        result = tool._run(path="data.txt", offset=3, limit=4)
        assert result == "3456"

    def test_read_directory_returns_error(self, tmp_path):
        (tmp_path / "subdir").mkdir()
        tool = WorkspaceReadTool(workspace=tmp_path)
        result = tool._run(path="subdir")
        assert "Error" in result
        assert "not a file" in result


# ── WorkspaceListTool ───────────────────────────────────────────────


class TestWorkspaceListTool:
    """Tests for workspace_list tool."""

    def test_list_root(self, tmp_path):
        (tmp_path / "file1.txt").write_text("a")
        (tmp_path / "file2.md").write_text("bb")
        (tmp_path / "subdir").mkdir()
        tool = WorkspaceListTool(workspace=tmp_path)
        result = tool._run(path=".")
        assert "file1.txt" in result
        assert "file2.md" in result
        assert "subdir/" in result
        assert "3 entries" in result

    def test_list_empty_dir(self, tmp_path):
        (tmp_path / "empty").mkdir()
        tool = WorkspaceListTool(workspace=tmp_path)
        result = tool._run(path="empty")
        assert "(empty)" in result

    def test_list_rejects_traversal(self, tmp_path):
        tool = WorkspaceListTool(workspace=tmp_path)
        result = tool._run(path="../..")
        assert "Error" in result
        assert "outside workspace" in result

    def test_list_nonexistent_dir(self, tmp_path):
        tool = WorkspaceListTool(workspace=tmp_path)
        result = tool._run(path="nope")
        assert "Error" in result
        assert "not found" in result


# ── Factory ─────────────────────────────────────────────────────────


class TestCreateWorkspaceTools:
    """Tests for create_workspace_tools factory."""

    def test_creates_three_tools(self, tmp_path):
        tools = create_workspace_tools(tmp_path)
        assert len(tools) == 3
        names = {t.name for t in tools}
        assert names == {"workspace_write", "workspace_read", "workspace_list"}

    def test_creates_workspace_dir(self, tmp_path):
        new_dir = tmp_path / "new_workspace"
        assert not new_dir.exists()
        create_workspace_tools(new_dir)
        assert new_dir.exists()

    def test_tools_share_workspace(self, tmp_path):
        tools = create_workspace_tools(tmp_path)
        write_tool = next(t for t in tools if t.name == "workspace_write")
        read_tool = next(t for t in tools if t.name == "workspace_read")

        write_tool._run(path="shared.txt", content="hello from write")
        content = read_tool._run(path="shared.txt")
        assert content == "hello from write"
