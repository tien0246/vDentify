"""Unified-diff parsing into per-file changed line numbers.

The oracle needs to know which source lines a patch touched on each side of the
change, because the DWARF line program maps those lines to the instruction
ranges that constitute ground truth. Both sides are tracked separately: a
deleted line exists only in the before binary and an added line only in the
after binary.

Parsing is purely structural. No rule here inspects a path, a file suffix, or
the content of a change.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_DIFF_GIT = re.compile(r"^diff --git ")
_OLD_FILE = re.compile(r"^--- (?:a/)?(.*?)(?:\t.*)?$")
_NEW_FILE = re.compile(r"^\+\+\+ (?:b/)?(.*?)(?:\t.*)?$")
_HUNK = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: (.*))?$",
)
_C_FUNCTION = re.compile(
    r"^(?!\s*#).*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(",
)

_DEV_NULL = "/dev/null"

# Every line of a hunk body carries one of these prefixes, so a line with any
# other prefix cannot be content and must be structure.
_BODY_PREFIXES = " -+\\"


@dataclass(frozen=True)
class FileChange:
    """Changed line numbers for one file, on each side of the patch."""

    before_path: str
    after_path: str
    before_lines: frozenset[int]
    after_lines: frozenset[int]
    function_hints: frozenset[str] = frozenset()

    @property
    def is_addition(self) -> bool:
        return not self.before_path

    @property
    def is_deletion(self) -> bool:
        return not self.after_path


@dataclass
class _FileAccumulator:
    before_path: str = ""
    after_path: str = ""
    before_lines: set[int] | None = None
    after_lines: set[int] | None = None
    function_hints: set[str] | None = None

    def __post_init__(self) -> None:
        self.before_lines = set()
        self.after_lines = set()
        self.function_hints = set()

    def has_lines(self) -> bool:
        return bool(self.before_lines or self.after_lines)

    def finish(self) -> FileChange | None:
        assert (
            self.before_lines is not None
        )
        assert (
            self.after_lines is not None
        )
        assert (
            self.function_hints is not None
        )
        if not self.before_lines and not self.after_lines:
            return None
        return FileChange(
            before_path=self.before_path,
            after_path=self.after_path,
            before_lines=frozenset(self.before_lines),
            after_lines=frozenset(self.after_lines),
            function_hints=frozenset(self.function_hints),
        )


def _normalize(path: str) -> str:
    """Return a repository-relative path, or ``""`` for an absent side."""
    stripped = path.strip()
    if not stripped or stripped == _DEV_NULL:
        return ""
    return stripped


def _split_lines(text: str) -> list[str]:
    """Split a diff into lines on newlines only.

    ``str.splitlines`` also breaks on form feed, vertical tab, bare carriage
    return, and several Unicode separators. None of those end a line in a diff,
    and a form feed inside a C source line is routine, so splitting on them
    would insert a phantom line and shift every subsequent line number.
    """
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def parse_unified_diff(text: str) -> tuple[FileChange, ...]:
    r"""Parse a unified diff into per-file changed line numbers.

    Two rules keep patch content from being read as structure. Inside a hunk,
    only lines prefixed ``' '``, ``'-'``, ``'+'``, or ``'\\'`` are body, so a
    ``@@`` or ``diff --git`` line always ends the hunk regardless of the
    declared counts. Among the body prefixes, the counts the ``@@`` header
    declares decide where the hunk ends, so a deleted line reading
    ``-- end of section`` or an added ``++i;`` is treated as content rather than
    as a file header.

    Files whose only difference is a mode or rename with no hunks are omitted:
    they change no line, so they contribute no instruction range.
    """
    changes: list[FileChange] = []
    current: _FileAccumulator | None = None
    before_line = 0
    after_line = 0
    before_remaining = 0
    after_remaining = 0

    def flush() -> None:
        nonlocal current
        if current is not None:
            completed = current.finish()
            if completed is not None:
                changes.append(completed)
        current = None

    def in_hunk() -> bool:
        return before_remaining > 0 or after_remaining > 0

    for raw in _split_lines(text):
        body = in_hunk() and (raw == "" or raw[0] in _BODY_PREFIXES)
        if not body:
            # Anything that is not a body line closes the hunk, whatever the
            # declared counts said.
            before_remaining = 0
            after_remaining = 0

            if _DIFF_GIT.match(raw):
                flush()
                current = _FileAccumulator()
                continue

            if raw.startswith("--- "):
                match = _OLD_FILE.match(raw)
                if match is not None:
                    # A `---` line after a file already has hunks starts the
                    # next file. Plain `diff -u` output carries no
                    # `diff --git` header to separate them.
                    if current is None or current.has_lines():
                        flush()
                        current = _FileAccumulator()
                    current.before_path = _normalize(match.group(1))
                    continue

            if raw.startswith("+++ "):
                match = _NEW_FILE.match(raw)
                if match is not None:
                    if current is None:
                        current = _FileAccumulator()
                    current.after_path = _normalize(match.group(1))
                    continue

            hunk = _HUNK.match(raw)
            if hunk is not None:
                if current is None:
                    current = _FileAccumulator()
                assert current.function_hints is not None
                before_line = int(hunk.group(1))
                after_line = int(hunk.group(3))
                # An omitted count means one line, per the unified diff format.
                before_remaining = int(hunk.group(2)) if hunk.group(2) else 1
                after_remaining = int(hunk.group(4)) if hunk.group(4) else 1
                section = hunk.group(5) or ""
                function = _C_FUNCTION.match(section)
                if function is not None:
                    current.function_hints.add(function.group(1))
                continue

            continue

        if current is None:
            continue
        assert current.before_lines is not None
        assert current.after_lines is not None

        if raw.startswith("\\"):
            # "\ No newline at end of file" annotates the previous line and is
            # not itself a line of either revision.
            continue
        if raw.startswith("-"):
            current.before_lines.add(before_line)
            before_line += 1
            before_remaining -= 1
        elif raw.startswith("+"):
            current.after_lines.add(after_line)
            after_line += 1
            after_remaining -= 1
        else:
            # A context line, including the empty line git writes for a blank
            # line of context.
            before_line += 1
            after_line += 1
            before_remaining -= 1
            after_remaining -= 1

    flush()
    return tuple(changes)


def changed_lines_by_path(
    changes: tuple[FileChange, ...], role: str,
) -> dict[str, frozenset[int]]:
    """Collapse per-file changes into ``path -> changed lines`` for one side."""
    if role not in ("before", "after"):
        msg = f"role must be before or after, got {role!r}"
        raise ValueError(msg)

    result: dict[str, set[int]] = {}
    for change in changes:
        path = change.before_path if role == "before" else change.after_path
        lines = change.before_lines if role == "before" else change.after_lines
        if not path or not lines:
            continue
        result.setdefault(path, set()).update(lines)
    return {path: frozenset(lines) for path, lines in sorted(result.items())}


def changed_function_hints(changes: tuple[FileChange, ...]) -> frozenset[str]:
    """Return C-family function names carried by unified-diff hunk headers."""
    return frozenset(
        hint
        for change in changes
        for hint in change.function_hints
    )
