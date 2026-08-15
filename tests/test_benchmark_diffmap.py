"""Unified-diff line mapping tests."""

from __future__ import annotations

from vdentify.benchmark.diffmap import (
    changed_function_hints,
    changed_lines_by_path,
    parse_unified_diff,
)

MODIFY_DIFF = """diff --git a/src/parse.c b/src/parse.c
index 1111111..2222222 100644
--- a/src/parse.c
+++ b/src/parse.c
@@ -10,7 +10,8 @@ static int read_header(buf_t *b)
 {
     uint32_t len;
     memcpy(&len, b->data, 4);
-    if (len > b->size)
+    if (len > b->size || len < 4)
+        return -1;
     return parse_body(b, len);
 }
"""

ADD_DELETE_DIFF = """diff --git a/src/new.c b/src/new.c
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/src/new.c
@@ -0,0 +1,3 @@
+int added(void)
+{
+}
diff --git a/src/old.c b/src/old.c
deleted file mode 100644
index 4444444..0000000
--- a/src/old.c
+++ /dev/null
@@ -1,2 +0,0 @@
-int removed(void)
-{}
"""

RENAME_ONLY_DIFF = """diff --git a/src/a.c b/src/b.c
similarity index 100%
rename from src/a.c
rename to src/b.c
"""

MULTI_HUNK_DIFF = """diff --git a/lib.c b/lib.c
--- a/lib.c
+++ b/lib.c
@@ -5,3 +5,3 @@
 a
-b
+B
@@ -100,3 +100,4 @@
 x
-y
+Y
+Z
"""


def test_modification_records_both_sides() -> None:
    (change,) = parse_unified_diff(MODIFY_DIFF)

    assert change.before_path == "src/parse.c"
    assert change.after_path == "src/parse.c"
    assert change.before_lines == frozenset({13})
    assert change.after_lines == frozenset({13, 14})
    assert not change.is_addition
    assert not change.is_deletion
    assert change.function_hints == frozenset({"read_header"})


def test_function_hints_are_collected_across_hunks() -> None:
    changes = parse_unified_diff(
        MODIFY_DIFF
        + """diff --git a/src/write.c b/src/write.c
--- a/src/write.c
+++ b/src/write.c
@@ -20 +20 @@ int write_body(buf_t *b)
-old();
+new();
""",
    )

    assert changed_function_hints(changes) == frozenset(
        {"read_header", "write_body"},
    )


def test_function_hint_uses_the_declared_function_not_a_callback_parameter() -> None:
    changes = parse_unified_diff(
        """diff --git a/src/callback.c b/src/callback.c
--- a/src/callback.c
+++ b/src/callback.c
@@ -20 +20 @@ static int visit(int (*callback)(void))
-old();
+new();
""",
    )

    assert changed_function_hints(changes) == frozenset({"visit"})


def test_added_and_deleted_files_report_one_side_only() -> None:
    added, removed = parse_unified_diff(ADD_DELETE_DIFF)

    assert added.is_addition
    assert added.before_path == ""
    assert added.after_path == "src/new.c"
    assert added.after_lines == frozenset({1, 2, 3})

    assert removed.is_deletion
    assert removed.after_path == ""
    assert removed.before_path == "src/old.c"
    assert removed.before_lines == frozenset({1, 2})


def test_rename_without_hunks_contributes_nothing() -> None:
    assert parse_unified_diff(RENAME_ONLY_DIFF) == ()


def test_multiple_hunks_use_each_hunk_start() -> None:
    (change,) = parse_unified_diff(MULTI_HUNK_DIFF)

    assert change.before_lines == frozenset({6, 101})
    assert change.after_lines == frozenset({6, 101, 102})


def test_empty_diff_is_empty() -> None:
    assert parse_unified_diff("") == ()


def test_no_newline_marker_does_not_shift_line_numbers() -> None:
    diff = """diff --git a/f.c b/f.c
--- a/f.c
+++ b/f.c
@@ -1,2 +1,2 @@
 keep
-old
\\ No newline at end of file
+new
\\ No newline at end of file
"""
    (change,) = parse_unified_diff(diff)
    assert change.before_lines == frozenset({2})
    assert change.after_lines == frozenset({2})


def test_changed_lines_by_path_merges_files_per_side() -> None:
    changes = parse_unified_diff(ADD_DELETE_DIFF)

    before = changed_lines_by_path(changes, "before")
    after = changed_lines_by_path(changes, "after")

    assert before == {"src/old.c": frozenset({1, 2})}
    assert after == {"src/new.c": frozenset({1, 2, 3})}


def test_a_deleted_line_that_looks_like_a_file_header_is_content() -> None:
    """`-- ` opens a comment in Lua, SQL, and Ada, and ends a mail signature."""
    diff = """diff --git a/a.lua b/a.lua
--- a/a.lua
+++ b/a.lua
@@ -10,4 +10,3 @@
 keep
--- old comment
-local x = 1
+local x = 2
"""
    (change,) = parse_unified_diff(diff)

    assert change.before_path == "a.lua"
    assert change.after_path == "a.lua"
    assert change.before_lines == frozenset({11, 12})
    assert change.after_lines == frozenset({11})


def test_a_bare_signature_separator_does_not_erase_the_file() -> None:
    diff = """diff --git a/mail.txt b/mail.txt
--- a/mail.txt
+++ b/mail.txt
@@ -1,3 +1,2 @@
 keep
---
-signature
"""
    (change,) = parse_unified_diff(diff)

    assert change.before_path == "mail.txt"
    assert change.before_lines == frozenset({2, 3})


def test_an_added_line_starting_with_plus_plus_is_content() -> None:
    diff = """diff --git a/a.c b/a.c
--- a/a.c
+++ b/a.c
@@ -5,2 +5,3 @@
 keep
++i;
+use(i);
"""
    (change,) = parse_unified_diff(diff)

    assert change.after_path == "a.c"
    assert change.after_lines == frozenset({6, 7})


def test_a_form_feed_inside_a_context_line_does_not_shift_numbers() -> None:
    """`str.splitlines` breaks on form feed; a diff line only ends at a newline."""
    diff = (
        "diff --git a/a.c b/a.c\n"
        "--- a/a.c\n"
        "+++ b/a.c\n"
        "@@ -100,3 +100,3 @@\n"
        " int a;\x0c  int b;\n"
        "-old\n"
        "+new\n"
    )
    (change,) = parse_unified_diff(diff)

    assert change.before_lines == frozenset({101})
    assert change.after_lines == frozenset({101})


def test_a_bare_carriage_return_does_not_shift_numbers() -> None:
    diff = (
        "diff --git a/a.c b/a.c\n"
        "--- a/a.c\n"
        "+++ b/a.c\n"
        "@@ -10,3 +10,3 @@\n"
        " text\rmore text\n"
        "-old\n"
        "+new\n"
    )
    (change,) = parse_unified_diff(diff)

    assert change.before_lines == frozenset({11})


def test_crlf_line_endings_are_tolerated() -> None:
    diff = (
        "diff --git a/a.c b/a.c\r\n"
        "--- a/a.c\r\n"
        "+++ b/a.c\r\n"
        "@@ -10,2 +10,2 @@\r\n"
        " keep\r\n"
        "-old\r\n"
        "+new\r\n"
    )
    (change,) = parse_unified_diff(diff)

    assert change.before_path == "a.c"
    assert change.before_lines == frozenset({11})
    assert change.after_lines == frozenset({11})


def test_a_hunk_header_without_counts_means_one_line() -> None:
    diff = """diff --git a/a.c b/a.c
--- a/a.c
+++ b/a.c
@@ -7 +7 @@
-old
+new
"""
    (change,) = parse_unified_diff(diff)

    assert change.before_lines == frozenset({7})
    assert change.after_lines == frozenset({7})


def test_a_second_file_after_a_hunk_is_parsed_separately() -> None:
    diff = """diff --git a/a.c b/a.c
--- a/a.c
+++ b/a.c
@@ -1,2 +1,2 @@
 keep
--- not a header
diff --git a/b.c b/b.c
--- a/b.c
+++ b/b.c
@@ -50,2 +50,2 @@
 keep
-gone
"""
    first, second = parse_unified_diff(diff)

    assert first.before_path == "a.c"
    assert first.before_lines == frozenset({2})
    assert second.before_path == "b.c"
    assert second.before_lines == frozenset({51})


def test_plain_diff_u_output_without_git_headers_splits_per_file() -> None:
    diff = """--- one.c
+++ one.c
@@ -1,2 +1,2 @@
 keep
-a
+b
--- two.c
+++ two.c
@@ -50,2 +50,2 @@
 keep
-c
+d
"""
    first, second = parse_unified_diff(diff)

    assert first.before_path == "one.c"
    assert first.before_lines == frozenset({2})
    assert second.before_path == "two.c"
    assert second.before_lines == frozenset({51})


def test_changed_lines_by_path_rejects_an_unknown_role() -> None:
    import pytest

    with pytest.raises(ValueError, match="before or after"):
        changed_lines_by_path((), "sideways")
