"""Oracle extraction tests.

The path-resolution and range-coalescing logic is exercised everywhere. The
ELF and DWARF tests need a toolchain that emits ELF with debug info, so they
are skipped where none exists rather than asserting against a checked-in
binary.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

from vdentify.benchmark.diffmap import changed_lines_by_path, parse_unified_diff
from vdentify.benchmark.oracle import (
    AddressRange,
    FunctionRange,
    MappingAmbiguous,
    OracleError,
    coalesce_ranges,
    extract_oracle,
    match_source_path,
    read_function_ranges,
    read_line_rows,
    read_text_section,
    resolve_unique_function_hints,
    strip_binary,
    verify_stripped,
)

if TYPE_CHECKING:
    from pathlib import Path

# --- Source path resolution ---


def test_exact_path_matches() -> None:
    assert match_source_path("src/parse.c", ["src/parse.c", "other.c"]) == "src/parse.c"


def test_build_root_prefix_is_tolerated() -> None:
    compiled = ["/src/project/src/parse.c", "/src/project/src/other.c"]
    assert match_source_path("src/parse.c", compiled) == "/src/project/src/parse.c"


def test_leading_dot_slash_is_normalized() -> None:
    assert match_source_path("./src/parse.c", ["/build/src/parse.c"]) == "/build/src/parse.c"


def test_partial_component_does_not_match() -> None:
    assert match_source_path("parse.c", ["/src/reparse.c"]) == ""


def test_unmatched_path_returns_empty() -> None:
    assert match_source_path("src/absent.c", ["/src/present.c"]) == ""


def test_ambiguous_path_is_an_error_not_a_guess() -> None:
    compiled = ["/src/a/src/parse.c", "/src/b/src/parse.c"]
    with pytest.raises(MappingAmbiguous, match="matches 2 compiled files"):
        match_source_path("src/parse.c", compiled)


def test_exact_match_wins_over_a_suffix_match() -> None:
    compiled = ["src/parse.c", "/elsewhere/src/parse.c"]
    assert match_source_path("src/parse.c", compiled) == "src/parse.c"


# A project configured inside a subdirectory emits paths shorter than the
# repository-relative path the diff uses. Both of these are real: harfbuzz
# builds from src/, kamailio emits `..` components.


def test_a_project_built_from_a_subdirectory_matches() -> None:
    compiled = ["./hb-ot-cff1-table.hh", "hb-ot-cff1-table.cc", "./hb-set.hh"]
    assert match_source_path("src/hb-ot-cff1-table.hh", compiled) == "./hb-ot-cff1-table.hh"


def test_a_bare_relative_compiled_path_matches_a_deeper_diff_path() -> None:
    compiled = ["core/parser/contact/contact.c", "core/parser/msg_parser.c"]
    assert (
        match_source_path("src/core/parser/contact/contact.c", compiled)
        == "core/parser/contact/contact.c"
    )


def test_parent_components_in_a_compiled_path_are_resolved() -> None:
    compiled = ["core/parser/contact/../../trim.h"]
    assert match_source_path("src/core/trim.h", compiled) == compiled[0]


def test_matching_is_still_component_bounded_in_both_directions() -> None:
    # "parse.c" must not match "reparse.c" in either direction.
    assert match_source_path("src/reparse.c", ["parse.c"]) == ""
    assert match_source_path("parse.c", ["src/reparse.c"]) == ""


def test_unique_metadata_casing_difference_matches() -> None:
    assert (
        match_source_path("HTMLParser.c", ["/src/libxml2/HTMLparser.c"])
        == "/src/libxml2/HTMLparser.c"
    )


def test_ambiguous_case_insensitive_match_is_an_error() -> None:
    with pytest.raises(MappingAmbiguous, match="case-insensitively"):
        match_source_path("src/PARSER.c", ["/src/parser.c", "/src/Parser.c"])


def test_two_compiled_paths_that_both_suffix_match_are_ambiguous() -> None:
    # The same file reached through two different build-relative paths.
    compiled = ["util.c", "lib/util.c"]
    with pytest.raises(MappingAmbiguous, match="matches 2 compiled files"):
        match_source_path("src/lib/util.c", compiled)


def test_a_sibling_directory_does_not_create_a_false_match() -> None:
    assert match_source_path("src/lib/util.c", ["vendor/util.c"]) == ""


def test_normalize_source_path_resolves_dot_and_parent_components() -> None:
    from vdentify.benchmark.oracle import normalize_source_path

    assert normalize_source_path("./a/b.c") == "a/b.c"
    assert normalize_source_path("a/b/../c.h") == "a/c.h"
    assert normalize_source_path("a//b.c") == "a/b.c"
    assert normalize_source_path("/src/p/a.c") == "src/p/a.c"
    assert normalize_source_path("  ") == ""


# --- Range coalescing ---


FUNCTIONS = (
    FunctionRange(name="alpha", start=0x1000, end=0x1100),
    FunctionRange(name="beta", start=0x1100, end=0x1200),
)


def test_adjacent_extents_in_one_function_merge() -> None:
    ranges = coalesce_ranges([(0x1000, 0x1010), (0x1010, 0x1020)], FUNCTIONS)
    assert ranges == (AddressRange(start=0x1000, end=0x1020, function="alpha"),)


def test_overlapping_extents_merge() -> None:
    ranges = coalesce_ranges([(0x1000, 0x1030), (0x1010, 0x1020)], FUNCTIONS)
    assert ranges == (AddressRange(start=0x1000, end=0x1030, function="alpha"),)


def test_a_gap_keeps_two_ranges() -> None:
    ranges = coalesce_ranges([(0x1000, 0x1010), (0x1050, 0x1060)], FUNCTIONS)
    assert [entry.start for entry in ranges] == [0x1000, 0x1050]
    assert {entry.function for entry in ranges} == {"alpha"}


def test_a_range_never_straddles_two_functions() -> None:
    ranges = coalesce_ranges([(0x10F0, 0x1100), (0x1100, 0x1110)], FUNCTIONS)
    assert [entry.function for entry in ranges] == ["alpha", "beta"]


def test_addresses_outside_every_function_have_no_owner() -> None:
    ranges = coalesce_ranges([(0x9000, 0x9004)], FUNCTIONS)
    assert ranges == (AddressRange(start=0x9000, end=0x9004, function=""),)


def test_no_extents_yields_no_ranges() -> None:
    assert coalesce_ranges([], FUNCTIONS) == ()


def test_zero_extent_rows_contribute_no_range() -> None:
    # A row that covers no instruction resolves its source line but adds no
    # address range, and must not produce an empty or inverted one.
    assert coalesce_ranges([(0x1000, 0x1000)], FUNCTIONS) == ()
    ranges = coalesce_ranges([(0x1000, 0x1000), (0x1010, 0x1018)], FUNCTIONS)
    assert ranges == (AddressRange(start=0x1010, end=0x1018, function="alpha"),)


def test_every_produced_range_is_non_empty() -> None:
    ranges = coalesce_ranges(
        [(0x1000, 0x1000), (0x1004, 0x1008), (0x1008, 0x1008)],
        FUNCTIONS,
    )
    assert all(entry.end > entry.start for entry in ranges)


def test_line_zero_rows_end_an_extent_but_resolve_no_line() -> None:
    from types import SimpleNamespace

    from vdentify.benchmark.oracle import _rows_for_program

    def entry(address: int, line: int, *, end: bool = False) -> SimpleNamespace:
        state = SimpleNamespace(address=address, file=0, line=line, end_sequence=end)
        return SimpleNamespace(state=state)

    program = SimpleNamespace(
        header={"version": 5, "file_entry": [SimpleNamespace(name=b"/src/t.c", dir_index=0)]},
        get_entries=lambda: [
            entry(0x10, 9),
            entry(0x12, 0),
            entry(0x17, 10),
            entry(0x20, 0, end=True),
        ],
    )

    rows = _rows_for_program(program)

    assert [(row.address, row.end_address, row.line) for row in rows] == [
        (0x10, 0x12, 9),
        (0x17, 0x20, 10),
    ]


def test_address_range_reports_its_size() -> None:
    assert AddressRange(start=0x10, end=0x18).size == 8


def test_function_hint_requires_one_exact_symbol() -> None:
    functions = (
        FunctionRange(name="unique", start=0x1000, end=0x1010),
        FunctionRange(name="duplicate", start=0x2000, end=0x2010),
        FunctionRange(name="duplicate", start=0x3000, end=0x3010),
    )

    assert resolve_unique_function_hints(
        functions,
        ("unique", "duplicate", "absent"),
    ) == (functions[0],)


def test_function_hint_does_not_duplicate_dwarf_mapping() -> None:
    functions = (FunctionRange(name="mapped", start=0x1000, end=0x1010),)

    assert (
        resolve_unique_function_hints(
            functions,
            ("mapped",),
            excluded_names=("mapped",),
        )
        == ()
    )


# --- ELF and DWARF extraction ---

BEFORE_SOURCE = """#include <stdint.h>
#include <string.h>

int parse_body(const unsigned char *data, uint32_t len);

int read_header(const unsigned char *data, uint32_t size)
{
    uint32_t len;
    memcpy(&len, data, 4);
    if (len > size)
        return -1;
    return parse_body(data + 4, len);
}

int parse_body(const unsigned char *data, uint32_t len)
{
    int total = 0;
    for (uint32_t i = 0; i < len; i++)
        total += data[i];
    return total;
}

int main(int argc, char **argv)
{
    unsigned char buffer[64];
    (void)argv;
    memset(buffer, argc, sizeof(buffer));
    return read_header(buffer, sizeof(buffer));
}
"""

AFTER_SOURCE = BEFORE_SOURCE.replace(
    "    if (len > size)\n        return -1;\n",
    "    if (len > size || len < 4)\n        return -1;\n",
)

PATCH_DIFF = """diff --git a/target.c b/target.c
--- a/target.c
+++ b/target.c
@@ -7,7 +7,7 @@ int read_header(const unsigned char *data, uint32_t size)
 {
     uint32_t len;
     memcpy(&len, data, 4);
-    if (len > size)
+    if (len > size || len < 4)
         return -1;
     return parse_body(data + 4, len);
 }
"""


def _compiler() -> str | None:
    if sys.platform != "linux":
        return None
    for candidate in ("clang", "cc", "gcc"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


requires_elf_toolchain = pytest.mark.skipif(
    _compiler() is None or shutil.which("strip") is None,
    reason="needs a Linux toolchain that emits ELF with DWARF",
)

# GCC and Clang lay out -O2 line tables differently: GCC stacks several rows on
# one address, while Clang emits line-0 rows instead. Tests about one layout
# name the compiler that produces it.
requires_linux_gcc = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("gcc") is None,
    reason="needs GCC emitting ELF with DWARF",
)


def _build(source: str, directory: Path, name: str, compiler: str | None = None) -> Path:
    """Compile ``source`` as target.c into an unstripped ELF with debug info."""
    compiler = compiler or _compiler()
    assert compiler is not None
    directory.mkdir(parents=True, exist_ok=True)
    source_path = directory / "target.c"
    source_path.write_text(source)
    binary = directory / name
    completed = subprocess.run(
        [compiler, "-O2", "-g", "-o", str(binary), "target.c"],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        pytest.fail(f"fixture build failed: {completed.stderr}")
    return binary


@pytest.fixture
def built_pair(tmp_path: Path) -> tuple[Path, Path]:
    before = _build(BEFORE_SOURCE, tmp_path / "before", "target")
    after = _build(AFTER_SOURCE, tmp_path / "after", "target")
    return before, after


@requires_elf_toolchain
def test_function_ranges_cover_the_defined_functions(built_pair) -> None:
    before, _ = built_pair
    names = {entry.name for entry in read_function_ranges(before)}

    assert {"read_header", "parse_body", "main"} <= names
    for entry in read_function_ranges(before):
        assert entry.end > entry.start


@requires_elf_toolchain
def test_line_rows_have_well_formed_extents(built_pair) -> None:
    before, _ = built_pair
    rows = read_line_rows(before)

    assert rows
    # Several rows commonly share one address at -O2, giving zero-extent rows.
    # They must be retained -- they still resolve a source line -- but never
    # inverted.
    assert all(row.end_address >= row.address for row in rows)
    assert any(row.end_address > row.address for row in rows)
    assert all(row.line > 0 for row in rows)
    assert any(row.source.endswith("target.c") for row in rows)


@requires_linux_gcc
def test_zero_extent_rows_are_present_in_real_optimized_output(tmp_path: Path) -> None:
    """Confirms the retention rule matters against a real GCC -O2 -g build."""
    gcc = shutil.which("gcc")
    assert gcc is not None
    before = _build(BEFORE_SOURCE, tmp_path, "target", gcc)
    rows = read_line_rows(before)
    assert any(row.end_address == row.address for row in rows)


@requires_elf_toolchain
def test_changed_lines_resolve_into_the_changed_function(built_pair) -> None:
    before, after = built_pair
    changes = parse_unified_diff(PATCH_DIFF)

    before_oracle = extract_oracle(
        before,
        role="before",
        changed_lines=changed_lines_by_path(changes, "before"),
    )
    after_oracle = extract_oracle(
        after,
        role="after",
        changed_lines=changed_lines_by_path(changes, "after"),
    )

    assert before_oracle.patch_reaches_binary
    assert after_oracle.patch_reaches_binary
    assert "read_header" in before_oracle.changed_functions
    assert "read_header" in after_oracle.changed_functions
    assert before_oracle.unresolved_paths == ()
    assert after_oracle.unresolved_paths == ()


@requires_elf_toolchain
def test_changed_ranges_lie_inside_their_reported_function(built_pair) -> None:
    before, _ = built_pair
    changes = parse_unified_diff(PATCH_DIFF)
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines=changed_lines_by_path(changes, "before"),
    )

    by_name = {entry.name: entry for entry in oracle.functions}
    for entry in oracle.changed_ranges:
        if not entry.function:
            continue
        function = by_name[entry.function]
        assert function.start <= entry.start
        assert entry.end <= function.end


@requires_elf_toolchain
def test_a_bare_diff_path_resolves_against_an_absolute_dwarf_path(built_pair) -> None:
    """Toolchains record an absolute build path; a diff records a relative one.

    The reverse arrangement -- DWARF shorter than the diff, as harfbuzz and
    kamailio produce -- cannot be reproduced by this fixture, so it is covered
    by the unit tests above using those projects' real recorded paths.
    """
    before, _ = built_pair
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines={"target.c": frozenset({10})},
    )

    assert oracle.unresolved_paths == ()
    assert oracle.matched_files
    assert oracle.matched_files[0].endswith("/target.c")
    assert oracle.patch_reaches_binary


@requires_elf_toolchain
def test_the_compiler_reports_the_unit_language(built_pair) -> None:
    before, _ = built_pair
    changes = parse_unified_diff(PATCH_DIFF)
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines=changed_lines_by_path(changes, "before"),
    )
    assert oracle.source_language == "c"


@requires_elf_toolchain
def test_a_source_path_absent_from_the_build_is_reported_unresolved(built_pair) -> None:
    before, _ = built_pair
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines={"src/never_compiled.c": frozenset({1})},
    )

    assert oracle.unresolved_paths == ("src/never_compiled.c",)
    assert not oracle.patch_reaches_binary


@requires_elf_toolchain
def test_a_compiled_file_whose_lines_emit_no_code_is_uncovered_not_unresolved(
    built_pair,
) -> None:
    """A comment or declaration is compiled in but emits nothing.

    That is ordinary and quite different from the file being absent, so the two
    are reported separately -- conflating them would make a normal patch look
    like a broken source-to-binary mapping.
    """
    before, _ = built_pair
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines={"target.c": frozenset({100000})},
    )

    assert oracle.changed_ranges == ()
    assert oracle.uncovered_paths == ("target.c",)
    assert oracle.unresolved_paths == ()


@requires_elf_toolchain
def test_a_file_absent_from_the_binary_is_unresolved_not_uncovered(built_pair) -> None:
    before, _ = built_pair
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines={"src/never_built.c": frozenset({1})},
    )

    assert oracle.unresolved_paths == ("src/never_built.c",)
    assert oracle.uncovered_paths == ()


@requires_elf_toolchain
def test_stripping_preserves_text_and_removes_metadata(built_pair, tmp_path: Path) -> None:
    before, _ = built_pair
    text = read_text_section(before)

    stripped = tmp_path / "stripped" / "target"
    strip_binary(before, stripped)
    verification = verify_stripped(stripped, text)

    assert verification.ok


def _write_minimal_pe(path: Path, *, include_debug: bool) -> Path:
    sections = (".text", ".debug_info") if include_debug else (".text",)
    section_table = 0x188
    raw_text = 0x400
    raw_debug = 0x600
    symbol_table = 0x800 if include_debug else 0
    data = bytearray(0x900)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        data,
        0x84,
        0x8664,
        len(sections),
        0,
        symbol_table,
        1 if include_debug else 0,
        0xF0,
        0x22,
    )
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<Q", data, 0x98 + 24, 0x140000000)
    text_header = section_table
    data[text_header : text_header + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", data, text_header + 8, 4, 0x1000, 0x200, raw_text)
    struct.pack_into("<I", data, text_header + 36, 0x60000020)
    data[raw_text : raw_text + 4] = b"CODE"
    if include_debug:
        debug_header = section_table + 40
        data[debug_header : debug_header + 8] = b"/4\x00\x00\x00\x00\x00\x00"
        struct.pack_into("<IIII", data, debug_header + 8, 8, 0x2000, 0x200, raw_debug)
        data[raw_debug : raw_debug + 8] = b"DWARFDBG"
        string_table = b".debug_info\x00"
        struct.pack_into(
            "<I",
            data,
            symbol_table + 18,
            len(string_table) + 4,
        )
        data[symbol_table + 22 : symbol_table + 22 + len(string_table)] = string_table
    path.write_bytes(data)
    return path


def test_pe_sections_use_virtual_size_and_resolve_coff_long_names(tmp_path: Path) -> None:
    unstripped = _write_minimal_pe(tmp_path / "before.exe", include_debug=True)
    stripped = _write_minimal_pe(tmp_path / "after.exe", include_debug=False)

    text = read_text_section(unstripped)
    verification = verify_stripped(stripped, text)

    assert text.size == 4
    assert text.address == 0x140001000
    assert not verify_stripped(unstripped, text).ok
    assert not verify_stripped(unstripped, text).debug_sections_removed
    assert verification.ok
    assert verification.remaining_sections == (".text",)
    assert verification.text_unchanged
    assert verification.symbol_table_removed
    assert verification.debug_sections_removed
    assert ".symtab" not in verification.remaining_sections
    assert not any(name.startswith(".debug") for name in verification.remaining_sections)
    assert verification.stripped_sha256 != text.sha256


@requires_elf_toolchain
def test_oracle_addresses_still_resolve_against_the_stripped_text(
    built_pair,
    tmp_path: Path,
) -> None:
    before, _ = built_pair
    changes = parse_unified_diff(PATCH_DIFF)
    oracle = extract_oracle(
        before,
        role="before",
        changed_lines=changed_lines_by_path(changes, "before"),
    )

    stripped = tmp_path / "stripped" / "target"
    strip_binary(before, stripped)
    stripped_text = read_text_section(stripped)

    assert stripped_text.address == oracle.text.address
    assert stripped_text.size == oracle.text.size
    assert stripped_text.sha256 == oracle.text.sha256
    for entry in oracle.changed_ranges:
        assert stripped_text.address <= entry.start
        assert entry.end <= stripped_text.address + stripped_text.size


@requires_elf_toolchain
def test_an_uninstrumented_build_reports_no_sanitizer(built_pair) -> None:
    from vdentify.benchmark.oracle import detect_sanitizers

    before, _ = built_pair
    assert detect_sanitizers(before) == ()


@pytest.mark.skipif(
    _compiler() is None,
    reason="needs a Linux toolchain that emits ELF",
)
def test_an_address_sanitized_build_is_detected(tmp_path: Path) -> None:
    from vdentify.benchmark.oracle import detect_sanitizers

    compiler = _compiler()
    assert compiler is not None
    directory = tmp_path / "asan"
    directory.mkdir()
    (directory / "target.c").write_text(BEFORE_SOURCE)
    binary = directory / "target"
    completed = subprocess.run(
        [compiler, "-O2", "-g", "-fsanitize=address", "-o", str(binary), "target.c"],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        pytest.skip(f"toolchain cannot link ASan: {completed.stderr[:120]}")

    assert "address" in detect_sanitizers(binary)


@requires_elf_toolchain
def test_sanitizer_detection_needs_an_unstripped_binary(
    built_pair,
    tmp_path: Path,
) -> None:
    from vdentify.benchmark.oracle import detect_sanitizers

    before, _ = built_pair
    stripped = tmp_path / "stripped" / "target"
    strip_binary(before, stripped)

    with pytest.raises(OracleError, match="unstripped"):
        detect_sanitizers(stripped)


@requires_elf_toolchain
def test_extracting_from_a_stripped_binary_is_refused(built_pair, tmp_path: Path) -> None:
    before, _ = built_pair
    stripped = tmp_path / "stripped" / "target"
    strip_binary(before, stripped)

    with pytest.raises(OracleError, match="unstripped"):
        read_function_ranges(stripped)


def test_extract_oracle_rejects_an_unknown_role(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="before or after"):
        extract_oracle(tmp_path / "absent", role="sideways", changed_lines={})
