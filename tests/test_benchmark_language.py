"""Tests for deciding which language a patch actually changes."""

from __future__ import annotations

import pytest

from patchpoc.benchmark.language import (
    classify_dwarf_language,
    classify_paths,
    combine,
    is_native_source_language,
)


# --- Path classification ---


def test_a_pure_c_patch_is_c() -> None:
    assert classify_paths(["src/parse.c", "include/parse.h"]) == "c"


def test_a_cpp_source_makes_it_cpp() -> None:
    assert classify_paths(["src/engine.cc"]) == "c++"


@pytest.mark.parametrize(
    "path",
    ["a.cc", "a.cpp", "a.cxx", "a.c++", "a.hh", "a.hpp", "a.hxx", "a.inl", "a.tcc"],
)
def test_every_conventional_cpp_suffix_is_recognized(path: str) -> None:
    assert classify_paths([path]) == "c++"


def test_a_cpp_header_alone_makes_it_cpp() -> None:
    # The harfbuzz case: the patch changed only a .hh template header.
    assert classify_paths(["src/hb-ot-cff1-table.hh"]) == "c++"


def test_touching_both_languages_is_mixed_not_c() -> None:
    # A patch spanning the boundary cannot have its effect attributed to C.
    assert classify_paths(["src/a.c", "src/b.cc"]) == "mixed"


def test_all_c_family_classifications_are_supported() -> None:
    assert is_native_source_language("c")
    assert is_native_source_language("c++")
    assert is_native_source_language("mixed")
    assert not is_native_source_language("unknown")


def test_non_source_files_carry_no_language() -> None:
    assert classify_paths(["README.md", "Makefile", "CMakeLists.txt"]) == "unknown"


def test_non_source_files_do_not_disturb_a_c_patch() -> None:
    assert classify_paths(["src/parse.c", "README.md", "configure.ac"]) == "c"


def test_an_empty_change_set_is_unknown() -> None:
    assert classify_paths([]) == "unknown"


def test_suffix_matching_is_case_insensitive() -> None:
    assert classify_paths(["src/PARSE.C"]) == "c"


def test_a_dotfile_is_not_a_suffix() -> None:
    assert classify_paths([".gitignore"]) == "unknown"


def test_a_path_without_a_suffix_is_ignored() -> None:
    assert classify_paths(["LICENSE"]) == "unknown"


# --- Source-file predicate ---


@pytest.mark.parametrize("path", ["src/a.c", "inc/a.h", "src/a.cc", "src/a.hpp"])
def test_compilable_sources_are_recognized(path: str) -> None:
    from patchpoc.benchmark.language import is_source_path

    assert is_source_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "tests/data/test439",  # curl ships fixtures with no suffix
        "README.md",
        "Makefile.am",
        "configure.ac",
        "docs/guide.txt",
        "src/parse.y",
    ],
)
def test_non_compilable_paths_are_rejected(path: str) -> None:
    from patchpoc.benchmark.language import is_source_path

    assert not is_source_path(path)


# --- DWARF classification ---


@pytest.mark.parametrize("code", [0x01, 0x02, 0x0C, 0x1D, 0x2C])
def test_dwarf_c_language_codes(code: int) -> None:
    assert classify_dwarf_language(code) == "c"


@pytest.mark.parametrize("code", [0x04, 0x19, 0x1A, 0x21, 0x2A, 0x2B])
def test_dwarf_cpp_language_codes(code: int) -> None:
    assert classify_dwarf_language(code) == "c++"


def test_an_unrelated_dwarf_language_is_unknown() -> None:
    assert classify_dwarf_language(0x000E) == "unknown"  # Rust-era value, not C/C++


# --- Combining ---


def test_all_c_units_combine_to_c() -> None:
    assert combine(["c", "c", "c"]) == "c"


def test_a_single_cpp_unit_makes_the_whole_mixed() -> None:
    assert combine(["c", "c++"]) == "mixed"


def test_unknown_units_are_ignored_when_others_agree() -> None:
    assert combine(["c", "unknown"]) == "c"


def test_nothing_known_is_unknown() -> None:
    assert combine(["unknown"]) == "unknown"
    assert combine([]) == "unknown"
