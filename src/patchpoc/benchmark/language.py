"""Determining the language of the code a patch actually changes.

ARVO's ``language`` column records the OSS-Fuzz *project* setting, not the
language of the patched file. curl, libarchive, lcms, and net-snmp are all C
projects that ARVO labels ``c++``, so filtering on that column would both admit
C++ patches and discard most real C ones.

Two signals are used instead, in order of authority:

* The compilation unit's ``DW_AT_language``, which is what the compiler recorded
  for the code that was actually built. This is definitive but only available
  after a build.
* The changed source paths, classified by their standard language extensions.
  This is available at qualification time, before anything is built, so it is
  what keeps a C++ case out of the candidate pool in the first place.

The extension table below is a general mapping of the conventional C and C++
suffixes, not a rule about any particular project.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

SourceLanguage = Literal["c", "c++", "mixed", "unknown"]

# Unambiguously C.
C_SOURCE_SUFFIXES = frozenset({".c"})
# Conventionally C, but a C++ project may also compile these; the DWARF check
# settles it after the build.
C_HEADER_SUFFIXES = frozenset({".h"})
C_SUFFIXES = C_SOURCE_SUFFIXES | C_HEADER_SUFFIXES

CPP_SUFFIXES = frozenset(
    {
        ".cc",
        ".cpp",
        ".cxx",
        ".c++",
        ".cp",
        ".hh",
        ".hpp",
        ".hxx",
        ".h++",
        ".inl",
        ".ipp",
        ".tcc",
        ".tpp",
    }
)

# DWARF DW_AT_language constants. Values come from the DWARF specification.
DW_LANG_C_FAMILY = frozenset(
    {
        0x0001,  # C89
        0x0002,  # C
        0x000C,  # C99
        0x001D,  # C11
        0x002C,  # C17
    }
)
DW_LANG_CPP_FAMILY = frozenset(
    {
        0x0004,  # C++
        0x0019,  # C++03
        0x001A,  # C++11
        0x0021,  # C++14
        0x002A,  # C++17
        0x002B,  # C++20
    }
)


def _suffix(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def classify_paths(paths: Iterable[str]) -> SourceLanguage:
    """Classify a patch by the source files it changes.

    A patch counts as C when it touches at least one C source or header and no
    C++ file. Touching both is ``mixed`` and is not a C patch: the change spans
    a language boundary, so attributing its effect to C alone would be wrong.
    Paths that are not C or C++ source -- build files, documentation, test data
    -- carry no language and are ignored.
    """
    saw_c = False
    saw_cpp = False
    for path in paths:
        suffix = _suffix(path)
        if suffix in CPP_SUFFIXES:
            saw_cpp = True
        elif suffix in C_SUFFIXES:
            saw_c = True

    if saw_c and saw_cpp:
        return "mixed"
    if saw_cpp:
        return "c++"
    if saw_c:
        return "c"
    return "unknown"


def is_source_path(path: str) -> bool:
    """Whether a path names C or C++ source that a compiler could have built.

    A patch routinely touches test fixtures, documentation, and build files.
    None of them appear in a line table, so treating their absence as a failed
    source-to-binary mapping would misreport a normal patch as a broken one.
    """
    return _suffix(path) in C_SUFFIXES | CPP_SUFFIXES


def classify_dwarf_language(code: int) -> SourceLanguage:
    """Classify a DWARF ``DW_AT_language`` constant."""
    if code in DW_LANG_C_FAMILY:
        return "c"
    if code in DW_LANG_CPP_FAMILY:
        return "c++"
    return "unknown"


def combine(languages: Iterable[SourceLanguage]) -> SourceLanguage:
    """Combine per-unit classifications into one verdict."""
    observed = {value for value in languages if value != "unknown"}
    if not observed:
        return "unknown"
    if observed == {"c"}:
        return "c"
    if observed == {"c++"}:
        return "c++"
    return "mixed"
