"""Oracle extraction from unstripped binaries.

The oracle is the ground truth a benchmark run is scored against. It is derived
once, from the unstripped build, before the binary handed to the agent is
stripped, and it never enters an agent workspace.

Three facts are extracted:

* Function ranges, so a reported address can be attributed to a function.
* A DWARF line map, so a changed source line can be located in the binary.
* Changed instruction ranges, obtained by resolving the patch's changed source
  lines through that line map.

A DWARF line row records where a statement begins; its extent runs to the next
row in the same sequence. Changed instruction ranges are therefore built from
row extents rather than from bare statement addresses.

Nothing here is specific to a project, a patch, or a crash. The only inputs are
an ELF file and a set of changed source lines.
"""

from __future__ import annotations

import hashlib
import logging
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from pydantic import BaseModel, ConfigDict, Field

from vdentify.benchmark.language import (
    SourceLanguage,
    classify_dwarf_language,
    combine,
)

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

TEXT_SECTION = ".text"
SYMTAB_SECTION = ".symtab"
DEBUG_SECTION_PREFIX = ".debug"


class OracleError(RuntimeError):
    """Raised when an oracle cannot be derived from a binary."""


class MappingAmbiguous(OracleError):
    """Raised when a changed source path resolves to more than one compiled file."""


class FunctionRange(BaseModel):
    """One function's address range, as recorded by the unstripped symbol table."""

    model_config = _STRICT

    name: str = Field(min_length=1)
    start: int = Field(ge=0)
    end: int = Field(ge=0)

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end


class AddressRange(BaseModel):
    """A half-open instruction range attributed to a changed source region."""

    model_config = _STRICT

    start: int = Field(ge=0)
    end: int = Field(ge=0)
    function: str = Field(default="", description="Enclosing function, when known")

    @property
    def size(self) -> int:
        return max(0, self.end - self.start)


class SectionDigest(BaseModel):
    """Identity of one ELF section, used to prove stripping left code untouched."""

    model_config = _STRICT

    name: str = Field(min_length=1)
    address: int = Field(ge=0)
    size: int = Field(ge=0)
    sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class BinaryOracle(BaseModel):
    """Ground truth derived from one side's unstripped binary."""

    model_config = _STRICT

    role: str = Field(pattern=r"^(before|after)$")
    unstripped_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    text: SectionDigest
    functions: tuple[FunctionRange, ...] = Field(default=())
    line_map_size: int = Field(ge=0, description="Number of DWARF line-map rows")
    changed_path_count: int = Field(
        default=0, ge=0, description="Changed source paths supplied to the oracle",
    )
    mapped_path_count: int = Field(
        default=0, ge=0, description="Changed paths resolved into the DWARF line map",
    )
    covered_path_count: int = Field(
        default=0,
        ge=0,
        description="Changed paths that resolved to at least one instruction range",
    )
    function_covered_path_count: int = Field(
        default=0,
        ge=0,
        description="Changed paths whose instruction ranges map to a named function",
    )
    compiled_files: tuple[str, ...] = Field(
        default=(), description="Source paths present in the DWARF line program",
    )
    changed_ranges: tuple[AddressRange, ...] = Field(default=())
    changed_functions: tuple[str, ...] = Field(default=())
    function_hints: tuple[str, ...] = Field(
        default=(),
        description="Function names obtained from structured diff hunk headers",
    )
    symbol_mapped_functions: tuple[str, ...] = Field(
        default=(),
        description="Unique ELF function symbols used when DWARF paths are unavailable",
    )
    unresolved_paths: tuple[str, ...] = Field(
        default=(),
        description="Changed source paths absent from this binary's DWARF line program",
    )
    uncovered_paths: tuple[str, ...] = Field(
        default=(),
        description=(
            "Changed source paths present in the line program whose changed "
            "lines emitted no instructions"
        ),
    )
    matched_files: tuple[str, ...] = Field(
        default=(), description="Compiled paths the changed source paths resolved to",
    )
    source_language: SourceLanguage = Field(
        default="unknown",
        description="DW_AT_language of the units that compiled the changed files",
    )

    @property
    def patch_reaches_binary(self) -> bool:
        """Whether any changed source line resolved to an instruction range."""
        return bool(self.changed_ranges)

    def function_at(self, address: int) -> str:
        """Name of the function containing ``address``, or ``""``."""
        for function in self.functions:
            if function.contains(address):
                return function.name
        return ""


@dataclass(frozen=True)
class LineRow:
    """One DWARF line-program row and the address extent it covers."""

    address: int
    end_address: int
    source: str
    line: int


def file_digest(path: Path) -> str:
    """SHA-256 of a file, prefixed with ``sha256:``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _bytes_digest(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def read_text_section(path: Path) -> SectionDigest:
    """Digest the executable ``.text`` section of an ELF file."""
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        section = elf.get_section_by_name(TEXT_SECTION)
        if section is None:
            msg = f"{path} has no {TEXT_SECTION} section"
            raise OracleError(msg)
        return SectionDigest(
            name=TEXT_SECTION,
            address=int(section["sh_addr"]),
            size=int(section["sh_size"]),
            sha256=_bytes_digest(section.data()),
        )


def read_function_ranges(path: Path) -> tuple[FunctionRange, ...]:
    """Read function address ranges from the ELF symbol table.

    Zero-sized and undefined symbols are skipped: they carry no range, so they
    cannot attribute an address. Repeated names at different addresses are all
    retained, because a static function legitimately appears once per
    translation unit.
    """
    ranges: list[FunctionRange] = []
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        symtab = elf.get_section_by_name(SYMTAB_SECTION)
        if not isinstance(symtab, SymbolTableSection):
            msg = f"{path} has no {SYMTAB_SECTION}; the oracle needs an unstripped binary"
            raise OracleError(
                msg,
            )
        for symbol in symtab.iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC":
                continue
            size = int(symbol["st_size"])
            value = int(symbol["st_value"])
            if size <= 0 or value == 0 or not symbol.name:
                continue
            ranges.append(FunctionRange(name=symbol.name, start=value, end=value + size))

    ranges.sort(key=lambda entry: (entry.start, entry.end, entry.name))
    return tuple(ranges)


# Interface symbols each sanitizer runtime defines. Instrumented code calls
# these; an uninstrumented build has none of them. Detection keys on the
# interface rather than on a section or a flag string, because the flag that
# produced the build is not recorded in the binary.
_SANITIZER_MARKERS: dict[str, tuple[str, ...]] = {
    "address": ("__asan_init", "__asan_report_", "__asan_memcpy"),
    "memory": ("__msan_init", "__msan_warning"),
    "undefined": ("__ubsan_handle_",),
    "thread": ("__tsan_init", "__tsan_func_entry"),
    "hwaddress": ("__hwasan_init",),
}


def detect_sanitizers(path: Path) -> tuple[str, ...]:
    """Return sanitizer runtimes linked into an unstripped binary."""
    found: set[str] = set()
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        symtab = elf.get_section_by_name(SYMTAB_SECTION)
        if not isinstance(symtab, SymbolTableSection):
            msg = (
                f"{path} has no {SYMTAB_SECTION}; sanitizer detection needs "
                "an unstripped binary"
            )
            raise OracleError(
                msg,
            )
        for symbol in symtab.iter_symbols():
            name = symbol.name
            if not name:
                continue
            for sanitizer, markers in _SANITIZER_MARKERS.items():
                if sanitizer in found:
                    continue
                if any(name.startswith(marker) for marker in markers):
                    found.add(sanitizer)
    return tuple(sorted(found))


def read_line_rows(path: Path) -> tuple[LineRow, ...]:
    """Read the DWARF line program as address-extended rows, in address order."""
    rows, _ = read_line_rows_and_languages(path)
    return rows


def read_line_rows_and_languages(
    path: Path,
) -> tuple[tuple[LineRow, ...], dict[str, set[int]]]:
    """Read line rows plus the ``DW_AT_language`` of the units that compiled each file.

    A header appears in every unit that includes it, so a path maps to a set of
    language codes rather than one. This lets the oracle distinguish C, C++,
    and mixed C-family changes.
    """
    rows: list[LineRow] = []
    languages: dict[str, set[int]] = {}

    with path.open("rb") as handle:
        elf = ELFFile(handle)
        if not elf.has_dwarf_info():
            msg = f"{path} carries no DWARF; the build must use -g"
            raise OracleError(msg)
        dwarf = elf.get_dwarf_info()
        for unit in dwarf.iter_CUs():
            program = dwarf.line_program_for_CU(unit)
            if program is None:
                continue
            unit_rows = _rows_for_program(program)
            rows.extend(unit_rows)

            attribute = unit.get_top_DIE().attributes.get("DW_AT_language")
            if attribute is None:
                continue
            code = int(attribute.value)
            for row in unit_rows:
                languages.setdefault(row.source, set()).add(code)

    rows.sort(key=lambda row: (row.address, row.end_address, row.source, row.line))
    return tuple(rows), languages


def _rows_for_program(program) -> list[LineRow]:
    """Convert one line program into rows whose extent reaches the next row.

    Rows are grouped into sequences terminated by ``end_sequence``. A sequence
    boundary caps the last row's extent, so an extent never spans two
    discontiguous code regions.
    """
    rows: list[LineRow] = []
    sequence: list[tuple[int, str, int]] = []

    def close(end_address: int) -> None:
        for index, (address, source, line) in enumerate(sequence):
            extent_end = (
                sequence[index + 1][0] if index + 1 < len(sequence) else end_address
            )
            if extent_end >= address and source:
                # A zero-extent row is retained. Several rows commonly share one
                # address at -O2 -- consecutive statements, discriminators, an
                # is_stmt change -- and dropping the earlier ones would turn a
                # source line that is present with an empty range into a line
                # the binary appears never to have compiled, which understates
                # the oracle or rejects the case outright.
                rows.append(
                    LineRow(
                        address=address, end_address=extent_end, source=source, line=line,
                    ),
                )
        sequence.clear()

    for entry in program.get_entries():
        state = entry.state
        if state is None:
            continue
        if state.end_sequence:
            close(int(state.address))
            continue
        sequence.append(
            (int(state.address), _resolve_file(program, state.file), int(state.line)),
        )

    if sequence:
        # A program without a terminating end_sequence row is malformed, but the
        # rows before it are still usable; cap the last extent at its own start.
        close(sequence[-1][0] + 1)
    return rows


def _resolve_file(program, file_index: int) -> str:
    """Resolve a line-program file index to a path, joining its include directory.

    DWARF 4 indexes ``file_entry`` from 1 while DWARF 5 indexes from 0. The
    version is read from the program header rather than guessed.
    """
    header = program.header
    file_entries = header.get("file_entry") or []
    version = int(header.get("version", 4))
    position = file_index - (0 if version >= 5 else 1)
    if position < 0 or position >= len(file_entries):
        return ""

    entry = file_entries[position]
    name = _decode(entry.name)
    if not name:
        return ""
    if name.startswith("/"):
        return name

    directories = header.get("include_directory") or []
    dir_index = int(entry.dir_index) if entry.dir_index is not None else 0
    if version >= 5:
        directory = directories[dir_index] if 0 <= dir_index < len(directories) else b""
    elif dir_index == 0:
        directory = b""
    else:
        position = dir_index - 1
        directory = directories[position] if position < len(directories) else b""

    prefix = _decode(directory)
    return f"{prefix}/{name}" if prefix else name


def _decode(value) -> str:
    if not value:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def index_rows(rows: Iterable[LineRow]) -> dict[str, dict[int, list[LineRow]]]:
    """Index line rows by source path and line number."""
    index: dict[str, dict[int, list[LineRow]]] = {}
    for row in rows:
        index.setdefault(row.source, {}).setdefault(row.line, []).append(row)
    return index


def normalize_source_path(raw: str) -> str:
    """Lexically normalize a source path for comparison.

    Empty and ``.`` components are dropped and ``..`` is resolved against the
    preceding component. DWARF records whatever path the compiler was invoked
    with, which routinely includes both -- harfbuzz emits ``./hb-set.hh`` and
    kamailio emits ``core/parser/contact/../../trim.h``. The filesystem is never
    consulted: these paths refer to a build tree that no longer exists.
    """
    parts: list[str] = []
    for part in raw.strip().split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append(part)
            continue
        parts.append(part)
    return "/".join(parts)


def match_source_path(changed_path: str, compiled_paths: Iterable[str]) -> str:
    """Resolve a repository-relative diff path to one compiled DWARF path.

    The two paths are rooted differently and neither is a prefix of the other by
    convention: a diff is relative to the repository root, while DWARF holds
    whatever the compiler saw. A project configured in a subdirectory emits
    ``./hb-ot-cff1-table.hh`` for what the diff calls
    ``src/hb-ot-cff1-table.hh``; an out-of-tree build emits the reverse. So a
    match is a component-boundary suffix in *either* direction.

    An exact match wins outright. Two different compiled files matching one
    changed path is a genuine ambiguity, not something to guess at.
    """
    target = normalize_source_path(changed_path)
    if not target:
        return ""

    normalized = {
        compiled: normalize_source_path(compiled) for compiled in compiled_paths
    }

    exact = {
        compiled for compiled, value in normalized.items() if value == target
    }
    if len(exact) == 1:
        return exact.pop()
    if len(exact) > 1:
        msg = (
            f"{changed_path} matches {len(exact)} compiled files exactly: "
            f"{', '.join(sorted(exact))}"
        )
        raise MappingAmbiguous(
            msg,
        )

    candidates = {
        compiled
        for compiled, value in normalized.items()
        if value and (value.endswith(f"/{target}") or target.endswith(f"/{value}"))
    }
    if len(candidates) == 1:
        return candidates.pop()
    if len(candidates) > 1:
        msg = (
            f"{changed_path} matches {len(candidates)} compiled files: "
            f"{', '.join(sorted(candidates))}"
        )
        raise MappingAmbiguous(
            msg,
        )

    folded_target = target.casefold()
    folded_candidates = {
        compiled
        for compiled, value in normalized.items()
        if value
        and (
            value.casefold() == folded_target
            or value.casefold().endswith(f"/{folded_target}")
            or folded_target.endswith(f"/{value.casefold()}")
        )
    }
    if not folded_candidates:
        return ""
    if len(folded_candidates) > 1:
        msg = (
            f"{changed_path} case-insensitively matches "
            f"{len(folded_candidates)} compiled files: "
            f"{', '.join(sorted(folded_candidates))}"
        )
        raise MappingAmbiguous(
            msg,
        )
    return folded_candidates.pop()


def coalesce_ranges(
    extents: Iterable[tuple[int, int]], functions: tuple[FunctionRange, ...],
) -> tuple[AddressRange, ...]:
    """Merge address extents, keeping a range inside a single function."""
    # A zero-extent row resolves its source line but covers no instruction, so
    # it contributes nothing to a range.
    ordered = sorted({(start, end) for start, end in extents if end > start})
    if not ordered:
        return ()

    def enclosing(address: int) -> str:
        for function in functions:
            if function.contains(address):
                return function.name
        return ""

    merged: list[AddressRange] = []
    start, end = ordered[0]
    function = enclosing(start)
    for next_start, next_end in ordered[1:]:
        next_function = enclosing(next_start)
        if next_function == function and next_start <= end:
            end = max(end, next_end)
            continue
        merged.append(AddressRange(start=start, end=end, function=function))
        start, end, function = next_start, next_end, next_function
    merged.append(AddressRange(start=start, end=end, function=function))
    return tuple(merged)


def resolve_unique_function_hints(
    functions: Iterable[FunctionRange],
    function_hints: Iterable[str],
    *,
    excluded_names: Iterable[str] = (),
) -> tuple[FunctionRange, ...]:
    """Resolve exact hunk-header names that identify one ELF function symbol."""
    ranges_by_name: dict[str, dict[tuple[int, int], FunctionRange]] = {}
    for function in functions:
        ranges_by_name.setdefault(function.name, {})[
            (function.start, function.end)
        ] = function
    excluded = set(excluded_names)
    return tuple(
        next(iter(ranges_by_name[hint].values()))
        for hint in sorted(set(function_hints))
        if hint not in excluded and len(ranges_by_name.get(hint, ())) == 1
    )


def extract_oracle(
    path: Path,
    *,
    role: str,
    changed_lines: Mapping[str, frozenset[int]],
    function_hints: Iterable[str] = (),
) -> BinaryOracle:
    """Derive ground truth for one side from its unstripped binary.

    ``changed_lines`` maps repository-relative source paths to the line numbers
    the patch touched on this side.
    """
    if role not in ("before", "after"):
        msg = f"role must be before or after, got {role!r}"
        raise ValueError(msg)

    text = read_text_section(path)
    functions = read_function_ranges(path)
    rows, unit_languages = read_line_rows_and_languages(path)
    index = index_rows(rows)

    extents: list[tuple[int, int]] = []
    unresolved: list[str] = []
    uncovered: list[str] = []
    matched: list[str] = []
    function_covered_paths = 0
    for changed_path, lines in sorted(changed_lines.items()):
        compiled = match_source_path(changed_path, index)
        if not compiled:
            # The file is not in this binary at all: a genuine mapping gap.
            unresolved.append(changed_path)
            continue
        by_line = index[compiled]
        line_extents = [
            (row.address, row.end_address)
            for line in sorted(lines)
            for row in by_line.get(line, ())
        ]
        if not line_extents:
            # The file is compiled in, but these particular lines emitted no
            # instructions -- a comment, a declaration, a blank line. That is
            # ordinary, and quite different from the file being absent.
            uncovered.append(changed_path)
            continue
        matched.append(compiled)
        extents.extend(line_extents)
        if any(
            address_range.function
            for address_range in coalesce_ranges(line_extents, functions)
        ):
            function_covered_paths += 1

    changed_ranges = coalesce_ranges(extents, functions)
    normalized_hints = tuple(sorted(set(function_hints)))
    mapped_names = {entry.function for entry in changed_ranges if entry.function}
    symbol_mapped: tuple[str, ...] = ()
    if normalized_hints:
        resolved = resolve_unique_function_hints(
            functions,
            normalized_hints,
            excluded_names=mapped_names,
        )
        symbol_mapped = tuple(sorted({function.name for function in resolved}))
        changed_ranges = tuple(
            sorted(
                (
                    *changed_ranges,
                    *(
                        AddressRange(
                            start=function.start,
                            end=function.end,
                            function=function.name,
                        )
                        for function in resolved
                    ),
                ),
                key=lambda entry: (entry.start, entry.end, entry.function),
            ),
        )
    return BinaryOracle(
        role=role,
        unstripped_sha256=file_digest(path),
        text=text,
        functions=functions,
        line_map_size=len(rows),
        changed_path_count=len(changed_lines),
        mapped_path_count=len(changed_lines) - len(unresolved),
        covered_path_count=len(changed_lines) - len(unresolved) - len(uncovered),
        function_covered_path_count=function_covered_paths,
        compiled_files=tuple(sorted(index)),
        changed_ranges=changed_ranges,
        changed_functions=tuple(
            sorted({entry.function for entry in changed_ranges if entry.function}),
        ),
        function_hints=normalized_hints,
        symbol_mapped_functions=symbol_mapped,
        unresolved_paths=tuple(unresolved),
        uncovered_paths=tuple(uncovered),
        matched_files=tuple(sorted(set(matched))),
        source_language=combine(
            classify_dwarf_language(code)
            for compiled in matched
            for code in unit_languages.get(compiled, ())
        ),
    )


# --- Stripping ---


class StripVerification(BaseModel):
    """Evidence that stripping removed metadata without altering code."""

    model_config = _STRICT

    text_unchanged: bool
    symbol_table_removed: bool
    debug_sections_removed: bool
    remaining_sections: tuple[str, ...] = Field(default=())
    stripped_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    @property
    def ok(self) -> bool:
        return (
            self.text_unchanged
            and self.symbol_table_removed
            and self.debug_sections_removed
        )


def strip_binary(source: Path, destination: Path, *, strip_command: str = "strip") -> None:
    """Copy ``source`` to ``destination`` and remove all symbols and debug data."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(source.read_bytes())
    destination.chmod(0o755)
    completed = subprocess.run(
        [strip_command, "--strip-all", str(destination)],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if completed.returncode != 0:
        msg = (
            f"{strip_command} --strip-all failed on {destination}: "
            f"{completed.stderr.strip()}"
        )
        raise OracleError(
            msg,
        )


def verify_stripped(stripped: Path, unstripped_text: SectionDigest) -> StripVerification:
    """Confirm the stripped binary keeps identical code and carries no metadata."""
    with stripped.open("rb") as handle:
        elf = ELFFile(handle)
        sections = tuple(section.name for section in elf.iter_sections() if section.name)
        text = elf.get_section_by_name(TEXT_SECTION)
        if text is None:
            msg = f"{stripped} has no {TEXT_SECTION} section after stripping"
            raise OracleError(msg)
        text_digest = _bytes_digest(text.data())
        address = int(text["sh_addr"])
        size = int(text["sh_size"])
        executable = bool(int(text["sh_flags"]) & SH_FLAGS.SHF_EXECINSTR)

    if not executable:
        msg = f"{stripped} {TEXT_SECTION} is not executable"
        raise OracleError(msg)

    return StripVerification(
        text_unchanged=(
            text_digest == unstripped_text.sha256
            and address == unstripped_text.address
            and size == unstripped_text.size
        ),
        symbol_table_removed=SYMTAB_SECTION not in sections,
        debug_sections_removed=not any(
            name.startswith(DEBUG_SECTION_PREFIX) for name in sections
        ),
        remaining_sections=sections,
        stripped_sha256=file_digest(stripped),
    )
