from __future__ import annotations

import gzip
import pathlib
from collections.abc import Hashable
from typing import Self, TextIO


class TrapLabel(str):
    """A reference to a defined TRAP entity, as opposed to a string value.

    Labels were told apart from values by their shape: any string matching
    ``#<digits>`` was emitted unquoted. A binary's own data decides that shape,
    so a string literal or symbol named ``#123`` was written as a reference to
    entity 123 — ``strings(#1,#1,#1,#123,4)`` — which is either a dangling
    entity or, worse, a silent reference to an unrelated one. Being a label is a
    property of where the value came from, not of what it spells, so it is
    carried by the type instead.

    A ``str`` subclass, because labels are also used as ordinary strings by the
    extractors that hold them. ``format_arg`` matches the exact type, so a plain
    ``str`` is always quoted and only this type is not.
    """

    # The label is the string; there is no per-instance state to carry.
    __slots__ = ()


class TrapWriter:
    """A helper class to manage writing TRAP files.
    It handles ID generation, label definitions, and tuple writing.
    """

    def __init__(self, trap_path: pathlib.Path) -> None:
        self.trap_path = trap_path
        self.trap_file: TextIO | None = None
        self.id_counter = 0
        self.entity_to_id: dict[Hashable, int] = {}

    def __enter__(self) -> Self:
        self.trap_path.parent.mkdir(parents=True, exist_ok=True)
        if self.trap_path.suffix == ".gz":
            self.trap_file = gzip.open(
                self.trap_path,
                "wt",
                encoding="utf-8",
                compresslevel=1,
            )
        else:
            self.trap_file = self.trap_path.open("w", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self.trap_file:
            self.trap_file.close()
            self.trap_file = None

    def write_tuple(self, table_name, *args) -> None:
        """Writes a tuple to the TRAP file."""
        if self.trap_file is None:
            msg = "TrapWriter is not open"
            raise RuntimeError(msg)

        def format_arg(arg) -> str:
            if arg is None:
                msg = "TRAP tuple values cannot be None"
                raise ValueError(msg)
            if type(arg) is str:
                return f'"{arg.replace(chr(34), chr(34) * 2)}"'
            return str(arg)

        args_str = ", ".join(map(format_arg, args))
        self.trap_file.write(f"{table_name}({args_str})\n")

    def define_label_once(self, entity: Hashable) -> tuple[TrapLabel, bool]:
        """Return an entity label and whether this call defined it."""
        entity_id_num = self.entity_to_id.get(entity)
        if entity_id_num is not None:
            return TrapLabel(f"#{entity_id_num}"), False
        if self.trap_file is None:
            msg = "TrapWriter is not open"
            raise RuntimeError(msg)
        self.id_counter += 1
        self.entity_to_id[entity] = self.id_counter
        entity_id = TrapLabel(f"#{self.id_counter}")
        self.trap_file.write(f"{entity_id} = *\n")
        return entity_id, True

    def define_label(self, entity: Hashable) -> TrapLabel:
        """Writes a label definition for an entity."""
        return self.define_label_once(entity)[0]
