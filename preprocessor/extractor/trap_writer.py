import gzip
import pathlib
import re
from collections.abc import Hashable, Iterable
from typing import TextIO


class LineWriter:
    """Stream generated source lines while retaining stable line numbers."""

    def __init__(self, path: pathlib.Path):
        self.path = path
        self.line_count = 0
        self._file: TextIO | None = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("w", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._file is not None:
            self._file.close()
            self._file = None

    def write_line(self, line: str) -> int:
        if self._file is None:
            raise RuntimeError("LineWriter is not open")
        self._file.write(line)
        self._file.write("\n")
        self.line_count += 1
        return self.line_count

    def write_block(self, lines: Iterable[str]) -> int:
        if self.line_count:
            self.write_line("")
        line_offset = self.line_count
        for line in lines:
            self.write_line(line)
        return line_offset


class TrapWriter:
    """
    A helper class to manage writing TRAP files.
    It handles ID generation, label definitions, and tuple writing.
    """
    def __init__(self, trap_path: pathlib.Path):
        self.trap_path = trap_path
        self.trap_file: TextIO | None = None
        self.id_counter = 0
        self.entity_to_id: dict[Hashable, int] = {}

    def __enter__(self):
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

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.trap_file:
            self.trap_file.close()
            self.trap_file = None

    def write_tuple(self, table_name, *args):
        """Writes a tuple to the TRAP file."""
        if self.trap_file is None:
            raise RuntimeError("TrapWriter is not open")

        def format_arg(arg):
            if arg is None:
                raise ValueError("TRAP tuple values cannot be None")
            if type(arg) is str:
                if re.fullmatch(r'#\d+', arg):
                    return arg
                return f'"{arg.replace(chr(34), chr(34) * 2)}"'
            return str(arg)

        args_str = ', '.join(map(format_arg, args))
        self.trap_file.write(f'{table_name}({args_str})\n')

    def define_label_once(self, entity: Hashable) -> tuple[str, bool]:
        """Return an entity label and whether this call defined it."""
        entity_id_num = self.entity_to_id.get(entity)
        if entity_id_num is not None:
            return f"#{entity_id_num}", False
        if self.trap_file is None:
            raise RuntimeError("TrapWriter is not open")
        self.id_counter += 1
        self.entity_to_id[entity] = self.id_counter
        entity_id = f"#{self.id_counter}"
        self.trap_file.write(f"{entity_id} = *\n")
        return entity_id, True

    def define_label(self, entity: Hashable) -> str:
        """Writes a label definition for an entity."""
        return self.define_label_once(entity)[0]
