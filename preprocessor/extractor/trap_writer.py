"""TRAP file writer for CodeQL database construction.

Handles ID generation, label definitions, and tuple serialization
in the format expected by CodeQL's trap-import tool.
"""

import pathlib


class TrapWriter:
    """Context manager for writing TRAP files."""

    def __init__(self, trap_path: pathlib.Path):
        self.trap_path = trap_path
        self.trap_file = None
        self.id_counter = 0
        self.entity_to_id = {}
        self.defined_labels = set()

    def __enter__(self):
        self.trap_path.parent.mkdir(parents=True, exist_ok=True)
        self.trap_file = open(self.trap_path, "w", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.trap_file:
            self.trap_file.close()

    def get_id(self, entity):
        """Create or retrieve a unique numeric ID for an entity."""
        if entity not in self.entity_to_id:
            self.id_counter += 1
            self.entity_to_id[entity] = self.id_counter
        return self.entity_to_id[entity]

    def write_tuple(self, table_name, *args):
        """Write a tuple to the TRAP file."""

        def format_arg(arg):
            if arg is None:
                return '""'
            if isinstance(arg, str):
                # Only treat #N (where N is a positive integer) as label refs
                if arg.startswith("#") and arg[1:].isdigit():
                    return arg
                return f'"{arg}"'
            return str(arg)

        args_str = ", ".join(map(format_arg, args))
        self.trap_file.write(f"{table_name}({args_str})\n")

    def define_label(self, entity, label_type):
        """Write a label definition for an entity, returning its ID string."""
        entity_id_num = self.get_id(entity)
        entity_id = f"#{entity_id_num}"
        if entity_id not in self.defined_labels:
            self.trap_file.write(f"{entity_id} = *\n")
            self.defined_labels.add(entity_id)
        return entity_id
