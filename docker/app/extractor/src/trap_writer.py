import pathlib

class TrapWriter:
    """
    A helper class to manage writing TRAP files.
    It handles ID generation, label definitions, and tuple writing.
    """
    def __init__(self, trap_path: pathlib.Path):
        self.trap_path = trap_path
        self.trap_file = None
        self.id_counter = 0
        self.entity_to_id = {}
        self.defined_labels = set()

    def __enter__(self):
        self.trap_path.parent.mkdir(parents=True, exist_ok=True)
        self.trap_file = open(self.trap_path, 'w', encoding='utf-8')
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.trap_file:
            self.trap_file.close()

    def get_id(self, entity):
        """Creates a unique numeric ID for a given entity."""
        if entity not in self.entity_to_id:
            self.id_counter += 1
            self.entity_to_id[entity] = self.id_counter
        return self.entity_to_id[entity]

    def write_tuple(self, table_name, *args):
        """Writes a tuple to the TRAP file."""
        def format_arg(arg):
            if arg is None: #???????? wtf
                return '""'
            if isinstance(arg, str) and not arg.startswith('#'):
                return f'"{arg}"' # request by trap
            return str(arg)

        args_str = ', '.join(map(format_arg, args))
        self.trap_file.write(f'{table_name}({args_str})\n')

    def define_label(self, entity, label_type):
        """Writes a label definition for an entity."""
        entity_id_num = self.get_id(entity)
        entity_id = f"#{entity_id_num}"
        if entity_id not in self.defined_labels:
            self.trap_file.write(f'{entity_id} = *\n')
            self.defined_labels.add(entity_id)
        return entity_id
