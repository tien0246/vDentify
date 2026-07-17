import logging

from .base import BaseExtractor


class ImportExtractor(BaseExtractor):
    """Extracts imported symbols."""

    def extract(self):
        logging.info(f"Extracting imports from {self.source_file}")
        for imported in self.imports.get_all_imports():
            import_id = self.trap.define_label(
                self.eid('import', imported.address, imported.module_index, imported.ordinal)
            )
            self.trap.write_tuple(
                "import_symbols",
                import_id,
                self.context['file_id'],
                self.address_id(imported.address),
                imported.module_name,
                imported.name or "",
                imported.ordinal,
            )
