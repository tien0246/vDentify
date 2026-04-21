"""Name/symbol extractor."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class NameExtractor(BaseExtractor):
    """Extracts named symbols (labels, imports, exports)."""

    def extract(self):
        logger.info(f"Extracting names from {self.source_file}")
        for ea, name in self.names.get_all():
            name_id = self.trap.define_label(self.eid("name", ea), "name")
            self.trap.write_tuple(
                "names", name_id, self.context["file_id"], name, hex(ea)
            )
