import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class NameExtractor(BaseExtractor):
    """Extracts name (symbol) information."""

    def extract(self) -> None:
        logger.info("Extracting names from %s", self.source_file)
        for ea, name in self.names.get_all():
            name_id_str = self.eid("name", ea)
            name_id = self.trap.define_label(name_id_str)
            self.trap.write_tuple(
                "names", name_id, self.context["file_id"], self.address_id(ea), name,
            )
