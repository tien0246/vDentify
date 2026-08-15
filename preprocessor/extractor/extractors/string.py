import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class StringExtractor(BaseExtractor):
    """Extracts string information."""

    def extract(self) -> None:
        logger.info("Extracting strings from %s", self.source_file)
        for s in self.strings.get_all():
            str_value = str(s)
            str_id_str = self.eid("str", s.address)
            str_id = self.trap.define_label(str_id_str)
            self.trap.write_tuple(
                "strings", str_id, self.context["file_id"],
                self.address_id(s.address), str_value, s.length,
            )
