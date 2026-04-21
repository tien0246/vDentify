"""String reference extractor."""

import html
import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class StringExtractor(BaseExtractor):
    """Extracts string literals referenced in the binary."""

    def extract(self):
        logger.info(f"Extracting strings from {self.source_file}")
        for s in self.strings.get_all():
            str_value = repr(html.escape(str(s), quote=True))
            str_id_str = self.eid("str", s.address)
            str_id = self.trap.define_label(str_id_str, "string")
            self.trap.write_tuple(
                "strings",
                str_id,
                self.context["file_id"],
                str_value,
                hex(s.address),
                s.length,
            )