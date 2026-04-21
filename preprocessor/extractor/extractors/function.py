"""Function extractor."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class FunctionExtractor(BaseExtractor):
    """Extracts function boundaries, names, and sizes."""

    def extract(self):
        logger.info(f"Extracting functions from {self.source_file}")
        for func in self.functions.get_all():
            segment = self.segments.get_at(func.start_ea)
            if segment and self.segments.get_name(segment) == "extern":
                continue

            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")

            func_name = self.functions.get_name(func)
            func_start = hex(func.start_ea)
            func_end = hex(func.end_ea)
            func_size = func.end_ea - func.start_ea

            self.trap.write_tuple(
                "functions",
                func_id,
                self.context["file_id"],
                func_name,
                func_start,
                func_end,
                func_size,
            )
            self.context["functions"][func.start_ea] = func
