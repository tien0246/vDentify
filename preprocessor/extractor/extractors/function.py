import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class FunctionExtractor(BaseExtractor):
    """Extracts function information."""

    def extract(self) -> None:
        logger.info("Extracting functions from %s", self.source_file)
        for func in self.functions.get_all():
            segment = self.segments.get_at(func.start_ea)
            if segment and self.segments.get_name(segment) == "extern":
                continue

            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str)

            func_name = self.functions.get_name(func)
            func_start = self.address_id(func.start_ea)
            func_end = self.address_id(func.end_ea)
            signature = self.functions.get_signature(func) or ""
            flags = self.functions.get_flags(func).value
            chunks = list(self.functions.get_chunks(func))
            func_size = sum(chunk.end_ea - chunk.start_ea for chunk in chunks)

            self.trap.write_tuple(
                "functions", func_id, self.context["file_id"], func_name,
                func_start, func_end, signature, flags, func_size,
            )
            for chunk in chunks:
                chunk_id = self.trap.define_label(
                    self.eid("function_chunk", func.start_ea, chunk.start_ea),
                )
                self.trap.write_tuple(
                    "function_chunks",
                    chunk_id,
                    func_id,
                    self.address_id(chunk.start_ea),
                    self.address_id(chunk.end_ea),
                    int(chunk.is_main),
                )
            self.context["function_addresses"].add(func.start_ea)
