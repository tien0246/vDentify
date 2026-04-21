"""Decompiled pseudo-code extractor."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class DecompiledCodeExtractor(BaseExtractor):
    """Extracts decompiled C pseudo-code for each function."""

    def extract(self):
        logger.info(f"Extracting decompiled code from {self.source_file}")

        for func_ea, func in self.context["functions"].items():
            func_id = self.trap.define_label(
                self.eid("func", func.start_ea), "function"
            )

            try:
                lines = self.functions.get_pseudocode(func)
                if lines:
                    code = "\n".join(lines)
                    escaped = code.replace('"', '""')
                    decomp_id = self.trap.define_label(
                        self.eid("decomp", func.start_ea), "decompiled_code"
                    )
                    self.trap.write_tuple(
                        "decompiled_code",
                        decomp_id,
                        self.context["file_id"],
                        func_id,
                        escaped,
                    )
            except Exception as e:
                logger.warning(
                    f"Decompilation failed for func at {hex(func.start_ea)}: {e}"
                )

