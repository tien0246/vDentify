import logging
from .base import BaseExtractor

class DecompiledCodeExtractor(BaseExtractor):
    """Extracts decompiled code for functions."""
    def extract(self):
        logging.info(f"Extracting decompiled code from {self.source_file}")

        for func_ea, func in self.context['functions'].items():
            func_id_str = self.eid('func', func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")

            try:
                decompiled_code_lines = self.functions.get_pseudocode(func)
                if decompiled_code_lines:
                    decompiled_code = "\n".join(decompiled_code_lines)
                    escaped_decompiled_code = decompiled_code.replace('"', '""')
                    
                    decomp_id_str = self.eid('decomp', func.start_ea)
                    decomp_id = self.trap.define_label(decomp_id_str, "decompiled_code")
                    self.trap.write_tuple("decompiled_code", decomp_id, self.context['file_id'], func_id, escaped_decompiled_code)
            except Exception as e:
                logging.error(e)

