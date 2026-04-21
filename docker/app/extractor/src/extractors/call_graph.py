import logging
from .base import BaseExtractor
from ida_domain.xrefs import XrefsFlags

class CallGraphExtractor(BaseExtractor):
    """Extracts call graph information."""
    def extract(self):
        logging.info(f"Extracting call graph from {self.source_file}")
        for insn_ea, insn in self.context['instructions'].items():
            if self.instructions.is_call_instruction(insn):
                caller_func = self.functions.get_at(insn.ea)
                if not caller_func:
                    continue

                caller_id = self.trap.define_label(self.eid('func', caller_func.start_ea), "function")
                insn_id = self.trap.define_label(self.eid('insn', insn.ea), "instruction")

                for xref in self.xrefs.from_ea(insn.ea, flags=XrefsFlags.CODE | XrefsFlags.NOFLOW):
                    callee_func = self.functions.get_at(xref.to_ea)
                    callee_id = 0
                    if callee_func:
                        callee_id = self.trap.define_label(self.eid('func', callee_func.start_ea), "function")

                    call_id_str = self.eid('call', insn.ea, xref.to_ea)
                    call_id = self.trap.define_label(call_id_str, "call")
                    self.trap.write_tuple("calls", call_id, caller_id, callee_id, insn_id)