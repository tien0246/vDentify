"""Call graph extractor."""

import logging

from ida_domain.xrefs import XrefsFlags

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class CallGraphExtractor(BaseExtractor):
    """Extracts inter-procedural call edges from call instructions."""

    def extract(self):
        logger.info(f"Extracting call graph from {self.source_file}")
        for func_ea, func in self.context["functions"].items():
            caller_id = self.trap.define_label(
                self.eid("func", func.start_ea), "function"
            )

            for insn in self.functions.get_instructions(func):
                if not self.instructions.is_call_instruction(insn):
                    continue

                insn_id = self.trap.define_label(
                    self.eid("insn", insn.ea), "instruction"
                )

                for xref in self.xrefs.from_ea(
                    insn.ea, flags=XrefsFlags.CODE | XrefsFlags.NOFLOW
                ):
                    callee_func = self.functions.get_at(xref.to_ea)
                    callee_id = 0
                    if callee_func:
                        callee_id = self.trap.define_label(
                            self.eid("func", callee_func.start_ea), "function"
                        )

                    call_id = self.trap.define_label(
                        self.eid("call", insn.ea, xref.to_ea), "call"
                    )
                    self.trap.write_tuple(
                        "calls", call_id, caller_id, callee_id, insn_id
                    )