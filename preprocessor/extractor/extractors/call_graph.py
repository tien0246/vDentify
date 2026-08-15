import logging

from ida_domain.xrefs import XrefsFlags

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class CallGraphExtractor(BaseExtractor):
    """Extracts call graph information."""

    def extract(self) -> None:
        logger.info("Extracting call graph from %s", self.source_file)
        for insn_ea in sorted(self.context["call_instruction_addresses"]):
            insn = self.instructions.get_at(insn_ea)
            if insn is None:
                msg = f"Instruction disappeared at {insn_ea:#x}"
                raise RuntimeError(msg)
            caller_func = self.functions.get_at(insn.ea)
            if caller_func is None:
                continue

            insn_id = self.trap.define_label(self.eid("insn", insn.ea))
            call_id = self.trap.define_label(self.eid("call", insn.ea))
            dispatch = (
                "indirect"
                if self.instructions.is_indirect_jump_or_call(insn)
                else "direct"
            )
            self.trap.write_tuple("calls", call_id, insn_id, dispatch)

            for xref in self.xrefs.from_ea(
                insn.ea,
                flags=XrefsFlags.CODE | XrefsFlags.NOFLOW,
            ):
                callee_func = self.function_at(xref.to_ea)
                callee_id = None
                if (
                    callee_func
                    and callee_func.start_ea
                    in self.context["function_addresses"]
                ):
                    callee_id = self.trap.define_label(
                        self.eid("func", callee_func.start_ea),
                    )

                self.trap.write_tuple(
                    "call_targets", call_id,
                    self.address_id(xref.to_ea),
                )
                if callee_id is not None:
                    self.trap.write_tuple("call_callees", call_id, callee_id)
