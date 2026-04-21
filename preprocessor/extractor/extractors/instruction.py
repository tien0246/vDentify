"""Instruction and operand extractor."""

import logging

from ida_domain.operands import (
    ImmediateOperand,
    MemoryOperand,
    ProcessorSpecificOperand,
    RegisterOperand,
)

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class InstructionExtractor(BaseExtractor):
    """Extracts instructions and their operands with type information."""

    def extract(self):
        logger.info(f"Extracting instructions and operands from {self.source_file}")

        for func_ea, func in self.context["functions"].items():
            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")

            for insn in self.functions.get_instructions(func):
                insn_id_str = self.eid("insn", insn.ea)
                insn_id = self.trap.define_label(insn_id_str, "instruction")

                mnemonic = self.instructions.get_mnemonic(insn)
                address = hex(insn.ea)
                breaks_flow = 1 if self.instructions.breaks_sequential_flow(insn) else 0
                is_indirect = 1 if self.instructions.is_indirect_jump_or_call(insn) else 0

                self.trap.write_tuple(
                    "instructions",
                    insn_id,
                    self.context["file_id"],
                    func_id,
                    address,
                    mnemonic,
                    breaks_flow,
                    is_indirect,
                )
                self.context["instructions"][insn.ea] = insn

                self._extract_operands(insn, insn_id)

    def _extract_operands(self, insn, insn_id):
        """Extract operands for a single instruction."""
        for i, op in enumerate(self.instructions.get_operands(insn)):
            if not op:
                continue

            op_id_str = self.eid("op", insn.ea, i)
            op_id = self.trap.define_label(op_id_str, "operand")

            op_val_str = ""
            op_addr_str = ""
            op_displacement_str = ""
            op_formatted_str = ""
            target_function_id = 0

            access_type_str = op.get_access_type().name
            data_type_str = op.data_type.name
            is_floating_point_int = 1 if op.is_floating_point() else 0

            if isinstance(op, RegisterOperand):
                op_val_str = op.get_register_name()
                op_formatted_str = op_val_str

            elif isinstance(op, ImmediateOperand):
                value = op.get_value()
                if value is not None:
                    op_val_str = hex(value)
                    if op.is_address():
                        callee_func = self.db.functions.get_at(value)
                        if callee_func:
                            target_function_id = self.trap.define_label(
                                self.eid("func", callee_func.start_ea), "function"
                            )
                op_formatted_str = op_val_str

            elif isinstance(op, MemoryOperand):
                addr = op.get_address()
                if addr is not None:
                    op_addr_str = hex(addr)

                disp = op.get_displacement()
                if disp is not None:
                    op_displacement_str = str(disp)

                if self.instructions.is_call_instruction(insn) and addr is not None:
                    callee_func = self.db.functions.get_at(addr)
                    if callee_func:
                        target_function_id = self.trap.define_label(
                            self.eid("func", callee_func.start_ea), "function"
                        )

            elif isinstance(op, ProcessorSpecificOperand):
                op_val_str = str(op.get_value())
                op_formatted_str = str(op)

            else:
                op_formatted_str = "unknown_operand"

            self.trap.write_tuple(
                "operands",
                op_id,
                insn_id,
                i,
                op_val_str,
                op_addr_str,
                op_displacement_str,
                op_formatted_str,
                access_type_str,
                data_type_str,
                is_floating_point_int,
                target_function_id,
            )