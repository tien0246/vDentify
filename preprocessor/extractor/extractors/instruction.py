import logging
from typing import cast

from ida_domain.operands import (
    ImmediateOperand,
    MemoryOperand,
    OperandType,
    ProcessorSpecificOperand,
    RegisterOperand,
)

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class InstructionExtractor(BaseExtractor):
    """Extracts instruction and operand information."""

    def extract(self) -> None:
        logger.info("Extracting instructions and operands from %s", self.source_file)
        extracted_addresses: set[int] = set()

        for func in self.iter_functions():
            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str)
            chunks = self.functions.get_chunks(func)
            instructions = (
                instruction
                for chunk in chunks
                for instruction in self.instructions.get_between(
                    chunk.start_ea, chunk.end_ea,
                )
            )
            for insn in instructions:
                insn_id_str = self.eid("insn", insn.ea)
                insn_id = self.trap.define_label(insn_id_str)
                mnemonic = self.instructions.get_mnemonic(insn)
                if mnemonic is None:
                    continue
                self.trap.write_tuple("function_instructions", func_id, insn_id)
                if insn.ea in extracted_addresses:
                    continue
                extracted_addresses.add(insn.ea)
                address = self.address_id(insn.ea)
                breaks_flow = 1 if self.instructions.breaks_sequential_flow(insn) else 0
                is_indirect = 1 if self.instructions.is_indirect_jump_or_call(insn) else 0

                self.trap.write_tuple("instructions", insn_id, address, mnemonic)
                if breaks_flow:
                    self.trap.write_tuple("instruction_flow_breaks", insn_id)
                if is_indirect:
                    self.trap.write_tuple("indirect_instructions", insn_id)
                self.context["instruction_addresses"].add(insn.ea)
                if self.instructions.is_call_instruction(insn):
                    self.context["call_instruction_addresses"].add(insn.ea)
                # Extract operands
                for i, op in enumerate(self.instructions.get_operands(insn)):
                    if not op:
                        continue

                    op_id_str = self.eid("op", insn.ea, i)
                    op_id = self.trap.define_label(op_id_str)

                    op_val_str = ""
                    op_address_id = None
                    op_displacement_str = ""
                    op_formatted_str = ""
                    operand_type = op.raw_operand.type

                    access_type_str = op.get_access_type().name
                    data_type_str = op.data_type.name
                    is_floating_point_int = 1 if op.is_floating_point() else 0
                    target_function_id = None

                    match operand_type:
                        case OperandType.REGISTER:
                            register = cast("RegisterOperand", op)
                            op_val_str = register.get_register_name()
                            op_formatted_str = op_val_str

                        case (
                            OperandType.IMMEDIATE
                            | OperandType.FAR_ADDRESS
                            | OperandType.NEAR_ADDRESS
                        ):
                            immediate = cast("ImmediateOperand", op)
                            is_address = immediate.is_address()
                            value = immediate.get_value()
                            op_val_str = hex(value)
                            if is_address:
                                op_address_id = self.address_id(value)
                                callee_func = self.function_at(value)
                                # A branch into the middle of a function names an
                                # address inside it, not a reference to it, and
                                # ``function_at`` answers with whatever function
                                # contains the address. Without the entry check every
                                # intra-function jump was recorded against its own
                                # enclosing function, and a consumer that renders an
                                # operand as its target function then replaced the
                                # branch target with a name identical on both sides of
                                # a diff. One measured pair differed in exactly one
                                # byte -- the displacement of a jnz whose target moved
                                # past two releases, which was the whole patch -- and
                                # compared equal. The MEMORY branch below guards the
                                # same relation with ``is_call_instruction``.
                                if (
                                    callee_func
                                    and callee_func.start_ea == value
                                    and callee_func.start_ea
                                    in self.context["function_addresses"]
                                ):
                                    target_function_id = self.trap.define_label(
                                        self.eid("func", callee_func.start_ea),
                                    )
                            op_formatted_str = op_val_str

                        case OperandType.MEMORY | OperandType.PHRASE | OperandType.DISPLACEMENT:
                            memory = cast("MemoryOperand", op)
                            op_formatted_str = self._format_memory_operand(
                                memory,
                                insn.ea,
                                i,
                            )
                            if memory.is_direct_memory():
                                addr = memory.get_address()
                                op_address_id = self.address_id(addr)
                            else:
                                addr = None

                            displacement = memory.get_displacement()
                            if displacement is not None:
                                op_displacement_str = str(displacement)

                            if self.instructions.is_call_instruction(insn) and addr is not None:
                                callee_func = self.function_at(addr)
                                if (
                                    callee_func
                                    and callee_func.start_ea
                                    in self.context["function_addresses"]
                                ):
                                    target_function_id = self.trap.define_label(
                                        self.eid("func", callee_func.start_ea),
                                    )

                        case value if value >= OperandType.PROCESSOR_SPECIFIC_0:
                            processor_specific = cast("ProcessorSpecificOperand", op)
                            op_val_str = str(processor_specific.get_value())
                            op_formatted_str = str(processor_specific)

                        case _:
                            msg = f"Unsupported operand type: {operand_type}"
                            raise ValueError(msg)

                    self.trap.write_tuple(
                        "operands",
                        op_id,
                        insn_id,
                        i,
                        op_val_str,
                        op_displacement_str,
                        op_formatted_str,
                        access_type_str,
                        data_type_str,
                    )
                    if is_floating_point_int:
                        self.trap.write_tuple("floating_point_operands", op_id)
                    if op_address_id is not None:
                        self.trap.write_tuple("operand_addresses", op_id, op_address_id)
                    if target_function_id is not None:
                        self.trap.write_tuple("operand_target_functions", op_id, target_function_id)


    @staticmethod
    def _format_memory_operand(memory, instruction_address, operand_index):
        """Render optional operand text without losing the structured operand."""
        if not memory.is_shown:
            return ""
        try:
            return memory.get_formatted_string() or ""
        except ValueError as error:
            # ida-domain exposes optional text, but a null IDA renderer result can
            # currently reach tag_remove() and raise instead of returning None.
            logger.warning(
                "Could not format operand %d at %#x: %s",
                operand_index,
                instruction_address,
                error,
            )
            return ""
