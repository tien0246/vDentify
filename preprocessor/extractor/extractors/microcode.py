import hashlib
import logging

from ida_domain.functions import DecompilerError
from ida_domain.microcode import MicroOperand, MicroOperandType

from preprocessor.extractor.local_flow import AccessMode, LocalDefUseBuilder, StorageAccess

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class MicrocodeExtractor(BaseExtractor):
    """Extract microcode CFGs and full normalized operand trees."""

    def extract(self) -> None:
        logger.info("Extracting microcode from %s", self.source_file)

        for func in self.iter_functions():
            func_id = self.trap.define_label(self.eid("func", func.start_ea))

            try:
                microcode = self.functions.get_microcode(func)
            except DecompilerError as error:
                logger.warning(
                    "Could not extract microcode for %#x: %s", func.start_ea, error,
                )
                self._write_analysis_status(
                    func,
                    func_id,
                    status="failure",
                    error_kind=type(error).__name__,
                    message=str(error),
                )
                continue

            blocks = list(microcode.blocks(skip_sentinels=True))
            digest = hashlib.sha256()
            instruction_count = 0
            local_flow = LocalDefUseBuilder()
            block_ids = {
                block.serial: self.trap.define_label(
                    self.eid("microcode_block", func.start_ea, block.serial),
                )
                for block in blocks
            }

            for block in blocks:
                block_id = block_ids[block.serial]
                local_flow.begin_block()
                self.trap.write_tuple(
                    "microcode_blocks",
                    block_id,
                    func_id,
                    block.serial,
                    self.address_id(block.start_ea),
                    self.address_id(block.end_ea),
                    block.block_type.name,
                    microcode.maturity.name,
                )

                instruction_counter = [0]
                for top_level_index, instruction in enumerate(block.instructions()):
                    instruction_count += 1
                    instruction_text = instruction.to_text()
                    digest.update(block.serial.to_bytes(8, "little", signed=True))
                    digest.update(instruction.opcode.name.encode("utf-8"))
                    digest.update(b"\0")
                    digest.update(instruction_text.encode("utf-8"))
                    digest.update(b"\0")
                    self._write_key_instruction(
                        func,
                        func_id,
                        block.serial,
                        top_level_index,
                        instruction,
                        instruction_text,
                    )
                    self._write_instruction(
                        func,
                        block_id,
                        block.serial,
                        block_ids,
                        instruction,
                        instruction_text,
                        instruction_counter,
                        local_flow,
                        func_id,
                        top_level=True,
                    )

            for block in blocks:
                predecessor_id = block_ids[block.serial]
                for successor in block.successors():
                    if successor.serial not in block_ids:
                        continue
                    edge_id = self.trap.define_label(
                        self.eid(
                            "microcode_successor",
                            func.start_ea,
                            block.serial,
                            successor.serial,
                        ),
                    )
                    self.trap.write_tuple(
                        "microcode_block_successors",
                        edge_id,
                        predecessor_id,
                        block_ids[successor.serial],
                    )

            self._write_analysis_status(
                func,
                func_id,
                status="success",
                error_kind="",
                message="",
            )
            summary_id = self.trap.define_label(self.eid("microcode_summary", func.start_ea))
            self.trap.write_tuple(
                "function_microcode_summaries",
                summary_id,
                func_id,
                digest.hexdigest(),
                microcode.maturity.name,
                len(blocks),
                instruction_count,
                1,
                local_flow.edge_count,
            )
            blocks.clear()
            block_ids.clear()
            del microcode

    def _write_key_instruction(
        self,
        func,
        func_id,
        block_serial,
        instruction_index,
        instruction,
        instruction_text,
    ) -> None:
        call_instruction = instruction.find_call() if instruction.contains_call() else None
        if call_instruction is not None:
            kind = "call"
            key_instruction = call_instruction
        elif instruction.is_jump():
            kind = "jump"
            key_instruction = instruction
        else:
            return

        key_id = self.trap.define_label(
            self.eid(
                "microcode_key_instruction",
                func.start_ea,
                block_serial,
                instruction_index,
            ),
        )
        self.trap.write_tuple(
            "microcode_key_instructions",
            key_id,
            func_id,
            block_serial,
            instruction_index,
            self.address_id(key_instruction.ea),
            key_instruction.opcode.name,
            key_instruction.to_text() if kind == "call" else instruction_text,
            kind,
        )
        # Narrow on the value rather than on `kind`, which is derived from it:
        # the two agree by construction, but only this form says so.
        if call_instruction is None:
            return

        target_address = None
        if call_instruction.left.type == MicroOperandType.GLOBAL_ADDR:
            target_address = call_instruction.left.global_address
        for operand in (
            call_instruction.left,
            call_instruction.right,
            call_instruction.dest,
        ):
            if target_address is not None:
                break
            if operand.is_empty or operand.type != MicroOperandType.CALL_INFO:
                continue
            call_info = operand.call_info
            if call_info is None:
                msg = "CALL_INFO operand has no call information"
                raise RuntimeError(msg)
            target_address = call_info.callee
        if target_address is not None:
            target_id = self.address_id(target_address)
            if target_id != 0:
                self.trap.write_tuple(
                    "microcode_key_instruction_targets",
                    key_id,
                    target_id,
                )

    def _write_analysis_status(self, func, func_id, *, status, error_kind, message) -> None:
        status_id = self.trap.define_label(self.eid("analysis_status", func.start_ea, "microcode"))
        self.trap.write_tuple(
            "function_analysis_status",
            status_id,
            func_id,
            "microcode",
            status,
            error_kind,
            message,
        )

    def _write_instruction(
        self,
        func,
        block_id,
        block_serial,
        block_ids,
        instruction,
        instruction_text,
        instruction_counter,
        local_flow,
        func_id,
        top_level,
    ):
        instruction_index = instruction_counter[0]
        instruction_counter[0] += 1
        instruction_id = self.trap.define_label(
            self.eid(
                "microcode_instruction",
                func.start_ea,
                block_serial,
                instruction_index,
            ),
        )
        self.trap.write_tuple(
            "microcode_instructions",
            instruction_id,
            block_id,
            instruction_index,
            self.address_id(instruction.ea),
            instruction.opcode.name,
            instruction_text,
        )
        if instruction.is_call():
            self.trap.write_tuple("microcode_call_instructions", instruction_id)
        if instruction.is_jump():
            self.trap.write_tuple("microcode_jump_instructions", instruction_id)
        operand_counter = [0]
        storage_accesses: list[StorageAccess] | None = [] if top_level else None
        for role, operand in (
            ("left", instruction.left),
            ("right", instruction.right),
            ("dest", instruction.dest),
        ):
            if not operand.is_empty:
                self._write_operand(
                    func,
                    instruction_id,
                    block_id,
                    block_serial,
                    instruction_index,
                    block_ids,
                    instruction,
                    operand,
                    role,
                    operand_counter,
                    instruction_counter,
                    local_flow,
                    func_id,
                    "definition" if role == "dest" else "use",
                    storage_accesses,
                )

        if storage_accesses is not None:
            for edge in local_flow.process_instruction(storage_accesses):
                edge_id = self.trap.define_label(
                    self.eid("microcode_def_use_edge", func.start_ea, edge.index),
                )
                self.trap.write_tuple(
                    "microcode_def_use_edges",
                    edge_id,
                    func_id,
                    edge.index,
                    edge.definition_operand_id,
                    edge.use_operand_id,
                    edge.storage_kind,
                    edge.storage_key,
                    "microcode_same_block_def_use",
                )
        return instruction_id

    def _write_operand(
        self,
        func,
        instruction_id,
        block_id,
        block_serial,
        instruction_index,
        block_ids,
        instruction,
        operand,
        role,
        operand_counter,
        instruction_counter,
        local_flow,
        func_id,
        access_mode: AccessMode,
        storage_accesses: list[StorageAccess] | None,
    ):
        operand_index = operand_counter[0]
        operand_counter[0] += 1
        operand_id = self.trap.define_label(
            self.eid(
                "microcode_operand",
                func.start_ea,
                block_serial,
                instruction_index,
                operand_index,
            ),
        )
        self.trap.write_tuple(
            "microcode_operands",
            operand_id,
            instruction_id,
            operand_index,
            role,
            operand.type.name,
            operand.size,
            operand.to_text(),
        )

        if operand.type == MicroOperandType.REGISTER:
            self.trap.write_tuple(
                "microcode_operand_registers",
                operand_id,
                operand.register,
                operand.register_name,
            )
            self._record_storage_access(
                storage_accesses,
                operand_id,
                "register",
                str(operand.register),
                access_mode,
            )
        elif operand.type == MicroOperandType.NUMBER:
            self.trap.write_tuple(
                "microcode_operand_numbers",
                operand_id,
                str(operand.signed_value),
                str(operand.unsigned_value),
            )
        elif operand.type == MicroOperandType.GLOBAL_ADDR:
            self.trap.write_tuple(
                "microcode_operand_addresses",
                operand_id,
                self.address_id(operand.global_address),
            )
            self._record_storage_access(
                storage_accesses,
                operand_id,
                "address",
                f"0x{operand.global_address:016x}",
                access_mode,
            )
        elif operand.type == MicroOperandType.STACK_VAR:
            self.trap.write_tuple(
                "microcode_operand_stack_variables",
                operand_id,
                operand.stack_offset,
            )
            self._record_storage_access(
                storage_accesses,
                operand_id,
                "stack",
                str(operand.stack_offset),
                access_mode,
            )
            stack_variable = operand.get_stack_variable()
            if stack_variable is not None:
                self.trap.write_tuple(
                    "microcode_operand_stack_frames",
                    operand_id,
                    stack_variable[0],
                )
        elif operand.type == MicroOperandType.BLOCK_REF:
            if operand.block_ref in block_ids:
                self.trap.write_tuple(
                    "microcode_operand_block_refs",
                    operand_id,
                    block_ids[operand.block_ref],
                )
        elif operand.type == MicroOperandType.HELPER:
            self.trap.write_tuple("microcode_operand_helpers", operand_id, operand.helper_name)
        elif operand.type == MicroOperandType.STRING:
            self.trap.write_tuple("microcode_operand_strings", operand_id, operand.string_value)
        elif operand.type == MicroOperandType.CALL_INFO:
            call_info = operand.call_info
            callee_address = self.address_id(call_info.callee)
            self.trap.write_tuple(
                "microcode_operand_call_info",
                operand_id,
                call_info.fixed_arg_count,
                call_info.calling_convention,
                int(call_info.flags),
                call_info.role.name,
                call_info.arg_count,
                int(call_info.is_vararg),
                int(call_info.is_noret),
                int(call_info.is_pure),
                call_info.call_stack_pointer_delta,
            )
            if callee_address != 0:
                self.trap.write_tuple(
                    "microcode_operand_call_addresses",
                    operand_id,
                    callee_address,
                )
            for argument_index, argument in enumerate(call_info.args):
                argument_operand = MicroOperand(argument.raw_arg, instruction)
                argument_id = self._write_operand(
                    func,
                    instruction_id,
                    block_id,
                    block_serial,
                    instruction_index,
                    block_ids,
                    instruction,
                    argument_operand,
                    "argument",
                    operand_counter,
                    instruction_counter,
                    local_flow,
                    func_id,
                    "use",
                    storage_accesses,
                )
                source_address = self.address_id(argument.ea)
                self.trap.write_tuple(
                    "microcode_call_arguments",
                    operand_id,
                    argument_id,
                    argument_index,
                    argument.name,
                    argument.type.dstr(),
                    argument.flags,
                )
                if source_address != 0:
                    self.trap.write_tuple(
                        "microcode_call_argument_addresses",
                        argument_id,
                        source_address,
                    )
        elif operand.type == MicroOperandType.SUB_INSN:
            child_instruction = operand.sub_instruction
            if child_instruction is None:
                msg = "SUB_INSN operand has no nested instruction"
                raise RuntimeError(msg)
            child_instruction_id = self._write_instruction(
                func,
                block_id,
                block_serial,
                block_ids,
                child_instruction,
                child_instruction.to_text(),
                instruction_counter,
                local_flow,
                func_id,
                top_level=False,
            )
            self.trap.write_tuple(
                "microcode_operand_sub_instructions",
                operand_id,
                child_instruction_id,
            )
        elif operand.type == MicroOperandType.ADDR_OF:
            self._write_operand_child(
                func,
                instruction_id,
                block_id,
                block_serial,
                instruction_index,
                block_ids,
                instruction,
                operand_id,
                operand.address_target,
                "target",
                0,
                operand_counter,
                instruction_counter,
                local_flow,
                func_id,
                access_mode,
                storage_accesses,
            )
        elif operand.type == MicroOperandType.PAIR:
            low, high = operand.pair
            self._write_operand_child(
                func,
                instruction_id,
                block_id,
                block_serial,
                instruction_index,
                block_ids,
                instruction,
                operand_id,
                low,
                "low",
                0,
                operand_counter,
                instruction_counter,
                local_flow,
                func_id,
                access_mode,
                storage_accesses,
            )
            self._write_operand_child(
                func,
                instruction_id,
                block_id,
                block_serial,
                instruction_index,
                block_ids,
                instruction,
                operand_id,
                high,
                "high",
                1,
                operand_counter,
                instruction_counter,
                local_flow,
                func_id,
                access_mode,
                storage_accesses,
            )

        return operand_id

    def _write_operand_child(
        self,
        func,
        instruction_id,
        block_id,
        block_serial,
        instruction_index,
        block_ids,
        instruction,
        parent_id,
        child,
        role,
        child_index,
        operand_counter,
        instruction_counter,
        local_flow,
        func_id,
        access_mode,
        storage_accesses,
    ) -> None:
        child_id = self._write_operand(
            func,
            instruction_id,
            block_id,
            block_serial,
            instruction_index,
            block_ids,
            instruction,
            child,
            role,
            operand_counter,
            instruction_counter,
            local_flow,
            func_id,
            access_mode,
            storage_accesses,
        )
        self.trap.write_tuple(
            "microcode_operand_children",
            parent_id,
            child_id,
            child_index,
            role,
        )

    @staticmethod
    def _record_storage_access(
        storage_accesses,
        operand_id,
        storage_kind,
        storage_key,
        access_mode,
    ) -> None:
        if storage_accesses is not None:
            storage_accesses.append(
                StorageAccess(
                    operand_id=operand_id,
                    storage_kind=storage_kind,
                    storage_key=storage_key,
                    mode=access_mode,
                ),
            )
