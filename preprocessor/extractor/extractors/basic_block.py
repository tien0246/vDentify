import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class BasicBlockExtractor(BaseExtractor):
    """Extracts basic block information."""

    def extract(self) -> None:
        from ida_domain.flowchart import FlowChart, FlowChartFlags
        logger.info("Extracting basic blocks from %s", self.source_file)
        for func in self.iter_functions():
            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str)

            flowchart = FlowChart(self.db, func, flags=FlowChartFlags.NOEXT)
            blocks = [
                block for block in flowchart
                if any(
                    start <= block.start_ea < end
                    for start, end in self.context["executable_segments"]
                )
            ]
            block_ids = {}
            for bb in blocks:
                bb_id_str = self.eid("bb", func.start_ea, bb.start_ea)
                bb_id = self.trap.define_label(bb_id_str)
                block_ids[bb.start_ea] = bb_id

                start_address = self.address_id(bb.start_ea)
                end_address = self.address_id(bb.end_ea)

                self.trap.write_tuple("basic_blocks", bb_id, func_id, start_address, end_address)

                block_instructions = bb.get_instructions()
                if block_instructions is not None:
                    instruction_index = 0
                    for instruction in block_instructions:
                        if instruction.ea not in self.context["instruction_addresses"]:
                            continue
                        instruction_id = self.trap.define_label(
                            self.eid("insn", instruction.ea),
                        )
                        self.trap.write_tuple(
                            "basic_block_instructions",
                            bb_id,
                            instruction_id,
                            instruction_index,
                        )
                        instruction_index += 1

                if bb.start_ea <= func.start_ea < bb.end_ea:
                    self.trap.write_tuple("function_entry_blocks", func_id, bb_id)

            for bb in blocks:
                bb_id = block_ids[bb.start_ea]
                for succ in bb.succs():
                    if succ.start_ea not in block_ids:
                        continue
                    succ_id_str = self.eid("bb", func.start_ea, succ.start_ea)
                    succ_id = self.trap.define_label(succ_id_str)

                    successor_id_str = self.eid("succ", func.start_ea, bb.start_ea, succ.start_ea)
                    successor_id = self.trap.define_label(successor_id_str)

                    self.trap.write_tuple("basic_block_successors", successor_id, bb_id, succ_id)
