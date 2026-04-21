"""Basic block and control flow extractor."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class BasicBlockExtractor(BaseExtractor):
    """Extracts basic blocks, boundaries, and successor edges."""

    def extract(self):
        from ida_domain.flowchart import FlowChart

        logger.info(f"Extracting basic blocks from {self.source_file}")
        for func in self.db.functions.get_all():
            func_id_str = self.eid("func", func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")

            flowchart = FlowChart(self.db, func)
            for bb in flowchart:
                if not self._in_executable_segment(bb.start_ea):
                    continue

                bb_id_str = self.eid("bb", func.start_ea, bb.start_ea)
                bb_id = self.trap.define_label(bb_id_str, "basic_block")

                self.trap.write_tuple(
                    "basic_blocks",
                    bb_id,
                    self.context["file_id"],
                    func_id,
                    hex(bb.start_ea),
                    hex(bb.end_ea),
                )

                for succ in bb.succs():
                    succ_id = self.trap.define_label(
                        self.eid("bb", func.start_ea, succ.start_ea), "basic_block"
                    )
                    edge_id = self.trap.define_label(
                        self.eid("succ", func.start_ea, bb.start_ea, succ.start_ea),
                        "successor",
                    )
                    self.trap.write_tuple("successors", edge_id, bb_id, succ_id)

    def _in_executable_segment(self, ea):
        """Check if an address falls within an executable segment."""
        for start, end in self.context["executable_segments"]:
            if start <= ea < end:
                return True
        return False
