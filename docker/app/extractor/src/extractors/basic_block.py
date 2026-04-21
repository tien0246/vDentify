import logging
from .base import BaseExtractor

class BasicBlockExtractor(BaseExtractor):
    """Extracts basic block information."""
    def extract(self):
        from ida_domain.flowchart import FlowChart
        logging.info(f"Extracting basic blocks from {self.source_file}")
        for func in self.db.functions.get_all():
            func_id_str = self.eid('func', func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")
            
            flowchart = FlowChart(self.db, func)
            for bb in flowchart:

                is_in_exec_segment = False
                for start, end in self.context['executable_segments']:
                    if start <= bb.start_ea < end:
                        is_in_exec_segment = True
                        break
                if not is_in_exec_segment:
                    continue

                bb_id_str = self.eid('bb', func.start_ea, bb.start_ea)
                bb_id = self.trap.define_label(bb_id_str, "basic_block")
                
                start_address = hex(bb.start_ea)
                end_address = hex(bb.end_ea)
                
                self.trap.write_tuple("basic_blocks", bb_id, self.context['file_id'], func_id, start_address, end_address)
                
                for succ in bb.succs():
                    succ_id_str = self.eid('bb', func.start_ea, succ.start_ea)
                    succ_id = self.trap.define_label(succ_id_str, "basic_block")
                    
                    successor_id_str = self.eid('succ', func.start_ea, bb.start_ea, succ.start_ea)
                    successor_id = self.trap.define_label(successor_id_str, "successor")
                    
                    self.trap.write_tuple("successors", successor_id, bb_id, succ_id)
