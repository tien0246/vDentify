import logging
import re
import html
from .base import BaseExtractor

class MicrocodeExtractor(BaseExtractor):
    """Extracts and parses microcode for functions."""
    def extract(self):
        logging.info(f"Extracting microcode from {self.source_file}")

        # Regex to parse a microcode line.
        # Example: '1. 0 mov    #-0x10.8, t2.8          ; 100003E34 u=           d=t2.8'
        line_regex = re.compile(r'^(\d+\.\s*\d+)\s+(\S+)\s*([^;]*)(?:;\s*((?:([0-9a-fA-F]+))?\s*(.*)))?$')

        for func_ea, func in self.context['functions'].items():
            func_id_str = self.eid('func', func.start_ea)
            func_id = self.trap.define_label(func_id_str, "function")

            microcode_lines = self.functions.get_microcode(func)
            if not microcode_lines:
                continue

            for i, line in enumerate(microcode_lines):
                match = line_regex.match(line)
                if not match:
                    logging.warning(f"Could not parse microcode line: {line}")
                    continue

                m_address_num, mnemonic, operands, comment, address, _ = match.groups()
                m_address_to_store = m_address_num.replace(" ", "")
                address = f"0x{address}" if address else ""

                microcode_id_str = self.eid('microcode_insn', func.start_ea, i)
                microcode_id = self.trap.define_label(microcode_id_str, "microcode_instruction")
                
                self.trap.write_tuple(
                    "microcode_instructions",
                    microcode_id,
                    self.context['file_id'],
                    func_id,
                    m_address_to_store,
                    address,
                    mnemonic,
                    comment or ""
                )

                operands_list = [o.strip() for o in operands.strip().split(',')]
                for j, op_str in enumerate(operands_list):
                    if not op_str:
                        continue
                    op_id_str = self.eid('microcode_op', func.start_ea, i, j)
                    op_id = self.trap.define_label(op_id_str, "microcode_operand")

                    tuple_str = f"microcode_operands({op_id}, {microcode_id}, {j}, {'"' + html.escape(str(op_str), quote=True) + '"'})\n"
                    self.trap.trap_file.write(tuple_str)