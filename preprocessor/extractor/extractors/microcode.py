"""Microcode (intermediate representation) extractor."""

import html
import logging
import re

from .base import BaseExtractor

logger = logging.getLogger(__name__)

# Regex to parse a microcode line.
# Example: '1. 0 mov    #-0x10.8, t2.8          ; 100003E34 u=           d=t2.8'
_LINE_RE = re.compile(
    r"^(\d+\.\s*\d+)\s+(\S+)\s*([^;]*)(?:;\s*((?:([0-9a-fA-F]+))?\s*(.*)))?$"
)


class MicrocodeExtractor(BaseExtractor):
    """Extracts IDA microcode IR for functions."""

    def extract(self):
        logger.info(f"Extracting microcode from {self.source_file}")

        for func_ea, func in self.context["functions"].items():
            func_id = self.trap.define_label(
                self.eid("func", func.start_ea), "function"
            )

            microcode_lines = self.functions.get_microcode(func)
            if not microcode_lines:
                continue

            for i, line in enumerate(microcode_lines):
                match = _LINE_RE.match(line)
                if not match:
                    logger.warning(f"Could not parse microcode line: {line}")
                    continue

                m_address_num, mnemonic, operands, comment, address, _ = (
                    match.groups()
                )
                m_address = m_address_num.replace(" ", "")
                address = f"0x{address}" if address else ""

                mc_id = self.trap.define_label(
                    self.eid("microcode_insn", func.start_ea, i),
                    "microcode_instruction",
                )

                self.trap.write_tuple(
                    "microcode_instructions",
                    mc_id,
                    self.context["file_id"],
                    func_id,
                    m_address,
                    address,
                    mnemonic,
                    comment or "",
                )

                for j, op_str in enumerate(
                    o.strip() for o in operands.strip().split(",")
                ):
                    if not op_str:
                        continue
                    op_id = self.trap.define_label(
                        self.eid("microcode_op", func.start_ea, i, j),
                        "microcode_operand",
                    )
                    escaped = html.escape(str(op_str), quote=True)
                    self.trap.write_tuple(
                        "microcode_operands", op_id, mc_id, j, escaped
                    )