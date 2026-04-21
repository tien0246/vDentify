"""Binary-to-TRAP extractor for CodeQL database construction.

Extracts binary information (functions, instructions, basic blocks,
call graphs, strings, metadata, decompiled code, microcode) via
the ida-domain API and writes it to TRAP files consumable by CodeQL.
"""

from extractor.binary_extractor import BinaryExtractor
from extractor.trap_writer import TrapWriter

__all__ = ["BinaryExtractor", "TrapWriter"]
