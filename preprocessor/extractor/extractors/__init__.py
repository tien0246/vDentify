"""Specialized extractors for binary analysis data.

Each extractor handles one aspect of binary information:
segments, functions, instructions, basic blocks, call graphs,
strings, names, metadata, decompiled code, and microcode.
"""

from extractor.extractors.base import BaseExtractor
from extractor.extractors.basic_block import BasicBlockExtractor
from extractor.extractors.call_graph import CallGraphExtractor
from extractor.extractors.decompiled_code import DecompiledCodeExtractor
from extractor.extractors.function import FunctionExtractor
from extractor.extractors.instruction import InstructionExtractor
from extractor.extractors.metadata import MetadataExtractor
from extractor.extractors.microcode import MicrocodeExtractor
from extractor.extractors.name import NameExtractor
from extractor.extractors.segment import SegmentExtractor
from extractor.extractors.string import StringExtractor

__all__ = [
    "BaseExtractor",
    "BasicBlockExtractor",
    "CallGraphExtractor",
    "DecompiledCodeExtractor",
    "FunctionExtractor",
    "InstructionExtractor",
    "MetadataExtractor",
    "MicrocodeExtractor",
    "NameExtractor",
    "SegmentExtractor",
    "StringExtractor",
]