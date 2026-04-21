import logging
import pathlib
import shutil
import sys

from trap_writer import TrapWriter
from extractors import (
    SegmentExtractor,
    FunctionExtractor,
    InstructionExtractor,
    BasicBlockExtractor,
    CallGraphExtractor,
    StringExtractor,
    NameExtractor,
    MetadataExtractor,
    MicrocodeExtractor,
    DecompiledCodeExtractor,
)

class BinaryExtractor:
    """
    Extracts information from a binary file using ida-domain
    and writes it to a TRAP file.
    """
    def __init__(self, source_file, source_root, source_archive_dir, output_dir):
        self.source_file = pathlib.Path(source_file)
        self.source_root = pathlib.Path(source_root).resolve()
        self.source_archive_dir = pathlib.Path(source_archive_dir)
        self.output_dir = pathlib.Path(output_dir)
        self.db = None
        self.context = {
            'functions': {},
            'executable_segments': [],
            'instructions': {}
        }

    def extract(self):
        """Main extraction method."""
        logging.info(f"Processing file: {self.source_file}")
        
        try:
            from ida_domain import Database
            from ida_domain.database import IdaCommandOptions
        except ImportError:
            logging.error("ida-domain is not installed or not in the Python path.")
            sys.exit(1)

        try:
            rel_path = self.source_file.resolve().relative_to(self.source_root)
        except ValueError:
            rel_path = self.source_file.name

        self._archive_source_file(rel_path)
        
        trap_path = (self.output_dir / rel_path).with_suffix('.trap')
        logging.info(f"Outputting TRAP to: {trap_path}")

        with TrapWriter(trap_path) as trap:
            ida_options = IdaCommandOptions(auto_analysis=True, new_database=True)
            try:
                with Database.open(str(self.source_file), ida_options, save_on_close=False) as db:
                    self.db = db

                    file_id_str = str(self.source_file.resolve())
                    file_id = trap.define_label(file_id_str, "file")
                    trap.write_tuple("files", file_id, file_id_str)
                    self.context['file_id'] = file_id
                    
                    extractors = [
                        MetadataExtractor(db, trap, self.source_file, self.context),
                        SegmentExtractor(db, trap, self.source_file, self.context),
                        FunctionExtractor(db, trap, self.source_file, self.context),
                        DecompiledCodeExtractor(db, trap, self.source_file, self.context),
                        InstructionExtractor(db, trap, self.source_file, self.context),
                        BasicBlockExtractor(db, trap, self.source_file, self.context),
                        CallGraphExtractor(db, trap, self.source_file, self.context),
                        StringExtractor(db, trap, self.source_file, self.context),
                        NameExtractor(db, trap, self.source_file, self.context),
                        MicrocodeExtractor(db, trap, self.source_file, self.context),
                    ]

                    for extractor in extractors:
                        extractor.extract()

            except Exception as e:
                logging.error(f"An error occurred while processing {self.source_file} (TRAP: {trap_path}): {e}")
                trap.trap_file.write(f"// Extraction failed for {trap_path}\n")

    def _archive_source_file(self, rel_path):
        """Copies the source file to the source archive directory."""
        archived_path = self.source_archive_dir / rel_path
        archived_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.source_file, archived_path)