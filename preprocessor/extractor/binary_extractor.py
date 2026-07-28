import logging
import pathlib
import shutil
import tempfile

from symbols.flirt import prepare_database_artifacts
from symbols.pdb import pdb_symbol_environment

from .trap_writer import LineWriter, TrapWriter
from .extractors import (
    SegmentExtractor,
    FunctionExtractor,
    InstructionExtractor,
    BasicBlockExtractor,
    CallGraphExtractor,
    StringExtractor,
    NameExtractor,
    MetadataExtractor,
    ImportExtractor,
    MicrocodeExtractor,
    DecompiledCodeExtractor,
    FlirtProvenanceExtractor,
)
from pipeline.binexport import generate_binexport


class BinaryExtractor:
    """
    Extracts information from a binary file using ida-domain
    and writes it to a TRAP file.
    """

    def __init__(
        self,
        source_file,
        source_root,
        source_archive_dir,
        output_dir,
        binexport_path,
        comparison_key,
        role,
        ordinal,
        signature_database_root,
        ready_marker=None,
    ):
        self.source_file = pathlib.Path(source_file)
        self.source_root = pathlib.Path(source_root).resolve()
        self.source_archive_dir = pathlib.Path(source_archive_dir)
        self.output_dir = pathlib.Path(output_dir)
        self.binexport_path = pathlib.Path(binexport_path)
        self.comparison_key = comparison_key
        self.role = role
        self.ordinal = ordinal
        self.signature_database_root = pathlib.Path(signature_database_root)
        self.ready_marker = pathlib.Path(ready_marker) if ready_marker is not None else None
        self.db = None
        self.context = {
            "function_addresses": set(),
            "executable_segments": [],
            "instruction_addresses": set(),
            "call_instruction_addresses": set(),
        }

    def extract(self):
        """Main extraction method."""
        logging.info(f"Processing file: {self.source_file}")

        from ida_domain import Database
        from ida_domain.database import IdaCommandOptions

        try:
            archive_rel_path = self.source_file.resolve().relative_to(self.source_root)
        except ValueError:
            archive_rel_path = pathlib.Path(self.source_file.name)

        archive_rel_path = pathlib.Path(archive_rel_path)
        rel_path = pathlib.Path(self.role) / archive_rel_path

        self._archive_source_file(archive_rel_path)

        trap_path = (self.output_dir / rel_path).with_suffix(".trap.gz")
        logging.info(f"Outputting TRAP to: {trap_path}")

        listing_archive_rel_path = pathlib.Path(f"{archive_rel_path}.asm")
        pseudocode_archive_rel_path = pathlib.Path(f"{archive_rel_path}.pseudocode.c")
        listing_path = self.source_archive_dir / listing_archive_rel_path
        pseudocode_path = self.source_archive_dir / pseudocode_archive_rel_path

        with (
            TrapWriter(trap_path) as trap,
            LineWriter(listing_path) as listing_writer,
            LineWriter(pseudocode_path) as pseudocode_writer,
        ):
            try:
                with tempfile.TemporaryDirectory(prefix="vdentify-ida-") as database_dir:
                    ida_options = IdaCommandOptions(
                        auto_analysis=True,
                        new_database=True,
                        output_database=str(pathlib.Path(database_dir) / "database.i64"),
                        plugin_options="pdb:pdbida",
                    )
                    pdb_cache_dir = (
                        self.output_dir.parent.parent / "symbol-cache" / self.role
                    )
                    with (
                        pdb_symbol_environment(pdb_cache_dir),
                        Database.open(
                            str(self.source_file), ida_options, save_on_close=False
                        ) as db,
                    ):
                        self.db = db

                        flirt_applications = prepare_database_artifacts(
                            db,
                            self.signature_database_root,
                            lambda: generate_binexport(self.binexport_path),
                        )
                        self._signal_binexport_ready()

                        file_id_str = f"file:{rel_path.as_posix()}"
                        file_id = trap.define_label(file_id_str)
                        trap.write_tuple("files", file_id, rel_path.as_posix())
                        self.context["file_id"] = file_id
                        input_id = trap.define_label(f"input:{self.comparison_key}:{self.role}")
                        trap.write_tuple(
                            "binary_inputs",
                            input_id,
                            file_id,
                            self.comparison_key,
                            self.role,
                            self.ordinal,
                        )
                        self.context["input_id"] = input_id
                        self.context["flirt_applications"] = flirt_applications

                        listing_rel_path = pathlib.Path(f"{rel_path}.asm")
                        listing_file_id = trap.define_label(f"{file_id_str}:listing")
                        trap.write_tuple("files", listing_file_id, str(listing_rel_path))
                        self.context["listing_file_id"] = listing_file_id
                        self.context["listing_rel_path"] = listing_rel_path
                        self.context["listing_writer"] = listing_writer

                        pseudocode_rel_path = pathlib.Path(f"{rel_path}.pseudocode.c")
                        pseudocode_file_id = trap.define_label(f"{file_id_str}:pseudocode")
                        trap.write_tuple(
                            "files",
                            pseudocode_file_id,
                            str(pseudocode_rel_path),
                        )
                        self.context["pseudocode_file_id"] = pseudocode_file_id
                        self.context["pseudocode_rel_path"] = pseudocode_rel_path
                        self.context["pseudocode_writer"] = pseudocode_writer

                        baseline_extractors = [
                            MetadataExtractor(db, trap, rel_path, self.context),
                            SegmentExtractor(db, trap, rel_path, self.context),
                            ImportExtractor(db, trap, rel_path, self.context),
                            FunctionExtractor(db, trap, rel_path, self.context),
                            FlirtProvenanceExtractor(db, trap, rel_path, self.context),
                            InstructionExtractor(db, trap, rel_path, self.context),
                            DecompiledCodeExtractor(db, trap, rel_path, self.context),
                            BasicBlockExtractor(db, trap, rel_path, self.context),
                            CallGraphExtractor(db, trap, rel_path, self.context),
                            StringExtractor(db, trap, rel_path, self.context),
                            NameExtractor(db, trap, rel_path, self.context),
                        ]

                        for extractor in baseline_extractors:
                            extractor.extract()

                        MicrocodeExtractor(db, trap, rel_path, self.context).extract()

            except Exception as e:
                logging.error(
                    f"An error occurred while processing {self.source_file} (TRAP: {trap_path}): {e}"
                )
                raise

    def _archive_source_file(self, rel_path):
        """Copies the source file to the source archive directory."""
        archived_path = self.source_archive_dir / rel_path
        archived_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.source_file, archived_path)

    def _signal_binexport_ready(self):
        if self.ready_marker is None:
            return
        self.ready_marker.parent.mkdir(parents=True, exist_ok=True)
        temporary_marker = self.ready_marker.with_suffix(f"{self.ready_marker.suffix}.tmp")
        temporary_marker.write_text("ready\n", encoding="utf-8")
        temporary_marker.replace(self.ready_marker)
