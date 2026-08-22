import logging
import pathlib
import shutil
import tempfile

from ida_domain import Database
from pipeline.binexport import generate_binexport
from symbols.flirt import prepare_database_artifacts
from symbols.pdb import pdb_symbol_environment

from .extractors import (
    BasicBlockExtractor,
    CallGraphExtractor,
    DecompiledCodeExtractor,
    FlirtProvenanceExtractor,
    FunctionExtractor,
    ImportExtractor,
    InstructionExtractor,
    MetadataExtractor,
    MicrocodeExtractor,
    NameExtractor,
    SegmentExtractor,
    StringExtractor,
)
from .trap_writer import TrapWriter

logger = logging.getLogger(__name__)


class BinaryExtractor:
    """Extracts information from a binary file using ida-domain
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
    ) -> None:
        self.source_file = pathlib.Path(source_file)
        self.source_root = pathlib.Path(source_root).resolve()
        self.source_archive_dir = pathlib.Path(source_archive_dir)
        self.output_dir = pathlib.Path(output_dir)
        self.binexport_path = pathlib.Path(binexport_path)
        self.comparison_key = comparison_key
        self.role = role
        self.ordinal = ordinal
        self.signature_database_root = pathlib.Path(signature_database_root)
        self.db: Database | None = None
        self.context: dict = {
            "function_addresses": set(),
            "executable_segments": [],
            "instruction_addresses": set(),
            "call_instruction_addresses": set(),
        }

    def extract(self) -> None:
        """Main extraction method."""
        logger.info("Processing file: %s", self.source_file)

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
        logger.info("Outputting TRAP to: %s", trap_path)

        # No source archive is written. Its only purpose was to give the location
        # relations a rendered file to point into, and nothing queried a location.
        with TrapWriter(trap_path) as trap:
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
                            str(self.source_file), ida_options, save_on_close=False,
                        ) as db,
                    ):
                        self.db = db

                        flirt_applications = prepare_database_artifacts(
                            db,
                            self.signature_database_root,
                            lambda: generate_binexport(self.binexport_path),
                        )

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

            except Exception:
                logger.exception(
                    "An error occurred while processing %s (TRAP: %s)",
                    self.source_file,
                    trap_path,
                )
                raise

    def _archive_source_file(self, rel_path) -> None:
        """Copies the source file to the source archive directory."""
        archived_path = self.source_archive_dir / rel_path
        archived_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.source_file, archived_path)
