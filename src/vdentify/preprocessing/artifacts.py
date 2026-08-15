"""Output path constants and artifact discovery for preprocessing results."""

from dataclasses import dataclass
from pathlib import Path


def _is_codeql_database(path: Path) -> bool:
    """Return whether a directory holds a CodeQL database that can serve queries.

    ``binary.dbscheme.stats`` is the last artifact the build writes and the one
    every query needs in order to compile, so a database missing it is
    structurally present and functionally unusable. Leaving it out of the check
    let a build that stopped after ``finalize`` pass as complete: preprocessing
    was skipped as cached and the first query then failed with a
    ``NoSuchFileException`` on the stats file — which reads as an analysis fault
    rather than the truncated build it actually is.
    """
    required_files = (
        path / "codeql-database.yml",
        path / "db-binary" / "binary.dbscheme",
        path / "db-binary" / "binary.dbscheme.stats",
    )
    return path.is_dir() and all(
        marker.is_file() and marker.stat().st_size > 0 for marker in required_files
    )


def _single_binexport(directory: Path) -> Path | None:
    """Return the one usable BinExport in a role directory, or ``None``.

    An empty file is an export that began and did not finish, exactly as an
    empty ``.BinDiff`` is, and both the diff and the CodeQL database are already
    judged by size here. A zero-byte export was accepted as present, so the pair
    read as complete, preprocessing was skipped as cached, and the failure
    surfaced later as an unreadable artifact — which reads as an analysis fault
    rather than the truncated build it is. Treating it as absent re-runs the
    step that produces it.
    """
    exports = sorted(
        path
        for path in directory.glob("*.BinExport")
        if path.is_file() and path.stat().st_size > 0
    )
    if len(exports) > 1:
        names = ", ".join(path.name for path in exports)
        msg = f"Multiple BinExport artifacts under {directory}: {names}"
        raise RuntimeError(msg)
    return exports[0] if exports else None


@dataclass
class PreprocessingArtifacts:
    """Paths to all preprocessing output artifacts."""

    output_dir: Path

    @property
    def inputs_dir(self) -> Path:
        return self.output_dir / "inputs"

    @property
    def before_dir(self) -> Path:
        return self.inputs_dir / "before"

    @property
    def after_dir(self) -> Path:
        return self.inputs_dir / "after"

    @property
    def before_binexport(self) -> Path | None:
        """The unique before-change BinExport artifact, or ``None``."""
        return _single_binexport(self.before_dir)

    @property
    def after_binexport(self) -> Path | None:
        """The unique after-change BinExport artifact, or ``None``."""
        return _single_binexport(self.after_dir)

    @property
    def codeql_db(self) -> Path:
        return self.output_dir / "codeql-db"

    def source_archive(self, role: str) -> Path:
        """Where the archived copy of one side's binary lives.

        ``read_memory`` resolves every address through this copy, so a run whose
        archive is missing answers no memory question at all.
        """
        return self.inputs_dir / role / "source-archive"

    def _archived_binary_present(self, role: str) -> bool:
        archive = self.source_archive(role)
        return archive.is_dir() and any(
            path.is_file() and path.stat().st_size > 0
            for path in archive.rglob("*")
        )

    @property
    def diff_file(self) -> Path:
        return self.output_dir / "diff.BinDiff"

    def is_complete(self) -> bool:
        """Check if all required artifacts exist."""
        return (
            self.before_binexport is not None
            and self.after_binexport is not None
            and _is_codeql_database(self.codeql_db)
            # An empty diff is a BinDiff run that started and did not finish;
            # the run record already judges it by size, so the reuse check has
            # to apply the same standard or it hands the analysis a stub.
            and self.diff_file.is_file()
            and self.diff_file.stat().st_size > 0
            # BinQL resolves every read_memory address through the archived
            # binary. Without it the artifacts read as complete while the run
            # cannot answer a single memory question, and the failure surfaces
            # mid-analysis as "archived binary does not exist" rather than as
            # the incomplete preprocessing it is.
            and self._archived_binary_present("before")
            and self._archived_binary_present("after")
        )

    def summary(self) -> str:
        """Human-readable summary of artifact status."""
        def _status(p: Path | None) -> str:
            if p is None:
                return "MISSING"
            return "OK" if p.exists() else "MISSING"

        def _database_status(path: Path) -> str:
            if not path.exists():
                return "MISSING"
            return "OK" if _is_codeql_database(path) else "INVALID"

        lines = [
            f"Preprocessing artifacts in {self.output_dir}:",
            f"  before BinExport: {_status(self.before_binexport)}",
            f"  after BinExport:  {_status(self.after_binexport)}",
            f"  shared CodeQL DB: {_database_status(self.codeql_db)}",
            f"  diff.BinDiff:     {_status(self.diff_file)}",
            f"  complete:         {self.is_complete()}",
        ]
        return "\n".join(lines)
