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
    exports = sorted(directory.glob("*.BinExport"))
    if len(exports) > 1:
        names = ", ".join(path.name for path in exports)
        raise RuntimeError(f"Multiple BinExport artifacts under {directory}: {names}")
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
