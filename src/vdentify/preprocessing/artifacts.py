"""Output path constants and artifact discovery for preprocessing results."""

from dataclasses import dataclass
from pathlib import Path


def _is_codeql_database(path: Path) -> bool:
    """Return whether a directory has the required nonempty CodeQL database markers."""
    required_files = (
        path / "codeql-database.yml",
        path / "db-binary" / "binary.dbscheme",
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
            and self.diff_file.exists()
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
