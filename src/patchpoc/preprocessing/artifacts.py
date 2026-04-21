"""Output path constants and artifact discovery for preprocessing results."""

from dataclasses import dataclass
from pathlib import Path


@dataclass
class PreprocessingArtifacts:
    """Paths to all preprocessing output artifacts."""

    output_dir: Path

    @property
    def vuln_dir(self) -> Path:
        return self.output_dir / "vuln"

    @property
    def patched_dir(self) -> Path:
        return self.output_dir / "patched"

    @property
    def vuln_binexport(self) -> Path | None:
        """First .BinExport file in the vuln directory, or None."""
        exports = list(self.vuln_dir.glob("*.BinExport"))
        return exports[0] if exports else None

    @property
    def patched_binexport(self) -> Path | None:
        """First .BinExport file in the patched directory, or None."""
        exports = list(self.patched_dir.glob("*.BinExport"))
        return exports[0] if exports else None

    @property
    def vuln_codeql_db(self) -> Path:
        return self.vuln_dir / "codeql-db"

    @property
    def patched_codeql_db(self) -> Path:
        return self.patched_dir / "codeql-db"

    @property
    def diff_file(self) -> Path:
        return self.output_dir / "diff.BinDiff"

    def is_complete(self) -> bool:
        """Check if all required artifacts exist."""
        return (
            self.vuln_binexport is not None
            and self.patched_binexport is not None
            and self.vuln_codeql_db.exists()
            and self.patched_codeql_db.exists()
            and self.diff_file.exists()
        )

    def summary(self) -> str:
        """Human-readable summary of artifact status."""
        def _status(p: Path | None) -> str:
            if p is None:
                return "MISSING"
            return "OK" if p.exists() else "MISSING"

        lines = [
            f"Preprocessing artifacts in {self.output_dir}:",
            f"  vuln BinExport:   {_status(self.vuln_binexport)}",
            f"  patched BinExport:{_status(self.patched_binexport)}",
            f"  vuln CodeQL DB:   {_status(self.vuln_codeql_db)}",
            f"  patched CodeQL DB:{_status(self.patched_codeql_db)}",
            f"  diff.BinDiff:     {_status(self.diff_file)}",
            f"  complete:         {self.is_complete()}",
        ]
        return "\n".join(lines)
