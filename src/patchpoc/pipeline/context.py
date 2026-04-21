"""AnalysisContext factory and pipeline state management."""

from __future__ import annotations

from pathlib import Path

from patchpoc.schemas.models import AnalysisContext


def create_context(
    vuln_binary: str | Path,
    patched_binary: str | Path,
    output_dir: str | Path,
    cve_id: str = "",
) -> AnalysisContext:
    """Create an AnalysisContext with paths resolved."""
    output = Path(output_dir).resolve()
    return AnalysisContext(
        vuln_binary=str(vuln_binary),
        patched_binary=str(patched_binary),
        cve_id=cve_id,
        output_dir=str(output),
        vuln_db=str(output / "vuln" / "codeql-db"),
        patched_db=str(output / "patched" / "codeql-db"),
        diff_path=str(output / "diff.BinDiff"),
        vuln_binexport=str(output / "vuln" / (Path(vuln_binary).stem + ".BinExport")),
        patched_binexport=str(
            output / "patched" / (Path(patched_binary).stem + ".BinExport")
        ),
    )
