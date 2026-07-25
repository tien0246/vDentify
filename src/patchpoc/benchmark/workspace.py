"""On-disk layout of a benchmark workspace.

The layout separates three lifetimes that must not be mixed:

* Dataset state (``arvo.db``, ``manifest/``) is derived from a pinned release
  and is reproducible from it alone.
* Case artifacts (``builds/``, ``artifacts/``) are expensive, shared across
  every trial, and reused read-only.
* Trial state (``trials/``, ``reports/``) is per run and never feeds back into
  the artifacts a later trial reads.

Oracle data lives under ``builds/`` and is never copied into a trial workspace,
so an agent cannot read the answer it is being scored against.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from patchpoc.benchmark.manifest import BenchmarkManifest

QUALIFICATION_FILENAME = "qualification.json"
ORACLE_FILENAME = "oracle.json"
BUILD_FILENAME = "build.json"
PROVENANCE_FILENAME = "provenance.json"
REPORT_FILENAME = "report.json"


@dataclass(frozen=True)
class BenchmarkWorkspace:
    """Resolved paths for one benchmark workspace root."""

    root: Path

    @property
    def arvo_db(self) -> Path:
        return self.root / "arvo.db"

    @property
    def manifest_dir(self) -> Path:
        return self.root / "manifest"

    @property
    def manifest(self) -> BenchmarkManifest:
        return BenchmarkManifest(self.manifest_dir)

    @property
    def qualification_path(self) -> Path:
        return self.manifest_dir / QUALIFICATION_FILENAME

    @property
    def repo_cache(self) -> Path:
        return self.root / "repos"

    @property
    def builds_dir(self) -> Path:
        return self.root / "builds"

    @property
    def artifacts_dir(self) -> Path:
        return self.root / "artifacts"

    @property
    def trials_dir(self) -> Path:
        return self.root / "trials"

    @property
    def reports_dir(self) -> Path:
        return self.root / "reports"

    def case_build_dir(self, case_id: str) -> Path:
        """Directory holding both binaries, the oracle, and the build record."""
        return self.builds_dir / case_id

    def case_oracle_path(self, case_id: str) -> Path:
        return self.case_build_dir(case_id) / ORACLE_FILENAME

    def case_build_path(self, case_id: str) -> Path:
        return self.case_build_dir(case_id) / BUILD_FILENAME

    def case_artifacts_dir(self, case_id: str) -> Path:
        """Preprocessing artifacts, produced once and reused across every trial."""
        return self.artifacts_dir / case_id

    def trial_dir(self, model_slug: str, case_id: str, trial_index: int) -> Path:
        return self.trials_dir / model_slug / case_id / f"trial-{trial_index}"

    def ensure(self) -> None:
        """Create the directories the benchmark stages write into."""
        for directory in (
            self.manifest_dir,
            self.repo_cache,
            self.builds_dir,
            self.artifacts_dir,
            self.trials_dir,
            self.reports_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)
