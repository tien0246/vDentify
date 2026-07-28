"""Filesystem layout for benchmark data and run artifacts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BenchmarkWorkspace:
    root: Path

    @property
    def dataset_dir(self) -> Path:
        return self.root / "dataset"

    @property
    def cases_path(self) -> Path:
        return self.dataset_dir / "cases.jsonl"

    @property
    def challenges_path(self) -> Path:
        return self.dataset_dir / "challenges.jsonl"

    @property
    def excluded_path(self) -> Path:
        return self.dataset_dir / "excluded.jsonl"

    @property
    def summary_path(self) -> Path:
        return self.dataset_dir / "summary.json"

    @property
    def cwe_catalog_path(self) -> Path:
        return self.dataset_dir / "cwe-1000.xml.zip"

    @property
    def source_cache(self) -> Path:
        return self.root / "cache" / "sources"

    @property
    def tooling_cache(self) -> Path:
        return self.root / "cache" / "tooling"

    @property
    def binary_cache(self) -> Path:
        return self.root / "cache" / "binaries"

    def case_build_dir(self, case_id: str) -> Path:
        return self.root / "builds" / case_id

    def case_run_dir(self, case_id: str) -> Path:
        return self.root / "runs" / case_id

    @property
    def scores_path(self) -> Path:
        return self.root / "scores.jsonl"

    @property
    def report_json_path(self) -> Path:
        return self.root / "benchmark-report.json"

    @property
    def report_markdown_path(self) -> Path:
        return self.root / "benchmark-report.md"

    def ensure(self) -> None:
        for directory in (
            self.dataset_dir,
            self.source_cache,
            self.tooling_cache,
            self.binary_cache,
            self.root / "builds",
            self.root / "runs",
        ):
            directory.mkdir(parents=True, exist_ok=True)
