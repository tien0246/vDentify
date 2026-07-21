#!/usr/bin/env python3
"""Build the local just-in-time CWE catalog from MITRE's comprehensive CSV."""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import urllib.request
import zipfile
from pathlib import Path

SOURCE_URL = "https://cwe.mitre.org/data/csv/2000.csv.zip"
CHILD_OF_PATTERN = re.compile(
    r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?:[:]|$)"
)


def build_catalog(source_url: str) -> dict[str, object]:
    """Download and reduce the official comprehensive CWE view."""
    with urllib.request.urlopen(source_url) as response:  # noqa: S310
        archive_bytes = response.read()
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        csv_names = [name for name in archive.namelist() if name.endswith(".csv")]
        if len(csv_names) != 1:
            raise RuntimeError("Expected one CSV in the CWE archive")
        csv_text = archive.read(csv_names[0]).decode("utf-8-sig")

    entries: dict[str, dict[str, object]] = {}
    for row in csv.DictReader(io.StringIO(csv_text)):
        cwe_id = f"CWE-{int(row['CWE-ID'])}"
        parents = sorted({
            f"CWE-{int(value)}"
            for value in CHILD_OF_PATTERN.findall(row["Related Weaknesses"])
        }, key=lambda value: int(value.removeprefix("CWE-")))
        entries[cwe_id] = {
            "name": row["Name"],
            "abstraction": row["Weakness Abstraction"],
            "status": row["Status"],
            "description": row["Description"],
            "extended_description": row["Extended Description"],
            "parents": parents,
        }

    ordered_entries = dict(sorted(
        entries.items(),
        key=lambda item: int(item[0].removeprefix("CWE-")),
    ))
    return {
        "source": source_url,
        "view": "CWE Comprehensive View",
        "entries": ordered_entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-url", default=SOURCE_URL)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "knowledge" / "cwe-catalog.json",
    )
    args = parser.parse_args()

    catalog = build_catalog(args.source_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
