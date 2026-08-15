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
    r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?:[:]|$)",
)
CAN_PRECEDE_PATTERN = re.compile(r"NATURE:CanPrecede:CWE ID:(\d+)")
"""Records this one can lead to.

MITRE publishes chain relationships alongside the hierarchy. The classification
stage is already told that a record naming a mechanism is not the finding when a
supplied record names the violated invariant itself, but the reference listed only
ancestors and same-parent alternatives, so the consequence it was told to prefer
was never among the records it could see."""


MAPPING_USAGE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
"""Where MITRE states whether a record may be used to map a real weakness.

Each record carries a ``Mapping_Notes/Usage`` of Allowed, Allowed-with-Review,
Discouraged, or Prohibited. It is the catalog's own answer to "is this an
appropriate classification for an actual finding", and it is published only in the
XML — the comprehensive CSV has no column for it, so a catalog built from the CSV
alone cannot tell a mappable record from one MITRE says not to map to.
"""


def fetch_mapping_usage(source_url: str) -> dict[str, str]:
    """Return each record's MITRE mapping usage, keyed by CWE identifier."""
    from xml.etree import ElementTree as ET

    with urllib.request.urlopen(source_url) as response:
        archive_bytes = response.read()
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        xml_names = [name for name in archive.namelist() if name.endswith(".xml")]
        if len(xml_names) != 1:
            msg = "Expected one XML in the CWE archive"
            raise RuntimeError(msg)
        root = ET.fromstring(archive.read(xml_names[0]))

    namespace = root.tag.split("}")[0].strip("{")
    usage: dict[str, str] = {}
    for weakness in root.iter(f"{{{namespace}}}Weakness"):
        identifier = weakness.get("ID")
        element = weakness.find(
            f".//{{{namespace}}}Mapping_Notes/{{{namespace}}}Usage",
        )
        if identifier and element is not None and element.text:
            usage[f"CWE-{int(identifier)}"] = element.text.strip()
    return usage


def build_catalog(source_url: str, mapping_usage_url: str) -> dict[str, object]:
    """Download and reduce the official comprehensive CWE view."""
    with urllib.request.urlopen(source_url) as response:
        archive_bytes = response.read()
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        csv_names = [name for name in archive.namelist() if name.endswith(".csv")]
        if len(csv_names) != 1:
            msg = "Expected one CSV in the CWE archive"
            raise RuntimeError(msg)
        csv_text = archive.read(csv_names[0]).decode("utf-8-sig")

    mapping_usage = fetch_mapping_usage(mapping_usage_url)

    entries: dict[str, dict[str, object]] = {}
    for row in csv.DictReader(io.StringIO(csv_text)):
        cwe_id = f"CWE-{int(row['CWE-ID'])}"
        parents = sorted({
            f"CWE-{int(value)}"
            for value in CHILD_OF_PATTERN.findall(row["Related Weaknesses"])
        }, key=lambda value: int(value.removeprefix("CWE-")))
        can_precede = sorted({
            f"CWE-{int(value)}"
            for value in CAN_PRECEDE_PATTERN.findall(row["Related Weaknesses"])
        }, key=lambda value: int(value.removeprefix("CWE-")))
        entries[cwe_id] = {
            "name": row["Name"],
            "abstraction": row["Weakness Abstraction"],
            "status": row["Status"],
            "description": row["Description"],
            "extended_description": row["Extended Description"],
            "parents": parents,
            "can_precede": can_precede,
            "mapping_usage": mapping_usage.get(cwe_id, ""),
        }

    ordered_entries = dict(sorted(
        entries.items(),
        key=lambda item: int(item[0].removeprefix("CWE-")),
    ))
    return {
        "source": source_url,
        "view": "CWE Comprehensive View",
        "mapping_usage_source": mapping_usage_url,
        "entries": ordered_entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-url", default=SOURCE_URL)
    parser.add_argument("--mapping-usage-url", default=MAPPING_USAGE_URL)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "knowledge" / "cwe-catalog.json",
    )
    args = parser.parse_args()

    catalog = build_catalog(args.source_url, args.mapping_usage_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
