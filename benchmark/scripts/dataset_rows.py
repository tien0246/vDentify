#!/usr/bin/env python3
"""Emit filtered benchmark identities from the versioned dataset manifest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--project", action="append", default=[])
    parser.add_argument("--cve", action="append", default=[])
    args = parser.parse_args()

    payload = json.loads(args.dataset.read_text(encoding="utf-8"))
    projects = set(args.project)
    cves = set(args.cve)
    for entry in payload["dataset"]:
        project = entry["project"]
        cve = entry["cve"]
        if projects and project not in projects:
            continue
        if cves and cve not in cves:
            continue
        print(f"{project}\t{cve}")


if __name__ == "__main__":
    main()
