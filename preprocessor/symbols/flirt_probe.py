"""Apply one FLIRT signature to an isolated baseline IDA database."""

import argparse
import json
from pathlib import Path


def probe_signature(
    database_path: Path,
    signature_path: Path,
) -> list[dict[str, int | str]]:
    from ida_domain import Database
    from ida_domain.database import IdaCommandOptions

    with Database.open(
        str(database_path),
        IdaCommandOptions(auto_analysis=True),
        save_on_close=False,
    ) as db:
        results = db.signature_files.apply(signature_path, probe_only=False)
        if len(results) != 1:
            msg = f"FLIRT apply returned {len(results)} results for one signature"
            raise RuntimeError(
                msg,
            )
        return [
            {
                "address": match.addr,
                "name": match.name,
                "library_name": match.lib,
            }
            for match in results[0].functions
            if match.name is not None and match.lib is not None
        ]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    matches = probe_signature(args.database, args.signature)
    temporary_output = args.output.with_suffix(f"{args.output.suffix}.tmp")
    temporary_output.write_text(
        json.dumps({"matches": matches}, sort_keys=True),
        encoding="utf-8",
    )
    temporary_output.replace(args.output)


if __name__ == "__main__":
    main()
