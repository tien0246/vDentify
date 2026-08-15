"""Launcher for the Bun/OpenTUI frontend."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    """Run the frontend with the active Python interpreter and original arguments."""
    arguments = sys.argv[1:] if argv is None else argv
    if "--help" in arguments or "-h" in arguments:
        from vdentify.cli import build_parser

        build_parser().print_help()
        return 0
    bun = shutil.which("bun")
    if bun is None:
        print("vdentify-tui requires Bun 1.3 or newer", file=sys.stderr)
        return 127
    # The frontend is a Bun project with its own dependency tree, so it is not
    # shipped in the wheel: it would add the whole node_modules tree and still
    # need `bun install` to run. The entry point therefore only works from a
    # source checkout, and saying so beats reporting a path the user has no way
    # to populate.
    project_root = Path(__file__).resolve().parents[2]
    tui_dir = project_root / "tui"
    if not (tui_dir / "package.json").is_file():
        print(
            f"OpenTUI frontend not found at {tui_dir}.\n"
            "vdentify-tui runs from a source checkout only; the frontend is not "
            "part of the installed package. Clone the repository and run "
            "`make tui-install`.",
            file=sys.stderr,
        )
        return 1
    if not (tui_dir / "node_modules").is_dir():
        print("Install frontend dependencies with: make tui-install", file=sys.stderr)
        return 1
    environment = os.environ.copy()
    environment["VDENTIFY_PYTHON"] = sys.executable
    environment["VDENTIFY_PROJECT_ROOT"] = str(project_root)
    completed = subprocess.run(
        [bun, "run", "--cwd", str(tui_dir), "start", "--", *arguments],
        env=environment,
        check=False,
    )
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
