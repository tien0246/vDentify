"""Headless configuration for IDA's native PDB loader and symbol client."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


MICROSOFT_PUBLIC_SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"


@contextmanager
def pdb_symbol_environment(cache_dir: Path) -> Iterator[None]:
    """Enable exact CodeView/PDB lookup while keeping downloads in the run workspace.

    IDA's PDBIDA provider derives the PDB name, GUID, and age from the PE CodeView
    record and validates the downloaded PDB. The symbol path syntax delegates lookup,
    download, decompression, and identity checks to that provider.
    """
    cache_dir = cache_dir.resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)
    symbol_path = f"srv*{cache_dir}*{MICROSOFT_PUBLIC_SYMBOL_SERVER}"
    previous = os.environ.get("_NT_SYMBOL_PATH")
    os.environ["_NT_SYMBOL_PATH"] = (
        symbol_path if previous is None else f"{previous};{symbol_path}"
    )
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("_NT_SYMBOL_PATH", None)
        else:
            os.environ["_NT_SYMBOL_PATH"] = previous
