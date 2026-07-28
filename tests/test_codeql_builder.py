"""Tests for shared CodeQL database construction."""

from pathlib import Path
from unittest.mock import patch

from preprocessor.pipeline.codeql_builder import (
    CodeQLInput,
    _available_memory_bytes,
    _codeql_resource_args,
    build_codeql_database,
)


def _input(tmp_path: Path, role: str) -> CodeQLInput:
    root = tmp_path / role
    trap_dir = root / "trap"
    source_dir = root / "source"
    trap_dir.mkdir(parents=True)
    source_dir.mkdir()
    binary = root / "binary"
    binary.write_bytes(role.encode())
    (trap_dir / f"{role}.trap").write_text("files(1, \"binary\")\n")
    (source_dir / "binary").write_bytes(role.encode())
    return CodeQLInput(role, binary, trap_dir, source_dir)


@patch(
    "preprocessor.pipeline.codeql_builder._codeql_resource_args",
    return_value=["--ram=48000", "--max-disk-cache=40000"],
)
@patch("preprocessor.pipeline.codeql_builder._run_codeql_cmd")
def test_imports_all_roles_once_into_shared_dataset(
    run_codeql, resource_args, monkeypatch, tmp_path
):
    inputs = (_input(tmp_path, "before"), _input(tmp_path, "after"))
    output = tmp_path / "codeql-db"
    search_path = tmp_path / "codeql-pack"
    (search_path / "binary").mkdir(parents=True)
    (search_path / "binary" / "binary.dbscheme").write_text("schema")
    monkeypatch.setenv("CODEQL_SEARCH_PATH", str(search_path))

    build_codeql_database(inputs, output)

    finalize_commands = [
        call.args[0]
        for call in run_codeql.call_args_list
        if call.args[0][:3] == ["codeql", "database", "finalize"]
    ]
    assert len(finalize_commands) == 1
    command = finalize_commands[0]
    assert "--no-linkage-aware-import" not in command
    assert "--ram=48000" in command
    assert "--max-disk-cache=40000" in command
    resource_args.assert_called_once_with(output)
    assert command[-1] == str(output)
    assert (output / "trap" / "binary" / "before").resolve() == inputs[0].trap_dir
    assert (output / "trap" / "binary" / "after").resolve() == inputs[1].trap_dir
    assert (output / "trap" / "binary" / "before").is_symlink()
    assert (output / "trap" / "binary" / "after").is_symlink()


def test_explicit_resource_budget_overrides_host_capacity(monkeypatch, tmp_path):
    monkeypatch.setenv("VDENTIFY_CODEQL_RAM_MB", "4096")
    monkeypatch.setenv("VDENTIFY_CODEQL_DISK_CACHE_MB", "8192")

    assert _codeql_resource_args(tmp_path / "database") == [
        "--ram=4096",
        "--max-disk-cache=8192",
    ]


def test_available_memory_uses_cgroup_limit(monkeypatch, tmp_path):
    memory_limit = tmp_path / "memory.max"
    memory_limit.write_text(str(8 * 1024**3), encoding="ascii")
    monkeypatch.setattr(
        "preprocessor.pipeline.codeql_builder.os.sysconf",
        lambda name: 4096 if name == "SC_PAGE_SIZE" else 8 * 1024**2,
    )

    assert _available_memory_bytes((memory_limit,)) == 8 * 1024**3


def test_available_memory_ignores_unlimited_cgroup(monkeypatch, tmp_path):
    memory_limit = tmp_path / "memory.max"
    memory_limit.write_text("max\n", encoding="ascii")
    monkeypatch.setattr(
        "preprocessor.pipeline.codeql_builder.os.sysconf",
        lambda name: 4096 if name == "SC_PAGE_SIZE" else 4 * 1024**2,
    )

    assert _available_memory_bytes((memory_limit,)) == 16 * 1024**3
