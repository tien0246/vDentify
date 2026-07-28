"""Tests for preprocessing stage scheduling."""

from pathlib import Path

from preprocessor.scripts import preprocess


def test_memory_intensive_stages_run_sequentially(monkeypatch, tmp_path: Path) -> None:
    before = tmp_path / "before"
    after = tmp_path / "after"
    output = tmp_path / "output"
    signatures = tmp_path / "signatures"
    before.write_bytes(b"before")
    after.write_bytes(b"after")
    signatures.mkdir()
    (signatures / "catalog.json").write_text("{}\n", encoding="utf-8")

    stages: list[str] = []

    def extract(binary, *_args) -> None:
        stages.append(f"extract:{Path(binary).name}")

    monkeypatch.setattr(preprocess, "SIGNATURE_DATABASE_ROOT", signatures)
    monkeypatch.setattr(preprocess, "extract_trap_isolated", extract)
    monkeypatch.setattr(
        preprocess,
        "run_bindiff",
        lambda *_args: stages.append("bindiff"),
    )
    monkeypatch.setattr(
        preprocess,
        "build_codeql_database",
        lambda *_args: stages.append("codeql"),
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "preprocess",
            "--before",
            str(before),
            "--after",
            str(after),
            "--output",
            str(output),
        ],
    )

    preprocess.main()

    assert stages == [
        "extract:before",
        "extract:after",
        "bindiff",
        "codeql",
    ]
