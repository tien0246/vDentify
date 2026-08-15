import gzip

from preprocessor.extractor.trap_writer import TrapWriter


def test_trap_writer_defines_each_entity_once(tmp_path) -> None:
    trap_path = tmp_path / "input.trap"

    with TrapWriter(trap_path) as trap:
        first = trap.define_label(("function", 0x1000))
        second = trap.define_label(("function", 0x1000))
        trap.write_tuple("functions", first, "name")

    assert first == second
    assert trap_path.read_text().count(f"{first} = *") == 1


def test_a_string_shaped_like_a_label_is_still_a_string(tmp_path) -> None:
    """The binary decides its own string contents, and TRAP must not read them.

    Labels were told apart from values by matching ``#<digits>``, so a symbol or
    string literal spelled ``#123`` was emitted unquoted and became a reference
    to entity 123 — either dangling or, worse, pointing at an unrelated entity
    that happens to exist.
    """
    trap_path = tmp_path / "input.trap"

    with TrapWriter(trap_path) as trap:
        entity = trap.define_label("file")
        trap.write_tuple("strings", entity, "#123")

    assert trap_path.read_text() == '#1 = *\nstrings(#1, "#123")\n'


def test_trap_writer_streams_gzip_output(tmp_path) -> None:
    trap_path = tmp_path / "input.trap.gz"

    with TrapWriter(trap_path) as trap:
        entity = trap.define_label("file")
        trap.write_tuple("files", entity, "binary")

    with gzip.open(trap_path, "rt", encoding="utf-8") as trap_file:
        assert trap_file.read() == '#1 = *\nfiles(#1, "binary")\n'
