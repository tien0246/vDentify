import gzip

from preprocessor.extractor.trap_writer import LineWriter, TrapWriter


def test_trap_writer_defines_each_entity_once(tmp_path) -> None:
    trap_path = tmp_path / "input.trap"

    with TrapWriter(trap_path) as trap:
        first = trap.define_label(("function", 0x1000))
        second = trap.define_label(("function", 0x1000))
        trap.write_tuple("functions", first, "name")

    assert first == second
    assert trap_path.read_text().count(f"{first} = *") == 1


def test_trap_writer_streams_gzip_output(tmp_path) -> None:
    trap_path = tmp_path / "input.trap.gz"

    with TrapWriter(trap_path) as trap:
        entity = trap.define_label("file")
        trap.write_tuple("files", entity, "binary")

    with gzip.open(trap_path, "rt", encoding="utf-8") as trap_file:
        assert trap_file.read() == '#1 = *\nfiles(#1, "binary")\n'


def test_line_writer_preserves_streamed_line_offsets(tmp_path) -> None:
    output_path = tmp_path / "pseudocode.c"

    with LineWriter(output_path) as writer:
        first_offset = writer.write_block(["first", "body"])
        second_offset = writer.write_block(["second"])

    assert first_offset == 0
    assert second_offset == 3
    assert output_path.read_text() == "first\nbody\n\nsecond\n"
