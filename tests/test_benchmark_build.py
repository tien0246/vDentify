from pathlib import Path
from types import SimpleNamespace

import pytest

from vdentify.benchmark.build import (
    BuildError,
    SourceMappingUnsupported,
    _binary_name,
    _build_harness,
    _diff_lines,
    _location_lines,
    _PreparedSources,
    _select_artifact,
    _validate_oracle_pair_provenance,
    build_case,
)
from vdentify.benchmark.models import BenchmarkCase, BuildRecord, SourceLocation
from vdentify.benchmark.oracle import BinaryOracle, SectionDigest
from vdentify.benchmark.workspace import BenchmarkWorkspace


def test_harness_annotations_are_removed_without_case_specific_rules() -> None:
    assert _binary_name("decoder@NO_OOM") == "decoder"
    assert _binary_name("decoder") == "decoder"


def test_select_artifact_uses_an_elf_with_changed_functions(
    monkeypatch, tmp_path: Path,
) -> None:
    case = BenchmarkCase(
        case_id="a" * 16,
        challenge_id="b" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="c" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )
    harness = tmp_path / "fuzz"
    library = tmp_path / "libexample.so"
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=16,
        sha256="sha256:" + "1" * 64,
    )
    empty = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=section,
        line_map_size=0,
        source_language="unknown",
    )
    mapped = empty.model_copy(
        update={"changed_functions": ("changed",), "source_language": "c"},
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build._elf_artifacts",
        lambda *_args: (harness, library),
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build.extract_oracle",
        lambda path, **_kwargs: empty if path == harness else mapped,
    )

    assert (
        _select_artifact(
            tmp_path,
            case,
            {"src/example.c": frozenset({10})},
        )
        == library
    )


def test_select_artifact_accepts_a_unique_symbol_hint(
    monkeypatch, tmp_path: Path,
) -> None:
    case = BenchmarkCase(
        case_id="a" * 16,
        challenge_id="b" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="c" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )
    harness = tmp_path / "fuzz"
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=16,
        sha256="sha256:" + "1" * 64,
    )
    oracle = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=section,
        line_map_size=0,
        changed_functions=("changed",),
        function_hints=("changed",),
        symbol_mapped_functions=("changed",),
        source_language="unknown",
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build._elf_artifacts",
        lambda *_args: (harness,),
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build.extract_oracle",
        lambda path, **_kwargs: oracle,
    )

    assert (
        _select_artifact(
            tmp_path,
            case,
            {"ext/amalgamated.c": frozenset({10})},
            frozenset({"changed"}),
        )
        == harness
    )


def test_oracle_pair_accepts_the_same_exact_symbol_hint() -> None:
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=16,
        sha256="sha256:" + "1" * 64,
    )
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=section,
        line_map_size=0,
        changed_functions=("changed",),
        function_hints=("changed",),
        symbol_mapped_functions=("changed",),
        source_language="unknown",
    )
    after = before.model_copy(
        update={
            "role": "after",
            "unstripped_sha256": "sha256:" + "3" * 64,
        },
    )

    _validate_oracle_pair_provenance(before, after)


def test_oracle_pair_rejects_a_one_sided_symbol_hint() -> None:
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=16,
        sha256="sha256:" + "1" * 64,
    )
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=section,
        line_map_size=0,
        changed_functions=("changed",),
        function_hints=("changed",),
        symbol_mapped_functions=("changed",),
        source_language="unknown",
    )
    after = BinaryOracle(
        role="after",
        unstripped_sha256="sha256:" + "3" * 64,
        text=section,
        line_map_size=0,
        function_hints=("changed",),
        source_language="unknown",
    )

    with pytest.raises(SourceMappingUnsupported, match="shared_symbol_hints"):
        _validate_oracle_pair_provenance(before, after)


def test_patch_lines_are_parsed_as_structured_before_after_ranges() -> None:
    before, after = _diff_lines(
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -10,2 +10,3 @@\n"
        "-old\n"
        "+new\n"
        "+extra\n",
    )
    assert before["src/parser.c"] == frozenset({10})
    assert after["src/parser.c"] == frozenset({10, 11})


def test_source_locations_are_preserved_for_oracle_mapping() -> None:
    case = BenchmarkCase(
        case_id="a" * 16,
        challenge_id="b" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="c" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
        vulnerability_id="example-001",
        expected_cwes=("CWE-787",),
        locations=(SourceLocation(path="src/parser.c", start_line=10, end_line=12),),
        patch_file="dataset/raw/patch.diff",
        patch_sha256="sha256:" + "d" * 64,
    )
    assert _location_lines(case) == {"src/parser.c": frozenset({10, 11, 12})}


def test_harness_build_drops_instrumentation_without_touching_compiler_flags(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path / "workspace")
    workspace.ensure()
    tooling = tmp_path / "tooling"
    helper = tooling / "infra" / "helper.py"
    helper.parent.mkdir(parents=True)
    helper.touch()
    source = tmp_path / "source"
    source.mkdir()
    destination = tmp_path / "binary"
    commands: list[list[str]] = []
    case = BenchmarkCase(
        case_id="a" * 16,
        challenge_id="b" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="c" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )

    def run(command, **_kwargs):
        command_list = list(command)
        commands.append(command_list)
        if "build_fuzzers" in command_list:
            produced = tooling / "build" / "out" / case.project / case.harness
            produced.parent.mkdir(parents=True)
            produced.write_bytes(b"binary")
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(
        "vdentify.benchmark.build._ensure_tooling", lambda *_args: tooling,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build._helper_supports_option", lambda *_args: True,
    )
    monkeypatch.setattr("vdentify.benchmark.build._run", run)

    _build_harness(
        workspace,
        case,
        source=source,
        source_key="source",
        destination=destination,
        log_path=tmp_path / "build.log",
    )

    build_command = next(command for command in commands if "build_fuzzers" in command)
    # Coverage instrumentation is off, because it decompiles into every changed
    # function and buries the semantic difference the diff exists to expose.
    assert "--sanitizer" in build_command
    assert build_command[build_command.index("--sanitizer") + 1] == "none"
    assert "COVERAGE_FLAGS=" in build_command
    # AFL++'s allowlist selects which functions to instrument; an allowlist
    # with no entries matches nothing, so the pass rewrites nothing.
    assert "AFL_LLVM_ALLOWLIST=/dev/null" in build_command
    # -pthread is the one thing the sanitizer carried that is not
    # instrumentation: -fsanitize=address and -fsanitize=fuzzer both link
    # libpthread, and a harness Makefile can be relying on that to resolve a
    # thread-using static library it links without naming -lpthread itself.
    assert "SANITIZER_FLAGS=-pthread" in build_command
    # The engine stays AFL because compile_afl is the only engine script that
    # leaves $LIB_FUZZING_ENGINE a plain archive path. compile_libfuzzer leaves
    # -fsanitize=fuzzer, which instruments the whole target whenever a build.sh
    # compiles and links in one command; compile_honggfuzz puts a
    # -fsanitize-coverage= value back into COVERAGE_FLAGS; and --engine none
    # populates nothing, so no harness gets a main.
    assert "--engine" in build_command
    assert build_command[build_command.index("--engine") + 1] == "afl"
    # CFLAGS and CXXFLAGS remain the image defaults. Replacing them would drop
    # -gline-tables-only, and oracle extraction has no other way to map the
    # patch's source lines onto binary functions.
    assert not any(argument.startswith("CFLAGS=") for argument in build_command)
    assert not any(argument.startswith("CXXFLAGS=") for argument in build_command)
    assert destination.read_bytes() == b"binary"


def test_failed_strip_validation_does_not_publish_binary_pair(
    monkeypatch, tmp_path: Path,
) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = BenchmarkCase(
        case_id="d" * 16,
        challenge_id="e" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="f" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )
    section = SectionDigest(
        name=".text",
        address=0x1000,
        size=16,
        sha256="sha256:" + "1" * 64,
    )
    oracle = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=section,
        functions=(),
        line_map_size=1,
        changed_functions=("changed",),
        source_language="c",
    )

    def prepare(_workspace, _case, temporary):
        before_source = temporary / "before-source"
        after_source = temporary / "after-source"
        before_source.mkdir()
        after_source.mkdir()
        return _PreparedSources(
            before_source=before_source,
            after_source=after_source,
            before_key="before",
            after_key="after",
            before_lines={},
            after_lines={},
            function_hints=frozenset(),
        )

    def build(
        _workspace,
        _case,
        *,
        source,
        source_key,
        destination,
        log_path,
        changed_lines,
        function_hints,
    ):
        destination.write_bytes(source_key.encode())

    def strip(source, destination):
        destination.write_bytes(source.read_bytes())

    def extract(_path, *, role, changed_lines):
        if role == "before":
            return oracle
        return oracle.model_copy(
            update={
                "role": "after",
                "text": section.model_copy(
                    update={"sha256": "sha256:" + "3" * 64},
                ),
            },
        )

    monkeypatch.setattr("vdentify.benchmark.build._prepare_sources", prepare)
    monkeypatch.setattr(
        "vdentify.benchmark.build._ensure_bare_repository",
        lambda *_args: tmp_path / "repo.git",
    )
    monkeypatch.setattr("vdentify.benchmark.build._remove_worktree", lambda *_args: None)
    monkeypatch.setattr("vdentify.benchmark.build._build_harness", build)
    monkeypatch.setattr(
        "vdentify.benchmark.build.extract_oracle",
        extract,
    )
    monkeypatch.setattr("vdentify.benchmark.build.strip_binary", strip)
    monkeypatch.setattr(
        "vdentify.benchmark.build.verify_stripped",
        lambda *_args: SimpleNamespace(ok=False),
    )

    record = build_case(workspace, case)
    build_dir = workspace.case_build_dir(case.case_id)

    assert not record.ok
    assert not (build_dir / "before").exists()
    assert not (build_dir / "after").exists()
    assert not (build_dir / "oracle.json").exists()


def test_failed_source_mapping_is_retried(tmp_path: Path, monkeypatch) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    case = BenchmarkCase(
        case_id="d" * 16,
        challenge_id="e" * 16,
        kind="vulnerability",
        project="example",
        challenge_name="example",
        repository_url="https://example.invalid/repo.git",
        challenge_commit="f" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://example.invalid/tooling.git",
        fuzz_tooling_ref="main",
    )
    expected = BuildRecord(
        case_id=case.case_id,
        ok=False,
        failure_stage=SourceMappingUnsupported.__name__,
        detail="source provenance unavailable",
    )
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True)
    (build_dir / "build.json").write_text(
        expected.model_dump_json(),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "vdentify.benchmark.build._prepare_sources",
        lambda *_args: (_ for _ in ()).throw(BuildError("retried build")),
    )

    record = build_case(workspace, case)

    assert not record.ok
    assert record.failure_stage == BuildError.__name__
    assert record.detail == "retried build"
