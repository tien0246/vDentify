from pathlib import Path
from types import SimpleNamespace

import pytest

from vdentify.benchmark.build import (
    _SANITIZER_RUNTIME_LIBRARIES,
    _STANDALONE_DRIVER_ARCHIVE,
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
from vdentify.benchmark.oracle import BinaryOracle, FunctionRange, SectionDigest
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
    dockerfile = tooling / "projects" / "example" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text(
        "FROM ghcr.io/aixcc-finals/base-builder:v1.3.0\nRUN true\n",
        encoding="utf-8",
    )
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
    # -pthread is the one compiler flag the sanitizer carried that is not
    # instrumentation: -fsanitize=address and -fsanitize=fuzzer both link
    # libpthread, and a harness Makefile can be relying on that to resolve a
    # thread-using static library it links without naming -lpthread itself.
    assert "SANITIZER_FLAGS=-pthread" in build_command
    # The sanitizer's runtime *libraries* must not travel through CFLAGS, which
    # reaches every compile-only step: a -l argument is unused there, and both
    # shadowsocks' own -Werror and meson's argument-support probes turn that into
    # an error. They belong on the engine path, which is link-only.
    sanitizer_flags = next(
        flag for flag in build_command if flag.startswith("SANITIZER_FLAGS=")
    )
    for library in _SANITIZER_RUNTIME_LIBRARIES:
        assert library not in sanitizer_flags
    # No engine at all. Every engine base-builder ships contributes more than an
    # entry point: libfuzzer leaves -fsanitize=fuzzer in $LIB_FUZZING_ENGINE,
    # honggfuzz puts -fsanitize-coverage= back into COVERAGE_FLAGS, and afl
    # leaves an archive that is AFL++'s driver plus afl-compiler-rt.o -- measured
    # at 34 __afl_* and 15 __sanitizer_cov_* strings in every binary built that
    # way, in code the analysis then decompiles.
    assert "--engine" in build_command
    assert build_command[build_command.index("--engine") + 1] == "none"
    # With no engine script, nothing populates $LIB_FUZZING_ENGINE either, and a
    # harness defines LLVMFuzzerTestOneInput rather than main. The standalone
    # driver supplies exactly that entry point.
    assert f"LIB_FUZZING_ENGINE={_STANDALONE_DRIVER_ARCHIVE}" in build_command
    # One path, not two. A CMake-based project forwards
    # $ENV{LIB_FUZZING_ENGINE} to the linker as a single filename, so naming a
    # driver and a runtime object separately failed on the space between them.
    engine_value = next(
        argument.split("=", 1)[1]
        for argument in build_command
        if argument.startswith("LIB_FUZZING_ENGINE=")
    )
    assert " " not in engine_value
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


def test_the_standalone_driver_is_compiled_into_the_builder_image(
    monkeypatch, tmp_path: Path,
) -> None:
    """The engine's whole job is an entry point, so the image has to carry one.

    ``build_fuzzers`` resolves the project image by name and offers no option for
    naming an extra linker input or mounting a file into that build, so the driver
    is baked into the image under the same tag, after ``build_image`` replaces it.
    """
    from vdentify.benchmark.build import _standalone_driver_digest

    workspace = BenchmarkWorkspace(tmp_path / "workspace")
    workspace.ensure()
    tooling = tmp_path / "tooling"
    helper = tooling / "infra" / "helper.py"
    helper.parent.mkdir(parents=True)
    helper.touch()
    dockerfile = tooling / "projects" / "example" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text(
        "FROM ghcr.io/aixcc-finals/base-builder:v1.3.0\nRUN true\n",
        encoding="utf-8",
    )
    source = tmp_path / "source"
    source.mkdir()
    commands: list[list[str]] = []
    dockerfiles: list[str] = []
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

    def run(command, **kwargs):
        command_list = list(command)
        commands.append(command_list)
        if command_list[0] == "docker" and command_list[1] == "build":
            context = Path(command_list[-1])
            dockerfiles.append((context / "Dockerfile").read_text(encoding="utf-8"))
            assert (context / "standalone_driver.c").is_file()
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
        destination=tmp_path / "binary",
        log_path=tmp_path / "build.log",
    )

    image_index = next(
        index for index, command in enumerate(commands) if "build_image" in command
    )
    driver_index = next(
        index
        for index, command in enumerate(commands)
        if command[0] == "docker" and command[1] == "build"
    )
    fuzzers_index = next(
        index for index, command in enumerate(commands) if "build_fuzzers" in command
    )
    # The driver goes into the base image, and so has to precede build_image, which
    # derives from it -- and build_fuzzers, which rebuilds the project image again
    # with no option to skip it. A layer added to the project image is discarded
    # before the link that needs it.
    assert driver_index < image_index < fuzzers_index

    dockerfile = dockerfiles[0]
    built_tag = commands[driver_index][commands[driver_index].index("--tag") + 1]
    # The base image keeps its upstream name, which is how the project rebuild
    # inherits the driver without being told anything.
    assert built_tag == "ghcr.io/aixcc-finals/base-builder:v1.3.0"
    assert f"FROM {built_tag}\n" in dockerfile
    # Without --load, buildx leaves the result in the builder cache while still
    # logging "naming to <tag> done", and the tag keeps resolving to the old image.
    assert "--load" in commands[driver_index]
    assert _STANDALONE_DRIVER_ARCHIVE in dockerfile
    # The conventional engine name, because a project need not use
    # $LIB_FUZZING_ENGINE at all: systemd's meson.build resolves the engine with
    # find_library('FuzzingEngine'), which searches for that library name.
    assert _STANDALONE_DRIVER_ARCHIVE.endswith("/libFuzzingEngine.a")
    # $CC, not a hardcoded compiler: base-builder sets it, and the archive has to
    # be built by the same toolchain that will link it.
    assert "$CC" in dockerfile

    # The marker carries the driver digest, because the image tag cannot say
    # whether the driver inside it is current.
    markers = list(tooling.glob(".vdentify-driver-*"))
    assert len(markers) == 1
    assert markers[0].name.endswith(_standalone_driver_digest())


def test_the_driver_supplies_main_and_nothing_else() -> None:
    """A grep-level guard on the one file that decides what the engine contributes.

    The point of replacing AFL's driver is that the entry point brings no
    instrumentation with it. Anything that reintroduces a coverage or fork-server
    symbol here puts it back into every analysed binary.
    """
    from vdentify.benchmark.build import _STANDALONE_DRIVER_SOURCE

    driver = _STANDALONE_DRIVER_SOURCE.read_text(encoding="utf-8")

    assert "int main(" in driver
    assert "LLVMFuzzerTestOneInput" in driver
    assert "__afl" not in driver
    assert "sanitizer_cov" not in driver
    assert "-fsanitize" not in driver


def _section() -> SectionDigest:
    return SectionDigest(
        name=".text", address=0x1000, size=16, sha256="sha256:" + "1" * 64,
    )


def test_a_deletion_only_patch_maps_one_side_and_is_accepted() -> None:
    """A patch that only deletes lines has no after-side line to map to.

    curl-006 and curl-008 delete their injected branch: before maps cleanly,
    after has nothing to map, and the pair was rejected. One side carries the
    pair because the function it names is present on the other side too.
    """
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=1,
        changed_functions=("vulnerable_fn",),
        source_language="c",
    )
    after = BinaryOracle(
        role="after",
        unstripped_sha256="sha256:" + "3" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=0,
        source_language="unknown",
        functions=(FunctionRange(name="vulnerable_fn", start=0x1000, end=0x1010),),
    )

    _validate_oracle_pair_provenance(before, after)


def test_an_addition_only_patch_maps_the_after_side_and_is_accepted() -> None:
    """The mirror case: freerdp/vuln_004 adds a bounds check, so only after maps."""
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=0,
        source_language="unknown",
        functions=(FunctionRange(name="patched_fn", start=0x1000, end=0x1010),),
    )
    after = BinaryOracle(
        role="after",
        unstripped_sha256="sha256:" + "3" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=1,
        changed_functions=("patched_fn",),
        source_language="c",
    )

    _validate_oracle_pair_provenance(before, after)


def test_one_sided_mapping_is_rejected_when_the_function_is_absent_opposite() -> None:
    """Without the function on both sides the pair describes different code.

    This is what requiring both sides was protecting against, so relaxing to one
    side must not accept it.
    """
    before = BinaryOracle(
        role="before",
        unstripped_sha256="sha256:" + "2" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=1,
        changed_functions=("vulnerable_fn",),
        source_language="c",
    )
    after = BinaryOracle(
        role="after",
        unstripped_sha256="sha256:" + "3" * 64,
        text=_section(),
        line_map_size=10,
        function_covered_path_count=0,
        source_language="unknown",
        functions=(FunctionRange(name="something_else", start=0x1000, end=0x1010),),
    )

    with pytest.raises(SourceMappingUnsupported, match="provenance is incomplete"):
        _validate_oracle_pair_provenance(before, after)


def test_driver_is_re_added_when_the_marker_outlives_the_image(
    monkeypatch, tmp_path: Path,
) -> None:
    """A marker cannot vouch for an image that no longer exists.

    The marker records that the driver was added, but what it describes lives in
    Docker: `docker image prune` removes the image and leaves the marker behind,
    and the next build links against a missing $LIB_FUZZING_ENGINE. Three
    projects failed exactly that way after unrelated images were reclaimed.
    """
    workspace = BenchmarkWorkspace(tmp_path / "workspace")
    workspace.ensure()
    tooling = tmp_path / "tooling"
    helper = tooling / "infra" / "helper.py"
    helper.parent.mkdir(parents=True)
    helper.touch()
    dockerfile = tooling / "projects" / "example" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text(
        "FROM ghcr.io/aixcc-finals/base-builder:v1.3.0\nRUN true\n", encoding="utf-8",
    )
    source = tmp_path / "source"
    source.mkdir()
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

    # The marker claims the driver is present; the image says otherwise.
    from vdentify.benchmark import build as build_module

    marker = tooling / (
        ".vdentify-driver-ghcr.io_aixcc-finals_base-builder_v1.3.0-"
        f"{build_module._standalone_driver_digest()}"
    )
    marker.touch()

    added: list[str] = []

    def run(command, **_kwargs):
        command_list = list(command)
        if "build_fuzzers" in command_list:
            produced = tooling / "build" / "out" / case.project / case.harness
            produced.parent.mkdir(parents=True, exist_ok=True)
            produced.write_bytes(b"binary")
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(
        "vdentify.benchmark.build._ensure_tooling", lambda *_args: tooling,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build._helper_supports_option", lambda *_args: True,
    )
    monkeypatch.setattr("vdentify.benchmark.build._run", run)
    monkeypatch.setattr(
        "vdentify.benchmark.build._image_has_standalone_driver", lambda _image: False,
    )
    monkeypatch.setattr(
        "vdentify.benchmark.build._add_standalone_driver",
        lambda image, _log: added.append(image),
    )

    _build_harness(
        workspace,
        case,
        source=source,
        source_key="source",
        destination=tmp_path / "binary",
        log_path=tmp_path / "build.log",
    )

    assert added == ["ghcr.io/aixcc-finals/base-builder:v1.3.0"]
