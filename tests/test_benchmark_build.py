from pathlib import Path
from types import SimpleNamespace

from patchpoc.benchmark.build import (
    _binary_name,
    _build_harness,
    _diff_lines,
    _location_lines,
    _select_artifact,
    SourceMappingUnsupported,
    build_case,
)
from patchpoc.benchmark.models import BenchmarkCase, BuildRecord, SourceLocation
from patchpoc.benchmark.oracle import BinaryOracle, SectionDigest
from patchpoc.benchmark.workspace import BenchmarkWorkspace


def test_harness_annotations_are_removed_without_case_specific_rules() -> None:
    assert _binary_name("decoder@NO_OOM") == "decoder"
    assert _binary_name("decoder") == "decoder"


def test_select_artifact_uses_an_elf_with_changed_functions(
    monkeypatch, tmp_path: Path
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
        update={"changed_functions": ("changed",), "source_language": "c"}
    )
    monkeypatch.setattr(
        "patchpoc.benchmark.build._elf_artifacts",
        lambda *_args: (harness, library),
    )
    monkeypatch.setattr(
        "patchpoc.benchmark.build.extract_oracle",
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


def test_patch_lines_are_parsed_as_structured_before_after_ranges() -> None:
    before, after = _diff_lines(
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -10,2 +10,3 @@\n"
        "-old\n"
        "+new\n"
        "+extra\n"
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


def test_harness_build_preserves_tooling_compiler_environment(
    monkeypatch, tmp_path: Path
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
        "patchpoc.benchmark.build._ensure_tooling", lambda *_args: tooling
    )
    monkeypatch.setattr(
        "patchpoc.benchmark.build._helper_supports_option", lambda *_args: True
    )
    monkeypatch.setattr("patchpoc.benchmark.build._run", run)

    _build_harness(
        workspace,
        case,
        source=source,
        source_key="source",
        destination=destination,
        log_path=tmp_path / "build.log",
    )

    build_command = next(command for command in commands if "build_fuzzers" in command)
    assert not any(argument.startswith("CFLAGS=") for argument in build_command)
    assert not any(argument.startswith("CXXFLAGS=") for argument in build_command)
    assert "--engine" not in build_command
    assert "--sanitizer" not in build_command
    assert destination.read_bytes() == b"binary"


def test_failed_strip_validation_does_not_publish_binary_pair(
    monkeypatch, tmp_path: Path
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
        return before_source, after_source, "before", "after", {}, {}

    def build(
        _workspace,
        _case,
        *,
        source,
        source_key,
        destination,
        log_path,
        changed_lines,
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
                    update={"sha256": "sha256:" + "3" * 64}
                ),
            }
        )

    monkeypatch.setattr("patchpoc.benchmark.build._prepare_sources", prepare)
    monkeypatch.setattr(
        "patchpoc.benchmark.build._ensure_bare_repository",
        lambda *_args: tmp_path / "repo.git",
    )
    monkeypatch.setattr("patchpoc.benchmark.build._remove_worktree", lambda *_args: None)
    monkeypatch.setattr("patchpoc.benchmark.build._build_harness", build)
    monkeypatch.setattr(
        "patchpoc.benchmark.build.extract_oracle",
        extract,
    )
    monkeypatch.setattr("patchpoc.benchmark.build.strip_binary", strip)
    monkeypatch.setattr(
        "patchpoc.benchmark.build.verify_stripped",
        lambda *_args: SimpleNamespace(ok=False),
    )

    record = build_case(workspace, case)
    build_dir = workspace.case_build_dir(case.case_id)

    assert not record.ok
    assert not (build_dir / "before").exists()
    assert not (build_dir / "after").exists()
    assert not (build_dir / "oracle.json").exists()


def test_cached_unsupported_source_mapping_is_not_rebuilt(tmp_path: Path) -> None:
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

    assert build_case(workspace, case) == expected
